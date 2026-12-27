//! TLS and QUIC configuration for both ends of the tunnel.

use std::{
    sync::{Arc, RwLock},
    time::Duration,
};

use quinn::crypto::rustls::{NoInitialCipherSuite, QuicClientConfig, QuicServerConfig};
use rustls::{
    CertificateError, DigitallySignedStruct, RootCertStore, SignatureScheme,
    client::{
        ResolvesClientCert, Resumption, WebPkiServerVerifier,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    crypto::CryptoProvider,
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime},
    server::{
        ClientHello, NoServerSessionStorage, ResolvesServerCert, VerifierBuilderError,
        WebPkiClientVerifier, danger::ClientCertVerifier,
    },
    sign::{CertifiedKey, SingleCertAndKey},
};
use sha2::{Digest, Sha256};

use crate::{ALPN_ENROLL, ALPN_RELAY, ALPN_TUNNEL};

/// Interval of QUIC keep-alive pings, well below the idle timeout and below
/// typical NAT timeouts for UDP.
pub const KEEP_ALIVE: Duration = Duration::from_secs(10);
/// A connection without any packet for this long is dead.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// Streams in flight on one connection: requests and upgraded connections.
pub const MAX_STREAMS: u32 = 4096;
/// Of [`MAX_STREAMS`], what upgraded connections (WebSockets) may hold on
/// one connection: the rest stays for requests.
pub const MAX_UPGRADED_STREAMS: usize = 3072;
/// Requests in flight on one relay connection (all relayed requests from one
/// edge to another share it).
pub const MAX_RELAY_STREAMS: u32 = 8192;

#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    #[error(transparent)]
    Rustls(#[from] rustls::Error),
    #[error(transparent)]
    Verifier(#[from] VerifierBuilderError),
    #[error(transparent)]
    Quic(#[from] NoInitialCipherSuite),
}

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn roots(certs: Vec<CertificateDer<'static>>) -> Result<RootCertStore, TlsError> {
    let mut roots = RootCertStore::empty();
    for cert in certs {
        roots.add(cert)?;
    }
    Ok(roots)
}

fn transport(max_streams: u32) -> Arc<quinn::TransportConfig> {
    let mut transport = quinn::TransportConfig::default();
    transport.keep_alive_interval(Some(KEEP_ALIVE));
    transport.max_idle_timeout(Some(
        IDLE_TIMEOUT
            .try_into()
            .expect("idle timeout fits a QUIC varint"),
    ));
    transport.max_concurrent_bidi_streams(max_streams.into());
    transport.max_concurrent_uni_streams(0u32.into());
    Arc::new(transport)
}

/// The edge's QUIC server: offers [`ALPN_TUNNEL`] and [`ALPN_ENROLL`].
/// `cert_chain` should end with the edge CA: agents enrolling with a tunnel
/// token find it there by its fingerprint. Client certificates are optional at
/// the TLS level (enrollment has none); when one is sent it must chain to
/// `client_roots`. The edge requires one for the tunnel ALPN after the
/// handshake.
pub fn quic_server(
    cert_chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    client_roots: Vec<CertificateDer<'static>>,
) -> Result<quinn::ServerConfig, TlsError> {
    quic_server_with(
        Arc::new(ServerIdentity::new(cert_chain, key)?),
        client_roots,
    )
}

/// [`quic_server`] with a server certificate that can be replaced while
/// the config is in use (renewal): each handshake presents the current one.
pub fn quic_server_with(
    identity: Arc<ServerIdentity>,
    client_roots: Vec<CertificateDer<'static>>,
) -> Result<quinn::ServerConfig, TlsError> {
    let provider = provider();
    let verifier = WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots(client_roots)?),
        provider.clone(),
    )
    .allow_unauthenticated()
    .build()?;
    let mut tls = server_tls(provider, verifier, identity)?;
    tls.alpn_protocols = vec![ALPN_TUNNEL.to_vec(), ALPN_ENROLL.to_vec()];
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
    config.transport_config(transport(MAX_STREAMS));
    Ok(config)
}

/// TLS 1.3 with client certificates checked by `verifier`, and without
/// session resumption: a resumed session would skip the check of the
/// client certificate (its expiry, and outlive it).
fn server_tls(
    provider: Arc<CryptoProvider>,
    verifier: Arc<dyn ClientCertVerifier>,
    identity: Arc<ServerIdentity>,
) -> Result<rustls::ServerConfig, TlsError> {
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_cert_resolver(identity);
    tls.session_storage = Arc::new(NoServerSessionStorage {});
    tls.send_tls13_tickets = 0;
    Ok(tls)
}

/// An edge's server certificate chain and key, replaceable while listeners
/// use it (renewal): a handshake takes the one current then, connections
/// already up keep theirs.
#[derive(Debug)]
pub struct ServerIdentity {
    current: RwLock<Arc<CertifiedKey>>,
}

impl ServerIdentity {
    /// Fails when the key does not load or does not match the certificate.
    pub fn new(
        chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> Result<Self, TlsError> {
        Ok(Self {
            current: RwLock::new(Arc::new(CertifiedKey::from_der(chain, key, &provider())?)),
        })
    }

    /// Replaces the chain and key for the handshakes from now on. Fails
    /// (and keeps the current one) when the key does not load or does not
    /// match the certificate.
    pub fn set(
        &self,
        chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> Result<(), TlsError> {
        let next = Arc::new(CertifiedKey::from_der(chain, key, &provider())?);
        *self.current.write().unwrap() = next;
        Ok(())
    }

    /// The current chain, end-entity certificate first.
    pub fn chain(&self) -> Vec<CertificateDer<'static>> {
        self.current.read().unwrap().cert.clone()
    }
}

impl ResolvesServerCert for ServerIdentity {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.current.read().unwrap().clone())
    }
}

/// The agent's QUIC client for `alpn`. `edge_roots` are the CAs the edge's
/// server certificate must chain to; `identity` is the agent's client
/// certificate chain and key (none for enrollment).
pub fn quic_client(
    edge_roots: Vec<CertificateDer<'static>>,
    identity: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
    alpn: &[u8],
) -> Result<quinn::ClientConfig, TlsError> {
    quic_client_with(EdgeTrust::Roots(edge_roots), true, identity, &[alpn])
}

/// What an agent trusts edges by.
#[derive(Debug, Clone)]
pub enum EdgeTrust {
    /// The edge CA (`edge-ca.pem`).
    Roots(Vec<CertificateDer<'static>>),
    /// The SHA-256 of the edge CA, from a tunnel token: the agent does not
    /// have the CA yet. The edge must present the CA in its chain.
    Pinned([u8; 32]),
}

/// The agent's QUIC client, offering `alpns` in order. With `check_name`
/// off, an edge certificate is accepted for any name as long as it chains
/// to the trusted edge CA and is a server certificate (a deployment's
/// common endpoint name leads to edges with their own names).
pub fn quic_client_with(
    trust: EdgeTrust,
    check_name: bool,
    identity: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
    alpns: &[&[u8]],
) -> Result<quinn::ClientConfig, TlsError> {
    let resolver: Option<Arc<dyn ResolvesClientCert>> = match identity {
        Some((chain, key)) => Some(Arc::new(SingleCertAndKey::from(CertifiedKey::from_der(
            chain,
            key,
            &provider(),
        )?))),
        None => None,
    };
    client_config(trust, check_name, resolver, alpns, true)
}

/// [`quic_client_with`] for an identity that can be replaced while the
/// config is in use: each handshake presents its current certificate.
/// Without TLS session resumption: a resumed session would carry the
/// client certificate it started with to the edge.
pub fn quic_client_renewable(
    trust: EdgeTrust,
    check_name: bool,
    identity: Arc<ClientIdentity>,
    alpns: &[&[u8]],
) -> Result<quinn::ClientConfig, TlsError> {
    client_config(trust, check_name, Some(identity), alpns, false)
}

/// An agent's client certificate chain and key, replaceable while
/// connections use it (renewal): a handshake takes the one current then,
/// connections already up keep theirs.
#[derive(Debug)]
pub struct ClientIdentity {
    current: RwLock<Arc<CertifiedKey>>,
}

impl ClientIdentity {
    /// Fails when the key does not load or does not match the certificate.
    pub fn new(
        chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> Result<Self, TlsError> {
        Ok(Self {
            current: RwLock::new(Arc::new(CertifiedKey::from_der(chain, key, &provider())?)),
        })
    }

    /// Replaces the chain and key for the handshakes from now on. Fails
    /// (and keeps the current one) when the key does not load or does not
    /// match the certificate.
    pub fn set(
        &self,
        chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> Result<(), TlsError> {
        let next = Arc::new(CertifiedKey::from_der(chain, key, &provider())?);
        *self.current.write().unwrap() = next;
        Ok(())
    }

    /// The current end-entity certificate.
    pub fn cert(&self) -> CertificateDer<'static> {
        self.current.read().unwrap().cert[0].clone()
    }
}

impl ResolvesClientCert for ClientIdentity {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        Some(self.current.read().unwrap().clone())
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// Checks a client certificate the way the edge's tunnel listener does
/// (chained to `roots`, made for client auth, valid now), outside a
/// handshake: the API checks an agent's certificate an edge hands on.
pub fn verify_client(
    roots: Vec<CertificateDer<'static>>,
    cert: &CertificateDer<'_>,
) -> Result<(), TlsError> {
    let provider = provider();
    WebPkiClientVerifier::builder_with_provider(Arc::new(self::roots(roots)?), provider)
        .build()?
        .verify_client_cert(cert, &[], UnixTime::now())?;
    Ok(())
}

/// Checks an edge server certificate the way agents do (chained to `roots`,
/// made for server auth, valid now), for any name, outside a handshake: an
/// edge checks a renewed certificate before it uses it.
pub fn verify_server(
    roots: Vec<CertificateDer<'static>>,
    chain: &[CertificateDer<'_>],
) -> Result<(), TlsError> {
    let provider = provider();
    let verifier = EdgeVerifier {
        trust: Trust::Roots(
            WebPkiServerVerifier::builder_with_provider(
                Arc::new(self::roots(roots)?),
                provider.clone(),
            )
            .build()?,
        ),
        check_name: false,
        provider,
    };
    let (leaf, intermediates) = chain
        .split_first()
        .ok_or(rustls::Error::NoCertificatesPresented)?;
    let name = ServerName::try_from("edge.invalid").expect("a valid DNS name");
    verifier.verify_server_cert(leaf, intermediates, &name, &[], UnixTime::now())?;
    Ok(())
}

fn client_config(
    trust: EdgeTrust,
    check_name: bool,
    resolver: Option<Arc<dyn ResolvesClientCert>>,
    alpns: &[&[u8]],
    resume: bool,
) -> Result<quinn::ClientConfig, TlsError> {
    let provider = provider();
    let trust = match trust {
        EdgeTrust::Roots(certs) => Trust::Roots(
            WebPkiServerVerifier::builder_with_provider(Arc::new(roots(certs)?), provider.clone())
                .build()?,
        ),
        EdgeTrust::Pinned(sha256) => Trust::Pinned(sha256),
    };
    let verifier = EdgeVerifier {
        trust,
        check_name,
        provider: provider.clone(),
    };
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier));
    let mut tls = match resolver {
        Some(resolver) => builder.with_client_cert_resolver(resolver),
        None => builder.with_no_client_auth(),
    };
    tls.alpn_protocols = alpns.iter().map(|alpn| alpn.to_vec()).collect();
    if !resume {
        tls.resumption = Resumption::disabled();
    }
    let mut config = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
    config.transport_config(transport(MAX_STREAMS));
    Ok(config)
}

/// Client certificates a relay listener takes: chained to `edge_roots` (the
/// edge CA) and made for client auth, i.e. edge node certificates and the
/// API node's own relay certificate. Agents (tunnel CA), edge server
/// certificates and anyone without a certificate fail the handshake.
fn relay_client_verifier(
    edge_roots: Vec<CertificateDer<'static>>,
    provider: Arc<CryptoProvider>,
) -> Result<Arc<dyn rustls::server::danger::ClientCertVerifier>, TlsError> {
    Ok(
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots(edge_roots)?), provider)
            .build()?,
    )
}

/// An edge's relay listener ([`ALPN_RELAY`] only): its server certificate
/// (`cert_chain`, from the edge CA) and a required client certificate from
/// the edge CA (`edge_roots`), see [`relay_client_verifier`].
pub fn relay_server(
    cert_chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    edge_roots: Vec<CertificateDer<'static>>,
) -> Result<quinn::ServerConfig, TlsError> {
    relay_server_with(Arc::new(ServerIdentity::new(cert_chain, key)?), edge_roots)
}

/// [`relay_server`] with a server certificate that can be replaced while
/// the config is in use, see [`ServerIdentity`].
pub fn relay_server_with(
    identity: Arc<ServerIdentity>,
    edge_roots: Vec<CertificateDer<'static>>,
) -> Result<quinn::ServerConfig, TlsError> {
    let provider = provider();
    let verifier = relay_client_verifier(edge_roots, provider.clone())?;
    let mut tls = server_tls(provider, verifier, identity)?;
    tls.alpn_protocols = vec![ALPN_RELAY.to_vec()];
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
    config.transport_config(transport(MAX_RELAY_STREAMS));
    Ok(config)
}

/// An edge's client for relay connections to other edges ([`ALPN_RELAY`]):
/// the peer's server certificate must chain to `edge_roots` and carry the
/// name dialed; `identity` is this edge's client certificate chain and key
/// (its node certificate, or the API node's own relay certificate).
pub fn relay_client(
    edge_roots: Vec<CertificateDer<'static>>,
    identity: (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>),
) -> Result<quinn::ClientConfig, TlsError> {
    let mut config = quic_client_with(
        EdgeTrust::Roots(edge_roots),
        true,
        Some(identity),
        &[ALPN_RELAY],
    )?;
    config.transport_config(transport(MAX_RELAY_STREAMS));
    Ok(config)
}

/// The CA certificate in `chain` with this SHA-256.
pub fn find_pinned<'a>(
    chain: &'a [CertificateDer<'a>],
    sha256: &[u8; 32],
) -> Option<&'a CertificateDer<'a>> {
    chain
        .iter()
        .find(|cert| Sha256::digest(cert.as_ref()).as_slice() == sha256)
}

#[derive(Debug)]
enum Trust {
    Roots(Arc<WebPkiServerVerifier>),
    Pinned([u8; 32]),
}

/// Verifies an edge's certificate chain the usual way (webpki), against the
/// edge CA or a CA from the chain with a pinned fingerprint, with or
/// without the name check.
#[derive(Debug)]
struct EdgeVerifier {
    trust: Trust,
    check_name: bool,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for EdgeVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let verified = match &self.trust {
            Trust::Roots(webpki) => {
                webpki.verify_server_cert(end_entity, intermediates, server_name, ocsp, now)
            }
            Trust::Pinned(sha256) => {
                let ca = find_pinned(intermediates, sha256).ok_or_else(|| {
                    rustls::Error::General("the edge does not present the CA from the token".into())
                })?;
                let mut roots = RootCertStore::empty();
                roots.add(ca.clone().into_owned())?;
                WebPkiServerVerifier::builder_with_provider(Arc::new(roots), self.provider.clone())
                    .build()
                    .map_err(|err| rustls::Error::General(err.to_string()))?
                    .verify_server_cert(end_entity, intermediates, server_name, ocsp, now)
            }
        };
        match verified {
            Err(rustls::Error::InvalidCertificate(
                CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. },
            )) if !self.check_name => Ok(ServerCertVerified::assertion()),
            other => other,
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 is not used".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use rustls::HandshakeKind;

    use super::*;
    use crate::pki::{self, Ca};

    fn verifier(trust: EdgeTrust, check_name: bool) -> EdgeVerifier {
        let provider = provider();
        let trust = match trust {
            EdgeTrust::Roots(certs) => Trust::Roots(
                WebPkiServerVerifier::builder_with_provider(
                    Arc::new(roots(certs).unwrap()),
                    provider.clone(),
                )
                .build()
                .unwrap(),
            ),
            EdgeTrust::Pinned(sha256) => Trust::Pinned(sha256),
        };
        EdgeVerifier {
            trust,
            check_name,
            provider,
        }
    }

    fn verify(
        verifier: &EdgeVerifier,
        chain: &[CertificateDer<'static>],
        name: &str,
    ) -> Result<ServerCertVerified, rustls::Error> {
        verifier.verify_server_cert(
            &chain[0],
            &chain[1..],
            &ServerName::try_from(name.to_owned()).unwrap(),
            &[],
            UnixTime::now(),
        )
    }

    fn sha256(cert: &CertificateDer<'_>) -> [u8; 32] {
        Sha256::digest(cert.as_ref()).into()
    }

    #[test]
    fn edge_certificates() {
        let ca = Ca::generate("test edge CA").unwrap();
        let other = Ca::generate("another CA").unwrap();
        let leaf = |ca: &Ca| {
            let (pem, _) = ca.issue_server(&["pop-c.edge.test".into()]).unwrap();
            pki::certs_from_pem(&pem).unwrap().remove(0)
        };
        let ca_der = ca.cert_der().clone();
        let with_ca = vec![leaf(&ca), ca_der.clone()];
        let bare = vec![leaf(&ca)];
        let foreign = vec![leaf(&other), other.cert_der().clone()];

        // The CA as root (edge-ca.pem): the name counts, an extra CA
        // in the chain does no harm.
        let strict = verifier(EdgeTrust::Roots(vec![ca_der.clone()]), true);
        assert!(verify(&strict, &bare, "pop-c.edge.test").is_ok());
        assert!(verify(&strict, &with_ca, "pop-c.edge.test").is_ok());
        assert!(verify(&strict, &bare, "tunnel.example.com").is_err());
        assert!(verify(&strict, &foreign, "pop-c.edge.test").is_err());

        // A common endpoint name: any name, still only this CA.
        let any = verifier(EdgeTrust::Roots(vec![ca_der.clone()]), false);
        assert!(verify(&any, &bare, "tunnel.example.com").is_ok());
        assert!(verify(&any, &foreign, "tunnel.example.com").is_err());

        // Pinned by fingerprint: the edge must present the CA.
        let pinned = verifier(EdgeTrust::Pinned(sha256(&ca_der)), false);
        assert!(verify(&pinned, &with_ca, "tunnel.example.com").is_ok());
        assert!(verify(&pinned, &bare, "tunnel.example.com").is_err());
        assert!(verify(&pinned, &foreign, "tunnel.example.com").is_err());
        let wrong = verifier(EdgeTrust::Pinned([7; 32]), false);
        assert!(verify(&wrong, &with_ca, "tunnel.example.com").is_err());
        assert_eq!(find_pinned(&with_ca, &sha256(&ca_der)), Some(&with_ca[1]),);

        // A client certificate of the same CA is no server certificate.
        let (_, csr) = pki::new_key("edge").unwrap();
        let client = ca.issue_edge_client(&csr, uuid::Uuid::new_v4()).unwrap();
        let client = vec![pki::certs_from_pem(&client).unwrap().remove(0), ca_der];
        assert!(verify(&any, &client, "tunnel.example.com").is_err());
        assert!(verify(&pinned, &client, "tunnel.example.com").is_err());
    }

    #[test]
    fn relay_listener_takes_edge_client_certificates_only() {
        let edge_ca = Ca::generate("test edge CA").unwrap();
        let tunnel_ca = Ca::generate("test tunnel CA").unwrap();
        let verifier = relay_client_verifier(vec![edge_ca.cert_der().clone()], provider()).unwrap();
        assert!(verifier.client_auth_mandatory());
        let check = |chain: &[CertificateDer<'static>]| {
            verifier.verify_client_cert(&chain[0], &chain[1..], UnixTime::now())
        };
        let leaf = |pem: &str| pki::certs_from_pem(pem).unwrap().remove(0);
        let (_, csr) = pki::new_key("edge").unwrap();

        // A remote edge's node certificate and the API node's own.
        let node = leaf(
            &edge_ca
                .issue_edge_client(&csr, uuid::Uuid::new_v4())
                .unwrap(),
        );
        assert!(check(&[node]).is_ok());
        let local = leaf(&edge_ca.issue_local_relay_client(&csr).unwrap());
        assert!(check(&[local]).is_ok());

        // An agent (tunnel CA), an edge server certificate (no client
        // auth), a node certificate of another edge CA.
        let agent = tunnel_ca
            .issue_tunnel_client(&csr, uuid::Uuid::new_v4())
            .unwrap();
        assert!(check(&[agent.clone(), tunnel_ca.cert_der().clone()]).is_err());
        assert!(check(&[agent]).is_err());
        let (server, _) = edge_ca.issue_server(&["edge.test".into()]).unwrap();
        assert!(check(&[leaf(&server)]).is_err());
        let other = Ca::generate("another edge CA").unwrap();
        let foreign = leaf(&other.issue_edge_client(&csr, uuid::Uuid::new_v4()).unwrap());
        assert!(check(&[foreign]).is_err());
    }

    #[test]
    fn agent_certificates_outside_a_handshake() {
        let tunnel_ca = Ca::generate("test tunnel CA").unwrap();
        let other = Ca::generate("another CA").unwrap();
        let roots = || vec![tunnel_ca.cert_der().clone()];
        let id = uuid::Uuid::new_v4();
        let (key, csr) = pki::new_agent_key().unwrap();
        let cert = tunnel_ca.issue_tunnel_client(&csr, id).unwrap();
        verify_client(roots(), &cert).unwrap();
        let expired = tunnel_ca
            .issue_tunnel_client_for_days(&csr, id, -1)
            .unwrap();
        let err = verify_client(roots(), &expired).unwrap_err();
        assert!(
            matches!(
                err,
                TlsError::Rustls(rustls::Error::InvalidCertificate(
                    CertificateError::ExpiredContext { .. }
                ))
            ),
            "{err:?}"
        );
        let foreign = other.issue_tunnel_client(&csr, id).unwrap();
        assert!(verify_client(roots(), &foreign).is_err());
        let (server, _) = tunnel_ca.issue_server(&["edge.test".into()]).unwrap();
        let server = pki::certs_from_pem(&server).unwrap().remove(0);
        assert!(verify_client(roots(), &server).is_err(), "no client auth");

        // A renewable identity takes certificates on its key only.
        let key = pki::key_from_pem(&key).unwrap();
        let identity = ClientIdentity::new(vec![expired.clone()], key.clone_key()).unwrap();
        assert_eq!(identity.cert(), expired);
        identity.set(vec![cert.clone()], key.clone_key()).unwrap();
        assert_eq!(identity.cert(), cert);
        let (_, other_csr) = pki::new_agent_key().unwrap();
        let mismatched = tunnel_ca.issue_tunnel_client(&other_csr, id).unwrap();
        assert!(identity.set(vec![mismatched], key).is_err());
        assert_eq!(identity.cert(), cert, "a failed set keeps the current one");
        assert!(identity.has_certs());
    }

    /// Moves what `from` has to send to `to` and lets `to` process it.
    fn pump(from: &mut rustls::Connection, to: &mut rustls::Connection) {
        let mut sent = Vec::new();
        while from.wants_write() {
            from.write_tls(&mut sent).unwrap();
        }
        let mut received = &sent[..];
        while !received.is_empty() {
            to.read_tls(&mut received).unwrap();
        }
        to.process_new_packets().unwrap();
    }

    /// One handshake between `client` and `server` (and the tickets after
    /// it); how the server saw it.
    fn handshake(
        client: &Arc<rustls::ClientConfig>,
        server: &Arc<rustls::ServerConfig>,
    ) -> HandshakeKind {
        let name = ServerName::try_from("edge.test").unwrap();
        let mut client =
            rustls::Connection::from(rustls::ClientConnection::new(client.clone(), name).unwrap());
        let mut server =
            rustls::Connection::from(rustls::ServerConnection::new(server.clone()).unwrap());
        while client.is_handshaking() || server.is_handshaking() {
            pump(&mut client, &mut server);
            pump(&mut server, &mut client);
        }
        pump(&mut server, &mut client);
        server.handshake_kind().unwrap()
    }

    #[test]
    fn edges_do_not_resume_sessions() {
        let edge_ca = Ca::generate("test edge CA").unwrap();
        let tunnel_ca = Ca::generate("test tunnel CA").unwrap();
        let (cert, key) = edge_ca.issue_server(&["edge.test".into()]).unwrap();
        let (agent_key, csr) = pki::new_agent_key().unwrap();
        let agent_cert = tunnel_ca
            .issue_tunnel_client(&csr, uuid::Uuid::new_v4())
            .unwrap();
        let client_verifier = WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots(vec![tunnel_ca.cert_der().clone()]).unwrap()),
            provider(),
        )
        .build()
        .unwrap();
        let identity = ServerIdentity::new(
            pki::certs_from_pem(&cert).unwrap(),
            pki::key_from_pem(&key).unwrap(),
        )
        .unwrap();
        let server = server_tls(provider(), client_verifier, Arc::new(identity)).unwrap();
        // A client that resumes when it can.
        let client = Arc::new(
            rustls::ClientConfig::builder_with_provider(provider())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(roots(vec![edge_ca.cert_der().clone()]).unwrap())
                .with_client_auth_cert(vec![agent_cert], pki::key_from_pem(&agent_key).unwrap())
                .unwrap(),
        );

        let edge = Arc::new(server.clone());
        assert_eq!(handshake(&client, &edge), HandshakeKind::Full);
        assert_eq!(handshake(&client, &edge), HandshakeKind::Full);

        // With rustls's defaults the same client resumes.
        let mut resuming = server;
        resuming.session_storage = rustls::server::ServerSessionMemoryCache::new(16);
        resuming.send_tls13_tickets = 2;
        let resuming = Arc::new(resuming);
        assert_eq!(handshake(&client, &resuming), HandshakeKind::Full);
        assert_eq!(handshake(&client, &resuming), HandshakeKind::Resumed);
    }

    /// A connection between `client` and `server` after its handshake:
    /// (client side, server side).
    fn connect(
        client: &Arc<rustls::ClientConfig>,
        server: &Arc<rustls::ServerConfig>,
    ) -> (rustls::Connection, rustls::Connection) {
        let name = ServerName::try_from("edge.test").unwrap();
        let mut client =
            rustls::Connection::from(rustls::ClientConnection::new(client.clone(), name).unwrap());
        let mut server =
            rustls::Connection::from(rustls::ServerConnection::new(server.clone()).unwrap());
        while client.is_handshaking() || server.is_handshaking() {
            pump(&mut client, &mut server);
            pump(&mut server, &mut client);
        }
        (client, server)
    }

    /// A replaced server certificate reaches the handshakes after it; a
    /// connection made before keeps working.
    #[test]
    fn a_replaced_server_certificate_reaches_new_handshakes_only() {
        use std::io::{Read, Write};

        let edge_ca = Ca::generate("test edge CA").unwrap();
        let names = ["edge.test".to_owned()];
        let (cert, key) = edge_ca.issue_server_for_days(&names, 10).unwrap();
        let key = pki::key_from_pem(&key).unwrap();
        let old = pki::certs_from_pem(&cert).unwrap();
        let identity = Arc::new(ServerIdentity::new(old.clone(), key.clone_key()).unwrap());
        let client_verifier = WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots(vec![edge_ca.cert_der().clone()]).unwrap()),
            provider(),
        )
        .allow_unauthenticated()
        .build()
        .unwrap();
        let server = Arc::new(server_tls(provider(), client_verifier, identity.clone()).unwrap());
        let client = Arc::new(
            rustls::ClientConfig::builder_with_provider(provider())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(roots(vec![edge_ca.cert_der().clone()]).unwrap())
                .with_no_client_auth(),
        );
        let (mut first, mut first_server) = connect(&client, &server);
        assert_eq!(first.peer_certificates().unwrap()[0], old[0]);

        // Renewed on the same key.
        let csr = pki::csr_for_key(&key, "edge").unwrap();
        let renewed = edge_ca.issue_server_for_csr(&csr, &names).unwrap();
        let renewed = pki::certs_from_pem(&renewed).unwrap();
        identity.set(renewed.clone(), key.clone_key()).unwrap();
        assert_eq!(identity.chain(), renewed);
        let (second, _) = connect(&client, &server);
        assert_eq!(second.peer_certificates().unwrap()[0], renewed[0]);

        first.writer().write_all(b"ping").unwrap();
        pump(&mut first, &mut first_server);
        let mut got = [0; 4];
        first_server.reader().read_exact(&mut got).unwrap();
        assert_eq!(&got, b"ping");

        // What an edge checks before it takes a renewed certificate.
        let ca = vec![edge_ca.cert_der().clone()];
        verify_server(ca.clone(), &renewed).unwrap();
        let other_ca = Ca::generate("another CA").unwrap();
        let foreign = other_ca.issue_server(&names).unwrap().0;
        assert!(verify_server(ca.clone(), &pki::certs_from_pem(&foreign).unwrap()).is_err());
        let (_, csr) = pki::new_key("edge").unwrap();
        let client = edge_ca
            .issue_edge_client(&csr, uuid::Uuid::new_v4())
            .unwrap();
        let client = pki::certs_from_pem(&client).unwrap();
        assert!(
            verify_server(ca.clone(), &client).is_err(),
            "no server auth"
        );
        let expired = edge_ca.issue_server_for_csr_days(&csr, &names, -1).unwrap();
        assert!(verify_server(ca.clone(), &pki::certs_from_pem(&expired).unwrap()).is_err());
        assert!(verify_server(ca, &[]).is_err());

        // A certificate on another key: refused, the current one stays.
        let (other, _) = edge_ca.issue_server(&names).unwrap();
        let other = pki::certs_from_pem(&other).unwrap();
        assert!(identity.set(other, key).is_err());
        assert_eq!(identity.chain(), renewed);
    }

    #[test]
    fn relay_configs_build() {
        let edge_ca = Ca::generate("test edge CA").unwrap();
        let (cert, key) = edge_ca.issue_server(&["edge.test".into()]).unwrap();
        let chain = pki::certs_from_pem(&cert).unwrap();
        let key = pki::key_from_pem(&key).unwrap();
        relay_server(chain, key, vec![edge_ca.cert_der().clone()]).unwrap();
        let (key, csr) = pki::new_key("edge").unwrap();
        let cert = edge_ca.issue_local_relay_client(&csr).unwrap();
        let identity = (
            pki::certs_from_pem(&cert).unwrap(),
            pki::key_from_pem(&key).unwrap(),
        );
        relay_client(vec![edge_ca.cert_der().clone()], identity).unwrap();
    }
}
