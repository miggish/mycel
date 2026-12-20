//! TLS to `https://` origins: the certificate checked against the webpki
//! roots (`verify = public`) or not at all (`verify = none`, the handshake
//! signatures still are). ALPN offers HTTP/1.1 only.

use std::{
    io,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use http::{Uri, uri::Scheme};
use hyper_rustls::MaybeHttpsStream;
use hyper_util::rt::TokioIo;
use mycel_api::types::{OriginVerify, addresses::bare_host};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::CryptoProvider,
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use tokio::net::TcpStream;
use tower::Service;

use super::guard::{BoxError, BoxFuture, GuardedConnector};

/// The public CAs browsers trust (no system store: the edge must not
/// depend on the host's).
pub(crate) fn webpki_roots() -> RootCertStore {
    RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    }
}

/// The client config for `verify`; `roots` only matter for `public`.
pub(crate) fn client_config(verify: OriginVerify, roots: &Arc<RootCertStore>) -> ClientConfig {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .expect("ring supports TLS 1.2 and 1.3");
    let mut config = match verify {
        OriginVerify::Public => builder.with_root_certificates(roots.clone()),
        OriginVerify::None => builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyCertificate(provider))),
    }
    .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config
}

/// `server_name` as SNI and the name the certificate must have.
pub(crate) fn server_name(name: &str) -> Result<ServerName<'static>, String> {
    ServerName::try_from(bare_host(name).to_owned())
        .map_err(|err| format!("server_name {name:?}: {err}"))
}

/// The handshake did not finish in time.
#[derive(Debug, thiserror::Error)]
#[error("no TLS handshake within {0:?}")]
pub(crate) struct HandshakeTimeout(Duration);

/// TLS over the guarded TCP connector, the handshake under its own
/// timeout.
#[derive(Clone)]
pub(crate) struct TlsConnector {
    tcp: GuardedConnector,
    config: Arc<ClientConfig>,
    /// `server_name`; `None`: the URI's host.
    name: Option<ServerName<'static>>,
    handshake_timeout: Duration,
}

impl TlsConnector {
    pub(crate) fn new(
        tcp: GuardedConnector,
        config: ClientConfig,
        name: Option<ServerName<'static>>,
        handshake_timeout: Duration,
    ) -> Self {
        Self {
            tcp,
            config: Arc::new(config),
            name,
            handshake_timeout,
        }
    }
}

impl Service<Uri> for TlsConnector {
    type Response = MaybeHttpsStream<TokioIo<TcpStream>>;
    type Error = BoxError;
    type Future = BoxFuture<Self::Response>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), BoxError>> {
        self.tcp.poll_ready(cx)
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        if uri.scheme() != Some(&Scheme::HTTPS) {
            let err = io::Error::other(format!("not an https URI: {uri}"));
            return Box::pin(std::future::ready(Err(err.into())));
        }
        let name = match (&self.name, uri.host()) {
            (Some(name), _) => name.clone(),
            (None, Some(host)) => match server_name(host) {
                Ok(name) => name,
                Err(err) => return Box::pin(std::future::ready(Err(err.into()))),
            },
            (None, None) => {
                let err = io::Error::other(format!("no host in {uri}"));
                return Box::pin(std::future::ready(Err(err.into())));
            }
        };
        let tls = tokio_rustls::TlsConnector::from(self.config.clone());
        let limit = self.handshake_timeout;
        let connecting = self.tcp.call(uri);
        Box::pin(async move {
            let tcp = connecting.await?;
            let stream = tokio::time::timeout(limit, tls.connect(name, TokioIo::new(tcp)))
                .await
                .map_err(|_| HandshakeTimeout(limit))??;
            Ok(MaybeHttpsStream::Https(TokioIo::new(stream)))
        })
    }
}

/// What is wrong with the origin's certificate, for the log.
pub(crate) fn certificate_detail(err: &CertificateError, name: &str) -> String {
    let what = match err {
        CertificateError::Expired | CertificateError::ExpiredContext { .. } => {
            "it has expired".to_owned()
        }
        CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. } => {
            "it is not valid yet (check the clocks)".to_owned()
        }
        CertificateError::NotValidForName => format!("it is not valid for {name}"),
        CertificateError::NotValidForNameContext { presented, .. } => {
            format!("it is not valid for {name} (it names {})", names(presented))
        }
        CertificateError::UnknownIssuer => {
            "its issuer is not a known CA (self-signed, or the chain is incomplete?)".to_owned()
        }
        CertificateError::Revoked => "it is revoked".to_owned(),
        CertificateError::BadSignature
        | CertificateError::UnsupportedSignatureAlgorithmContext { .. }
        | CertificateError::UnsupportedSignatureAlgorithmForPublicKeyContext { .. } => {
            format!("its signature cannot be verified ({err})")
        }
        CertificateError::InvalidPurpose | CertificateError::InvalidPurposeContext { .. } => {
            "it is not for TLS servers".to_owned()
        }
        other => other.to_string(),
    };
    format!("origin certificate invalid for {name}: {what}")
}

/// The first few names a certificate presents, without webpki's
/// `DnsName("…")` / `IpAddress(…)` wrapping.
fn names(presented: &[String]) -> String {
    const SHOWN: usize = 5;
    if presented.is_empty() {
        return "no name".to_owned();
    }
    let mut list: Vec<&str> = presented
        .iter()
        .take(SHOWN)
        .map(|name| {
            name.strip_prefix("DnsName(\"")
                .and_then(|n| n.strip_suffix("\")"))
                .or_else(|| {
                    name.strip_prefix("IpAddress(")
                        .and_then(|n| n.strip_suffix(')'))
                })
                .unwrap_or(name)
        })
        .collect();
    if presented.len() > SHOWN {
        list.push("…");
    }
    list.join(", ")
}

/// `verify = none`: any certificate, but the handshake must be signed by
/// its key. Never part of the `public` client.
#[derive(Debug)]
struct AnyCertificate(Arc<CryptoProvider>);

impl ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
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
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn certificate_details() {
        let name = "origin.example.com";
        let detail = |err: CertificateError| certificate_detail(&err, name);
        assert!(detail(CertificateError::Expired).contains("expired"));
        assert!(
            detail(CertificateError::ExpiredContext {
                time: UnixTime::since_unix_epoch(std::time::Duration::from_secs(2)),
                not_after: UnixTime::since_unix_epoch(std::time::Duration::from_secs(1)),
            })
            .contains("expired")
        );
        assert!(detail(CertificateError::NotValidYet).contains("not valid yet"));
        let wrong = detail(CertificateError::NotValidForNameContext {
            expected: ServerName::try_from(name).unwrap().to_owned(),
            presented: vec![
                "DnsName(\"other.example.com\")".into(),
                "IpAddress(192.0.2.1)".into(),
                "DirectoryName".into(),
            ],
        });
        assert!(
            wrong.contains("not valid for origin.example.com"),
            "{wrong}"
        );
        assert!(
            wrong.ends_with("(it names other.example.com, 192.0.2.1, DirectoryName)"),
            "{wrong}"
        );
        let many = vec!["DnsName(\"a.test\")".to_owned(); 7];
        assert_eq!(names(&many), "a.test, a.test, a.test, a.test, a.test, …");
        assert_eq!(names(&[]), "no name");
        assert!(detail(CertificateError::NotValidForName).contains("not valid for origin."));
        assert!(detail(CertificateError::UnknownIssuer).contains("self-signed"));
        assert!(detail(CertificateError::BadSignature).contains("signature"));
    }

    #[test]
    fn server_names() {
        assert_eq!(
            server_name("origin.example.com").unwrap(),
            ServerName::try_from("origin.example.com").unwrap()
        );
        assert_eq!(
            server_name("[2001:db8::1]").unwrap(),
            ServerName::try_from("2001:db8::1").unwrap()
        );
        assert!(matches!(
            server_name("192.0.2.1"),
            Ok(ServerName::IpAddress(_))
        ));
        assert!(server_name("bad name").is_err());
    }
}
