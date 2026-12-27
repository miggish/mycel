//! Certificates of the tunnel: the two CAs, the edge's server certificate and
//! the agents' client certificates.
//!
//! An agent's certificate names its tunnel in a URI subject alternative name,
//! `urn:mycel:tunnel:<uuid>`. The edge takes the tunnel from there, never from
//! what the agent sends.

use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, DistinguishedName,
    DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, PublicKeyData,
    SanType, SerialNumber,
};
use rustls::pki_types::{
    CertificateDer, CertificateSigningRequestDer, PrivateKeyDer, pem::PemObject,
};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;
use x509_parser::extensions::GeneralName;

/// Prefix of the URI SAN that carries the tunnel ID.
pub const TUNNEL_URI_PREFIX: &str = "urn:mycel:tunnel:";
/// Prefix of the URI SAN that carries an edge node's ID (its client
/// certificate for the Mycel API).
pub const EDGE_URI_PREFIX: &str = "urn:mycel:edge:";
/// The URI SAN of the relay client certificate an API node's own edge
/// (`role = "all"`, no node certificate) makes itself from the edge CA. Not
/// an edge ID: such a certificate never passes as an edge at the API.
pub const LOCAL_RELAY_URI: &str = "urn:mycel:relay:local";

/// Lifetime of a CA certificate.
pub const CA_DAYS: i64 = 3650;
/// Lifetime of an edge server certificate (never past its CA's).
pub const SERVER_DAYS: i64 = 825;
/// An edge renews its server certificate when less than this is left:
/// about 90 days after it was issued, so the renewal runs regularly while
/// an edge cut off from the API keeps serving tunnels for years.
pub const SERVER_RENEW_DAYS: i64 = 735;
/// Lifetime of an agent client certificate.
pub const CLIENT_DAYS: i64 = 90;
/// An agent renews its client certificate over its connection when less
/// than this is left.
pub const CLIENT_RENEW_DAYS: i64 = 30;
/// Lifetime of an edge node's client certificate (renewed over the API).
pub const EDGE_CLIENT_DAYS: i64 = 90;

#[derive(Debug, thiserror::Error)]
pub enum PkiError {
    #[error(transparent)]
    Rcgen(#[from] rcgen::Error),
    #[error("no certificate in the PEM data")]
    NoCertificate,
    #[error("cannot read PEM: {0}")]
    Pem(String),
}

/// A certificate authority with its key.
pub struct Ca {
    cert_pem: String,
    cert_der: CertificateDer<'static>,
    issuer: Issuer<'static, KeyPair>,
}

impl std::fmt::Debug for Ca {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ca").field("issuer", &self.issuer).finish()
    }
}

impl Ca {
    /// A new self-signed CA with a fresh ECDSA P-256 key.
    pub fn generate(common_name: &str) -> Result<Self, PkiError> {
        let mut params = CertificateParams::default();
        params.distinguished_name = name(common_name);
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        set_validity(&mut params, CA_DAYS);
        let key = KeyPair::generate()?;
        let cert = params.self_signed(&key)?;
        Ok(Self {
            cert_pem: cert.pem(),
            cert_der: cert.der().clone(),
            issuer: Issuer::new(params, key),
        })
    }

    /// Loads a CA written by [`Ca::cert_pem`] and [`Ca::key_pem`].
    pub fn from_pem(cert_pem: &str, key_pem: &str) -> Result<Self, PkiError> {
        let key = KeyPair::from_pem(key_pem)?;
        let issuer = Issuer::from_ca_cert_pem(cert_pem, key)?;
        let cert_der = certs_from_pem(cert_pem)?.remove(0);
        Ok(Self {
            cert_pem: cert_pem.to_owned(),
            cert_der,
            issuer,
        })
    }

    pub fn cert_pem(&self) -> &str {
        &self.cert_pem
    }

    pub fn cert_der(&self) -> &CertificateDer<'static> {
        &self.cert_der
    }

    pub fn key_pem(&self) -> String {
        self.issuer.key().serialize_pem()
    }

    /// A server certificate and its new key for the given DNS names, as PEM.
    pub fn issue_server(&self, names: &[String]) -> Result<(String, String), PkiError> {
        self.issue_server_for_days(names, SERVER_DAYS)
    }

    /// [`Ca::issue_server`] valid for `days` instead of [`SERVER_DAYS`]
    /// (tests and tools).
    pub fn issue_server_for_days(
        &self,
        names: &[String],
        days: i64,
    ) -> Result<(String, String), PkiError> {
        let params = self.server_params(names, days)?;
        let key = KeyPair::generate()?;
        let cert = params.signed_by(&key, &self.issuer)?;
        Ok((cert.pem(), key.serialize_pem()))
    }

    /// A server certificate for the given DNS names on the key of a CSR
    /// (a remote edge keeps its key), as PEM. Only the CSR's public key is
    /// used.
    pub fn issue_server_for_csr(
        &self,
        csr_der: &[u8],
        names: &[String],
    ) -> Result<String, PkiError> {
        self.issue_server_for_csr_days(csr_der, names, SERVER_DAYS)
    }

    /// [`Ca::issue_server_for_csr`] valid for `days` instead of
    /// [`SERVER_DAYS`] (tests and tools).
    pub fn issue_server_for_csr_days(
        &self,
        csr_der: &[u8],
        names: &[String],
        days: i64,
    ) -> Result<String, PkiError> {
        let csr = parse_csr(csr_der)?;
        let params = self.server_params(names, days)?;
        Ok(params.signed_by(&csr.public_key, &self.issuer)?.pem())
    }

    /// A server certificate for `names` (the first is the common name),
    /// valid for `days` but never past this CA's own expiry.
    fn server_params(&self, names: &[String], days: i64) -> Result<CertificateParams, PkiError> {
        let mut params = CertificateParams::new(names.to_vec())?;
        params.distinguished_name = name(names.first().map_or("mycel edge", String::as_str));
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        set_validity(&mut params, days);
        if let Some(ca_end) =
            not_after(&self.cert_der).and_then(|at| OffsetDateTime::from_unix_timestamp(at).ok())
        {
            params.not_after = params.not_after.min(ca_end);
        }
        Ok(params)
    }

    /// A client certificate for edge node `edge_id`, for the Mycel API
    /// (mTLS). Only the CSR's public key is used.
    pub fn issue_edge_client(&self, csr_der: &[u8], edge_id: Uuid) -> Result<String, PkiError> {
        let csr = parse_csr(csr_der)?;
        let params = client_params(
            &format!("mycel edge {edge_id}"),
            edge_uri(edge_id),
            EDGE_CLIENT_DAYS,
        )?;
        Ok(params.signed_by(&csr.public_key, &self.issuer)?.pem())
    }

    /// A client certificate for relay connections of the API node's own
    /// edge ([`LOCAL_RELAY_URI`]), valid for [`EDGE_CLIENT_DAYS`]. Only the
    /// CSR's public key is used.
    pub fn issue_local_relay_client(&self, csr_der: &[u8]) -> Result<String, PkiError> {
        let csr = parse_csr(csr_der)?;
        let params = client_params(
            "mycel relay (local edge)",
            LOCAL_RELAY_URI.to_owned(),
            EDGE_CLIENT_DAYS,
        )?;
        Ok(params.signed_by(&csr.public_key, &self.issuer)?.pem())
    }

    /// A client certificate for an agent of `tunnel_id`. Only the public key
    /// of the CSR is used (after checking its signature); names and extensions
    /// in it are ignored.
    pub fn issue_tunnel_client(
        &self,
        csr_der: &[u8],
        tunnel_id: Uuid,
    ) -> Result<CertificateDer<'static>, PkiError> {
        self.issue_tunnel_client_for_days(csr_der, tunnel_id, CLIENT_DAYS)
    }

    /// [`Ca::issue_tunnel_client`] valid for `days` instead of
    /// [`CLIENT_DAYS`] (tests and tools; a negative number gives an expired
    /// certificate).
    pub fn issue_tunnel_client_for_days(
        &self,
        csr_der: &[u8],
        tunnel_id: Uuid,
        days: i64,
    ) -> Result<CertificateDer<'static>, PkiError> {
        let csr = parse_csr(csr_der)?;
        let params = client_params(
            &format!("mycel tunnel {tunnel_id}"),
            tunnel_uri(tunnel_id),
            days,
        )?;
        let cert = params.signed_by(&csr.public_key, &self.issuer)?;
        Ok(cert.der().clone())
    }
}

/// A client certificate named `common_name`, its identity the URI SAN
/// `uri`, valid for `days`.
fn client_params(common_name: &str, uri: String, days: i64) -> Result<CertificateParams, PkiError> {
    let mut params = CertificateParams::default();
    params.distinguished_name = name(common_name);
    params.subject_alt_names = vec![SanType::URI(uri.try_into()?)];
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    params.use_authority_key_identifier_extension = true;
    set_validity(&mut params, days);
    Ok(params)
}

fn parse_csr(csr_der: &[u8]) -> Result<CertificateSigningRequestParams, PkiError> {
    Ok(CertificateSigningRequestParams::from_der(
        &CertificateSigningRequestDer::from(csr_der),
    )?)
}

/// A new key for an agent and a CSR for it: (key PEM, CSR DER).
pub fn new_agent_key() -> Result<(String, Vec<u8>), PkiError> {
    new_key("hypha")
}

/// A new ECDSA P-256 key and a CSR for it, with `common_name` (the signer
/// ignores it): (key PEM, CSR DER).
pub fn new_key(common_name: &str) -> Result<(String, Vec<u8>), PkiError> {
    let key = KeyPair::generate()?;
    let mut params = CertificateParams::default();
    params.distinguished_name = name(common_name);
    let csr = params.serialize_request(&key)?;
    Ok((key.serialize_pem(), csr.der().to_vec()))
}

/// A CSR on an existing key, with `common_name` (the signer ignores it):
/// DER. How an agent renews its certificate and keeps its key.
pub fn csr_for_key(key: &PrivateKeyDer<'_>, common_name: &str) -> Result<Vec<u8>, PkiError> {
    let key = KeyPair::try_from(key)?;
    let mut params = CertificateParams::default();
    params.distinguished_name = name(common_name);
    Ok(params.serialize_request(&key)?.der().to_vec())
}

/// Whether a CSR (its signature checked) is on the key of `cert`.
pub fn csr_matches_cert(csr_der: &[u8], cert: &CertificateDer<'_>) -> Result<bool, PkiError> {
    let csr = parse_csr(csr_der)?;
    Ok(public_key(cert).is_some_and(|key| key == csr.public_key.der_bytes()))
}

/// Whether `key` is the private key of `cert`.
pub fn key_matches_cert(key: &PrivateKeyDer<'_>, cert: &CertificateDer<'_>) -> bool {
    KeyPair::try_from(key)
        .is_ok_and(|key| public_key(cert).is_some_and(|cert_key| cert_key == key.der_bytes()))
}

/// Whether two certificates are on the same key.
pub fn same_key(a: &CertificateDer<'_>, b: &CertificateDer<'_>) -> bool {
    matches!((public_key(a), public_key(b)), (Some(a), Some(b)) if a == b)
}

/// The subject public key of a certificate: the bits of its
/// `subjectPublicKey`, as rcgen gives a CSR's key.
fn public_key(cert: &CertificateDer<'_>) -> Option<Vec<u8>> {
    let (_, x509) = x509_parser::parse_x509_certificate(cert).ok()?;
    Some(x509.public_key().subject_public_key.data.to_vec())
}

/// `urn:mycel:tunnel:<id>`
pub fn tunnel_uri(tunnel_id: Uuid) -> String {
    format!("{TUNNEL_URI_PREFIX}{tunnel_id}")
}

/// `urn:mycel:edge:<id>`
pub fn edge_uri(edge_id: Uuid) -> String {
    format!("{EDGE_URI_PREFIX}{edge_id}")
}

/// The tunnel ID in an agent certificate's URI SAN.
pub fn tunnel_id(cert: &CertificateDer<'_>) -> Option<Uuid> {
    uri_id(cert, TUNNEL_URI_PREFIX)
}

/// The edge ID in an edge node's client certificate.
pub fn edge_id(cert: &CertificateDer<'_>) -> Option<Uuid> {
    uri_id(cert, EDGE_URI_PREFIX)
}

fn uri_id(cert: &CertificateDer<'_>, prefix: &str) -> Option<Uuid> {
    let (_, x509) = x509_parser::parse_x509_certificate(cert).ok()?;
    let san = x509.subject_alternative_name().ok()??;
    san.value.general_names.iter().find_map(|name| match name {
        GeneralName::URI(uri) => uri.strip_prefix(prefix)?.parse().ok(),
        _ => None,
    })
}

/// The DNS names in a certificate's subject alternative names, in order.
pub fn dns_names(cert: &CertificateDer<'_>) -> Vec<String> {
    let Ok((_, x509)) = x509_parser::parse_x509_certificate(cert) else {
        return Vec::new();
    };
    let Ok(Some(san)) = x509.subject_alternative_name() else {
        return Vec::new();
    };
    san.value
        .general_names
        .iter()
        .filter_map(|name| match name {
            GeneralName::DNSName(dns) => Some((*dns).to_owned()),
            _ => None,
        })
        .collect()
}

/// Unix seconds when a certificate expires.
pub fn not_after(cert: &CertificateDer<'_>) -> Option<i64> {
    let (_, x509) = x509_parser::parse_x509_certificate(cert).ok()?;
    Some(x509.validity().not_after.timestamp())
}

/// A DER CSR as PEM.
pub fn csr_to_pem(csr_der: &[u8]) -> String {
    pem::encode(&pem::Pem::new("CERTIFICATE REQUEST", csr_der.to_vec()))
}

/// The DER of a PEM CSR.
pub fn csr_from_pem(text: &str) -> Result<Vec<u8>, PkiError> {
    let parsed = pem::parse(text).map_err(|err| PkiError::Pem(err.to_string()))?;
    if parsed.tag() != "CERTIFICATE REQUEST" {
        return Err(PkiError::Pem(format!(
            "expected a CERTIFICATE REQUEST, got {}",
            parsed.tag()
        )));
    }
    Ok(parsed.into_contents())
}

/// All certificates in PEM data, in order.
pub fn certs_from_pem(pem: &str) -> Result<Vec<CertificateDer<'static>>, PkiError> {
    let certs = CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| PkiError::Pem(err.to_string()))?;
    if certs.is_empty() {
        return Err(PkiError::NoCertificate);
    }
    Ok(certs)
}

/// The first private key in PEM data.
pub fn key_from_pem(pem: &str) -> Result<PrivateKeyDer<'static>, PkiError> {
    PrivateKeyDer::from_pem_slice(pem.as_bytes()).map_err(|err| PkiError::Pem(err.to_string()))
}

/// A DER certificate as PEM (LF line ends, as rcgen writes them).
pub fn cert_to_pem(cert: &CertificateDer<'_>) -> String {
    pem::encode_config(
        &pem::Pem::new("CERTIFICATE", cert.to_vec()),
        pem::EncodeConfig::new().set_line_ending(pem::LineEnding::LF),
    )
}

fn name(common_name: &str) -> DistinguishedName {
    let mut name = DistinguishedName::new();
    name.push(DnType::CommonName, common_name);
    name
}

/// Valid from an hour ago (clock skew) for `days`, with a random serial.
/// A negative `days` gives a certificate that expired that many days ago,
/// valid for one day before.
fn set_validity(params: &mut CertificateParams, days: i64) {
    let now = OffsetDateTime::now_utc();
    params.not_after = now + Duration::days(days);
    params.not_before = (now - Duration::hours(1)).min(params.not_after - Duration::days(1));
    let mut serial = *Uuid::new_v4().as_bytes();
    // Positive and without a leading zero byte.
    serial[0] = (serial[0] & 0x7f) | 0x40;
    params.serial_number = Some(SerialNumber::from_slice(&serial));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ca_survives_pem_roundtrip_and_issues_client_certs() {
        let ca = Ca::generate("test tunnel CA").unwrap();
        let ca = Ca::from_pem(ca.cert_pem(), &ca.key_pem()).unwrap();

        let (_key, csr) = new_agent_key().unwrap();
        let id = Uuid::new_v4();
        let cert = ca.issue_tunnel_client(&csr, id).unwrap();
        assert_eq!(tunnel_id(&cert), Some(id));

        let pem = cert_to_pem(&cert);
        assert_eq!(certs_from_pem(&pem).unwrap(), vec![cert]);
    }

    #[test]
    fn renewal_csr_keeps_the_key() {
        let ca = Ca::generate("test tunnel CA").unwrap();
        let id = Uuid::new_v4();
        let (key_pem, csr) = new_agent_key().unwrap();
        let cert = ca.issue_tunnel_client_for_days(&csr, id, 3).unwrap();
        let left = not_after(&cert).unwrap() - OffsetDateTime::now_utc().unix_timestamp();
        assert!((2 * 86_400..=3 * 86_400).contains(&left), "{left}");

        let key = key_from_pem(&key_pem).unwrap();
        let renewal = csr_for_key(&key, "hypha").unwrap();
        assert!(csr_matches_cert(&renewal, &cert).unwrap());
        let renewed = ca.issue_tunnel_client(&renewal, id).unwrap();
        assert!(same_key(&cert, &renewed));
        assert!(not_after(&renewed) > not_after(&cert));

        assert!(key_matches_cert(&key, &renewed));
        let (other_key, other) = new_agent_key().unwrap();
        assert!(!key_matches_cert(&key_from_pem(&other_key).unwrap(), &cert));
        assert!(!csr_matches_cert(&other, &cert).unwrap());
        let foreign = ca.issue_tunnel_client(&other, id).unwrap();
        assert!(!same_key(&cert, &foreign));
        assert!(csr_matches_cert(b"junk", &cert).is_err());
    }

    #[test]
    fn rejects_a_tampered_csr() {
        let ca = Ca::generate("test tunnel CA").unwrap();
        let (_key, mut csr) = new_agent_key().unwrap();
        let last = csr.len() - 1;
        csr[last] ^= 0x01;
        assert!(ca.issue_tunnel_client(&csr, Uuid::new_v4()).is_err());
    }

    #[test]
    fn edge_client_and_server_from_csr() {
        let ca = Ca::generate("test edge CA").unwrap();
        let id = Uuid::new_v4();
        let (_key, csr) = new_key("edge").unwrap();
        let csr = csr_from_pem(&csr_to_pem(&csr)).unwrap();
        let cert = certs_from_pem(&ca.issue_edge_client(&csr, id).unwrap())
            .unwrap()
            .remove(0);
        assert_eq!(edge_id(&cert), Some(id));
        assert_eq!(tunnel_id(&cert), None);
        assert!(not_after(&cert).unwrap() > OffsetDateTime::now_utc().unix_timestamp());
        let server = ca
            .issue_server_for_csr(&csr, &["edge.test".into()])
            .unwrap();
        let server = certs_from_pem(&server).unwrap().remove(0);
        assert_eq!(edge_id(&server), None);

        let local = certs_from_pem(&ca.issue_local_relay_client(&csr).unwrap())
            .unwrap()
            .remove(0);
        assert_eq!(edge_id(&local), None, "never an edge at the API");
        assert_eq!(tunnel_id(&local), None);
    }

    /// A renewal of a server certificate: a CSR on its key, the names read
    /// from it; never past the CA's expiry.
    #[test]
    fn server_cert_renewal_keeps_key_and_names() {
        let ca = Ca::generate("test edge CA").unwrap();
        let names = vec!["pop-a.edge.test".to_owned(), "edge.test".to_owned()];
        let (cert, key) = ca.issue_server_for_days(&names, 10).unwrap();
        let cert = certs_from_pem(&cert).unwrap().remove(0);
        assert_eq!(dns_names(&cert), names);
        let key = key_from_pem(&key).unwrap();
        let csr = csr_for_key(&key, "mycel edge server").unwrap();
        let renewed = ca.issue_server_for_csr(&csr, &dns_names(&cert)).unwrap();
        let renewed = certs_from_pem(&renewed).unwrap().remove(0);
        assert!(same_key(&cert, &renewed));
        assert_eq!(dns_names(&renewed), names);
        let left = not_after(&renewed).unwrap() - OffsetDateTime::now_utc().unix_timestamp();
        assert!(left > SERVER_RENEW_DAYS * 86_400, "not due again at once");

        let ca_end = not_after(ca.cert_der()).unwrap();
        let long = ca.issue_server_for_days(&names, CA_DAYS + 100).unwrap().0;
        let long = certs_from_pem(&long).unwrap().remove(0);
        assert_eq!(not_after(&long), Some(ca_end), "clamped to the CA");
        assert!(dns_names(&CertificateDer::from(vec![1, 2, 3])).is_empty());
    }

    #[test]
    fn server_cert_has_no_tunnel_id() {
        let ca = Ca::generate("test edge CA").unwrap();
        let (cert, key) = ca.issue_server(&["edge.test".into()]).unwrap();
        let cert = certs_from_pem(&cert).unwrap().remove(0);
        assert_eq!(tunnel_id(&cert), None);
        key_from_pem(&key).unwrap();
    }
}
