//! Certificates for visitors end to end, against Pebble (Let's Encrypt's
//! test CA): the issuer orders over HTTP-01, the edge answers the challenge,
//! and the HTTPS listener then presents the new certificate. A wildcard
//! certificate goes over DNS-01 through a CNAME into the challenge zone, and
//! so does a zone certificate (the zone and `*.<zone>`), which then serves
//! the zone owner's sites instead of certificates of their own.
//!
//! Needs a running Pebble; `just test-acme` starts one. Skipped without
//! `MYCEL_TEST_PEBBLE` (directory URL) and `MYCEL_TEST_PEBBLE_CA` (PEM of
//! the CA behind Pebble's own HTTPS). Pebble validates on port 5002, so the
//! edge listens there; the self-check goes straight to the edge. The
//! DNS-01 tests also need `MYCEL_TEST_CHALLTESTSRV` (challtestsrv's
//! management address; its DNS server, which Pebble asks, on port 8053);
//! they keep off port 5002 (no HTTP-01), as tests run at the same time.

mod support;

use std::{
    path::Path,
    sync::{Arc, Mutex},
};

use mycel::{
    Config, Edge,
    acme::{Issuer, dns01},
    dns::tsig::{Algorithm, Key},
    store::{
        DEFAULT_OWNER, Retry, SiteSpec, Store,
        ZoneCertsSwitch::{Issuer as Noted, Local},
        ZoneSpec, now,
    },
};
use rustls::{
    DigitallySignedStruct, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::CryptoProvider,
    pki_types::{CertificateDer, ServerName, UnixTime, pem::PemObject},
};
use support::dns_server::{TestDns, post};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// challtestsrv resolves every name to 127.0.0.1.
const NAME: &str = "site.mycel.test";

fn config(state_dir: &Path, directory: &str, ca: &str) -> Config {
    toml::from_str(&format!(
        r#"
        pop = "test"
        state_dir = "{}"
        tunnel_listen = "127.0.0.1:0"
        http_listen = "127.0.0.1:5002"
        https_listen = "127.0.0.1:0"
        [acme]
        directory = "{directory}"
        directory_ca = "{ca}"
        "#,
        state_dir.display()
    ))
    .unwrap()
}

#[tokio::test]
async fn issues_and_serves_a_certificate() {
    let (Ok(directory), Ok(ca)) = (
        std::env::var("MYCEL_TEST_PEBBLE"),
        std::env::var("MYCEL_TEST_PEBBLE_CA"),
    ) else {
        eprintln!("skipped: MYCEL_TEST_PEBBLE / MYCEL_TEST_PEBBLE_CA not set (just test-acme)");
        return;
    };
    let dir = std::env::temp_dir().join(format!("mycel-acme-{}", uuid::Uuid::new_v4()));
    let config = config(&dir, &directory, &ca);
    let store = Store::open_sqlite(&dir.join("mycel.db")).await.unwrap();
    store
        .create_site(
            DEFAULT_OWNER,
            SiteSpec {
                name: "s".into(),
                hostnames: vec![NAME.into()],
                // Nothing listens there: the request below gets a 502 page.
                origin: Some("http://127.0.0.1:9".parse().unwrap()),
                origin_tls: Default::default(),
                owner_hints: None,
                cache: true,
                cache_rules: Vec::new(),
                https_redirect: false,
                canonical_hostname: None,
                header_rules: Vec::new(),
                fallback_origins: Vec::new(),
                rules: Vec::new(),
                http3: true,
                hsts: None,
                redirects: Vec::new(),
                rewrites: Vec::new(),
            },
        )
        .await
        .unwrap();
    let edge = Edge::start(&config, store.clone()).await.unwrap();

    let mut issuer = Issuer::new(store.clone(), config.acme.as_ref().unwrap())
        .unwrap()
        .with_probe_addr(edge.http_addr);
    issuer.pass().await.unwrap();

    let status = store
        .cert_status(DEFAULT_OWNER, Local(false))
        .await
        .unwrap()
        .remove(0);
    assert_eq!(status.last_error, None, "{status:?}");
    assert_eq!(status.covered, [NAME]);
    assert!(status.not_after.unwrap() > now() + 86_400);
    let row = store
        .site_certs()
        .await
        .unwrap()
        .remove(&status.site_id)
        .unwrap();
    let leaf = CertificateDer::pem_slice_iter(row.cert_pem.as_ref().unwrap().as_bytes())
        .next()
        .unwrap()
        .unwrap();

    // Nothing is due any more: a second pass orders nothing.
    issuer.pass().await.unwrap();
    let again = store
        .site_certs()
        .await
        .unwrap()
        .remove(&status.site_id)
        .unwrap();
    assert_eq!(again.cert_pem, row.cert_pem);

    // The HTTPS listener presents it for the name and serves the site.
    edge.reload().await.unwrap();
    let seen = Arc::new(Mutex::new(None));
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(Capture(seen.clone())))
    .with_no_client_auth();
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tcp = tokio::net::TcpStream::connect(edge.https_addr)
        .await
        .unwrap();
    let mut stream = tokio_rustls::TlsConnector::from(Arc::new(tls))
        .connect(ServerName::try_from(NAME).unwrap(), tcp)
        .await
        .unwrap();
    assert_eq!(seen.lock().unwrap().as_deref(), Some(leaf.as_ref()));
    stream
        .write_all(
            format!("GET / HTTP/1.1\r\nHost: {NAME}\r\nConnection: close\r\n\r\n").as_bytes(),
        )
        .await
        .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).await.unwrap();
    assert!(response.starts_with("HTTP/1.1 502"), "{response}");
    assert!(response.to_ascii_lowercase().contains("x-mycel-pop: test"));

    // A name without a certificate fails the handshake.
    let tcp = tokio::net::TcpStream::connect(edge.https_addr)
        .await
        .unwrap();
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(Capture(Arc::default())))
    .with_no_client_auth();
    assert!(
        tokio_rustls::TlsConnector::from(Arc::new(tls))
            .connect(ServerName::try_from("other.test").unwrap(), tcp)
            .await
            .is_err()
    );

    edge.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// Accepts any certificate and remembers the leaf (the test compares it
/// with the stored one).
#[derive(Debug)]
struct Capture(Arc<Mutex<Option<Vec<u8>>>>);

impl ServerCertVerifier for Capture {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        *self.0.lock().unwrap() = Some(end_entity.to_vec());
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &algorithms())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &algorithms())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        algorithms().supported_schemes()
    }
}

fn algorithms() -> rustls::crypto::WebPkiSupportedAlgorithms {
    let provider: CryptoProvider = rustls::crypto::ring::default_provider();
    provider.signature_verification_algorithms
}

#[tokio::test]
async fn issues_a_wildcard_certificate_over_dns01() {
    let (Ok(directory), Ok(ca), Ok(management)) = (
        std::env::var("MYCEL_TEST_PEBBLE"),
        std::env::var("MYCEL_TEST_PEBBLE_CA"),
        std::env::var("MYCEL_TEST_CHALLTESTSRV"),
    ) else {
        eprintln!(
            "skipped: MYCEL_TEST_PEBBLE / MYCEL_TEST_PEBBLE_CA / MYCEL_TEST_CHALLTESTSRV not set \
             (just test-acme)"
        );
        return;
    };
    use std::os::unix::fs::PermissionsExt;
    const ZONE: &str = "acme.example.net";
    let secret = b"wildcard-test-secret-0123456789";
    // The challenge zone's server; challtestsrv (which Pebble asks) gets a
    // copy of its TXT records.
    let server = TestDns::start(
        ZONE,
        Key::new("mycel-acme", Algorithm::HmacSha256, secret),
        Some(management.clone()),
    )
    .await;
    let dir = std::env::temp_dir().join(format!("mycel-acme-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let secret_file = dir.join("tsig.key");
    std::fs::write(
        &secret_file,
        "d2lsZGNhcmQtdGVzdC1zZWNyZXQtMDEyMzQ1Njc4OQ==\n",
    )
    .unwrap();
    std::fs::set_permissions(&secret_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let config: Config = toml::from_str(&format!(
        r#"
        pop = "test"
        state_dir = "{dir}"
        tunnel_listen = "127.0.0.1:0"
        http_listen = "127.0.0.1:0"
        https_listen = "127.0.0.1:0"
        [acme]
        directory = "{directory}"
        directory_ca = "{ca}"
        [acme.dns01]
        server = "{server}"
        zone = "{ZONE}"
        tsig_key = "mycel-acme"
        tsig_secret_file = "{dir}/tsig.key"
        resolver = "127.0.0.1:8053"
        nameservers = ["127.0.0.1:8053"]
        "#,
        dir = dir.display(),
        server = server.addr,
    ))
    .unwrap();
    config.check().unwrap();

    let store = Store::open_sqlite(&dir.join("mycel.db")).await.unwrap();
    store
        .create_site(
            DEFAULT_OWNER,
            SiteSpec {
                name: "w".into(),
                hostnames: vec!["example.test".into(), "*.example.test".into()],
                origin: Some("http://127.0.0.1:9".parse().unwrap()),
                origin_tls: Default::default(),
                owner_hints: None,
                cache: true,
                cache_rules: Vec::new(),
                https_redirect: false,
                canonical_hostname: None,
                header_rules: Vec::new(),
                fallback_origins: Vec::new(),
                rules: Vec::new(),
                http3: true,
                hsts: None,
                redirects: Vec::new(),
                rewrites: Vec::new(),
            },
        )
        .await
        .unwrap();
    let edge = Edge::start(&config, store.clone()).await.unwrap();
    // The apex would fall back to HTTP-01 without the CNAME; here it does
    // not answer the probe (Pebble checks HTTP-01 on :5002, the other
    // test's edge).
    let mut issuer = Issuer::new(store.clone(), config.acme.as_ref().unwrap())
        .unwrap()
        .with_probe_addr("127.0.0.1:9".parse().unwrap());

    // Without the CNAME: nothing ordered, the status names the CNAME to create.
    let record = format!("{}.{ZONE}", dns01::label("example.test"));
    issuer.pass().await.unwrap();
    let status = store
        .cert_status(DEFAULT_OWNER, Local(false))
        .await
        .unwrap()
        .remove(0);
    let error = status.last_error.unwrap();
    assert!(
        error.contains(&format!("_acme-challenge.example.test CNAME {record}")),
        "{error}"
    );
    assert!(status.covered.is_empty());

    // The owner creates it (here in challtestsrv); the next pass orders
    // both names over DNS-01: two TXT values at one name.
    post(
        &management,
        "/set-cname",
        &format!(r#"{{"host":"_acme-challenge.example.test.","target":"{record}."}}"#),
    )
    .await;
    store
        .renew_cert_now(DEFAULT_OWNER, &mycel::store::Key::Name("w".into()))
        .await
        .unwrap();
    issuer.pass().await.unwrap();
    let status = store
        .cert_status(DEFAULT_OWNER, Local(false))
        .await
        .unwrap()
        .remove(0);
    assert_eq!(status.last_error, None, "{status:?}");
    assert_eq!(status.covered, ["example.test", "*.example.test"]);
    assert!(status.not_after.unwrap() > now() + 86_400);
    // Written, then removed again.
    assert!(server.state.updates.lock().unwrap().len() >= 2);
    assert!(server.txt(&record).is_empty());

    let row = store
        .site_certs()
        .await
        .unwrap()
        .remove(&status.site_id)
        .unwrap();
    let leaf = CertificateDer::pem_slice_iter(row.cert_pem.as_ref().unwrap().as_bytes())
        .next()
        .unwrap()
        .unwrap();
    let (_, parsed) = x509_parser::parse_x509_certificate(leaf.as_ref()).unwrap();
    // Pebble keeps no order among the names.
    let mut sans: Vec<String> = parsed
        .subject_alternative_name()
        .unwrap()
        .unwrap()
        .value
        .general_names
        .iter()
        .map(|n| n.to_string())
        .collect();
    sans.sort();
    assert_eq!(sans, ["DNSName(*.example.test)", "DNSName(example.test)"]);

    // Nothing is due any more.
    issuer.pass().await.unwrap();
    let again = store
        .site_certs()
        .await
        .unwrap()
        .remove(&status.site_id)
        .unwrap();
    assert_eq!(again.cert_pem, row.cert_pem);

    // The edge serves any one-label name under it, and the apex.
    edge.reload().await.unwrap();
    for name in ["foo.example.test", "example.test"] {
        let (mut stream, seen) = handshake(edge.https_addr, name).await.unwrap();
        assert_eq!(seen.as_deref(), Some(leaf.as_ref()), "{name}");
        stream
            .write_all(
                format!("GET / HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n").as_bytes(),
            )
            .await
            .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).await.unwrap();
        assert!(response.starts_with("HTTP/1.1 502"), "{response}");
        assert!(response.to_ascii_lowercase().contains("x-mycel-pop: test"));
    }
    // Two labels down is neither the site's nor the certificate's.
    assert!(
        handshake(edge.https_addr, "a.b.example.test")
            .await
            .is_err()
    );

    post(
        &management,
        "/clear-cname",
        r#"{"host":"_acme-challenge.example.test."}"#,
    )
    .await;
    edge.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn issues_a_zone_certificate_and_serves_the_zones_sites() {
    let (Ok(directory), Ok(ca), Ok(management)) = (
        std::env::var("MYCEL_TEST_PEBBLE"),
        std::env::var("MYCEL_TEST_PEBBLE_CA"),
        std::env::var("MYCEL_TEST_CHALLTESTSRV"),
    ) else {
        eprintln!(
            "skipped: MYCEL_TEST_PEBBLE / MYCEL_TEST_PEBBLE_CA / MYCEL_TEST_CHALLTESTSRV not set \
             (just test-acme)"
        );
        return;
    };
    use std::os::unix::fs::PermissionsExt;
    const ZONE: &str = "acme.example.net";
    const SITE_ZONE: &str = "zone.test";
    let secret = b"zone-cert-test-secret-0123456789";
    let server = TestDns::start(
        ZONE,
        Key::new("mycel-acme", Algorithm::HmacSha256, secret),
        Some(management.clone()),
    )
    .await;
    let dir = std::env::temp_dir().join(format!("mycel-acme-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let secret_file = dir.join("tsig.key");
    std::fs::write(
        &secret_file,
        "em9uZS1jZXJ0LXRlc3Qtc2VjcmV0LTAxMjM0NTY3ODk=\n",
    )
    .unwrap();
    std::fs::set_permissions(&secret_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let config: Config = toml::from_str(&format!(
        r#"
        pop = "test"
        state_dir = "{dir}"
        tunnel_listen = "127.0.0.1:0"
        http_listen = "127.0.0.1:0"
        https_listen = "127.0.0.1:0"
        [acme]
        directory = "{directory}"
        directory_ca = "{ca}"
        zone_certs = true
        [acme.dns01]
        server = "{server}"
        zone = "{ZONE}"
        tsig_key = "mycel-acme"
        tsig_secret_file = "{dir}/tsig.key"
        resolver = "127.0.0.1:8053"
        nameservers = ["127.0.0.1:8053"]
        "#,
        dir = dir.display(),
        server = server.addr,
    ))
    .unwrap();
    config.check().unwrap();

    // The zone (as the DNS operator reports it), a site of its owner, and
    // a site of another owner in it.
    let store = Store::open_sqlite(&dir.join("mycel.db")).await.unwrap();
    store
        .put_zone(
            SITE_ZONE,
            &ZoneSpec {
                owner: DEFAULT_OWNER.into(),
                enabled: None,
            },
        )
        .await
        .unwrap();
    let site = |name: &str, hostname: &str| SiteSpec {
        name: name.into(),
        hostnames: vec![hostname.into()],
        origin: Some("http://127.0.0.1:9".parse().unwrap()),
        origin_tls: Default::default(),
        owner_hints: None,
        cache: true,
        cache_rules: Vec::new(),
        https_redirect: false,
        canonical_hostname: None,
        header_rules: Vec::new(),
        fallback_origins: Vec::new(),
        rules: Vec::new(),
        http3: true,
        hsts: None,
        redirects: Vec::new(),
        rewrites: Vec::new(),
    };
    let mut own = site("app", "app.zone.test");
    own.hostnames.insert(0, SITE_ZONE.into());
    let own = store.create_site(DEFAULT_OWNER, own).await.unwrap();
    store
        .create_site("other", site("other", "other.zone.test"))
        .await
        .unwrap();
    let edge = Edge::start(&config, store.clone()).await.unwrap();
    // No HTTP-01 here: probes go nowhere.
    let mut issuer = Issuer::new(store.clone(), config.acme.as_ref().unwrap())
        .unwrap()
        .with_probe_addr("127.0.0.1:9".parse().unwrap());

    // An earlier attempt of the site's own left an error behind.
    store
        .cert_attempt_failed(
            own.id,
            "not pointing at this edge yet: zone.test, app.zone.test",
            Retry::Failed { at: 0 },
        )
        .await
        .unwrap();

    // The CNAME is in place: one pass orders `zone.test` and `*.zone.test`
    // over DNS-01 and installs the certificate as the zone's.
    let record = format!("{}.{ZONE}", dns01::label(SITE_ZONE));
    post(
        &management,
        "/set-cname",
        &format!(r#"{{"host":"_acme-challenge.{SITE_ZONE}.","target":"{record}."}}"#),
    )
    .await;
    issuer.pass().await.unwrap();
    let zone = store
        .get_owner_zone(DEFAULT_OWNER, SITE_ZONE)
        .await
        .unwrap();
    assert_eq!(zone.cert.last_error, None, "{zone:?}");
    assert_eq!(zone.cert.covered, [SITE_ZONE, "*.zone.test"]);
    assert!(zone.cert.live);
    assert!(zone.cert.not_after.unwrap() > now() + 86_400);
    // Written, then removed again.
    assert!(server.state.updates.lock().unwrap().len() >= 2);
    assert!(server.txt(&record).is_empty());
    let zone_id = store.zones().await.unwrap()[0].id;
    let cert_pem = store
        .zone_certs()
        .await
        .unwrap()
        .remove(&zone_id)
        .unwrap()
        .cert_pem
        .unwrap();
    let leaf = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .next()
        .unwrap()
        .unwrap();
    let (_, parsed) = x509_parser::parse_x509_certificate(leaf.as_ref()).unwrap();
    // Pebble keeps no order among the names.
    let mut sans: Vec<String> = parsed
        .subject_alternative_name()
        .unwrap()
        .unwrap()
        .value
        .general_names
        .iter()
        .map(|n| n.to_string())
        .collect();
    sans.sort();
    assert_eq!(sans, ["DNSName(*.zone.test)", "DNSName(zone.test)"]);

    // The owner's site ordered nothing of its own: the zone's serves it.
    let status = store
        .cert_status(DEFAULT_OWNER, Local(true))
        .await
        .unwrap()
        .remove(0);
    let served = |status: &mycel::store::CertStatus| -> Vec<(String, String, i64, bool, bool)> {
        status
            .zone_served
            .iter()
            .map(|z| {
                (
                    z.hostname.clone(),
                    z.zone.clone(),
                    z.not_after,
                    z.fallback,
                    z.retired,
                )
            })
            .collect()
    };
    let zone_expiry = zone.cert.not_after.unwrap();
    let entries = |fallback: bool, retired: bool| {
        [SITE_ZONE, "app.zone.test"].map(|name| {
            (
                name.into(),
                SITE_ZONE.into(),
                zone_expiry,
                fallback,
                retired,
            )
        })
    };
    assert_eq!(served(&status), entries(false, false), "{status:?}");
    // An API node without the issuer follows the switch the issuer noted.
    let noted = store.cert_status(DEFAULT_OWNER, Noted).await.unwrap();
    assert_eq!(served(&noted[0]), entries(false, false), "{noted:?}");
    // The issuer's switch off: nothing taken over, but the edges serve it
    // until the site has its own.
    let off = store
        .cert_status(DEFAULT_OWNER, Local(false))
        .await
        .unwrap();
    assert_eq!(served(&off[0]), entries(true, false), "{off:?}");
    assert_eq!(status.last_error, None, "{status:?}");
    assert!(status.covered.is_empty());
    // The zone took over every name: the old error is gone.
    assert_eq!((status.failures, status.next_attempt_at), (0, None));
    let row = store.site_certs().await.unwrap().remove(&own.id).unwrap();
    assert!(row.cert_pem.is_none());
    // The other owner's site is on its own (and not reachable here).
    let other = store
        .cert_status("other", Local(true))
        .await
        .unwrap()
        .remove(0);
    assert!(other.zone_served.is_empty(), "{other:?}");
    assert_eq!(
        other.last_error.as_deref(),
        Some("not pointing at this edge yet: other.zone.test")
    );

    // Nothing is due any more.
    issuer.pass().await.unwrap();
    let again = store.zone_certs().await.unwrap().remove(&zone_id).unwrap();
    assert_eq!(again.cert_pem.as_deref(), Some(cert_pem.as_str()));
    let row = store.site_certs().await.unwrap().remove(&own.id).unwrap();
    assert!(row.cert_pem.is_none() && row.last_error.is_none());

    // The edge serves the zone's certificate for the owner's site, at the
    // zone and one label under it.
    edge.reload().await.unwrap();
    for name in ["app.zone.test", SITE_ZONE] {
        let (mut stream, seen) = handshake(edge.https_addr, name).await.unwrap();
        assert_eq!(seen.as_deref(), Some(leaf.as_ref()), "{name}");
        stream
            .write_all(
                format!("GET / HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n").as_bytes(),
            )
            .await
            .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).await.unwrap();
        assert!(response.starts_with("HTTP/1.1 502"), "{response}");
        assert!(response.to_ascii_lowercase().contains("x-mycel-pop: test"));
    }
    // Never another owner's site.
    assert!(handshake(edge.https_addr, "other.zone.test").await.is_err());

    // The zone deleted (owner-scoped): its certificate is retired and
    // still serves the old owner's site, while the issuer orders the
    // site's own at once (it fails here: no HTTP-01 probe answers).
    store
        .delete_owner_zone(DEFAULT_OWNER, SITE_ZONE)
        .await
        .unwrap();
    assert_eq!(store.retired_zone_certs().await.unwrap().len(), 1);
    edge.reload().await.unwrap();
    let (_, seen) = handshake(edge.https_addr, "app.zone.test").await.unwrap();
    assert_eq!(seen.as_deref(), Some(leaf.as_ref()), "retired");
    assert!(handshake(edge.https_addr, "other.zone.test").await.is_err());
    issuer.pass().await.unwrap();
    let status = store
        .cert_status(DEFAULT_OWNER, Local(true))
        .await
        .unwrap()
        .remove(0);
    // Not taken over any more; the retired certificate stands in.
    assert_eq!(served(&status), entries(true, true), "{status:?}");
    assert_eq!(
        status.last_error.as_deref(),
        Some("not pointing at this edge yet: zone.test, app.zone.test"),
        "ordered right away"
    );

    post(
        &management,
        "/clear-cname",
        &format!(r#"{{"host":"_acme-challenge.{SITE_ZONE}."}}"#),
    )
    .await;
    edge.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// A TLS handshake with SNI `name`: the stream and the leaf it presented.
async fn handshake(
    addr: std::net::SocketAddr,
    name: &str,
) -> std::io::Result<(
    tokio_rustls::client::TlsStream<tokio::net::TcpStream>,
    Option<Vec<u8>>,
)> {
    let seen = Arc::new(Mutex::new(None));
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(Capture(seen.clone())))
    .with_no_client_auth();
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tcp = tokio::net::TcpStream::connect(addr).await?;
    let stream = tokio_rustls::TlsConnector::from(Arc::new(tls))
        .connect(ServerName::try_from(name.to_owned()).unwrap(), tcp)
        .await?;
    let leaf = seen.lock().unwrap().clone();
    Ok((stream, leaf))
}
