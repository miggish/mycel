//! Plain HTTP redirected to HTTPS for a site that asks for it, where its
//! certificate covers the name; ACME challenges and HTTPS itself untouched.

use std::{convert::Infallible, net::SocketAddr, path::PathBuf, sync::Arc};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Method, Request, Response, StatusCode, body::Incoming, service::service_fn};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::{TokioExecutor, TokioIo},
    server::conn::auto,
};
use mycel::store::{DEFAULT_OWNER, Key, SiteChange, SitePatch, SiteSpec, Store};
use rustls::{
    DigitallySignedStruct, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use uuid::Uuid;

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Answers `origin <method> <uri>`.
async fn origin() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let service = service_fn(|request: Request<Incoming>| async move {
                    let body = format!("origin {} {}", request.method(), request.uri());
                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(body))))
                });
                let _ = auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tcp), service)
                    .await;
            });
        }
    });
    addr
}

async fn add_site(
    store: &Store,
    name: &str,
    hostnames: &[&str],
    origin: SocketAddr,
    https_redirect: bool,
) -> Uuid {
    store
        .create_site(
            DEFAULT_OWNER,
            SiteSpec {
                name: name.into(),
                hostnames: hostnames.iter().map(|h| (*h).to_owned()).collect(),
                origin: Some(format!("http://{origin}").parse().unwrap()),
                origin_tls: Default::default(),
                owner_hints: None,
                cache: true,
                cache_rules: Vec::new(),
                https_redirect,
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
        .unwrap()
        .id
}

/// A self-signed certificate for `names`, stored for the site.
async fn install_cert(store: &Store, site: Uuid, names: &[&str]) {
    let names: Vec<String> = names.iter().map(|n| (*n).to_owned()).collect();
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(names.clone())
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let not_after = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
        + 86_400;
    store
        .install_cert(
            DEFAULT_OWNER,
            site,
            &names,
            &cert.pem(),
            &key.serialize_pem(),
            not_after,
        )
        .await
        .unwrap();
}

async fn call(
    client: &Client<HttpConnector, Full<Bytes>>,
    edge: SocketAddr,
    method: Method,
    host: &str,
    path: &str,
) -> (StatusCode, hyper::HeaderMap, String) {
    let request = Request::builder()
        .method(method)
        .uri(format!("http://{edge}{path}"))
        .header("host", host)
        .body(Full::new(Bytes::from_static(b"body")))
        .unwrap();
    let response = client.request(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, headers, String::from_utf8(body.to_vec()).unwrap())
}

/// `GET path` over HTTPS with SNI `host` (any certificate accepted): the
/// raw response.
async fn https_get(edge: SocketAddr, host: &str, path: &str) -> String {
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(AnyCert))
    .with_no_client_auth();
    let tcp = tokio::net::TcpStream::connect(edge).await.unwrap();
    let mut stream = tokio_rustls::TlsConnector::from(Arc::new(tls))
        .connect(ServerName::try_from(host.to_owned()).unwrap(), tcp)
        .await
        .unwrap();
    stream
        .write_all(
            format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes(),
        )
        .await
        .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).await.unwrap();
    response
}

#[tokio::test(flavor = "multi_thread")]
async fn plain_http_is_redirected_where_a_certificate_covers_the_name() {
    let dir = TempDir(std::env::temp_dir().join(format!("mycel-https-{}", Uuid::new_v4())));
    let origin = origin().await;
    let config: mycel::Config = toml::from_str(&format!(
        r#"
        pop = "test"
        state_dir = "{}"
        tunnel_listen = "127.0.0.1:0"
        http_listen = "127.0.0.1:0"
        https_listen = "127.0.0.1:0"
        "#,
        dir.0.display()
    ))
    .unwrap();
    let store = config.open_store().await.unwrap();
    // `safe` asks for the redirect; its certificate covers one of its names.
    let safe = add_site(
        &store,
        "safe",
        &["safe.test", "new.safe.test"],
        origin,
        true,
    )
    .await;
    install_cert(&store, safe, &["safe.test"]).await;
    // `plain` has a certificate but serves HTTP as it is.
    let plain = add_site(&store, "plain", &["plain.test"], origin, false).await;
    install_cert(&store, plain, &["plain.test"]).await;
    // `early` asks for it before it has any certificate.
    add_site(&store, "early", &["early.test"], origin, true).await;

    let edge = mycel::Edge::start(&config, store.clone()).await.unwrap();
    let http = edge.http_addr;
    let port = edge.https_addr.port();
    let client = Client::builder(TokioExecutor::new()).build_http();

    // GET and HEAD: 301, path and query kept, port of the HTTPS listener.
    let (status, headers, body) = call(&client, http, Method::GET, "safe.test", "/a/b?c=1").await;
    assert_eq!(status, StatusCode::MOVED_PERMANENTLY);
    assert_eq!(
        headers["location"],
        format!("https://safe.test:{port}/a/b?c=1")
    );
    assert_eq!(headers["cache-control"], "no-store");
    assert_eq!(headers["x-mycel-pop"], "test");
    assert!(headers.contains_key("x-mycel-id"));
    assert_eq!(body, "");
    let (status, headers, _) = call(&client, http, Method::HEAD, "SAFE.test", "/").await;
    assert_eq!(status, StatusCode::MOVED_PERMANENTLY);
    assert_eq!(headers["location"], format!("https://safe.test:{port}/"));
    // Other methods: 308, so the method and the body survive.
    let (status, headers, _) = call(&client, http, Method::POST, "safe.test", "/api/login").await;
    assert_eq!(status, StatusCode::PERMANENT_REDIRECT);
    assert_eq!(
        headers["location"],
        format!("https://safe.test:{port}/api/login")
    );

    // ACME challenges stay on HTTP (a renewal must reach them).
    let (status, headers, _) = call(
        &client,
        http,
        Method::GET,
        "safe.test",
        "/.well-known/acme-challenge/token",
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(!headers.contains_key("location"));
    // An open challenge (the issuer's own probe before every order, or the
    // CA's fetch) is answered over HTTP.
    store
        .open_challenges(
            DEFAULT_OWNER,
            safe,
            &[("mycel-probe-1".into(), "value-1".into())],
            i64::MAX / 2,
        )
        .await
        .unwrap();
    edge.reload().await.unwrap();
    let (status, _, body) = call(
        &client,
        http,
        Method::GET,
        "safe.test",
        "/.well-known/acme-challenge/mycel-probe-1",
    )
    .await;
    assert_eq!(
        (status, body.as_str()),
        (StatusCode::OK, "value-1"),
        "renewals need it"
    );

    // A name the certificate does not cover yet, a site without the
    // redirect, a site without a certificate: served over HTTP.
    for (host, why) in [
        ("new.safe.test", "name not covered"),
        ("plain.test", "redirect off"),
        ("early.test", "no certificate yet"),
    ] {
        let (status, _, body) = call(&client, http, Method::GET, host, "/x?y=2").await;
        assert_eq!(status, StatusCode::OK, "{host}: {why}");
        assert_eq!(body, "origin GET /x?y=2", "{host}: {why}");
    }

    // HTTPS itself is served, not redirected again.
    let response = https_get(edge.https_addr, "safe.test", "/a?b=1").await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.ends_with("origin GET /a?b=1"), "{response}");

    // Turned off: HTTP is served again.
    store
        .update_site(
            DEFAULT_OWNER,
            &Key::Name("safe".into()),
            SiteChange::Patch(SitePatch {
                https_redirect: Some(false),
                ..SitePatch::default()
            }),
        )
        .await
        .unwrap();
    edge.reload().await.unwrap();
    let (status, _, body) = call(&client, http, Method::GET, "safe.test", "/a").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "origin GET /a");

    edge.shutdown().await;
}

/// Accepts any certificate.
#[derive(Debug)]
struct AnyCert;

impl ServerCertVerifier for AnyCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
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
    rustls::crypto::ring::default_provider().signature_verification_algorithms
}
