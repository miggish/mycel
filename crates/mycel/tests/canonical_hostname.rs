//! A site's canonical hostname: its other exact hostnames redirect there
//! (path and query kept, the request's scheme unless the site redirects
//! plain HTTP anyway); wildcard names and ACME challenges are untouched.

use std::{convert::Infallible, net::SocketAddr, path::PathBuf, sync::Arc};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Method, Request, Response, StatusCode, body::Incoming, service::service_fn};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::{TokioExecutor, TokioIo},
    server::conn::auto,
};
use mycel::store::{DEFAULT_OWNER, Key, SiteChange, SitePatch, SiteSpec, Store, StoreError};
use mycel_api::types::{Route, RouteTarget};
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
    canonical_hostname: Option<&str>,
) -> Result<Uuid, StoreError> {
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
                canonical_hostname: canonical_hostname.map(str::to_owned),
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
        .map(|site| site.id)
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

async fn patch(store: &Store, site: &str, patch: SitePatch) -> Result<(), StoreError> {
    store
        .update_site(
            DEFAULT_OWNER,
            &Key::Name(site.into()),
            SiteChange::Patch(patch),
        )
        .await
        .map(|_| ())
}

#[tokio::test(flavor = "multi_thread")]
async fn other_names_redirect_to_the_canonical_hostname() {
    let dir = TempDir(std::env::temp_dir().join(format!("mycel-canonical-{}", Uuid::new_v4())));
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
    // Given in any case and with a trailing dot: stored normalized.
    let web = add_site(
        &store,
        "web",
        &["example.test", "www.example.test", "*.preview.example.test"],
        origin,
        false,
        Some("Example.TEST."),
    )
    .await
    .unwrap();
    install_cert(&store, web, &["example.test", "www.example.test"]).await;
    store
        .set_routes(
            DEFAULT_OWNER,
            &Key::Name("web".into()),
            vec![Route {
                path: "/api/*".into(),
                target: RouteTarget::Origin,
            }],
        )
        .await
        .unwrap();
    let site = store
        .get_site(DEFAULT_OWNER, &Key::Name("web".into()))
        .await
        .unwrap();
    assert_eq!(site.canonical_hostname.as_deref(), Some("example.test"));

    let edge = mycel::Edge::start(&config, store.clone()).await.unwrap();
    let http = edge.http_addr;
    let http_port = http.port();
    let https_port = edge.https_addr.port();
    let client = Client::builder(TokioExecutor::new()).build_http();

    // GET and HEAD: 301 on the request's scheme and Host port (none here),
    // path and query kept.
    let (status, headers, body) =
        call(&client, http, Method::GET, "www.example.test", "/a/b?c=1").await;
    assert_eq!(status, StatusCode::MOVED_PERMANENTLY);
    assert_eq!(headers["location"], "http://example.test/a/b?c=1");
    assert_eq!(headers["cache-control"], "no-store");
    assert_eq!(body, "");
    let (status, _, _) = call(&client, http, Method::HEAD, "WWW.example.test", "/").await;
    assert_eq!(status, StatusCode::MOVED_PERMANENTLY);
    // Other methods: 308. Paths a route sends to the origin redirect too.
    let (status, headers, _) = call(
        &client,
        http,
        Method::POST,
        "www.example.test",
        "/api/login",
    )
    .await;
    assert_eq!(status, StatusCode::PERMANENT_REDIRECT);
    assert_eq!(headers["location"], "http://example.test/api/login");

    // The canonical name and wildcard names serve.
    for host in ["example.test", "pr-1.preview.example.test"] {
        let (status, _, body) = call(&client, http, Method::GET, host, "/x?y=2").await;
        assert_eq!(status, StatusCode::OK, "{host}");
        assert_eq!(body, "origin GET /x?y=2", "{host}");
    }

    // ACME challenges on the other names are answered (renewals).
    store
        .open_challenges(
            DEFAULT_OWNER,
            web,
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
        "www.example.test",
        "/.well-known/acme-challenge/mycel-probe-1",
    )
    .await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, "value-1"));

    // HTTPS stays HTTPS.
    let response = https_get(edge.https_addr, "www.example.test", "/a?b=1").await;
    assert!(response.starts_with("HTTP/1.1 301"), "{response}");
    assert!(
        response
            .to_ascii_lowercase()
            .contains("location: https://example.test/a?b=1"),
        "{response}"
    );

    // A Host with a port keeps it.
    let (_, headers, _) = call(
        &client,
        http,
        Method::GET,
        &format!("www.example.test:{http_port}"),
        "/p",
    )
    .await;
    assert_eq!(
        headers["location"],
        format!("http://example.test:{http_port}/p")
    );

    // With the HTTPS redirect on: plain HTTP goes to HTTPS in one hop, on
    // the HTTPS listener's port.
    patch(
        &store,
        "web",
        SitePatch {
            https_redirect: Some(true),
            ..SitePatch::default()
        },
    )
    .await
    .unwrap();
    edge.reload().await.unwrap();
    let (status, headers, _) = call(&client, http, Method::GET, "www.example.test", "/x").await;
    assert_eq!(status, StatusCode::MOVED_PERMANENTLY);
    assert_eq!(
        headers["location"],
        format!("https://example.test:{https_port}/x")
    );

    // Removed (`null`): every name serves again.
    patch(
        &store,
        "web",
        SitePatch {
            canonical_hostname: Some(None),
            https_redirect: Some(false),
            ..SitePatch::default()
        },
    )
    .await
    .unwrap();
    edge.reload().await.unwrap();
    let (status, _, body) = call(&client, http, Method::GET, "www.example.test", "/x").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "origin GET /x");

    edge.shutdown().await;
}

#[tokio::test]
async fn the_canonical_hostname_must_be_an_exact_name_of_the_site() {
    let dir = TempDir(std::env::temp_dir().join(format!("mycel-canonical-{}", Uuid::new_v4())));
    let config: mycel::Config = toml::from_str(&format!(
        r#"
        pop = "test"
        state_dir = "{}"
        "#,
        dir.0.display()
    ))
    .unwrap();
    let store = config.open_store().await.unwrap();
    let origin: SocketAddr = "127.0.0.1:9".parse().unwrap();
    let hostnames = ["example.test", "www.example.test", "*.preview.example.test"];

    for (canonical, why) in [
        ("other.test", "not one of the site's names"),
        ("*.preview.example.test", "a wildcard"),
        ("not a name", "not a hostname"),
    ] {
        let err = add_site(&store, "web", &hostnames, origin, false, Some(canonical))
            .await
            .unwrap_err();
        assert!(matches!(err, StoreError::Invalid(_)), "{why}: {err}");
    }

    add_site(
        &store,
        "web",
        &hostnames,
        origin,
        false,
        Some("www.example.test"),
    )
    .await
    .unwrap();
    // Dropping the canonical name from the hostnames is refused...
    let err = patch(
        &store,
        "web",
        SitePatch {
            hostnames: Some(vec!["example.test".into()]),
            ..SitePatch::default()
        },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(&err, StoreError::Invalid(why) if why.contains("www.example.test")),
        "{err}"
    );
    // ...unless the same change moves it.
    patch(
        &store,
        "web",
        SitePatch {
            hostnames: Some(vec!["example.test".into()]),
            canonical_hostname: Some(Some("example.test".into())),
            ..SitePatch::default()
        },
    )
    .await
    .unwrap();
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
