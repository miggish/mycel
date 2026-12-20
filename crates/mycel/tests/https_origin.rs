//! Sites with `https://` origins through a real edge: the TLS check as the
//! site's `origin_tls` says, the 525 and 526 pages, and `[origins]
//! allow_private = false` in front of http and https origins.

use std::{
    convert::Infallible,
    net::SocketAddr,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response, StatusCode, body::Incoming, service::service_fn};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::{TokioExecutor, TokioIo},
    server::conn::auto,
};
use mycel::store::{DEFAULT_OWNER, Key, SiteChange, SitePatch, SiteSpec, Store};
use mycel_api::types::{OriginTls, OriginVerify};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use tokio_rustls::TlsAcceptor;
use uuid::Uuid;

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Echoes what it saw; cacheable, with a counter in the body.
async fn answer(
    request: Request<Incoming>,
    hits: Arc<AtomicUsize>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let seen = |name: &str| {
        request
            .headers()
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned()
    };
    let n = hits.fetch_add(1, Ordering::SeqCst) + 1;
    Ok(Response::builder()
        .header("x-seen-host", seen("host"))
        .header("x-seen-proto", seen("x-forwarded-proto"))
        .header("cache-control", "max-age=60")
        .body(Full::new(Bytes::from(format!("{} #{n}", request.uri()))))
        .unwrap())
}

/// An HTTPS origin on loopback with a self-signed certificate for
/// `origin.test`; counts requests.
async fn tls_origin() -> (SocketAddr, Arc<AtomicUsize>) {
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["origin.test".to_owned()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(key.serialize_der()));
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], key)
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let (acceptor, hits) = (acceptor.clone(), counter.clone());
            tokio::spawn(async move {
                let Ok(stream) = acceptor.accept(tcp).await else {
                    return;
                };
                let service = service_fn(move |request| answer(request, hits.clone()));
                let _ = auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    (addr, hits)
}

/// Answers anything with a plain HTTP 400 (a TLS ClientHello too).
async fn plain_listener() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0; 1024];
                let _ = tcp.read(&mut buf).await;
                let _ = tcp
                    .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                    .await;
            });
        }
    });
    addr
}

/// Counts TCP connections and closes them.
async fn counting_listener() -> (u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let count = Arc::new(AtomicUsize::new(0));
    let accepted = count.clone();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            accepted.fetch_add(1, Ordering::SeqCst);
            drop(tcp);
        }
    });
    (port, count)
}

async fn add_site(store: &Store, name: &str, origin: String, origin_tls: OriginTls) {
    store
        .create_site(
            DEFAULT_OWNER,
            SiteSpec {
                name: name.into(),
                hostnames: vec![format!("{name}.test")],
                origin: Some(origin.parse().unwrap()),
                origin_tls,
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
}

fn no_verify() -> OriginTls {
    OriginTls {
        verify: OriginVerify::None,
        server_name: None,
    }
}

async fn start(extra: &str) -> (TempDir, mycel::Config, Store) {
    let dir = TempDir(std::env::temp_dir().join(format!("mycel-https-{}", Uuid::new_v4())));
    let config: mycel::Config = toml::from_str(&format!(
        r#"
        pop = "test"
        state_dir = "{}"
        tunnel_listen = "127.0.0.1:0"
        http_listen = "127.0.0.1:0"
        https_listen = "127.0.0.1:0"
        {extra}
        "#,
        dir.0.display()
    ))
    .unwrap();
    let store = config.open_store().await.unwrap();
    (dir, config, store)
}

async fn get(
    client: &Client<HttpConnector, Full<Bytes>>,
    edge: SocketAddr,
    host: &str,
    path: &str,
    accept: &str,
) -> (StatusCode, hyper::HeaderMap, String) {
    let request = Request::builder()
        .uri(format!("http://{edge}{path}"))
        .header("host", host)
        .header("accept", accept)
        .body(Full::new(Bytes::new()))
        .unwrap();
    let response = client.request(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, headers, String::from_utf8(body.to_vec()).unwrap())
}

fn cache_status(headers: &hyper::HeaderMap) -> &str {
    headers
        .get("x-mycel-cache")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("-")
}

#[tokio::test(flavor = "multi_thread")]
async fn https_origins_and_their_tls_pages() {
    let (origin, hits) = tls_origin().await;
    let plain = plain_listener().await;
    let (_dir, config, store) = start("").await;
    add_site(&store, "any", format!("https://{origin}"), no_verify()).await;
    add_site(
        &store,
        "strict",
        format!("https://{origin}"),
        OriginTls::default(),
    )
    .await;
    add_site(
        &store,
        "plain",
        format!("https://{plain}"),
        OriginTls::default(),
    )
    .await;

    let edge = mycel::Edge::start(&config, store.clone()).await.unwrap();
    let http = edge.http_addr;
    let client = Client::builder(TokioExecutor::new()).build_http();

    // verify = none: the self-signed origin answers; Host and the scheme
    // are the visitor's.
    let (status, headers, body) = get(&client, http, "any.test", "/a?b=1", "*/*").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body, "/a?b=1 #1");
    assert_eq!(headers["x-seen-host"], "any.test");
    assert_eq!(headers["x-seen-proto"], "http");
    assert_eq!(cache_status(&headers), "MISS");
    // The cache fill went the same way; its copy answers now (or the fill
    // itself, if it is still being stored: MISS with the same body).
    let (status, headers, body) = get(&client, http, "any.test", "/a?b=1", "*/*").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "/a?b=1 #1");
    assert!(
        matches!(cache_status(&headers), "HIT" | "MISS"),
        "{headers:?}"
    );
    assert_eq!(hits.load(Ordering::SeqCst), 1, "one origin request");

    // The site's server_name changes twice; each config still fetches
    // (the edge drops the client of the old setting on the way).
    for (n, name) in ["a.test", "b.test"].into_iter().enumerate() {
        let patch = SitePatch {
            origin_tls: Some(OriginTls {
                verify: OriginVerify::None,
                server_name: Some(name.into()),
            }),
            ..SitePatch::default()
        };
        store
            .update_site(
                DEFAULT_OWNER,
                &Key::Name("any".into()),
                SiteChange::Patch(patch),
            )
            .await
            .unwrap();
        edge.reload().await.unwrap();
        let path = format!("/{name}");
        let (status, _, body) = get(&client, http, "any.test", &path, "*/*").await;
        assert_eq!(status, StatusCode::OK, "{name}: {body}");
        assert_eq!(body, format!("{path} #{}", n + 2));
    }

    // The default check: a self-signed certificate is refused.
    let (status, headers, body) = get(&client, http, "strict.test", "/", "text/html").await;
    assert_eq!(status.as_u16(), 526);
    assert!(
        headers["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/html")
    );
    assert!(body.contains("Origin certificate invalid"), "{body}");
    assert!(body.contains("526 Invalid Origin Certificate"), "{body}");
    // The status line has the reason too.
    let request = Request::builder()
        .uri(format!("http://{http}/"))
        .header("host", "strict.test")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let response = client.request(request).await.unwrap();
    let reason = response.extensions().get::<hyper::ext::ReasonPhrase>();
    assert_eq!(
        reason.map(|r| r.as_bytes()),
        Some(&b"Invalid Origin Certificate"[..])
    );
    response.into_body().collect().await.unwrap();
    assert_eq!(
        hits.load(Ordering::SeqCst),
        3,
        "no request after a failed check"
    );

    // Plain HTTP on the origin's port.
    let (status, _, body) = get(&client, http, "plain.test", "/", "text/plain").await;
    assert_eq!(status.as_u16(), 525);
    assert!(
        body.starts_with("525 Origin TLS handshake failed"),
        "{body}"
    );

    edge.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn private_origins_refused() {
    let (port, connections) = counting_listener().await;
    let (_dir, config, store) = start("[origins]\nallow_private = false").await;
    add_site(
        &store,
        "loopback",
        format!("http://127.0.0.1:{port}"),
        OriginTls::default(),
    )
    .await;
    add_site(
        &store,
        "local",
        format!("https://localhost:{port}"),
        no_verify(),
    )
    .await;

    let edge = mycel::Edge::start(&config, store.clone()).await.unwrap();
    let http = edge.http_addr;
    let client = Client::builder(TokioExecutor::new()).build_http();
    for host in ["loopback.test", "local.test"] {
        let (status, _, body) = get(&client, http, host, "/", "text/plain").await;
        assert_eq!(status, StatusCode::BAD_GATEWAY, "{host}");
        assert!(
            body.starts_with("502 Origin address not allowed"),
            "{host}: {body}"
        );
        let (_, _, page) = get(&client, http, host, "/", "text/html").await;
        assert!(page.contains("use a tunnel"), "{host}: owner hint");
    }
    assert_eq!(connections.load(Ordering::SeqCst), 0, "nothing connected");

    edge.shutdown().await;
}
