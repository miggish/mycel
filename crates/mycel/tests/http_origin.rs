//! An edge without CAs (tunnels off) serving a site from a plain HTTP origin,
//! and the error pages around it.

use std::{convert::Infallible, net::SocketAddr, path::PathBuf};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response, StatusCode, body::Incoming, service::service_fn};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::{TokioExecutor, TokioIo},
    server::conn::auto,
};
use mycel::store::{DEFAULT_OWNER, SiteSpec, Store};
use tokio::net::TcpListener;
use uuid::Uuid;

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Echoes back what it saw in response headers.
async fn origin() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let service = service_fn(|request: Request<Incoming>| async move {
                    let seen = |name: &str| {
                        request
                            .headers()
                            .get(name)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_owned()
                    };
                    let response = Response::builder()
                        .header("x-seen-host", seen("host"))
                        .header("x-seen-for", seen("x-forwarded-for"))
                        .header("x-seen-id", seen("x-mycel-id"))
                        .header("x-seen-connection-private", seen("x-private"))
                        .body(Full::new(Bytes::from(format!(
                            "{} {}",
                            request.method(),
                            request.uri()
                        ))))
                        .unwrap();
                    Ok::<_, Infallible>(response)
                });
                let _ = auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tcp), service)
                    .await;
            });
        }
    });
    addr
}

async fn add_site(store: &Store, name: &str, hostnames: &[&str], origin: String) {
    store
        .create_site(
            DEFAULT_OWNER,
            SiteSpec {
                name: name.into(),
                hostnames: hostnames.iter().map(|h| (*h).to_owned()).collect(),
                origin: Some(origin.parse().unwrap()),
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
}

async fn get(
    client: &Client<HttpConnector, Full<Bytes>>,
    edge: SocketAddr,
    host: &str,
    accept: &str,
) -> (StatusCode, hyper::HeaderMap, String) {
    let request = Request::builder()
        .uri(format!("http://{edge}/a/b?c=1"))
        .header("host", host)
        .header("accept", accept)
        .header("connection", "x-private")
        .header("x-private", "1")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let response = client.request(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, headers, String::from_utf8(body.to_vec()).unwrap())
}

#[tokio::test(flavor = "multi_thread")]
async fn http_origin_and_error_pages_without_tunnels() {
    let dir = TempDir(std::env::temp_dir().join(format!("mycel-http-{}", Uuid::new_v4())));
    let origin = origin().await;
    let closed = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap();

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
    // Without `ca init` only HTTP origins work.
    add_site(
        &store,
        "web",
        &["web.test", "*.web.test"],
        format!("http://{origin}"),
    )
    .await;
    add_site(&store, "down", &["down.test"], format!("http://{closed}")).await;

    let edge = mycel::Edge::start(&config, store.clone()).await.unwrap();
    assert!(edge.tunnel_addr.is_none(), "tunnels are off without CAs");
    let http = edge.http_addr;
    let client = Client::builder(TokioExecutor::new()).build_http();

    let (status, headers, body) = get(&client, http, "web.test", "*/*").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "GET /a/b?c=1");
    assert_eq!(headers["x-seen-host"], "web.test", "visitor's Host is kept");
    assert_eq!(headers["x-seen-for"], "127.0.0.1");
    assert_eq!(
        headers["x-seen-connection-private"], "",
        "hop-by-hop dropped"
    );
    assert_eq!(headers["x-seen-id"], headers["x-mycel-id"]);
    assert_eq!(headers["x-mycel-pop"], "test");

    let (status, headers, _) = get(&client, http, "www.web.test", "*/*").await;
    assert_eq!(status, StatusCode::OK, "wildcard");
    assert_eq!(headers["x-seen-host"], "www.web.test");

    // A site added while running is picked up without a restart.
    add_site(&store, "late", &["late.test"], format!("http://{origin}")).await;
    let mut status = StatusCode::MISDIRECTED_REQUEST;
    for _ in 0..30 {
        status = get(&client, http, "late.test", "*/*").await.0;
        if status == StatusCode::OK {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert_eq!(status, StatusCode::OK, "new site without restart");

    let (status, headers, body) = get(&client, http, "nope.test", "text/html").await;
    assert_eq!(status, StatusCode::MISDIRECTED_REQUEST);
    assert!(
        headers["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/html")
    );
    assert!(body.contains("Site not found on this edge"));
    assert!(body.contains(headers["x-mycel-id"].to_str().unwrap()));

    let (status, headers, body) = get(&client, http, "down.test", "text/plain").await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert_eq!(headers["cache-control"], "no-store");
    assert!(body.starts_with("502 Origin unreachable"), "{body}");

    // A tunnel site while tunnels are off: "not connected".
    store.create_tunnel(DEFAULT_OWNER, "t").await.unwrap();
    add_site(&store, "tunneled", &["t.test"], "tunnel:t".into()).await;
    edge.reload().await.unwrap();
    let (status, _, body) = get(&client, http, "t.test", "*/*").await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert!(body.starts_with("502 Origin not connected"), "{body}");

    edge.shutdown().await;
}
