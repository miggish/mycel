//! WebSockets (HTTP/1.1 Upgrade) through an edge to `http://` and
//! `https://` origins: the 101 with header rules applied, bytes both ways,
//! a close from either side, the idle timeout, the per-site cap, never
//! cached, counted in the stats. Requests that are not upgrades (other
//! methods, HTTP/2 without extended CONNECT) stay plain requests; the
//! `[origins]` guard applies to upgrades too. Upgrades through tunnels are
//! tested in hypha.

#[path = "support/ws.rs"]
mod ws;

use std::{
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, atomic::Ordering},
    time::Duration,
};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Request, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use mycel::store::{DEFAULT_OWNER, Store};
use mycel_api::types::StatsQuery;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::{io::AsyncWriteExt, net::TcpListener};
use tokio_rustls::TlsAcceptor;
use uuid::Uuid;
use ws::{CLOSE, Seen, closes_within, echo, echo_origin, eventually, read_body, upgrade};

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn start(extra: &str) -> (TempDir, mycel::Config, Store) {
    let dir = TempDir(std::env::temp_dir().join(format!("mycel-ws-{}", Uuid::new_v4())));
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

/// Site `name` (`name.test`), cache on, with a header rule on every path.
async fn add_site(store: &Store, name: &str, origin: String, verify_none: bool) {
    let mut spec = serde_json::json!({
        "name": name,
        "hostnames": [format!("{name}.test")],
        "origin": origin,
        "header_rules": [{"path": "*", "set": {"x-rule": "yes"}}],
    });
    if verify_none {
        spec["origin_tls"] = serde_json::json!({"verify": "none"});
    }
    store
        .create_site(DEFAULT_OWNER, serde_json::from_value(spec).unwrap())
        .await
        .unwrap();
}

/// An HTTPS echo origin with a self-signed certificate.
async fn tls_echo_origin() -> (SocketAddr, Arc<Seen>) {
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
    let seen = Arc::new(Seen::default());
    let counter = seen.clone();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let (acceptor, seen) = (acceptor.clone(), counter.clone());
            tokio::spawn(async move {
                if let Ok(stream) = acceptor.accept(tcp).await {
                    ws::serve_echo(stream, seen).await;
                }
            });
        }
    });
    (addr, seen)
}

/// Echo both ways, then a close from the visitor and one from the origin.
async fn echo_and_close(edge: SocketAddr, host: &str, seen: &Seen) {
    let (mut tcp, head) = upgrade(edge, "GET", host, "/chat?room=1").await;
    assert_eq!(head.status, 101, "{head:?}");
    assert_eq!(head.get("upgrade"), Some("websocket"), "{head:?}");
    assert!(
        head.get("connection")
            .is_some_and(|c| c.eq_ignore_ascii_case("upgrade")),
        "{head:?}"
    );
    assert_eq!(head.get("sec-websocket-accept"), Some("test"));
    assert_eq!(head.get("x-seen-for"), Some("127.0.0.1"));
    assert_eq!(head.get("x-rule"), Some("yes"), "header rules apply to 101");
    assert_eq!(head.get("x-mycel-pop"), Some("test"));
    assert!(head.get("x-mycel-id").is_some());
    assert_eq!(head.get("x-mycel-cache"), Some("BYPASS"), "never cached");
    echo(&mut tcp, b"hello").await;
    let big: Vec<u8> = (0..200_000).map(|i| (i % 251) as u8).collect();
    echo(&mut tcp, &big).await;
    eventually("the origin's side open", || {
        seen.open.load(Ordering::SeqCst) == 1
    })
    .await;
    // The visitor closes: the origin sees it and closes too.
    tcp.shutdown().await.unwrap();
    assert!(closes_within(&mut tcp, Duration::from_secs(5)).await);
    eventually("the origin's side closed", || {
        seen.open.load(Ordering::SeqCst) == 0
    })
    .await;

    // The origin closes.
    let (mut tcp, head) = upgrade(edge, "GET", host, "/chat").await;
    assert_eq!(head.status, 101);
    echo(&mut tcp, b"ping").await;
    tcp.write_all(CLOSE).await.unwrap();
    assert!(closes_within(&mut tcp, Duration::from_secs(5)).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn websocket_through_http_origin() {
    let (origin, seen) = echo_origin().await;
    let (_dir, config, store) = start("").await;
    add_site(&store, "web", format!("http://{origin}"), false).await;
    let edge = mycel::Edge::start(&config, store.clone()).await.unwrap();
    let http = edge.http_addr;

    echo_and_close(http, "web.test", &seen).await;
    let requests = seen.requests.load(Ordering::SeqCst);
    assert_eq!(requests, 2, "each upgrade reached the origin");

    // A POST with Upgrade headers is a plain request: the origin gets no
    // Upgrade or Connection header.
    let (mut tcp, head) = upgrade(http, "POST", "web.test", "/chat").await;
    assert_eq!(head.status, 200);
    assert_eq!(
        read_body(&mut tcp, &head).await,
        "plain POST upgrade= connection="
    );
    // An origin that answers without switching: a plain answer, the
    // visitor's connection stays usable.
    let (mut tcp, head) = upgrade(http, "GET", "web.test", "/refuse").await;
    assert_eq!(head.status, 200);
    assert_eq!(head.get("x-rule"), Some("yes"));
    assert!(read_body(&mut tcp, &head).await.starts_with("plain GET"));

    // HTTP/2 has no Upgrade: an h2 visitor gets plain answers.
    let tcp = tokio::net::TcpStream::connect(http).await.unwrap();
    let (mut h2, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tcp))
            .await
            .unwrap();
    tokio::spawn(conn);
    let request = Request::builder()
        .uri("http://web.test/chat")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let response = h2.send_request(request).await.unwrap();
    assert_eq!(response.version(), hyper::Version::HTTP_2);
    assert_eq!(response.status(), StatusCode::OK);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body, "plain GET upgrade= connection=");

    // The echoed bytes count as bytes to the visitor.
    tokio::time::sleep(Duration::from_millis(100)).await;
    edge.flush_stats().await;
    let stats = store
        .edge_stats(
            DEFAULT_OWNER,
            &StatsQuery::default(),
            mycel::store::now() + 60,
        )
        .await
        .unwrap();
    let totals = &stats.totals;
    assert!(totals.bytes_out >= 200_000 + 5 + 4, "{totals:?}");
    assert!(totals.bytes_in >= 200_000 + 5 + 4, "{totals:?}");
    assert_eq!(totals.other, 2, "the two 101s: {totals:?}");

    edge.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn websocket_through_https_origin() {
    let (origin, seen) = tls_echo_origin().await;
    let (_dir, config, store) = start("").await;
    add_site(&store, "secure", format!("https://{origin}"), true).await;
    let edge = mycel::Edge::start(&config, store).await.unwrap();

    echo_and_close(edge.http_addr, "secure.test", &seen).await;

    edge.shutdown().await;
}

/// After the 101 the response timeout is over; a connection without bytes
/// either way for `idle_timeout` is closed, on both sides.
#[tokio::test(flavor = "multi_thread")]
async fn idle_websockets_are_closed() {
    let (origin, seen) = echo_origin().await;
    let (_dir, config, store) = start(
        r#"
        response_timeout = 1
        [websockets]
        idle_timeout = "2s"
        "#,
    )
    .await;
    add_site(&store, "web", format!("http://{origin}"), false).await;
    let edge = mycel::Edge::start(&config, store).await.unwrap();

    let (mut tcp, head) = upgrade(edge.http_addr, "GET", "web.test", "/").await;
    assert_eq!(head.status, 101);
    // Longer than the response timeout, never idle for long.
    for _ in 0..6 {
        echo(&mut tcp, b"tick").await;
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    assert!(
        !closes_within(&mut tcp, Duration::from_millis(1000)).await,
        "closed before the idle timeout"
    );
    assert!(
        closes_within(&mut tcp, Duration::from_secs(5)).await,
        "still open after the idle timeout"
    );
    eventually("the origin's side closed", || {
        seen.open.load(Ordering::SeqCst) == 0
    })
    .await;

    edge.shutdown().await;
}

/// A visitor that stops reading while the origin keeps sending: every
/// write blocks, the idle timeout still ends it and frees its place.
#[tokio::test(flavor = "multi_thread")]
async fn a_visitor_that_stops_reading_is_closed() {
    let (origin, seen) = echo_origin().await;
    let (_dir, config, store) = start(
        r#"
        [websockets]
        idle_timeout = "1s"
        max_per_site = 1
        "#,
    )
    .await;
    add_site(&store, "web", format!("http://{origin}"), false).await;
    let edge = mycel::Edge::start(&config, store).await.unwrap();
    let http = edge.http_addr;

    let (tcp, head) = upgrade(http, "GET", "web.test", "/").await;
    assert_eq!(head.status, 101);
    // Sends and never reads: the echo fills every buffer on the way back.
    let (_read, mut write) = tcp.into_split();
    let stuffer = tokio::spawn(async move {
        let chunk = vec![1u8; 64 * 1024];
        while write.write_all(&chunk).await.is_ok() {}
    });
    let (_, head) = upgrade(http, "GET", "web.test", "/").await;
    assert_eq!(head.status, 503, "the stuffed one holds the only place");
    let mut status = 0;
    for _ in 0..60 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let (mut tcp, head) = upgrade(http, "GET", "web.test", "/").await;
        status = head.status;
        if status == 101 {
            echo(&mut tcp, b"free again").await;
            break;
        }
    }
    assert_eq!(status, 101, "the idle timeout freed the place");
    eventually("the stuffed origin side closed", || {
        seen.open.load(Ordering::SeqCst) <= 1
    })
    .await;
    stuffer.abort();

    edge.shutdown().await;
}

/// At most `max_per_site` upgraded connections per site on an edge; the
/// next one gets a 503 until one closes. Plain requests still pass.
#[tokio::test(flavor = "multi_thread")]
async fn upgraded_connections_per_site_are_capped() {
    let (origin, _seen) = echo_origin().await;
    let (_dir, config, store) = start(
        r#"
        [websockets]
        max_per_site = 2
        "#,
    )
    .await;
    add_site(&store, "web", format!("http://{origin}"), false).await;
    add_site(&store, "other", format!("http://{origin}"), false).await;
    let edge = mycel::Edge::start(&config, store).await.unwrap();
    let http = edge.http_addr;

    let (mut first, head) = upgrade(http, "GET", "web.test", "/").await;
    assert_eq!(head.status, 101);
    let (mut second, head) = upgrade(http, "GET", "web.test", "/").await;
    assert_eq!(head.status, 101);
    let (mut third, head) = upgrade(http, "GET", "web.test", "/").await;
    assert_eq!(head.status, 503, "{head:?}");
    assert!(read_body(&mut third, &head).await.contains("WebSocket"));
    // Another site has its own count; plain requests are not limited.
    let (_other, head) = upgrade(http, "GET", "other.test", "/").await;
    assert_eq!(head.status, 101);
    let (_, head) = upgrade(http, "POST", "web.test", "/").await;
    assert_eq!(head.status, 200);

    echo(&mut first, b"a").await;
    echo(&mut second, b"b").await;
    first.write_all(CLOSE).await.unwrap();
    assert!(closes_within(&mut first, Duration::from_secs(5)).await);
    // The slot under the cap frees once the visitor's side is closed too.
    drop(first);
    let mut status = 0;
    for _ in 0..50 {
        let (mut tcp, head) = upgrade(http, "GET", "web.test", "/").await;
        status = head.status;
        if status == 101 {
            echo(&mut tcp, b"again").await;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(status, 101, "a closed connection frees its place");

    edge.shutdown().await;
}

/// The `[origins]` guard applies to upgrades as to any request: nothing
/// reaches a private origin.
#[tokio::test(flavor = "multi_thread")]
async fn upgrades_go_through_the_origin_guard() {
    let (origin, seen) = echo_origin().await;
    let (_dir, config, store) = start(
        r#"
        [origins]
        allow_private = false
        "#,
    )
    .await;
    add_site(&store, "web", format!("http://{origin}"), false).await;
    let edge = mycel::Edge::start(&config, store).await.unwrap();

    let (mut tcp, head) = upgrade(edge.http_addr, "GET", "web.test", "/").await;
    assert_eq!(head.status, 502, "{head:?}");
    let body = read_body(&mut tcp, &head).await;
    assert!(body.starts_with("502 Origin address not allowed"), "{body}");
    assert_eq!(seen.requests.load(Ordering::SeqCst), 0);

    edge.shutdown().await;
}

/// A handshake that announces a body gets a 400 (hyper would switch only
/// once the body is read, and one never sent would hold a place); one
/// without takes the site's only place.
#[tokio::test(flavor = "multi_thread")]
async fn a_handshake_with_a_body_is_refused() {
    let (origin, seen) = echo_origin().await;
    let (_dir, config, store) = start(
        r#"
        [websockets]
        max_per_site = 1
        "#,
    )
    .await;
    add_site(&store, "web", format!("http://{origin}"), false).await;
    let edge = mycel::Edge::start(&config, store).await.unwrap();

    for body in ["Content-Length: 100000", "Transfer-Encoding: chunked"] {
        let mut tcp = tokio::net::TcpStream::connect(edge.http_addr)
            .await
            .unwrap();
        let request = format!(
            "GET / HTTP/1.1\r\nHost: web.test\r\nConnection: Upgrade\r\nUpgrade: \
             websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: \
             13\r\n{body}\r\n\r\n"
        );
        tcp.write_all(request.as_bytes()).await.unwrap();
        let head = ws::read_head(&mut tcp).await;
        assert_eq!(head.status, 400, "{body}: {head:?}");
    }
    assert_eq!(seen.requests.load(Ordering::SeqCst), 0);

    let (mut tcp, head) = upgrade(edge.http_addr, "GET", "web.test", "/").await;
    assert_eq!(head.status, 101, "{head:?}");
    echo(&mut tcp, b"free").await;

    edge.shutdown().await;
}
