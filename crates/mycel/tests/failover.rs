//! Sites with fallback origins: the next origin answers when one is down
//! (any method: nothing reached it) or answers 502/503/504 (GET, HEAD and
//! OPTIONS only); a POST the origin may have seen is never sent again; a
//! failed origin comes last on the next requests (per site; not for a
//! refused certificate); a tunnel without agents fails over too, and so
//! does a WebSocket handshake; the cache fills from whichever answered;
//! with every origin down the visitor gets the same 502 as with a single
//! origin. The visitor's own failures (an upload cut off: 400, too slow:
//! 408) put no origin in back-off.

#[path = "support/ws.rs"]
mod ws;

use std::{
    convert::Infallible,
    net::SocketAddr,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response, StatusCode, body::Incoming, service::service_fn};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::{TokioExecutor, TokioIo},
    server::conn::auto,
};
use mycel::store::{DEFAULT_OWNER, Store};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use uuid::Uuid;

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A test origin and its request counts by method.
struct Origin {
    addr: SocketAddr,
    gets: Arc<AtomicUsize>,
    posts: Arc<AtomicUsize>,
}

/// An origin named `name` answering `status` to everything (cacheable),
/// counting requests by method.
async fn origin(name: &'static str, status: u16) -> Origin {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (gets, posts) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let (g, p) = (gets.clone(), posts.clone());
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let (g, p) = (g.clone(), p.clone());
            tokio::spawn(async move {
                let service = service_fn(move |request: Request<Incoming>| {
                    let (g, p) = (g.clone(), p.clone());
                    async move {
                        let method = request.method().clone();
                        match method {
                            hyper::Method::POST => p.fetch_add(1, Ordering::SeqCst),
                            _ => g.fetch_add(1, Ordering::SeqCst),
                        };
                        // A visitor may cut its upload off.
                        let body = request
                            .into_body()
                            .collect()
                            .await
                            .map(|c| c.to_bytes())
                            .unwrap_or_default();
                        let response = Response::builder()
                            .status(status)
                            .header("cache-control", "max-age=60")
                            .body(Full::new(Bytes::from(format!(
                                "{name} {method} {}",
                                body.len()
                            ))))
                            .unwrap();
                        Ok::<_, Infallible>(response)
                    }
                });
                let _ = auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tcp), service)
                    .await;
            });
        }
    });
    Origin { addr, gets, posts }
}

/// A port nothing listens on.
async fn closed() -> SocketAddr {
    TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
}

/// Takes connections and drops them at once (counted): the request may
/// have reached it.
async fn dropping() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let accepted = count.clone();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            accepted.fetch_add(1, Ordering::SeqCst);
            drop(tcp);
        }
    });
    (addr, count)
}

/// Reads the start of a request, then closes the connection (counted):
/// an origin that fails in the middle of an upload.
async fn half_reading() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let accepted = count.clone();
    tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            accepted.fetch_add(1, Ordering::SeqCst);
            let mut start = [0; 1024];
            let _ = tcp.read(&mut start).await;
            drop(tcp);
        }
    });
    (addr, count)
}

/// The config and store for an edge with both CAs (tunnels on).
async fn start() -> (TempDir, mycel::Config, Store) {
    let dir = TempDir(std::env::temp_dir().join(format!("mycel-failover-{}", Uuid::new_v4())));
    let config: mycel::Config = toml::from_str(&format!(
        r#"
        pop = "test"
        state_dir = "{}"
        tunnel_listen = "127.0.0.1:0"
        http_listen = "127.0.0.1:0"
        https_listen = "127.0.0.1:0"
        response_timeout = 2
        "#,
        dir.0.display()
    ))
    .unwrap();
    let store = config.open_store().await.unwrap();
    let cas = store.init_cas().await.unwrap();
    config
        .state()
        .write_server(&cas.edge, &["edge.test".into()])
        .unwrap();
    (dir, config, store)
}

async fn add_site(store: &Store, name: &str, origin: String, fallbacks: &[String], cache: bool) {
    let spec = serde_json::json!({
        "name": name,
        "hostnames": [format!("{name}.test")],
        "origin": origin,
        "fallback_origins": fallbacks,
        "cache": cache,
    });
    store
        .create_site(DEFAULT_OWNER, serde_json::from_value(spec).unwrap())
        .await
        .unwrap();
}

type TestClient = Client<HttpConnector, Full<Bytes>>;

async fn call(
    client: &TestClient,
    edge: SocketAddr,
    method: &str,
    host: &str,
    body: impl Into<Bytes>,
) -> (StatusCode, hyper::HeaderMap, String) {
    let request = Request::builder()
        .method(method)
        .uri(format!("http://{edge}/x"))
        .header("host", host)
        .body(Full::new(body.into()))
        .unwrap();
    let response = client.request(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, headers, String::from_utf8_lossy(&body).into_owned())
}

#[tokio::test(flavor = "multi_thread")]
async fn the_next_origin_answers() {
    let (_dir, config, store) = start().await;
    let b = origin("b", 200).await;
    let down = closed().await;
    let (dropper, accepted) = dropping().await;
    let busy = origin("busy", 503).await;
    let c = origin("c", 200).await;
    let fallback = |o: &Origin| format!("http://{}", o.addr);
    // Down: refused connections.
    add_site(
        &store,
        "down",
        format!("http://{down}"),
        &[fallback(&b)],
        false,
    )
    .await;
    // Drops: the request may have reached it.
    add_site(
        &store,
        "drops",
        format!("http://{dropper}"),
        &[fallback(&c)],
        false,
    )
    .await;
    add_site(&store, "busy", fallback(&busy), &[fallback(&c)], false).await;
    // The same origin for another site: back-off is per site.
    add_site(&store, "busy2", fallback(&busy), &[fallback(&c)], false).await;
    add_site(
        &store,
        "dark",
        format!("http://{down}"),
        &[format!("http://{}", closed().await)],
        false,
    )
    .await;
    // A tunnel without agents, then an HTTP origin.
    store.create_tunnel(DEFAULT_OWNER, "idle").await.unwrap();
    add_site(&store, "tun", "tunnel:idle".into(), &[fallback(&b)], false).await;
    let edge = mycel::Edge::start(&config, store).await.unwrap();
    let http = edge.http_addr;
    let client: TestClient = Client::builder(TokioExecutor::new()).build_http();

    // Refused: any method goes on, the body with it.
    let (status, _, body) = call(&client, http, "GET", "down.test", "").await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, "b GET 0"));
    let (status, _, body) = call(&client, http, "POST", "down.test", "data").await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, "b POST 4"));

    // Dropped after the request went out: a GET goes on, and the origin
    // is skipped from then on; a POST would not go on (see below).
    let (status, _, body) = call(&client, http, "GET", "drops.test", "").await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, "c GET 0"));
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
    let (status, _, body) = call(&client, http, "POST", "drops.test", "data").await;
    assert_eq!(
        (status, body.as_str()),
        (StatusCode::OK, "c POST 4"),
        "the origin in back-off is skipped"
    );
    assert_eq!(accepted.load(Ordering::SeqCst), 1, "not asked again");

    // 503: a GET goes on, a POST keeps the origin's answer.
    let (status, _, body) = call(&client, http, "GET", "busy.test", "").await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, "c GET 0"));
    let (status, _, body) = call(&client, http, "POST", "busy2.test", "data").await;
    assert_eq!(
        (status, body.as_str()),
        (StatusCode::SERVICE_UNAVAILABLE, "busy POST 4")
    );
    assert_eq!(busy.posts.load(Ordering::SeqCst), 1);
    assert_eq!(c.posts.load(Ordering::SeqCst), 1, "only the drops.test one");

    // Every origin down: the 502 page as with one origin.
    let (status, _, body) = call(&client, http, "GET", "dark.test", "").await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert!(body.starts_with("502 Origin unreachable"), "{body}");

    // A tunnel with no agent connected.
    let (status, _, body) = call(&client, http, "GET", "tun.test", "").await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, "b GET 0"));
    assert_eq!(b.gets.load(Ordering::SeqCst), 2);

    edge.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_cache_fills_from_the_fallback() {
    let (_dir, config, store) = start().await;
    let b = origin("b", 200).await;
    add_site(
        &store,
        "web",
        format!("http://{}", closed().await),
        &[format!("http://{}", b.addr)],
        true,
    )
    .await;
    let edge = mycel::Edge::start(&config, store).await.unwrap();
    let client: TestClient = Client::builder(TokioExecutor::new()).build_http();

    let (status, headers, body) = call(&client, edge.http_addr, "GET", "web.test", "").await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, "b GET 0"));
    assert_eq!(headers["x-mycel-cache"], "MISS");
    // The cache stores the copy after the answer went out: under load the
    // next request may still miss (and fetch from the fallback again).
    let mut fetched = 1;
    let mut hit = false;
    for _ in 0..50 {
        let (status, headers, body) = call(&client, edge.http_addr, "GET", "web.test", "").await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.starts_with("b GET"), "{body}");
        if headers["x-mycel-cache"] == "HIT" {
            hit = true;
            break;
        }
        fetched += 1;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(hit, "a cached copy within 5 s");
    assert_eq!(b.gets.load(Ordering::SeqCst), fetched);

    edge.shutdown().await;
}

/// Visitors' upload failures are not the origin's: an upload that breaks
/// off does not put a healthy origin in back-off, and one trickled too
/// slowly gets a 408 in time (kept for the next origin, or streamed to
/// the origin, which waits for it), with no origin in back-off either.
#[tokio::test(flavor = "multi_thread")]
async fn visitors_failures_are_not_the_origins() {
    let (_dir, config, store) = start().await;
    let a = origin("a", 200).await;
    let c = origin("c", 200).await;
    add_site(
        &store,
        "web",
        format!("http://{}", a.addr),
        &[format!("http://{}", c.addr)],
        false,
    )
    .await;
    let edge = mycel::Edge::start(&config, store).await.unwrap();
    let http = edge.http_addr;
    let client: TestClient = Client::builder(TokioExecutor::new()).build_http();

    // Too large to keep a copy: streamed to the origin, then cut off.
    let mut tcp = TcpStream::connect(http).await.unwrap();
    tcp.write_all(b"POST /x HTTP/1.1\r\nHost: web.test\r\nContent-Length: 100000\r\n\r\n")
        .await
        .unwrap();
    tcp.write_all(&[1; 1000]).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    drop(tcp);
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let (status, _, body) = call(&client, http, "GET", "web.test", "").await;
    assert_eq!(
        (status, body.as_str()),
        (StatusCode::OK, "a GET 0"),
        "the origin is not in back-off"
    );

    // Small enough to keep a copy, but it never completes; then too large
    // to keep one: the origin waits for the rest. Either way the response
    // timeout (2 s) ends it with a 408, and the origin is not to blame.
    for (length, sent) in [(1000, 2), (100_000, 70_000)] {
        let mut tcp = TcpStream::connect(http).await.unwrap();
        let head =
            format!("POST /x HTTP/1.1\r\nHost: web.test\r\nContent-Length: {length}\r\n\r\n");
        tcp.write_all(head.as_bytes()).await.unwrap();
        tcp.write_all(&vec![1; sent]).await.unwrap();
        let started = std::time::Instant::now();
        let head = tokio::time::timeout(Duration::from_secs(10), ws::read_head(&mut tcp))
            .await
            .expect("an answer in time");
        assert_eq!(head.status, 408, "{length}: {head:?}");
        let page = ws::read_body(&mut tcp, &head).await;
        assert!(page.starts_with("408 Request timed out"), "{page}");
        assert!(started.elapsed() < Duration::from_secs(5));
        let (status, _, body) = call(&client, http, "GET", "web.test", "").await;
        assert_eq!((status, body.as_str()), (StatusCode::OK, "a GET 0"));
    }
    assert_eq!(c.gets.load(Ordering::SeqCst), 0);
    assert_eq!(c.posts.load(Ordering::SeqCst), 0);

    edge.shutdown().await;
}

/// An origin that fails in the middle of an upload: the POST is not sent
/// again (the origin may have seen it), the visitor gets the 502, and the
/// origin is in back-off: the next requests go to the fallback.
#[tokio::test(flavor = "multi_thread")]
async fn a_post_the_origin_saw_is_not_sent_again() {
    let (_dir, config, store) = start().await;
    let (half, half_count) = half_reading().await;
    let (dropper, dropped) = dropping().await;
    let c = origin("c", 200).await;
    let fallback = format!("http://{}", c.addr);
    add_site(
        &store,
        "half",
        format!("http://{half}"),
        std::slice::from_ref(&fallback),
        false,
    )
    .await;
    add_site(
        &store,
        "drops",
        format!("http://{dropper}"),
        std::slice::from_ref(&fallback),
        false,
    )
    .await;
    let edge = mycel::Edge::start(&config, store).await.unwrap();
    let http = edge.http_addr;
    let client: TestClient = Client::builder(TokioExecutor::new()).build_http();

    // Small enough to keep a copy, but the origin got it.
    let (status, _, body) = call(&client, http, "POST", "drops.test", "data").await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
    assert!(body.starts_with("502 Origin unreachable"), "{body}");
    assert!(dropped.load(Ordering::SeqCst) >= 1);

    // Streamed: the origin read part of it, then closed.
    let large = vec![7u8; 200_000];
    let (status, _, body) = call(&client, http, "POST", "half.test", large).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
    assert!(body.starts_with("502 Origin unreachable"), "{body}");
    assert_eq!(c.posts.load(Ordering::SeqCst), 0, "neither POST sent again");

    // Both in back-off now.
    let (status, _, body) = call(&client, http, "GET", "half.test", "").await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, "c GET 0"));
    let (status, _, body) = call(&client, http, "POST", "drops.test", "data").await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, "c POST 4"));
    assert_eq!(half_count.load(Ordering::SeqCst), 1);

    edge.shutdown().await;
}

/// With every origin of a site in back-off, all are tried again, in order:
/// the visitor gets the last one's answer.
#[tokio::test(flavor = "multi_thread")]
async fn all_in_back_off_fails_open() {
    let (_dir, config, store) = start().await;
    let (dropper, dropped) = dropping().await;
    let down = closed().await;
    add_site(
        &store,
        "dark",
        format!("http://{dropper}"),
        &[format!("http://{down}")],
        false,
    )
    .await;
    let edge = mycel::Edge::start(&config, store).await.unwrap();
    let client: TestClient = Client::builder(TokioExecutor::new()).build_http();

    let mut before = 0;
    for round in 1..=2 {
        let (status, _, body) = call(&client, edge.http_addr, "GET", "dark.test", "").await;
        assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
        // The last origin's failure: the refused connection.
        assert!(body.starts_with("502 Origin unreachable"), "{body}");
        let now = dropped.load(Ordering::SeqCst);
        assert!(now > before, "round {round}: the first origin asked");
        before = now;
    }

    edge.shutdown().await;
}

/// A WebSocket handshake goes on to the next origin as long as nothing
/// switched: here past a refused connection, then upgraded.
#[tokio::test(flavor = "multi_thread")]
async fn an_upgrade_fails_over_too() {
    let (_dir, config, store) = start().await;
    let (echo, seen) = ws::echo_origin().await;
    add_site(
        &store,
        "chat",
        format!("http://{}", closed().await),
        &[format!("http://{echo}")],
        false,
    )
    .await;
    let edge = mycel::Edge::start(&config, store).await.unwrap();

    let (mut tcp, head) = ws::upgrade(edge.http_addr, "GET", "chat.test", "/").await;
    assert_eq!(head.status, 101, "{head:?}");
    ws::echo(&mut tcp, b"over").await;
    assert_eq!(seen.requests.load(Ordering::SeqCst), 1);

    edge.shutdown().await;
}

/// An origin answering 200 `{name}`, counting every request. It drops the
/// connection after reading a request head when `refuse(host, n)` holds,
/// with the request's Host and its number `n` (from 0).
async fn picky(
    name: &'static str,
    refuse: impl Fn(&str, usize) -> bool + Send + Sync + 'static,
) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let (seen, refuse) = (count.clone(), Arc::new(refuse));
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let (seen, refuse) = (seen.clone(), refuse.clone());
            tokio::spawn(async move {
                let service = service_fn(move |request: Request<Incoming>| {
                    let n = seen.fetch_add(1, Ordering::SeqCst);
                    let host = request.headers()["host"].to_str().unwrap().to_owned();
                    let refused = refuse(&host, n);
                    async move {
                        if refused {
                            return Err("refused");
                        }
                        Ok(Response::new(Full::new(Bytes::from(name))))
                    }
                });
                let _ = auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tcp), service)
                    .await;
            });
        }
    });
    (addr, count)
}

/// An origin that keeps answering 502/503/504 to GETs is put in back-off:
/// the next requests go to the fallback first. A POST's 503 (which the
/// visitor gets) changes nothing. Only another answer clears a back-off.
#[tokio::test(flavor = "multi_thread")]
async fn an_origin_answering_5xx_is_backed_off() {
    let (_dir, config, store) = start().await;
    let busy = origin("busy", 503).await;
    let posted = origin("posted", 503).await;
    let c = origin("c", 200).await;
    let fallback = format!("http://{}", c.addr);
    add_site(
        &store,
        "busy",
        format!("http://{}", busy.addr),
        std::slice::from_ref(&fallback),
        false,
    )
    .await;
    add_site(
        &store,
        "posted",
        format!("http://{}", posted.addr),
        std::slice::from_ref(&fallback),
        false,
    )
    .await;
    // `clears`: `a` always answers 503; `b` drops its first request, then
    // answers 200.
    let a = origin("a", 503).await;
    let (b, b_asked) = picky("b", |_, n| n == 0).await;
    add_site(
        &store,
        "clears",
        format!("http://{}", a.addr),
        &[format!("http://{b}")],
        false,
    )
    .await;
    let edge = mycel::Edge::start(&config, store).await.unwrap();
    let http = edge.http_addr;
    let client: TestClient = Client::builder(TokioExecutor::new()).build_http();

    for _ in 0..3 {
        let (status, _, body) = call(&client, http, "GET", "busy.test", "").await;
        assert_eq!((status, body.as_str()), (StatusCode::OK, "c GET 0"));
    }
    assert_eq!(busy.gets.load(Ordering::SeqCst), 1, "asked once, then last");

    // The POST is not sent on, the 503 is the visitor's: no back-off, the
    // GET still asks the origin first.
    let (status, _, body) = call(&client, http, "POST", "posted.test", "data").await;
    assert_eq!(
        (status, body.as_str()),
        (StatusCode::SERVICE_UNAVAILABLE, "posted POST 4")
    );
    let (status, _, body) = call(&client, http, "GET", "posted.test", "").await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, "c GET 0"));
    assert_eq!(posted.gets.load(Ordering::SeqCst), 1, "asked first");

    // 503 (a back-off), then the other one dropped: all in back-off.
    let (status, _, _) = call(&client, http, "GET", "clears.test", "").await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    // In order again: `a` answers 503 and `b` 200, which clears `b`.
    let (status, _, body) = call(&client, http, "GET", "clears.test", "").await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, "b"));
    assert_eq!(a.gets.load(Ordering::SeqCst), 2);
    // `b` is first now, `a` (still in back-off) is not asked.
    let (status, _, body) = call(&client, http, "GET", "clears.test", "").await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, "b"));
    assert_eq!(a.gets.load(Ordering::SeqCst), 2, "an answer cleared b");
    assert_eq!(b_asked.load(Ordering::SeqCst), 3);

    edge.shutdown().await;
}

/// An origin in back-off is still tried, after the others: here the only
/// other one has a certificate the site refuses (moves on, no back-off).
#[tokio::test(flavor = "multi_thread")]
async fn an_origin_in_back_off_comes_last() {
    let (_dir, config, store) = start().await;
    let (first, asked) = picky("first", |_, n| n == 0).await;
    let (untrusted, handshakes) = untrusted().await;
    add_site(
        &store,
        "web",
        format!("http://{first}"),
        &[format!("https://{untrusted}")],
        false,
    )
    .await;
    let edge = mycel::Edge::start(&config, store).await.unwrap();
    let client: TestClient = Client::builder(TokioExecutor::new()).build_http();

    // Dropped (back-off), then the refused certificate (526).
    let (status, _, _) = call(&client, edge.http_addr, "GET", "web.test", "").await;
    assert_eq!(status.as_u16(), 526);
    // The untrusted origin first now, then the origin in back-off answers.
    let (status, _, body) = call(&client, edge.http_addr, "GET", "web.test", "").await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, "first"));
    assert_eq!(handshakes.load(Ordering::SeqCst), 2);
    assert_eq!(asked.load(Ordering::SeqCst), 2);

    edge.shutdown().await;
}

/// Back-off is per site: an origin that fails one site's requests (its
/// Host here) still comes first for another site's. A certificate the
/// site's TLS settings refuse moves on, but puts nothing in back-off.
#[tokio::test(flavor = "multi_thread")]
async fn back_off_is_per_site_and_not_for_certificates() {
    let (_dir, config, store) = start().await;
    let (shared, asked) = picky("shared", |host, _| host == "x.test").await;
    let fallback = origin("fallback", 200).await;
    let fallback = format!("http://{}", fallback.addr);
    for name in ["x", "s"] {
        add_site(
            &store,
            name,
            format!("http://{shared}"),
            std::slice::from_ref(&fallback),
            false,
        )
        .await;
    }
    let (untrusted, handshakes) = untrusted().await;
    add_site(
        &store,
        "strict",
        format!("https://{untrusted}"),
        std::slice::from_ref(&fallback),
        false,
    )
    .await;
    let edge = mycel::Edge::start(&config, store).await.unwrap();
    let client: TestClient = Client::builder(TokioExecutor::new()).build_http();

    let (status, _, body) = call(&client, edge.http_addr, "GET", "x.test", "").await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, "fallback GET 0"));
    for _ in 0..2 {
        let (status, _, body) = call(&client, edge.http_addr, "GET", "s.test", "").await;
        assert_eq!((status, body.as_str()), (StatusCode::OK, "shared"));
    }
    assert_eq!(asked.load(Ordering::SeqCst), 3);

    for round in 1..=2 {
        let (status, _, body) = call(&client, edge.http_addr, "GET", "strict.test", "").await;
        assert_eq!((status, body.as_str()), (StatusCode::OK, "fallback GET 0"));
        assert_eq!(handshakes.load(Ordering::SeqCst), round, "tried first");
    }

    edge.shutdown().await;
}

/// An HTTPS origin with a self-signed certificate (refused unless a
/// site's settings say otherwise); counts the connections.
async fn untrusted() -> (SocketAddr, Arc<AtomicUsize>) {
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["origin.test".to_owned()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let key = rustls::pki_types::PrivateKeyDer::from(rustls::pki_types::PrivatePkcs8KeyDer::from(
        key.serialize_der(),
    ));
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let accepted = count.clone();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            accepted.fetch_add(1, Ordering::SeqCst);
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let _ = acceptor.accept(tcp).await;
            });
        }
    });
    (addr, count)
}
