//! Access rules end to end: an edge (`role = "all"`) in front of a plain
//! HTTP origin and a Pages version blocks, allows and rate-limits by path,
//! method, client address and User-Agent before redirects, the cache,
//! Pages and the origin; answers 403/429 pages; counts them in the stats.
//! (Countries with a GeoIP database: `visitor`'s unit tests.)

use std::{
    convert::Infallible,
    net::SocketAddr,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{
    HeaderMap, Method, Request, Response, StatusCode, body::Incoming, service::service_fn,
};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::{TokioExecutor, TokioIo},
    server::conn::auto,
};
use mycel::store::{DEFAULT_OWNER, SiteSpec, Store};
use mycel_api::types::{
    AccessAction, AccessRule, HtmlHandling, NotFoundHandling, StatsQuery, TopDim, TopOrder,
    TopQuery,
};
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

/// Counts its requests; `/cached` is fresh for a minute, the rest
/// `no-store`. Answers `origin <method> <path>`.
async fn origin() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let seen = count.clone();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            let seen = seen.clone();
            tokio::spawn(async move {
                let service = service_fn(move |request: Request<Incoming>| {
                    let seen = seen.clone();
                    async move {
                        seen.fetch_add(1, Ordering::SeqCst);
                        let path = request.uri().path().to_owned();
                        let cache = match path.as_str() {
                            "/cached" => "public, max-age=60",
                            _ => "no-store",
                        };
                        let response = Response::builder()
                            .header("cache-control", cache)
                            .body(Full::new(Bytes::from(format!(
                                "origin {} {path}",
                                request.method()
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
    (addr, count)
}

async fn add_site(store: &Store, name: &str, origin: &str, rules: Vec<AccessRule>) -> Uuid {
    store
        .create_site(
            DEFAULT_OWNER,
            SiteSpec {
                name: name.into(),
                hostnames: vec![format!("{name}.test")],
                origin: Some(origin.parse().unwrap()),
                origin_tls: Default::default(),
                owner_hints: None,
                cache: true,
                cache_rules: Vec::new(),
                https_redirect: false,
                canonical_hostname: None,
                header_rules: Vec::new(),
                fallback_origins: Vec::new(),
                rules,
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

fn rule(path: &str, action: AccessAction) -> AccessRule {
    AccessRule::new(path, action)
}

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| s.to_string()).collect()
}

struct Answer {
    status: StatusCode,
    headers: HeaderMap,
    body: String,
}

struct Visitor {
    client: Client<HttpConnector, Full<Bytes>>,
    edge: SocketAddr,
}

impl Visitor {
    async fn send(
        &self,
        method: Method,
        host: &str,
        path: &str,
        headers: &[(&str, &str)],
    ) -> Answer {
        let mut request = Request::builder()
            .method(method)
            .uri(format!("http://{}{path}", self.edge))
            .header("host", host);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let response = self
            .client
            .request(request.body(Full::new(Bytes::new())).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        Answer {
            status,
            headers,
            body: String::from_utf8_lossy(&body).into_owned(),
        }
    }

    async fn get(&self, host: &str, path: &str) -> Answer {
        self.send(Method::GET, host, path, &[]).await
    }
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

#[tokio::test(flavor = "multi_thread")]
async fn rules_block_allow_and_limit_before_cache_pages_and_origin() {
    let dir = TempDir(std::env::temp_dir().join(format!("mycel-access-{}", Uuid::new_v4())));
    let config: mycel::Config = toml::from_str(&format!(
        r#"
        pop = "test"
        state_dir = "{}"
        tunnel_listen = "127.0.0.1:0"
        http_listen = "127.0.0.1:0"
        https_listen = "127.0.0.1:0"
        "#,
        dir.0.join("state").display()
    ))
    .unwrap();
    let store = config.open_store().await.unwrap();
    let (origin, asked) = origin().await;
    let origin = format!("http://{origin}");

    let mut by_ip = rule("/mine/*", AccessAction::Block);
    // The test client: 127.0.0.1 (or ::1).
    by_ip.ips = strings(&["127.0.0.0/8", "::1"]);
    let mut elsewhere = rule("/theirs/*", AccessAction::Block);
    elsewhere.ips = strings(&["203.0.113.0/24"]);
    let mut login = rule("/login", AccessAction::RateLimit);
    login.methods = strings(&["POST"]);
    login.rate = Some("2/2s".parse().unwrap());
    let mut bot = rule("*", AccessAction::Block);
    bot.user_agent = Some("BadBot".into());
    // No GeoIP database on this edge: a country never matches.
    let mut country = rule("*", AccessAction::Block);
    country.countries = strings(&["XX"]);
    let web = add_site(
        &store,
        "web",
        &origin,
        vec![
            rule("/admin/health", AccessAction::Allow),
            rule("/admin/*", AccessAction::Block),
            by_ip,
            elsewhere,
            login,
            bot.clone(),
            country,
        ],
    )
    .await;
    let mut pages_bot = bot;
    pages_bot.path = "/*".into();
    add_site(&store, "pages", &origin, vec![pages_bot]).await;

    let edge = mycel::Edge::start(&config, store.clone()).await.unwrap();
    let v = Visitor {
        client: Client::builder(TokioExecutor::new()).build_http(),
        edge: edge.http_addr,
    };

    // Allow before block; block by path; the rest passes.
    let a = v.get("web.test", "/admin/health").await;
    assert_eq!(
        (a.status, a.body.as_str()),
        (StatusCode::OK, "origin GET /admin/health")
    );
    let before = asked.load(Ordering::SeqCst);
    let a = v.get("web.test", "/admin/users").await;
    assert_eq!(a.status, StatusCode::FORBIDDEN);
    assert_eq!(a.headers["cache-control"], "no-store");
    assert!(a.headers.get("retry-after").is_none());
    assert!(a.body.starts_with("403 Access denied\n"), "{}", a.body);
    assert!(
        a.body
            .contains("This site does not allow this request from your network or location.")
    );
    assert!(!a.body.contains("rule"), "no rule details: {}", a.body);
    assert!(a.body.contains(a.headers["x-mycel-id"].to_str().unwrap()));
    assert_eq!(
        asked.load(Ordering::SeqCst),
        before,
        "the origin is not asked"
    );
    // The decoded path is matched.
    let a = v.get("web.test", "/%61dmin/users").await;
    assert_eq!(a.status, StatusCode::FORBIDDEN);
    // Empty segments (also a decoded `%2F`) do not dodge it.
    for path in ["//admin/users", "/%2Fadmin/users", "/admin//users"] {
        assert_eq!(
            v.get("web.test", path).await.status,
            StatusCode::FORBIDDEN,
            "{path}"
        );
    }
    assert_eq!(v.get("web.test", "/").await.status, StatusCode::OK);

    // Browsers get the HTML page.
    let a = v
        .send(
            Method::GET,
            "web.test",
            "/admin/x",
            &[("accept", "text/html")],
        )
        .await;
    assert_eq!(a.status, StatusCode::FORBIDDEN);
    assert!(
        a.headers["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/html")
    );
    assert!(a.body.starts_with("<!doctype html>"));
    assert!(a.body.contains("<h1>Access denied</h1>"), "{}", a.body);

    // By client address.
    assert_eq!(
        v.get("web.test", "/mine/x").await.status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(v.get("web.test", "/theirs/x").await.status, StatusCode::OK);

    // Cached content is blocked too: the check comes before the cache.
    let a = v.get("web.test", "/cached").await;
    assert_eq!(a.headers["x-mycel-cache"], "MISS");
    let a = v.get("web.test", "/cached").await;
    assert_eq!(a.headers["x-mycel-cache"], "HIT");
    let bad = [("user-agent", "Mozilla/5.0 (compatible; BadBot/1.0)")];
    let a = v.send(Method::GET, "web.test", "/cached", &bad).await;
    assert_eq!(a.status, StatusCode::FORBIDDEN);
    assert!(a.headers.get("x-mycel-cache").is_none());

    // Rate limit: POST /login twice per 2 s per client; GET is not limited.
    let post = || v.send(Method::POST, "web.test", "/login", &[]);
    assert_eq!(post().await.status, StatusCode::OK);
    assert_eq!(post().await.status, StatusCode::OK);
    let a = post().await;
    assert_eq!(a.status, StatusCode::TOO_MANY_REQUESTS);
    let retry: u64 = a.headers["retry-after"].to_str().unwrap().parse().unwrap();
    assert!((1..=2).contains(&retry), "{retry}");
    assert_eq!(a.headers["cache-control"], "no-store");
    assert!(a.body.starts_with("429 Too many requests\n"), "{}", a.body);
    assert!(
        a.body.contains(&format!(
            "You sent too many requests to this site. Try again in {retry} second"
        )),
        "{}",
        a.body
    );
    assert_eq!(v.get("web.test", "/login").await.status, StatusCode::OK);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(post().await.status, StatusCode::OK, "one back after 1 s");

    // A site served by Pages: blocked before the files.
    let out = dir.0.join("out");
    std::fs::create_dir_all(&out).unwrap();
    std::fs::write(out.join("index.html"), b"<h1>pages</h1>").unwrap();
    let api = mycel::api::Api::new(store.clone()).router();
    let cli = mycel::client::Client::InProcess(api);
    let base = format!("/v1/owners/{DEFAULT_OWNER}/sites/pages/pages");
    let files = mycel::deploy::collect_files(&out).unwrap();
    let assets = mycel::deploy::Assets {
        directory: PathBuf::from("out"),
        not_found_handling: NotFoundHandling::Page404,
        html_handling: HtmlHandling::default(),
        markdown_negotiation: false,
    };
    mycel::deploy::deploy(&cli, &base, &files, &assets)
        .await
        .unwrap();
    let mut served = false;
    for _ in 0..100 {
        let a = v.get("pages.test", "/").await;
        if a.headers.contains_key("x-mycel-pages") {
            assert_eq!(a.body, "<h1>pages</h1>");
            served = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(served, "the Pages version never served");
    let a = v.send(Method::GET, "pages.test", "/", &bad).await;
    assert_eq!(a.status, StatusCode::FORBIDDEN);
    assert!(a.headers.get("x-mycel-pages").is_none());

    // Counted per site: 403s and 429s are 4xx, `blocked` and
    // `rate_limited` in the status list.
    tokio::time::sleep(Duration::from_millis(100)).await;
    edge.flush_stats().await;
    let only_web = StatsQuery {
        sites: vec![web],
        ..StatsQuery::default()
    };
    let stats = store
        .edge_stats(DEFAULT_OWNER, &only_web, now() + 60)
        .await
        .unwrap();
    let t = &stats.totals;
    assert_eq!((t.s4xx, t.edge_errors), (9, 0), "{t:?}");
    let top = store
        .edge_top(
            DEFAULT_OWNER,
            &only_web,
            &TopQuery {
                dim: TopDim::Status,
                by: TopOrder::Requests,
                limit: None,
            },
            now() + 60,
        )
        .await
        .unwrap();
    let statuses: Vec<_> = top
        .entries
        .iter()
        .map(|e| (e.key.as_str(), e.counts.requests))
        .collect();
    assert!(statuses.contains(&("blocked", 8)), "{statuses:?}");
    assert!(statuses.contains(&("rate_limited", 1)), "{statuses:?}");

    edge.shutdown().await;
}

/// Answers `host <Host it got>`.
async fn host_echo() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            tokio::spawn(async move {
                let service = service_fn(|request: Request<Incoming>| async move {
                    let host = request
                        .headers()
                        .get_all("host")
                        .iter()
                        .map(|host| host.to_str().unwrap().to_owned())
                        .collect::<Vec<_>>()
                        .join(",");
                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(format!(
                        "host {host}"
                    )))))
                });
                let _ = auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tcp), service)
                    .await;
            });
        }
    });
    addr
}

/// What the edge answers to `raw` (HTTP/1.1): the head and a body of
/// `content-length`.
async fn raw_answer(edge: SocketAddr, raw: &str) -> String {
    let mut tcp = TcpStream::connect(edge).await.unwrap();
    tcp.write_all(raw.as_bytes()).await.unwrap();
    let mut answer = Vec::new();
    let whole = |answer: &[u8]| {
        let text = String::from_utf8_lossy(answer).to_ascii_lowercase();
        let Some((head, body)) = text.split_once("\r\n\r\n") else {
            return false;
        };
        let length = head
            .lines()
            .find_map(|line| line.strip_prefix("content-length:"))
            .map_or(0, |length| length.trim().parse().unwrap());
        body.len() >= length
    };
    while !whole(&answer) {
        let mut chunk = [0; 4096];
        let n = tokio::time::timeout(Duration::from_secs(5), tcp.read(&mut chunk))
            .await
            .expect("answered in time")
            .unwrap();
        assert!(n > 0, "closed early: {}", String::from_utf8_lossy(&answer));
        answer.extend_from_slice(&chunk[..n]);
    }
    String::from_utf8_lossy(&answer).into_owned()
}

/// The rules hold for h2 requests and WebSocket handshakes, and a `Host`
/// other than the request target's authority (an absolute-form target,
/// h2's `:authority`) neither picks the rules nor reaches the origin: the
/// origin gets the authority the edge routed by.
#[tokio::test(flavor = "multi_thread")]
async fn rules_hold_for_h2_upgrades_and_the_routed_host() {
    let dir = TempDir(std::env::temp_dir().join(format!("mycel-access-{}", Uuid::new_v4())));
    let config: mycel::Config = toml::from_str(&format!(
        r#"
        pop = "test"
        state_dir = "{}"
        tunnel_listen = "127.0.0.1:0"
        http_listen = "127.0.0.1:0"
        https_listen = "127.0.0.1:0"
        "#,
        dir.0.join("state").display()
    ))
    .unwrap();
    let store = config.open_store().await.unwrap();
    // One origin behind both: what it serves depends on the Host it gets.
    let origin = format!("http://{}", host_echo().await);
    add_site(
        &store,
        "guarded",
        &origin,
        vec![rule("/admin/*", AccessAction::Block)],
    )
    .await;
    add_site(&store, "open", &origin, Vec::new()).await;
    let edge = mycel::Edge::start(&config, store).await.unwrap();

    // h2 (prior knowledge): the rules of `:authority`'s site; the origin
    // gets `:authority` as Host, not the `host` field next to it.
    let tcp = TcpStream::connect(edge.http_addr).await.unwrap();
    let (mut h2, connection) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tcp))
            .await
            .unwrap();
    tokio::spawn(connection);
    let mut h2_get = async |uri: &str, host: Option<&str>| {
        let mut request = Request::builder().uri(uri);
        if let Some(host) = host {
            request = request.header("host", host);
        }
        let response = h2
            .send_request(request.body(Full::new(Bytes::new())).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, String::from_utf8_lossy(&body).into_owned())
    };
    let (status, _) = h2_get("http://guarded.test/admin/x", None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = h2_get("http://guarded.test/admin/x", Some("open.test")).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, body) = h2_get("http://open.test/admin/x", Some("guarded.test")).await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, "host open.test"));

    // HTTP/1.1 with an absolute-form target: the same.
    let answer = raw_answer(
        edge.http_addr,
        "GET http://guarded.test/admin/x HTTP/1.1\r\nHost: open.test\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(answer.starts_with("HTTP/1.1 403 "), "{answer}");
    let answer = raw_answer(
        edge.http_addr,
        "GET http://open.test/admin/x HTTP/1.1\r\nHost: guarded.test\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
    assert!(answer.ends_with("\r\n\r\nhost open.test"), "{answer}");

    // A WebSocket handshake is checked like any request.
    let answer = raw_answer(
        edge.http_addr,
        "GET /admin/socket HTTP/1.1\r\nHost: guarded.test\r\nConnection: Upgrade\r\nUpgrade: \
         websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: \
         13\r\n\r\n",
    )
    .await;
    assert!(answer.starts_with("HTTP/1.1 403 "), "{answer}");

    edge.shutdown().await;
}
