//! Traffic stats end to end: an edge (`role = "all"`) in front of a plain
//! HTTP origin counts what visitors get, stores it when asked to deliver,
//! and the API answers through the typed client.

use std::{convert::Infallible, net::SocketAddr, path::PathBuf, time::Duration};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{HeaderMap, Request, Response, StatusCode, body::Incoming, service::service_fn};
use hyper_util::{
    client::legacy::{Client as HttpClient, connect::HttpConnector},
    rt::{TokioExecutor, TokioIo},
    server::conn::auto,
};
use mycel::{
    api::{Api, ApiServer},
    config::ApiConfig,
    store::{DEFAULT_OWNER, NewToken, SiteSpec, Store},
};
use mycel_api::{
    Client, Error,
    types::{EdgeCounts, Scope, StatsQuery, TopDim, TopOrder, TopQuery},
};
use tokio::net::TcpListener;
use uuid::Uuid;

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// `/cached` (fresh for a minute), `/missing` (404, not storable), else
/// `plain` (5 bytes, no-store).
async fn origin() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let service = service_fn(|request: Request<Incoming>| async move {
                    let builder = Response::builder();
                    let response = match request.uri().path() {
                        "/cached" => builder
                            .header("cache-control", "max-age=60")
                            .body(Full::new(Bytes::from("cached!"))),
                        "/missing" => builder
                            .status(StatusCode::NOT_FOUND)
                            .header("cache-control", "no-store")
                            .body(Full::new(Bytes::from("nope"))),
                        _ => builder
                            .header("cache-control", "no-store")
                            .body(Full::new(Bytes::from("plain"))),
                    };
                    Ok::<_, Infallible>(response.unwrap())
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
    origin: &str,
    cache: bool,
) -> Uuid {
    store
        .create_site(
            DEFAULT_OWNER,
            SiteSpec {
                name: name.into(),
                hostnames: hostnames.iter().map(|h| (*h).to_owned()).collect(),
                origin: Some(origin.parse().unwrap()),
                origin_tls: Default::default(),
                owner_hints: None,
                cache,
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
        .unwrap()
        .id
}

struct Visitor {
    client: HttpClient<HttpConnector, Full<Bytes>>,
    edge: SocketAddr,
}

impl Visitor {
    async fn send(&self, method: &str, host: &str, path: &str) -> (StatusCode, HeaderMap) {
        let request = Request::builder()
            .method(method)
            .uri(format!("http://{}{path}", self.edge))
            .header("host", host)
            .body(Full::new(Bytes::new()))
            .unwrap();
        let response = self.client.request(request).await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        response.into_body().collect().await.unwrap();
        (status, headers)
    }
}

fn cache_status(headers: &HeaderMap) -> &str {
    headers
        .get("x-mycel-cache")
        .map_or("-", |v| v.to_str().unwrap())
}

fn adds_up(c: &EdgeCounts) {
    assert_eq!(
        c.requests,
        c.s2xx + c.s3xx + c.s4xx + c.s5xx + c.other + c.edge_errors,
        "{c:?}"
    );
}

/// The status of an API error.
fn refused<T: std::fmt::Debug>(result: Result<T, Error>) -> u16 {
    match result {
        Err(Error::Api { status, .. }) => status,
        other => panic!("not an API error: {other:?}"),
    }
}

/// Where these tests write their API answers as samples, as hypha's e2e test does
/// too: `target/stats-samples/`. Nothing reads them automatically. mycel-api's
/// fixture tests read the checked-in copies in `crates/mycel-api/tests/fixtures/`;
/// when the stats format changes, copy the samples over by hand.
fn sample_dir() -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/stats-samples");
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[tokio::test(flavor = "multi_thread")]
async fn visitors_are_counted_per_hostname_entry() {
    let dir = TempDir(std::env::temp_dir().join(format!("mycel-stats-{}", Uuid::new_v4())));
    let config: mycel::Config = toml::from_str(&format!(
        r#"
        pop = "pop-c"
        state_dir = "{}"
        tunnel_listen = "127.0.0.1:0"
        http_listen = "127.0.0.1:0"
        https_listen = "127.0.0.1:0"
        "#,
        dir.0.display()
    ))
    .unwrap();
    let store = config.open_store().await.unwrap();
    // Tunnels on (no agent will come), as after `mycel ca init`.
    let cas = store.init_cas().await.unwrap();
    config
        .state()
        .write_server(&cas.edge, &["edge.test".into()])
        .unwrap();
    let (tunnel, _) = store.create_tunnel(DEFAULT_OWNER, "app").await.unwrap();

    let origin = format!("http://{}", origin().await);
    let web = add_site(&store, "web", &["web.test", "*.apps.test"], &origin, true).await;
    let plain = add_site(&store, "plain", &["plain.test"], &origin, false).await;
    // Nothing listens on port 1.
    add_site(&store, "down", &["down.test"], "http://127.0.0.1:1", true).await;
    add_site(&store, "tun", &["tun.test"], "tunnel:app", true).await;
    store
        .create_site(
            "other",
            SiteSpec {
                name: "theirs".into(),
                hostnames: vec!["theirs.test".into()],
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

    let edge = mycel::Edge::start(&config, store.clone()).await.unwrap();
    let v = Visitor {
        client: HttpClient::builder(TokioExecutor::new()).build_http(),
        edge: edge.http_addr,
    };
    let expect = [
        ("GET", "web.test", "/cached", 200, "MISS"),
        ("GET", "web.test", "/cached", 200, "HIT"),
        ("GET", "a.apps.test", "/cached", 200, "MISS"),
        ("GET", "b.apps.test", "/missing", 404, "UNCACHEABLE"),
        ("POST", "web.test", "/plain", 200, "BYPASS"),
        // The cache is off for the site: no cache results.
        ("GET", "plain.test", "/plain", 200, "BYPASS"),
        ("GET", "plain.test", "/plain", 200, "BYPASS"),
        ("GET", "down.test", "/", 502, "-"),
        ("GET", "tun.test", "/", 502, "-"),
        ("GET", "theirs.test", "/", 200, "UNCACHEABLE"),
        // Not counted: no site, and ACME challenges.
        ("GET", "unknown.test", "/", 421, "-"),
        (
            "GET",
            "web.test",
            "/.well-known/acme-challenge/nope",
            404,
            "-",
        ),
        // A name below the wildcard's one label: no site either.
        ("GET", "x.y.apps.test", "/", 421, "-"),
    ];
    for (method, host, path, status, cache) in expect {
        let (got, headers) = v.send(method, host, path).await;
        assert_eq!(
            (got.as_u16(), cache_status(&headers)),
            (status, cache),
            "{method} {host}{path}"
        );
        // Counting keeps the body's length: hyper still sends it.
        assert!(
            headers.contains_key("content-length"),
            "{method} {host}{path}: {headers:?}"
        );
    }
    // Bodies are counted when they end.
    tokio::time::sleep(Duration::from_millis(100)).await;
    edge.flush_stats().await;
    // Nothing new: a second delivery changes nothing.
    edge.flush_stats().await;

    let dir_api = dir.0.join("api");
    std::fs::create_dir_all(&dir_api).unwrap();
    let api_config = ApiConfig {
        listen: Some("127.0.0.1:0".parse().unwrap()),
        socket: Some(dir_api.join("api.sock")),
        tls_cert: None,
        tls_key: None,
    };
    let server = ApiServer::start(
        Api::new(store.clone()),
        &api_config,
        &dir_api.join("api.sock"),
    )
    .await
    .unwrap();
    let (_, secret) = store
        .create_token(NewToken {
            name: "stats".into(),
            owner: Some(DEFAULT_OWNER.into()),
            scopes: vec![Scope::SitesRead, Scope::TunnelsRead],
            expires_at: None,
            created_by: "local".into(),
        })
        .await
        .unwrap();
    let client = Client::builder(format!("http://{}", server.tcp_addr.unwrap()))
        .token(secret)
        .build()
        .unwrap();

    // The flush delivers the current minute too, and a range ends before
    // `to`: in the minute's first second, `to = now` would leave it out.
    let all = StatsQuery {
        to: Some(mycel::store::now() + 60),
        ..StatsQuery::default()
    };
    let stats = client.edge_stats(DEFAULT_OWNER, &all).await.unwrap();
    let t = &stats.totals;
    adds_up(t);
    assert_eq!(t.requests, 9, "{t:?}");
    assert_eq!((t.s2xx, t.s4xx, t.s5xx, t.edge_errors), (6, 1, 0, 2));
    assert_eq!((t.hit, t.stale, t.revalidated, t.miss), (1, 0, 0, 2));
    assert_eq!((t.uncacheable, t.bypass), (1, 1));
    // MISS, MISS, /missing, the POST, plain twice; not the failures.
    assert_eq!(t.origin_time.as_ref().unwrap().count, 6);
    for point in &stats.series {
        adds_up(&point.counts);
        assert_eq!(point.t % stats.step, 0);
    }
    assert_eq!(stats.pops.len(), 1);
    assert_eq!(stats.pops[0].pop, "pop-c");
    assert_eq!(stats.pops[0].requests, 9);

    let entry = |name: &str| {
        stats
            .hostnames
            .iter()
            .find(|h| h.hostname == name)
            .unwrap_or_else(|| panic!("no entry {name}: {:?}", stats.hostnames))
    };
    assert_eq!(entry("web.test").requests, 3);
    assert_eq!(entry("*.apps.test").requests, 2);
    assert_eq!(entry("*.apps.test").site_id, web);
    // "plain" twice.
    assert_eq!(entry("plain.test").bytes_out, 10);
    assert!(
        stats
            .hostnames
            .iter()
            .all(|h| !h.hostname.ends_with(".apps.test") || h.hostname.starts_with('*'))
    );
    assert!(stats.hostnames.iter().all(|h| h.hostname != "theirs.test"));
    let site = |id: Uuid| stats.sites.iter().find(|s| s.site_id == id).unwrap();
    assert_eq!(site(web).requests, 5);
    assert_eq!((site(web).hit, site(web).miss), (1, 2));
    assert_eq!(
        (site(plain).requests, site(plain).hit, site(plain).miss),
        (2, 0, 0)
    );
    assert_eq!(stats.sites[0].site, "web", "busiest first");
    assert!(t.bytes_out >= 10 + 7 * 3 + 4 + 5, "{t:?}");
    // From the origin: the fills, /missing, the POST and plain twice.
    assert_eq!(t.bytes_in, 7 * 2 + 4 + 5 + 5 * 2);

    // One site, its wildcard entry only.
    let only = StatsQuery {
        sites: vec![web],
        hostnames: vec!["*.apps.test".into()],
        step: Some(3600),
        ..all.clone()
    };
    let wild = client.edge_stats(DEFAULT_OWNER, &only).await.unwrap();
    assert_eq!(wild.totals.requests, 2);
    assert_eq!(wild.step, 3600);
    assert_eq!(wild.from % 3600, 0);
    assert_eq!(wild.series.len(), 1, "hour rows follow the minutes");
    assert_eq!(wild.series[0].counts.requests, 2);

    // Errors: a foreign site, a bad step, another owner.
    let foreign = store.list_sites("other").await.unwrap()[0].id;
    let foreign_site = StatsQuery {
        sites: vec![foreign],
        ..StatsQuery::default()
    };
    assert_eq!(
        refused(client.edge_stats(DEFAULT_OWNER, &foreign_site).await),
        404
    );
    let bad_step = StatsQuery {
        step: Some(61),
        ..StatsQuery::default()
    };
    assert_eq!(
        refused(client.edge_stats(DEFAULT_OWNER, &bad_step).await),
        400
    );
    assert_eq!(
        refused(client.edge_stats("other", &StatsQuery::default()).await),
        403
    );

    // The tunnel had no agent: one request, failed.
    let tunnel_stats = client
        .tunnel_stats(DEFAULT_OWNER, "app", &all)
        .await
        .unwrap();
    assert_eq!(tunnel_stats.totals.requests, 1);
    assert_eq!(tunnel_stats.totals.errors, 1);
    let by_id = client
        .tunnel_stats(DEFAULT_OWNER, &tunnel.id.to_string(), &all)
        .await
        .unwrap();
    assert_eq!(by_id, tunnel_stats);
    assert_eq!(
        refused(
            client
                .tunnel_stats(DEFAULT_OWNER, "nope", &StatsQuery::default())
                .await
        ),
        404
    );

    // Top lists: the web site's paths, everyone's statuses and agents.
    let top = |dim, by| TopQuery {
        dim,
        by,
        limit: None,
    };
    let web_only = StatsQuery {
        sites: vec![web],
        ..all.clone()
    };
    let paths = client
        .edge_top(
            DEFAULT_OWNER,
            &web_only,
            &top(TopDim::Path, TopOrder::Requests),
        )
        .await
        .unwrap();
    let keys = |t: &mycel_api::types::EdgeTop| {
        t.entries
            .iter()
            .map(|e| (e.key.clone(), e.counts.requests))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        keys(&paths),
        [
            ("/cached".into(), 3),
            ("/missing".into(), 1),
            ("/plain".into(), 1)
        ]
    );
    let cached = &paths.entries[0].counts;
    assert_eq!((cached.hit, cached.miss), (1, 2));
    assert_eq!(cached.origin_time.as_ref().unwrap().count, 2);
    assert!(cached.bytes_out >= 7 * 3, "{cached:?}");
    let uncached = client
        .edge_top(
            DEFAULT_OWNER,
            &web_only,
            &top(TopDim::Path, TopOrder::Uncached),
        )
        .await
        .unwrap();
    assert_eq!(
        keys(&uncached),
        [
            ("/cached".into(), 3),
            ("/missing".into(), 1),
            ("/plain".into(), 1)
        ]
    );
    let statuses = client
        .edge_top(
            DEFAULT_OWNER,
            &all,
            &top(TopDim::Status, TopOrder::Requests),
        )
        .await
        .unwrap();
    assert_eq!(
        keys(&statuses),
        [("200".into(), 6), ("edge".into(), 2), ("404".into(), 1)]
    );
    let agents = client
        .edge_top(DEFAULT_OWNER, &all, &top(TopDim::Agent, TopOrder::Requests))
        .await
        .unwrap();
    assert_eq!(keys(&agents), [("(none)".into(), 9)]);
    assert_eq!(
        refused(
            client
                .edge_top(
                    DEFAULT_OWNER,
                    &foreign_site,
                    &top(TopDim::Path, TopOrder::Requests)
                )
                .await
        ),
        404
    );
    std::fs::write(
        sample_dir().join("edge_top.json"),
        serde_json::to_string_pretty(&paths).unwrap(),
    )
    .unwrap();

    // The same bytes per owner and day (usage): a token for any owner.
    let now = mycel::store::now();
    store.rollup_usage(now).await.unwrap();
    let today = mycel::store::day_of(now);
    let (from, to) = (
        mycel::store::format_day(today - mycel::store::DAY),
        mycel::store::format_day(today),
    );
    assert_eq!(refused(client.usage(&from, &to).await), 403);
    let (_, usage_token) = store
        .create_token(NewToken {
            name: "usage".into(),
            owner: None,
            scopes: vec![Scope::SitesRead],
            expires_at: None,
            created_by: "local".into(),
        })
        .await
        .unwrap();
    let usage = client
        .with_token(&usage_token)
        .usage(&from, &to)
        .await
        .unwrap();
    let mine: Vec<_> = usage
        .days
        .iter()
        .filter(|d| d.owner == DEFAULT_OWNER)
        .collect();
    assert_eq!(
        mine.iter().map(|d| d.bytes_out).sum::<u64>(),
        t.bytes_out,
        "{usage:?}"
    );
    assert_eq!(mine.iter().map(|d| d.requests).sum::<u64>(), 9);
    assert!(usage.days.iter().any(|d| d.owner == "other"));
    assert!(
        usage
            .days
            .iter()
            .all(|d| d.day != from || d.is_final == (now >= today + 7200))
    );
    assert!(usage.days.iter().all(|d| d.day != to || !d.is_final));
    assert_eq!(
        refused(client.with_token(&usage_token).usage(&to, &from).await),
        400
    );
    std::fs::write(
        sample_dir().join("usage_days.json"),
        serde_json::to_string_pretty(&usage).unwrap(),
    )
    .unwrap();

    std::fs::write(
        sample_dir().join("edge_stats.json"),
        serde_json::to_string_pretty(&stats).unwrap(),
    )
    .unwrap();
    server.shutdown();
    edge.shutdown().await;
}
