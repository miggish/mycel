//! A paused owner's sites answer the edge's "paused" page: no origin, no
//! redirect, not counted; once unpaused, they serve again.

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
use mycel::store::{DEFAULT_OWNER, SiteSpec, now};
use mycel_api::types::StatsQuery;
use tokio::net::TcpListener;
use uuid::Uuid;

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// An origin that counts its requests.
async fn origin(hits: Arc<AtomicUsize>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            let hits = hits.clone();
            tokio::spawn(async move {
                let service = service_fn(move |_: Request<Incoming>| {
                    let hits = hits.clone();
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from("origin"))))
                    }
                });
                let _ = auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tcp), service)
                    .await;
            });
        }
    });
    addr
}

async fn get(
    client: &Client<HttpConnector, Full<Bytes>>,
    edge: SocketAddr,
    host: &str,
) -> (StatusCode, String) {
    let request = Request::builder()
        .uri(format!("http://{edge}/"))
        .header("host", host)
        .header("accept", "text/plain")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let response = client.request(request).await.unwrap();
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8(body.to_vec()).unwrap())
}

/// Asks until `host` answers `want` (the edge reloads within a second).
async fn until(
    client: &Client<HttpConnector, Full<Bytes>>,
    edge: SocketAddr,
    host: &str,
    want: StatusCode,
) -> String {
    for _ in 0..50 {
        let (status, body) = get(client, edge, host).await;
        if status == want {
            return body;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("{host} never answered {want}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_paused_owners_site_serves_the_paused_page_uncounted() {
    let dir = TempDir(std::env::temp_dir().join(format!("mycel-paused-{}", Uuid::new_v4())));
    let hits = Arc::new(AtomicUsize::new(0));
    let origin = origin(hits.clone()).await;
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
    let site = store
        .create_site(
            DEFAULT_OWNER,
            SiteSpec {
                name: "web".into(),
                hostnames: vec!["web.test".into()],
                origin: Some(format!("http://{origin}").parse().unwrap()),
                origin_tls: Default::default(),
                owner_hints: None,
                cache: false,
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
        .id;
    let edge = mycel::Edge::start(&config, store.clone()).await.unwrap();
    let http = edge.http_addr;
    let client = Client::builder(TokioExecutor::new()).build_http();
    assert_eq!(get(&client, http, "web.test").await.0, StatusCode::OK);
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    store
        .set_owner_paused(DEFAULT_OWNER, true, Some("over quota"))
        .await
        .unwrap();
    let body = until(&client, http, "web.test", StatusCode::SERVICE_UNAVAILABLE).await;
    assert!(body.contains("Site paused"), "{body}");
    assert!(!body.contains("over quota"), "{body}");
    // Requests before the reload reached the origin; count from here.
    let served = hits.load(Ordering::SeqCst);
    for _ in 0..3 {
        assert_eq!(
            get(&client, http, "web.test").await.0,
            StatusCode::SERVICE_UNAVAILABLE
        );
    }
    // The origin is never asked while paused.
    assert_eq!(hits.load(Ordering::SeqCst), served);
    // Only what the origin served counts, not the paused pages.
    tokio::time::sleep(Duration::from_millis(100)).await;
    edge.flush_stats().await;
    // The flush delivers the current minute too, and a range ends before
    // `to`: in the minute's first second, `to = now` would leave it out.
    let query = StatsQuery {
        to: Some(now() + 60),
        ..StatsQuery::default()
    };
    let stats = store
        .edge_stats(DEFAULT_OWNER, &query, now())
        .await
        .unwrap();
    let counted: u64 = stats
        .sites
        .iter()
        .filter(|s| s.site_id == site)
        .map(|s| s.requests)
        .sum();
    assert_eq!(counted, served as u64, "{stats:?}");

    store
        .set_owner_paused(DEFAULT_OWNER, false, None)
        .await
        .unwrap();
    assert_eq!(
        until(&client, http, "web.test", StatusCode::OK).await,
        "origin"
    );
}
