use std::{net::SocketAddr, time::Duration};

use axum::{
    Router,
    body::Body as AxumBody,
    http::{Method, Request, StatusCode},
};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

use super::{
    super::{Caller, Scope},
    *,
};
use crate::store::{NewToken, Store, testing};

const REMOTE: Caller = Caller::Remote(SocketAddr::new(
    std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
    1,
));

async fn get(router: &Router, token: &str, path: &str) -> (StatusCode, Value) {
    let mut request = Request::builder()
        .method(Method::GET)
        .uri(path)
        .header("authorization", format!("Bearer {token}"))
        .body(AxumBody::empty())
        .unwrap();
    request.extensions_mut().insert(REMOTE);
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap())
}

async fn token(store: &Store, owner: Option<&str>) -> String {
    store
        .create_token(NewToken {
            name: "test".into(),
            owner: owner.map(Into::into),
            scopes: vec![Scope::SitesRead],
            expires_at: None,
            created_by: "local".into(),
        })
        .await
        .unwrap()
        .1
}

fn site(name: &str) -> crate::store::SiteSpec {
    testing::site_spec(
        name,
        &[&format!("{name}.example.com")],
        "http://192.0.2.1:80",
    )
}

fn kinds_and_owners(page: &Value) -> Vec<(String, String)> {
    page["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            (
                e["kind"].as_str().unwrap().to_owned(),
                e["owner"].as_str().unwrap_or("").to_owned(),
            )
        })
        .collect()
}

#[tokio::test]
async fn owner_tokens_see_their_owners_events() {
    for test in testing::all().await {
        let store = &test.store;
        let router = Api::new(store.clone()).router();
        let acme = token(store, Some("acme")).await;
        let any = token(store, None).await;
        store.create_site("acme", site("web")).await.unwrap();
        store.create_site("other", site("api")).await.unwrap();
        store.create_tunnel("other", "app").await.unwrap();

        let (status, page) = get(&router, &acme, "/v1/owners/acme/events").await;
        assert_eq!(status, StatusCode::OK, "{page}");
        assert_eq!(
            kinds_and_owners(&page),
            [("site.created".to_owned(), "acme".to_owned())]
        );
        assert_eq!(page["events"][0]["data"], json!({"name": "web"}));
        let (status, _) = get(&router, &acme, "/v1/owners/other/events").await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _) = get(&router, &acme, "/v1/events").await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        let (status, page) = get(&router, &any, "/v1/events").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            kinds_and_owners(&page),
            [
                ("site.created".to_owned(), "acme".to_owned()),
                ("site.created".to_owned(), "other".to_owned()),
                ("tunnel.created".to_owned(), "other".to_owned()),
            ]
        );
        let (_, other) = get(&router, &any, "/v1/owners/other/events?kinds=tunnel.").await;
        assert_eq!(
            kinds_and_owners(&other),
            [("tunnel.created".to_owned(), "other".to_owned())]
        );

        // Page by page with the cursor.
        let (_, first) = get(&router, &any, "/v1/events?limit=2").await;
        assert_eq!(first["events"].as_array().unwrap().len(), 2);
        let cursor = first["cursor"].as_str().unwrap();
        assert_eq!(cursor, first["events"][1]["cursor"]);
        let (_, rest) = get(&router, &any, &format!("/v1/events?after={cursor}")).await;
        assert_eq!(
            kinds_and_owners(&rest),
            [("tunnel.created".to_owned(), "other".to_owned())]
        );
        let (_, head) = get(&router, &any, "/v1/events?after=head&wait=30").await;
        assert_eq!(head["events"], json!([]));
        assert_eq!(head["cursor"], rest["cursor"]);
    }
}

#[tokio::test]
async fn bad_and_expired_queries() {
    let test = testing::sqlite().await;
    let store = &test.store;
    let router = Api::new(store.clone()).router();
    let any = token(store, None).await;
    for query in [
        "after=nonsense",
        "after=x.y",
        "limit=0",
        "limit=many",
        "wait=-1",
        "kinds=Site.",
    ] {
        let (status, body) = get(&router, &any, &format!("/v1/events?{query}")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{query}: {body}");
        assert_eq!(body["code"], "bad_request");
    }
    let foreign = "/v1/events?after=00000000-0000-0000-0000-000000000000.1";
    let (status, body) = get(&router, &any, foreign).await;
    assert_eq!(status, StatusCode::GONE);
    assert_eq!(body["code"], "cursor_expired");
    // Capped, not refused.
    let (status, _) = get(&router, &any, "/v1/events?limit=5000&after=head&wait=999").await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn a_long_poll_wakes_on_a_write_and_times_out_empty() {
    for test in testing::all().await {
        let store = &test.store;
        let router = Api::new(store.clone()).router();
        let any = token(store, None).await;
        let (_, head) = get(&router, &any, "/v1/events?after=head").await;
        let cursor = head["cursor"].as_str().unwrap().to_owned();

        // Nothing comes: an empty page after the wait, the same cursor.
        let started = std::time::Instant::now();
        let (status, page) = get(&router, &any, &format!("/v1/events?after={cursor}&wait=1")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(started.elapsed() >= Duration::from_secs(1));
        assert_eq!(page, json!({"events": [], "cursor": cursor}));

        // A write while waiting answers at once.
        let waiting = {
            let router = router.clone();
            let any = any.clone();
            let path = format!("/v1/events?after={cursor}&wait=30&kinds=site.");
            tokio::spawn(async move { get(&router, &any, &path).await })
        };
        tokio::time::sleep(Duration::from_millis(200)).await;
        let started = std::time::Instant::now();
        // Skipped by the filter: the poll goes on waiting.
        store.create_tunnel("acme", "app").await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!waiting.is_finished());
        store.create_site("acme", site("web")).await.unwrap();
        let (status, page) = waiting.await.unwrap();
        assert_eq!(status, StatusCode::OK);
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_eq!(
            kinds_and_owners(&page),
            [("site.created".to_owned(), "acme".to_owned())]
        );

        // Only skipped events while waiting: empty, but past them.
        let cursor = page["cursor"].as_str().unwrap().to_owned();
        let waiting = {
            let router = router.clone();
            let any = any.clone();
            let path = format!("/v1/events?after={cursor}&wait=1&kinds=site.");
            tokio::spawn(async move { get(&router, &any, &path).await })
        };
        tokio::time::sleep(Duration::from_millis(100)).await;
        store.create_tunnel("acme", "db").await.unwrap();
        let (_, page) = waiting.await.unwrap();
        assert_eq!(page["events"], json!([]));
        let (_, head) = get(&router, &any, "/v1/events?after=head").await;
        assert_eq!(page["cursor"], head["cursor"]);
        assert_ne!(page["cursor"], json!(cursor));
    }
}
