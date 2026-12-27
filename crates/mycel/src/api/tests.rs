use std::{net::SocketAddr, time::Duration};

use axum::{
    Router,
    body::Body as AxumBody,
    http::{Method, Request, StatusCode},
};
use http_body_util::BodyExt;
use mycel_tunnel::token::TunnelToken;
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;

use super::{sessions::group_connectors, *};
use crate::{
    store::{NewToken, SiteSpec, ZoneSpec, local_listener_key, now, testing},
    sync::{SessionInfo, StatsReport},
};

const REMOTE: Caller = Caller::Remote(SocketAddr::new(
    std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
    1,
));

async fn call(
    router: &Router,
    caller: Caller,
    token: Option<&str>,
    method: Method,
    path: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut request = Request::builder().method(method).uri(path);
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    let body = match body {
        Some(body) => {
            request = request.header("content-type", "application/json");
            AxumBody::from(body.to_string())
        }
        None => AxumBody::empty(),
    };
    let mut request = request.body(body).unwrap();
    request.extensions_mut().insert(caller);
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or_else(|_| Value::String(format!("{bytes:?}")))
    };
    (status, value)
}

async fn token(store: &Store, owner: Option<&str>, scopes: &[Scope]) -> String {
    store
        .create_token(NewToken {
            name: "test".into(),
            owner: owner.map(Into::into),
            scopes: scopes.to_vec(),
            expires_at: None,
            created_by: "local".into(),
        })
        .await
        .unwrap()
        .1
}

#[tokio::test]
async fn every_route_needs_a_token() {
    let test = testing::sqlite().await;
    let api = Api::new(test.store.clone());
    let router = api.clone().router();
    let routes = api.routes();
    assert!(routes.len() >= 20);
    for route in routes {
        let path = sample_path(route.path);
        let (status, body) = call(&router, REMOTE, None, route.method.clone(), &path, None).await;
        if route.path == "/v1/health" {
            assert_eq!(route.access, Access::Public);
            assert_eq!(status, StatusCode::OK);
        } else if route.path == "/v1/edge/enroll" {
            // The enrollment token in the body is the credential.
            assert_eq!(route.access, Access::Public);
            assert_eq!(status, StatusCode::BAD_REQUEST);
        } else {
            assert_ne!(
                route.access,
                Access::Public,
                "{} {}",
                route.method,
                route.path
            );
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{} {path}", route.method);
            assert_eq!(body["code"], "unauthorized");
        }
        let (status, _) = call(
            &router,
            REMOTE,
            Some("mycel_0123456789abcdef_00"),
            route.method.clone(),
            &path,
            None,
        )
        .await;
        if route.access != Access::Public {
            assert_eq!(status, StatusCode::UNAUTHORIZED, "bad token, {path}");
        }
    }
}

/// Owner state, limits and events: an owner-bound token reads its own
/// owner's, never the routes across owners, and sets nothing; a token for
/// any owner reaches them all (writes with `sites:write`).
#[tokio::test]
async fn owner_routes_access() {
    let test = testing::sqlite().await;
    let store = &test.store;
    let router = Api::new(store.clone()).router();
    let acme = token(store, Some("acme"), &[Scope::SitesWrite]).await;
    let any = token(store, None, &[Scope::SitesWrite]).await;
    let reader = token(store, None, &[Scope::SitesRead]).await;
    let state = json!({"state": "frozen"});
    let limits = json!({"max_sites": 1});
    let cases = [
        (Method::GET, "/v1/info", None, [true, true, true]),
        (Method::GET, "/v1/owners/acme", None, [true, true, true]),
        (Method::GET, "/v1/owners/other", None, [false, true, true]),
        (
            Method::PUT,
            "/v1/owners/acme/state",
            Some(&state),
            [false, true, false],
        ),
        (Method::GET, "/v1/owner-states", None, [false, true, true]),
        (
            Method::GET,
            "/v1/owners/acme/limits",
            None,
            [true, true, true],
        ),
        (
            Method::PUT,
            "/v1/owners/acme/limits",
            Some(&limits),
            [false, true, false],
        ),
        (Method::GET, "/v1/events", None, [false, true, true]),
        (
            Method::GET,
            "/v1/events?after=head&wait=1",
            None,
            [false, true, true],
        ),
        (
            Method::GET,
            "/v1/owners/acme/events",
            None,
            [true, true, true],
        ),
        (
            Method::GET,
            "/v1/owners/other/events",
            None,
            [false, true, true],
        ),
    ];
    for (method, path, body, allowed) in cases {
        for (token, allowed) in [&acme, &any, &reader].into_iter().zip(allowed) {
            let (status, answer) = call(
                &router,
                REMOTE,
                Some(token),
                method.clone(),
                path,
                body.cloned(),
            )
            .await;
            match allowed {
                true => assert!(
                    status != StatusCode::FORBIDDEN && status != StatusCode::UNAUTHORIZED,
                    "{method} {path}: {status} {answer}"
                ),
                false => assert_eq!(status, StatusCode::FORBIDDEN, "{method} {path}: {answer}"),
            }
        }
    }
}

#[tokio::test]
async fn owners_and_scopes() {
    for test in testing::all().await {
        let store = &test.store;
        let router = Api::new(store.clone()).router();
        let acme = token(store, Some("acme"), &[Scope::SitesWrite]).await;
        let service = token(store, None, &[Scope::SitesRead, Scope::TunnelsWrite]).await;

        let site =
            json!({"name": "web", "hostnames": ["web.example.com"], "origin": "http://10.0.0.1"});
        let (status, created) = call(
            &router,
            REMOTE,
            Some(&acme),
            Method::POST,
            "/v1/owners/acme/sites",
            Some(site.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        assert_eq!(created["owner"], "acme");
        assert_eq!(created["origin"], "http://10.0.0.1");

        let (status, body) = call(
            &router,
            REMOTE,
            Some(&acme),
            Method::POST,
            "/v1/owners/other/sites",
            Some(site.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        let (status, _) = call(
            &router,
            REMOTE,
            Some(&acme),
            Method::GET,
            "/v1/owners/acme/tunnels",
            None,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "no tunnels scope");
        let (status, _) = call(
            &router,
            REMOTE,
            Some(&acme),
            Method::GET,
            "/v1/owners/acme/sites/web",
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "write includes read");

        // The service token acts for any owner, and sees each one's own.
        let (status, list) = call(
            &router,
            REMOTE,
            Some(&service),
            Method::GET,
            "/v1/owners/acme/sites",
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(list.as_array().unwrap().len(), 1);
        let id = created["id"].as_str().unwrap();
        let (status, body) = call(
            &router,
            REMOTE,
            Some(&service),
            Method::GET,
            &format!("/v1/owners/other/sites/{id}"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert_eq!(body["code"], "not_found");
        let (status, _) = call(
            &router,
            REMOTE,
            Some(&service),
            Method::DELETE,
            &format!("/v1/owners/acme/sites/{id}"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "read only for sites");

        let (status, body) = call(
            &router,
            REMOTE,
            Some(&service),
            Method::POST,
            "/v1/owners/bad%20owner/tunnels",
            Some(json!({"name": "x"})),
        )
        .await;
        assert!(status.is_client_error(), "{status} {body}");

        let (status, body) = call(
            &router,
            REMOTE,
            Some(&acme),
            Method::PATCH,
            "/v1/owners/acme/sites/web",
            Some(json!({"hostnames": ["www.example.com"], "owner_hints": false})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["hostnames"], json!(["www.example.com"]));
        assert_eq!(body["owner_hints"], false);

        let (status, body) = call(
            &router,
            REMOTE,
            Some(&acme),
            Method::PUT,
            "/v1/owners/acme/sites/web",
            Some(json!({"name": "web", "hostnames": [], "origin": "http://10.0.0.1"})),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        let (status, body) = call(
            &router,
            REMOTE,
            Some(&acme),
            Method::POST,
            "/v1/owners/acme/sites",
            Some(json!({"name": "x", "hostnames": ["x.example.com"], "origin": "ftp://x"})),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["code"], "bad_request");
    }
}

#[tokio::test]
async fn tokens_cannot_escalate() {
    let test = testing::sqlite().await;
    let store = &test.store;
    let router = Api::new(store.clone()).router();
    let manager = token(
        store,
        Some("acme"),
        &[Scope::TokensManage, Scope::SitesRead],
    )
    .await;

    let (status, body) = call(
        &router,
        REMOTE,
        Some(&manager),
        Method::POST,
        "/v1/owners/acme/tokens",
        Some(json!({"name": "ci", "scopes": ["sites:write"]})),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let (status, created) = call(
        &router,
        REMOTE,
        Some(&manager),
        Method::POST,
        "/v1/owners/acme/tokens",
        Some(json!({"name": "ci", "scopes": ["sites:read"], "expires_in": 3600})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["token"]["owner"], "acme");
    assert!(created["token"]["expires_at"].is_i64());
    let secret = created["secret"].as_str().unwrap().to_owned();
    let (status, me) = call(&router, REMOTE, Some(&secret), Method::GET, "/v1/me", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(me["token"]["name"], "ci");

    let (status, _) = call(
        &router,
        REMOTE,
        Some(&manager),
        Method::POST,
        "/v1/tokens",
        Some(json!({"name": "any", "scopes": ["sites:read"]})),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "unbound tokens need admin");

    let id = created["token"]["id"].as_str().unwrap();
    let (status, _) = call(
        &router,
        REMOTE,
        Some(&manager),
        Method::DELETE,
        &format!("/v1/owners/acme/tokens/{id}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = call(&router, REMOTE, Some(&secret), Method::GET, "/v1/me", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "revoked");
}

#[tokio::test]
async fn local_caller_is_admin() {
    let test = testing::sqlite().await;
    let router = Api::new(test.store.clone()).router();

    let (status, created) = call(
        &router,
        Caller::Local,
        None,
        Method::POST,
        "/v1/tokens",
        Some(json!({"name": "service", "scopes": ["admin"]})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["token"]["owner"], Value::Null);
    assert_eq!(created["token"]["created_by"], "local");

    let (status, body) = call(
        &router,
        Caller::Local,
        None,
        Method::POST,
        "/v1/owners/default/tunnels",
        Some(json!({"name": "app"})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert!(
        body["enrollment"]["token"]
            .as_str()
            .unwrap()
            .starts_with("mycel_enroll_")
    );
    assert_eq!(body["enrollment"]["edge_ca_pem"], Value::Null, "no CAs yet");
    assert!(
        body["enrollment"].get("tunnel_token").is_none(),
        "no CAs yet"
    );

    let (status, body) = call(
        &router,
        Caller::Local,
        None,
        Method::POST,
        "/v1/owners/default/sites",
        Some(json!({"name": "app", "hostnames": ["app.example.com"], "origin": "tunnel:app"})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (status, body) = call(
        &router,
        Caller::Local,
        None,
        Method::DELETE,
        "/v1/owners/default/tunnels/app",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    let (status, body) = call(
        &router,
        Caller::Local,
        None,
        Method::POST,
        "/v1/owners/default/tunnels/app/enrollments",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");

    let (status, body) = call(&router, Caller::Local, None, Method::GET, "/v2/nope", None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["code"], "not_found");
    let (status, body) = call(
        &router,
        Caller::Local,
        None,
        Method::POST,
        "/v1/owners/default/sites",
        Some(json!({"name": "x", "extra": 1})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["code"], "bad_request");
}

#[tokio::test]
async fn owner_bound_admin_stays_in_its_owner() {
    let test = testing::sqlite().await;
    let store = &test.store;
    let router = Api::new(store.clone()).router();
    let bound_admin = token(store, Some("acme"), &[Scope::Admin]).await;

    for (method, path, body) in [
        (
            Method::POST,
            "/v1/tokens",
            Some(json!({"name": "any", "scopes": ["admin"]})),
        ),
        (Method::GET, "/v1/tokens", None),
        (Method::DELETE, "/v1/tokens/0123456789abcdef", None),
    ] {
        let (status, body) = call(&router, REMOTE, Some(&bound_admin), method, path, body).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}: {body}");
    }
    let (status, _) = call(
        &router,
        REMOTE,
        Some(&bound_admin),
        Method::GET,
        "/v1/owners/other/sites",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = call(
        &router,
        REMOTE,
        Some(&bound_admin),
        Method::GET,
        "/v1/owners/acme/sites",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn edges_need_their_certificate() {
    use mycel_tunnel::pki;

    let test = testing::sqlite().await;
    let store = test.store.clone();
    store.init_cas().await.unwrap();
    let router = Api::new(store.clone()).router();

    // Only an admin creates edges.
    let sites_token = token(&store, None, &[Scope::SitesWrite]).await;
    let (status, _) = call(
        &router,
        REMOTE,
        Some(&sites_token),
        Method::POST,
        "/v1/edges",
        Some(json!({"name": "pop-c"})),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, created) = call(
        &router,
        Caller::Local,
        None,
        Method::POST,
        "/v1/edges",
        Some(json!({"name": "pop-c"})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let edge_token = created["enrollment"]["token"].as_str().unwrap().to_owned();

    let (_, node_csr) = pki::new_key("edge").unwrap();
    let (_, server_csr) = pki::new_key("edge").unwrap();
    let enroll = json!({
        "token": edge_token,
        "node_csr_pem": pki::csr_to_pem(&node_csr),
        "server_csr_pem": pki::csr_to_pem(&server_csr),
        "server_names": ["pop-c.edge.test"],
    });
    let (status, enrolled) = call(
        &router,
        REMOTE,
        None,
        Method::POST,
        "/v1/edge/enroll",
        Some(enroll.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{enrolled}");
    let (status, _) = call(
        &router,
        REMOTE,
        None,
        Method::POST,
        "/v1/edge/enroll",
        Some(enroll),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "token used up");

    let cert = pki::certs_from_pem(enrolled["node_cert_pem"].as_str().unwrap())
        .unwrap()
        .remove(0);
    let edge = Caller::Edge {
        id: pki::edge_id(&cert).unwrap(),
        cert_sha256: mycel_tunnel::token::fingerprint(&cert),
    };
    let stranger = Caller::Edge {
        id: pki::edge_id(&cert).unwrap(),
        cert_sha256: "00".into(),
    };

    // Tokens and the socket do not count as an edge.
    let admin = token(&store, None, &[Scope::Admin]).await;
    for (caller, token) in [(REMOTE, Some(admin.as_str())), (Caller::Local, None)] {
        let (status, _) = call(&router, caller, token, Method::GET, "/v1/edge/me", None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let (status, _) = call(
        &router,
        stranger.clone(),
        None,
        Method::GET,
        "/v1/edge/me",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // A full sync at once; then nothing within the wait.
    let (status, update) = call(
        &router,
        edge.clone(),
        None,
        Method::GET,
        "/v1/edge/sync?since=0&wait=0",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(update["full"], true);
    assert!(update["cas"]["tunnel_ca_pem"].is_string());
    let path = format!(
        "/v1/edge/sync?since={}&store={}&wait=0",
        update["version"],
        update["store_id"].as_str().unwrap()
    );
    let (status, _) = call(&router, edge.clone(), None, Method::GET, &path, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // A long poll wakes up on a change.
    let waiting = {
        let router = router.clone();
        let edge = edge.clone();
        let path = path.replace("wait=0", "wait=10");
        tokio::spawn(async move { call(&router, edge, None, Method::GET, &path, None).await })
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    store
        .create_site(
            crate::store::DEFAULT_OWNER,
            SiteSpec {
                name: "web".into(),
                hostnames: vec!["web.test".into()],
                origin: Some("http://10.0.0.1:80".parse().unwrap()),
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
    let (status, delta) = tokio::time::timeout(Duration::from_secs(5), waiting)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(delta["full"], false);
    assert_eq!(delta["sites"][0]["name"], "web");

    // Relayed agent enrollment and session reports.
    let (status, tunnel) = call(
        &router,
        Caller::Local,
        None,
        Method::POST,
        "/v1/owners/default/tunnels",
        Some(json!({"name": "t"})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (agent_key, agent_csr) = pki::new_agent_key().unwrap();
    let (status, agent) = call(
        &router,
        edge.clone(),
        None,
        Method::POST,
        "/v1/edge/agent-enrollments",
        Some(json!({
            "token": tunnel["enrollment"]["token"],
            "csr_pem": pki::csr_to_pem(&agent_csr),
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{agent}");
    assert_eq!(agent["tunnel_id"], tunnel["tunnel"]["id"]);

    // Relayed renewal: the API checks the certificate the agent presented
    // and takes the tunnel from it.
    let agent_key = pki::key_from_pem(&agent_key).unwrap();
    let renewal_csr = pki::csr_to_pem(&pki::csr_for_key(&agent_key, "hypha").unwrap());
    let agent_cert = agent["cert_pem"].as_str().unwrap().to_owned();
    let renew = |cert_pem: &str, csr_pem: &str| {
        let body = json!({"cert_pem": cert_pem, "csr_pem": csr_pem});
        call(
            &router,
            edge.clone(),
            None,
            Method::POST,
            "/v1/edge/agent-renewals",
            Some(body),
        )
    };
    let (status, renewed) = renew(&agent_cert, &renewal_csr).await;
    assert_eq!(status, StatusCode::OK, "{renewed}");
    assert_eq!(renewed["tunnel_id"], tunnel["tunnel"]["id"]);
    let old = pki::certs_from_pem(&agent_cert).unwrap().remove(0);
    let new = pki::certs_from_pem(renewed["cert_pem"].as_str().unwrap())
        .unwrap()
        .remove(0);
    assert!(pki::same_key(&old, &new));
    let (_, other_csr) = pki::new_agent_key().unwrap();
    let (status, _) = renew(&agent_cert, &pki::csr_to_pem(&other_csr)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "another key");
    let foreign = pki::Ca::generate("another CA")
        .unwrap()
        .issue_tunnel_client(&agent_csr, Uuid::new_v4())
        .unwrap();
    let (status, _) = renew(&pki::cert_to_pem(&foreign), &renewal_csr).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "not the tunnel CA");
    let (status, _) = call(
        &router,
        REMOTE,
        None,
        Method::POST,
        "/v1/edge/agent-renewals",
        Some(json!({"cert_pem": agent_cert, "csr_pem": renewal_csr})),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "edges only");
    let (gone, gone_token) = store
        .create_tunnel(crate::store::DEFAULT_OWNER, "gone")
        .await
        .unwrap();
    let (_, gone_cert) = store
        .enroll_agent(&gone_token.token, &agent_csr)
        .await
        .unwrap();
    store
        .delete_tunnel(crate::store::DEFAULT_OWNER, &Key::Id(gone.id))
        .await
        .unwrap();
    let (status, _) = renew(&pki::cert_to_pem(&gone_cert), &renewal_csr).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "deleted tunnel");

    let tunnel_id = tunnel["tunnel"]["id"].as_str().unwrap();
    let (status, _) = call(
        &router,
        edge.clone(),
        None,
        Method::PUT,
        "/v1/edge/sessions",
        Some(json!({"tunnels": {tunnel_id: 2}})),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, shown) = call(
        &router,
        Caller::Local,
        None,
        Method::GET,
        "/v1/owners/default/tunnels/t",
        None,
    )
    .await;
    assert_eq!(shown["connections"], 2);
    let (_, edges) = call(&router, Caller::Local, None, Method::GET, "/v1/edges", None).await;
    assert_eq!(edges[0]["sessions"], 2);
    assert_eq!(edges[0]["server_names"][0], "pop-c.edge.test");

    // A minute of stats, twice (a resend replaces), and a bad one.
    let minute = now() / 60 * 60 - 60;
    let report = json!({
        "pop": "pop-b",
        "minute": minute,
        "sites": [{"site_id": delta["sites"][0]["id"], "hostname": "web.test",
                   "requests": 2, "s2xx": 2, "bytes_out": 10}],
        "tunnels": [{"tunnel_id": tunnel_id, "requests": 1, "sessions": 2}],
    });
    for _ in 0..2 {
        let (status, body) = call(
            &router,
            edge.clone(),
            None,
            Method::PUT,
            "/v1/edge/stats",
            Some(report.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    }
    let (status, _) = call(
        &router,
        edge.clone(),
        None,
        Method::PUT,
        "/v1/edge/stats",
        Some(json!({"pop": "pop-b", "minute": minute + 1})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (_, stats) = call(
        &router,
        Caller::Local,
        None,
        Method::GET,
        "/v1/owners/default/stats",
        None,
    )
    .await;
    assert_eq!(stats["totals"]["requests"], 2);
    assert_eq!(stats["pops"][0]["pop"], "pop-b");
    let (_, stats) = call(
        &router,
        Caller::Local,
        None,
        Method::GET,
        "/v1/owners/default/tunnels/t/stats",
        None,
    )
    .await;
    assert_eq!(stats["totals"]["sessions"], 2);

    // Renewal keeps the old certificate valid; deleting the edge does not.
    let (_, renew_csr) = pki::new_key("edge").unwrap();
    let (status, _) = call(
        &router,
        edge.clone(),
        None,
        Method::POST,
        "/v1/edge/renew",
        Some(json!({"csr_pem": pki::csr_to_pem(&renew_csr)})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // The server certificate is renewed on the enrolled key for the
    // enrolled names; the request cannot name others or come from anyone
    // but the edge.
    let server_renew = json!({"csr_pem": pki::csr_to_pem(&server_csr)});
    let (status, renewed) = call(
        &router,
        edge.clone(),
        None,
        Method::POST,
        "/v1/edge/server-renew",
        Some(server_renew.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{renewed}");
    let renewed = pki::certs_from_pem(renewed["server_cert_pem"].as_str().unwrap())
        .unwrap()
        .remove(0);
    let enrolled_server = pki::certs_from_pem(enrolled["server_cert_pem"].as_str().unwrap())
        .unwrap()
        .remove(0);
    assert_eq!(pki::dns_names(&renewed), ["pop-c.edge.test"]);
    assert!(pki::same_key(&renewed, &enrolled_server));
    let (_, me) = call(
        &router,
        edge.clone(),
        None,
        Method::GET,
        "/v1/edge/me",
        None,
    )
    .await;
    assert_eq!(
        me["server_cert_not_after"],
        pki::not_after(&renewed).unwrap()
    );
    let (status, _) = call(
        &router,
        edge.clone(),
        None,
        Method::POST,
        "/v1/edge/server-renew",
        Some(json!({
            "csr_pem": pki::csr_to_pem(&server_csr),
            "server_names": ["evil.test"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    for (caller, token) in [(REMOTE, Some(admin.as_str())), (Caller::Local, None)] {
        let (status, _) = call(
            &router,
            caller,
            token,
            Method::POST,
            "/v1/edge/server-renew",
            Some(server_renew.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let (status, _) = call(
        &router,
        stranger.clone(),
        None,
        Method::POST,
        "/v1/edge/server-renew",
        Some(server_renew.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, _) = call(
        &router,
        edge.clone(),
        None,
        Method::GET,
        "/v1/edge/me",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = call(
        &router,
        Caller::Local,
        None,
        Method::DELETE,
        "/v1/edges/pop-c",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = call(
        &router,
        edge.clone(),
        None,
        Method::POST,
        "/v1/edge/server-renew",
        Some(server_renew),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = call(&router, edge, None, Method::GET, "/v1/edge/me", None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn http3_and_hsts() {
    let test = testing::sqlite().await;
    let store = &test.store;
    let router = Api::new(store.clone()).router();
    let acme = token(store, Some("acme"), &[Scope::SitesWrite, Scope::SitesRead]).await;
    let send = |method: Method, path: &'static str, body: Option<Value>| {
        let (router, acme) = (router.clone(), acme.clone());
        async move { call(&router, REMOTE, Some(&acme), method, path, body).await }
    };

    // Defaults: HTTP/3 on (left out), no HSTS.
    let (status, site) = send(
        Method::POST,
        "/v1/owners/acme/sites",
        Some(json!({"name": "plain", "hostnames": ["plain.example.com"], "origin": "http://10.0.0.1"})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{site}");
    assert!(
        site.get("http3").is_none() && site.get("hsts").is_none(),
        "{site}"
    );

    let (status, site) = send(
        Method::POST,
        "/v1/owners/acme/sites",
        Some(json!({
            "name": "web",
            "hostnames": ["web.example.com"],
            "origin": "http://10.0.0.1",
            "http3": false,
            "hsts": {"include_subdomains": true}
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{site}");
    assert_eq!(site["http3"], false);
    assert_eq!(
        site["hsts"],
        json!({"max_age": 15_552_000, "include_subdomains": true, "preload": false})
    );
    let (_, site) = send(Method::GET, "/v1/owners/acme/sites/web", None).await;
    assert_eq!(site["http3"], false);
    assert_eq!(site["hsts"]["include_subdomains"], true);

    // The edges get both.
    let snapshot = store.snapshot().await.unwrap();
    let edge_site = snapshot.site("web.example.com").unwrap();
    assert!(!edge_site.http3);
    assert_eq!(
        edge_site.hsts.as_ref().unwrap(),
        "max-age=15552000; includeSubDomains"
    );
    assert!(snapshot.site("plain.example.com").unwrap().http3);

    // A patch of another field keeps them; an object replaces the HSTS
    // setting as a whole.
    let (status, site) = send(
        Method::PATCH,
        "/v1/owners/acme/sites/web",
        Some(json!({"cache": false})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{site}");
    assert_eq!(site["http3"], false);
    assert_eq!(site["hsts"]["include_subdomains"], true);
    let (status, site) = send(
        Method::PATCH,
        "/v1/owners/acme/sites/web",
        Some(json!({"hsts": {"max_age": 60}, "http3": true})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{site}");
    assert!(site.get("http3").is_none(), "{site}");
    assert_eq!(
        site["hsts"],
        json!({"max_age": 60, "include_subdomains": false, "preload": false})
    );

    // `null` turns it off.
    let (status, site) = send(
        Method::PATCH,
        "/v1/owners/acme/sites/web",
        Some(json!({"hsts": null})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{site}");
    assert!(site.get("hsts").is_none(), "{site}");
    let snapshot = store.snapshot().await.unwrap();
    assert!(snapshot.site("web.example.com").unwrap().hsts.is_none());

    // Preload needs more; refused on create, replace and patch.
    for (hsts, message) in [
        (
            json!({"preload": true, "max_age": 31_536_000}),
            "hsts.preload needs hsts.include_subdomains",
        ),
        (
            json!({"preload": true, "include_subdomains": true, "max_age": 100}),
            "hsts.preload needs hsts.max_age of at least 31536000 (1 year)",
        ),
    ] {
        let (status, body) = send(
            Method::POST,
            "/v1/owners/acme/sites",
            Some(json!({
                "name": "bad",
                "hostnames": ["bad.example.com"],
                "origin": "http://10.0.0.1",
                "hsts": hsts
            })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(body.to_string().contains(message), "{body}");
        let (status, body) = send(
            Method::PUT,
            "/v1/owners/acme/sites/web",
            Some(json!({
                "name": "web",
                "hostnames": ["web.example.com"],
                "origin": "http://10.0.0.1",
                "hsts": hsts
            })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(body.to_string().contains(message), "{body}");
        let (status, body) = send(
            Method::PATCH,
            "/v1/owners/acme/sites/web",
            Some(json!({"hsts": hsts})),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(body.to_string().contains(message), "{body}");
    }
    let (_, site) = send(Method::GET, "/v1/owners/acme/sites/web", None).await;
    assert!(
        site.get("hsts").is_none(),
        "refused changes nothing: {site}"
    );

    // The year and the way out are fine.
    for hsts in [
        json!({"preload": true, "include_subdomains": true, "max_age": 31_536_000}),
        json!({"max_age": 0}),
    ] {
        let (status, body) = send(
            Method::PATCH,
            "/v1/owners/acme/sites/web",
            Some(json!({"hsts": hsts})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
}

#[tokio::test]
async fn https_origins_and_their_tls() {
    let test = testing::sqlite().await;
    let store = &test.store;
    let router = Api::new(store.clone()).router();
    let acme = token(store, Some("acme"), &[Scope::SitesWrite, Scope::SitesRead]).await;
    let send = |method: Method, path: &'static str, body: Option<Value>| {
        let (router, acme) = (router.clone(), acme.clone());
        async move { call(&router, REMOTE, Some(&acme), method, path, body).await }
    };

    let (status, site) = send(
        Method::POST,
        "/v1/owners/acme/sites",
        Some(json!({
            "name": "web",
            "hostnames": ["web.example.com"],
            "origin": "https://origin.example.com:8443",
            "origin_tls": {"verify": "none", "server_name": "Inner.Example.com."}
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{site}");
    assert_eq!(site["origin"], "https://origin.example.com:8443");
    assert_eq!(site["origin_tls"]["verify"], "none");
    assert_eq!(site["origin_tls"]["server_name"], "inner.example.com");
    let (_, site) = send(Method::GET, "/v1/owners/acme/sites/web", None).await;
    assert_eq!(site["origin_tls"]["verify"], "none");
    assert_eq!(site["origin_tls"]["server_name"], "inner.example.com");

    // The edges get it too.
    let snapshot = store.snapshot().await.unwrap();
    assert_eq!(
        snapshot.site("web.example.com").unwrap().target,
        crate::store::Target::Https {
            authority: "origin.example.com:8443".parse().unwrap(),
            tls: mycel_api::types::OriginTls {
                verify: mycel_api::types::OriginVerify::None,
                server_name: Some("inner.example.com".into()),
            },
        }
    );

    // A patch of another field keeps it; an empty object resets it.
    let (status, site) = send(
        Method::PATCH,
        "/v1/owners/acme/sites/web",
        Some(json!({"cache": false})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{site}");
    assert_eq!(site["origin_tls"]["verify"], "none");
    let (status, site) = send(
        Method::PATCH,
        "/v1/owners/acme/sites/web",
        Some(json!({"origin_tls": {"server_name": "a.example.com"}})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{site}");
    assert!(
        site["origin_tls"].get("verify").is_none(),
        "replaced: {site}"
    );
    assert_eq!(site["origin_tls"]["server_name"], "a.example.com");

    // Bad names are refused and change nothing.
    for bad in ["*.example.com", "a b", ""] {
        let (status, body) = send(
            Method::PATCH,
            "/v1/owners/acme/sites/web",
            Some(json!({"origin_tls": {"server_name": bad}})),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad:?}: {body}");
    }
    let (status, body) = send(
        Method::POST,
        "/v1/owners/acme/sites",
        Some(json!({
            "name": "bad",
            "hostnames": ["bad.example.com"],
            "origin": "https://origin.example.com",
            "origin_tls": {"server_name": "*.example.com"}
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let (_, site) = send(Method::GET, "/v1/owners/acme/sites/web", None).await;
    assert_eq!(site["origin_tls"]["server_name"], "a.example.com");

    // Another origin has no TLS settings: back to the default.
    let (status, site) = send(
        Method::PATCH,
        "/v1/owners/acme/sites/web",
        Some(json!({"origin": "http://10.0.0.1:80"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{site}");
    assert_eq!(site["origin"], "http://10.0.0.1:80");
    assert!(site.get("origin_tls").is_none(), "{site}");
}

#[tokio::test]
async fn site_routes() {
    let test = testing::sqlite().await;
    let store = &test.store;
    let router = Api::new(store.clone()).router();
    let acme = token(store, Some("acme"), &[Scope::SitesWrite, Scope::SitesRead]).await;
    let send = |method: Method, path: &'static str, body: Option<Value>| {
        let (router, acme) = (router.clone(), acme.clone());
        async move { call(&router, REMOTE, Some(&acme), method, path, body).await }
    };
    let path = "/v1/owners/acme/sites/web/routes";

    let (status, _) = send(
        Method::POST,
        "/v1/owners/acme/sites",
        Some(json!({
            "name": "web",
            "hostnames": ["web.example.com"],
            "origin": "http://10.0.0.1"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, routes) = send(Method::GET, path, None).await;
    assert_eq!(status, StatusCode::OK, "{routes}");
    assert_eq!(routes, json!({"routes": []}));

    let list = json!({"routes": [
        {"path": "/api/*", "target": "origin"},
        {"path": "/", "target": "assets"}
    ]});
    let (status, routes) = send(Method::PUT, path, Some(list.clone())).await;
    assert_eq!(status, StatusCode::OK, "{routes}");
    assert_eq!(routes, list);
    let (_, routes) = send(Method::GET, path, None).await;
    assert_eq!(routes, list);
    let (_, site) = send(Method::GET, "/v1/owners/acme/sites/web", None).await;
    assert_eq!(site["routes"], list["routes"]);

    // A site change does not touch them.
    let (status, site) = send(
        Method::PATCH,
        "/v1/owners/acme/sites/web",
        Some(json!({"cache": false})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{site}");
    assert_eq!(site["routes"], list["routes"]);

    for bad in [
        json!({"routes": [{"path": "api/*", "target": "origin"}]}),
        json!({"routes": [{"path": "/api/*", "target": "worker"}]}),
        json!({"routes": [], "extra": 1}),
        // A key from a newer Mycel is refused, not dropped.
        json!({"routes": [{"path": "/api/*", "target": "origin", "origin": "http://b.test"}]}),
    ] {
        let (status, body) = send(Method::PUT, path, Some(bad.clone())).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {body}");
    }
    let (_, routes) = send(Method::GET, path, None).await;
    assert_eq!(routes, list, "refused lists change nothing");

    let (status, routes) = send(Method::PUT, path, Some(json!({"routes": []}))).await;
    assert_eq!(status, StatusCode::OK, "{routes}");
    assert_eq!(routes, json!({"routes": []}));
    let (status, _) = send(Method::GET, "/v1/owners/acme/sites/none/routes", None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn fallback_origins_and_access_rules() {
    let test = testing::sqlite().await;
    let store = &test.store;
    store.create_tunnel("acme", "spare").await.unwrap();
    store.create_tunnel("other", "theirs").await.unwrap();
    let router = Api::new(store.clone()).router();
    let acme = token(
        store,
        Some("acme"),
        &[Scope::SitesWrite, Scope::SitesRead, Scope::TunnelsWrite],
    )
    .await;
    let send = |method: Method, path: &'static str, body: Option<Value>| {
        let (router, acme) = (router.clone(), acme.clone());
        async move { call(&router, REMOTE, Some(&acme), method, path, body).await }
    };
    const WEB: &str = "/v1/owners/acme/sites/web";

    let (status, site) = send(
        Method::POST,
        "/v1/owners/acme/sites",
        Some(json!({
            "name": "web",
            "hostnames": ["web.example.com"],
            "origin": "http://10.0.0.1",
            "fallback_origins": ["tunnel:spare", "https://b.example.com"],
            "rules": [
                {"path": "/login", "methods": ["post"], "action": "rate_limit",
                 "rate": {"requests": 10, "period": 60}},
                {"countries": ["xx"], "ips": ["203.0.113.9/24"], "action": "block"}
            ]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{site}");
    assert_eq!(
        site["fallback_origins"],
        json!(["tunnel:spare", "https://b.example.com"])
    );
    // Normalized: methods and countries uppercase, host bits of networks cleared, path `*` by
    // default.
    assert_eq!(site["rules"][0]["methods"], json!(["POST"]));
    assert_eq!(
        site["rules"][0]["rate"],
        json!({"requests": 10, "period": 60})
    );
    assert_eq!(
        site["rules"][1],
        json!({"path": "*", "ips": ["203.0.113.0/24"], "countries": ["XX"], "action": "block"})
    );

    // A patch of something else keeps both; a patch of one replaces it.
    let (status, site) = send(Method::PATCH, WEB, Some(json!({"cache": false}))).await;
    assert_eq!(status, StatusCode::OK, "{site}");
    assert_eq!(site["fallback_origins"].as_array().unwrap().len(), 2);
    assert_eq!(site["rules"].as_array().unwrap().len(), 2);
    let (status, site) = send(
        Method::PATCH,
        WEB,
        Some(json!({"rules": [{"path": "/admin/*", "action": "block"}]})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{site}");
    assert_eq!(
        site["rules"],
        json!([{"path": "/admin/*", "action": "block"}])
    );

    // Bad input: 400 with the reason, and nothing changes.
    for (bad, why) in [
        (
            json!({"fallback_origins": ["http://10.0.0.1"]}),
            "the site's origin",
        ),
        (
            json!({"fallback_origins": ["http://a.example", "http://a.example"]}),
            "twice",
        ),
        (
            json!({"fallback_origins": [
                "http://a.example", "http://b.example", "http://c.example",
                "http://d.example", "http://e.example"]}),
            "at most 4",
        ),
        (
            json!({"fallback_origins": ["tunnel:theirs"]}),
            "no tunnel named theirs",
        ),
        (json!({"fallback_origins": ["ftp://a.example"]}), "origin"),
        (json!({"origin": null}), "without an origin"),
        (
            json!({"rules": [{"action": "rate_limit"}]}),
            "rate_limit needs a rate",
        ),
        (
            json!({"rules": [{"action": "block", "rate": {"requests": 1, "period": 1}}]}),
            "only rate_limit",
        ),
        (
            json!({"rules": [{"action": "challenge"}]}),
            "unknown action",
        ),
        (
            json!({"rules": [{"ips": ["10.0.0.0/33"], "action": "block"}]}),
            "access rule 1",
        ),
        (
            json!({"rules": [{"path": "nope", "action": "block"}]}),
            "access rule 1",
        ),
        (
            json!({"rules": [{"action": "block", "asn": [64496]}]}),
            "unknown field",
        ),
        (
            json!({"rules": [{"action": "rate_limit",
                              "rate": {"requests": 1, "period": 1, "burst": 5}}]}),
            "unknown field",
        ),
    ] {
        let (status, body) = send(Method::PATCH, WEB, Some(bad.clone())).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {body}");
        assert!(body.to_string().contains(why), "{bad}: {body}");
    }
    let (_, site) = send(Method::GET, WEB, None).await;
    assert_eq!(site["fallback_origins"].as_array().unwrap().len(), 2);
    assert_eq!(site["rules"].as_array().unwrap().len(), 1);
    // A create with an unknown key in a rule is refused too.
    let (status, body) = send(
        Method::POST,
        "/v1/owners/acme/sites",
        Some(json!({
            "name": "blog",
            "hostnames": ["blog.example.com"],
            "origin": "http://10.0.0.1",
            "rules": [{"action": "rate_limit",
                       "rate": {"requests": 1, "period": 1, "burst": 5}}]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

    // The tunnel cannot go while the site falls back to it.
    let (status, body) = send(Method::DELETE, "/v1/owners/acme/tunnels/spare", None).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert!(
        body.to_string()
            .contains("tunnel spare is a fallback origin of site(s) web"),
        "{body}"
    );
    let (status, body) = call(
        &router,
        Caller::Local,
        None,
        Method::POST,
        "/v1/owners/acme/tunnels/spare/move",
        Some(json!({"to": "acct"})),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");

    // `[]` clears them, and then they are left out.
    let (status, site) = send(
        Method::PATCH,
        WEB,
        Some(json!({"fallback_origins": [], "rules": []})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{site}");
    assert!(site.get("fallback_origins").is_none(), "{site}");
    assert!(site.get("rules").is_none(), "{site}");
    // The origin goes together with the fallbacks.
    let (status, site) = send(
        Method::PATCH,
        WEB,
        Some(json!({"origin": null, "fallback_origins": ["http://10.0.0.2"]})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{site}");
    let (status, site) = send(
        Method::PATCH,
        WEB,
        Some(json!({"origin": null, "fallback_origins": []})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{site}");
    assert_eq!(site["origin"], Value::Null, "{site}");
    let (status, body) = send(Method::DELETE, "/v1/owners/acme/tunnels/spare", None).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
}

#[tokio::test]
async fn cache_fields_and_purges() {
    let test = testing::sqlite().await;
    let store = &test.store;
    let router = Api::new(store.clone()).router();
    let acme = token(store, Some("acme"), &[Scope::SitesWrite, Scope::SitesRead]).await;
    let send = |method: Method, path: &'static str, body: Option<Value>| {
        let (router, acme) = (router.clone(), acme.clone());
        async move { call(&router, REMOTE, Some(&acme), method, path, body).await }
    };

    let (status, site) = send(
        Method::POST,
        "/v1/owners/acme/sites",
        Some(json!({
            "name": "web",
            "hostnames": ["web.example.com"],
            "origin": "http://10.0.0.1",
            "cache_rules": [
                {"path": "/_next/static/*", "action": {"ttl": 31536000}},
                {"path": "/api/*", "action": "bypass"}
            ]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{site}");
    assert_eq!(site["cache"], true, "on by default");
    assert_eq!(site["cache_rules"][1]["action"], "bypass");

    let (status, site) = send(
        Method::PATCH,
        "/v1/owners/acme/sites/web",
        Some(json!({"cache": false})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{site}");
    assert_eq!(site["cache"], false);
    assert_eq!(
        site["cache_rules"].as_array().unwrap().len(),
        2,
        "rules stay"
    );

    let (status, body) = send(
        Method::PATCH,
        "/v1/owners/acme/sites/web",
        Some(json!({"cache_rules": [{"path": "no-slash", "action": "bypass"}]})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

    // Header rules: names stored lowercase, managed names refused.
    let (status, site) = send(
        Method::PATCH,
        "/v1/owners/acme/sites/web",
        Some(json!({"header_rules": [
            {"path": "/*.txt", "set": {"X-Robots-Tag": "noindex"}},
            {"path": "/robots.txt", "remove": ["X-Robots-Tag"]}
        ]})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{site}");
    assert_eq!(site["header_rules"][0]["set"]["x-robots-tag"], "noindex");
    assert_eq!(site["header_rules"][1]["remove"][0], "x-robots-tag");
    assert_eq!(site["cache_rules"].as_array().unwrap().len(), 2);
    for bad in [
        json!([{"path": "*", "set": {"content-length": "1"}}]),
        json!([{"path": "*", "remove": ["x-mycel-cache"]}]),
        json!([{"path": "*", "set": {"x-a": "line\nbreak"}}]),
        json!([{"path": "*"}]),
    ] {
        let (status, body) = send(
            Method::PATCH,
            "/v1/owners/acme/sites/web",
            Some(json!({"header_rules": bad})),
        )
        .await;
        assert!(status.is_client_error(), "{bad}: {status} {body}");
    }
    let (_, site) = send(Method::GET, "/v1/owners/acme/sites/web", None).await;
    assert_eq!(
        site["header_rules"].as_array().unwrap().len(),
        2,
        "refused patches change nothing"
    );

    let (status, purge) = send(
        Method::POST,
        "/v1/owners/acme/sites/web/purge",
        Some(json!({"url": "https://web.example.com/a?b=1"})),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{purge}");
    assert_eq!(purge["kind"], "url");
    assert_eq!(purge["value"], "web.example.com/a?b=1");

    let (status, purge) = send(
        Method::POST,
        "/v1/owners/acme/sites/web/purge",
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{purge}");
    assert_eq!(purge["kind"], "site");

    let (status, body) = send(
        Method::POST,
        "/v1/owners/acme/sites/web/purge",
        Some(json!({"url": "https://elsewhere.example/"})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
}

#[tokio::test]
async fn tunnel_tokens_name_an_endpoint() {
    let test = testing::sqlite().await;
    let store = &test.store;
    store.init_cas().await.unwrap();
    let router = Api::new(store.clone()).router();
    let create = |name: &'static str| {
        let router = router.clone();
        async move {
            let (status, body) = call(
                &router,
                Caller::Local,
                None,
                Method::POST,
                "/v1/owners/default/tunnels",
                Some(json!({"name": name})),
            )
            .await;
            assert_eq!(status, StatusCode::CREATED, "{body}");
            body["enrollment"]["tunnel_token"].clone()
        }
    };
    assert_eq!(create("a").await, Value::Null, "no endpoint known");

    // Without `public_endpoint`: an edge listener the store knows.
    let edge = crate::sync::SyncEdge {
        pop: "pop-c".into(),
        address: "192.0.2.10:443".into(),
        server_name: "pop-c.edge.test".into(),
        mesh: None,
    };
    store
        .set_edge_listener(&crate::store::local_listener_key("pop-c"), Some(&edge))
        .await
        .unwrap();
    let token: TunnelToken = create("b").await.as_str().unwrap().parse().unwrap();
    assert_eq!(token.endpoint, "192.0.2.10:443");

    let router = Api::new(store.clone())
        .with_public_endpoint(Some("tunnel.example.com:443".into()))
        .router();
    let (status, body) = call(
        &router,
        Caller::Local,
        None,
        Method::POST,
        "/v1/owners/default/tunnels/b/enrollments",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let token: TunnelToken = body["tunnel_token"].as_str().unwrap().parse().unwrap();
    assert_eq!(token.endpoint, "tunnel.example.com:443");
    assert_eq!(token.secret, body["token"].as_str().unwrap());
}

#[tokio::test]
async fn wildcard_sites_show_their_dns01_cname() {
    let test = testing::sqlite().await;
    let spec = json!({
        "name": "w",
        "hostnames": ["example.com", "*.example.com", "*.blog.example.com"],
        "origin": "http://10.0.0.1:8080",
    });
    // Without a challenge zone: no field at all.
    let router = Api::new(test.store.clone()).router();
    let path = "/v1/owners/local/sites";
    let (status, site) = call(&router, Caller::Local, None, Method::POST, path, Some(spec)).await;
    assert_eq!(status, StatusCode::CREATED, "{site}");
    assert!(site.get("dns01").is_none(), "{site}");
    let (_, certs) = call(
        &router,
        Caller::Local,
        None,
        Method::GET,
        "/v1/owners/local/certs",
        None,
    )
    .await;
    assert!(certs[0].get("dns01").is_none(), "{certs}");

    let router = Api::new(test.store.clone())
        .with_dns01_zone(Some("acme.example.net".into()))
        .router();
    let expected = json!([
        {
            "name": "_acme-challenge.example.com",
            "target": "a379a6f6eeafb9a55e378c118034e275.acme.example.net",
        },
        {
            "name": "_acme-challenge.blog.example.com",
            "target": format!("{}.acme.example.net", crate::acme::dns01::label("blog.example.com")),
        },
    ]);
    for path in ["/v1/owners/local/sites/w", "/v1/owners/local/sites"] {
        let (status, body) = call(&router, Caller::Local, None, Method::GET, path, None).await;
        assert_eq!(status, StatusCode::OK);
        let site = if body.is_array() { &body[0] } else { &body };
        assert_eq!(site["dns01"], expected, "{path}");
    }
    let (_, certs) = call(
        &router,
        Caller::Local,
        None,
        Method::GET,
        "/v1/owners/local/certs",
        None,
    )
    .await;
    assert_eq!(certs[0]["dns01"], expected);
    let (_, status) = call(
        &router,
        Caller::Local,
        None,
        Method::POST,
        "/v1/owners/local/sites/w/cert/renew",
        None,
    )
    .await;
    assert_eq!(status["dns01"], expected);

    // A site without wildcards has none.
    let (_, site) = call(
        &router,
        Caller::Local,
        None,
        Method::PATCH,
        "/v1/owners/local/sites/w",
        Some(json!({"hostnames": ["example.com"]})),
    )
    .await;
    assert!(site.get("dns01").is_none(), "{site}");
}

#[tokio::test]
async fn stats_queries() {
    let test = testing::sqlite().await;
    let store = test.store.clone();
    let router = Api::new(store.clone()).router();
    let reader = token(&store, Some("acme"), &[Scope::SitesRead]).await;
    let tunnels = token(&store, Some("acme"), &[Scope::TunnelsRead]).await;
    let site = |name: &str, hostname: &str| SiteSpec {
        name: name.into(),
        hostnames: vec![hostname.into()],
        origin: Some("http://10.0.0.1:80".parse().unwrap()),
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
    };
    let web = store
        .create_site("acme", site("web", "*.web.test"))
        .await
        .unwrap();
    let theirs = store
        .create_site("other", site("web", "other.test"))
        .await
        .unwrap();
    store.create_tunnel("acme", "app").await.unwrap();
    store.create_tunnel("other", "theirs").await.unwrap();

    let get = |token: &str, path: String| {
        let router = router.clone();
        let token = token.to_owned();
        async move { call(&router, REMOTE, Some(&token), Method::GET, &path, None).await }
    };
    let base = "/v1/owners/acme/stats";
    let (status, body) = get(&reader, format!("{base}?from=0&to=3600&step=300")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        (&body["from"], &body["to"], &body["step"]),
        (&json!(0), &json!(3600), &json!(300))
    );
    assert_eq!(body["series"], json!([]));
    assert_eq!(body["totals"]["requests"], 0);
    assert!(body["totals"].get("origin_time").is_none());

    let (status, _) = get(
        &reader,
        format!(
            "{base}?site={}&site={}&hostname=%2A.web.test",
            web.id, web.id
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    for bad in [
        "step=90",
        "step=x",
        "from=10&to=5",
        "site=web",
        "to=-1",
        "from=0&to=999999&step=60",
    ] {
        let (status, body) = get(&reader, format!("{base}?{bad}")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {body}");
        assert_eq!(body["code"], "bad_request");
    }
    let (status, body) = get(&reader, format!("{base}?site={}", theirs.id)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["message"], format!("no site {}", theirs.id));

    // Another owner's stats, and the wrong scope.
    let (status, _) = get(&reader, "/v1/owners/other/stats".into()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = get(&tunnels, base.into()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = get(&reader, "/v1/owners/acme/tunnels/app/stats".into()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, body) = get(
        &tunnels,
        "/v1/owners/acme/tunnels/app/stats?step=3600".into(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["step"], 3600);
    assert_eq!(body["pops"], json!([]));
    for missing in ["theirs", "nope"] {
        let (status, _) = get(&tunnels, format!("/v1/owners/acme/tunnels/{missing}/stats")).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{missing}");
    }
}

#[tokio::test]
async fn only_an_admin_for_every_owner_moves_a_tunnel() {
    let test = testing::sqlite().await;
    let store = &test.store;
    let router = Api::new(store.clone()).router();
    store.create_tunnel("acme", "home").await.unwrap();
    let path = "/v1/owners/acme/tunnels/home/move";
    let body = || Some(json!({"to": "acct"}));

    let writer = token(store, None, &[Scope::TunnelsWrite]).await;
    let bound_admin = token(store, Some("acme"), &[Scope::Admin]).await;
    for token in [&writer, &bound_admin] {
        let (status, answer) = call(&router, REMOTE, Some(token), Method::POST, path, body()).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");
    }
    assert_eq!(store.list_tunnels("acme").await.unwrap().len(), 1);

    let (status, answer) = call(
        &router,
        Caller::Local,
        None,
        Method::POST,
        path,
        Some(json!({"to": "acct", "extra": 1})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{answer}");

    let admin = token(store, None, &[Scope::Admin]).await;
    let (status, moved) = call(&router, REMOTE, Some(&admin), Method::POST, path, body()).await;
    assert_eq!(status, StatusCode::OK, "{moved}");
    assert_eq!(
        (&moved["owner"], &moved["name"]),
        (&json!("acct"), &json!("home"))
    );
    assert!(store.list_tunnels("acme").await.unwrap().is_empty());
    let (status, _) = call(&router, Caller::Local, None, Method::POST, path, body()).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn only_an_admin_for_every_owner_moves_zones_and_sites() {
    for test in testing::all().await {
        let store = &test.store;
        let router = Api::new(store.clone()).router();
        store
            .put_zone(
                "example.com",
                &ZoneSpec {
                    owner: "acme".into(),
                    enabled: None,
                },
            )
            .await
            .unwrap();
        let (tunnel, _) = store.create_tunnel("acme", "app").await.unwrap();
        for (name, host) in [("web", "web.example.com"), ("api", "api.example.com")] {
            store
                .create_site("acme", testing::site_spec(name, &[host], "tunnel:app"))
                .await
                .unwrap();
        }
        let web = store.get_site("acme", &Key::parse("web")).await.unwrap();
        let path = "/v1/owners/acme/move";
        let all = || json!({"to": "acct", "zones": ["example.com"], "sites": ["web", "api"]});

        let writer = token(store, None, &[Scope::SitesWrite, Scope::TunnelsWrite]).await;
        let bound_admin = token(store, Some("acme"), &[Scope::Admin]).await;
        for token in [&writer, &bound_admin] {
            let (status, answer) = call(
                &router,
                REMOTE,
                Some(token),
                Method::POST,
                path,
                Some(all()),
            )
            .await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");
        }

        let admin = token(store, None, &[Scope::Admin]).await;
        let post = async |body: Value| {
            call(
                &router,
                REMOTE,
                Some(&admin),
                Method::POST,
                path,
                Some(body),
            )
            .await
        };
        for (body, expected) in [
            (json!({"to": "acct", "extra": 1}), StatusCode::BAD_REQUEST),
            (
                json!({"to": "acme", "sites": ["web"]}),
                StatusCode::BAD_REQUEST,
            ),
            (json!({"to": "", "sites": ["web"]}), StatusCode::BAD_REQUEST),
            (
                json!({"to": "acct", "tunnels": "keep"}),
                StatusCode::BAD_REQUEST,
            ),
            (
                json!({"to": "acct", "sites": ["nope"]}),
                StatusCode::NOT_FOUND,
            ),
            (
                json!({"to": "acct", "zones": ["example.org"]}),
                StatusCode::NOT_FOUND,
            ),
            // The site `api` stays behind and still uses the tunnel `app`.
            (
                json!({"to": "acct", "sites": ["web"]}),
                StatusCode::CONFLICT,
            ),
        ] {
            let (status, answer) = post(body.clone()).await;
            assert_eq!(status, expected, "{body}: {answer}");
        }
        store.set_owner_paused("acct", true, None).await.unwrap();
        let (status, answer) = post(all()).await;
        assert_eq!(status, StatusCode::CONFLICT, "{answer}");
        assert_eq!(answer["code"], "owner_paused");
        store.set_owner_paused("acct", false, None).await.unwrap();

        // A dry run: the answer, nothing moved.
        let mut dry = all();
        dry["dry_run"] = json!(true);
        let (status, answer) = post(dry).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_eq!(answer["tunnels"], json!([tunnel.id.to_string()]));
        assert_eq!(store.list_sites("acme").await.unwrap().len(), 2);

        // Detached: `web` alone, without its tunnel.
        let (status, answer) = post(json!({
            "to": "acct", "sites": [web.id.to_string()], "tunnels": "detach"
        }))
        .await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_eq!(
            answer,
            json!({
                "from": "acme", "to": "acct", "zones": [], "sites": [web.id.to_string()],
                "tunnels": [],
                "detached": [{"site": web.id.to_string(), "tunnel": tunnel.id.to_string()}],
            })
        );
        let (status, answer) = call(
            &router,
            Caller::Local,
            None,
            Method::POST,
            path,
            Some(json!({"to": "acct", "zones": ["example.com"], "sites": ["api"]})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_eq!(answer["zones"], json!(["example.com"]));
        assert_eq!(answer["tunnels"], json!([tunnel.id.to_string()]));
        assert!(store.list_sites("acme").await.unwrap().is_empty());
        assert_eq!(store.list_sites("acct").await.unwrap().len(), 2);
        assert_eq!(store.list_owner_zones("acct").await.unwrap().len(), 1);
    }
}

#[tokio::test]
async fn usage_needs_a_token_for_any_owner() {
    use crate::{
        store::{DAY, FINAL_AFTER, day_of, format_day},
        sync::{SiteCounts, SiteMinute},
    };

    for test in testing::all().await {
        let store = &test.store;
        let router = Api::new(store.clone()).router();
        let spec = |name: &str| SiteSpec {
            name: name.into(),
            hostnames: vec![format!("{name}.test")],
            origin: Some("http://10.0.0.1:80".parse().unwrap()),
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
        };
        let web = store.create_site("acme", spec("web")).await.unwrap();
        let blog = store.create_site("acme", spec("blog")).await.unwrap();
        let theirs = store.create_site("other", spec("theirs")).await.unwrap();
        let minute = |site: &Site, requests, bytes_out| SiteMinute {
            site_id: site.id,
            hostname: format!("{}.test", site.name),
            counts: SiteCounts {
                requests,
                s2xx: requests,
                bytes_out,
                ..SiteCounts::default()
            },
            top: Vec::new(),
        };
        let now = now();
        let today = day_of(now);
        for (at, sites) in [
            (today - 60, vec![minute(&web, 1, 100)]),
            (
                today,
                vec![
                    minute(&web, 2, 20),
                    minute(&blog, 3, 300),
                    minute(&theirs, 4, 4000),
                ],
            ),
        ] {
            let report = StatsReport {
                pop: "pop-c".into(),
                minute: at,
                sites,
                tunnels: Vec::new(),
                ..StatsReport::default()
            };
            store.record_stats(&report).await.unwrap();
        }
        store.rollup_usage(now).await.unwrap();

        let (yesterday, today_text) = (format_day(today - DAY), format_day(today));
        let path = format!("/v1/usage?from={yesterday}&to={today_text}");
        let bound = token(store, Some("acme"), &[Scope::SitesRead]).await;
        let tunnels = token(store, None, &[Scope::TunnelsRead]).await;
        for token in [&bound, &tunnels] {
            let (status, body) = call(&router, REMOTE, Some(token), Method::GET, &path, None).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        }
        let any = token(store, None, &[Scope::SitesRead]).await;
        let (status, body) = call(&router, REMOTE, Some(&any), Method::GET, &path, None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (status, local) = call(&router, Caller::Local, None, Method::GET, &path, None).await;
        assert_eq!((status, &local), (StatusCode::OK, &body));

        let yesterday_final = now >= today + FINAL_AFTER;
        assert_eq!(
            body,
            json!({"days": [
                {"day": yesterday, "owner": "acme", "bytes_out": 100, "requests": 1,
                 "final": yesterday_final, "sites": [
                    {"site_id": web.id, "site": "web", "bytes_out": 100, "requests": 1}]},
                {"day": today_text, "owner": "acme", "bytes_out": 320, "requests": 5,
                 "final": false, "sites": [
                    {"site_id": blog.id, "site": "blog", "bytes_out": 300, "requests": 3},
                    {"site_id": web.id, "site": "web", "bytes_out": 20, "requests": 2}]},
                {"day": today_text, "owner": "other", "bytes_out": 4000, "requests": 4,
                 "final": false, "sites": [
                    {"site_id": theirs.id, "site": "theirs", "bytes_out": 4000, "requests": 4}]},
            ]})
        );
        let (status, body) = call(
            &router,
            REMOTE,
            Some(&any),
            Method::GET,
            &format!("/v1/usage?from={yesterday}&to={yesterday}"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["days"].as_array().unwrap().len(), 1);

        for bad in [
            "",
            "?from=2026-11-21",
            "?to=2026-11-21",
            "?from=2026-11-21&to=2026-13-01",
            "?from=2026-02-30&to=2026-03-01",
            "?from=x&to=2026-11-21",
            "?from=2026-11-22&to=2026-11-21",
            "?from=2025-10-17&to=2026-11-21",
        ] {
            let (status, body) = call(
                &router,
                REMOTE,
                Some(&any),
                Method::GET,
                &format!("/v1/usage{bad}"),
                None,
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {body}");
            assert_eq!(body["code"], "bad_request");
        }
        let (status, body) = call(
            &router,
            REMOTE,
            Some(&any),
            Method::GET,
            "/v1/usage?from=2025-10-18&to=2026-11-21",
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
}

#[tokio::test]
async fn zones_from_the_dns_operator() {
    for test in testing::all().await {
        let store = &test.store;
        let router = Api::new(store.clone())
            .with_dns01_zone(Some("acme.example.net".into()))
            .with_zone_certs(crate::store::ZoneCertsSwitch::Local(true))
            .router();
        let any_owner = token(store, None, &[Scope::SitesWrite]).await;
        let bound = token(store, Some("acme"), &[Scope::SitesWrite]).await;
        let send = |token: &str, method: Method, path: &str, body: Option<Value>| {
            let (router, token, path) = (router.clone(), token.to_owned(), path.to_owned());
            async move { call(&router, REMOTE, Some(&token), method, &path, body).await }
        };
        let acme = || Some(json!({"owner": "acme"}));

        // Only a token for any owner reaches the zone list.
        for (method, body) in [
            (Method::GET, None),
            (Method::PUT, acme()),
            (Method::DELETE, None),
        ] {
            let path = if method == Method::GET {
                "/v1/zones"
            } else {
                "/v1/zones/example.com"
            };
            let (status, body) = send(&bound, method, path, body).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{path}: {body}");
        }

        let (status, zone) = send(&any_owner, Method::PUT, "/v1/zones/Example.COM.", acme()).await;
        assert_eq!(status, StatusCode::OK, "{zone}");
        assert_eq!(zone["name"], "example.com");
        assert_eq!(
            (&zone["owner"], &zone["enabled"]),
            (&json!("acme"), &json!(true))
        );
        assert_eq!(
            zone["dns01"],
            json!({
                "name": "_acme-challenge.example.com",
                "target": "a379a6f6eeafb9a55e378c118034e275.acme.example.net",
            })
        );
        assert_eq!(zone["cert"]["covered"], json!([]));
        assert_eq!(zone["cert"]["live"], false);
        for (path, body) in [
            ("/v1/zones/example.org", Some(json!({"owner": "bad owner"}))),
            (
                "/v1/zones/example.org",
                Some(json!({"owner": "acme", "x": 1})),
            ),
            ("/v1/zones/*.example.org", acme()),
            ("/v1/zones/org", acme()),
            ("/v1/zones/192.0.2.1", acme()),
        ] {
            let (status, answer) = send(&any_owner, Method::PUT, path, body).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{path}: {answer}");
        }
        let (status, list) = send(&any_owner, Method::GET, "/v1/zones", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(list, json!([zone]));

        // The owner's routes; another owner's zone is not found.
        let (status, list) = send(&bound, Method::GET, "/v1/owners/acme/zones", None).await;
        assert_eq!((status, list), (StatusCode::OK, json!([zone])));
        let path = "/v1/owners/acme/zones/example.com";
        let (status, one) = send(&bound, Method::GET, path, None).await;
        assert_eq!((status, one), (StatusCode::OK, zone.clone()));
        for (method, path) in [
            (Method::GET, "/v1/owners/other/zones/example.com"),
            (Method::PATCH, "/v1/owners/other/zones/example.com"),
            (
                Method::POST,
                "/v1/owners/other/zones/example.com/cert/renew",
            ),
            (Method::GET, "/v1/owners/acme/zones/example.org"),
        ] {
            let body = (method == Method::PATCH).then(|| json!({"enabled": false}));
            let (status, answer) = send(&any_owner, method, path, body).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{path}: {answer}");
        }
        let (status, list) = send(&any_owner, Method::GET, "/v1/owners/other/zones", None).await;
        assert_eq!((status, list), (StatusCode::OK, json!([])));

        // Off: no CNAME wanted, and the next put keeps it off.
        let off = Some(json!({"enabled": false}));
        let (status, zone) = send(&bound, Method::PATCH, path, off).await;
        assert_eq!(status, StatusCode::OK, "{zone}");
        assert_eq!(zone["enabled"], false);
        assert!(zone.get("dns01").is_none(), "{zone}");
        let (_, zone) = send(&any_owner, Method::PUT, "/v1/zones/example.com", acme()).await;
        assert_eq!(zone["enabled"], false);
        let on = Some(json!({"enabled": true}));
        let (_, zone) = send(&bound, Method::PATCH, path, on).await;
        assert_eq!(zone["enabled"], true);

        // Sites and the zone's certificate.
        let site = |name: &str, hostnames: &[&str]| SiteSpec {
            name: name.into(),
            hostnames: hostnames.iter().map(|h| h.to_string()).collect(),
            origin: Some("http://10.0.0.1:80".parse().unwrap()),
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
        };
        store
            .create_site("acme", site("web", &["a.b.example.com", "web.example.com"]))
            .await
            .unwrap();
        store
            .create_site("acme", site("deep", &["a.c.example.com"]))
            .await
            .unwrap();
        store
            .create_site("other", site("theirs", &["o.example.com"]))
            .await
            .unwrap();
        let certs = |owner: &'static str| {
            let any_owner = any_owner.clone();
            let path = format!("/v1/owners/{owner}/certs");
            async move {
                let (status, certs) = send(&any_owner, Method::GET, &path, None).await;
                assert_eq!(status, StatusCode::OK, "{certs}");
                certs
            }
        };
        assert!(
            certs("acme").await[1].get("zone_served").is_none(),
            "no certificate yet"
        );

        let id = store.zones().await.unwrap()[0].id;
        let names = ["example.com".to_owned(), "*.example.com".to_owned()];
        let (pem, key) = testing::cert(&["example.com", "*.example.com"], 2000, 3000);
        store
            .install_zone_cert("acme", id, &names, &pem, &key, 123)
            .await
            .unwrap();
        // The leaf's expiry (until 3000), as the edges read it, not the
        // row's.
        let leaf_expiry = crate::store::cert_validity(&pem).unwrap().1;
        let web_served = json!([
            {"hostname": "web.example.com", "zone": "example.com", "not_after": leaf_expiry},
        ]);
        // Not taken over, but the edges still serve the zone's certificate
        // while the site has none of its own.
        let web_fallback = json!([
            {"hostname": "web.example.com", "zone": "example.com", "not_after": leaf_expiry,
             "fallback": true},
        ]);
        let acme_certs = certs("acme").await;
        assert_eq!(acme_certs[0]["site"], "deep");
        assert!(
            acme_certs[0].get("zone_served").is_none(),
            "two labels deep"
        );
        // Per name: a.b.example.com is two labels deep.
        assert_eq!(acme_certs[1]["zone_served"], web_served);
        assert!(
            certs("other").await[0].get("zone_served").is_none(),
            "another owner"
        );
        let (_, renewed) = send(
            &bound,
            Method::POST,
            "/v1/owners/acme/sites/web/cert/renew",
            None,
        )
        .await;
        assert_eq!(renewed["zone_served"], web_served);
        // An API without the issuer follows the zone-certificate switch the issuer stored. Nothing
        // stored yet means a fallback only; once stored as on, the certificate is taken over.
        let elsewhere = Api::new(store.clone()).router();
        let elsewhere = || async {
            let (status, list) = call(
                &elsewhere,
                REMOTE,
                Some(&any_owner),
                Method::GET,
                "/v1/owners/acme/certs",
                None,
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{list}");
            list[1]["zone_served"].clone()
        };
        assert_eq!(elsewhere().await, web_fallback);
        store.note_issuer_zone_certs(true).await.unwrap();
        assert_eq!(elsewhere().await, web_served);
        store.note_issuer_zone_certs(false).await.unwrap();
        assert_eq!(elsewhere().await, web_fallback);
        // Switched off, the zone's certificate is not taken over: it is only a
        // fallback until the site has its own.
        let off = Some(json!({"enabled": false}));
        send(&bound, Method::PATCH, path, off).await;
        assert_eq!(certs("acme").await[1]["zone_served"], web_fallback, "off");
        let on = Some(json!({"enabled": true}));
        send(&bound, Method::PATCH, path, on).await;
        assert_eq!(certs("acme").await[1]["zone_served"], web_served);

        let renew = "/v1/owners/acme/zones/example.com/cert/renew";
        let (status, zone) = send(&bound, Method::POST, renew, None).await;
        assert_eq!(status, StatusCode::OK, "{zone}");
        assert_eq!(zone["cert"]["covered"], json!(names));
        assert_eq!(zone["cert"]["not_after"], 123);
        assert_eq!(zone["cert"]["live"], true);

        // Another owner: a conflict while the zone is there; after a
        // delete it is theirs, without the certificate and on.
        let other = Some(json!({"owner": "other"}));
        let (status, answer) = send(&any_owner, Method::PUT, "/v1/zones/example.com", other).await;
        assert_eq!(status, StatusCode::CONFLICT, "{answer}");
        assert_eq!(certs("acme").await[1]["zone_served"], web_served);
        let (status, _) = send(&any_owner, Method::DELETE, "/v1/zones/example.com", None).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let (status, zone) = send(
            &any_owner,
            Method::PUT,
            "/v1/zones/example.com",
            Some(json!({"owner": "other"})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{zone}");
        assert_eq!(
            (&zone["owner"], &zone["enabled"]),
            (&json!("other"), &json!(true))
        );
        assert_eq!(zone["cert"]["covered"], json!([]));
        // acme's site keeps the retired certificate (other's never gets it).
        assert_eq!(
            certs("acme").await[1]["zone_served"],
            json!([
                {"hostname": "web.example.com", "zone": "example.com", "not_after": leaf_expiry,
                 "fallback": true, "retired": true},
            ])
        );
        assert!(certs("other").await[0].get("zone_served").is_none());
        let (status, _) = send(&bound, Method::GET, path, None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        let (status, body) = send(&any_owner, Method::DELETE, "/v1/zones/example.com", None).await;
        assert_eq!((status, body), (StatusCode::NO_CONTENT, Value::Null));
        let (status, _) = send(&any_owner, Method::DELETE, "/v1/zones/example.com", None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        // Without a challenge zone: no CNAME.
        let router = Api::new(store.clone()).router();
        let (status, zone) = call(
            &router,
            Caller::Local,
            None,
            Method::PUT,
            "/v1/zones/example.net",
            acme(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{zone}");
        assert!(zone.get("dns01").is_none(), "{zone}");
    }
}

#[tokio::test]
async fn owner_scoped_zone_delete_needs_a_token_for_any_owner() {
    for test in testing::all().await {
        let store = &test.store;
        let router = Api::new(store.clone()).router();
        let any_owner = token(store, None, &[Scope::SitesWrite]).await;
        let bound = token(store, Some("acme"), &[Scope::SitesWrite]).await;
        let reader = token(store, None, &[Scope::SitesRead]).await;
        let other = token(store, Some("other"), &[Scope::SitesWrite]).await;
        let send = |token: &str, method: Method, path: &str| {
            let (router, token, path) = (router.clone(), token.to_owned(), path.to_owned());
            async move { call(&router, REMOTE, Some(&token), method, &path, None).await }
        };
        let put = |zone: &'static str| async move {
            let spec = ZoneSpec {
                owner: "acme".into(),
                enabled: None,
            };
            store.put_zone(zone, &spec).await.unwrap();
        };
        put("example.com").await;
        let id = store.zones().await.unwrap()[0].id;
        let names = ["example.com".to_owned(), "*.example.com".to_owned()];
        let (pem, key) = testing::cert(&["example.com", "*.example.com"], 2000, 3000);
        store
            .install_zone_cert("acme", id, &names, &pem, &key, 123)
            .await
            .unwrap();

        // Not the zone's owner, or no such zone: 404, and the zone stays.
        let before = store.version().await.unwrap();
        for path in [
            "/v1/owners/other/zones/example.com",
            "/v1/owners/acme/zones/example.org",
        ] {
            let (status, body) = send(&any_owner, Method::DELETE, path).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{path}: {body}");
            assert_eq!(body["code"], "not_found");
        }
        // Owner-bound tokens, the zone's owner's too, and tokens without
        // sites:write: forbidden.
        let path = "/v1/owners/acme/zones/example.com";
        for (token, path) in [
            (&bound, path),
            (&other, path),
            (&other, "/v1/owners/other/zones/example.com"),
            (&reader, path),
        ] {
            let (status, body) = send(token, Method::DELETE, path).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{path}: {body}");
            assert_eq!(body["code"], "forbidden");
        }
        assert_eq!(store.version().await.unwrap(), before);
        assert_eq!(store.zones().await.unwrap().len(), 1);
        assert_eq!(store.zone_certs().await.unwrap().len(), 1);
        // The owner's token still reads and switches it.
        let (status, _) = send(&bound, Method::GET, path).await;
        assert_eq!(status, StatusCode::OK);

        // A token for any owner: gone, with its certificate row (retired),
        // and a change for the edges.
        let (status, body) = send(&any_owner, Method::DELETE, path).await;
        assert_eq!((status, body), (StatusCode::NO_CONTENT, Value::Null));
        assert!(store.version().await.unwrap() > before);
        assert!(store.zones().await.unwrap().is_empty());
        assert!(store.zone_certs().await.unwrap().is_empty());
        assert_eq!(store.retired_zone_certs().await.unwrap().len(), 1);
        let (status, _) = send(&any_owner, Method::DELETE, path).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, _) = send(&bound, Method::GET, path).await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        // The local socket too.
        put("example.com").await;
        let (status, body) = call(&router, Caller::Local, None, Method::DELETE, path, None).await;
        assert_eq!((status, body), (StatusCode::NO_CONTENT, Value::Null));
        assert!(store.zones().await.unwrap().is_empty());
    }
}

/// Enrolls edge `name` through `router`; the caller it then is.
async fn enrolled_edge(router: &Router, name: &str) -> Caller {
    use mycel_tunnel::pki;

    let (_, created) = call(
        router,
        Caller::Local,
        None,
        Method::POST,
        "/v1/edges",
        Some(json!({"name": name})),
    )
    .await;
    let (_, node_csr) = pki::new_key("edge").unwrap();
    let (_, server_csr) = pki::new_key("edge").unwrap();
    let (status, enrolled) = call(
        router,
        REMOTE,
        None,
        Method::POST,
        "/v1/edge/enroll",
        Some(json!({
            "token": created["enrollment"]["token"],
            "node_csr_pem": pki::csr_to_pem(&node_csr),
            "server_csr_pem": pki::csr_to_pem(&server_csr),
            "server_names": [format!("{name}.edge.test")],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{enrolled}");
    let cert = pki::certs_from_pem(enrolled["node_cert_pem"].as_str().unwrap())
        .unwrap()
        .remove(0);
    Caller::Edge {
        id: pki::edge_id(&cert).unwrap(),
        cert_sha256: mycel_tunnel::token::fingerprint(&cert),
    }
}

/// Connectors across the edge in the API's process (`pop-c`, no sessions
/// here: those need a real connection) and remote edges: `pop-b` reports in
/// detail, `pop-a` the counts alone (details too large).
#[tokio::test]
async fn connectors_across_edges() {
    let test = testing::sqlite().await;
    let store = test.store.clone();
    store.init_cas().await.unwrap();
    let registry = Arc::new(Registry::new("pop-c"));
    let router = Api::new(store.clone()).with_registry(registry).router();
    let pop_b = enrolled_edge(&router, "pop-b").await;
    let pop_a = enrolled_edge(&router, "pop-a").await;
    let listener = |pop: &str| crate::sync::SyncEdge {
        pop: pop.into(),
        address: format!("{pop}.edge.test:443"),
        server_name: format!("{pop}.edge.test"),
        mesh: None,
    };
    let id = |caller: &Caller| match caller {
        Caller::Edge { id, .. } => *id,
        _ => unreachable!(),
    };
    for (key, pop) in [
        (local_listener_key("pop-c"), "pop-c"),
        (id(&pop_b).to_string(), "pop-b"),
        (id(&pop_a).to_string(), "pop-a"),
    ] {
        store
            .set_edge_listener(&key, Some(&listener(pop)))
            .await
            .unwrap();
    }
    let mut tunnel_ids = Vec::new();
    for name in ["t", "other"] {
        let (status, created) = call(
            &router,
            Caller::Local,
            None,
            Method::POST,
            "/v1/owners/default/tunnels",
            Some(json!({"name": name})),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        tunnel_ids.push(created["tunnel"]["id"].as_str().unwrap().to_owned());
    }
    let (t, other) = (&tunnel_ids[0], &tunnel_ids[1]);
    let connectors = |path: &'static str| {
        let router = router.clone();
        async move {
            let (status, body) = call(&router, Caller::Local, None, Method::GET, path, None).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            body
        }
    };

    // Nothing reported yet: the API's own edge only.
    let shown = connectors("/v1/owners/default/tunnels/t/connectors").await;
    assert_eq!(shown["connectors"], json!([]));
    assert_eq!(
        shown["edges"],
        json!({"known": 3, "reporting": 1, "missing": ["pop-a", "pop-b"]})
    );

    // pop-b: an agent with two connections, another agent, and a session of
    // another tunnel. pop-a: counts only.
    let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
    let session = |n: u128, connector: Uuid, tunnel: &str, at: i64, index: u8| {
        json!({
            "id": Uuid::from_u128(n),
            "tunnel_id": tunnel,
            "connector_id": connector,
            // The listener's PoP wins.
            "pop": "elsewhere",
            "remote_addr": "[2001:db8::7]:5000",
            "connected_at": at,
            "conn_index": index,
            "agent": {
                "version": "0.1.0",
                "hostname": if connector == a { "web-1" } else { "web-2" },
                "os": "linux",
                "arch": "x86_64",
            },
        })
    };
    // One of them unhealthy on its edge.
    let mut sick = session(2, a, t, 101, 1);
    sick["health"] = json!({"failing": ["app.test /api/*"], "backoff_until": 1764064860});
    let report = json!({
        "tunnels": {t: 3, other: 1},
        "sessions": [
            session(1, b, t, 200, 0),
            sick.clone(),
            session(3, a, t, 100, 0),
            session(4, b, other, 50, 0),
        ],
    });
    let (status, body) = call(
        &router,
        pop_b.clone(),
        None,
        Method::PUT,
        "/v1/edge/sessions",
        Some(report),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let (status, _) = call(
        &router,
        pop_a,
        None,
        Method::PUT,
        "/v1/edge/sessions",
        Some(json!({"tunnels": {t: 1}})),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let shown = connectors("/v1/owners/default/tunnels/t/connectors").await;
    let list = shown["connectors"].as_array().unwrap();
    assert_eq!(list.len(), 2);
    assert_eq!(list[0]["connector_id"], json!(a), "oldest first");
    assert_eq!(list[0]["connected_at"], 100);
    assert_eq!(list[0]["agent"]["hostname"], "web-1");
    let sessions = list[0]["sessions"].as_array().unwrap();
    assert_eq!(sessions.len(), 2);
    assert_eq!(sessions[0]["session_id"], json!(Uuid::from_u128(3)));
    assert_eq!(sessions[0]["pop"], "pop-b");
    assert_eq!(sessions[0]["edge_id"], json!(id(&pop_b)));
    assert_eq!(sessions[0]["remote_addr"], "[2001:db8::7]:5000");
    assert_eq!(sessions[1]["conn_index"], 1);
    assert_eq!(sessions[1]["health"], sick["health"]);
    assert_eq!(sessions[0].get("health"), None, "healthy: left out");
    assert_eq!(list[1]["connector_id"], json!(b));
    assert_eq!(list[1]["agent"]["hostname"], "web-2");
    assert_eq!(list[1]["sessions"].as_array().unwrap().len(), 1);
    assert_eq!(
        shown["edges"],
        json!({"known": 3, "reporting": 2, "missing": ["pop-a"]})
    );
    // By ID as well; the counts still add up over every edge.
    let by_id = call(
        &router,
        Caller::Local,
        None,
        Method::GET,
        &format!("/v1/owners/default/tunnels/{t}/connectors"),
        None,
    )
    .await
    .1;
    assert_eq!(by_id, shown);
    let (_, tunnel) = call(
        &router,
        Caller::Local,
        None,
        Method::GET,
        "/v1/owners/default/tunnels/t",
        None,
    )
    .await;
    assert_eq!(tunnel["connections"], 4);
    assert_eq!(tunnel["connectors"], 2, "pop-a sends counts only");
    let (_, list) = call(
        &router,
        Caller::Local,
        None,
        Method::GET,
        "/v1/owners/default/tunnels",
        None,
    )
    .await;
    let counts: Vec<_> = list
        .as_array()
        .unwrap()
        .iter()
        .map(|t| {
            (
                t["name"].clone(),
                t["connections"].clone(),
                t["connectors"].clone(),
            )
        })
        .collect();
    assert!(
        counts.contains(&(json!("t"), json!(4), json!(2))),
        "{counts:?}"
    );
    assert!(
        counts.contains(&(json!("other"), json!(1), json!(1))),
        "{counts:?}"
    );
    let other = connectors("/v1/owners/default/tunnels/other/connectors").await;
    assert_eq!(other["connectors"][0]["connector_id"], json!(b));

    // Another owner's token sees nothing; an unknown tunnel is 404.
    let foreign = token(&store, Some("acme"), &[Scope::TunnelsRead]).await;
    let (status, _) = call(
        &router,
        REMOTE,
        Some(&foreign),
        Method::GET,
        "/v1/owners/default/tunnels/t/connectors",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = call(
        &router,
        Caller::Local,
        None,
        Method::GET,
        "/v1/owners/default/tunnels/nope/connectors",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// One connector on the edge in the API's process and on a remote one.
#[test]
fn a_connector_on_two_pops() {
    let connector = Uuid::new_v4();
    let edge = Uuid::new_v4();
    let session = |pop: &str, at: i64| SessionInfo {
        id: Uuid::new_v4(),
        tunnel_id: Uuid::nil(),
        connector_id: connector,
        pop: pop.into(),
        remote_addr: "192.0.2.1:4000".parse().unwrap(),
        connected_at: at,
        conn_index: 0,
        agent: crate::sync::AgentInfo {
            version: "0.1.0".into(),
            ..Default::default()
        },
        health: Default::default(),
        cert_not_after: if pop == "pop-b" { 2_000_000_000 } else { 0 },
    };
    let connectors = group_connectors(vec![
        (Some(edge), session("pop-b", 20)),
        (None, session("pop-c", 10)),
    ]);
    assert_eq!(connectors.len(), 1);
    let only = &connectors[0];
    assert_eq!(only.connected_at, 10);
    assert_eq!(only.agent.as_ref().unwrap().version, "0.1.0");
    let pops: Vec<_> = only
        .sessions
        .iter()
        .map(|s| (s.pop.as_str(), s.edge_id))
        .collect();
    assert_eq!(pops, [("pop-c", None), ("pop-b", Some(edge))]);
    // The agent has the newest certificate a session shows; 0 is unknown.
    let certs: Vec<_> = only.sessions.iter().map(|s| s.cert_not_after).collect();
    assert_eq!(certs, [None, Some(2_000_000_000)]);
    assert_eq!(only.cert_not_after(), Some(2_000_000_000));
}

/// Without the edge in this process and detailed reports, the API cannot
/// count connectors; reports up to 16 MiB are taken, larger ones get 413.
#[tokio::test]
async fn connectors_need_details_and_reports_have_a_limit() {
    let test = testing::sqlite().await;
    let store = test.store.clone();
    store.init_cas().await.unwrap();
    let router = Api::new(store.clone()).router();
    let pop_a = enrolled_edge(&router, "pop-a").await;
    let (_, created) = call(
        &router,
        Caller::Local,
        None,
        Method::POST,
        "/v1/owners/default/tunnels",
        Some(json!({"name": "t"})),
    )
    .await;
    let t = created["tunnel"]["id"].as_str().unwrap().to_owned();
    let (status, _) = call(
        &router,
        pop_a.clone(),
        None,
        Method::PUT,
        "/v1/edge/sessions",
        Some(json!({"tunnels": {&t: 1}})),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, tunnel) = call(
        &router,
        Caller::Local,
        None,
        Method::GET,
        "/v1/owners/default/tunnels/t",
        None,
    )
    .await;
    assert_eq!(tunnel["connections"], 1);
    assert_eq!(tunnel.get("connectors"), None, "nobody sends details");

    // Above axum's default of 2 MiB, below the limit; then above it.
    let session = json!({
        "id": Uuid::new_v4(), "tunnel_id": t, "connector_id": Uuid::new_v4(),
        "pop": "pop-a", "remote_addr": "192.0.2.1:4000", "connected_at": 1, "conn_index": 0,
        "agent": {"version": "0.1.0", "hostname": "h".repeat(255), "os": "linux", "arch": "x86_64"},
    });
    for (copies, want) in [
        (8_000, StatusCode::NO_CONTENT),
        (60_000, StatusCode::PAYLOAD_TOO_LARGE),
    ] {
        let report = json!({"tunnels": {&t: copies}, "sessions": vec![session.clone(); copies]});
        let (status, body) = call(
            &router,
            pop_a.clone(),
            None,
            Method::PUT,
            "/v1/edge/sessions",
            Some(report),
        )
        .await;
        assert_eq!(status, want, "{copies} sessions");
        if want == StatusCode::PAYLOAD_TOO_LARGE {
            assert_eq!(body["code"], "too_large");
        }
    }
    let (_, tunnel) = call(
        &router,
        Caller::Local,
        None,
        Method::GET,
        "/v1/owners/default/tunnels/t",
        None,
    )
    .await;
    assert_eq!(tunnel["connections"], 8_000, "the last report taken");
    assert_eq!(tunnel["connectors"], 1);
}

async fn put_raw(router: &Router, token: &str, path: &str, data: &'static [u8]) -> StatusCode {
    let mut request = Request::builder()
        .method(Method::PUT)
        .uri(path)
        .header("authorization", format!("Bearer {token}"))
        .body(AxumBody::from(data))
        .unwrap();
    request.extensions_mut().insert(REMOTE);
    router.clone().oneshot(request).await.unwrap().status()
}

#[tokio::test]
async fn pages_deploy_flow() {
    for test in testing::all().await {
        let store = &test.store;
        let router = Api::new(store.clone())
            .with_pages_limits(PagesLimits {
                max_file_size: 64,
                max_files: 10,
                ..Default::default()
            })
            .router();
        let acme = token(store, Some("acme"), &[Scope::SitesWrite]).await;
        let reader = token(store, Some("acme"), &[Scope::SitesRead]).await;
        let (status, _) = call(
            &router,
            REMOTE,
            Some(&acme),
            Method::POST,
            "/v1/owners/acme/sites",
            Some(json!({"name": "web", "hostnames": ["web.test"], "origin": "http://10.0.0.1:80"})),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);

        let index: &'static [u8] = b"<h1>hello</h1>";
        let hash = crate::blobs::hash_hex(index);
        let base = "/v1/owners/acme/sites/web/pages";
        let (status, body) = call(
            &router,
            REMOTE,
            Some(&acme),
            Method::POST,
            &format!("{base}/missing"),
            Some(json!({"hashes": [hash]})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["missing"], json!([hash]));

        // Read-only tokens cannot upload; bodies must match their hash and
        // the size limit.
        assert_eq!(
            put_raw(&router, &reader, &format!("{base}/blobs/{hash}"), index).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            put_raw(&router, &acme, &format!("{base}/blobs/{hash}"), b"other").await,
            StatusCode::BAD_REQUEST
        );
        let big: &'static [u8] = &[b'x'; 65];
        let big_hash = crate::blobs::hash_hex(big);
        assert_eq!(
            put_raw(&router, &acme, &format!("{base}/blobs/{big_hash}"), big).await,
            StatusCode::PAYLOAD_TOO_LARGE
        );
        assert_eq!(
            put_raw(&router, &acme, &format!("{base}/blobs/{hash}"), index).await,
            StatusCode::NO_CONTENT
        );
        let (_, body) = call(
            &router,
            REMOTE,
            Some(&acme),
            Method::POST,
            &format!("{base}/missing"),
            Some(json!({"hashes": [hash]})),
        )
        .await;
        assert_eq!(body["missing"], json!([]));

        let (status, version) = call(
            &router,
            REMOTE,
            Some(&acme),
            Method::POST,
            &format!("{base}/versions"),
            Some(json!({
                "files": [{"path": "/index.html", "hash": hash}],
                "not_found_handling": "single-page-application",
                "activate": true,
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{version}");
        assert_eq!(version["active"], true);
        assert_eq!(
            version["created_by"].as_str().unwrap().split(':').next(),
            Some("token")
        );
        let id = version["id"].as_str().unwrap();

        let (status, site) = call(
            &router,
            REMOTE,
            Some(&reader),
            Method::GET,
            "/v1/owners/acme/sites/web",
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(site["pages_version"], id);
        let (status, list) = call(
            &router,
            REMOTE,
            Some(&reader),
            Method::GET,
            &format!("{base}/versions"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(list[0]["not_found_handling"], "single-page-application");
        let (status, _) = call(
            &router,
            REMOTE,
            Some(&acme),
            Method::POST,
            &format!("{base}/versions/{id}/activate"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let (status, _) = call(
            &router,
            REMOTE,
            Some(&acme),
            Method::POST,
            &format!("{base}/versions/{}/activate", uuid::Uuid::nil()),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        // Edges only, with a client certificate.
        let (status, _) = call(
            &router,
            REMOTE,
            Some(&acme),
            Method::GET,
            &format!("/v1/edge/pages/{id}"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
}

/// A site `web` of `acme` with `files` uploaded; returns the hashes.
async fn pages_site(router: &Router, token: &str, files: &[&'static [u8]]) -> Vec<String> {
    let (status, _) = call(
        router,
        REMOTE,
        Some(token),
        Method::POST,
        "/v1/owners/acme/sites",
        Some(json!({"name": "web", "hostnames": ["web.test"], "origin": "http://10.0.0.1:80"})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let mut hashes = Vec::new();
    for data in files {
        let hash = crate::blobs::hash_hex(data);
        let path = format!("/v1/owners/acme/sites/web/pages/blobs/{hash}");
        assert_eq!(
            put_raw(router, token, &path, data).await,
            StatusCode::NO_CONTENT
        );
        hashes.push(hash);
    }
    hashes
}

#[tokio::test]
async fn pages_storage_quota() {
    for test in testing::all().await {
        let store = &test.store;
        let router = Api::new(store.clone())
            .with_pages_limits(PagesLimits {
                max_file_size: 64,
                max_files: 10,
                max_stored_per_owner: 20,
                ..Default::default()
            })
            .router();
        let acme = token(store, Some("acme"), &[Scope::SitesWrite]).await;
        let base = "/v1/owners/acme/sites/web/pages";
        let hashes = pages_site(&router, &acme, &[b"twelve bytes"]).await;

        // 12 of 20 stored: 9 more bytes do not fit (refused while reading).
        let nine: &'static [u8] = b"nine byte";
        let nine_hash = crate::blobs::hash_hex(nine);
        let mut request = Request::builder()
            .method(Method::PUT)
            .uri(format!("{base}/blobs/{nine_hash}"))
            .header("authorization", format!("Bearer {acme}"))
            .body(AxumBody::from(nine))
            .unwrap();
        request.extensions_mut().insert(REMOTE);
        let response = router.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let body: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["code"], "too_large");
        assert_eq!(
            body["message"],
            "Pages storage quota: 12 B of 20 B stored, this body does not fit in the 8 B left; \
             older versions were removed already; what is left is the active and the previous \
             version of each site and uploads of the last 24 h that no version uses"
        );

        // 8 fit; then nothing new, at once.
        let eight: &'static [u8] = b"8 bytes!";
        assert_eq!(
            put_raw(
                &router,
                &acme,
                &format!("{base}/blobs/{}", crate::blobs::hash_hex(eight)),
                eight
            )
            .await,
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            put_raw(&router, &acme, &format!("{base}/blobs/{nine_hash}"), nine).await,
            StatusCode::PAYLOAD_TOO_LARGE
        );
        let (status, body) = call(
            &router,
            REMOTE,
            Some(&acme),
            Method::POST,
            &format!("{base}/missing"),
            Some(json!({"hashes": [hashes[0], nine_hash]})),
        )
        .await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{body}");
        assert!(
            body["message"]
                .as_str()
                .unwrap()
                .starts_with("Pages storage quota reached: 20 B of 20 B stored"),
            "{body}"
        );
        // What the owner has is fine: asked for, uploaded again, committed.
        let (status, body) = call(
            &router,
            REMOTE,
            Some(&acme),
            Method::POST,
            &format!("{base}/missing"),
            Some(json!({"hashes": [hashes[0]]})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["missing"], json!([]));
        assert_eq!(
            put_raw(
                &router,
                &acme,
                &format!("{base}/blobs/{}", hashes[0]),
                b"twelve bytes"
            )
            .await,
            StatusCode::NO_CONTENT
        );
        let (status, version) = call(
            &router,
            REMOTE,
            Some(&acme),
            Method::POST,
            &format!("{base}/versions"),
            Some(json!({"files": [{"path": "/index.html", "hash": hashes[0]}], "activate": true})),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{version}");
    }
}

#[tokio::test]
async fn pages_streamed_upload_near_the_quota_keeps_versions() {
    use sea_orm::{EntityTrait, sea_query::Expr};

    use crate::store::entity::pages_blob;

    for test in testing::all().await {
        let store = &test.store;
        let router = Api::new(store.clone())
            .with_pages_limits(PagesLimits {
                max_file_size: 64,
                max_files: 10,
                max_stored_per_owner: 100,
                ..Default::default()
            })
            .router();
        let acme = token(store, Some("acme"), &[Scope::SitesWrite]).await;
        let base = "/v1/owners/acme/sites/web/pages";
        let hashes = pages_site(
            &router,
            &acme,
            &[
                b"version 01",
                b"version 02",
                b"version 03",
                b"version 04",
                b"version 05",
            ],
        )
        .await;
        for hash in &hashes {
            let (status, body) = call(
                &router,
                REMOTE,
                Some(&acme),
                Method::POST,
                &format!("{base}/versions"),
                Some(json!({"files": [{"path": "/index.html", "hash": hash}], "activate": true})),
            )
            .await;
            assert_eq!(status, StatusCode::CREATED, "{body}");
        }
        // Old uploads: the older versions could go to make room.
        pages_blob::Entity::update_many()
            .col_expr(pages_blob::Column::CreatedAt, Expr::value(0_i64))
            .exec(store.db())
            .await
            .unwrap();

        // 50 of 100 stored, less than a largest file (64) left. A small
        // body of unknown length (streamed) and one with a length fit
        // without dropping a version.
        let small: &'static [u8] = b"small";
        assert_eq!(
            put_raw(
                &router,
                &acme,
                &format!("{base}/blobs/{}", crate::blobs::hash_hex(small)),
                small
            )
            .await,
            StatusCode::NO_CONTENT
        );
        let sized: &'static [u8] = b"sized";
        let mut request = Request::builder()
            .method(Method::PUT)
            .uri(format!("{base}/blobs/{}", crate::blobs::hash_hex(sized)))
            .header("authorization", format!("Bearer {acme}"))
            .header("content-length", "5")
            .body(AxumBody::from(sized))
            .unwrap();
        request.extensions_mut().insert(REMOTE);
        let response = router.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        let (_, list) = call(
            &router,
            REMOTE,
            Some(&acme),
            Method::GET,
            &format!("{base}/versions"),
            None,
        )
        .await;
        assert_eq!(list.as_array().unwrap().len(), 5);
        assert_eq!(store.pages_stored("acme").await.unwrap(), 60);
    }
}

async fn commit_as(
    router: &Router,
    token: &str,
    hash: &str,
    on_behalf_of: Option<&[u8]>,
) -> (StatusCode, Value) {
    let body = json!({"files": [{"path": "/index.html", "hash": hash}]});
    let mut request = Request::builder()
        .method(Method::POST)
        .uri("/v1/owners/acme/sites/web/pages/versions")
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json");
    if let Some(value) = on_behalf_of {
        request = request.header(
            mycel_api::types::pages::ON_BEHALF_OF,
            http::HeaderValue::from_bytes(value).unwrap(),
        );
    }
    let mut request = request.body(AxumBody::from(body.to_string())).unwrap();
    request.extensions_mut().insert(REMOTE);
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap())
}

#[tokio::test]
async fn pages_commit_on_behalf_of() {
    for test in testing::all().await {
        let store = &test.store;
        let router = Api::new(store.clone()).router();
        let any_owner = token(store, None, &[Scope::SitesWrite]).await;
        let acme = token(store, Some("acme"), &[Scope::SitesWrite]).await;
        let hash = pages_site(&router, &any_owner, &[b"<h1>hi</h1>"])
            .await
            .remove(0);

        // A caller for every owner names who it acts for: stored as it is.
        let (status, version) = commit_as(
            &router,
            &any_owner,
            &hash,
            Some(b"app:user:0123456789abcdef"),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{version}");
        assert_eq!(version["created_by"], "app:user:0123456789abcdef");

        // Without it: its own token.
        let (status, version) = commit_as(&router, &any_owner, &hash, None).await;
        assert_eq!(status, StatusCode::CREATED, "{version}");
        let label = version["created_by"].as_str().unwrap();
        assert!(label.starts_with("token:") && label.len() > 6, "{label}");
        let (status, version) = commit_as(&router, &acme, &hash, None).await;
        assert_eq!(status, StatusCode::CREATED, "{version}");
        assert!(
            version["created_by"]
                .as_str()
                .unwrap()
                .starts_with("token:")
        );

        // A token of one owner may not, whatever the value.
        for value in [&b"app:user:1"[..], b"bad value"] {
            let (status, body) = commit_as(&router, &acme, &hash, Some(value)).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
            assert_eq!(body["code"], "forbidden");
        }

        let long = vec![b'a'; 129];
        for value in [&b""[..], b"two words", b"tab\there", b"caf\xc3\xa9", &long] {
            let (status, body) = commit_as(&router, &any_owner, &hash, Some(value)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{value:?}: {body}");
            assert!(
                body["message"]
                    .as_str()
                    .unwrap()
                    .starts_with("bad x-mycel-on-behalf-of value"),
                "{body}"
            );
        }
        let (status, _) = commit_as(&router, &any_owner, &hash, Some(&[b'a'; 128])).await;
        assert_eq!(status, StatusCode::CREATED);

        // The list shows who.
        let (_, list) = call(
            &router,
            REMOTE,
            Some(&any_owner),
            Method::GET,
            "/v1/owners/acme/sites/web/pages/versions",
            None,
        )
        .await;
        let list = list.as_array().unwrap();
        assert_eq!(list.len(), 4);
        assert_eq!(list[3]["created_by"], "app:user:0123456789abcdef");
    }
}

#[tokio::test]
async fn only_a_token_for_any_owner_pauses_an_owner() {
    for test in testing::all().await {
        let store = &test.store;
        let router = Api::new(store.clone()).router();
        let any_owner = token(store, None, &[Scope::SitesWrite]).await;
        let bound = token(store, Some("acme"), &[Scope::SitesWrite]).await;
        let reader = token(store, None, &[Scope::SitesRead]).await;
        let site =
            json!({"name": "web", "hostnames": ["web.example.com"], "origin": "http://10.0.0.1"});
        let (status, body) = call(
            &router,
            REMOTE,
            Some(&any_owner),
            Method::POST,
            "/v1/owners/acme/sites",
            Some(site),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let path = "/v1/owners/acme/pause";
        let pause = json!({"paused": true, "reason": "review"});
        // The owner's own token may not lift (or set) it, nor a reader.
        for token in [&bound, &reader] {
            let (status, body) = call(
                &router,
                REMOTE,
                Some(token),
                Method::PUT,
                path,
                Some(pause.clone()),
            )
            .await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        }
        let before = store.version().await.unwrap();
        let (status, body) = call(
            &router,
            REMOTE,
            Some(&any_owner),
            Method::PUT,
            path,
            Some(pause.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            (&body["paused"], &body["reason"]),
            (&json!(true), &json!("review"))
        );
        assert!(body["since"].is_i64());
        // The edges learn it with the site's change.
        assert!(store.version().await.unwrap() > before);
        let sync = store.sync_full().await.unwrap();
        assert!(sync.sites[0].paused);
        let (status, list) = call(
            &router,
            REMOTE,
            Some(&reader),
            Method::GET,
            "/v1/paused-owners",
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(list[0]["owner"], "acme");
        // Again: nothing changes for the edges.
        let version = store.version().await.unwrap();
        call(
            &router,
            REMOTE,
            Some(&any_owner),
            Method::PUT,
            path,
            Some(pause),
        )
        .await;
        assert_eq!(store.version().await.unwrap(), version);
        let (status, body) = call(
            &router,
            REMOTE,
            Some(&any_owner),
            Method::PUT,
            path,
            Some(json!({"paused": false})),
        )
        .await;
        assert_eq!((status, &body["paused"]), (StatusCode::OK, &json!(false)));
        assert!(!store.sync_full().await.unwrap().sites[0].paused);
        assert!(store.paused_owners().await.unwrap().is_empty());
    }
}

/// `PUT .../sites/{site}/project` with `token`, naming `on_behalf_of`.
async fn put_project_as(
    router: &Router,
    token: &str,
    site: &str,
    body: &Value,
    on_behalf_of: Option<&[u8]>,
) -> (StatusCode, Value) {
    let mut request = Request::builder()
        .method(Method::PUT)
        .uri(format!("/v1/owners/acme/sites/{site}/project"))
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json");
    if let Some(value) = on_behalf_of {
        request = request.header(
            mycel_api::types::pages::ON_BEHALF_OF,
            http::HeaderValue::from_bytes(value).unwrap(),
        );
    }
    let mut request = request.body(AxumBody::from(body.to_string())).unwrap();
    request.extensions_mut().insert(REMOTE);
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap())
}

#[tokio::test]
async fn site_projects_create_and_replace() {
    for test in testing::all().await {
        let store = &test.store;
        let router = Api::new(store.clone()).router();
        let any = token(store, None, &[Scope::SitesWrite, Scope::SitesRead]).await;
        let put = |site: &str, body: Value| {
            let (router, any, site) = (router.clone(), any.clone(), site.to_owned());
            async move { put_project_as(&router, &any, &site, &body, None).await }
        };

        // Missing: created under the name in the path, marked managed by
        // the caller.
        let (status, site) = put(
            "web",
            json!({
                "hostnames": ["web.example.com"],
                "origin": "http://10.0.0.1",
                "cache": false,
                "routes": [{"path": "/api/*", "target": "origin"}]
            }),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{site}");
        assert_eq!(site["name"], "web");
        assert_eq!(site["owner"], "acme");
        assert_eq!(site["cache"], false);
        assert_eq!(site["routes"][0]["path"], "/api/*");
        let by = site["managed"]["by"].as_str().unwrap();
        assert!(by.starts_with("token:") && by.len() > 6, "{by}");
        assert!(site["managed"]["at"].as_i64().unwrap() > 0);
        let id = site["id"].as_str().unwrap().to_owned();
        let (status, got) = call(
            &router,
            REMOTE,
            Some(&any),
            Method::GET,
            "/v1/owners/acme/sites/web",
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(got, site);

        // Present: replaced, absent keys back to their defaults, routes
        // kept without "routes".
        let (status, site) = put(
            "web",
            json!({
                "hostnames": ["web.example.com", "www.example.com"],
                "origin": "http://10.0.0.1"
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{site}");
        assert_eq!(site["id"], id);
        assert_eq!(site["cache"], true);
        assert_eq!(site["hostnames"].as_array().unwrap().len(), 2);
        assert_eq!(site["routes"].as_array().unwrap().len(), 1);

        // By ID: the name stays. Removing the origin while a route sends
        // paths to it is refused; together with the route it works.
        let (status, body) = put(&id, json!({"hostnames": ["web.example.com"]})).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(
            body["message"],
            "the site's routes send paths to its origin: give \"routes\" without them in the \
             file, or keep \"origin\""
        );
        let (status, body) = put(
            &id,
            json!({
                "hostnames": ["web.example.com"],
                "routes": [{"path": "/api/*", "target": "origin"}]
            }),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        let (status, site) = put(
            &id,
            json!({
                "hostnames": ["web.example.com"],
                "routes": [{"path": "/", "target": "assets"}]
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{site}");
        assert_eq!(site["name"], "web");
        assert_eq!(site["origin"], Value::Null);
        assert_eq!(site["routes"], json!([{"path": "/", "target": "assets"}]));
        let (status, site) =
            put(&id, json!({"hostnames": ["web.example.com"], "routes": []})).await;
        assert_eq!(status, StatusCode::OK, "{site}");
        assert_eq!(site.get("routes"), None);

        // Refused: an unknown ID (an ID never names a new site), a bad
        // name, unknown keys, a name in the body, a taken hostname.
        let none = Uuid::new_v4().to_string();
        for (site, body, want) in [
            (
                none.as_str(),
                json!({"hostnames": ["x.example.com"]}),
                StatusCode::NOT_FOUND,
            ),
            (
                "a%20b",
                json!({"hostnames": ["x.example.com"]}),
                StatusCode::BAD_REQUEST,
            ),
            (
                "new",
                json!({"hostnames": ["x.example.com"], "cash": true}),
                StatusCode::BAD_REQUEST,
            ),
            (
                "new",
                json!({"hostnames": ["x.example.com"], "name": "new"}),
                StatusCode::BAD_REQUEST,
            ),
            (
                "new",
                json!({"hostnames": ["web.example.com"]}),
                StatusCode::CONFLICT,
            ),
        ] {
            let (status, body) = put(site, body.clone()).await;
            assert_eq!(status, want, "{site} {body}");
        }
        let (_, list) = call(
            &router,
            REMOTE,
            Some(&any),
            Method::GET,
            "/v1/owners/acme/sites",
            None,
        )
        .await;
        assert_eq!(list.as_array().unwrap().len(), 1, "refused ones made none");

        // Unlinking a missing site.
        let (status, _) = call(
            &router,
            REMOTE,
            Some(&any),
            Method::DELETE,
            "/v1/owners/acme/sites/none/managed",
            None,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }
}

#[tokio::test]
async fn site_projects_on_behalf_of_and_scopes() {
    for test in testing::all().await {
        let store = &test.store;
        let router = Api::new(store.clone()).router();
        let any = token(store, None, &[Scope::SitesWrite]).await;
        let acme = token(store, Some("acme"), &[Scope::SitesWrite]).await;
        let reader = token(store, Some("acme"), &[Scope::SitesRead]).await;
        let body = json!({"hostnames": ["web.example.com"]});

        // A caller for every owner names who it acts for.
        let (status, site) = put_project_as(
            &router,
            &any,
            "web",
            &body,
            Some(b"app:user:0123456789abcdef"),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{site}");
        assert_eq!(site["managed"]["by"], "app:user:0123456789abcdef");
        let (status, body_) = put_project_as(&router, &any, "web", &body, Some(b"two words")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body_}");

        // The owner's own token: itself, and it may not name anyone.
        let (status, site) = put_project_as(&router, &acme, "web", &body, None).await;
        assert_eq!(status, StatusCode::OK, "{site}");
        assert!(
            site["managed"]["by"]
                .as_str()
                .unwrap()
                .starts_with("token:")
        );
        let (status, body_) =
            put_project_as(&router, &acme, "web", &body, Some(b"app:user:1")).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body_}");
        assert_eq!(body_["code"], "forbidden");

        // Reading is not enough.
        let (status, _) = put_project_as(&router, &reader, "web", &body, None).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _) = call(
            &router,
            REMOTE,
            Some(&reader),
            Method::DELETE,
            "/v1/owners/acme/sites/web/managed",
            None,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        // Another owner's token: not its site.
        let other = token(store, Some("other"), &[Scope::SitesWrite]).await;
        let (status, _) = put_project_as(&router, &other, "web", &body, None).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
}

#[tokio::test]
async fn managed_sites_refuse_plain_changes() {
    for test in testing::all().await {
        let store = &test.store;
        let router = Api::new(store.clone()).router();
        let acme = token(store, Some("acme"), &[Scope::SitesWrite, Scope::SitesRead]).await;
        let send = |method: Method, path: String, body: Option<Value>| {
            let (router, acme) = (router.clone(), acme.clone());
            async move { call(&router, REMOTE, Some(&acme), method, &path, body).await }
        };
        let project = json!({"hostnames": ["web.test"], "origin": "http://10.0.0.1:80"});
        let (status, site) = put_project_as(&router, &acme, "web", &project, None).await;
        assert_eq!(status, StatusCode::CREATED, "{site}");
        let id = site["id"].as_str().unwrap().to_owned();
        let base = "/v1/owners/acme/sites/web".to_owned();
        let spec = json!({"name": "web", "hostnames": ["web.test"], "origin": "http://10.0.0.2"});
        let routes = json!({"routes": []});
        let message =
            "site web is managed by mycel.jsonc: change the file and deploy, or unlink it";

        // Plain changes: 409, by name or ID.
        for (method, path, body) in [
            (Method::PUT, base.clone(), spec.clone()),
            (Method::PATCH, base.clone(), json!({"cache": false})),
            (
                Method::PATCH,
                format!("/v1/owners/acme/sites/{id}"),
                json!({"cache": false}),
            ),
            (Method::PUT, format!("{base}/routes"), routes.clone()),
        ] {
            let (status, body) = send(method.clone(), path.clone(), Some(body)).await;
            assert_eq!(status, StatusCode::CONFLICT, "{method} {path}: {body}");
            assert_eq!(body["code"], "conflict");
            assert_eq!(body["message"], message);
        }
        let (_, site) = send(Method::GET, base.clone(), None).await;
        assert_eq!(
            site["origin"], "http://10.0.0.1:80",
            "refused, nothing changed"
        );
        assert_eq!(site["cache"], true);

        // The rest works: an empty PATCH, purge, renew, Pages.
        let (status, body) = send(Method::PATCH, base.clone(), Some(json!({}))).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["managed"]["by"], site["managed"]["by"]);
        let (status, body) = send(Method::POST, format!("{base}/purge"), Some(json!({}))).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{body}");
        let (status, body) = send(Method::POST, format!("{base}/cert/renew"), None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let index: &'static [u8] = b"<h1>managed</h1>";
        let hash = crate::blobs::hash_hex(index);
        let path = format!("{base}/pages/blobs/{hash}");
        assert_eq!(
            put_raw(&router, &acme, &path, index).await,
            StatusCode::NO_CONTENT
        );
        let (status, version) = commit_as(&router, &acme, &hash, None).await;
        assert_eq!(status, StatusCode::CREATED, "{version}");
        let version = version["id"].as_str().unwrap().to_owned();
        let (status, body) = send(Method::POST, format!("{base}/pages/deactivate"), None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (status, body) = send(
            Method::POST,
            format!("{base}/pages/versions/{version}/activate"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        // A project deploy keeps the version.
        let (status, site) = put_project_as(&router, &acme, "web", &project, None).await;
        assert_eq!(status, StatusCode::OK, "{site}");
        assert_eq!(site["pages_version"], version.as_str());

        // Unlinked: plain changes work again (twice is fine).
        for _ in 0..2 {
            let (status, site) = send(Method::DELETE, format!("{base}/managed"), None).await;
            assert_eq!(status, StatusCode::OK, "{site}");
            assert_eq!(site.get("managed"), None);
            assert_eq!(site["pages_version"], version.as_str());
        }
        let (status, site) = send(Method::PUT, base.clone(), Some(spec.clone())).await;
        assert_eq!(status, StatusCode::OK, "{site}");
        assert_eq!(site["origin"], "http://10.0.0.2");
        let (status, body) = send(Method::PATCH, base.clone(), Some(json!({"cache": false}))).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (status, body) =
            send(Method::PUT, format!("{base}/routes"), Some(routes.clone())).await;
        assert_eq!(status, StatusCode::OK, "{body}");

        // The next project deploy takes it back.
        let (status, site) = put_project_as(&router, &acme, "web", &project, None).await;
        assert_eq!(status, StatusCode::OK, "{site}");
        assert!(site["managed"].is_object(), "{site}");
        assert_eq!(site["origin"], "http://10.0.0.1:80");
        assert_eq!(site["cache"], true);
        let (status, _) = send(Method::PATCH, base.clone(), Some(json!({"cache": false}))).await;
        assert_eq!(status, StatusCode::CONFLICT);

        // Deleting works.
        let (status, _) = send(Method::DELETE, base.clone(), None).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
    }
}

/// A deploy of the same file again is no change for the edges.
#[tokio::test]
async fn an_unchanged_project_is_no_change() {
    for test in testing::all().await {
        let store = &test.store;
        let router = Api::new(store.clone()).router();
        let any = token(store, None, &[Scope::SitesWrite]).await;
        // Written differently from how it is stored (case, header names).
        let project = json!({
            "hostnames": ["Web.Example.com", "web.example.com"],
            "origin": "https://origin.example.com",
            "origin_tls": {"server_name": "Origin.Example.com."},
            "canonical_hostname": "WEB.example.com",
            "header_rules": [{"path": "/*", "set": {"X-Frame-Options": "DENY"}}],
            "cache_rules": [{"path": "/assets/*", "action": {"ttl": 3600}}],
            "hsts": {"max_age": 600},
            "routes": [{"path": "/api/*", "target": "origin"}],
            "redirects": [{"source": "/old/*", "destination": "/new/:splat"}],
            "rewrites": [{"source": "/app/*", "destination": "/index.html"}]
        });
        let (status, first) = put_project_as(&router, &any, "web", &project, None).await;
        assert_eq!(status, StatusCode::CREATED, "{first}");
        let version = store.version().await.unwrap();

        let (status, again) = put_project_as(&router, &any, "web", &project, Some(b"ci")).await;
        assert_eq!(status, StatusCode::OK, "{again}");
        assert_eq!(
            store.version().await.unwrap(),
            version,
            "no change recorded"
        );
        assert_eq!(again["updated_at"], first["updated_at"]);
        assert_eq!(again["managed"]["by"], "ci", "the mark is updated");
        let strip = |mut site: Value| {
            site.as_object_mut().unwrap().remove("managed");
            site
        };
        assert_eq!(strip(again), strip(first.clone()));

        // A changed one is recorded.
        let mut changed = project.clone();
        changed["cache"] = json!(false);
        let (status, site) = put_project_as(&router, &any, "web", &changed, None).await;
        assert_eq!(status, StatusCode::OK, "{site}");
        assert!(store.version().await.unwrap() > version);
        assert_eq!(site["cache"], false);
        // So are changed routes alone.
        let version = store.version().await.unwrap();
        changed["routes"] = json!([]);
        let (status, _) = put_project_as(&router, &any, "web", &changed, None).await;
        assert_eq!(status, StatusCode::OK);
        assert!(store.version().await.unwrap() > version);
        // And changed redirects alone.
        let version = store.version().await.unwrap();
        changed["redirects"][0]["permanent"] = json!(true);
        let (status, site) = put_project_as(&router, &any, "web", &changed, None).await;
        assert_eq!(status, StatusCode::OK, "{site}");
        assert_eq!(site["redirects"][0]["permanent"], true);
        assert!(store.version().await.unwrap() > version);
    }
}

/// Redirects and rewrites: set by a plain PUT (unmanaged site) or a project
/// file, kept by a patch of other fields, cleared by an empty list, and
/// carried to the edges.
#[tokio::test]
async fn site_redirects_and_rewrites() {
    for test in testing::all().await {
        let store = &test.store;
        let router = Api::new(store.clone()).router();
        let acme = token(store, Some("acme"), &[Scope::SitesWrite, Scope::SitesRead]).await;
        let send = |method: Method, path: &'static str, body: Option<Value>| {
            let (router, acme) = (router.clone(), acme.clone());
            async move { call(&router, REMOTE, Some(&acme), method, path, body).await }
        };
        let redirects = json!([
            {"source": "/old/*", "destination": "/new/:splat", "permanent": true},
            {
                "source": "^/blog/(\\d+)$",
                "destination": "https://blog.example.org/$1",
                "permanent": false,
                "status": 301
            }
        ]);
        let rewrites = json!([{"source": "/app/*", "destination": "/index.html"}]);

        // None by default, and none on the wire.
        let (status, site) = send(
            Method::POST,
            "/v1/owners/acme/sites",
            Some(json!({"name": "web", "hostnames": ["web.example.com"], "origin": "http://10.0.0.1"})),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{site}");
        assert!(
            site.get("redirects").is_none() && site.get("rewrites").is_none(),
            "{site}"
        );

        // A plain PUT sets them.
        let before = store.version().await.unwrap();
        let (status, site) = send(
            Method::PUT,
            "/v1/owners/acme/sites/web",
            Some(json!({
                "name": "web",
                "hostnames": ["web.example.com"],
                "origin": "http://10.0.0.1",
                "redirects": redirects,
                "rewrites": rewrites
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{site}");
        assert_eq!(site["redirects"], redirects);
        assert_eq!(site["rewrites"], rewrites);
        let (_, site) = send(Method::GET, "/v1/owners/acme/sites/web", None).await;
        assert_eq!(site["redirects"], redirects);
        assert_eq!(site["rewrites"], rewrites);

        // The edges hear of them.
        let id = store.store_id().to_owned();
        let update = store.sync_since(Some(&id), before).await.unwrap().unwrap();
        let synced = serde_json::to_value(&update.sites[0]).unwrap();
        assert_eq!(synced["redirects"], redirects);
        assert_eq!(synced["rewrites"], rewrites);
        let snapshot = store.snapshot().await.unwrap();
        let rules = &snapshot.site("web.example.com").unwrap().path_rules;
        assert_eq!(serde_json::to_value(rules.redirects()).unwrap(), redirects);
        assert_eq!(serde_json::to_value(rules.rewrites()).unwrap(), rewrites);

        // A patch of another field keeps them; an empty list clears one.
        let (status, site) = send(
            Method::PATCH,
            "/v1/owners/acme/sites/web",
            Some(json!({"cache": false})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{site}");
        assert_eq!(site["redirects"], redirects);
        assert_eq!(site["rewrites"], rewrites);
        let (status, site) = send(
            Method::PATCH,
            "/v1/owners/acme/sites/web",
            Some(json!({"redirects": []})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{site}");
        assert!(site.get("redirects").is_none(), "{site}");
        assert_eq!(site["rewrites"], rewrites);
        // A PUT without them clears them (it replaces the whole site).
        let (status, site) = send(
            Method::PUT,
            "/v1/owners/acme/sites/web",
            Some(json!({"name": "web", "hostnames": ["web.example.com"], "origin": "http://10.0.0.1"})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{site}");
        assert!(site.get("rewrites").is_none(), "{site}");
        let update = store.sync_full().await.unwrap();
        assert!(update.sites[0].redirects.is_empty() && update.sites[0].rewrites.is_empty());

        // A project file sets them and marks the site managed.
        let (status, site) = put_project_as(
            &router,
            &acme,
            "docs",
            &json!({
                "hostnames": ["docs.example.com"],
                "redirects": redirects,
                "rewrites": rewrites
            }),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{site}");
        assert_eq!(site["redirects"], redirects);
        assert_eq!(site["rewrites"], rewrites);
        assert!(site["managed"].is_object(), "{site}");
        let snapshot = store.snapshot().await.unwrap();
        let rules = &snapshot.site("docs.example.com").unwrap().path_rules;
        assert_eq!(rules.redirects().len(), 2);
        assert_eq!(rules.rewrites().len(), 1);
    }
}

/// A set of redirects `mycel_api::redirects::check` refuses (here: more than
/// `MAX_REDIRECTS`) is a 400 and changes nothing.
#[tokio::test]
async fn too_many_redirects_are_refused() {
    use mycel_api::types::redirects::MAX_REDIRECTS;

    for test in testing::all().await {
        let store = &test.store;
        let router = Api::new(store.clone()).router();
        let acme = token(store, Some("acme"), &[Scope::SitesWrite, Scope::SitesRead]).await;
        let send = |method: Method, path: &'static str, body: Option<Value>| {
            let (router, acme) = (router.clone(), acme.clone());
            async move { call(&router, REMOTE, Some(&acme), method, path, body).await }
        };
        let (status, site) = send(
            Method::POST,
            "/v1/owners/acme/sites",
            Some(json!({"name": "web", "hostnames": ["web.example.com"], "origin": "http://10.0.0.1"})),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{site}");
        let many: Vec<Value> = (0..=MAX_REDIRECTS)
            .map(|i| json!({"source": format!("/r{i}"), "destination": "/x"}))
            .collect();
        let (status, body) = send(
            Method::PATCH,
            "/v1/owners/acme/sites/web",
            Some(json!({"redirects": many})),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        let (status, body) = put_project_as(
            &router,
            &acme,
            "docs",
            &json!({"hostnames": ["docs.example.com"], "redirects": many}),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        let (_, site) = send(Method::GET, "/v1/owners/acme/sites/web", None).await;
        assert!(site.get("redirects").is_none(), "{site}");
    }
}

/// A typo inside a redirect or rewrite (`statusCode`) is a 400 for every
/// body that sets them, and changes nothing.
#[tokio::test]
async fn unknown_keys_in_rules_are_refused() {
    for test in testing::all().await {
        let store = &test.store;
        let router = Api::new(store.clone()).router();
        let acme = token(store, Some("acme"), &[Scope::SitesWrite, Scope::SitesRead]).await;
        let send = |method: Method, path: &'static str, body: Option<Value>| {
            let (router, acme) = (router.clone(), acme.clone());
            async move { call(&router, REMOTE, Some(&acme), method, path, body).await }
        };
        let (status, before) = send(
            Method::POST,
            "/v1/owners/acme/sites",
            Some(json!({"name": "web", "hostnames": ["web.example.com"], "origin": "http://10.0.0.1"})),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{before}");
        let version = store.version().await.unwrap();
        let typo = json!([{"source": "/a", "destination": "/b", "statusCode": 301}]);
        let extra = json!([{"source": "/a", "destination": "/b", "extra": 1}]);
        let condition = json!([{"asn": [64496], "action": "block"}]);
        let rate =
            json!([{"action": "rate_limit", "rate": {"requests": 1, "period": 1, "burst": 5}}]);

        for (key, rules) in [
            ("redirects", &typo),
            ("rewrites", &extra),
            ("rules", &condition),
            ("rules", &rate),
        ] {
            let mut spec = json!({"name": "web", "hostnames": ["web.example.com"], "origin": "http://10.0.0.1"});
            spec[key] = rules.clone();
            let (status, body) = send(Method::PUT, "/v1/owners/acme/sites/web", Some(spec)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "PUT {key}: {body}");
            let (status, body) = send(
                Method::PATCH,
                "/v1/owners/acme/sites/web",
                Some(json!({ key: rules })),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "PATCH {key}: {body}");
            let mut project =
                json!({"hostnames": ["web.example.com"], "origin": "http://10.0.0.1"});
            project[key] = rules.clone();
            let (status, body) = put_project_as(&router, &acme, "web", &project, None).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "project {key}: {body}");
        }

        let (_, after) = send(Method::GET, "/v1/owners/acme/sites/web", None).await;
        assert_eq!(after, before);
        assert_eq!(store.version().await.unwrap(), version);
    }
}

const MESH_KEY_A: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
const MESH_KEY_B: &str = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=";

#[tokio::test]
async fn edge_reports_its_mesh_key() {
    let test = testing::sqlite().await;
    let store = test.store.clone();
    store.init_cas().await.unwrap();
    let router = Api::new(store.clone()).router();
    let pop_a = enrolled_edge(&router, "pop-a").await;
    let pop_b = enrolled_edge(&router, "pop-b").await;
    let put = |caller: Caller, token: Option<String>, body: Value| {
        let router = router.clone();
        async move {
            call(
                &router,
                caller,
                token.as_deref(),
                Method::PUT,
                "/v1/edge/mesh",
                Some(body),
            )
            .await
        }
    };
    let report = json!({"public_key": MESH_KEY_A, "endpoint_v6": "[2001:db8::1]:9535"});

    // Not an edge: tokens, the socket, nobody, a certificate that is not theirs.
    let admin = token(&store, None, &[Scope::Admin]).await;
    for (caller, token) in [(REMOTE, Some(admin)), (Caller::Local, None), (REMOTE, None)] {
        let (status, _) = put(caller, token, report.clone()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let Caller::Edge { id, .. } = &pop_a else {
        unreachable!()
    };
    let stranger = Caller::Edge {
        id: *id,
        cert_sha256: "00".into(),
    };
    let (status, _) = put(stranger, None, report.clone()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // A listener for the sync checks below.
    let listener = |pop: &str| {
        json!({"listener": {"pop": pop, "address": format!("{pop}.edge.test:443"),
            "server_name": format!("{pop}.edge.test")}})
    };
    for (caller, pop) in [(&pop_a, "pop-a"), (&pop_b, "pop-b")] {
        let (status, _) = call(
            &router,
            caller.clone(),
            None,
            Method::PUT,
            "/v1/edge/listener",
            Some(listener(pop)),
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
    }
    let sync = |since: i64| {
        let router = router.clone();
        let caller = pop_b.clone();
        async move {
            call(
                &router,
                caller,
                None,
                Method::GET,
                &format!("/v1/edge/sync?since={since}&wait=0"),
                None,
            )
            .await
        }
    };
    let mesh_of = |update: &Value, pop: &str| {
        update["edges"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["pop"] == pop)
            .unwrap_or_else(|| panic!("no {pop} in {update}"))["mesh"]
            .clone()
    };
    // Without a key the listener carries the address alone.
    let (status, update) = sync(0).await;
    assert_eq!(status, StatusCode::OK);
    let mesh = mesh_of(&update, "pop-a");
    assert!(mesh["address"].as_str().unwrap().starts_with("fe80::"));
    assert!(mesh.get("public_key").is_none(), "{mesh}");

    // The report: stored once, a repeat changes nothing.
    let before = store.version().await.unwrap();
    let (status, body) = put(pop_a.clone(), None, report.clone()).await;
    assert_eq!((status, body), (StatusCode::NO_CONTENT, Value::Null));
    let after = store.version().await.unwrap();
    assert!(after > before);
    let (status, _) = put(pop_a.clone(), None, report.clone()).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(store.version().await.unwrap(), after);
    let (status, update) = sync(before).await;
    assert_eq!(status, StatusCode::OK);
    let mesh = mesh_of(&update, "pop-a");
    assert_eq!(mesh["public_key"], MESH_KEY_A);
    assert_eq!(mesh["endpoint_v6"], "[2001:db8::1]:9535");

    // Unknown fields are ignored (a newer edge).
    let (status, _) = put(
        pop_a.clone(),
        None,
        json!({"public_key": MESH_KEY_A, "endpoint_v6": "[2001:db8::1]:9535", "future": 1}),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // Bad reports.
    for bad in [
        json!({"public_key": "AQEB"}),
        json!({"public_key": "not base64 !"}),
        json!({"public_key": MESH_KEY_B, "endpoint_v6": "192.0.2.1:9535"}),
        json!({"public_key": MESH_KEY_B, "endpoint_v6": "[fe80::1]:9535"}),
        json!({"public_key": MESH_KEY_B, "endpoint_v6": "[2001:db8::1]:0"}),
    ] {
        let (status, body) = put(pop_a.clone(), None, bad.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {body}");
    }

    // Another node's key.
    let (status, _) = put(pop_b.clone(), None, json!({"public_key": MESH_KEY_A})).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, _) = put(pop_b.clone(), None, json!({"public_key": MESH_KEY_B})).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn admin_manages_mesh_addresses() {
    let test = testing::sqlite().await;
    let store = test.store.clone();
    store.init_cas().await.unwrap();
    let router = Api::new(store.clone()).router();
    let admin = token(&store, None, &[Scope::Admin]).await;
    let sites = token(&store, None, &[Scope::SitesWrite]).await;
    let local = |method: Method, path: &'static str, body: Option<Value>| {
        let router = router.clone();
        async move { call(&router, Caller::Local, None, method, path, body).await }
    };

    // Creating: the next free address, an explicit one, a bad one, a taken one.
    let (status, auto) = local(Method::POST, "/v1/edges", Some(json!({"name": "pop-a"}))).await;
    assert_eq!(status, StatusCode::CREATED, "{auto}");
    assert!(
        auto["edge"]["mesh"]["address"]
            .as_str()
            .unwrap()
            .starts_with("fe80::")
    );
    let (status, explicit) = local(
        Method::POST,
        "/v1/edges",
        Some(json!({"name": "pop-b", "mesh_address": "fe80::1:1"})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{explicit}");
    assert_eq!(explicit["edge"]["mesh"]["address"], "fe80::1:1");
    for (name, address, expected) in [
        ("pop-x", "2001:db8::1", StatusCode::BAD_REQUEST),
        ("pop-x", "nonsense", StatusCode::BAD_REQUEST),
        ("pop-y", "fe80::1:1", StatusCode::CONFLICT),
    ] {
        let (status, body) = local(
            Method::POST,
            "/v1/edges",
            Some(json!({"name": name, "mesh_address": address})),
        )
        .await;
        assert_eq!(status, expected, "{address}: {body}");
    }
    let (status, shown) = local(Method::GET, "/v1/edges/pop-b", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(shown["mesh"]["address"], "fe80::1:1");

    // The list holds both.
    let (status, nodes) = local(Method::GET, "/v1/mesh", None).await;
    assert_eq!(status, StatusCode::OK, "{nodes}");
    let names = |nodes: &Value| -> Vec<String> {
        nodes
            .as_array()
            .unwrap()
            .iter()
            .map(|n| n["node"].as_str().unwrap().to_owned())
            .collect()
    };
    assert_eq!(names(&nodes), ["pop-a", "pop-b"]);

    // Changing an address: an edge, the local one, errors.
    let (status, node) = local(
        Method::PATCH,
        "/v1/mesh/pop-a",
        Some(json!({"address": "fe80::1:2"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{node}");
    assert_eq!(
        (&node["node"], &node["address"]),
        (&json!("pop-a"), &json!("fe80::1:2"))
    );
    let (status, node) = local(
        Method::PATCH,
        "/v1/mesh/local:pop-c",
        Some(json!({"address": "fe80::3:1"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{node}");
    assert_eq!(node["address"], "fe80::3:1");
    let (_, nodes) = local(Method::GET, "/v1/mesh", None).await;
    assert!(names(&nodes).contains(&"local:pop-c".to_owned()), "{nodes}");
    for (path, body, expected) in [
        (
            "/v1/mesh/pop-a",
            json!({"address": "fe80::1:1"}),
            StatusCode::CONFLICT,
        ),
        (
            "/v1/mesh/pop-a",
            json!({"address": "bad"}),
            StatusCode::BAD_REQUEST,
        ),
        (
            "/v1/mesh/nope",
            json!({"address": "fe80::9"}),
            StatusCode::NOT_FOUND,
        ),
        (
            "/v1/mesh/pop-a",
            json!({"mtu": 1280}),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let (status, response) = local(Method::PATCH, path, Some(body.clone())).await;
        assert_eq!(status, expected, "{path} {body}: {response}");
    }
    let (status, node) = local(Method::PATCH, "/v1/mesh/pop-a", Some(json!({}))).await;
    assert_eq!(status, StatusCode::OK, "{node}");
    assert_eq!(node["address"], "fe80::1:2");
    let (status, _) = local(Method::PATCH, "/v1/mesh/nope", Some(json!({}))).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Admin scope only.
    for (method, path, body) in [
        (Method::GET, "/v1/mesh", None),
        (
            Method::PATCH,
            "/v1/mesh/pop-a",
            Some(json!({"address": "fe80::7"})),
        ),
    ] {
        let (status, _) = call(
            &router,
            REMOTE,
            Some(&sites),
            method.clone(),
            path,
            body.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {path}");
        let (status, _) = call(&router, REMOTE, Some(&admin), method, path, body).await;
        assert_eq!(status, StatusCode::OK, "{path}");
    }
}

#[tokio::test]
async fn admin_reads_the_relay_stats() {
    let test = testing::sqlite().await;
    let store = test.store.clone();
    let router = Api::new(store.clone()).router();
    let admin = token(&store, None, &[Scope::Admin]).await;
    let sites = token(&store, None, &[Scope::SitesWrite]).await;
    let minute = crate::store::now().div_euclid(60) * 60 - 60;
    let report = StatsReport {
        pop: "pop-a".into(),
        minute,
        relay: vec![crate::sync::RelayMinute {
            peer: "pop-b".into(),
            sent: 2,
            bytes_to: 20,
            ..Default::default()
        }],
        relay_peers: vec![crate::sync::RelayPeerState {
            peer: "pop-b".into(),
            connected: true,
            backed_off: false,
            holders: 1,
        }],
        ..StatsReport::default()
    };
    store.record_stats(&report).await.unwrap();

    let path = "/v1/relay/stats";
    let (status, _) = call(&router, REMOTE, Some(&sites), Method::GET, path, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "admin scope only");
    let (status, stats) = call(&router, REMOTE, Some(&admin), Method::GET, path, None).await;
    assert_eq!(status, StatusCode::OK, "{stats}");
    let pair = &stats["pairs"][0];
    assert_eq!(
        (&pair["pop"], &pair["peer"]),
        (&json!("pop-a"), &json!("pop-b"))
    );
    assert_eq!(pair["totals"]["sent"], 2);
    assert_eq!(pair["totals"]["bytes_to"], 20);
    assert_eq!(pair["series"][0]["t"], minute);
    assert_eq!(pair["state"]["connected"], true);
    assert_eq!(pair["state"]["holders"], 1);

    let (status, body) = call(
        &router,
        REMOTE,
        Some(&admin),
        Method::GET,
        "/v1/relay/stats?from=10&to=5",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
}

/// Frozen and paused owners over the API: the state routes, 409 with the
/// state's code for everything new, existing sites stay changeable, and
/// the pause route keeps a frozen owner frozen.
#[tokio::test]
async fn owner_state_routes() {
    let test = testing::sqlite().await;
    let store = &test.store;
    let router = Api::new(store.clone()).router();
    let any = token(store, None, &[Scope::SitesWrite, Scope::TunnelsWrite]).await;
    let acme = token(
        store,
        Some("acme"),
        &[Scope::SitesWrite, Scope::TunnelsWrite],
    )
    .await;
    let send = |token: &str, method: Method, path: &str, body: Option<Value>| {
        let (router, token, path) = (router.clone(), token.to_owned(), path.to_owned());
        async move { call(&router, REMOTE, Some(&token), method, &path, body).await }
    };
    let site = |name: &str| {
        json!({"name": name, "hostnames": [format!("{name}.example.com")],
               "origin": "http://10.0.0.1:80"})
    };
    let (status, _) = send(
        &acme,
        Method::POST,
        "/v1/owners/acme/sites",
        Some(site("web")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let project = json!({"hostnames": ["docs.example.com"], "origin": "http://10.0.0.1:80"});
    let (status, _) = put_project_as(&router, &acme, "docs", &project, None).await;
    assert_eq!(status, StatusCode::CREATED);
    let index: &'static [u8] = b"<h1>hi</h1>";
    let hash = crate::blobs::hash_hex(index);
    let pages = "/v1/owners/acme/sites/web/pages";
    assert_eq!(
        put_raw(&router, &acme, &format!("{pages}/blobs/{hash}"), index).await,
        StatusCode::NO_CONTENT
    );

    let (status, owner) = send(&acme, Method::GET, "/v1/owners/acme", None).await;
    assert_eq!(status, StatusCode::OK, "{owner}");
    assert_eq!(owner["state"], json!({"owner": "acme", "state": "active"}));
    assert_eq!(owner["limits"]["used"]["sites"], 2);

    // Only a token for any owner sets it.
    let state = "/v1/owners/acme/state";
    let frozen = json!({"state": "frozen", "reason": "review"});
    let (status, _) = send(&acme, Method::PUT, state, Some(frozen.clone())).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, body) = send(&any, Method::PUT, state, Some(json!({"state": "gone"}))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let (status, body) = send(&any, Method::PUT, state, Some(frozen)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        (&body["state"], &body["reason"]),
        (&json!("frozen"), &json!("review"))
    );
    assert!(body["since"].is_i64());

    let (status, list) = send(&any, Method::GET, "/v1/owner-states", None).await;
    assert_eq!(status, StatusCode::OK, "{list}");
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert_eq!(list[0]["owner"], "acme");
    assert_eq!(list[0]["reason"], "review");
    let (_, list) = send(&any, Method::GET, "/v1/owner-states?state=paused", None).await;
    assert_eq!(list, json!([]));

    // The reason only for a caller for any owner: the owner's own tokens
    // see the state without it, here and in the owner's events.
    let (_, owner) = send(&any, Method::GET, "/v1/owners/acme", None).await;
    assert_eq!(owner["state"]["reason"], "review");
    let (_, owner) = send(&acme, Method::GET, "/v1/owners/acme", None).await;
    assert_eq!(owner["state"]["state"], "frozen");
    assert!(owner["state"].get("reason").is_none(), "{owner}");
    let events = "/v1/owners/acme/events?kinds=owner.state_changed";
    let (status, page) = send(&acme, Method::GET, events, None).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(
        page["events"][0]["data"],
        json!({"state": "frozen", "previous": "active"})
    );
    let (_, page) = send(&any, Method::GET, events, None).await;
    assert_eq!(page["events"][0]["data"]["reason"], "review");
    let (_, page) = send(&any, Method::GET, "/v1/events?kinds=owner.", None).await;
    assert_eq!(page["events"][0]["data"]["reason"], "review");
    let (status, _) = send(&any, Method::GET, "/v1/owner-states?state=active", None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Everything new is refused, with the state's code.
    let commit = json!({"files": [{"path": "/index.html", "hash": hash}], "activate": true});
    let refused = |code: &'static str| {
        let (site, commit, project, hash) = (
            site("new"),
            commit.clone(),
            json!({"hostnames": ["new.example.com"], "origin": "http://10.0.0.1:80"}),
            hash.clone(),
        );
        let (router, acme) = (router.clone(), acme.clone());
        async move {
            let attempts = [
                send(&acme, Method::POST, "/v1/owners/acme/sites", Some(site)).await,
                send(
                    &acme,
                    Method::POST,
                    "/v1/owners/acme/tunnels",
                    Some(json!({"name": "app"})),
                )
                .await,
                put_project_as(&router, &acme, "new", &project, None).await,
                send(
                    &acme,
                    Method::POST,
                    &format!("{pages}/missing"),
                    Some(json!({"hashes": [hash]})),
                )
                .await,
                send(
                    &acme,
                    Method::POST,
                    &format!("{pages}/versions"),
                    Some(commit),
                )
                .await,
            ];
            for (status, body) in attempts {
                assert_eq!(status, StatusCode::CONFLICT, "{body}");
                assert_eq!(body["code"], code, "{body}");
                // The reason is the operator's: not in the message.
                let state = code.strip_prefix("owner_").unwrap();
                let message = body["message"].as_str().unwrap();
                assert!(
                    message.starts_with(&format!("owner acme is {state}: no ")),
                    "{body}"
                );
                assert!(!message.contains("review"), "{body}");
            }
            assert_eq!(
                put_raw(&router, &acme, &format!("{pages}/blobs/{hash}"), index).await,
                StatusCode::CONFLICT
            );
        }
    };
    refused("owner_frozen").await;
    // What it has stays changeable.
    let (status, body) = send(
        &acme,
        Method::PATCH,
        "/v1/owners/acme/sites/web",
        Some(json!({"cache": false})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = put_project_as(&router, &acme, "docs", &project, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // Lifting a pause keeps a frozen owner frozen; pausing makes it paused.
    let pause = "/v1/owners/acme/pause";
    let (status, body) = send(&any, Method::PUT, pause, Some(json!({"paused": false}))).await;
    assert_eq!((status, &body["paused"]), (StatusCode::OK, &json!(false)));
    let (_, owner) = send(&acme, Method::GET, "/v1/owners/acme", None).await;
    assert_eq!(owner["state"]["state"], "frozen");
    let (_, paused) = send(&any, Method::GET, "/v1/paused-owners", None).await;
    assert_eq!(paused, json!([]));
    let paused = json!({"paused": true, "reason": "review"});
    let (status, _) = send(&any, Method::PUT, pause, Some(paused)).await;
    assert_eq!(status, StatusCode::OK);
    let (_, list) = send(&any, Method::GET, "/v1/owner-states?state=paused", None).await;
    assert_eq!(list[0]["owner"], "acme");
    refused("owner_paused").await;

    let (status, body) = send(&any, Method::PUT, state, Some(json!({"state": "active"}))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body, json!({"owner": "acme", "state": "active"}));
    let (status, _) = send(
        &acme,
        Method::POST,
        "/v1/owners/acme/sites",
        Some(site("new")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
}

/// Limits over the API: node defaults, an owner's own, 409 at a count
/// limit, 413 over its Pages storage, and only known keys with whole
/// numbers in a PUT.
#[tokio::test]
async fn owner_limit_routes() {
    let test = testing::sqlite().await;
    let store = &test.store;
    let router = Api::new(store.clone())
        .with_owner_defaults(crate::config::OwnersConfig {
            max_sites: Some(1),
            max_tunnels: None,
        })
        .with_pages_limits(PagesLimits {
            max_stored_per_owner: 100,
            ..Default::default()
        })
        .router();
    let any = token(store, None, &[Scope::SitesWrite, Scope::Admin]).await;
    let acme = token(store, Some("acme"), &[Scope::SitesWrite]).await;
    let send = |token: &str, method: Method, path: &str, body: Option<Value>| {
        let (router, token, path) = (router.clone(), token.to_owned(), path.to_owned());
        async move { call(&router, REMOTE, Some(&token), method, &path, body).await }
    };
    let site = |name: &str| {
        json!({"name": name, "hostnames": [format!("{name}.example.com")],
               "origin": "http://10.0.0.1:80"})
    };
    let sites = "/v1/owners/acme/sites";
    let limits = "/v1/owners/acme/limits";

    let (status, view) = send(&acme, Method::GET, limits, None).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(
        view,
        json!({
            "owner": "acme",
            "overrides": {"pages_storage": null, "max_sites": null, "max_tunnels": null},
            "effective": {"pages_storage": 100, "max_sites": 1, "max_tunnels": null},
            "used": {"sites": 0, "tunnels": 0, "pages_stored": 0},
        })
    );
    let (status, _) = send(&acme, Method::POST, sites, Some(site("web"))).await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, body) = send(&acme, Method::POST, sites, Some(site("blog"))).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "limit_reached");
    assert!(
        body["message"].as_str().unwrap().contains("max_sites = 1"),
        "{body}"
    );
    let project = json!({"hostnames": ["blog.example.com"], "origin": "http://10.0.0.1:80"});
    let (status, body) = put_project_as(&router, &acme, "blog", &project, None).await;
    assert_eq!(
        (status, &body["code"]),
        (StatusCode::CONFLICT, &json!("limit_reached"))
    );

    // Only a token for any owner sets them; only known keys, whole numbers.
    let own = json!({"max_sites": 2, "pages_storage": 10});
    let (status, _) = send(&acme, Method::PUT, limits, Some(own.clone())).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    for bad in [
        json!({"max_zones": 1}),
        json!({"max_sites": -1}),
        json!({"max_sites": 1.5}),
        json!({"max_sites": "2"}),
        json!([]),
    ] {
        let (status, body) = send(&any, Method::PUT, limits, Some(bad.clone())).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {body}");
        assert_eq!(body["code"], "bad_request");
    }
    let (status, view) = send(&any, Method::PUT, limits, Some(own)).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(view["overrides"]["max_sites"], 2);
    assert_eq!(view["effective"]["pages_storage"], 10);
    assert_eq!(view["used"]["sites"], 1);
    let (status, _) = send(&acme, Method::POST, sites, Some(site("blog"))).await;
    assert_eq!(status, StatusCode::CREATED);

    // The owner's own Pages storage: 413 beyond it.
    let big: &'static [u8] = &[b'x'; 11];
    let big_hash = crate::blobs::hash_hex(big);
    let blob = format!("/v1/owners/acme/sites/web/pages/blobs/{big_hash}");
    assert_eq!(
        put_raw(&router, &acme, &blob, big).await,
        StatusCode::PAYLOAD_TOO_LARGE
    );

    // A move over the new owner's count limit.
    let (status, _) = send(
        &any,
        Method::POST,
        "/v1/owners/other/sites",
        Some(site("own")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, body) = send(
        &any,
        Method::POST,
        "/v1/owners/acme/move",
        Some(json!({"to": "other", "sites": ["web"]})),
    )
    .await;
    assert_eq!(
        (status, &body["code"]),
        (StatusCode::CONFLICT, &json!("limit_reached"))
    );

    // An empty body clears every override: the defaults again.
    let (status, view) = send(&any, Method::PUT, limits, Some(json!({}))).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(view["effective"]["max_sites"], 1);
    let (_, owner) = send(&acme, Method::GET, "/v1/owners/acme", None).await;
    assert_eq!(owner["limits"], view);
}
