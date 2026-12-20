//! The Pages methods of the client against a small in-process HTTP server
//! that records the requests and gives canned answers.

#![cfg(feature = "client")]

use std::{
    convert::Infallible,
    net::SocketAddr,
    sync::{Arc, Mutex},
};

use bytes::Bytes;
use futures_util::stream;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::{
    Request, Response, StatusCode,
    body::{Frame, Incoming},
    service::service_fn,
};
use hyper_util::{rt::TokioIo, server::conn::auto};
use mycel_api::{
    Client, Error, UploadBody,
    types::{NotFoundHandling, PagesCommit, PagesFile, Route, RouteTarget, pages::ON_BEHALF_OF},
};
use tokio::net::TcpListener;

/// What the server saw of a request.
#[derive(Debug)]
struct Seen {
    method: String,
    path: String,
    content_type: Option<String>,
    chunked: bool,
    on_behalf_of: Option<String>,
    body: Bytes,
}

const VERSION: &str = r#"{"id":"5f0c4c4e-45c4-4b32-9a58-4b1d0b3f0a11","site_id":"0a2a3a50-9d0b-4a0e-8d7a-5b9c0d1e2f33","created_at":1700000000,"created_by":"token:ci","files":1,"bytes":3,"not_found_handling":"404-page","active":true}"#;

/// Canned answers by path suffix; anything unknown is an empty 204.
async fn server() -> (SocketAddr, Arc<Mutex<Vec<Seen>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            let log = log.clone();
            tokio::spawn(async move {
                let service = service_fn(move |request: Request<Incoming>| {
                    let log = log.clone();
                    async move {
                        let (parts, body) = request.into_parts();
                        let body = body.collect().await.unwrap().to_bytes();
                        let path = parts.uri.path().to_owned();
                        log.lock().unwrap().push(Seen {
                            method: parts.method.to_string(),
                            path: path.clone(),
                            content_type: parts
                                .headers
                                .get("content-type")
                                .map(|v| v.to_str().unwrap().to_owned()),
                            chunked: parts.headers.get("transfer-encoding").is_some(),
                            on_behalf_of: parts
                                .headers
                                .get(ON_BEHALF_OF)
                                .map(|v| v.to_str().unwrap().to_owned()),
                            body,
                        });
                        let (status, text) = if path.ends_with("/blobs/too-big") {
                            (
                                StatusCode::PAYLOAD_TOO_LARGE,
                                r#"{"code":"too_large","message":"file is too large"}"#,
                            )
                        } else if path.ends_with("/routes") {
                            (
                                StatusCode::OK,
                                r#"{"routes":[{"path":"/api/*","target":"origin"}]}"#,
                            )
                        } else if path.ends_with("/missing") {
                            (StatusCode::OK, r#"{"missing":["bb"]}"#)
                        } else if path.ends_with("/versions") && parts.method == "GET" {
                            (StatusCode::OK, "[]")
                        } else if path.ends_with("/versions") {
                            (StatusCode::CREATED, VERSION)
                        } else if path.ends_with("/activate") {
                            (StatusCode::OK, VERSION)
                        } else if path.ends_with("/deactivate") {
                            (StatusCode::OK, "{}")
                        } else {
                            (StatusCode::NO_CONTENT, "")
                        };
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(status)
                                .body(Full::new(Bytes::from(text)))
                                .unwrap(),
                        )
                    }
                });
                let _ = auto::Builder::new(hyper_util::rt::TokioExecutor::new())
                    .serve_connection(TokioIo::new(tcp), service)
                    .await;
            });
        }
    });
    (addr, seen)
}

fn client(addr: SocketAddr) -> Client {
    Client::builder(format!("http://{addr}"))
        .token("mycel_x")
        .build()
        .unwrap()
}

#[tokio::test]
async fn pages_calls() {
    let (addr, seen) = server().await;
    let client = client(addr);

    let missing = client
        .pages_missing("acme", "web", &["aa".into(), "bb".into()])
        .await
        .unwrap();
    assert_eq!(missing, ["bb"]);

    client
        .pages_put_blob("acme", "web", "bb", Bytes::from_static(b"abc"))
        .await
        .unwrap();

    let commit = PagesCommit {
        files: vec![PagesFile {
            path: "/index.html".into(),
            hash: "bb".into(),
            content_type: None,
        }],
        not_found_handling: NotFoundHandling::Page404,
        html_handling: Default::default(),
        markdown_negotiation: false,
        activate: true,
    };
    let version = client.pages_commit("acme", "web", &commit).await.unwrap();
    assert!(version.active);
    assert_eq!(version.not_found_handling, NotFoundHandling::Page404);

    assert!(
        client
            .pages_versions("acme", "web")
            .await
            .unwrap()
            .is_empty()
    );
    let id = version.id.to_string();
    let activated = client.pages_activate("acme", "web", &id).await.unwrap();
    assert_eq!(activated.id, version.id);
    // The server answers `{}`, which does not decode as a site; the request
    // still reached the route.
    let err = client.pages_deactivate("acme", "web").await.unwrap_err();
    assert!(matches!(err, Error::Decode(_)), "{err}");

    let seen = seen.lock().unwrap();
    let routes: Vec<(&str, &str)> = seen
        .iter()
        .map(|s| (s.method.as_str(), s.path.as_str()))
        .collect();
    assert_eq!(
        routes,
        [
            ("POST", "/v1/owners/acme/sites/web/pages/missing"),
            ("PUT", "/v1/owners/acme/sites/web/pages/blobs/bb"),
            ("POST", "/v1/owners/acme/sites/web/pages/versions"),
            ("GET", "/v1/owners/acme/sites/web/pages/versions"),
            (
                "POST",
                &format!("/v1/owners/acme/sites/web/pages/versions/{id}/activate")
            ),
            ("POST", "/v1/owners/acme/sites/web/pages/deactivate"),
        ]
    );
    assert_eq!(seen[0].content_type.as_deref(), Some("application/json"));
    assert_eq!(seen[0].body, r#"{"hashes":["aa","bb"]}"#);
    assert_eq!(
        seen[1].content_type.as_deref(),
        Some("application/octet-stream")
    );
    assert_eq!(seen[1].body, "abc");
    assert!(!seen[1].chunked, "a buffer has a length");
    assert_eq!(seen[4].content_type, None);
}

#[tokio::test]
async fn on_behalf_of_names_the_principal() {
    let (addr, seen) = server().await;
    let client = client(addr);
    let commit = PagesCommit {
        files: Vec::new(),
        not_found_handling: NotFoundHandling::Page404,
        html_handling: Default::default(),
        markdown_negotiation: false,
        activate: false,
    };
    let acting = client.on_behalf_of("app:user:abc");
    assert_eq!(acting.token(), Some("mycel_x"));
    acting.pages_commit("acme", "web", &commit).await.unwrap();
    client.pages_commit("acme", "web", &commit).await.unwrap();
    // Every request of the clone carries it, uploads included.
    acting
        .pages_put_blob("acme", "web", "bb", Bytes::from_static(b"abc"))
        .await
        .unwrap();
    {
        let seen = seen.lock().unwrap();
        assert_eq!(seen[0].on_behalf_of.as_deref(), Some("app:user:abc"));
        assert_eq!(seen[1].on_behalf_of, None);
        assert_eq!(seen[2].on_behalf_of.as_deref(), Some("app:user:abc"));
    }

    // A bad value fails before any request, without a panic.
    for bad in ["a b", "", "line\nbreak", "ü", &"x".repeat(129)] {
        let err = client
            .on_behalf_of(bad)
            .pages_commit("acme", "web", &commit)
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Config(_)), "{bad:?}: {err}");
    }
    assert_eq!(seen.lock().unwrap().len(), 3);
}

#[tokio::test]
async fn streamed_upload_is_chunked() {
    let (addr, seen) = server().await;
    let client = client(addr);
    let parts = ["ab", "cd", "ef"].map(|part| Ok(Frame::data(Bytes::from(part))));
    let body: UploadBody = StreamBody::new(stream::iter(parts)).boxed_unsync();
    client
        .pages_put_blob_stream("acme", "web", "cc", body)
        .await
        .unwrap();
    let seen = seen.lock().unwrap();
    assert_eq!(seen[0].body, "abcdef");
    assert!(seen[0].chunked);
    assert_eq!(
        seen[0].content_type.as_deref(),
        Some("application/octet-stream")
    );
}

#[tokio::test]
async fn upload_errors_come_back() {
    let (addr, _) = server().await;
    let err = client(addr)
        .pages_put_blob("acme", "web", "too-big", Bytes::from_static(b"x"))
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Api { status: 413, .. }), "{err}");
    assert_eq!(err.code(), Some("too_large"));
    let err = client(addr)
        .pages_put_blob("acme", "web", "", Bytes::new())
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Config(_)), "{err}");
}

#[tokio::test]
async fn routes_are_read_and_replaced() {
    let (addr, seen) = server().await;
    let client = client(addr);
    let want = vec![Route {
        path: "/api/*".into(),
        target: RouteTarget::Origin,
    }];
    assert_eq!(client.routes("acme", "web").await.unwrap().routes, want);
    let stored = client.set_routes("acme", "web", &want).await.unwrap();
    assert_eq!(stored.routes, want);
    client.set_routes("acme", "web", &[]).await.unwrap();

    let seen = seen.lock().unwrap();
    let calls: Vec<(&str, &str)> = seen
        .iter()
        .map(|s| (s.method.as_str(), s.path.as_str()))
        .collect();
    assert_eq!(
        calls,
        [
            ("GET", "/v1/owners/acme/sites/web/routes"),
            ("PUT", "/v1/owners/acme/sites/web/routes"),
            ("PUT", "/v1/owners/acme/sites/web/routes"),
        ]
    );
    assert_eq!(seen[0].body, "");
    assert_eq!(seen[1].content_type.as_deref(), Some("application/json"));
    assert_eq!(
        seen[1].body,
        r#"{"routes":[{"path":"/api/*","target":"origin"}]}"#
    );
    assert_eq!(seen[2].body, r#"{"routes":[]}"#);
}
