//! The path the edge matches: percent-decoded once, so routes, header
//! rules, cache rules and the Pages lookup see the same path for `/s/x` and
//! `/%73/x`; `.` and `..` segments are refused (400), paths over 8 KiB too
//! (414). The origin still gets the raw URI.

use std::{convert::Infallible, net::SocketAddr, path::PathBuf, time::Duration};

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
use mycel::store::{DEFAULT_OWNER, Key, SiteSpec, Store};
use mycel_api::types::{
    Action, HeaderRule, HtmlHandling, NotFoundHandling, Route, RouteTarget, Rule,
};
use tokio::net::TcpListener;
use uuid::Uuid;

const CSP: &str = "default-src 'self'";

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Answers `origin <method> <uri>`.
async fn origin() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let service = service_fn(|request: Request<Incoming>| async move {
                    let body = format!("origin {} {}", request.method(), request.uri());
                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(body))))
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
    origin: SocketAddr,
    cache_rules: Vec<Rule>,
    header_rules: Vec<HeaderRule>,
) {
    store
        .create_site(
            DEFAULT_OWNER,
            SiteSpec {
                name: name.into(),
                hostnames: vec![format!("{name}.test")],
                origin: Some(format!("http://{origin}").parse().unwrap()),
                origin_tls: Default::default(),
                owner_hints: None,
                cache: true,
                cache_rules,
                https_redirect: false,
                canonical_hostname: None,
                header_rules,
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
    path: &str,
) -> (StatusCode, HeaderMap, String) {
    let request = Request::builder()
        .method(Method::GET)
        .uri(format!("http://{edge}{path}"))
        .header("host", host)
        .body(Full::new(Bytes::new()))
        .unwrap();
    let response = client.request(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, headers, String::from_utf8_lossy(&body).into_owned())
}

/// Waits until `check` holds for the answer to `GET path` on `web.test`.
async fn until(
    client: &Client<HttpConnector, Full<Bytes>>,
    edge: SocketAddr,
    path: &str,
    check: impl Fn(&HeaderMap, &str) -> bool,
) {
    for _ in 0..100 {
        let (_, headers, body) = get(client, edge, "web.test", path).await;
        if check(&headers, &body) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("the edge never answered {path} as expected");
}

fn write(dir: &std::path::Path, path: &str, data: &[u8]) {
    let file = dir.join(path);
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    std::fs::write(file, data).unwrap();
}

/// An edge error page: the status, with the PoP and a request ID.
fn assert_refused(answer: &(StatusCode, HeaderMap, String), status: StatusCode, what: &str) {
    let (got, headers, body) = answer;
    assert_eq!(*got, status, "{what}: {body}");
    assert_eq!(headers["x-mycel-pop"], "test", "{what}");
    assert_eq!(headers["x-mycel-id"].len(), 16, "{what}");
    assert!(!body.starts_with("origin"), "{what}: {body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn rules_and_pages_match_the_decoded_path() {
    let dir = TempDir(std::env::temp_dir().join(format!("mycel-paths-{}", Uuid::new_v4())));
    let origin = origin().await;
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
    let csp = HeaderRule {
        path: "/s/*".into(),
        set: [("content-security-policy".to_owned(), CSP.to_owned())].into(),
        remove: Vec::new(),
    };
    add_site(&store, "web", origin, Vec::new(), vec![csp]).await;
    let bypass = Rule {
        path: "/c/*".into(),
        action: Action::Bypass,
    };
    add_site(&store, "plain", origin, vec![bypass], Vec::new()).await;
    let edge = mycel::Edge::start(&config, store.clone()).await.unwrap();
    let http = edge.http_addr;
    let client: Client<HttpConnector, Full<Bytes>> =
        Client::builder(TokioExecutor::new()).build_http();

    let out = dir.0.join("out");
    write(&out, "index.html", b"<h1>home</h1>");
    write(&out, "s/s1.txt", b"s1");
    write(&out, "p/p1.txt", b"p1");
    write(&out, "404.html", b"root 404");
    write(&out, "s/404.html", b"s 404");
    let api = mycel::api::Api::new(store.clone()).router();
    let cli = mycel::client::Client::InProcess(api);
    let base = format!("/v1/owners/{DEFAULT_OWNER}/sites/web/pages");
    let files = mycel::deploy::collect_files(&out).unwrap();
    let assets = mycel::deploy::Assets {
        directory: PathBuf::from("out"),
        not_found_handling: NotFoundHandling::Page404,
        html_handling: HtmlHandling::default(),
        markdown_negotiation: false,
    };
    let v1 = mycel::deploy::deploy(&cli, &base, &files, &assets)
        .await
        .unwrap();
    let version = v1.version.id.to_string();
    until(&client, http, "/", |headers, _| {
        headers
            .get("x-mycel-pages")
            .is_some_and(|v| v == version.as_str())
    })
    .await;

    // Pages, before any route: an encoded path is the same file and gets
    // the header rule of the decoded one.
    for path in ["/s/s1.txt", "/%73/s1.txt", "/s%2Fs1.txt"] {
        let (status, headers, body) = get(&client, http, "web.test", path).await;
        assert_eq!((status, body.as_str()), (StatusCode::OK, "s1"), "{path}");
        assert_eq!(headers["content-security-policy"], CSP, "{path}");
    }
    let (status, headers, body) = get(&client, http, "web.test", "/%70/p1.txt").await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, "p1"));
    assert!(headers.get("x-mycel-pages").is_some());
    assert!(headers.get("content-security-policy").is_none());
    // The nearest 404.html is looked up along the decoded path too.
    for path in ["/s/missing", "/%73/missing"] {
        let (status, _, body) = get(&client, http, "web.test", path).await;
        assert_eq!(
            (status, body.as_str()),
            (StatusCode::NOT_FOUND, "s 404"),
            "{path}"
        );
    }
    let (status, _, body) = get(&client, http, "web.test", "/missing").await;
    assert_eq!((status, body.as_str()), (StatusCode::NOT_FOUND, "root 404"));

    // `/s/*` to the origin: the encoded form goes there too, with its raw
    // URI, and keeps the header rule.
    store
        .set_routes(
            DEFAULT_OWNER,
            &Key::Name("web".into()),
            vec![Route {
                path: "/s/*".into(),
                target: RouteTarget::Origin,
            }],
        )
        .await
        .unwrap();
    until(&client, http, "/s/s1.txt", |_, body| {
        body.starts_with("origin")
    })
    .await;
    for path in ["/s/s1.txt", "/%73/s1.txt", "/s%2fs1.txt?q=%73"] {
        let (status, headers, body) = get(&client, http, "web.test", path).await;
        assert_eq!(status, StatusCode::OK, "{path}");
        assert_eq!(body, format!("origin GET {path}"));
        assert_eq!(headers["content-security-policy"], CSP, "{path}");
        assert!(headers.get("x-mycel-pages").is_none(), "{path}");
    }
    // Still Pages outside the route.
    let (_, _, body) = get(&client, http, "web.test", "/%70/p1.txt").await;
    assert_eq!(body, "p1");

    // A cache rule matches the decoded path as well.
    for path in ["/c/x", "/%63/x"] {
        let (status, headers, body) = get(&client, http, "plain.test", path).await;
        assert_eq!(status, StatusCode::OK, "{path}");
        assert_eq!(body, format!("origin GET {path}"));
        assert_eq!(headers["x-mycel-cache"], "BYPASS", "{path}");
    }
    // Outside the rule the cache is asked (the origin sends no freshness).
    let (_, headers, _) = get(&client, http, "plain.test", "/d/x").await;
    assert_eq!(headers["x-mycel-cache"], "UNCACHEABLE");

    // `.` and `..` segments, encoded or not: 400 on every site.
    for (host, path) in [
        ("web.test", "/x/%2e%2e/s/s1.txt"),
        ("web.test", "/x/%2E%2E/p/p1.txt"),
        ("web.test", "/s/./s1.txt"),
        ("web.test", "/x/../s/s1.txt"),
        ("web.test", "/s%2F..%2Fs/s1.txt"),
        ("plain.test", "/c/%2e/x"),
    ] {
        let answer = get(&client, http, host, path).await;
        assert_refused(&answer, StatusCode::BAD_REQUEST, path);
    }
    // Decoded once only: `%252e` is the text `%2e`, not a dot.
    let (status, _, body) = get(&client, http, "web.test", "/%252e%252e/s1.txt").await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");

    // A path over 8 KiB: 414 on any host, before any rule; 8 KiB still
    // passes.
    let long = format!("/{}", "a".repeat(9 * 1024));
    for host in ["web.test", "plain.test", "unknown.test"] {
        let answer = get(&client, http, host, &long).await;
        assert_refused(&answer, StatusCode::URI_TOO_LONG, host);
    }
    let longest = format!("/{}", "a".repeat(8 * 1024 - 1));
    let (status, _, _) = get(&client, http, "web.test", &longest).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, body) = get(&client, http, "plain.test", &longest).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, format!("origin GET {longest}"));
    edge.shutdown().await;
}
