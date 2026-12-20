//! Pages end to end on one node (`role = "all"`): deploy a directory
//! through the API, the edge fills the version and serves it without the
//! origin; a new deploy switches, an activate rolls back.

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
use hyper::{
    HeaderMap, Method, Request, Response, StatusCode, body::Incoming, service::service_fn,
};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::{TokioExecutor, TokioIo},
    server::conn::auto,
};
use mycel::store::{DEFAULT_OWNER, Key, SiteChange, SitePatch, SiteSpec, StoreError};
use mycel_api::types::{HtmlHandling, NotFoundHandling, Route, RouteTarget};
use tokio::net::TcpListener;
use uuid::Uuid;

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn origin() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let service = service_fn(|_: Request<Incoming>| async move {
                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from("origin"))))
                });
                let _ = auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tcp), service)
                    .await;
            });
        }
    });
    addr
}

/// An origin that counts its requests, answers `origin:<path>` (cacheable)
/// and 404 for `/api/missing`.
async fn counting_origin() -> (SocketAddr, Arc<AtomicUsize>) {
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
                        let mut response = Response::new(Full::new(Bytes::from(format!(
                            "origin:{} {path}",
                            request.method()
                        ))));
                        if path == "/api/missing" {
                            *response.status_mut() = StatusCode::NOT_FOUND;
                        }
                        response
                            .headers_mut()
                            .insert("cache-control", "public, max-age=60".parse().unwrap());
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

async fn get(
    client: &Client<HttpConnector, Full<Bytes>>,
    edge: SocketAddr,
    method: Method,
    path: &str,
    headers: &[(&str, &str)],
) -> (StatusCode, HeaderMap, Bytes) {
    let mut request = Request::builder()
        .method(method)
        .uri(format!("http://{edge}{path}"))
        .header("host", "web.test");
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let response = client
        .request(request.body(Full::new(Bytes::new())).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, headers, body)
}

/// Waits until the edge serves `version`.
async fn until_serves(
    client: &Client<HttpConnector, Full<Bytes>>,
    edge: SocketAddr,
    version: Uuid,
) {
    for _ in 0..100 {
        let (_, headers, _) = get(client, edge, Method::GET, "/", &[]).await;
        if headers
            .get("x-mycel-pages")
            .is_some_and(|v| v == version.to_string().as_str())
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("the edge never served version {version}");
}

fn assets(
    not_found_handling: NotFoundHandling,
    html_handling: HtmlHandling,
) -> mycel::deploy::Assets {
    mycel::deploy::Assets {
        directory: PathBuf::from("out"),
        not_found_handling,
        html_handling,
        markdown_negotiation: false,
    }
}

fn write(dir: &std::path::Path, path: &str, data: &[u8]) {
    let file = dir.join(path);
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    std::fs::write(file, data).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn deploy_serve_switch_and_roll_back() {
    let dir = TempDir(std::env::temp_dir().join(format!("mycel-pages-{}", Uuid::new_v4())));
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
    let origin = origin().await;
    store
        .create_site(
            DEFAULT_OWNER,
            SiteSpec {
                name: "web".into(),
                hostnames: vec!["web.test".into()],
                origin: Some(format!("http://{origin}").parse().unwrap()),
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
    let http = edge.http_addr;
    let client: Client<HttpConnector, Full<Bytes>> =
        Client::builder(TokioExecutor::new()).build_http();

    // Before any deploy the origin answers.
    let (status, _, body) = get(&client, http, Method::GET, "/", &[]).await;
    assert_eq!((status, &body[..]), (StatusCode::OK, &b"origin"[..]));

    // A Next-style static export: about.html next to an about/ directory.
    let out = dir.0.join("out");
    let script = "console.log('hello pages');\n".repeat(200);
    write(&out, "index.html", b"<h1>home v1</h1>");
    write(&out, "about.html", b"<h1>about</h1>");
    write(&out, "about/team.html", b"<h1>team</h1>");
    write(&out, "docs/index.html", b"<h1>docs</h1>");
    write(&out, "404.html", b"<h1>not here</h1>");
    write(&out, "_next/static/app.js", script.as_bytes());
    write(&out, "logo.png", &[0x89, b'P', b'N', b'G', 1, 2, 3]);

    let api = mycel::api::Api::new(store.clone()).router();
    let cli = mycel::client::Client::InProcess(api);
    let base = format!("/v1/owners/{DEFAULT_OWNER}/sites/web/pages");
    let files = mycel::deploy::collect_files(&out).unwrap();
    assert_eq!(files.len(), 7);
    let served = assets(NotFoundHandling::Page404, HtmlHandling::default());
    let v1 = mycel::deploy::deploy(&cli, &base, &files, &served)
        .await
        .unwrap();
    assert_eq!(v1.uploaded, 7);
    until_serves(&client, http, v1.version.id).await;

    let ok = |path: &str, want: &str| {
        let client = client.clone();
        let path = path.to_owned();
        let want = want.to_owned();
        async move {
            let (status, headers, body) = get(&client, http, Method::GET, &path, &[]).await;
            assert_eq!(status, StatusCode::OK, "{path}");
            assert_eq!(String::from_utf8_lossy(&body), want, "{path}");
            headers
        }
    };
    let headers = ok("/", "<h1>home v1</h1>").await;
    assert_eq!(headers["content-type"], "text/html; charset=utf-8");
    assert_eq!(
        headers["cache-control"],
        "public, max-age=0, must-revalidate"
    );
    assert_eq!(headers["x-mycel-cache"], "HIT");
    ok("/about", "<h1>about</h1>").await;
    ok("/about/team", "<h1>team</h1>").await;
    ok("/docs/", "<h1>docs</h1>").await;

    // auto-trailing-slash: one canonical URL per page, 308 from the others
    // (query kept), still a Pages answer.
    let moved = |path: &str, to: &str| {
        let client = client.clone();
        let path = path.to_owned();
        let to = to.to_owned();
        async move {
            let (status, headers, body) = get(&client, http, Method::GET, &path, &[]).await;
            assert_eq!(status, StatusCode::PERMANENT_REDIRECT, "{path}");
            assert_eq!(headers["location"], to.as_str(), "{path}");
            assert!(body.is_empty(), "{path}");
            headers
        }
    };
    let redirected = moved("/about.html?x=1", "/about?x=1").await;
    assert_eq!(redirected["x-mycel-cache"], "HIT");
    assert!(redirected.get("x-mycel-pages").is_some());
    moved("/about/", "/about").await;
    moved("/docs", "/docs/").await;
    moved("/docs/index.html", "/docs/").await;
    moved("/index.html", "/").await;

    // Not found: the 404 page with status 404; never the origin.
    let (status, _, body) = get(&client, http, Method::GET, "/nope/deeper", &[]).await;
    assert_eq!(
        (status, &body[..]),
        (StatusCode::NOT_FOUND, &b"<h1>not here</h1>"[..])
    );

    // ETag and 304.
    let etag = headers["etag"].to_str().unwrap().to_owned();
    let (status, _, body) = get(&client, http, Method::GET, "/", &[("if-none-match", &etag)]).await;
    assert_eq!(status, StatusCode::NOT_MODIFIED);
    assert!(body.is_empty());

    // Compressed copies for compressible files, not for images.
    let (status, headers, body) = get(
        &client,
        http,
        Method::GET,
        "/_next/static/app.js",
        &[("accept-encoding", "gzip, br")],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["content-encoding"], "br");
    assert_eq!(headers["vary"], "Accept-Encoding");
    assert!(body.len() < script.len() / 10);
    let (_, headers, body) = get(&client, http, Method::GET, "/_next/static/app.js", &[]).await;
    assert!(headers.get("content-encoding").is_none());
    assert_eq!(body.len(), script.len());
    let (_, headers, _) = get(
        &client,
        http,
        Method::GET,
        "/logo.png",
        &[("accept-encoding", "br")],
    )
    .await;
    assert_eq!(headers["content-type"], "image/png");
    assert!(headers.get("content-encoding").is_none());

    // HEAD: headers only; other methods are refused.
    let (status, headers, body) = get(&client, http, Method::HEAD, "/about", &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["content-length"], "14");
    assert!(body.is_empty());
    let (status, headers, _) = get(&client, http, Method::POST, "/", &[]).await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(headers["allow"], "GET, HEAD");

    // A second deploy uploads only what changed and switches, with its own
    // html_handling.
    write(&out, "index.html", b"<h1>home v2</h1>");
    let files = mycel::deploy::collect_files(&out).unwrap();
    let served = assets(NotFoundHandling::Page404, HtmlHandling::DropTrailingSlash);
    let v2 = mycel::deploy::deploy(&cli, &base, &files, &served)
        .await
        .unwrap();
    assert_eq!(v2.uploaded, 1);
    until_serves(&client, http, v2.version.id).await;
    ok("/", "<h1>home v2</h1>").await;
    ok("/docs", "<h1>docs</h1>").await;
    moved("/docs/", "/docs").await;

    // Back to the first version.
    store
        .pages_activate(DEFAULT_OWNER, &Key::Name("web".into()), v1.version.id)
        .await
        .unwrap();
    until_serves(&client, http, v1.version.id).await;
    ok("/", "<h1>home v1</h1>").await;
    moved("/docs", "/docs/").await;

    // After a restart the edge serves the version from disk at once.
    edge.shutdown().await;
    let edge = mycel::Edge::start(&config, store.clone()).await.unwrap();
    let (status, headers, body) = get(&client, edge.http_addr, Method::GET, "/", &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(&body[..], b"<h1>home v1</h1>");
    assert_eq!(headers["x-mycel-pages"], v1.version.id.to_string().as_str());
    edge.shutdown().await;
}

fn api_to_origin() -> Vec<Route> {
    vec![Route {
        path: "/api/*".into(),
        target: RouteTarget::Origin,
    }]
}

async fn start(
    dir: &TempDir,
    origin: SocketAddr,
) -> (mycel::store::Store, mycel::Edge, mycel::Config) {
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
    store
        .create_site(
            DEFAULT_OWNER,
            SiteSpec {
                name: "web".into(),
                hostnames: vec!["web.test".into()],
                origin: Some(format!("http://{origin}").parse().unwrap()),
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
    (store, edge, config)
}

/// Waits until `/api/probe` is answered by the origin, uncached.
async fn until_routed(client: &Client<HttpConnector, Full<Bytes>>, edge: SocketAddr) {
    for _ in 0..100 {
        let (_, headers, _) = get(client, edge, Method::GET, "/api/probe", &[]).await;
        if headers.get("x-mycel-cache").is_some_and(|v| v == "BYPASS")
            && headers.get("x-mycel-pages").is_none()
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("the edge never got the routes");
}

#[tokio::test(flavor = "multi_thread")]
async fn routes_send_paths_to_the_origin_past_a_single_page_app() {
    let dir = TempDir(std::env::temp_dir().join(format!("mycel-routes-{}", Uuid::new_v4())));
    let (origin, count) = counting_origin().await;
    let (store, edge, _config) = start(&dir, origin).await;
    let http = edge.http_addr;
    let client: Client<HttpConnector, Full<Bytes>> =
        Client::builder(TokioExecutor::new()).build_http();
    let web = Key::Name("web".into());

    let out = dir.0.join("out");
    write(&out, "index.html", b"<h1>spa</h1>");
    write(&out, "app.js", b"console.log('app');\n");
    let api = mycel::api::Api::new(store.clone()).router();
    let cli = mycel::client::Client::InProcess(api);
    let base = format!("/v1/owners/{DEFAULT_OWNER}/sites/web/pages");
    let files = mycel::deploy::collect_files(&out).unwrap();
    let served = assets(
        NotFoundHandling::SinglePageApplication,
        HtmlHandling::default(),
    );
    let v1 = mycel::deploy::deploy(&cli, &base, &files, &served)
        .await
        .unwrap();
    until_serves(&client, http, v1.version.id).await;
    store
        .set_routes(DEFAULT_OWNER, &web, api_to_origin())
        .await
        .unwrap();
    until_routed(&client, http).await;
    assert_eq!(
        store
            .get_site(DEFAULT_OWNER, &web)
            .await
            .unwrap()
            .routes
            .len(),
        1
    );

    // Routed to the origin: every request goes there, never cached.
    let before = count.load(Ordering::SeqCst);
    for _ in 0..2 {
        let (status, headers, body) = get(&client, http, Method::GET, "/api/x", &[]).await;
        assert_eq!(
            (status, &body[..]),
            (StatusCode::OK, &b"origin:GET /api/x"[..])
        );
        assert_eq!(headers["x-mycel-cache"], "BYPASS");
        assert!(headers.get("x-mycel-pages").is_none());
    }
    assert_eq!(count.load(Ordering::SeqCst), before + 2);
    // Any method (assets would answer 405).
    let (status, _, body) = get(&client, http, Method::POST, "/api/x", &[]).await;
    assert_eq!(
        (status, &body[..]),
        (StatusCode::OK, &b"origin:POST /api/x"[..])
    );
    // The origin's own 404, not the app's index.html.
    let (status, _, body) = get(&client, http, Method::GET, "/api/missing", &[]).await;
    assert_eq!(
        (status, &body[..]),
        (StatusCode::NOT_FOUND, &b"origin:GET /api/missing"[..])
    );
    assert_eq!(count.load(Ordering::SeqCst), before + 4);

    // Everything else is the Pages version; the origin is not asked.
    let (status, headers, body) = get(&client, http, Method::GET, "/dashboard", &[]).await;
    assert_eq!((status, &body[..]), (StatusCode::OK, &b"<h1>spa</h1>"[..]));
    assert_eq!(headers["x-mycel-pages"], v1.version.id.to_string().as_str());
    let (status, _, body) = get(&client, http, Method::GET, "/app.js", &[]).await;
    assert_eq!(
        (status, &body[..]),
        (StatusCode::OK, &b"console.log('app');\n"[..])
    );
    // "/api" itself is not under "/api/*".
    let (_, headers, body) = get(&client, http, Method::GET, "/api", &[]).await;
    assert_eq!(&body[..], b"<h1>spa</h1>");
    assert!(headers.get("x-mycel-pages").is_some());
    assert_eq!(count.load(Ordering::SeqCst), before + 4);
    edge.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn routes_skip_the_cache_without_a_version() {
    let dir = TempDir(std::env::temp_dir().join(format!("mycel-routes-{}", Uuid::new_v4())));
    let (origin, count) = counting_origin().await;
    let (store, edge, _config) = start(&dir, origin).await;
    let http = edge.http_addr;
    let client: Client<HttpConnector, Full<Bytes>> =
        Client::builder(TokioExecutor::new()).build_http();

    // Without routes the cache serves the second request.
    for _ in 0..2 {
        let (status, _, _) = get(&client, http, Method::GET, "/api/x", &[]).await;
        assert_eq!(status, StatusCode::OK);
    }
    assert_eq!(count.load(Ordering::SeqCst), 1);

    // With the route, the stored answer is not served any more.
    store
        .set_routes(DEFAULT_OWNER, &Key::Name("web".into()), api_to_origin())
        .await
        .unwrap();
    until_routed(&client, http).await;
    let before = count.load(Ordering::SeqCst);
    for _ in 0..2 {
        let (_, headers, body) = get(&client, http, Method::GET, "/api/x", &[]).await;
        assert_eq!(&body[..], b"origin:GET /api/x");
        assert_eq!(headers["x-mycel-cache"], "BYPASS");
    }
    assert_eq!(count.load(Ordering::SeqCst), before + 2);
    // Other paths still use the cache.
    for _ in 0..2 {
        get(&client, http, Method::GET, "/other", &[]).await;
    }
    assert_eq!(count.load(Ordering::SeqCst), before + 3);
    edge.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_site_without_an_origin_serves_pages_only() {
    let dir = TempDir(std::env::temp_dir().join(format!("mycel-pages-only-{}", Uuid::new_v4())));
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
    let site = store
        .create_site(
            DEFAULT_OWNER,
            SiteSpec {
                name: "web".into(),
                hostnames: vec!["web.test".into()],
                origin: None,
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
    assert_eq!(site.origin, None);
    assert_eq!(site.tunnel_id, None);
    let edge = mycel::Edge::start(&config, store.clone()).await.unwrap();
    let http = edge.http_addr;
    let client: Client<HttpConnector, Full<Bytes>> =
        Client::builder(TokioExecutor::new()).build_http();
    let web = Key::Name("web".into());

    // Nothing deployed: the edge's own 404, never cached.
    let nothing = || async {
        let (status, headers, body) = get(&client, http, Method::GET, "/any", &[]).await;
        (status, headers, String::from_utf8_lossy(&body).into_owned())
    };
    let (status, headers, body) = nothing().await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(body.contains("Nothing deployed yet"), "{body}");
    assert_eq!(headers["cache-control"], "no-store");
    assert!(headers.get("x-mycel-pages").is_none());

    // Routes to the origin need an origin.
    let err = store
        .set_routes(DEFAULT_OWNER, &web, api_to_origin())
        .await
        .unwrap_err();
    assert!(matches!(err, StoreError::Invalid(_)), "{err}");
    assert!(err.to_string().contains("no origin"), "{err}");
    store
        .set_routes(
            DEFAULT_OWNER,
            &web,
            vec![Route {
                path: "/app/*".into(),
                target: RouteTarget::Assets,
            }],
        )
        .await
        .unwrap();

    let out = dir.0.join("out");
    write(&out, "index.html", b"<h1>pages only</h1>");
    let api = mycel::api::Api::new(store.clone()).router();
    let cli = mycel::client::Client::InProcess(api);
    let base = format!("/v1/owners/{DEFAULT_OWNER}/sites/web/pages");
    let files = mycel::deploy::collect_files(&out).unwrap();
    let served = assets(NotFoundHandling::Page404, HtmlHandling::default());
    let v1 = mycel::deploy::deploy(&cli, &base, &files, &served)
        .await
        .unwrap();
    until_serves(&client, http, v1.version.id).await;
    let (status, _, body) = get(&client, http, Method::GET, "/", &[]).await;
    assert_eq!(
        (status, &body[..]),
        (StatusCode::OK, &b"<h1>pages only</h1>"[..])
    );

    // Deactivated: back to "Nothing deployed yet".
    store.pages_deactivate(DEFAULT_OWNER, &web).await.unwrap();
    let mut answer = nothing().await;
    // (The version's own 404 for /any until the edge has the change.)
    for _ in 0..100 {
        if answer.1.get("x-mycel-pages").is_none() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        answer = nothing().await;
    }
    assert_eq!(answer.0, StatusCode::NOT_FOUND);
    assert!(answer.2.contains("Nothing deployed yet"), "{}", answer.2);

    // An origin can be added, and removed again once no route needs it.
    let origin = origin().await;
    let patch = |origin: Option<mycel::sites::Origin>| {
        SiteChange::Patch(SitePatch {
            origin: Some(origin),
            ..SitePatch::default()
        })
    };
    let site = store
        .update_site(
            DEFAULT_OWNER,
            &web,
            patch(Some(format!("http://{origin}").parse().unwrap())),
        )
        .await
        .unwrap();
    assert!(site.origin.is_some());
    store
        .set_routes(DEFAULT_OWNER, &web, api_to_origin())
        .await
        .unwrap();
    let err = store
        .update_site(DEFAULT_OWNER, &web, patch(None))
        .await
        .unwrap_err();
    assert!(matches!(err, StoreError::Conflict(_)), "{err}");
    store
        .set_routes(DEFAULT_OWNER, &web, Vec::new())
        .await
        .unwrap();
    let site = store
        .update_site(DEFAULT_OWNER, &web, patch(None))
        .await
        .unwrap();
    assert_eq!(site.origin, None);
    edge.shutdown().await;
}
