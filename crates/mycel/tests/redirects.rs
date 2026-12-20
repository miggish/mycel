//! A site's redirects and rewrites at the edge: after the canonical and
//! HTTPS redirects (and never for a paused owner), the first matching
//! redirect answers; else the first matching rewrite changes the path that
//! routes, the cache, the Pages version and the origin see, once. Header
//! rules keep matching the visitor's path.

use std::{collections::BTreeMap, convert::Infallible, net::SocketAddr, path::PathBuf};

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
use mycel::store::{DEFAULT_OWNER, Key, SiteChange, SitePatch, SiteSpec, Store};
use mycel_api::types::{
    HeaderRule, HtmlHandling, NotFoundHandling, Redirect, Rewrite, Route, RouteTarget,
};
use tokio::net::TcpListener;
use uuid::Uuid;

type HttpClient = Client<HttpConnector, Full<Bytes>>;

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Answers `origin <method> <uri>` (the URI as the origin got it).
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

fn redirect(source: &str, destination: &str) -> Redirect {
    Redirect {
        source: source.into(),
        destination: destination.into(),
        permanent: false,
        status: None,
    }
}

fn rewrite(source: &str, destination: &str) -> Rewrite {
    Rewrite {
        source: source.into(),
        destination: destination.into(),
    }
}

/// Site `web` on `hostnames`, the cache on, no rules.
fn spec(hostnames: &[&str], origin: SocketAddr) -> SiteSpec {
    SiteSpec {
        name: "web".into(),
        hostnames: hostnames.iter().map(|h| (*h).to_owned()).collect(),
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
    }
}

/// A store and an edge (HTTP and HTTPS) in `dir` with the site `spec`.
async fn start(dir: &TempDir, spec: SiteSpec) -> (Store, mycel::Edge) {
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
    store.create_site(DEFAULT_OWNER, spec).await.unwrap();
    let edge = mycel::Edge::start(&config, store.clone()).await.unwrap();
    (store, edge)
}

fn temp_dir() -> TempDir {
    TempDir(std::env::temp_dir().join(format!("mycel-redirects-{}", Uuid::new_v4())))
}

async fn call(
    client: &HttpClient,
    edge: SocketAddr,
    method: Method,
    host: &str,
    path: &str,
) -> (StatusCode, HeaderMap, String) {
    let request = Request::builder()
        .method(method)
        .uri(format!("http://{edge}{path}"))
        .header("host", host)
        .header("accept", "text/plain")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let response = client.request(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, headers, String::from_utf8_lossy(&body).into_owned())
}

/// `GET path` on `web.test`: the status and `Location` of a redirect.
async fn redirected(client: &HttpClient, edge: SocketAddr, path: &str) -> (StatusCode, String) {
    let (status, headers, body) = call(client, edge, Method::GET, "web.test", path).await;
    assert_eq!(body, "", "{path}");
    assert!(headers.get("cache-control").is_none(), "{path}");
    let location = headers
        .get("location")
        .unwrap_or_else(|| panic!("{path}: no Location ({status})"))
        .to_str()
        .unwrap()
        .to_owned();
    (status, location)
}

/// `GET path` on `web.test`: a 200 with the body.
async fn served(client: &HttpClient, edge: SocketAddr, path: &str) -> (HeaderMap, String) {
    let (status, headers, body) = call(client, edge, Method::GET, "web.test", path).await;
    assert_eq!(status, StatusCode::OK, "{path}: {body}");
    assert!(headers.get("location").is_none(), "{path}");
    (headers, body)
}

/// A self-signed certificate for `names`, stored for the site.
async fn install_cert(store: &Store, site: Uuid, names: &[&str]) {
    let names: Vec<String> = names.iter().map(|n| (*n).to_owned()).collect();
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(names.clone())
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let not_after = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
        + 86_400;
    store
        .install_cert(
            DEFAULT_OWNER,
            site,
            &names,
            &cert.pem(),
            &key.serialize_pem(),
            not_after,
        )
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn redirects_answer_with_their_status_and_location() {
    let dir = temp_dir();
    let mut site = spec(&["web.test"], origin().await);
    site.redirects = vec![
        Redirect {
            permanent: true,
            ..redirect("/perm", "/new-perm")
        },
        redirect("/temp", "/new-temp"),
        Redirect {
            permanent: true,
            status: Some(301),
            ..redirect("/moved", "/new-moved")
        },
        redirect("/first/*", "/one/:splat"),
        redirect("/first/b", "/two"),
        redirect("/blog/*", "/posts/:splat"),
        redirect("^/user/(\\d+)$", "/u/$1"),
        redirect("^/item/(?<id>[a-z]+)$", "/i/${id}"),
        redirect("/keep", "/kept"),
        redirect("/own", "/dest?a=1"),
        redirect("/away", "https://example.org/there"),
        redirect("/both", "/redirected"),
        redirect("^/(.*)/$", "/$1"),
    ];
    site.rewrites = vec![rewrite("/both", "/rewritten")];
    let (_store, edge) = start(&dir, site).await;
    let http = edge.http_addr;
    let client = Client::builder(TokioExecutor::new()).build_http();

    // 308 for `permanent`, else 307; `status` overrides both.
    for (path, status, location) in [
        ("/perm", StatusCode::PERMANENT_REDIRECT, "/new-perm"),
        ("/temp", StatusCode::TEMPORARY_REDIRECT, "/new-temp"),
        ("/moved", StatusCode::MOVED_PERMANENTLY, "/new-moved"),
        // The first match wins.
        ("/first/b", StatusCode::TEMPORARY_REDIRECT, "/one/b"),
        // `:splat` takes what the star matched (encoded).
        (
            "/blog/2026/a%20b",
            StatusCode::TEMPORARY_REDIRECT,
            "/posts/2026/a%20b",
        ),
        ("/user/42", StatusCode::TEMPORARY_REDIRECT, "/u/42"),
        ("/item/abc", StatusCode::TEMPORARY_REDIRECT, "/i/abc"),
        // The visitor's query is appended, unless the destination has one.
        (
            "/keep?x=1&y=2",
            StatusCode::TEMPORARY_REDIRECT,
            "/kept?x=1&y=2",
        ),
        ("/own?x=1", StatusCode::TEMPORARY_REDIRECT, "/dest?a=1"),
        (
            "/away?x=1",
            StatusCode::TEMPORARY_REDIRECT,
            "https://example.org/there?x=1",
        ),
        // A redirect beats a rewrite of the same path.
        ("/both", StatusCode::TEMPORARY_REDIRECT, "/redirected"),
        // A capture cannot make the Location another host's.
        ("//evil.com/", StatusCode::TEMPORARY_REDIRECT, "/evil.com"),
    ] {
        assert_eq!(
            redirected(&client, http, path).await,
            (status, location.to_owned()),
            "{path}"
        );
    }

    // Every method; the origin is not asked.
    let (status, headers, body) = call(&client, http, Method::POST, "web.test", "/temp").await;
    assert_eq!(status, StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(headers["location"], "/new-temp");
    assert_eq!(body, "");
    let (status, _, _) = call(&client, http, Method::HEAD, "web.test", "/perm").await;
    assert_eq!(status, StatusCode::PERMANENT_REDIRECT);

    // Paths no rule matches reach the origin as they came.
    let (_, body) = served(&client, http, "/user/abc?x=1").await;
    assert_eq!(body, "origin GET /user/abc?x=1");

    edge.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn canonical_https_and_paused_come_before_the_rules() {
    let dir = temp_dir();
    let mut site = spec(&["web.test", "www.web.test"], origin().await);
    site.canonical_hostname = Some("web.test".into());
    site.redirects = vec![redirect("/old", "/new")];
    site.rewrites = vec![rewrite("/inside", "/served")];
    let (store, edge) = start(&dir, site).await;
    let http = edge.http_addr;
    let https_port = edge.https_addr.port();
    let client = Client::builder(TokioExecutor::new()).build_http();
    let web = store
        .get_site(DEFAULT_OWNER, &Key::Name("web".into()))
        .await
        .unwrap()
        .id;

    // Another name of the site: to the canonical one first, path kept.
    let (status, headers, _) = call(&client, http, Method::GET, "www.web.test", "/old").await;
    assert_eq!(status, StatusCode::MOVED_PERMANENTLY);
    assert_eq!(headers["location"], "http://web.test/old");
    // There the rule answers.
    assert_eq!(
        redirected(&client, http, "/old").await,
        (StatusCode::TEMPORARY_REDIRECT, "/new".to_owned())
    );

    // With the HTTPS redirect on: plain HTTP goes to HTTPS first.
    install_cert(&store, web, &["web.test", "www.web.test"]).await;
    store
        .update_site(
            DEFAULT_OWNER,
            &Key::Name("web".into()),
            SiteChange::Patch(SitePatch {
                https_redirect: Some(true),
                ..SitePatch::default()
            }),
        )
        .await
        .unwrap();
    edge.reload().await.unwrap();
    for path in ["/old", "/inside"] {
        let (status, headers, _) = call(&client, http, Method::GET, "web.test", path).await;
        assert_eq!(status, StatusCode::MOVED_PERMANENTLY, "{path}");
        assert_eq!(
            headers["location"],
            format!("https://web.test:{https_port}{path}"),
            "{path}"
        );
    }

    // A paused owner's site answers the paused page: no redirect.
    store
        .set_owner_paused(DEFAULT_OWNER, true, None)
        .await
        .unwrap();
    edge.reload().await.unwrap();
    for path in ["/old", "/inside"] {
        let (status, headers, body) = call(&client, http, Method::GET, "web.test", path).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{path}");
        assert!(headers.get("location").is_none(), "{path}");
        assert!(body.contains("Site paused"), "{path}: {body}");
    }

    edge.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn rewrites_change_the_path_behind_the_visitors_url() {
    let dir = temp_dir();
    let mut site = spec(&["web.test"], origin().await);
    site.rewrites = vec![
        rewrite("/old/*", "/new/:splat"),
        rewrite("/search", "/find?q=fixed"),
        rewrite("/a", "/b"),
        rewrite("/b", "/c"),
        rewrite("^/p-(.*)$", "/x/$1"),
    ];
    site.header_rules = vec![
        HeaderRule {
            path: "/old/*".into(),
            set: BTreeMap::from([("x-rule".into(), "old".into())]),
            remove: Vec::new(),
        },
        HeaderRule {
            path: "/new/*".into(),
            set: BTreeMap::from([("x-destination".into(), "new".into())]),
            remove: Vec::new(),
        },
    ];
    let (_store, edge) = start(&dir, site).await;
    let http = edge.http_addr;
    let client = Client::builder(TokioExecutor::new()).build_http();

    // The origin gets the rewritten path, the visitor's query with it;
    // header rules match the visitor's path, not the rewritten one.
    let (headers, body) = served(&client, http, "/old/a?x=1").await;
    assert_eq!(body, "origin GET /new/a?x=1");
    assert_eq!(headers["x-rule"], "old");
    assert!(headers.get("x-destination").is_none());
    // The destination's own query replaces the visitor's.
    let (_, body) = served(&client, http, "/search?q=mine").await;
    assert_eq!(body, "origin GET /find?q=fixed");
    // Applied once: /a serves /b, /b serves /c.
    let (_, body) = served(&client, http, "/a").await;
    assert_eq!(body, "origin GET /b");
    let (_, body) = served(&client, http, "/b").await;
    assert_eq!(body, "origin GET /c");
    // The rewritten path itself is served as it is (header rules too).
    let (headers, body) = served(&client, http, "/new/a").await;
    assert_eq!(body, "origin GET /new/a");
    assert_eq!(headers["x-destination"], "new");
    // A dot segment in the rewritten path is refused like in a request.
    let (status, _, _) = call(&client, http, Method::GET, "web.test", "/p-..").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (_, body) = served(&client, http, "/p-ok").await;
    assert_eq!(body, "origin GET /x/ok");

    edge.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn rewrites_serve_pages_files_and_follow_routes() {
    let dir = temp_dir();
    let mut site = spec(&["web.test"], origin().await);
    site.rewrites = vec![
        rewrite("/app/*", "/index.html"),
        rewrite("/shop/*", "/shop.html"),
        rewrite("/api/*", "/v1/:splat"),
        rewrite("/gone/*", "/missing.html"),
    ];
    let (store, edge) = start(&dir, site).await;
    store
        .set_routes(
            DEFAULT_OWNER,
            &Key::Name("web".into()),
            vec![Route {
                path: "/v1/*".into(),
                target: RouteTarget::Origin,
            }],
        )
        .await
        .unwrap();
    edge.reload().await.unwrap();
    let http = edge.http_addr;
    let client = Client::builder(TokioExecutor::new()).build_http();

    let out = dir.0.join("out");
    for (path, data) in [
        ("index.html", "<h1>home</h1>"),
        ("shop.html", "<h1>shop</h1>"),
        ("404.html", "<h1>not here</h1>"),
    ] {
        let file = out.join(path);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(file, data).unwrap();
    }
    let cli = mycel::client::Client::InProcess(mycel::api::Api::new(store.clone()).router());
    let base = format!("/v1/owners/{DEFAULT_OWNER}/sites/web/pages");
    let files = mycel::deploy::collect_files(&out).unwrap();
    let assets = mycel::deploy::Assets {
        directory: PathBuf::from("out"),
        not_found_handling: NotFoundHandling::Page404,
        html_handling: HtmlHandling::AutoTrailingSlash,
        markdown_negotiation: false,
    };
    let version = mycel::deploy::deploy(&cli, &base, &files, &assets)
        .await
        .unwrap()
        .version
        .id;
    let mut ready = false;
    for _ in 0..100 {
        let (_, headers, _) = call(&client, http, Method::GET, "web.test", "/").await;
        if headers
            .get("x-mycel-pages")
            .is_some_and(|v| v == version.to_string().as_str())
        {
            ready = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(ready, "the edge never served version {version}");

    // The file a rewrite names is served, not redirected to its canonical
    // URL (/index.html -> /, /shop.html -> /shop).
    let (headers, body) = served(&client, http, "/app/settings?tab=1").await;
    assert_eq!(body, "<h1>home</h1>");
    assert_eq!(headers["x-mycel-cache"], "HIT");
    let (_, body) = served(&client, http, "/shop/cart").await;
    assert_eq!(body, "<h1>shop</h1>");
    // Without a rewrite the canonical redirect stays.
    let (status, headers, _) = call(&client, http, Method::GET, "web.test", "/shop.html").await;
    assert_eq!(status, StatusCode::PERMANENT_REDIRECT);
    assert_eq!(headers["location"], "/shop");
    // A rewrite to no file: the version's 404 page.
    let (status, _, body) = call(&client, http, Method::GET, "web.test", "/gone/x").await;
    assert_eq!(
        (status, body.as_str()),
        (StatusCode::NOT_FOUND, "<h1>not here</h1>")
    );

    // A route that matches only the rewritten path sends it to the origin.
    let (headers, body) = served(&client, http, "/api/users?id=7").await;
    assert_eq!(body, "origin GET /v1/users?id=7");
    assert!(headers.get("x-mycel-pages").is_none());
    // Paths no rewrite or route matches stay with the Pages version.
    let (status, headers, _) = call(&client, http, Method::GET, "web.test", "/v2/x").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(headers.get("x-mycel-pages").is_some());

    edge.shutdown().await;
}
