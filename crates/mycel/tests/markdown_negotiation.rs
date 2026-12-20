//! Pages with `markdown_negotiation`: a page (`.html`) with a `.md` sibling
//! answers `Accept: text/markdown` with the Markdown, one URL and two
//! bodies, `Vary: Accept` on both; everything else is served as it would be
//! without the option.

use std::path::PathBuf;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{HeaderMap, Method, Request, StatusCode};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::TokioExecutor,
};
use mycel::store::{DEFAULT_OWNER, SiteSpec};
use mycel_api::types::{HtmlHandling, NotFoundHandling};
use uuid::Uuid;

type HttpClient = Client<HttpConnector, Full<Bytes>>;

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn get(
    client: &HttpClient,
    edge: std::net::SocketAddr,
    method: Method,
    path: &str,
    headers: &[(&str, &str)],
) -> (StatusCode, HeaderMap, String) {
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
    (status, headers, String::from_utf8_lossy(&body).into_owned())
}

/// The names in `Vary`.
fn vary(headers: &HeaderMap) -> Vec<String> {
    headers
        .get_all("vary")
        .iter()
        .flat_map(|v| v.to_str().unwrap().split(','))
        .map(|name| name.trim().to_ascii_lowercase())
        .collect()
}

fn varies_by_accept(headers: &HeaderMap) -> bool {
    vary(headers).iter().any(|name| name == "accept")
}

fn write(dir: &std::path::Path, path: &str, data: &str) {
    let file = dir.join(path);
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    std::fs::write(file, data).unwrap();
}

async fn until_serves(client: &HttpClient, edge: std::net::SocketAddr, version: Uuid) {
    for _ in 0..100 {
        let (_, headers, _) = get(client, edge, Method::GET, "/", &[]).await;
        if headers
            .get("x-mycel-pages")
            .is_some_and(|v| v == version.to_string().as_str())
        {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    panic!("the edge never served version {version}");
}

const MD: &str = "text/markdown, text/html;q=0.9";

#[tokio::test(flavor = "multi_thread")]
async fn a_page_answers_markdown_by_accept() {
    let dir = TempDir(std::env::temp_dir().join(format!("mycel-markdown-{}", Uuid::new_v4())));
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
    let edge = mycel::Edge::start(&config, store.clone()).await.unwrap();
    let http = edge.http_addr;
    let client: HttpClient = Client::builder(TokioExecutor::new()).build_http();

    let out = dir.0.join("out");
    // Long enough to get compressed copies.
    let long_html = format!("<h1>about</h1>{}", "<p>about the mycel</p>\n".repeat(100));
    let long_md = format!("# About\n{}", "about the mycel\n\n".repeat(100));
    write(&out, "index.html", "<h1>home</h1>");
    write(&out, "index.md", "# Home\n");
    write(&out, "about.html", &long_html);
    write(&out, "about.md", &long_md);
    write(&out, "plain.html", "<h1>no markdown</h1>");
    write(&out, "404.html", "<h1>not here</h1>");
    write(&out, "404.md", "# not here\n");

    let cli = mycel::client::Client::InProcess(mycel::api::Api::new(store.clone()).router());
    let base = format!("/v1/owners/{DEFAULT_OWNER}/sites/web/pages");
    let files = mycel::deploy::collect_files(&out).unwrap();
    let mut assets = mycel::deploy::Assets {
        directory: PathBuf::from("out"),
        not_found_handling: NotFoundHandling::Page404,
        html_handling: HtmlHandling::default(),
        markdown_negotiation: true,
    };
    let v1 = mycel::deploy::deploy(&cli, &base, &files, &assets)
        .await
        .unwrap();
    until_serves(&client, http, v1.version.id).await;

    // Markdown asked for: the sibling, with its own type and ETag.
    let (status, md_headers, body) =
        get(&client, http, Method::GET, "/about", &[("accept", MD)]).await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, long_md.as_str()));
    assert_eq!(md_headers["content-type"], "text/markdown; charset=utf-8");
    assert!(varies_by_accept(&md_headers), "{md_headers:?}");

    // Anything else: the page, which varies by Accept too.
    let mut html_etag = None;
    for accept in [
        None,
        Some("*/*"),
        Some("text/*"),
        Some("text/html,application/xhtml+xml,*/*;q=0.8"),
        Some("text/html, text/markdown;q=0.1"),
        Some("text/markdown;q=0"),
    ] {
        let headers: Vec<(&str, &str)> = accept.map(|a| ("accept", a)).into_iter().collect();
        let (status, h, body) = get(&client, http, Method::GET, "/about", &headers).await;
        assert_eq!(status, StatusCode::OK, "{accept:?}");
        assert_eq!(body, long_html, "{accept:?}");
        assert_eq!(h["content-type"], "text/html; charset=utf-8", "{accept:?}");
        assert!(varies_by_accept(&h), "{accept:?}: {h:?}");
        html_etag = Some(h["etag"].clone());
    }
    let html_etag = html_etag.unwrap();
    assert_ne!(md_headers["etag"], html_etag);

    // The root page, `/index.html` -> `/index.md`.
    let (_, h, body) = get(&client, http, Method::GET, "/", &[("accept", MD)]).await;
    assert_eq!(body, "# Home\n");
    assert_eq!(h["content-type"], "text/markdown; charset=utf-8");

    // A page without a sibling: the page, nothing varies.
    let (status, h, body) = get(&client, http, Method::GET, "/plain", &[("accept", MD)]).await;
    assert_eq!(
        (status, body.as_str()),
        (StatusCode::OK, "<h1>no markdown</h1>")
    );
    assert!(!varies_by_accept(&h), "{h:?}");

    // The `.md` URL is a file like any other.
    let (_, h, body) = get(
        &client,
        http,
        Method::GET,
        "/about.md",
        &[("accept", "text/html")],
    )
    .await;
    assert_eq!(body, long_md);
    assert_eq!(h["content-type"], "text/markdown; charset=utf-8");
    assert!(!varies_by_accept(&h));

    // Compression follows the variant served.
    let (_, h, _) = get(
        &client,
        http,
        Method::GET,
        "/about",
        &[("accept", MD), ("accept-encoding", "gzip")],
    )
    .await;
    assert_eq!(h["content-encoding"], "gzip");
    assert_eq!(h["content-type"], "text/markdown; charset=utf-8");
    let names = vary(&h);
    assert!(names.contains(&"accept".into()) && names.contains(&"accept-encoding".into()));

    // HEAD: the Markdown's headers, no body.
    let (status, h, body) = get(&client, http, Method::HEAD, "/about", &[("accept", MD)]).await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, ""));
    assert_eq!(h["content-type"], "text/markdown; charset=utf-8");
    assert_eq!(h["etag"], md_headers["etag"]);
    assert!(varies_by_accept(&h));

    // 304 per variant: an ETag matches the body it belongs to.
    let md_etag = md_headers["etag"].to_str().unwrap();
    let (status, h, _) = get(
        &client,
        http,
        Method::GET,
        "/about",
        &[("accept", MD), ("if-none-match", md_etag)],
    )
    .await;
    assert_eq!(status, StatusCode::NOT_MODIFIED);
    assert!(varies_by_accept(&h));
    let (status, _, body) = get(
        &client,
        http,
        Method::GET,
        "/about",
        &[("accept", "text/html"), ("if-none-match", md_etag)],
    )
    .await;
    assert_eq!(
        (status, body.as_str()),
        (StatusCode::OK, long_html.as_str())
    );
    let (status, _, _) = get(
        &client,
        http,
        Method::GET,
        "/about",
        &[
            ("accept", "text/html"),
            ("if-none-match", html_etag.to_str().unwrap()),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::NOT_MODIFIED);

    // html_handling redirects and the 404 page are not negotiated.
    let (status, h, _) = get(&client, http, Method::GET, "/about.html", &[("accept", MD)]).await;
    assert_eq!(status, StatusCode::PERMANENT_REDIRECT);
    assert_eq!(h["location"], "/about");
    assert!(!varies_by_accept(&h));
    let (status, h, body) = get(&client, http, Method::GET, "/nope", &[("accept", MD)]).await;
    assert_eq!(
        (status, body.as_str()),
        (StatusCode::NOT_FOUND, "<h1>not here</h1>")
    );
    assert!(!varies_by_accept(&h));

    // Off (the default): the same files, no negotiation and no Vary.
    assets.markdown_negotiation = false;
    let v2 = mycel::deploy::deploy(&cli, &base, &files, &assets)
        .await
        .unwrap();
    assert_ne!(v2.version.id, v1.version.id);
    until_serves(&client, http, v2.version.id).await;
    let (status, h, body) = get(&client, http, Method::GET, "/about", &[("accept", MD)]).await;
    assert_eq!(
        (status, body.as_str()),
        (StatusCode::OK, long_html.as_str())
    );
    assert_eq!(h["content-type"], "text/html; charset=utf-8");
    assert!(!varies_by_accept(&h), "{h:?}");
    let (_, h, body) = get(&client, http, Method::GET, "/about.md", &[]).await;
    assert_eq!(body, long_md);
    assert!(!varies_by_accept(&h));

    edge.shutdown().await;
}
