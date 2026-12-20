//! The cache end to end: an edge in front of a plain HTTP origin that
//! counts what reaches it.

use std::{
    collections::HashMap,
    convert::Infallible,
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

use bytes::Bytes;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::{
    HeaderMap, Request, Response, StatusCode,
    body::{Frame, Incoming},
    service::service_fn,
};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::{TokioExecutor, TokioIo},
    server::conn::auto,
};
use mycel::store::{DEFAULT_OWNER, Key, PurgeSpec, SiteChange, SitePatch, SiteSpec, Store};
use mycel_api::types::HeaderRule;
use mycel_cache::{Rule, rules::Action};
use tokio::{
    io::AsyncWriteExt,
    net::{TcpListener, TcpStream},
};
use uuid::Uuid;

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

type Hits = Arc<Mutex<HashMap<String, u32>>>;

type OriginBody = http_body_util::combinators::BoxBody<Bytes, Infallible>;

/// Answers by path; counts requests per path.
async fn origin(hits: Hits) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            let hits = hits.clone();
            tokio::spawn(async move {
                let service = service_fn(move |request: Request<Incoming>| {
                    let hits = hits.clone();
                    async move {
                        let response = answer(&request, &hits);
                        // The first request for /held: the head comes late.
                        if request.uri().path() == "/held" && hits.lock().unwrap()["/held"] == 1 {
                            tokio::time::sleep(Duration::from_secs(30)).await;
                        }
                        Ok::<_, Infallible>(response)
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

fn answer(request: &Request<Incoming>, hits: &Hits) -> Response<OriginBody> {
    let path = request.uri().path().to_owned();
    let n = {
        let mut hits = hits.lock().unwrap();
        let n = hits.entry(path.clone()).or_default();
        *n += 1;
        *n
    };
    let full = |body: String| Full::new(Bytes::from(body)).boxed();
    let builder = Response::builder();
    match path.as_str() {
        "/max-age" => builder
            .header("cache-control", "max-age=60")
            .header("etag", "\"v1\"")
            .header("cache-tag", "posts, home")
            .body(full(format!("max-age #{n}"))),
        "/private" => builder
            .header("cache-control", "private, max-age=60")
            .body(full(format!("private #{n}"))),
        "/plain" => builder.body(full(format!("plain #{n}"))),
        "/held" => builder
            .header("cache-control", "max-age=60")
            .body(full(format!("held #{n}"))),
        "/revalidate" => {
            let matches = request
                .headers()
                .get("if-none-match")
                .is_some_and(|v| v == "\"r1\"");
            let builder = builder
                .header("cache-control", "max-age=0")
                .header("etag", "\"r1\"");
            if matches {
                builder
                    .status(StatusCode::NOT_MODIFIED)
                    .body(full(String::new()))
            } else {
                builder.body(full(format!("revalidate #{n}")))
            }
        }
        "/slow" => {
            // Three chunks, 100 ms apart.
            let chunks = futures_util::stream::unfold(0, |i| async move {
                if i == 3 {
                    return None;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
                Some((
                    Ok::<_, Infallible>(Frame::data(Bytes::from(format!("part{i};")))),
                    i + 1,
                ))
            });
            builder
                .header("cache-control", "max-age=60")
                .body(StreamBody::new(chunks).boxed())
        }
        "/style.css" | "/copy.css" => builder
            .header("content-type", "text/css")
            .header("cache-control", "max-age=7200")
            .header("etag", "\"css1\"")
            .header(
                "x-coding-asked",
                request
                    .headers()
                    .get("accept-encoding")
                    .map_or("", |v| v.to_str().unwrap())
                    .to_owned(),
            )
            .body(full(String::from_utf8(css()).unwrap())),
        "/gzipped.js" => {
            // Gzip when asked, like nginx with gzip_vary off.
            let gzip = request
                .headers()
                .get("accept-encoding")
                .is_some_and(|v| v.to_str().unwrap().contains("gzip"));
            let builder = builder
                .header("content-type", "application/javascript")
                .header("cache-control", "max-age=60");
            if gzip {
                let mut encoder =
                    flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
                std::io::Write::write_all(&mut encoder, &script()).unwrap();
                builder
                    .header("content-encoding", "gzip")
                    .body(Full::new(Bytes::from(encoder.finish().unwrap())).boxed())
            } else {
                builder.body(Full::new(Bytes::from(script())).boxed())
            }
        }
        "/robots.txt" | "/p/__next.p.__PAGE__.txt" => builder
            .header("cache-control", "max-age=60")
            .header("x-robots-tag", "all")
            .header("x-powered-by", "origin")
            .body(full(format!("txt #{n}"))),
        _ => builder
            .status(StatusCode::NOT_FOUND)
            .header("cache-control", "no-store")
            .body(full("nope".into())),
    }
    .unwrap()
}

fn css() -> Vec<u8> {
    b".card { margin: 0 auto; padding: 1rem; color: var(--fg); }\n".repeat(400)
}

fn script() -> Vec<u8> {
    b"export function hello(name) { return `hello, ${name}`; }\n".repeat(300)
}

/// Decodes a body in `coding` (as named in `Content-Encoding`).
fn decode(coding: &str, body: &[u8]) -> Vec<u8> {
    use std::io::Read;
    let mut out = Vec::new();
    match coding {
        "br" => {
            brotli::Decompressor::new(body, 4096)
                .read_to_end(&mut out)
                .unwrap();
        }
        "zstd" => out = zstd::stream::decode_all(body).unwrap(),
        "gzip" => {
            flate2::read::GzDecoder::new(body)
                .read_to_end(&mut out)
                .unwrap();
        }
        other => panic!("coding {other}"),
    }
    out
}

async fn add_site(store: &Store, name: &str, host: &str, origin: SocketAddr) {
    store
        .create_site(
            DEFAULT_OWNER,
            SiteSpec {
                name: name.into(),
                hostnames: vec![host.into()],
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
}

struct Visitor {
    client: Client<HttpConnector, Full<Bytes>>,
    edge: SocketAddr,
}

impl Visitor {
    async fn send(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
    ) -> (StatusCode, HeaderMap, String) {
        let mut request = Request::builder()
            .method(method)
            .uri(format!("http://{}{path}", self.edge))
            .header("host", "c.test");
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
        (status, headers, String::from_utf8_lossy(&body).into_owned())
    }

    async fn bytes(&self, path: &str, headers: &[(&str, &str)]) -> (HeaderMap, Vec<u8>) {
        let mut request = Request::builder()
            .uri(format!("http://{}{path}", self.edge))
            .header("host", "c.test");
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let response = self
            .client
            .request(request.body(Full::new(Bytes::new())).unwrap())
            .await
            .unwrap();
        let headers = response.headers().clone();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (headers, body.to_vec())
    }

    async fn get(&self, path: &str) -> (StatusCode, HeaderMap, String) {
        self.send("GET", path, &[]).await
    }

    /// GETs `path` after the MISS that filled it with `body` until the answer
    /// has cache status `want`. That visitor has the whole body (by its
    /// Content-Length) before the fill stores its copy; requests until then
    /// follow the fill and get MISS (or HIT once it ends) with the same body,
    /// no origin request. Any other status is returned as it is.
    async fn get_stored(
        &self,
        path: &str,
        want: &str,
        body: &str,
    ) -> (StatusCode, HeaderMap, String) {
        let polled = async {
            loop {
                let answer = self.get(path).await;
                let status = cache_status(&answer.1);
                if status == want || !matches!(status, "MISS" | "HIT") {
                    return answer;
                }
                assert_eq!(answer.2, body, "{path}: {status} while polling");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(5), polled)
            .await
            .unwrap_or_else(|_| panic!("{path}: no {want} within 5 s"))
    }
}

fn cache_status(headers: &HeaderMap) -> &str {
    headers
        .get("x-mycel-cache")
        .map_or("-", |v| v.to_str().unwrap())
}

#[tokio::test(flavor = "multi_thread")]
async fn cache_end_to_end() {
    let dir = TempDir(std::env::temp_dir().join(format!("mycel-cache-{}", Uuid::new_v4())));
    let hits: Hits = Arc::default();
    let origin = origin(hits.clone()).await;
    let count = |path: &str| hits.lock().unwrap().get(path).copied().unwrap_or(0);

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
    add_site(&store, "c", "c.test", origin).await;
    let edge = mycel::Edge::start(&config, store.clone()).await.unwrap();
    let v = Visitor {
        client: Client::builder(TokioExecutor::new()).build_http(),
        edge: edge.http_addr,
    };
    let site = Key::Name("c".into());

    // Fresh by max-age: one origin request.
    let (status, headers, body) = v.get("/max-age").await;
    assert_eq!((status, cache_status(&headers)), (StatusCode::OK, "MISS"));
    assert_eq!(body, "max-age #1");
    assert!(
        !headers.contains_key("cache-tag"),
        "Cache-Tag stays at the edge"
    );
    let (_, headers, body) = v.get_stored("/max-age", "HIT", "max-age #1").await;
    assert_eq!(cache_status(&headers), "HIT");
    assert_eq!(body, "max-age #1");
    assert_eq!(headers["etag"], "\"v1\"");
    assert_eq!(headers["content-length"], "10");
    assert!(headers.contains_key("age"));
    assert!(!headers.contains_key("cache-tag"));
    assert_eq!(count("/max-age"), 1);

    // From the stored copy: a range, a conditional, HEAD.
    let (status, headers, body) = v.send("GET", "/max-age", &[("range", "bytes=0-2")]).await;
    assert_eq!(status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(body, "max");
    assert_eq!(headers["content-range"], "bytes 0-2/10");
    let (status, _, body) = v
        .send("GET", "/max-age", &[("if-none-match", "\"v1\"")])
        .await;
    assert_eq!((status, body.as_str()), (StatusCode::NOT_MODIFIED, ""));
    let (status, headers, body) = v.send("HEAD", "/max-age", &[]).await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, ""));
    assert_eq!(headers["content-length"], "10");
    assert_eq!(count("/max-age"), 1);

    // Not storable: every request goes to the origin.
    for _ in 0..2 {
        let (_, headers, _) = v.get("/private").await;
        assert_eq!(cache_status(&headers), "UNCACHEABLE");
    }
    assert_eq!(count("/private"), 2);
    let (_, headers, _) = v.send("POST", "/max-age", &[]).await;
    assert_eq!(cache_status(&headers), "BYPASS");

    // No freshness from the origin: stored only with a rule.
    let (_, headers, _) = v.get("/plain").await;
    assert_eq!(cache_status(&headers), "UNCACHEABLE");
    let rules = vec![
        Rule {
            path: "/private*".into(),
            action: Action::Bypass,
        },
        Rule {
            path: "*".into(),
            action: Action::Ttl(300),
        },
    ];
    store
        .update_site(
            DEFAULT_OWNER,
            &site,
            SiteChange::Patch(SitePatch {
                cache_rules: Some(rules),
                ..SitePatch::default()
            }),
        )
        .await
        .unwrap();
    edge.reload().await.unwrap();
    let (_, headers, body) = v.get("/plain").await;
    assert_eq!(
        (cache_status(&headers), body.as_str()),
        ("MISS", "plain #2")
    );
    let (_, headers, body) = v.get_stored("/plain", "HIT", "plain #2").await;
    assert_eq!((cache_status(&headers), body.as_str()), ("HIT", "plain #2"));
    let (_, headers, _) = v.get("/private").await;
    assert_eq!(cache_status(&headers), "BYPASS");
    // A TTL rule never applies to requests with cookies.
    let (_, headers, _) = v.send("GET", "/plain?x", &[("cookie", "a=b")]).await;
    assert_eq!(cache_status(&headers), "UNCACHEABLE");

    // Stale (max-age=0) with an ETag: revalidated with a 304.
    let (_, headers, body) = v.get("/revalidate").await;
    assert_eq!(
        (cache_status(&headers), body.as_str()),
        ("MISS", "revalidate #1")
    );
    let (_, headers, body) = v
        .get_stored("/revalidate", "REVALIDATED", "revalidate #1")
        .await;
    assert_eq!(
        (cache_status(&headers), body.as_str()),
        ("REVALIDATED", "revalidate #1")
    );
    assert_eq!(count("/revalidate"), 2);

    // One fill for many visitors at once; followers stream the growing file.
    let bodies = futures_util::future::join_all((0..5).map(|_| v.get("/slow"))).await;
    for (status, _, body) in &bodies {
        assert_eq!(*status, StatusCode::OK);
        assert_eq!(body, "part0;part1;part2;");
    }
    assert_eq!(count("/slow"), 1, "coalesced");

    // Compression: the origin sends identity; the edge makes brotli, zstd
    // and gzip copies in the background and serves the smallest accepted.
    let browser = [("accept-encoding", "gzip, deflate, br, zstd")];
    let (headers, body) = v.bytes("/style.css", &browser).await;
    assert_eq!(cache_status(&headers), "MISS");
    assert_eq!(
        headers["x-coding-asked"], "br, zstd, gzip",
        "the edge asks for every coding it can decode"
    );
    assert_eq!(body, css());
    let mut coded = None;
    for _ in 0..50 {
        let (headers, body) = v.bytes("/style.css", &browser).await;
        if headers.contains_key("content-encoding") {
            coded = Some((headers, body));
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let (headers, body) = coded.expect("a compressed copy within 5 s");
    let coding = headers["content-encoding"].to_str().unwrap().to_owned();
    assert!(
        coding == "br" || coding == "zstd",
        "smallest copy: {coding}"
    );
    assert_eq!(decode(&coding, &body), css());
    assert!(body.len() < css().len() / 10);
    assert_eq!(headers["content-length"], body.len().to_string().as_str());
    assert_eq!(headers["vary"], "Accept-Encoding");
    assert_eq!(headers["etag"], format!("\"css1-{coding}\"").as_str());
    assert_eq!(cache_status(&headers), "HIT");
    for coding in ["br", "zstd", "gzip"] {
        let (headers, body) = v.bytes("/style.css", &[("accept-encoding", coding)]).await;
        assert_eq!(headers["content-encoding"], coding);
        assert_eq!(decode(coding, &body), css());
    }
    let (headers, body) = v.bytes("/style.css", &[]).await;
    assert!(!headers.contains_key("content-encoding"));
    assert_eq!(headers["vary"], "Accept-Encoding");
    assert_eq!(body, css());
    // A range comes from the identity body.
    let (headers, body) = v
        .bytes(
            "/style.css",
            &[("accept-encoding", "br"), ("range", "bytes=0-4")],
        )
        .await;
    assert!(!headers.contains_key("content-encoding"));
    assert_eq!(body, b".card");
    assert_eq!(count("/style.css"), 1);
    // The same body at another URL gets the copies made already.
    let (headers, _) = v.bytes("/copy.css", &browser).await;
    assert_eq!(cache_status(&headers), "MISS");
    let mut linked = false;
    for _ in 0..50 {
        let (headers, body) = v.bytes("/copy.css", &[("accept-encoding", "gzip")]).await;
        if headers.contains_key("content-encoding") {
            assert_eq!(decode("gzip", &body), css());
            linked = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(linked, "copies for the second URL");
    // Purged and stored again: the copies come back.
    store
        .purge_cache(
            DEFAULT_OWNER,
            &site,
            PurgeSpec {
                url: Some("http://c.test/style.css".into()),
                ..PurgeSpec::default()
            },
        )
        .await
        .unwrap();
    edge.reload().await.unwrap();
    let (headers, _) = v.bytes("/style.css", &browser).await;
    assert_eq!(cache_status(&headers), "MISS");
    let mut back = false;
    for _ in 0..50 {
        let (headers, _) = v.bytes("/style.css", &browser).await;
        if headers.contains_key("content-encoding") {
            back = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(back, "copies after a purge");

    // An origin that compresses itself: stored decoded, served to anyone.
    let (headers, body) = v.bytes("/gzipped.js", &[("accept-encoding", "gzip")]).await;
    assert_eq!(cache_status(&headers), "MISS");
    assert_eq!(
        headers["content-encoding"], "gzip",
        "the leader gets it as sent"
    );
    assert_eq!(decode("gzip", &body), script());
    let (headers, body) = v.bytes("/gzipped.js", &[]).await;
    assert_eq!(cache_status(&headers), "HIT");
    assert!(!headers.contains_key("content-encoding"));
    assert_eq!(body, script());
    assert_eq!(count("/gzipped.js"), 1);

    // Purges: by URL, by tag, everything.
    let purge = |spec: PurgeSpec| {
        let store = store.clone();
        let site = site.clone();
        async move { store.purge_cache(DEFAULT_OWNER, &site, spec).await.unwrap() }
    };
    purge(PurgeSpec {
        url: Some("http://c.test/plain".into()),
        ..PurgeSpec::default()
    })
    .await;
    edge.reload().await.unwrap();
    let (_, headers, body) = v.get("/plain").await;
    assert_eq!(
        (cache_status(&headers), body.as_str()),
        ("MISS", "plain #4")
    );
    purge(PurgeSpec {
        tag: Some("posts".into()),
        ..PurgeSpec::default()
    })
    .await;
    edge.reload().await.unwrap();
    let (_, headers, body) = v.get("/max-age").await;
    // #2 is the POST (bypassed).
    assert_eq!(
        (cache_status(&headers), body.as_str()),
        ("MISS", "max-age #3")
    );
    let (_, headers, body) = v.get_stored("/plain", "HIT", "plain #4").await;
    assert_eq!(
        (cache_status(&headers), body.as_str()),
        ("HIT", "plain #4"),
        "other entries stay"
    );
    purge(PurgeSpec::default()).await;
    edge.reload().await.unwrap();
    let (_, headers, _) = v.get("/plain").await;
    assert_eq!(cache_status(&headers), "MISS");

    store
        .update_site(
            DEFAULT_OWNER,
            &site,
            SiteChange::Patch(SitePatch {
                cache: Some(false),
                ..SitePatch::default()
            }),
        )
        .await
        .unwrap();
    edge.reload().await.unwrap();
    let (_, headers, _) = v.get("/max-age").await;
    assert_eq!(cache_status(&headers), "BYPASS");

    // A restart starts warm.
    store
        .update_site(
            DEFAULT_OWNER,
            &site,
            SiteChange::Patch(SitePatch {
                cache: Some(true),
                ..SitePatch::default()
            }),
        )
        .await
        .unwrap();
    edge.reload().await.unwrap();
    let (_, headers, _) = v.get("/max-age").await;
    assert_eq!(cache_status(&headers), "MISS");
    // Closes the kept-alive connections that hold the old edge's cache.
    drop(v);
    edge.shutdown().await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let edge = mycel::Edge::start(&config, store.clone()).await.unwrap();
    let v = Visitor {
        client: Client::builder(TokioExecutor::new()).build_http(),
        edge: edge.http_addr,
    };
    let before = count("/max-age");
    let (_, headers, _) = v.get("/max-age").await;
    assert_eq!(cache_status(&headers), "HIT", "warm after a restart");
    assert_eq!(count("/max-age"), before);
    edge.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn header_rules_end_to_end() {
    let dir = TempDir(std::env::temp_dir().join(format!("mycel-headers-{}", Uuid::new_v4())));
    let hits: Hits = Arc::default();
    let origin = origin(hits.clone()).await;
    let count = |path: &str| hits.lock().unwrap().get(path).copied().unwrap_or(0);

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
    add_site(&store, "c", "c.test", origin).await;
    let edge = mycel::Edge::start(&config, store.clone()).await.unwrap();
    let v = Visitor {
        client: Client::builder(TokioExecutor::new()).build_http(),
        edge: edge.http_addr,
    };
    let site = Key::Name("c".into());
    let set_rules = |rules: Vec<HeaderRule>| {
        let store = store.clone();
        let site = site.clone();
        async move {
            store
                .update_site(
                    DEFAULT_OWNER,
                    &site,
                    SiteChange::Patch(SitePatch {
                        header_rules: Some(rules),
                        ..SitePatch::default()
                    }),
                )
                .await
                .unwrap();
        }
    };
    let rule = |path: &str, set: &[(&str, &str)], remove: &[&str]| HeaderRule {
        path: path.into(),
        set: set
            .iter()
            .map(|(n, v)| ((*n).into(), (*v).into()))
            .collect(),
        remove: remove.iter().map(|n| (*n).into()).collect(),
    };
    let page = "/p/__next.p.__PAGE__.txt";

    // Cached without rules: the origin's headers.
    let (_, headers, _) = v.get(page).await;
    assert_eq!(cache_status(&headers), "MISS");
    assert_eq!(headers["x-robots-tag"], "all");

    // Rules apply to cached answers; no purge, no origin request.
    set_rules(vec![
        rule("/*.txt", &[("x-robots-tag", "noindex")], &[]),
        rule("/robots.txt", &[], &["x-robots-tag"]),
        rule("*", &[], &["x-powered-by"]),
    ])
    .await;
    edge.reload().await.unwrap();
    let (_, headers, body) = v.get_stored(page, "HIT", "txt #1").await;
    assert_eq!((cache_status(&headers), body.as_str()), ("HIT", "txt #1"));
    assert_eq!(
        headers.get_all("x-robots-tag").iter().collect::<Vec<_>>(),
        ["noindex"],
        "set replaces the origin's value"
    );
    assert!(!headers.contains_key("x-powered-by"));
    assert!(headers.contains_key("x-mycel-pop"));
    let (status, headers, _) = v.send("HEAD", page, &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["x-robots-tag"], "noindex");

    // A later rule undoes an earlier one, on a miss too.
    let (_, headers, _) = v.get("/robots.txt").await;
    assert_eq!(cache_status(&headers), "MISS");
    assert!(!headers.contains_key("x-robots-tag"));
    let (_, headers, _) = v.get_stored("/robots.txt", "HIT", "txt #1").await;
    assert_eq!(cache_status(&headers), "HIT");
    assert!(!headers.contains_key("x-robots-tag"));

    // Rules are not stored with the response: without them the origin's
    // headers are back, still from the cache.
    set_rules(Vec::new()).await;
    edge.reload().await.unwrap();
    let (_, headers, _) = v.get(page).await;
    assert_eq!(cache_status(&headers), "HIT");
    assert_eq!(headers["x-robots-tag"], "all");
    assert_eq!(headers["x-powered-by"], "origin");
    assert_eq!(count(page), 1);
    assert_eq!(count("/robots.txt"), 1);

    // Not on the edge's own pages: a site whose origin is down gets the
    // 502 page without its rules.
    set_rules(vec![rule("*", &[("x-frame-options", "DENY")], &[])]).await;
    let closed = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    add_site(&store, "d", "d.test", closed).await;
    store
        .update_site(
            DEFAULT_OWNER,
            &Key::Name("d".into()),
            SiteChange::Patch(SitePatch {
                header_rules: Some(vec![rule("*", &[("x-frame-options", "DENY")], &[])]),
                ..SitePatch::default()
            }),
        )
        .await
        .unwrap();
    edge.reload().await.unwrap();
    let (_, headers, _) = v.get("/max-age").await;
    assert_eq!(headers["x-frame-options"], "DENY");
    let response = v
        .client
        .request(
            Request::builder()
                .uri(format!("http://{}/", v.edge))
                .header("host", "d.test")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    assert!(!response.headers().contains_key("x-frame-options"));
    edge.shutdown().await;
}

/// A fill's leader whose visitor leaves while the origin still holds the
/// head must not leave the key taken: the next request for it gets an answer
/// instead of waiting for a fill nobody runs.
#[tokio::test(flavor = "multi_thread")]
async fn leader_leaving_frees_the_fill() {
    let dir = TempDir(std::env::temp_dir().join(format!("mycel-leave-{}", Uuid::new_v4())));
    let hits: Hits = Arc::default();
    let origin = origin(hits.clone()).await;
    let count = |path: &str| hits.lock().unwrap().get(path).copied().unwrap_or(0);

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
    add_site(&store, "c", "c.test", origin).await;
    let edge = mycel::Edge::start(&config, store.clone()).await.unwrap();
    let v = Visitor {
        client: Client::builder(TokioExecutor::new()).build_http(),
        edge: edge.http_addr,
    };

    // The leader: asks, waits until the origin has the request, hangs up.
    let mut leader = TcpStream::connect(edge.http_addr).await.unwrap();
    leader
        .write_all(b"GET /held HTTP/1.1\r\nhost: c.test\r\n\r\n")
        .await
        .unwrap();
    while count("/held") == 0 {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    drop(leader);
    tokio::time::sleep(Duration::from_millis(200)).await;

    // The origin still sits on the first head (30 s); the next visitor gets
    // its own answer long before that.
    let (status, headers, body) = tokio::time::timeout(Duration::from_secs(5), v.get("/held"))
        .await
        .expect("the next request is not stuck behind the gone leader");
    assert_eq!((status, cache_status(&headers)), (StatusCode::OK, "MISS"));
    assert_eq!(body, "held #2");
    let (_, headers, body) = v.get_stored("/held", "HIT", "held #2").await;
    assert_eq!((cache_status(&headers), body.as_str()), ("HIT", "held #2"));
    edge.shutdown().await;
}
