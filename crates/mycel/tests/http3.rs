//! HTTP/3 for visitors (`[http3]`): requests round-trip over QUIC like over
//! TCP, the certificate follows SNI, and HTTPS answers carry Mycel's
//! `Alt-Svc` and HSTS (never on plain HTTP; the origin's `Alt-Svc` is always
//! dropped).

use std::{
    convert::Infallible,
    net::SocketAddr,
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};

use bytes::{Buf, Bytes};
use http_body_util::{BodyExt, Full};
use hyper::{
    HeaderMap, Method, Request, Response, StatusCode, body::Incoming, service::service_fn,
};
use hyper_util::{
    client::legacy::Client,
    rt::{TokioExecutor, TokioIo},
    server::conn::auto,
};
use mycel::store::{DEFAULT_OWNER, SiteSpec, Store};
use mycel_api::types::Hsts;
use quinn::crypto::rustls::QuicClientConfig;
use rustls::{
    DigitallySignedStruct, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use tokio::net::TcpListener;
use uuid::Uuid;

/// The origin's own HSTS, sent on `/sts` only.
const ORIGIN_STS: &str = "max-age=1";
/// What Mycel sends for a site with default HSTS settings.
const MYCEL_STS: &str = "max-age=15552000";
/// How long the origin takes on `/slow`, and how much it sends then.
const SLOW: Duration = Duration::from_millis(500);
const SLOW_LEN: usize = 1 << 20;

/// `len` bytes that are not a repeating block (a lost or doubled chunk
/// shows).
fn pattern(len: usize) -> Bytes {
    (0..len as u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8)
        .collect()
}

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Answers `origin <method> <uri> <X-Forwarded-Proto> <body>`, always with
/// an `Alt-Svc` of its own, and with HSTS on `/sts`; cacheable on
/// `/cached`, else not. Raw bodies: `/upload` echoes the request body,
/// `/download?<n>` sends [`pattern`]`(n)`, `/slow` waits [`SLOW`] and sends
/// [`SLOW_LEN`] bytes of it.
async fn origin() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let service = service_fn(|request: Request<Incoming>| async move {
                    let (parts, body) = request.into_parts();
                    let body = body.collect().await.unwrap().to_bytes();
                    let proto = parts
                        .headers
                        .get("x-forwarded-proto")
                        .map_or("-", |v| v.to_str().unwrap());
                    let text = format!(
                        "origin {} {} {proto} {}",
                        parts.method,
                        parts.uri,
                        String::from_utf8_lossy(&body)
                    );
                    let raw = match parts.uri.path() {
                        "/upload" => Some(body),
                        "/download" => Some(pattern(parts.uri.query().unwrap().parse().unwrap())),
                        "/slow" => {
                            tokio::time::sleep(SLOW).await;
                            Some(pattern(SLOW_LEN))
                        }
                        _ => None,
                    };
                    let body = raw.unwrap_or_else(|| Bytes::from(text));
                    let mut response = Response::new(Full::new(body));
                    let headers = response.headers_mut();
                    headers.insert("alt-svc", "h2=\":9999\"".parse().unwrap());
                    let cache = match parts.uri.path() {
                        "/cached" => "max-age=60",
                        _ => "no-store",
                    };
                    headers.insert("cache-control", cache.parse().unwrap());
                    if parts.uri.path() == "/sts" {
                        headers.insert("strict-transport-security", ORIGIN_STS.parse().unwrap());
                    }
                    Ok::<_, Infallible>(response)
                });
                let _ = auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tcp), service)
                    .await;
            });
        }
    });
    addr
}

struct NewSite<'a> {
    name: &'a str,
    http3: bool,
    hsts: Option<Hsts>,
    https_redirect: bool,
}

async fn add_site(store: &Store, site: NewSite<'_>, origin: SocketAddr) -> Uuid {
    store
        .create_site(
            DEFAULT_OWNER,
            SiteSpec {
                name: site.name.into(),
                hostnames: vec![format!("{}.test", site.name)],
                origin: Some(format!("http://{origin}").parse().unwrap()),
                origin_tls: Default::default(),
                owner_hints: None,
                cache: true,
                cache_rules: Vec::new(),
                https_redirect: site.https_redirect,
                canonical_hostname: None,
                header_rules: Vec::new(),
                fallback_origins: Vec::new(),
                rules: Vec::new(),
                http3: site.http3,
                hsts: site.hsts,
                redirects: Vec::new(),
                rewrites: Vec::new(),
            },
        )
        .await
        .unwrap()
        .id
}

/// A self-signed certificate for `name`, stored for the site; its DER.
async fn install_cert(store: &Store, site: Uuid, name: &str) -> CertificateDer<'static> {
    let names = vec![name.to_owned()];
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
    cert.der().clone()
}

/// The three sites with certificates, a site without one, and an origin.
async fn sites(store: &Store) -> Certs {
    let origin = origin().await;
    let fast = NewSite {
        name: "fast",
        http3: true,
        hsts: Some(Hsts::default()),
        https_redirect: false,
    };
    let fast = add_site(store, fast, origin).await;
    let slow = NewSite {
        name: "slow",
        http3: false,
        hsts: None,
        https_redirect: false,
    };
    let slow = add_site(store, slow, origin).await;
    let redir = NewSite {
        name: "redir",
        http3: true,
        hsts: Some(Hsts::default()),
        https_redirect: true,
    };
    let redir = add_site(store, redir, origin).await;
    let bare = NewSite {
        name: "nocert",
        http3: true,
        hsts: None,
        https_redirect: false,
    };
    add_site(store, bare, origin).await;
    Certs {
        fast: install_cert(store, fast, "fast.test").await,
        slow: install_cert(store, slow, "slow.test").await,
        _redir: install_cert(store, redir, "redir.test").await,
    }
}

struct Certs {
    fast: CertificateDer<'static>,
    slow: CertificateDer<'static>,
    _redir: CertificateDer<'static>,
}

/// A response as the tests read it.
struct Answer {
    status: StatusCode,
    headers: HeaderMap,
    body: String,
}

impl Answer {
    /// The header's only value (`None` if absent; panics on several).
    fn one(&self, name: &str) -> Option<&str> {
        let mut values = self.headers.get_all(name).iter();
        let value = values.next().map(|v| v.to_str().unwrap());
        assert!(
            values.next().is_none(),
            "several {name}: {:?}",
            self.headers
        );
        value
    }
}

/// An HTTP/3 connection to the edge with SNI `host` (any certificate
/// accepted) and the certificate the edge showed.
struct H3 {
    send: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    cert: CertificateDer<'static>,
    host: String,
    conn: quinn::Connection,
    _endpoint: quinn::Endpoint,
}

impl H3 {
    async fn connect(edge: SocketAddr, host: &str) -> Result<Self, quinn::ConnectionError> {
        let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCert))
        .with_no_client_auth();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let config = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls).unwrap()));
        let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let conn = endpoint.connect_with(config, edge, host).unwrap().await?;
        let cert = conn
            .peer_identity()
            .unwrap()
            .downcast::<Vec<CertificateDer<'static>>>()
            .unwrap()[0]
            .clone();
        let (mut driver, send) = h3::client::new(h3_quinn::Connection::new(conn.clone()))
            .await
            .unwrap();
        tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });
        Ok(Self {
            send,
            cert,
            host: host.to_owned(),
            conn,
            _endpoint: endpoint,
        })
    }

    /// `method path` with `body` sent in two pieces (none if empty).
    async fn call(&mut self, method: Method, path: &str, body: &str) -> Answer {
        let body = Bytes::from(body.to_owned());
        let (response, body) = self.request(method, path, body).await.unwrap();
        Answer {
            status: response.status(),
            headers: response.headers().clone(),
            body: String::from_utf8(body).unwrap(),
        }
    }

    /// `method path` with `body` in two pieces, or in 64 KiB ones when it
    /// is bigger: the head and the raw body.
    async fn request(
        &mut self,
        method: Method,
        path: &str,
        body: Bytes,
    ) -> Result<(Response<()>, Vec<u8>), h3::error::StreamError> {
        let request = Request::builder()
            .method(method)
            .uri(format!("https://{}{path}", self.host))
            .body(())
            .unwrap();
        let mut stream = self.send.send_request(request).await?;
        let piece = (body.len() / 2).clamp(1, 64 << 10);
        for chunk in body.chunks(piece) {
            stream.send_data(body.slice_ref(chunk)).await?;
        }
        stream.finish().await?;
        let response = stream.recv_response().await?;
        assert_eq!(response.version(), http::Version::HTTP_3);
        let mut body = Vec::new();
        while let Some(mut chunk) = stream.recv_data().await? {
            body.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
        }
        Ok((response, body))
    }
}

/// `GET path` over HTTPS (TCP, HTTP/1.1) with SNI and Host `host`.
async fn https_get(edge: SocketAddr, host: &str, path: &str) -> Answer {
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(AnyCert))
    .with_no_client_auth();
    let tcp = tokio::net::TcpStream::connect(edge).await.unwrap();
    let stream = tokio_rustls::TlsConnector::from(Arc::new(tls))
        .connect(ServerName::try_from(host.to_owned()).unwrap(), tcp)
        .await
        .unwrap();
    let (mut send, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
    tokio::spawn(conn);
    let request = Request::get(path)
        .header("host", host)
        .body(Full::new(Bytes::new()))
        .unwrap();
    answer(send.send_request(request).await.unwrap()).await
}

/// `GET path` over plain HTTP with Host `host`.
async fn http_get(edge: SocketAddr, host: &str, path: &str) -> Answer {
    let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();
    let request = Request::get(format!("http://{edge}{path}"))
        .header("host", host)
        .body(Full::new(Bytes::new()))
        .unwrap();
    answer(client.request(request).await.unwrap()).await
}

async fn answer(response: Response<Incoming>) -> Answer {
    let (parts, body) = response.into_parts();
    let body = body.collect().await.unwrap().to_bytes();
    Answer {
        status: parts.status,
        headers: parts.headers,
        body: String::from_utf8(body.to_vec()).unwrap(),
    }
}

fn config(dir: &TempDir, rest: &str) -> mycel::Config {
    toml::from_str(&format!(
        r#"
        pop = "test"
        state_dir = "{}"
        tunnel_listen = "127.0.0.1:0"
        {rest}
        "#,
        dir.0.display()
    ))
    .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn http3_serves_like_https() {
    let dir = TempDir(std::env::temp_dir().join(format!("mycel-h3-{}", Uuid::new_v4())));
    let config = config(
        &dir,
        "http_listen = \"127.0.0.1:0\"\nhttps_listen = [\"127.0.0.1:0\", \
         \"127.0.0.2:0\"]\n[http3]\nenabled = true\nlisten = \"127.0.0.1:0\"",
    );
    config.check().unwrap();
    let store = config.open_store().await.unwrap();
    let certs = sites(&store).await;
    let edge = mycel::Edge::start(&config, store.clone()).await.unwrap();
    assert_eq!(edge.http3_addrs.len(), 1);
    let h3_addr = edge.http3_addrs[0];
    assert_ne!(h3_addr.port(), 0);
    let alt_svc = format!("h3=\":{}\"; ma=86400", h3_addr.port());

    // GET: the origin's answer, as https; Mycel's Alt-Svc (the origin's
    // dropped) and HSTS.
    let mut fast = H3::connect(h3_addr, "fast.test").await.unwrap();
    assert_eq!(fast.cert, certs.fast, "SNI picks the site's certificate");
    let got = fast.call(Method::GET, "/a?b=1", "").await;
    assert_eq!(got.status, StatusCode::OK);
    assert_eq!(got.body, "origin GET /a?b=1 https ");
    assert_eq!(got.one("alt-svc"), Some(alt_svc.as_str()));
    assert_eq!(got.one("strict-transport-security"), Some(MYCEL_STS));
    assert_eq!(got.one("x-mycel-pop"), Some("test"));
    assert!(got.headers.contains_key("x-mycel-id"));
    // Mycel's HSTS replaces the origin's.
    let got = fast.call(Method::GET, "/sts", "").await;
    assert_eq!(got.one("strict-transport-security"), Some(MYCEL_STS));
    // POST: the body goes to the origin and back.
    let got = fast.call(Method::POST, "/echo", "hello over quic").await;
    assert_eq!(got.status, StatusCode::OK);
    assert_eq!(got.body, "origin POST /echo https hello over quic");
    let got = fast.call(Method::HEAD, "/a", "").await;
    assert_eq!(got.status, StatusCode::OK);
    assert_eq!(got.body, "");
    // Answers of the edge itself get them too (ACME, error pages).
    let got = fast
        .call(Method::GET, "/.well-known/acme-challenge/nope", "")
        .await;
    assert_eq!(got.status, StatusCode::NOT_FOUND);
    assert_eq!(got.one("alt-svc"), Some(alt_svc.as_str()));
    assert_eq!(got.one("strict-transport-security"), Some(MYCEL_STS));
    let got = fast.call(Method::GET, "/a/../b", "").await;
    assert_eq!(got.status, StatusCode::BAD_REQUEST);
    assert_eq!(got.one("alt-svc"), Some(alt_svc.as_str()));

    // A site with HTTP/3 off: `clear` over HTTP/3, the origin's HSTS.
    let mut slow = H3::connect(h3_addr, "slow.test").await.unwrap();
    assert_eq!(slow.cert, certs.slow, "SNI picks the site's certificate");
    let got = slow.call(Method::GET, "/sts", "").await;
    assert_eq!(got.status, StatusCode::OK);
    assert_eq!(got.one("alt-svc"), Some("clear"));
    assert_eq!(got.one("strict-transport-security"), Some(ORIGIN_STS));
    let got = slow.call(Method::GET, "/", "").await;
    assert_eq!(got.one("strict-transport-security"), None);

    // From the cache: the headers of the request at hand, never the ones
    // of the request that filled it.
    let https = edge.https_addr;
    let got = https_get(https, "slow.test", "/cached").await;
    assert_eq!(got.one("x-mycel-cache"), Some("MISS"));
    assert_eq!(got.one("alt-svc"), None);
    let got = slow.call(Method::GET, "/cached", "").await;
    assert_eq!(got.one("x-mycel-cache"), Some("HIT"));
    assert_eq!(got.one("alt-svc"), Some("clear"));
    let got = fast.call(Method::GET, "/cached", "").await;
    assert_eq!(got.one("x-mycel-cache"), Some("MISS"));
    assert_eq!(got.one("alt-svc"), Some(alt_svc.as_str()));
    let got = https_get(https, "fast.test", "/cached").await;
    assert_eq!(got.one("x-mycel-cache"), Some("HIT"));
    assert_eq!(got.one("alt-svc"), Some(alt_svc.as_str()));
    assert_eq!(got.one("strict-transport-security"), Some(MYCEL_STS));
    let got = http_get(edge.http_addr, "fast.test", "/cached").await;
    assert_eq!(got.one("x-mycel-cache"), Some("HIT"));
    assert_eq!(got.one("alt-svc"), None);
    assert_eq!(got.one("strict-transport-security"), None);

    // A name without a certificate fails the handshake.
    assert!(H3::connect(h3_addr, "nocert.test").await.is_err());
    assert!(H3::connect(h3_addr, "unknown.test").await.is_err());

    // An address without HTTP/3 (UDP there may be someone else's): HSTS,
    // but no Alt-Svc.
    let other = edge.https_addrs[1];
    assert_eq!(other.ip(), "127.0.0.2".parse::<std::net::IpAddr>().unwrap());
    let got = https_get(other, "fast.test", "/sts").await;
    assert_eq!(got.status, StatusCode::OK);
    assert_eq!(got.one("alt-svc"), None);
    assert_eq!(got.one("strict-transport-security"), Some(MYCEL_STS));

    // HTTPS over TCP: the same Alt-Svc and HSTS; none for a site with
    // HTTP/3 off, and its origin's Alt-Svc is dropped there too.
    let got = https_get(https, "fast.test", "/sts").await;
    assert_eq!(got.status, StatusCode::OK);
    assert_eq!(got.body, "origin GET /sts https ");
    assert_eq!(got.one("alt-svc"), Some(alt_svc.as_str()));
    assert_eq!(got.one("strict-transport-security"), Some(MYCEL_STS));
    let got = https_get(https, "slow.test", "/sts").await;
    assert_eq!(got.one("alt-svc"), None);
    assert_eq!(got.one("strict-transport-security"), Some(ORIGIN_STS));
    let got = https_get(https, "slow.test", "/").await;
    assert_eq!(got.one("strict-transport-security"), None);

    // Plain HTTP: neither, and the origin's HSTS as it is.
    let http = edge.http_addr;
    let got = http_get(http, "fast.test", "/").await;
    assert_eq!(got.status, StatusCode::OK);
    assert_eq!(got.body, "origin GET / http ");
    assert_eq!(got.one("alt-svc"), None);
    assert_eq!(got.one("strict-transport-security"), None);
    let got = http_get(http, "fast.test", "/sts").await;
    assert_eq!(got.one("alt-svc"), None);
    assert_eq!(got.one("strict-transport-security"), Some(ORIGIN_STS));
    let got = http_get(http, "unknown.test", "/").await;
    assert_eq!(got.status, StatusCode::MISDIRECTED_REQUEST);
    assert_eq!(got.one("alt-svc"), None);
    // The redirect to HTTPS carries no HSTS; the HTTPS answer does.
    let got = http_get(http, "redir.test", "/x").await;
    assert_eq!(got.status, StatusCode::MOVED_PERMANENTLY);
    assert_eq!(got.one("strict-transport-security"), None);
    assert_eq!(got.one("alt-svc"), None);
    let got = https_get(https, "redir.test", "/x").await;
    assert_eq!(got.status, StatusCode::OK);
    assert_eq!(got.one("strict-transport-security"), Some(MYCEL_STS));
    // Over HTTP/3 it is not redirected (it is HTTPS already).
    let mut redir = H3::connect(h3_addr, "redir.test").await.unwrap();
    let got = redir.call(Method::GET, "/x", "").await;
    assert_eq!(got.status, StatusCode::OK);
    assert_eq!(got.body, "origin GET /x https ");

    // Shutdown: GOAWAY, then the connections close; quickly when idle.
    let started = Instant::now();
    edge.shutdown().await;
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "{:?}",
        started.elapsed()
    );
    let closed = tokio::time::timeout(Duration::from_secs(2), fast.conn.closed()).await;
    assert!(closed.is_ok(), "connection still open after shutdown");
}

/// Bodies far beyond the flow-control windows (1 MiB per stream, 4 MiB
/// per connection) go both ways whole; on shutdown a request in flight
/// still gets its whole answer, and nothing new is taken.
#[tokio::test(flavor = "multi_thread")]
async fn http3_large_bodies_and_graceful_shutdown() {
    let dir = TempDir(std::env::temp_dir().join(format!("mycel-h3-{}", Uuid::new_v4())));
    let config = config(
        &dir,
        "http_listen = \"127.0.0.1:0\"\nhttps_listen = \"127.0.0.1:0\"\n[http3]\nenabled = \
         true\nlisten = \"127.0.0.1:0\"",
    );
    let store = config.open_store().await.unwrap();
    sites(&store).await;
    let edge = mycel::Edge::start(&config, store.clone()).await.unwrap();
    let h3_addr = edge.http3_addrs[0];
    let mut client = H3::connect(h3_addr, "fast.test").await.unwrap();

    // Up: 8 MiB echoed by the origin.
    let upload = pattern(8 << 20);
    let started = Instant::now();
    let (response, echoed) = client
        .request(Method::POST, "/upload", upload.clone())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(echoed.len(), upload.len());
    assert!(echoed == upload, "the echo differs from the upload");
    // Down: 12 MiB, on two streams at once (one connection window).
    let mut other = H3 {
        send: client.send.clone(),
        cert: client.cert.clone(),
        host: client.host.clone(),
        conn: client.conn.clone(),
        _endpoint: client._endpoint.clone(),
    };
    let (a, b) = tokio::join!(
        client.request(Method::GET, "/download?6291456", Bytes::new()),
        other.request(Method::GET, "/download?6291456", Bytes::new()),
    );
    for (response, body) in [a.unwrap(), b.unwrap()] {
        assert_eq!(response.status(), StatusCode::OK);
        assert!(body == pattern(6 << 20), "download differs");
    }
    // Generous: only catches a stall, not slowness on a loaded machine.
    assert!(
        started.elapsed() < Duration::from_secs(30),
        "{:?}",
        started.elapsed()
    );

    // Shutdown while the origin still works on a request: it is answered
    // in full, then the connection closes.
    let in_flight = tokio::spawn(async move {
        let answer = other.request(Method::GET, "/slow", Bytes::new()).await;
        (other, answer)
    });
    tokio::time::sleep(SLOW / 5).await;
    let started = Instant::now();
    edge.shutdown().await;
    let waited = started.elapsed();
    let (_, answer) = in_flight.await.unwrap();
    let (response, body) = answer.expect("the request in flight is answered");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(body.len(), SLOW_LEN);
    assert!(body == pattern(SLOW_LEN), "slow body differs");
    assert!(
        waited >= SLOW / 2 && waited < Duration::from_secs(3),
        "shutdown waited {waited:?}"
    );
    // Nothing new afterwards.
    let late = tokio::time::timeout(
        Duration::from_secs(2),
        client.request(Method::GET, "/a", Bytes::new()),
    )
    .await;
    assert!(
        matches!(late, Ok(Err(_))),
        "a request after shutdown must fail"
    );
}

/// Without `[http3]`: no Alt-Svc anywhere, HSTS as usual; every listener
/// of a list answers.
#[tokio::test(flavor = "multi_thread")]
async fn without_http3_no_alt_svc_and_every_listener_answers() {
    let dir = TempDir(std::env::temp_dir().join(format!("mycel-h3-{}", Uuid::new_v4())));
    let config = config(
        &dir,
        "http_listen = [\"127.0.0.1:0\", \"127.0.0.1:0\"]\nhttps_listen = [\"127.0.0.1:0\", \
         \"127.0.0.1:0\"]",
    );
    config.check().unwrap();
    let store = config.open_store().await.unwrap();
    sites(&store).await;
    let edge = mycel::Edge::start(&config, store.clone()).await.unwrap();
    assert!(edge.http3_addrs.is_empty());
    assert_eq!(edge.http_addrs.len(), 2);
    assert_eq!(edge.https_addrs.len(), 2);
    assert_eq!(edge.http_addr, edge.http_addrs[0]);
    assert_eq!(edge.https_addr, edge.https_addrs[0]);
    assert_ne!(edge.http_addrs[0], edge.http_addrs[1]);

    for &http in &edge.http_addrs {
        let got = http_get(http, "fast.test", "/a").await;
        assert_eq!(got.status, StatusCode::OK, "{http}");
        assert_eq!(got.body, "origin GET /a http ");
        // A redirect names the first HTTPS listener's port.
        let got = http_get(http, "redir.test", "/a").await;
        assert_eq!(
            got.one("location"),
            Some(format!("https://redir.test:{}/a", edge.https_addr.port()).as_str())
        );
    }
    for &https in &edge.https_addrs {
        let got = https_get(https, "fast.test", "/a").await;
        assert_eq!(got.status, StatusCode::OK, "{https}");
        assert_eq!(
            got.one("alt-svc"),
            None,
            "origin's dropped, none of Mycel's"
        );
        assert_eq!(got.one("strict-transport-security"), Some(MYCEL_STS));
    }
    edge.shutdown().await;
}

/// Accepts any certificate (the test checks which one came).
#[derive(Debug)]
struct AnyCert;

impl ServerCertVerifier for AnyCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &algorithms())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &algorithms())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        algorithms().supported_schemes()
    }
}

fn algorithms() -> rustls::crypto::WebPkiSupportedAlgorithms {
    rustls::crypto::ring::default_provider().signature_verification_algorithms
}
