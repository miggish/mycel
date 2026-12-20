//! Several agents per tunnel: a request moves to another agent when its
//! session dies before the answer (GET, not a POST the origin may have
//! seen) or its origin is unreachable; connectors whose origin failed or
//! whose health check fails are skipped while others are healthy, and
//! still used when none is.

use std::{
    convert::Infallible,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response, StatusCode, body::Incoming, service::service_fn};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::{TokioExecutor, TokioIo},
    server::conn::auto,
};
use hypha::credentials;
use mycel_tunnel::{
    ALPN_TUNNEL, PROTOCOL_VERSION,
    conn::Connection,
    frame::{AgentInfo, Frame, Hello},
    tls,
};
use tokio::net::TcpListener;
use uuid::Uuid;

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("hypha-failover-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A local service named `name`: answers `name METHOD path`, counts POSTs;
/// `/healthz` answers 200 while `healthy`, else 503.
struct Origin {
    addr: SocketAddr,
    posts: Arc<AtomicUsize>,
    healthy: Arc<AtomicBool>,
}

async fn origin(name: &'static str) -> Origin {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let posts = Arc::new(AtomicUsize::new(0));
    let healthy = Arc::new(AtomicBool::new(true));
    let (counted, health) = (posts.clone(), healthy.clone());
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let (posts, healthy) = (counted.clone(), health.clone());
            tokio::spawn(async move {
                let service = service_fn(move |request: Request<Incoming>| {
                    let (posts, healthy) = (posts.clone(), healthy.clone());
                    async move {
                        let path = request.uri().path().to_owned();
                        let method = request.method().clone();
                        if method == hyper::Method::POST {
                            posts.fetch_add(1, Ordering::SeqCst);
                        }
                        let _ = request.into_body().collect().await;
                        let status = if path == "/healthz" && !healthy.load(Ordering::SeqCst) {
                            StatusCode::SERVICE_UNAVAILABLE
                        } else {
                            StatusCode::OK
                        };
                        let response = Response::builder()
                            .status(status)
                            .body(Full::new(Bytes::from(format!("{name} {method} {path}"))))
                            .unwrap();
                        Ok::<_, Infallible>(response)
                    }
                });
                let _ = auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tcp), service)
                    .await;
            });
        }
    });
    Origin {
        addr,
        posts,
        healthy,
    }
}

/// A port nothing listens on.
async fn closed_port() -> SocketAddr {
    TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
}

async fn wait_for(what: &str, condition: impl Fn() -> bool) {
    for _ in 0..200 {
        if condition() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {what}");
}

struct Setup {
    edge: mycel::Edge,
    store: mycel::store::Store,
    tunnel: Uuid,
    edge_ca: String,
}

/// An edge with tunnel and site `app` (app.test).
async fn setup(dir: &TempDir) -> Setup {
    let config: mycel::Config = toml::from_str(&format!(
        r#"
        pop = "test"
        state_dir = "{}"
        tunnel_listen = "127.0.0.1:0"
        http_listen = "127.0.0.1:0"
        https_listen = "127.0.0.1:0"
        response_timeout = 10
        "#,
        dir.join("edge").display()
    ))
    .unwrap();
    let store = config.open_store().await.unwrap();
    let cas = store.init_cas().await.unwrap();
    config
        .state()
        .write_server(&cas.edge, &["edge.test".into()])
        .unwrap();
    let owner = mycel::store::DEFAULT_OWNER;
    let (tunnel, _) = store.create_tunnel(owner, "app").await.unwrap();
    let spec = serde_json::json!({
        "name": "app",
        "hostnames": ["app.test"],
        "origin": "tunnel:app",
        "cache": false,
    });
    store
        .create_site(owner, serde_json::from_value(spec).unwrap())
        .await
        .unwrap();
    let edge = mycel::Edge::start(&config, store.clone()).await.unwrap();
    let edge_ca = std::fs::read_to_string(config.state().edge_ca_path()).unwrap();
    Setup {
        edge,
        store,
        tunnel: tunnel.id,
        edge_ca,
    }
}

impl Setup {
    /// Credentials of one more agent, in `dir`.
    async fn enroll(&self, dir: &Path) {
        let enrollment = self
            .store
            .create_enrollment(
                mycel::store::DEFAULT_OWNER,
                &mycel::store::Key::Name("app".into()),
            )
            .await
            .unwrap();
        credentials::enroll(
            &self.edge.tunnel_addr.unwrap().to_string(),
            "edge.test",
            &self.edge_ca,
            &enrollment.token,
            dir,
        )
        .await
        .unwrap();
    }

    /// hypha with credentials `creds`, one connection, every request to
    /// `service`, `health` on that rule if given.
    fn agent(&self, creds: &Path, service: SocketAddr, health: &str) -> hypha::Agent {
        let config: hypha::Config = toml::from_str(&format!(
            r#"
            credentials_dir = "{}"
            connections = 1

            [[edge]]
            address = "{}"
            server_name = "edge.test"

            [[ingress]]
            service = "http://{service}"
            {health}
            "#,
            creds.display(),
            self.edge.tunnel_addr.unwrap(),
        ))
        .unwrap();
        config.check().unwrap();
        hypha::Agent::start(&config).unwrap()
    }

    fn sessions(&self) -> usize {
        self.edge.sessions(self.tunnel)
    }
}

type TestClient = Client<HttpConnector, Full<Bytes>>;

async fn call(
    client: &TestClient,
    edge: SocketAddr,
    method: &str,
    body: &str,
) -> (StatusCode, String) {
    let request = Request::builder()
        .method(method)
        .uri(format!("http://{edge}/x"))
        .header("host", "app.test")
        .body(Full::new(Bytes::from(body.to_owned())))
        .unwrap();
    let response = client.request(request).await.unwrap();
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&body).into_owned())
}

/// What a stuck agent got: method and whether the body arrived whole.
type Seen = Arc<Mutex<Vec<(String, bool)>>>;

/// An agent that takes requests and never answers (a hung or
/// dying host). Closing its connection kills it.
async fn stuck_agent(creds: &Path, edge: SocketAddr) -> (Connection, Seen) {
    let credentials = credentials::Credentials::load(creds).unwrap();
    let client = tls::quic_client(
        credentials.edge_ca.clone(),
        Some((credentials.chain.clone(), credentials.key.clone_key())),
        ALPN_TUNNEL,
    )
    .unwrap();
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(client);
    let conn = Connection::from(endpoint.connect(edge, "edge.test").unwrap().await.unwrap());
    let (mut writer, mut reader) = conn.open().await.unwrap();
    writer
        .send(Frame::Hello(Hello {
            version: PROTOCOL_VERSION,
            connector_id: Uuid::new_v4(),
            conn_index: 0,
            agent: "stuck".into(),
        }))
        .await
        .unwrap();
    writer
        .send(Frame::Agent(AgentInfo::default()))
        .await
        .unwrap();
    assert!(matches!(reader.next().await, Some(Ok(Frame::Welcome(_)))));
    let seen = Seen::default();
    let (streams, noted) = (conn.clone(), seen.clone());
    tokio::spawn(async move {
        let _control = (writer, reader, endpoint);
        while let Some((writer, mut reader)) = streams.accept().await {
            let noted = noted.clone();
            tokio::spawn(async move {
                let _writer = writer;
                let Some(Ok(Frame::RequestHead(head))) = reader.next().await else {
                    return;
                };
                let mut whole = false;
                while let Some(Ok(frame)) = reader.next().await {
                    if frame == Frame::End {
                        whole = true;
                        break;
                    }
                }
                noted.lock().unwrap().push((head.method, whole));
                std::future::pending::<()>().await;
            });
        }
    });
    (conn, seen)
}

/// Requests held by an agent that dies go to another one: GETs are sent
/// again, a POST the dead agent had whole is not (its origin may have
/// seen it).
#[tokio::test(flavor = "multi_thread")]
async fn requests_move_on_when_an_agent_dies() {
    let dir = TempDir::new();
    let setup = setup(&dir).await;
    let http = setup.edge.http_addr;
    let (stuck_creds, good_creds) = (dir.join("stuck"), dir.join("good"));
    setup.enroll(&stuck_creds).await;
    setup.enroll(&good_creds).await;
    let (stuck, seen) = stuck_agent(&stuck_creds, setup.edge.tunnel_addr.unwrap()).await;
    wait_for("the stuck agent", || setup.sessions() == 1).await;

    let client: TestClient = Client::builder(TokioExecutor::new()).build_http();
    let mut calls = Vec::new();
    for i in 0..6 {
        let client = client.clone();
        let method = if i == 0 { "POST" } else { "GET" };
        calls.push(tokio::spawn(async move {
            call(&client, http, method, if i == 0 { "data" } else { "" }).await
        }));
    }
    wait_for("six requests at the stuck agent", || {
        seen.lock().unwrap().len() == 6
    })
    .await;
    assert!(seen.lock().unwrap().iter().all(|(_, whole)| *whole));

    let good = origin("good").await;
    let agent = setup.agent(&good_creds, good.addr, "");
    wait_for("the good agent", || setup.sessions() == 2).await;
    stuck.close("dies");

    let mut answers = Vec::new();
    for call in calls {
        answers.push(call.await.unwrap());
    }
    assert_eq!(answers[0].0, StatusCode::BAD_GATEWAY, "{:?}", answers[0]);
    for answer in &answers[1..] {
        assert_eq!(answer, &(StatusCode::OK, "good GET /x".to_owned()));
    }
    assert_eq!(good.posts.load(Ordering::SeqCst), 0, "the POST went once");

    agent.shutdown().await;
    setup.edge.shutdown().await;
}

/// An agent whose origin is unreachable: its requests (POSTs too: nothing
/// reached its origin) go to the other agent, and it is skipped for a
/// while. With no other agent left the visitor gets a 502.
#[tokio::test(flavor = "multi_thread")]
async fn unreachable_origins_are_skipped() {
    let dir = TempDir::new();
    let setup = setup(&dir).await;
    let http = setup.edge.http_addr;
    let (down_creds, good_creds) = (dir.join("down"), dir.join("good"));
    setup.enroll(&down_creds).await;
    setup.enroll(&good_creds).await;
    let good = origin("good").await;
    let down = setup.agent(&down_creds, closed_port().await, "");
    wait_for("the agent with its origin down", || setup.sessions() == 1).await;
    let agent = setup.agent(&good_creds, good.addr, "");
    wait_for("both agents", || setup.sessions() == 2).await;

    let client: TestClient = Client::builder(TokioExecutor::new()).build_http();
    for i in 0..10 {
        let (status, body) = call(&client, http, "POST", &format!("n{i}")).await;
        assert_eq!((status, body.as_str()), (StatusCode::OK, "good POST /x"));
    }
    assert_eq!(good.posts.load(Ordering::SeqCst), 10);
    let backed_off: Vec<_> = setup
        .edge
        .registry()
        .health()
        .into_values()
        .filter_map(|health| health.backoff_until)
        .collect();
    assert_eq!(backed_off.len(), 1, "the agent whose origin is down");
    assert!(backed_off[0] > mycel::store::now());

    agent.shutdown().await;
    wait_for("one agent", || setup.sessions() == 1).await;
    let (status, body) = call(&client, http, "GET", "").await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert!(body.starts_with("502 Origin unreachable"), "{body}");

    down.shutdown().await;
    setup.edge.shutdown().await;
}

/// An agent reports a failing health check of its service: the edge sends
/// the requests to the healthy agent; once no agent is healthy, to the
/// unhealthy one (fail open); when the check passes again, to both.
#[tokio::test(flavor = "multi_thread")]
async fn failing_health_checks_are_skipped() {
    let dir = TempDir::new();
    let setup = setup(&dir).await;
    let http = setup.edge.http_addr;
    let (sick_creds, good_creds) = (dir.join("sick"), dir.join("good"));
    setup.enroll(&sick_creds).await;
    setup.enroll(&good_creds).await;
    let (sick, good) = (origin("sick").await, origin("good").await);
    sick.healthy.store(false, Ordering::SeqCst);
    let health = "health = { path = \"/healthz\", interval = \"200ms\" }";
    let sick_agent = setup.agent(&sick_creds, sick.addr, health);
    let good_agent = setup.agent(&good_creds, good.addr, health);
    wait_for("both agents", || setup.sessions() == 2).await;
    let registry = setup.edge.registry();
    wait_for("the failing check at the edge", || {
        registry
            .health()
            .values()
            .any(|health| health.failing == ["* /*"])
    })
    .await;

    let client: TestClient = Client::builder(TokioExecutor::new()).build_http();
    for _ in 0..10 {
        let (status, body) = call(&client, http, "GET", "").await;
        assert_eq!((status, body.as_str()), (StatusCode::OK, "good GET /x"));
    }

    good_agent.shutdown().await;
    wait_for("one agent", || setup.sessions() == 1).await;
    let (status, body) = call(&client, http, "GET", "").await;
    assert_eq!(
        (status, body.as_str()),
        (StatusCode::OK, "sick GET /x"),
        "fail open"
    );

    sick.healthy.store(true, Ordering::SeqCst);
    wait_for("the passing check at the edge", || {
        registry
            .health()
            .values()
            .all(|health| health.failing.is_empty())
    })
    .await;

    sick_agent.shutdown().await;
    setup.edge.shutdown().await;
}

/// A visitor whose upload breaks off is not the agent's or its origin's
/// fault: no back-off for the connector.
#[tokio::test(flavor = "multi_thread")]
async fn a_broken_upload_is_not_the_agents_fault() {
    use tokio::io::AsyncWriteExt;

    let dir = TempDir::new();
    let setup = setup(&dir).await;
    let creds = dir.join("agent");
    setup.enroll(&creds).await;
    let good = origin("good").await;
    let agent = setup.agent(&creds, good.addr, "");
    wait_for("the agent", || setup.sessions() == 1).await;

    // Too large to buffer for a retry: streamed through the tunnel, then cut off.
    let mut tcp = tokio::net::TcpStream::connect(setup.edge.http_addr)
        .await
        .unwrap();
    tcp.write_all(b"POST /x HTTP/1.1\r\nHost: app.test\r\nContent-Length: 100000\r\n\r\n")
        .await
        .unwrap();
    tcp.write_all(&[1; 1000]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    drop(tcp);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let health = setup.edge.registry().health();
    assert!(
        health.values().all(|health| health.backoff_until.is_none()),
        "{health:?}"
    );

    agent.shutdown().await;
    setup.edge.shutdown().await;
}
