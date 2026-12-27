//! Visitor -> edge -> QUIC tunnel -> hypha -> origin, all in one process.

use std::{
    collections::HashMap,
    convert::Infallible,
    net::SocketAddr,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    time::Duration,
};

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response, StatusCode, body::Incoming, service::service_fn};
use hyper_util::{
    client::legacy::Client,
    rt::{TokioExecutor, TokioIo},
    server::conn::auto,
};
use hypha::credentials::{self, CredentialsError};
use mycel_tunnel::{
    ALPN_TUNNEL, PROTOCOL_VERSION,
    conn::{Connection, FrameReader, FrameWriter},
    frame::{AgentInfo, Frame, HealthReport, Hello, RejectCode, Renew},
    pki, tls,
};
use tokio::{io::AsyncWriteExt, net::TcpListener};
use uuid::Uuid;

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("hypha-e2e-{}", Uuid::new_v4()));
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

const BIG: usize = 3 * 1024 * 1024;

/// A local origin: `/echo` returns the request body, `/big` 3 MiB, anything
/// else a greeting. Response headers show what the origin saw.
async fn origin() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let service = service_fn(|request: Request<Incoming>| async move {
                    let seen_host = header(&request, "host");
                    let seen_for = header(&request, "x-forwarded-for");
                    let path = request.uri().path().to_owned();
                    let body = match path.as_str() {
                        "/echo" => request.into_body().collect().await.unwrap().to_bytes(),
                        "/big" => {
                            Bytes::from((0..BIG).map(|i| (i % 251) as u8).collect::<Vec<_>>())
                        }
                        _ => Bytes::from(format!("hello {path}")),
                    };
                    let response = Response::builder()
                        .header("x-seen-host", seen_host)
                        .header("x-seen-for", seen_for)
                        .body(Full::new(body))
                        .unwrap();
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

fn header(request: &Request<Incoming>, name: &str) -> String {
    request
        .headers()
        .get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned()
}

async fn wait_for(what: &str, mut condition: impl FnMut() -> bool) {
    for _ in 0..200 {
        if condition() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {what}");
}

fn edge_config(state_dir: &Path) -> mycel::Config {
    toml::from_str(&format!(
        r#"
        pop = "test"
        state_dir = "{}"
        tunnel_listen = "127.0.0.1:0"
        http_listen = "127.0.0.1:0"
        https_listen = "127.0.0.1:0"
        "#,
        state_dir.display()
    ))
    .unwrap()
}

fn hypha_config(credentials_dir: &Path, edge: SocketAddr, origin: SocketAddr) -> hypha::Config {
    toml::from_str(&format!(
        r#"
        credentials_dir = "{}"

        [[edge]]
        address = "{edge}"
        server_name = "edge.test"

        [[ingress]]
        hostname = "app.test"
        path = "/health"
        service = "http_status:204"

        [[ingress]]
        service = "http://{origin}"
        "#,
        credentials_dir.display()
    ))
    .unwrap()
}

/// The store with both CAs and the edge's server certificate, as after
/// `mycel ca init --server-name edge.test`.
async fn init_edge(state_dir: &Path) -> (mycel::Config, mycel::store::Store) {
    let config = edge_config(state_dir);
    let store = config.open_store().await.unwrap();
    let cas = store.init_cas().await.unwrap();
    config
        .state()
        .write_server(&cas.edge, &["edge.test".into()])
        .unwrap();
    (config, store)
}

/// Tunnel `app` and site `app` (app.test) that points at it.
async fn tunnel_site(store: &mycel::store::Store) -> (mycel::store::Tunnel, String) {
    let owner = mycel::store::DEFAULT_OWNER;
    let (tunnel, enrollment) = store.create_tunnel(owner, "app").await.unwrap();
    store
        .create_site(
            owner,
            mycel::store::SiteSpec {
                name: "app".into(),
                hostnames: vec!["app.test".into()],
                origin: Some("tunnel:app".parse().unwrap()),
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
    (tunnel, enrollment.token)
}

type TestClient = Client<hyper_util::client::legacy::connect::HttpConnector, Full<Bytes>>;

async fn call(
    client: &TestClient,
    edge: SocketAddr,
    method: &str,
    host: &str,
    path: &str,
    body: Bytes,
) -> (StatusCode, hyper::HeaderMap, Bytes) {
    let request = Request::builder()
        .method(method)
        .uri(format!("http://{edge}{path}"))
        .header("host", host)
        .body(Full::new(body))
        .unwrap();
    let response = client.request(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, headers, body)
}

#[tokio::test(flavor = "multi_thread")]
async fn requests_go_through_the_tunnel() {
    let dir = TempDir::new();
    let (config, store) = init_edge(&dir.join("edge")).await;
    let state = config.state();
    let (tunnel, token) = tunnel_site(&store).await;
    let edge = mycel::Edge::start(&config, store.clone()).await.unwrap();
    let edge_addr = edge.tunnel_addr.unwrap().to_string();
    let edge_ca = std::fs::read_to_string(state.edge_ca_path()).unwrap();
    let origin = origin().await;

    // Enrollment: wrong token, right token, then the same token again.
    let creds = dir.join("hypha");
    let err = credentials::enroll(
        &edge_addr,
        "edge.test",
        &edge_ca,
        "mycel_enroll_nope",
        &creds,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(
            err,
            CredentialsError::Rejected {
                code: RejectCode::BadToken,
                ..
            }
        ),
        "{err}"
    );
    let id = credentials::enroll(&edge_addr, "edge.test", &edge_ca, &token, &creds)
        .await
        .unwrap();
    assert_eq!(id, tunnel.id);
    let err = credentials::enroll(
        &edge_addr,
        "edge.test",
        &edge_ca,
        &token,
        &dir.join("again"),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(
            err,
            CredentialsError::Rejected {
                code: RejectCode::BadToken,
                ..
            }
        ),
        "token must be single use: {err}"
    );

    let agent =
        hypha::Agent::start(&hypha_config(&creds, edge.tunnel_addr.unwrap(), origin)).unwrap();
    wait_for("two agent sessions", || edge.sessions(tunnel.id) == 2).await;

    let client: TestClient = Client::builder(TokioExecutor::new()).build_http();
    let http = edge.http_addr;

    let (status, headers, body) =
        call(&client, http, "GET", "app.test", "/hi?x=1", Bytes::new()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "hello /hi");
    assert_eq!(headers["x-seen-host"], "app.test");
    assert_eq!(headers["x-seen-for"], "127.0.0.1");

    let (status, _, body) =
        call(&client, http, "GET", "APP.test:80", "/health", Bytes::new()).await;
    assert_eq!(
        status,
        StatusCode::NO_CONTENT,
        "host match is case-insensitive, port ignored"
    );
    assert!(body.is_empty());

    let upload = Bytes::from((0..1_000_000).map(|i| (i % 7) as u8).collect::<Vec<_>>());
    let (status, _, body) = call(&client, http, "POST", "app.test", "/echo", upload.clone()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, upload);

    let (status, _, body) = call(&client, http, "GET", "app.test", "/big", Bytes::new()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.len(), BIG);
    assert!(body.iter().enumerate().all(|(i, &b)| b == (i % 251) as u8));

    // Many requests at once, spread over both sessions.
    let mut requests = Vec::new();
    for i in 0..50 {
        let client = client.clone();
        requests.push(tokio::spawn(async move {
            call(
                &client,
                http,
                "GET",
                "app.test",
                &format!("/n{i}"),
                Bytes::new(),
            )
            .await
        }));
    }
    for (i, request) in requests.into_iter().enumerate() {
        let (status, _, body) = request.await.unwrap();
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, format!("hello /n{i}"));
    }

    let (status, _, _) = call(&client, http, "GET", "other.test", "/", Bytes::new()).await;
    assert_eq!(status, StatusCode::MISDIRECTED_REQUEST);

    agent.shutdown().await;
    wait_for("sessions to go away", || edge.sessions(tunnel.id) == 0).await;
    let (status, headers, body) = call(&client, http, "GET", "app.test", "/", Bytes::new()).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert!(body.starts_with(b"502 Origin not connected"), "{body:?}");
    assert_eq!(headers["x-mycel-pop"], "test");

    // What went through the tunnel: 55 requests, the last one without a
    // session; the upload out, the answers in; two sessions at most.
    edge.flush_stats().await;
    let stats = store
        .tunnel_stats(
            mycel::store::DEFAULT_OWNER,
            &mycel::store::Key::Name("app".into()),
            &mycel::api::StatsQuery::default(),
            mycel::store::now(),
        )
        .await
        .unwrap();
    let totals = &stats.totals;
    assert_eq!((totals.requests, totals.errors), (55, 1), "{totals:?}");
    assert_eq!(totals.bytes_out, 1_000_000);
    assert!(totals.bytes_in > (1_000_000 + BIG) as u64, "{totals:?}");
    assert_eq!(totals.sessions, 2);
    assert_eq!(stats.pops[0].pop, "test");
    assert_eq!(stats.pops[0].requests, 55);
    // Writes the answer as a sample to target/stats-samples. Nothing reads it there: the
    // mycel-api fixture tests read their copy in crates/mycel-api/tests/fixtures/; when the stats
    // format changes, copy this sample over by hand.
    let samples = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/stats-samples");
    std::fs::create_dir_all(&samples).unwrap();
    std::fs::write(
        samples.join("tunnel_stats.json"),
        serde_json::to_string_pretty(&stats).unwrap(),
    )
    .unwrap();

    edge.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn origin_down_gives_502() {
    let dir = TempDir::new();
    let (config, store) = init_edge(&dir.join("edge")).await;
    let state = config.state();
    let (tunnel, token) = tunnel_site(&store).await;
    let edge = mycel::Edge::start(&config, store).await.unwrap();
    let edge_ca = std::fs::read_to_string(state.edge_ca_path()).unwrap();
    let creds = dir.join("hypha");
    credentials::enroll(
        &edge.tunnel_addr.unwrap().to_string(),
        "edge.test",
        &edge_ca,
        &token,
        &creds,
    )
    .await
    .unwrap();

    // Nothing listens on this port.
    let closed = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    let agent =
        hypha::Agent::start(&hypha_config(&creds, edge.tunnel_addr.unwrap(), closed)).unwrap();
    wait_for("an agent session", || edge.sessions(tunnel.id) > 0).await;

    let client: TestClient = Client::builder(TokioExecutor::new()).build_http();
    let (status, _, body) = call(
        &client,
        edge.http_addr,
        "GET",
        "app.test",
        "/",
        Bytes::new(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert!(body.starts_with(b"502 Origin unreachable"), "{body:?}");

    agent.shutdown().await;
    edge.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn tunnel_without_client_certificate_is_refused() {
    let dir = TempDir::new();
    let (config, store) = init_edge(&dir.join("edge")).await;
    let state = config.state();
    let edge = mycel::Edge::start(&config, store).await.unwrap();

    let edge_ca =
        pki::certs_from_pem(&std::fs::read_to_string(state.edge_ca_path()).unwrap()).unwrap();
    let client = tls::quic_client(edge_ca, None, ALPN_TUNNEL).unwrap();
    let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let conn = endpoint
        .connect_with(client, edge.tunnel_addr.unwrap(), "edge.test")
        .unwrap()
        .await
        .unwrap();
    let conn = Connection::from(conn);
    // The edge may close the connection before the stream is open.
    if let Ok((mut writer, mut reader)) = conn.open().await {
        let _ = writer
            .send(Frame::Hello(Hello {
                version: PROTOCOL_VERSION,
                connector_id: Uuid::new_v4(),
                conn_index: 0,
                agent: "test".into(),
            }))
            .await;
        let answer = tokio::time::timeout(Duration::from_secs(5), reader.next())
            .await
            .unwrap();
        assert!(
            !matches!(answer, Some(Ok(Frame::Welcome(_)))),
            "edge welcomed an agent without certificate"
        );
    }
    let reason = conn.closed().await;
    assert!(reason.contains("client certificate required"), "{reason}");

    edge.shutdown().await;
}

async fn next_frame(reader: &mut FrameReader) -> Frame {
    tokio::time::timeout(Duration::from_secs(5), reader.next())
        .await
        .expect("a frame in time")
        .expect("the stream goes on")
        .unwrap()
}

/// A session with the edge, spoken frame by frame, past `Welcome`.
struct RawSession {
    edge: mycel::Edge,
    tunnel: mycel::store::Tunnel,
    /// The agent's key.
    key: rustls::pki_types::PrivateKeyDer<'static>,
    _endpoint: quinn::Endpoint,
    conn: Connection,
    writer: FrameWriter,
    reader: FrameReader,
}

/// An edge with tunnel `app` and an agent session on it.
async fn raw_session(dir: &TempDir) -> RawSession {
    let (config, store) = init_edge(&dir.join("edge")).await;
    let (tunnel, token) = tunnel_site(&store).await;
    let edge = mycel::Edge::start(&config, store).await.unwrap();
    let edge_addr = edge.tunnel_addr.unwrap();
    let edge_ca = std::fs::read_to_string(config.state().edge_ca_path()).unwrap();
    let creds = dir.join("hypha");
    credentials::enroll(
        &edge_addr.to_string(),
        "edge.test",
        &edge_ca,
        &token,
        &creds,
    )
    .await
    .unwrap();
    let loaded = credentials::Credentials::load(&creds).unwrap();

    let client = tls::quic_client(
        loaded.edge_ca.clone(),
        Some((loaded.chain.clone(), loaded.key.clone_key())),
        ALPN_TUNNEL,
    )
    .unwrap();
    let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let conn = endpoint
        .connect_with(client, edge_addr, "edge.test")
        .unwrap()
        .await
        .unwrap();
    let conn = Connection::from(conn);
    let (mut writer, mut reader) = conn.open().await.unwrap();
    writer
        .feed(Frame::Hello(Hello {
            version: PROTOCOL_VERSION,
            connector_id: Uuid::new_v4(),
            conn_index: 0,
            agent: "test".into(),
        }))
        .await
        .unwrap();
    writer
        .feed(Frame::Agent(AgentInfo {
            version: "test".into(),
            hostname: String::new(),
            os: String::new(),
            arch: String::new(),
        }))
        .await
        .unwrap();
    writer.flush().await.unwrap();
    let welcome = next_frame(&mut reader).await;
    assert!(matches!(welcome, Frame::Welcome(_)), "{welcome:?}");
    RawSession {
        edge,
        tunnel,
        key: loaded.key,
        _endpoint: endpoint,
        conn,
        writer,
        reader,
    }
}

/// The answer to the `Renew` with `id`: the new certificate or the code it
/// was refused with. Other frames are skipped.
async fn renew_answer(reader: &mut FrameReader, id: u64) -> Result<Vec<u8>, RejectCode> {
    loop {
        match next_frame(reader).await {
            Frame::Renewed(renewed) if renewed.id == id => return Ok(renewed.cert_der),
            Frame::RenewRefused(refused) if refused.id == id => return Err(refused.code),
            _ => {}
        }
    }
}

/// The edge works on one `Renew` per session: a second one that arrives
/// before the answer to the first is refused under its own id, and the
/// first is answered under its id.
#[tokio::test(flavor = "multi_thread")]
async fn renew_during_another_is_refused_as_busy() {
    let dir = TempDir::new();
    let RawSession {
        edge,
        tunnel,
        key,
        _endpoint,
        conn,
        mut writer,
        mut reader,
    } = raw_session(&dir).await;

    let csr_der = pki::csr_for_key(&key, "test").unwrap();
    for id in [1, 2] {
        let renew = Renew {
            id,
            csr_der: csr_der.clone(),
        };
        writer.feed(Frame::Renew(renew)).await.unwrap();
    }
    writer.flush().await.unwrap();
    let mut answers = HashMap::new();
    while answers.len() < 2 {
        match next_frame(&mut reader).await {
            Frame::Edges(_) => {}
            Frame::Renewed(renewed) => {
                answers.insert(renewed.id, Ok(renewed.cert_der));
            }
            Frame::RenewRefused(refused) => {
                answers.insert(refused.id, Err(refused.code));
            }
            other => panic!("unexpected {other:?}"),
        }
    }
    let renewed = answers[&1].clone().expect("the first Renew is answered");
    let renewed = rustls::pki_types::CertificateDer::from(renewed);
    assert_eq!(pki::tunnel_id(&renewed), Some(tunnel.id));
    assert_eq!(answers[&2], Err(RejectCode::Busy));

    conn.close("done");
    edge.shutdown().await;
}

/// An agent that sends control frames without pause still gets the answer
/// to its `Renew`.
#[tokio::test(flavor = "multi_thread")]
async fn renew_is_answered_while_the_agent_floods_the_control_stream() {
    let dir = TempDir::new();
    let RawSession {
        edge,
        tunnel,
        key,
        _endpoint,
        conn,
        mut writer,
        mut reader,
    } = raw_session(&dir).await;

    let renew = Renew {
        id: 1,
        csr_der: pki::csr_for_key(&key, "test").unwrap(),
    };
    writer.send(Frame::Renew(renew)).await.unwrap();
    // Health frames, encoded once and written as fast as the stream takes
    // them.
    let report = Frame::Health(HealthReport::default());
    writer.feed(report).await.unwrap();
    let frame = writer.write_buffer_mut().split().freeze();
    let burst = frame.repeat(1024);
    let flood =
        tokio::spawn(async move { while writer.get_mut().write_all(&burst).await.is_ok() {} });
    let renewed = renew_answer(&mut reader, 1)
        .await
        .expect("the Renew is answered");
    let renewed = rustls::pki_types::CertificateDer::from(renewed);
    assert_eq!(pki::tunnel_id(&renewed), Some(tunnel.id));
    assert!(!flood.is_finished(), "the flood went on");

    flood.abort();
    conn.close("done");
    edge.shutdown().await;
}

/// An edge with tunnel `app`, an origin, and an agent enrolled in `creds`
/// whose certificate has 10 days left (`hypha.pem` mode 0640). The edge,
/// the store, the tunnel, the hypha config and the short certificate's
/// expiry.
async fn agent_due_for_renewal(
    dir: &TempDir,
    creds: &Path,
) -> (
    mycel::Edge,
    mycel::store::Store,
    mycel::store::Tunnel,
    hypha::Config,
    i64,
) {
    let (config, store) = init_edge(&dir.join("edge")).await;
    let (tunnel, token) = tunnel_site(&store).await;
    let edge = mycel::Edge::start(&config, store.clone()).await.unwrap();
    let edge_ca = std::fs::read_to_string(config.state().edge_ca_path()).unwrap();
    let edge_addr = edge.tunnel_addr.unwrap();
    credentials::enroll(&edge_addr.to_string(), "edge.test", &edge_ca, &token, creds)
        .await
        .unwrap();

    let key = std::fs::read_to_string(creds.join(credentials::KEY_FILE)).unwrap();
    let csr = pki::csr_for_key(&pki::key_from_pem(&key).unwrap(), "test").unwrap();
    let cas = store.cas().await.unwrap().unwrap();
    let short = cas
        .tunnel
        .issue_tunnel_client_for_days(&csr, tunnel.id, 10)
        .unwrap();
    let cert_path = creds.join(credentials::CERT_FILE);
    std::fs::write(&cert_path, pki::cert_to_pem(&short)).unwrap();
    std::fs::set_permissions(&cert_path, std::fs::Permissions::from_mode(0o640)).unwrap();
    let hypha = hypha_config(creds, edge_addr, origin().await);
    (edge, store, tunnel, hypha, pki::not_after(&short).unwrap())
}

/// The expiry of the certificate the edge holds for its sessions, when it
/// has `count` and all hold the same one.
fn sessions_expiry(edge: &mycel::Edge, count: usize) -> Option<i64> {
    let sessions = edge.registry().sessions();
    let first = sessions.first()?.cert_not_after;
    let same = sessions.iter().all(|s| s.cert_not_after == first);
    (sessions.len() == count && same).then_some(first)
}

#[tokio::test(flavor = "multi_thread")]
async fn renews_its_certificate_over_the_session() {
    let dir = TempDir::new();
    let creds = dir.join("hypha");
    let (edge, store, tunnel, hypha, short) = agent_due_for_renewal(&dir, &creds).await;
    let cert_path = creds.join(credentials::CERT_FILE);
    let agent = hypha::Agent::start(&hypha).unwrap();

    // Renewed over a session and written to hypha.pem, mode kept.
    let mut renewed = None;
    wait_for("hypha.pem to be renewed", || {
        let pem = std::fs::read_to_string(&cert_path).unwrap();
        let cert = pki::certs_from_pem(&pem).unwrap().remove(0);
        let changed = pki::not_after(&cert) != Some(short);
        renewed = Some(cert);
        changed
    })
    .await;
    let renewed = renewed.unwrap();
    let not_after = pki::not_after(&renewed).unwrap();
    assert_eq!(pki::tunnel_id(&renewed), Some(tunnel.id));
    assert!(not_after > mycel::store::now() + 80 * 86_400);
    let key = std::fs::read_to_string(creds.join(credentials::KEY_FILE)).unwrap();
    let csr = pki::csr_for_key(&pki::key_from_pem(&key).unwrap(), "test").unwrap();
    assert!(pki::csr_matches_cert(&csr, &renewed).unwrap(), "same key");
    let mode = std::fs::metadata(&cert_path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o640);

    // Both sessions end up on the new certificate: the one it renewed over,
    // and the other one by a connection that replaced it.
    wait_for("both sessions on the renewed certificate", || {
        sessions_expiry(&edge, 2) == Some(not_after)
    })
    .await;
    let client: TestClient = Client::builder(TokioExecutor::new()).build_http();
    let (status, _, body) = call(
        &client,
        edge.http_addr,
        "GET",
        "app.test",
        "/after",
        Bytes::new(),
    )
    .await;
    assert_eq!(
        (status, body),
        (StatusCode::OK, Bytes::from("hello /after"))
    );
    // The replacement came up before the connection it replaced closed:
    // three sessions at once.
    edge.flush_stats().await;
    let stats = store
        .tunnel_stats(
            mycel::store::DEFAULT_OWNER,
            &mycel::store::Key::Name("app".into()),
            &mycel::api::StatsQuery::default(),
            mycel::store::now(),
        )
        .await
        .unwrap();
    assert_eq!(stats.totals.sessions, 3, "{:?}", stats.totals);

    agent.shutdown().await;
    edge.shutdown().await;
}

/// When `hypha.pem` cannot be written the agent goes on with the renewed
/// certificate in memory, and leaves no temporary file behind. On a
/// current-thread runtime the agent's tasks run only once the test awaits,
/// after `hypha.pem` is blocked.
#[tokio::test]
async fn renewal_without_a_writable_certificate_file() {
    let dir = TempDir::new();
    let creds = dir.join("hypha");
    let (edge, _, _, hypha, short) = agent_due_for_renewal(&dir, &creds).await;
    let cert_path = creds.join(credentials::CERT_FILE);
    let before = std::fs::read_to_string(&cert_path).unwrap();
    let agent = hypha::Agent::start(&hypha).unwrap();
    // Loaded; from now on nothing can replace it, whatever the privileges:
    // a file cannot be renamed over a directory that is not empty.
    let aside = creds.join("hypha.pem.before");
    std::fs::rename(&cert_path, &aside).unwrap();
    std::fs::create_dir(&cert_path).unwrap();
    std::fs::write(cert_path.join("keep"), "").unwrap();

    wait_for("both sessions on the renewed certificate", || {
        sessions_expiry(&edge, 2).is_some_and(|until| until > short)
    })
    .await;
    assert!(cert_path.is_dir());
    assert_eq!(std::fs::read_to_string(&aside).unwrap(), before);
    let names: Vec<String> = std::fs::read_dir(&creds)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    assert!(
        !names.iter().any(|name| name.starts_with(".tmp-")),
        "{names:?}"
    );

    agent.shutdown().await;
    edge.shutdown().await;
}

/// The server certificate chain the edge's tunnel listener presents to a
/// new connection.
async fn presented_chain(
    edge: SocketAddr,
    edge_ca: &rustls::pki_types::CertificateDer<'static>,
) -> Vec<rustls::pki_types::CertificateDer<'static>> {
    let client = tls::quic_client(vec![edge_ca.clone()], None, mycel_tunnel::ALPN_ENROLL).unwrap();
    let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let conn = endpoint
        .connect_with(client, edge, "edge.test")
        .unwrap()
        .await
        .unwrap();
    let chain = conn
        .peer_identity()
        .unwrap()
        .downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>()
        .unwrap();
    conn.close(0u32.into(), b"done");
    *chain
}

/// The server certificate chain the edge's relay listener presents to a
/// new connection with an edge client certificate.
async fn relay_presented_chain(
    relay: SocketAddr,
    edge_ca: &pki::Ca,
) -> Vec<rustls::pki_types::CertificateDer<'static>> {
    let (key, csr) = pki::new_key("relay test").unwrap();
    let identity = (
        pki::certs_from_pem(&edge_ca.issue_local_relay_client(&csr).unwrap()).unwrap(),
        pki::key_from_pem(&key).unwrap(),
    );
    let client = tls::relay_client(vec![edge_ca.cert_der().clone()], identity).unwrap();
    let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let conn = endpoint
        .connect_with(client, relay, "edge.test")
        .unwrap()
        .await
        .unwrap();
    let chain = conn
        .peer_identity()
        .unwrap()
        .downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>()
        .unwrap();
    conn.close(0u32.into(), b"done");
    *chain
}

/// A server certificate due for renewal is renewed when the edge starts,
/// by the store in this process: on the same key, for the same names, in
/// `edge.pem`, and presented to new connections with the edge CA after it,
/// by the tunnel listener and the relay listener bound before. Agents
/// enroll and serve through the renewed one.
#[tokio::test(flavor = "multi_thread")]
async fn renews_a_due_server_certificate_on_its_key() {
    let dir = TempDir::new();
    let (mut config, store) = init_edge(&dir.join("edge")).await;
    let mut relay: mycel::config::RelayConfig = toml::from_str("").unwrap();
    let relay_addr = std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    relay.listen = Some(relay_addr);
    config.relay = Some(relay);
    let state = config.state();
    let key_path = dir.join("edge").join("edge.key");
    let key_pem = std::fs::read_to_string(&key_path).unwrap();
    let (_, key) = state.server_identity().unwrap();
    let cas = store.cas().await.unwrap().unwrap();
    let names = vec!["edge.test".to_owned()];
    let csr = pki::csr_for_key(&key, "test").unwrap();
    let short = cas
        .edge
        .issue_server_for_csr_days(&csr, &names, 10)
        .unwrap();
    state.replace_server_cert(&short).unwrap();
    let short = pki::certs_from_pem(&short).unwrap().remove(0);
    let (tunnel, token) = tunnel_site(&store).await;

    let edge = mycel::Edge::start(&config, store.clone()).await.unwrap();
    let edge_addr = edge.tunnel_addr.unwrap();
    assert_eq!(edge.relay_addr(), Some(relay_addr));
    let mut renewed = short.clone();
    wait_for("the renewed server certificate in edge.pem", || {
        renewed = state.server_chain().unwrap().remove(0);
        renewed != short
    })
    .await;
    assert_eq!(std::fs::read_to_string(&key_path).unwrap(), key_pem);
    assert!(pki::same_key(&short, &renewed));
    assert_eq!(pki::dns_names(&renewed), names);
    let left = pki::not_after(&renewed).unwrap() - mycel::store::now();
    assert!(left > 700 * 86_400, "{left} s left");

    // Taken by the listener right after the file is written.
    let edge_ca = cas.edge.cert_der().clone();
    let mut chain = Vec::new();
    for _ in 0..200 {
        chain = presented_chain(edge_addr, &edge_ca).await;
        if chain[0] == renewed {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(chain, vec![renewed.clone(), edge_ca.clone()]);
    // The relay listener shares it.
    let relay_chain = relay_presented_chain(relay_addr, &cas.edge).await;
    assert_eq!(relay_chain, vec![renewed, edge_ca]);

    let creds = dir.join("hypha");
    let edge_ca = std::fs::read_to_string(state.edge_ca_path()).unwrap();
    let id = credentials::enroll(
        &edge_addr.to_string(),
        "edge.test",
        &edge_ca,
        &token,
        &creds,
    )
    .await
    .unwrap();
    assert_eq!(id, tunnel.id);
    let origin = origin().await;
    let agent = hypha::Agent::start(&hypha_config(&creds, edge_addr, origin)).unwrap();
    wait_for("two agent sessions", || edge.sessions(tunnel.id) == 2).await;
    let client: TestClient = Client::builder(TokioExecutor::new()).build_http();
    let (status, _, body) = call(
        &client,
        edge.http_addr,
        "GET",
        "app.test",
        "/x",
        Bytes::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "hello /x");

    agent.shutdown().await;
    edge.shutdown().await;
}
