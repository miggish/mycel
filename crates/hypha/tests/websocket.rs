//! WebSocket upgrades through the tunnel, from the edge's side and from a
//! visitor's: bytes both ways, closes from either side, counted as the
//! tunnel's. A visitor's handshake gets a 502 when the agent sits behind a
//! relay peer; plain requests still get through.

#[path = "../../mycel/tests/support/ws.rs"]
mod ws;

use std::{
    convert::Infallible,
    net::{SocketAddr, UdpSocket},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, atomic::Ordering},
    time::Duration,
};

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use http_body_util::Full;
use hyper::{
    Request, Response, StatusCode, body::Incoming, server::conn::http1, service::service_fn,
};
use hyper_util::rt::TokioIo;
use mycel::{
    api::{Api, ApiServer, StatsQuery},
    config::ApiConfig,
    registry::Want,
    store::{DEFAULT_OWNER, Key, Store},
};
use mycel_tunnel::{
    conn::{FrameReader, FrameWriter},
    frame::{Frame, RequestHead, UpgradeHead},
    pki::Ca,
    upgrade,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use uuid::Uuid;
use ws::{CLOSE, closes_within, echo, echo_origin, eventually, read_body};

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("hypha-websocket-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The fields a service saw: `connection`, `upgrade`, `x-forwarded-for`.
type Seen = Arc<Mutex<Vec<[String; 3]>>>;

/// A local service: `/ws` switches to `websocket` and echoes the bytes,
/// anything else answers 400 to an upgrade.
async fn service() -> (SocketAddr, Seen) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Seen::default();
    let noted = seen.clone();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let noted = noted.clone();
            tokio::spawn(async move {
                let service = service_fn(move |mut request: Request<Incoming>| {
                    let noted = noted.clone();
                    async move {
                        let field = |name: &str| {
                            request
                                .headers()
                                .get(name)
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("")
                                .to_owned()
                        };
                        noted.lock().unwrap().push([
                            field("connection"),
                            field("upgrade"),
                            field("x-forwarded-for"),
                        ]);
                        if request.uri().path() != "/ws" {
                            let response = Response::builder()
                                .status(StatusCode::BAD_REQUEST)
                                .body(Full::new(Bytes::from("no websocket here")))
                                .unwrap();
                            return Ok::<_, Infallible>(response);
                        }
                        let on_upgrade = hyper::upgrade::on(&mut request);
                        tokio::spawn(async move {
                            let mut io = TokioIo::new(on_upgrade.await.unwrap());
                            let mut buf = [0; 1024];
                            loop {
                                match io.read(&mut buf).await {
                                    Ok(0) | Err(_) => break,
                                    Ok(n) => io.write_all(&buf[..n]).await.unwrap(),
                                }
                            }
                            let _ = io.shutdown().await;
                        });
                        let response = Response::builder()
                            .status(StatusCode::SWITCHING_PROTOCOLS)
                            .header("connection", "upgrade")
                            .header("upgrade", "websocket")
                            .header("sec-websocket-accept", "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
                            .body(Full::new(Bytes::new()))
                            .unwrap();
                        Ok(response)
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(tcp), service)
                    .with_upgrades()
                    .await;
            });
        }
    });
    (addr, seen)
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

/// An edge with tunnel `app` and its site `app.test` (cache off), an agent
/// enrolled into `dir/hypha`.
async fn edge_with_tunnel(dir: &TempDir) -> (mycel::Edge, Store, Uuid) {
    let config: mycel::Config = toml::from_str(&format!(
        r#"
        pop = "test"
        state_dir = "{}"
        tunnel_listen = "127.0.0.1:0"
        http_listen = "127.0.0.1:0"
        https_listen = "127.0.0.1:0"
        "#,
        dir.0.join("edge").display()
    ))
    .unwrap();
    let store = config.open_store().await.unwrap();
    let cas = store.init_cas().await.unwrap();
    config
        .state()
        .write_server(&cas.edge, &["edge.test".into()])
        .unwrap();
    let (tunnel, enrollment) = store.create_tunnel(DEFAULT_OWNER, "app").await.unwrap();
    add_site(&store, "tunnel:app").await;
    let edge = mycel::Edge::start(&config, store.clone()).await.unwrap();
    let edge_ca = std::fs::read_to_string(config.state().edge_ca_path()).unwrap();
    hypha::credentials::enroll(
        &edge.tunnel_addr.unwrap().to_string(),
        "edge.test",
        &edge_ca,
        &enrollment.token,
        &dir.0.join("hypha"),
    )
    .await
    .unwrap();
    (edge, store, tunnel.id)
}

/// Site `app` (`app.test`) with `origin`, cache off.
async fn add_site(store: &Store, origin: &str) {
    let spec = serde_json::json!({
        "name": "app",
        "hostnames": ["app.test"],
        "origin": origin,
        "cache": false,
    });
    store
        .create_site(DEFAULT_OWNER, serde_json::from_value(spec).unwrap())
        .await
        .unwrap();
}

/// An edge with tunnel `app` and a hypha with every request to `service`.
async fn setup(dir: &TempDir, service: SocketAddr) -> (mycel::Edge, Uuid, hypha::Agent) {
    let (edge, _store, tunnel) = edge_with_tunnel(dir).await;
    let agent = start_agent(&dir.0.join("hypha"), &edge, service);
    wait_for("the agent", || edge.sessions(tunnel) == 1).await;
    (edge, tunnel, agent)
}

/// A hypha with the credentials in `creds`, one connection to `edge`:
/// `/status` answers 418 itself, the rest goes to `service`.
fn start_agent(creds: &Path, edge: &mycel::Edge, service: SocketAddr) -> hypha::Agent {
    let hypha: hypha::Config = toml::from_str(&format!(
        r#"
        credentials_dir = "{}"
        connections = 1

        [[edge]]
        address = "{}"
        server_name = "edge.test"

        [[ingress]]
        path = "/status"
        service = "http_status:418"

        [[ingress]]
        service = "http://{service}"
        "#,
        creds.display(),
        edge.tunnel_addr.unwrap(),
    ))
    .unwrap();
    hypha::Agent::start(&hypha).unwrap()
}

/// A stream of the tunnel's session for an upgrade, as the edge opens it.
async fn upgrade_stream(
    edge: &mycel::Edge,
    tunnel: Uuid,
    path: &str,
) -> (FrameWriter, FrameReader) {
    let registry = edge.registry();
    let mut want = Want::new("app.test", path);
    want.upgrade = true;
    let (session, _guard) = registry
        .pick_for(tunnel, &want)
        .expect("a session with room for an upgrade");
    let (mut writer, reader) = session.conn.open().await.unwrap();
    let head = UpgradeHead {
        request: RequestHead {
            method: "GET".into(),
            scheme: "https".into(),
            authority: "app.test".into(),
            path: path.into(),
            headers: vec![
                (
                    "sec-websocket-key".into(),
                    b"dGhlIHNhbXBsZSBub25jZQ==".to_vec(),
                ),
                ("sec-websocket-version".into(), b"13".to_vec()),
            ],
            client_ip: Some("192.0.2.7".parse().unwrap()),
        },
        upgrade: "websocket".into(),
    };
    writer.send(Frame::UpgradeHead(head)).await.unwrap();
    (writer, reader)
}

#[tokio::test(flavor = "multi_thread")]
async fn websockets_through_the_tunnel() {
    let dir = TempDir::new();
    let (service, seen) = service().await;
    let (edge, tunnel, agent) = setup(&dir, service).await;

    let (writer, mut reader) = upgrade_stream(&edge, tunnel, "/ws").await;
    let Some(Ok(Frame::ResponseHead(head))) = reader.next().await else {
        panic!("no response head");
    };
    assert_eq!(head.status, 101);
    let field = |name: &str| {
        head.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| String::from_utf8_lossy(v).into_owned())
    };
    assert_eq!(
        field("sec-websocket-accept").as_deref(),
        Some("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
    );
    assert_eq!(field("upgrade"), None, "hop-by-hop, the edge adds it back");
    let [connection, upgrade_field, forwarded] = seen.lock().unwrap()[0].clone();
    assert_eq!(connection.to_ascii_lowercase(), "upgrade");
    assert_eq!(upgrade_field, "websocket");
    assert_eq!(forwarded, "192.0.2.7");

    // Bytes both ways, then each side's end.
    let mut io = upgrade::into_io(writer, reader).await.unwrap();
    for message in [&b"hello"[..], &[0, 1, 2, 255], &[7; 70_000]] {
        io.write_all(message).await.unwrap();
        let mut back = vec![0; message.len()];
        io.read_exact(&mut back).await.unwrap();
        assert_eq!(back, message);
    }
    io.shutdown().await.unwrap();
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), io.read_to_end(&mut rest))
        .await
        .expect("the service closes its side too")
        .unwrap();
    assert!(rest.is_empty());

    agent.shutdown().await;
    edge.shutdown().await;
}

/// A service that does not switch: its answer comes back as a response.
#[tokio::test(flavor = "multi_thread")]
async fn an_upgrade_the_service_refuses() {
    let dir = TempDir::new();
    let (service, _) = service().await;
    let (edge, tunnel, agent) = setup(&dir, service).await;

    let (_writer, mut reader) = upgrade_stream(&edge, tunnel, "/plain").await;
    let Some(Ok(Frame::ResponseHead(head))) = reader.next().await else {
        panic!("no response head");
    };
    assert_eq!(head.status, 400);
    let mut body = Vec::new();
    loop {
        match reader.next().await {
            Some(Ok(Frame::Data(data))) => body.extend_from_slice(&data),
            Some(Ok(Frame::End)) => break,
            other => panic!("expected the body, got {other:?}"),
        }
    }
    assert_eq!(body, b"no websocket here");

    agent.shutdown().await;
    edge.shutdown().await;
}

/// A visitor's WebSocket through the tunnel: the 101 with the service's
/// fields, bytes both ways, a close from the visitor and one from the
/// service; answers without a switch stay plain; the upgraded bytes count
/// as the tunnel's.
#[tokio::test(flavor = "multi_thread")]
async fn visitors_websockets_through_the_tunnel() {
    let dir = TempDir::new();
    let (origin, seen) = echo_origin().await;
    let (edge, store, tunnel) = edge_with_tunnel(&dir).await;
    let agent = start_agent(&dir.0.join("hypha"), &edge, origin);
    wait_for("the agent", || edge.sessions(tunnel) == 1).await;
    let http = edge.http_addr;

    let (mut tcp, head) = ws::upgrade(http, "GET", "app.test", "/chat?room=1").await;
    assert_eq!(head.status, 101, "{head:?}");
    assert_eq!(head.get("upgrade"), Some("websocket"));
    assert_eq!(head.get("sec-websocket-accept"), Some("test"));
    assert_eq!(head.get("x-seen-for"), Some("127.0.0.1"));
    assert_eq!(head.get("x-mycel-pop"), Some("test"));
    echo(&mut tcp, b"hello").await;
    let big: Vec<u8> = (0..300_000).map(|i| (i % 251) as u8).collect();
    echo(&mut tcp, &big).await;
    eventually("the service's side open", || {
        seen.open.load(Ordering::SeqCst) == 1
    })
    .await;
    // The visitor closes; the end travels to the service, which closes.
    tcp.shutdown().await.unwrap();
    assert!(closes_within(&mut tcp, Duration::from_secs(5)).await);
    eventually("the service's side closed", || {
        seen.open.load(Ordering::SeqCst) == 0
    })
    .await;

    // The service closes.
    let (mut tcp, head) = ws::upgrade(http, "GET", "app.test", "/chat").await;
    assert_eq!(head.status, 101);
    echo(&mut tcp, b"ping").await;
    tcp.write_all(CLOSE).await.unwrap();
    assert!(closes_within(&mut tcp, Duration::from_secs(5)).await);
    drop(tcp);

    // Answers without a switch: the service's, and an ingress status.
    let (mut tcp, head) = ws::upgrade(http, "GET", "app.test", "/refuse").await;
    assert_eq!(head.status, 200);
    assert!(read_body(&mut tcp, &head).await.starts_with("plain GET"));
    let (_, head) = ws::upgrade(http, "GET", "app.test", "/status").await;
    assert_eq!(head.status, 418);

    // Upgraded bytes count as the tunnel's: out to the agent, in from it.
    tokio::time::sleep(Duration::from_millis(200)).await;
    edge.flush_stats().await;
    let stats = store
        .tunnel_stats(
            DEFAULT_OWNER,
            &Key::Name("app".into()),
            &StatsQuery::default(),
            mycel::store::now() + 60,
        )
        .await
        .unwrap();
    let totals = &stats.totals;
    assert_eq!(totals.requests, 4, "{totals:?}");
    assert!(totals.bytes_out >= 300_000 + 5 + 4, "{totals:?}");
    assert!(totals.bytes_in >= 300_000 + 5 + 4, "{totals:?}");

    agent.shutdown().await;
    edge.shutdown().await;
}

const API_NAME: &str = "api.edge.test";
const REMOTE_NAME: &str = "remote.edge.test";

/// A UDP port on loopback that is free right now.
fn free_udp_addr() -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.local_addr().unwrap()
}

/// Two edges relaying for each other (as in `relay.rs`): the API node's
/// (pop `pop-3`) and a remote one (pop `remote`), tunnel `app` with site
/// `app.test`, its agent's credentials enrolled at the API node's edge.
struct Pair {
    server: ApiServer,
    api: mycel::Edge,
    remote: mycel::Edge,
    tunnel: Uuid,
    creds: PathBuf,
}

impl Pair {
    async fn start(dir: &Path) -> Self {
        let api_dir = dir.join("api");
        std::fs::create_dir_all(&api_dir).unwrap();
        let api_relay = free_udp_addr();
        let remote_relay = free_udp_addr();

        let mut config: mycel::Config = toml::from_str(&format!(
            r#"
            pop = "pop-3"
            state_dir = "{}"
            tunnel_listen = "127.0.0.1:0"
            http_listen = "127.0.0.1:0"
            https_listen = "127.0.0.1:0"

            [relay]
            "#,
            api_dir.display()
        ))
        .unwrap();
        let relay = config.relay.as_mut().unwrap();
        relay.listen = Some(api_relay);
        relay.peer_addrs.insert("remote".into(), remote_relay);
        let store = config.open_store().await.unwrap();
        let cas = store.init_cas().await.unwrap();
        config
            .state()
            .write_server(&cas.edge, &[API_NAME.into()])
            .unwrap();
        let api_ca = Ca::generate("test API CA").unwrap();
        let (cert, key) = api_ca.issue_server(&["localhost".into()]).unwrap();
        std::fs::write(api_dir.join("api.pem"), cert).unwrap();
        std::fs::write(api_dir.join("api.key"), key).unwrap();
        let api_ca_path = api_dir.join("api-ca.pem");
        std::fs::write(&api_ca_path, api_ca.cert_pem()).unwrap();
        let api_config = ApiConfig {
            listen: Some("127.0.0.1:0".parse().unwrap()),
            socket: Some(api_dir.join("api.sock")),
            tls_cert: Some(api_dir.join("api.pem")),
            tls_key: Some(api_dir.join("api.key")),
        };
        let server = ApiServer::start(
            Api::new(store.clone()),
            &api_config,
            &api_dir.join("api.sock"),
        )
        .await
        .unwrap();
        let api_port = server.tcp_addr.unwrap().port();

        let (_, enrollment) = store.create_edge("remote").await.unwrap();
        let mut remote_config: mycel::Config = toml::from_str(&format!(
            r#"
            pop = "remote"
            role = "edge"
            state_dir = "{}"
            tunnel_listen = "127.0.0.1:0"
            http_listen = "127.0.0.1:0"
            https_listen = "127.0.0.1:0"

            [sync]
            api = "https://localhost:{api_port}"
            api_ca = "{}"

            [relay]
            "#,
            dir.join("remote").display(),
            api_ca_path.display()
        ))
        .unwrap();
        let relay = remote_config.relay.as_mut().unwrap();
        relay.listen = Some(remote_relay);
        relay.peer_addrs.insert("pop-3".into(), api_relay);
        mycel::remote::enroll(
            remote_config.sync.as_ref().unwrap(),
            &remote_config.state(),
            &enrollment.token,
            &[REMOTE_NAME.to_owned()],
        )
        .await
        .unwrap();

        let (tunnel, token) = store.create_tunnel(DEFAULT_OWNER, "app").await.unwrap();
        add_site(&store, "tunnel:app").await;
        let api = mycel::Edge::start(&config, store.clone()).await.unwrap();
        let remote = mycel::Edge::start_remote(&remote_config).await.unwrap();

        let creds = dir.join("hypha");
        let edge_ca = std::fs::read_to_string(config.state().edge_ca_path()).unwrap();
        hypha::credentials::enroll(
            &api.tunnel_addr.unwrap().to_string(),
            API_NAME,
            &edge_ca,
            &token.token,
            &creds,
        )
        .await
        .unwrap();
        Self {
            server,
            api,
            remote,
            tunnel: tunnel.id,
            creds,
        }
    }

    async fn shutdown(self) {
        self.api.shutdown().await;
        self.remote.shutdown().await;
        self.server.shutdown();
    }
}

/// The tunnel's only agent is on the remote edge: the API node's edge
/// relays plain requests to it, but answers a WebSocket handshake with
/// the 502 that says WebSockets need the agent on this edge.
#[tokio::test(flavor = "multi_thread")]
async fn websockets_are_not_relayed() {
    let dir = TempDir::new();
    let pair = Pair::start(&dir.0).await;
    let (origin, seen) = echo_origin().await;
    let agent: hypha::Config = toml::from_str(&format!(
        r#"
        credentials_dir = "{}"

        [[edge]]
        address = "{}"
        server_name = "{REMOTE_NAME}"

        [[ingress]]
        service = "http://{origin}"
        "#,
        pair.creds.display(),
        pair.remote.tunnel_addr.unwrap(),
    ))
    .unwrap();
    let agent = hypha::Agent::start(&agent).unwrap();
    wait_for("agent sessions on the remote edge", || {
        pair.remote.sessions(pair.tunnel) > 0
    })
    .await;
    let http = pair.api.http_addr;
    // The edges need a moment to connect and tell each other what they
    // hold.
    let mut relayed = false;
    for _ in 0..200 {
        let (_, head) = ws::upgrade(http, "POST", "app.test", "/hi").await;
        if head.status == 200 && head.get("x-mycel-via") == Some("remote") {
            relayed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(relayed, "plain requests never relayed");

    let (mut tcp, head) = ws::upgrade(http, "GET", "app.test", "/chat").await;
    assert_eq!(head.status, 502, "{head:?}");
    assert_eq!(head.get("x-mycel-via"), None);
    let page = read_body(&mut tcp, &head).await;
    assert!(
        page.starts_with("502 WebSockets need the agent on this edge"),
        "{page}"
    );
    assert_eq!(seen.open.load(Ordering::SeqCst), 0);

    // The edge with the agent takes it.
    let (mut tcp, head) = ws::upgrade(pair.remote.http_addr, "GET", "app.test", "/chat").await;
    assert_eq!(head.status, 101, "{head:?}");
    echo(&mut tcp, b"here").await;

    agent.shutdown().await;
    pair.shutdown().await;
}
