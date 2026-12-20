//! Two edges in one process relaying for each other, each with a `[relay]`
//! listener on loopback in place of the mesh address. A visitor on either
//! edge is served through the edge that holds the agent; without an agent
//! anywhere both answer 502 and do not bounce the request between them. The
//! relay listener's mutual TLS takes only edge certificates, and only from
//! the address of a known peer.

use std::{
    convert::Infallible,
    net::{SocketAddr, UdpSocket},
    path::{Path, PathBuf},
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
use mycel::{
    api::{Api, ApiServer, StatsQuery},
    config::ApiConfig,
    relay::RelayCount,
    store::{DEFAULT_OWNER, Key, SiteSpec, Store, Tunnel},
};
use mycel_tunnel::{
    ALPN_RELAY, RELAY_FEATURE, RELAY_VERSION,
    conn::Connection,
    frame::{Frame, RelayHello, RelayRefuseCode, RelayRequest, RequestHead},
    pki::{self, Ca},
    tls,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::net::TcpListener;
use uuid::Uuid;

const API_NAME: &str = "api.edge.test";
const REMOTE_NAME: &str = "remote.edge.test";

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A local origin: `/echo` returns the request body, anything else a
/// greeting.
async fn origin() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let service = service_fn(|request: Request<Incoming>| async move {
                    let path = request.uri().path().to_owned();
                    let body = match path.as_str() {
                        "/echo" => request.into_body().collect().await.unwrap().to_bytes(),
                        _ => Bytes::from(format!("hello {path}")),
                    };
                    Ok::<_, Infallible>(Response::new(Full::new(body)))
                });
                let _ = auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tcp), service)
                    .await;
            });
        }
    });
    addr
}

type TestClient = Client<HttpConnector, Full<Bytes>>;

struct Answer {
    status: StatusCode,
    headers: hyper::HeaderMap,
    body: Bytes,
}

impl Answer {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }
}

async fn call(
    client: &TestClient,
    edge: SocketAddr,
    method: &str,
    path: &str,
    body: Bytes,
) -> Answer {
    let request = Request::builder()
        .method(method)
        .uri(format!("http://{edge}{path}"))
        .header("host", "app.test")
        .body(Full::new(body))
        .unwrap();
    let response = client.request(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    Answer {
        status,
        headers,
        body,
    }
}

/// Polls `check` for up to 20 s.
async fn eventually<F, Fut>(what: &str, mut check: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    for _ in 0..400 {
        if check().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {what}");
}

/// A UDP port on loopback that is free right now.
fn free_udp_addr() -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.local_addr().unwrap()
}

async fn add_site(store: &Store, name: &str, host: &str, origin: &str) {
    store
        .create_site(
            DEFAULT_OWNER,
            SiteSpec {
                name: name.into(),
                hostnames: vec![host.into()],
                origin: Some(origin.parse().unwrap()),
                origin_tls: Default::default(),
                owner_hints: None,
                // No cache: every request must reach an agent.
                cache: false,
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

/// The API node's own edge: pop `pop-3`, relay listener on `listen`, peer
/// `remote` at `peer`.
fn api_node_config(dir: &Path, listen: SocketAddr, peer: SocketAddr) -> mycel::Config {
    let mut config: mycel::Config = toml::from_str(&format!(
        r#"
        pop = "pop-3"
        state_dir = "{}"
        tunnel_listen = "127.0.0.1:0"
        http_listen = "127.0.0.1:0"
        https_listen = "127.0.0.1:0"

        [relay]
        "#,
        dir.display()
    ))
    .unwrap();
    let relay = config.relay.as_mut().unwrap();
    relay.listen = Some(listen);
    relay.peer_addrs.insert("remote".into(), peer);
    config
}

/// The remote edge: pop `remote`, relay listener on `listen`, peer `pop-3`
/// at `peer`.
fn remote_config(
    dir: &Path,
    api_port: u16,
    api_ca: &Path,
    listen: SocketAddr,
    peer: SocketAddr,
) -> mycel::Config {
    let mut config: mycel::Config = toml::from_str(&format!(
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
        dir.display(),
        api_ca.display()
    ))
    .unwrap();
    let relay = config.relay.as_mut().unwrap();
    relay.listen = Some(listen);
    relay.peer_addrs.insert("pop-3".into(), peer);
    config
}

/// An agent for tunnel `app`, pinned to one edge.
fn agent_config(creds: &Path, edge: SocketAddr, name: &str, origin: SocketAddr) -> hypha::Config {
    toml::from_str(&format!(
        r#"
        credentials_dir = "{}"

        [[edge]]
        address = "{edge}"
        server_name = "{name}"

        [[ingress]]
        service = "http://{origin}"
        "#,
        creds.display()
    ))
    .unwrap()
}

/// Everything both tests start with: the API node with its edge, a remote
/// edge, tunnel `app` with site `app.test`, and credentials for its agent.
struct Pair {
    store: Store,
    server: ApiServer,
    /// The API node's edge.
    api: mycel::Edge,
    /// The remote edge.
    remote: mycel::Edge,
    api_relay: SocketAddr,
    remote_relay: SocketAddr,
    tunnel: Tunnel,
    origin: SocketAddr,
    creds: PathBuf,
    client: TestClient,
}

impl Pair {
    async fn start(dir: &Path) -> Self {
        let api_dir = dir.join("api");
        std::fs::create_dir_all(&api_dir).unwrap();
        // Each edge names the other's relay address, so both are picked
        // before either starts.
        let api_relay = free_udp_addr();
        let remote_relay = free_udp_addr();

        // The API node: store with CAs and its own edge's server
        // certificate; the API with a certificate from a test CA.
        let config = api_node_config(&api_dir, api_relay, remote_relay);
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

        // The remote edge enrolls, with its own server certificate.
        let (_, enrollment) = store.create_edge("remote").await.unwrap();
        let remote_config = remote_config(
            &dir.join("remote"),
            api_port,
            &api_ca_path,
            remote_relay,
            api_relay,
        );
        mycel::remote::enroll(
            remote_config.sync.as_ref().unwrap(),
            &remote_config.state(),
            &enrollment.token,
            &[REMOTE_NAME.to_owned()],
        )
        .await
        .unwrap();

        // Tunnel and site go in before the edges start.
        let origin = origin().await;
        let (tunnel, token) = store.create_tunnel(DEFAULT_OWNER, "app").await.unwrap();
        add_site(&store, "app", "app.test", "tunnel:app").await;

        let api = mycel::Edge::start(&config, store.clone()).await.unwrap();
        let remote = mycel::Edge::start_remote(&remote_config).await.unwrap();
        assert_eq!(api.relay_addr(), Some(api_relay));
        assert_eq!(remote.relay_addr(), Some(remote_relay));

        // The agent enrolls once, at the API node's edge; the remote edge's
        // server certificate comes from the same edge CA.
        let creds = dir.join("hypha");
        let edge_ca = std::fs::read_to_string(config.state().edge_ca_path()).unwrap();
        let id = hypha::credentials::enroll(
            &api.tunnel_addr.unwrap().to_string(),
            API_NAME,
            &edge_ca,
            &token.token,
            &creds,
        )
        .await
        .unwrap();
        assert_eq!(id, tunnel.id);

        let client: TestClient = Client::builder(TokioExecutor::new()).build_http();
        // The remote edge has the site and the API node's edge knows it.
        eventually("the site on the remote edge", || async {
            call(&client, remote.http_addr, "GET", "/", Bytes::new())
                .await
                .status
                == StatusCode::BAD_GATEWAY
        })
        .await;
        Self {
            store,
            server,
            api,
            remote,
            api_relay,
            remote_relay,
            tunnel,
            origin,
            creds,
            client,
        }
    }

    fn agent(&self, edge: SocketAddr, name: &str) -> hypha::Agent {
        hypha::Agent::start(&agent_config(&self.creds, edge, name, self.origin)).unwrap()
    }

    /// An agent pinned to the remote edge, once both its sessions are up.
    async fn agent_on_remote(&self) -> hypha::Agent {
        let agent = self.agent(self.remote.tunnel_addr.unwrap(), REMOTE_NAME);
        eventually("agent sessions on the remote edge", || async {
            self.remote.sessions(self.tunnel.id) == 2
        })
        .await;
        agent
    }

    /// An agent pinned to the API node's edge, once both its sessions are up.
    async fn agent_on_api(&self) -> hypha::Agent {
        let agent = self.agent(self.api.tunnel_addr.unwrap(), API_NAME);
        eventually("agent sessions on the API node's edge", || async {
            self.api.sessions(self.tunnel.id) == 2
        })
        .await;
        agent
    }

    /// The relay stats in the API, after both edges delivered theirs.
    async fn relay_stats(&self) -> mycel::store::RelayStats {
        self.api.flush_stats().await;
        self.remote.flush_stats().await;
        self.store
            .relay_stats(&StatsQuery::default(), mycel::store::now() + 60)
            .await
            .unwrap()
    }

    async fn shutdown(self) {
        self.api.shutdown().await;
        self.remote.shutdown().await;
        self.server.shutdown();
    }
}

fn count(edge: &mycel::Edge, peer: &str) -> Option<RelayCount> {
    edge.relay_counts().into_iter().find(|c| c.peer == peer)
}

#[tokio::test(flavor = "multi_thread")]
async fn visitors_are_served_through_the_edge_with_the_agent() {
    let dir = TempDir(std::env::temp_dir().join(format!("mycel-relay-{}", Uuid::new_v4())));
    let pair = Pair::start(&dir.0).await;
    let client = &pair.client;
    let (api_http, remote_http) = (pair.api.http_addr, pair.remote.http_addr);

    // The agent is on the remote edge only; a visitor at the API node's
    // edge is served through it. The edges need a moment to connect and
    // tell each other what they hold.
    let agent = pair.agent_on_remote().await;
    eventually("a relayed answer", || async {
        let answer = call(client, api_http, "GET", "/hi", Bytes::new()).await;
        answer.status == StatusCode::OK && answer.header("x-mycel-via") == Some("remote")
    })
    .await;
    let answer = call(client, api_http, "GET", "/hi", Bytes::new()).await;
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(answer.body, "hello /hi");
    assert_eq!(answer.header("x-mycel-via"), Some("remote"));
    assert_eq!(answer.header("x-mycel-pop"), Some("pop-3"));

    // A body of a few hundred KB arrives intact.
    let body: Bytes = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    let answer = call(client, api_http, "POST", "/echo", body.clone()).await;
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(answer.header("x-mycel-via"), Some("remote"));
    assert_eq!(answer.body, body);

    eventually("the relay counters", || async {
        let sent = count(&pair.api, "remote");
        let served = count(&pair.remote, "pop-3");
        sent.is_some_and(|c| c.sent >= 2 && c.bytes_to > 0 && c.bytes_from > 0)
            && served.is_some_and(|c| c.served >= 2)
    })
    .await;

    // The counts reach the API with the stats (the remote edge's over the
    // network).
    let stats = pair.relay_stats().await;
    let pair_of = |pop: &str, peer: &str| {
        stats
            .pairs
            .iter()
            .find(|p| p.pop == pop && p.peer == peer)
            .unwrap_or_else(|| panic!("no pair {pop} -> {peer} in {stats:?}"))
            .clone()
    };
    let (sent, served) = (pair_of("pop-3", "remote"), pair_of("remote", "pop-3"));
    assert!(
        sent.totals.sent >= 2 && sent.totals.bytes_to > 0,
        "{sent:?}"
    );
    assert!(served.totals.served >= 2, "{served:?}");
    // The peers as each edge sees them, too: both connected, only the
    // remote edge holds the tunnel. Each edge dials the other itself; the
    // remote edge's first dial may come before the API node's edge knows
    // it, then it tries again a moment later.
    eventually("both relay peers connected in the stats", || async {
        let stats = pair.relay_stats().await;
        [("pop-3", "remote", 1), ("remote", "pop-3", 0)]
            .iter()
            .all(|(pop, peer, holders)| {
                stats.pairs.iter().any(|p| {
                    p.pop == *pop
                        && p.peer == *peer
                        && p.state
                            .as_ref()
                            .is_some_and(|s| s.connected && !s.backed_off && s.holders == *holders)
                })
            })
    })
    .await;

    // The edge that holds the agent serves it itself: no relay.
    let answer = call(client, remote_http, "GET", "/local", Bytes::new()).await;
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(answer.body, "hello /local");
    assert_eq!(answer.header("x-mycel-via"), None);
    assert_eq!(answer.header("x-mycel-pop"), Some("remote"));

    // The other way round: the agent on the API node's edge, the visitor on
    // the remote one.
    agent.shutdown().await;
    let agent = pair.agent_on_api().await;
    eventually("a relayed answer the other way", || async {
        let answer = call(client, remote_http, "GET", "/back", Bytes::new()).await;
        answer.status == StatusCode::OK && answer.header("x-mycel-via") == Some("pop-3")
    })
    .await;
    let answer = call(client, remote_http, "GET", "/back", Bytes::new()).await;
    assert_eq!(answer.body, "hello /back");
    assert_eq!(answer.header("x-mycel-pop"), Some("remote"));
    let body: Bytes = (0..300_000u32).map(|i| (i % 249) as u8).collect();
    let answer = call(client, remote_http, "POST", "/echo", body.clone()).await;
    assert_eq!(answer.header("x-mycel-via"), Some("pop-3"));
    assert_eq!(answer.body, body);
    eventually("the relay counters the other way", || async {
        let sent = count(&pair.remote, "pop-3");
        let served = count(&pair.api, "remote");
        sent.is_some_and(|c| c.sent >= 2) && served.is_some_and(|c| c.served >= 2)
    })
    .await;

    // Again the holder itself: local, no `x-mycel-via`.
    let answer = call(client, api_http, "GET", "/local", Bytes::new()).await;
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(answer.header("x-mycel-via"), None);

    // No agent anywhere: both edges say 502 once the holder sets are empty.
    // Neither edge sends the request on to the other and back.
    agent.shutdown().await;
    eventually("no agent sessions", || async {
        pair.api.sessions(pair.tunnel.id) == 0 && pair.remote.sessions(pair.tunnel.id) == 0
    })
    .await;
    for edge in [api_http, remote_http] {
        eventually("502 without an agent", || async {
            let answer = call(client, edge, "GET", "/none", Bytes::new()).await;
            answer.status == StatusCode::BAD_GATEWAY && answer.header("x-mycel-via").is_none()
        })
        .await;
    }

    pair.shutdown().await;
}

/// Connects a raw QUIC client to a relay listener from `from`. `None` if
/// the handshake fails. The endpoint is returned to keep the socket open.
async fn relay_connect(
    from: SocketAddr,
    to: SocketAddr,
    name: &str,
    edge_ca: &CertificateDer<'static>,
    identity: (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>),
) -> Option<(quinn::Endpoint, Connection)> {
    let mut endpoint = quinn::Endpoint::client(from).ok()?;
    endpoint.set_default_client_config(tls::relay_client(vec![edge_ca.clone()], identity).unwrap());
    let connecting = endpoint.connect(to, name).ok()?;
    let conn = tokio::time::timeout(Duration::from_secs(5), connecting)
        .await
        .ok()?
        .ok()?;
    let conn = Connection::from(conn);
    assert_eq!(conn.alpn().as_deref(), Some(ALPN_RELAY));
    Some((endpoint, conn))
}

/// Opens a stream, sends `frames` and returns the first frame that comes
/// back. `None`: the stream or the connection ended, or nothing came.
async fn ask(conn: &Connection, frames: Vec<Frame>) -> Option<Frame> {
    let exchange = async {
        let (mut writer, mut reader) = conn.open().await.ok()?;
        for frame in frames {
            writer.send(frame).await.ok()?;
        }
        reader.next().await?.ok()
    };
    tokio::time::timeout(Duration::from_secs(5), exchange)
        .await
        .ok()
        .flatten()
}

fn hello() -> Frame {
    Frame::RelayHello(RelayHello {
        version: RELAY_VERSION,
        pop: "remote".into(),
        features: vec![RELAY_FEATURE.into()],
    })
}

/// A relayed `GET /raw` for `tunnel_id`: the `Relay` frame and its head.
fn relay_frames(tunnel_id: Uuid) -> Vec<Frame> {
    vec![
        Frame::Relay(RelayRequest {
            tunnel_id,
            request_id: "raw-client".into(),
            response_timeout_ms: 30_000,
        }),
        Frame::RequestHead(RequestHead {
            method: "GET".into(),
            scheme: "http".into(),
            authority: "app.test".into(),
            path: "/raw".into(),
            headers: Vec::new(),
            client_ip: None,
        }),
    ]
}

/// A client certificate for `ca`, as an edge's relay connections use it.
fn relay_identity(ca: &Ca) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
    let (key, csr) = pki::new_key("relay test").unwrap();
    let chain = pki::certs_from_pem(&ca.issue_local_relay_client(&csr).unwrap()).unwrap();
    (chain, pki::key_from_pem(&key).unwrap())
}

#[tokio::test(flavor = "multi_thread")]
async fn the_relay_listener_takes_edge_certificates_from_known_peers_only() {
    let dir = TempDir(std::env::temp_dir().join(format!("mycel-relay-{}", Uuid::new_v4())));
    let pair = Pair::start(&dir.0).await;
    let edge_ca = pair.store.cas().await.unwrap().unwrap().edge;
    let target = pair.api_relay;
    let any: SocketAddr = "127.0.0.1:0".parse().unwrap();

    // The agent's own certificate (tunnel CA) does not get through the
    // handshake or gets no answer.
    let agent = hypha::credentials::Credentials::load(&pair.creds).unwrap();
    if let Some((_endpoint, conn)) = relay_connect(
        any,
        target,
        API_NAME,
        edge_ca.cert_der(),
        (agent.chain, agent.key),
    )
    .await
    {
        assert!(ask(&conn, vec![hello()]).await.is_none(), "agent cert");
    }

    // Neither does a certificate from another edge CA.
    let other = Ca::generate("another edge CA").unwrap();
    if let Some((_endpoint, conn)) = relay_connect(
        any,
        target,
        API_NAME,
        edge_ca.cert_der(),
        relay_identity(&other),
    )
    .await
    {
        assert!(ask(&conn, vec![hello()]).await.is_none(), "foreign CA");
    }

    // With the agent on the API node's edge, a certificate from the real
    // edge CA, sent from an address that is not a known peer's, gets no
    // request accepted.
    let agent = pair.agent_on_api().await;
    if let Some((_endpoint, conn)) = relay_connect(
        any,
        target,
        API_NAME,
        edge_ca.cert_der(),
        relay_identity(&edge_ca),
    )
    .await
    {
        let answer = ask(&conn, relay_frames(pair.tunnel.id)).await;
        assert!(
            !matches!(answer, Some(Frame::RelayAccepted)),
            "unknown source: {answer:?}"
        );
    }

    // From the remote edge's own address (once that edge is gone and the
    // port is free), the same certificate is a peer: it gets the holder
    // set and its request taken, as the agent is on this edge.
    pair.remote.shutdown().await;
    let mut raw = None;
    for _ in 0..100 {
        raw = relay_connect(
            pair.remote_relay,
            target,
            API_NAME,
            edge_ca.cert_der(),
            relay_identity(&edge_ca),
        )
        .await;
        if raw.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let (_endpoint, conn) = raw.expect("a connection from the remote edge's address");
    let answer = ask(&conn, vec![hello()]).await;
    assert!(
        matches!(answer, Some(Frame::Holders(_))),
        "known peer: {answer:?}"
    );
    let answer = ask(&conn, relay_frames(pair.tunnel.id)).await;
    assert!(
        matches!(answer, Some(Frame::RelayAccepted)),
        "known peer, agent here: {answer:?}"
    );

    // Without the agent on this edge the answer is a refusal: a relayed
    // request is looked up in this edge's own sessions only, never sent on.
    agent.shutdown().await;
    eventually("no agent sessions", || async {
        pair.api.sessions(pair.tunnel.id) == 0
    })
    .await;
    eventually("a refusal without a session", || async {
        match ask(&conn, relay_frames(pair.tunnel.id)).await {
            Some(Frame::RelayRefused(refused)) => refused.code == RelayRefuseCode::NoSession,
            _ => false,
        }
    })
    .await;

    // The remote edge is deleted: its open connection (control stream
    // included) is dropped at once, without waiting for its next stream.
    pair.store
        .delete_edge(&Key::Name("remote".into()))
        .await
        .unwrap();
    let closed = tokio::time::timeout(Duration::from_secs(10), conn.closed()).await;
    assert!(closed.is_ok(), "the deleted peer's connection stays open");

    pair.api.shutdown().await;
    pair.server.shutdown();
}
