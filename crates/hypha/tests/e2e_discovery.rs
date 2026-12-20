//! The tunnel token and edge discovery: hypha enrolls with one string,
//! learns the edges from the edge it reaches and keeps connections to all
//! of them. Two edges on one store, all in one process.

use std::{
    convert::Infallible,
    net::SocketAddr,
    path::{Path, PathBuf},
    time::Duration,
};

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use http_body_util::{BodyExt, Empty, Full};
use hyper::{Request, Response, StatusCode, body::Incoming, service::service_fn};
use hyper_util::{
    client::legacy::Client,
    rt::{TokioExecutor, TokioIo},
    server::conn::auto,
};
use hypha::{
    credentials::{self, CredentialsError},
    discovery::KnownEdges,
};
use mycel::{
    Edge,
    api::{Api, EnrollmentInfo, TunnelConnectors},
    store::{DEFAULT_OWNER, SiteSpec, Store, Tunnel},
};
use mycel_tunnel::{
    ALPN_TUNNEL, PROTOCOL_VERSION,
    conn::Connection,
    frame::{AgentInfo, EdgeInfo, Frame, Hello, RejectCode},
    pki, tls,
    token::TunnelToken,
};
use tokio::net::TcpListener;
use uuid::Uuid;

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("hypha-discovery-{}", Uuid::new_v4()));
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

/// An origin that answers `hello <path>`.
async fn origin() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let service = service_fn(|request: Request<Incoming>| async move {
                    let body = Bytes::from(format!("hello {}", request.uri().path()));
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

async fn wait_for(what: &str, secs: u64, mut condition: impl FnMut() -> bool) {
    for _ in 0..secs * 20 {
        if condition() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {what}");
}

fn edge_config(state_dir: &Path, pop: &str, tunnel_listen: SocketAddr) -> mycel::Config {
    edge_config_with(state_dir, pop, tunnel_listen, "")
}

/// The edge's mycel.toml with `extra` at the end (checked like a file).
fn edge_config_with(
    state_dir: &Path,
    pop: &str,
    tunnel_listen: SocketAddr,
    extra: &str,
) -> mycel::Config {
    let config: mycel::Config = toml::from_str(&format!(
        r#"
        pop = "{pop}"
        state_dir = "{}"
        tunnel_listen = "{tunnel_listen}"
        http_listen = "127.0.0.1:0"
        https_listen = "127.0.0.1:0"
        {extra}
        "#,
        state_dir.display()
    ))
    .unwrap();
    config.check().unwrap();
    config
}

/// A store with CAs, tunnel `app` and site app.test on it.
async fn store(dir: &Path) -> (Store, Tunnel) {
    let store = Store::open_sqlite(&dir.join("mycel.db")).await.unwrap();
    store.init_cas().await.unwrap();
    let (tunnel, _) = store.create_tunnel(DEFAULT_OWNER, "app").await.unwrap();
    store
        .create_site(
            DEFAULT_OWNER,
            SiteSpec {
                name: "app".into(),
                hostnames: vec!["app.test".into()],
                origin: Some("tunnel:app".parse().unwrap()),
                origin_tls: Default::default(),
                owner_hints: None,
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
    (store, tunnel)
}

/// An edge of the store with PoP `pop` and server name `<pop>.edge.test`.
async fn start_edge(store: &Store, dir: &Path, pop: &str, tunnel_listen: SocketAddr) -> Edge {
    start_edge_with(store, &edge_config(&dir.join(pop), pop, tunnel_listen)).await
}

async fn start_edge_with(store: &Store, config: &mycel::Config) -> Edge {
    let pop = &config.pop;
    let state = config.state();
    if !state.has_server_identity() {
        let cas = store.cas().await.unwrap().unwrap();
        state
            .write_server(&cas.edge, &[format!("{pop}.edge.test")])
            .unwrap();
    }
    // The UDP port of an edge that just stopped may take a moment.
    for _ in 0..50 {
        match Edge::start(config, store.clone()).await {
            Ok(edge) => return edge,
            Err(mycel::edge::EdgeError::Listen { .. }) => {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(err) => panic!("{err}"),
        }
    }
    panic!("cannot start edge {pop}");
}

/// A new enrollment as the API hands it out, with the endpoint `endpoint`.
async fn enrollment(store: &Store, endpoint: impl std::fmt::Display) -> EnrollmentInfo {
    let router = Api::new(store.clone())
        .with_public_endpoint(Some(endpoint.to_string()))
        .router();
    mycel::client::Client::InProcess(router)
        .call(
            http::Method::POST,
            "/v1/owners/default/tunnels/app/enrollments",
            None::<&()>,
        )
        .await
        .unwrap()
}

/// hypha.toml without `[[edge]]`.
fn discovering(credentials_dir: &Path, origin: SocketAddr) -> hypha::Config {
    toml::from_str(&format!(
        r#"
        credentials_dir = "{}"

        [[ingress]]
        service = "http://{origin}"
        "#,
        credentials_dir.display()
    ))
    .unwrap()
}

type TestClient = Client<hyper_util::client::legacy::connect::HttpConnector, Empty<Bytes>>;

async fn get(client: &TestClient, edge: SocketAddr, host: &str) -> (StatusCode, String) {
    let request = Request::builder()
        .uri(format!("http://{edge}/"))
        .header("host", host)
        .body(Empty::new())
        .unwrap();
    let response = client.request(request).await.unwrap();
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&body).into_owned())
}

fn known(dir: &Path) -> Vec<String> {
    KnownEdges::load(dir)
        .edges
        .into_iter()
        .map(|e| format!("{} {}", e.pop, e.server_name))
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn one_token_then_every_edge() {
    let dir = TempDir::new();
    let (store, tunnel) = store(&dir.0).await;
    let any = "127.0.0.1:0".parse().unwrap();
    let a = start_edge(&store, &dir.0, "a", any).await;
    let b = start_edge(&store, &dir.0, "b", any).await;
    let a_tunnel = a.tunnel_addr.unwrap();
    let b_tunnel = b.tunnel_addr.unwrap();
    // Each edge put its listener in the store (the default advertise
    // address is the bound one, as it is not a wildcard).
    let listeners = store.edge_listeners().await.unwrap();
    assert_eq!(listeners.len(), 2, "{listeners:?}");
    assert!(listeners.iter().any(|l| l.address == b_tunnel.to_string()));

    let info = enrollment(&store, a_tunnel).await;
    let token = info.tunnel_token.clone().unwrap();
    let creds = dir.join("hypha");

    // A token with another CA: the TLS handshake fails before the secret
    // is sent, so the right token still works afterwards.
    let mut wrong: TunnelToken = token.parse().unwrap();
    wrong.ca = "00".repeat(32);
    let err = credentials::enroll_with_token(&wrong.to_string(), &creds)
        .await
        .unwrap_err();
    assert!(matches!(err, CredentialsError::Connect(_)), "{err}");
    assert!(!creds.join(credentials::CERT_FILE).exists());

    let id = credentials::enroll_with_token(&token, &creds)
        .await
        .unwrap();
    assert_eq!(id, tunnel.id);
    let edge_ca = std::fs::read_to_string(creds.join(credentials::EDGE_CA_FILE)).unwrap();
    assert_eq!(Some(edge_ca), info.edge_ca_pem, "the CA came from the edge");
    let endpoint = std::fs::read_to_string(creds.join(credentials::ENDPOINT_FILE)).unwrap();
    assert_eq!(endpoint.trim(), a_tunnel.to_string());
    let err = credentials::enroll_with_token(&token, &dir.join("again"))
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
        "single use: {err}"
    );

    // Only the token's endpoint (edge a) is known; hypha finds b.
    let origin = origin().await;
    let agent = hypha::Agent::start(&discovering(&creds, origin)).unwrap();
    wait_for("two connections on each edge", 10, || {
        a.sessions(tunnel.id) == 2 && b.sessions(tunnel.id) == 2
    })
    .await;
    assert_eq!(known(&creds), ["a a.edge.test", "b b.edge.test"]);

    // An API with edge a's registry shows the agent's details, and edge b,
    // which sends it no reports, as missing.
    let api = Api::new(store.clone()).with_registry(a.registry()).router();
    let shown: TunnelConnectors = mycel::client::Client::InProcess(api)
        .call(
            http::Method::GET,
            "/v1/owners/default/tunnels/app/connectors",
            None::<&()>,
        )
        .await
        .unwrap();
    assert_eq!(shown.connectors.len(), 1, "{shown:?}");
    let connector = &shown.connectors[0];
    let details = connector.agent.as_ref().unwrap();
    assert_eq!(details.version, env!("CARGO_PKG_VERSION"));
    assert_eq!(details.os, std::env::consts::OS);
    assert_eq!(details.arch, std::env::consts::ARCH);
    if cfg!(target_os = "linux") {
        assert!(!details.hostname.is_empty());
    }
    let mut indexes: Vec<_> = connector.sessions.iter().map(|s| s.conn_index).collect();
    indexes.sort();
    assert_eq!(indexes, [0, 1]);
    for session in &connector.sessions {
        assert_eq!((session.pop.as_str(), session.edge_id), ("a", None));
        assert!(session.remote_addr.ip().is_loopback());
    }
    assert_eq!(shown.edges.known, 2);
    assert_eq!(shown.edges.missing, ["b"]);

    let client: TestClient = Client::builder(TokioExecutor::new()).build_http();
    for edge in [&a, &b] {
        assert_eq!(
            get(&client, edge.http_addr, "app.test").await,
            (StatusCode::OK, "hello /".into())
        );
    }

    // Edge b stops: a keeps serving; once b is back on its address, the
    // agent connects to it again.
    b.shutdown().await;
    assert_eq!(a.sessions(tunnel.id), 2);
    assert_eq!(
        get(&client, a.http_addr, "app.test").await,
        (StatusCode::OK, "hello /".into())
    );
    let b = start_edge(&store, &dir.0, "b", b_tunnel).await;
    wait_for("hypha back on edge b", 30, || b.sessions(tunnel.id) == 2).await;
    assert_eq!(
        get(&client, b.http_addr, "app.test").await,
        (StatusCode::OK, "hello /".into())
    );
    assert_eq!(a.sessions(tunnel.id), 2);

    // A restart starts from the edges it knows.
    agent.shutdown().await;
    wait_for("sessions gone", 10, || {
        a.sessions(tunnel.id) == 0 && b.sessions(tunnel.id) == 0
    })
    .await;
    let agent = hypha::Agent::start(&discovering(&creds, origin)).unwrap();
    wait_for("connections after a restart", 10, || {
        a.sessions(tunnel.id) == 2 && b.sessions(tunnel.id) == 2
    })
    .await;

    agent.shutdown().await;
    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn stale_edge_list_falls_back_to_the_endpoint() {
    let dir = TempDir::new();
    let (store, tunnel) = store(&dir.0).await;
    let a = start_edge(&store, &dir.0, "a", "127.0.0.1:0".parse().unwrap()).await;
    let a_tunnel = a.tunnel_addr.unwrap();
    let token = enrollment(&store, a_tunnel).await.tunnel_token.unwrap();
    let creds = dir.join("hypha");
    credentials::enroll_with_token(&token, &creds)
        .await
        .unwrap();

    // The saved list names an edge that no longer exists (here: a server
    // name the edge's certificate does not have).
    KnownEdges {
        updated_at: 1,
        edges: vec![EdgeInfo {
            pop: "old".into(),
            address: a_tunnel.to_string(),
            server_name: "old.edge.test".into(),
        }],
    }
    .save(&creds)
    .unwrap();
    let agent = hypha::Agent::start(&discovering(&creds, origin().await)).unwrap();
    wait_for("the list from the endpoint", 10, || {
        known(&creds) == ["a a.edge.test"]
    })
    .await;
    // The endpoint's connections end once the listed edge has its own.
    wait_for("two connections on a", 10, || a.sessions(tunnel.id) == 2).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(a.sessions(tunnel.id), 2);

    agent.shutdown().await;
    a.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn configured_edges_stay_as_they_are() {
    let dir = TempDir::new();
    let (store, tunnel) = store(&dir.0).await;
    let any = "127.0.0.1:0".parse().unwrap();
    let a = start_edge(&store, &dir.0, "a", any).await;
    let b = start_edge(&store, &dir.0, "b", any).await;
    let info = enrollment(&store, a.tunnel_addr.unwrap()).await;
    let creds = dir.join("hypha");
    // Enrolled by hand, without a tunnel token.
    let edge_ca = info.edge_ca_pem.unwrap();
    credentials::enroll(
        &a.tunnel_addr.unwrap().to_string(),
        "a.edge.test",
        &edge_ca,
        &info.enrollment.token,
        &creds,
    )
    .await
    .unwrap();

    // hypha.toml with `[[edge]]`: only edge a, though b exists.
    let config: hypha::Config = toml::from_str(&format!(
        r#"
        credentials_dir = "{}"
        [[edge]]
        address = "{}"
        server_name = "a.edge.test"
        [[ingress]]
        service = "http://{}"
        "#,
        creds.display(),
        a.tunnel_addr.unwrap(),
        origin().await,
    ))
    .unwrap();
    let agent = hypha::Agent::start(&config).unwrap();
    wait_for("two connections on a", 10, || a.sessions(tunnel.id) == 2).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(b.sessions(tunnel.id), 0, "no discovery with [[edge]]");
    assert!(!creds.join(hypha::discovery::EDGES_FILE).exists());

    agent.shutdown().await;
    a.shutdown().await;
    b.shutdown().await;
}

/// An agent sends its details right after `Hello` and gets the edge list
/// right after `Welcome`; anything else there is refused.
#[tokio::test(flavor = "multi_thread")]
async fn agents_send_details_and_get_the_edge_list() {
    let dir = TempDir::new();
    let (store, tunnel) = store(&dir.0).await;
    let a = start_edge(&store, &dir.0, "a", "127.0.0.1:0".parse().unwrap()).await;
    let a_tunnel = a.tunnel_addr.unwrap();
    let token = enrollment(&store, a_tunnel).await.tunnel_token.unwrap();
    let creds = dir.join("hypha");
    credentials::enroll_with_token(&token, &creds)
        .await
        .unwrap();
    let credentials = credentials::Credentials::load(&creds).unwrap();

    let connect = || {
        let credentials = &credentials;
        async move {
            // The edge CA as root, name checked; the CA the edge adds to its
            // chain changes nothing.
            let client = tls::quic_client(
                credentials.edge_ca.clone(),
                Some((credentials.chain.clone(), credentials.key.clone_key())),
                ALPN_TUNNEL,
            )
            .unwrap();
            let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
            let conn = endpoint
                .connect_with(client, a_tunnel, "a.edge.test")
                .unwrap()
                .await
                .unwrap();
            (endpoint, Connection::from(conn))
        }
    };
    let hello = |version| {
        Frame::Hello(Hello {
            version,
            connector_id: Uuid::new_v4(),
            conn_index: 0,
            agent: "test".into(),
        })
    };

    let agent = AgentInfo {
        version: "9.9.9".into(),
        hostname: "web-1".into(),
        os: "linux".into(),
        arch: "aarch64".into(),
    };
    let (_endpoint, conn) = connect().await;
    assert_eq!(conn.alpn().as_deref(), Some(ALPN_TUNNEL));
    let (mut writer, mut reader) = conn.open().await.unwrap();
    writer.send(hello(PROTOCOL_VERSION)).await.unwrap();
    writer.send(Frame::Agent(agent.clone())).await.unwrap();
    assert!(matches!(reader.next().await, Some(Ok(Frame::Welcome(_)))));
    match reader.next().await {
        Some(Ok(Frame::Edges(list))) => {
            assert_eq!(list.edges.len(), 1);
            assert_eq!(list.edges[0].pop, "a");
            assert_eq!(list.edges[0].address, a_tunnel.to_string());
            assert_eq!(list.edges[0].server_name, "a.edge.test");
        }
        other => panic!("expected the edge list, got {other:?}"),
    }
    let sessions = a.registry().sessions();
    assert_eq!(sessions.len(), 1);
    let kept = &sessions[0].agent;
    assert_eq!(
        (&kept.version, &kept.hostname, &kept.os, &kept.arch),
        (&agent.version, &agent.hostname, &agent.os, &agent.arch)
    );
    assert_eq!(sessions[0].pop, "a");
    assert!(sessions[0].remote_addr.ip().is_loopback());
    conn.close("done");

    // Without its details.
    let (_endpoint, conn) = connect().await;
    let (mut writer, mut reader) = conn.open().await.unwrap();
    writer.send(hello(PROTOCOL_VERSION)).await.unwrap();
    writer.send(hello(PROTOCOL_VERSION)).await.unwrap();
    match reader.next().await {
        Some(Ok(Frame::Reject(reject))) => assert_eq!(reject.code, RejectCode::Protocol),
        other => panic!("expected a reject, got {other:?}"),
    }
    conn.close("done");
    // ... or with nothing after Hello: closed once the edge gave up (10 s).
    let (_endpoint, conn) = connect().await;
    let (mut writer, mut reader) = conn.open().await.unwrap();
    writer.send(hello(PROTOCOL_VERSION)).await.unwrap();
    let next = tokio::time::timeout(Duration::from_secs(15), reader.next()).await;
    assert!(
        matches!(next, Ok(None | Some(Err(_)))),
        "expected the end, got {next:?}"
    );
    assert_eq!(a.sessions(tunnel.id), 0);

    // A Hello of another version.
    let (_endpoint, conn) = connect().await;
    let (mut writer, mut reader) = conn.open().await.unwrap();
    writer.send(hello(PROTOCOL_VERSION + 1)).await.unwrap();
    match reader.next().await {
        Some(Ok(Frame::Reject(reject))) => assert_eq!(reject.code, RejectCode::Version),
        other => panic!("expected a reject, got {other:?}"),
    }
    assert_eq!(a.sessions(tunnel.id), 0);

    let edge_ca =
        pki::certs_from_pem(&std::fs::read_to_string(creds.join("edge-ca.pem")).unwrap()).unwrap();
    assert_eq!(edge_ca, credentials.edge_ca);
    a.shutdown().await;
}

/// An edge reached by a name with an address of each family (in DNS: A and
/// AAAA) that listens on only one of them, as an agent on an IPv6-only or
/// IPv4-only host sees it. Here the name is `localhost` and the edge listens
/// on its second address: enrollment, the endpoint and the listed edge all
/// fall through to the address that answers. The edge list carries the
/// name, not an address.
#[tokio::test(flavor = "multi_thread")]
async fn a_name_falls_through_to_the_address_that_answers() {
    let mut resolved: Vec<SocketAddr> = tokio::net::lookup_host("localhost:1")
        .await
        .unwrap()
        .collect();
    resolved.dedup_by_key(|addr| addr.ip());
    let [first, second] = resolved[..] else {
        eprintln!("skipped: localhost resolves to {resolved:?}, not to two addresses");
        return;
    };
    // A UDP port free on both addresses: nothing answers on the first.
    let port = loop {
        let socket = std::net::UdpSocket::bind((second.ip(), 0)).unwrap();
        let port = socket.local_addr().unwrap().port();
        if std::net::UdpSocket::bind((first.ip(), port)).is_ok() {
            break port;
        }
    };
    let name = format!("localhost:{port}");

    let dir = TempDir::new();
    let (store, tunnel) = store(&dir.0).await;
    let config = edge_config_with(
        &dir.join("a"),
        "a",
        SocketAddr::new(second.ip(), port),
        &format!("[tunnel]\nadvertise = \"{name}\""),
    );
    let a = start_edge_with(&store, &config).await;
    let listeners = store.edge_listeners().await.unwrap();
    assert_eq!(listeners.len(), 1, "{listeners:?}");
    assert_eq!(listeners[0].address, name);

    let token = enrollment(&store, &name).await.tunnel_token.unwrap();
    assert_eq!(token.parse::<TunnelToken>().unwrap().endpoint, name);
    let creds = dir.join("hypha");
    credentials::enroll_with_token(&token, &creds)
        .await
        .unwrap();

    let origin = origin().await;
    let agent = hypha::Agent::start(&discovering(&creds, origin)).unwrap();
    wait_for("the edge list", 20, || known(&creds) == ["a a.edge.test"]).await;
    let listed = KnownEdges::load(&creds).edges;
    assert_eq!(listed[0].address, name, "the name, not an address");
    wait_for("two connections", 20, || a.sessions(tunnel.id) == 2).await;
    let client: TestClient = Client::builder(TokioExecutor::new()).build_http();
    assert_eq!(
        get(&client, a.http_addr, "app.test").await,
        (StatusCode::OK, "hello /".into())
    );
    agent.shutdown().await;
    wait_for("sessions gone", 10, || a.sessions(tunnel.id) == 0).await;

    // Without the endpoint only the listed edge is dialed, by its name.
    std::fs::remove_file(creds.join(credentials::ENDPOINT_FILE)).unwrap();
    let agent = hypha::Agent::start(&discovering(&creds, origin)).unwrap();
    wait_for("two connections to the listed edge", 20, || {
        a.sessions(tunnel.id) == 2
    })
    .await;
    assert_eq!(
        get(&client, a.http_addr, "app.test").await,
        (StatusCode::OK, "hello /".into())
    );

    agent.shutdown().await;
    a.shutdown().await;
}
