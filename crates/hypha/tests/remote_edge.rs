//! An API node and a remote edge (`role = "edge"`) in one process: edge
//! enrollment, config sync over mTLS, an agent enrolled through the edge
//! (with flags and with a tunnel token) and renewing its certificate through
//! it, the edge's listener for agents, session reports, serving through an
//! API outage (also after a restart, from the config on disk), catching up,
//! revocation, and the renewal of the edge's server certificate.

use std::{
    convert::Infallible,
    net::SocketAddr,
    path::{Path, PathBuf},
    time::Duration,
};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response, StatusCode, body::Incoming, service::service_fn};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::{TokioExecutor, TokioIo},
    server::conn::auto,
};
use mycel::{
    api::{Api, ApiServer, TunnelConnectors},
    config::ApiConfig,
    store::{DEFAULT_OWNER, Key, SiteSpec, Store, Tunnel},
};
use mycel_tunnel::{
    pki::{self, Ca},
    tls,
    token::TunnelToken,
};
use rustls::pki_types::CertificateDer;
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
                let service = service_fn(|request: Request<Incoming>| async move {
                    let body = format!("hello {}", request.uri().path());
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

type TestClient = Client<HttpConnector, Full<Bytes>>;

async fn get(client: &TestClient, edge: SocketAddr, host: &str) -> (StatusCode, String) {
    let request = Request::builder()
        .uri(format!("http://{edge}/"))
        .header("host", host)
        .body(Full::new(Bytes::new()))
        .unwrap();
    let response = client.request(request).await.unwrap();
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&body).into_owned())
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

async fn start_api(store: &Store, dir: &Path, listen: SocketAddr) -> ApiServer {
    let config = ApiConfig {
        listen: Some(listen.into()),
        socket: Some(dir.join("api.sock")),
        tls_cert: Some(dir.join("api.pem")),
        tls_key: Some(dir.join("api.key")),
    };
    ApiServer::start(Api::new(store.clone()), &config, &dir.join("api.sock"))
        .await
        .unwrap()
}

fn edge_config(dir: &Path, api_port: u16, api_ca: &Path) -> mycel::Config {
    toml::from_str(&format!(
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
        "#,
        dir.display(),
        api_ca.display()
    ))
    .unwrap()
}

/// The API node in `api_dir`: a store with CAs, HTTPS with a certificate
/// from a test CA. The store, the server and the test CA's file.
async fn api_node(api_dir: &Path) -> (Store, ApiServer, PathBuf) {
    std::fs::create_dir_all(api_dir).unwrap();
    let store = Store::open_sqlite(&api_dir.join("mycel.db")).await.unwrap();
    store.init_cas().await.unwrap();
    let api_ca = Ca::generate("test API CA").unwrap();
    let (cert, key) = api_ca.issue_server(&["localhost".into()]).unwrap();
    std::fs::write(api_dir.join("api.pem"), cert).unwrap();
    std::fs::write(api_dir.join("api.key"), key).unwrap();
    let api_ca_path = api_dir.join("api-ca.pem");
    std::fs::write(&api_ca_path, api_ca.cert_pem()).unwrap();
    let server = start_api(&store, api_dir, "127.0.0.1:0".parse().unwrap()).await;
    (store, server, api_ca_path)
}

#[tokio::test(flavor = "multi_thread")]
async fn remote_edge_syncs_relays_and_survives_api_outages() {
    let dir = TempDir(std::env::temp_dir().join(format!("mycel-remote-{}", Uuid::new_v4())));
    let api_dir = dir.0.join("api");
    let (store, server, api_ca_path) = api_node(&api_dir).await;
    let api_addr = server.tcp_addr.unwrap();

    let (_, enrollment) = store.create_edge("remote").await.unwrap();
    let config = edge_config(&dir.0.join("edge"), api_addr.port(), &api_ca_path);
    let sync = config.sync.clone().unwrap();
    let state = config.state();
    let names = vec!["edge.test".to_owned()];
    let enrolled = mycel::remote::enroll(&sync, &state, "mycel_edge_nope", &names).await;
    assert!(enrolled.is_err(), "unknown token");
    mycel::remote::enroll(&sync, &state, &enrollment.token, &names)
        .await
        .unwrap();
    let edge = mycel::Edge::start_remote(&config).await.unwrap();
    assert!(
        edge.tunnel_addr.is_some(),
        "tunnels on: CAs synced, server cert enrolled"
    );

    // A tunnel site and a plain one reach the edge.
    let origin = origin().await;
    let (tunnel, token) = store.create_tunnel(DEFAULT_OWNER, "app").await.unwrap();
    add_site(&store, "app", "app.test", "tunnel:app").await;
    add_site(&store, "plain", "plain.test", &format!("http://{origin}")).await;
    let client: TestClient = Client::builder(TokioExecutor::new()).build_http();
    eventually("the sites on the edge", || async {
        get(&client, edge.http_addr, "plain.test").await.0 == StatusCode::OK
    })
    .await;

    // An agent enrolls through the remote edge (relayed to the API).
    let creds = dir.0.join("hypha");
    let edge_ca = std::fs::read_to_string(state.edge_ca_path()).unwrap();
    let tunnel_addr = edge.tunnel_addr.unwrap();
    let id = hypha::credentials::enroll(
        &tunnel_addr.to_string(),
        "edge.test",
        &edge_ca,
        &token.token,
        &creds,
    )
    .await
    .unwrap();
    assert_eq!(id, tunnel.id);
    // Its certificate has 10 days left: it renews over the remote edge.
    let cert_path = creds.join(hypha::credentials::CERT_FILE);
    let key = std::fs::read_to_string(creds.join(hypha::credentials::KEY_FILE)).unwrap();
    let csr = pki::csr_for_key(&pki::key_from_pem(&key).unwrap(), "test").unwrap();
    let short = store
        .cas()
        .await
        .unwrap()
        .unwrap()
        .tunnel
        .issue_tunnel_client_for_days(&csr, tunnel.id, 10)
        .unwrap();
    std::fs::write(&cert_path, pki::cert_to_pem(&short)).unwrap();
    let agent: hypha::Config = toml::from_str(&format!(
        r#"
        credentials_dir = "{}"
        [[edge]]
        address = "{tunnel_addr}"
        server_name = "edge.test"
        [[ingress]]
        service = "http://{origin}"
        "#,
        creds.display()
    ))
    .unwrap();
    let agent = hypha::Agent::start(&agent).unwrap();
    eventually("agent sessions", || async { edge.sessions(tunnel.id) == 2 }).await;
    let mut renewed = 0;
    eventually("the renewed certificate", || {
        let pem = std::fs::read_to_string(&cert_path).unwrap();
        let cert = pki::certs_from_pem(&pem).unwrap().remove(0);
        renewed = pki::not_after(&cert).unwrap();
        let done = renewed != pki::not_after(&short).unwrap();
        async move { done }
    })
    .await;
    assert_eq!(
        get(&client, edge.http_addr, "app.test").await,
        (StatusCode::OK, "hello /".into())
    );

    // A tunnel token naming the remote edge: it presents the edge CA
    // (synced from the API) for the agent to pin.
    let enrollment = store
        .create_enrollment(DEFAULT_OWNER, &Key::Name("app".into()))
        .await
        .unwrap();
    let cas = store.cas().await.unwrap().unwrap();
    let token = TunnelToken::new(
        &tunnel_addr.to_string(),
        cas.edge.cert_der(),
        &enrollment.token,
    );
    let id = hypha::credentials::enroll_with_token(&token.to_string(), &dir.0.join("hypha2"))
        .await
        .unwrap();
    assert_eq!(id, tunnel.id);

    // The edge tells the API where agents reach it.
    eventually("the edge's listener", || async {
        let listeners = store.edge_listeners().await.unwrap();
        listeners.len() == 1
            && listeners[0].pop == "remote"
            && listeners[0].address == tunnel_addr.to_string()
            && listeners[0].server_name == "edge.test"
    })
    .await;

    // The edge reports its sessions; the API shows them.
    let socket = mycel::client::Client::Socket(api_dir.join("api.sock"));
    eventually("session report", || async {
        let shown: Tunnel = socket
            .call(
                http::Method::GET,
                "/v1/owners/default/tunnels/app",
                None::<&()>,
            )
            .await
            .unwrap();
        shown.connections == Some(2)
    })
    .await;
    // In detail: one agent, two connections to this edge, both on the
    // renewed certificate (in a report after the renewal).
    let connectors = || async {
        socket
            .call::<TunnelConnectors>(
                http::Method::GET,
                "/v1/owners/default/tunnels/app/connectors",
                None::<&()>,
            )
            .await
            .unwrap()
    };
    eventually("the renewed certificate in the report", || async {
        let shown = connectors().await;
        shown.connectors.len() == 1
            && shown.connectors[0].sessions.len() == 2
            && shown.connectors[0]
                .sessions
                .iter()
                .all(|s| s.cert_not_after == Some(renewed))
    })
    .await;
    let shown = connectors().await;
    let connector = &shown.connectors[0];
    assert_eq!(connector.sessions.len(), 2, "{shown:?}");
    assert_eq!(
        connector.agent.as_ref().unwrap().version,
        env!("CARGO_PKG_VERSION")
    );
    let edge_id = store
        .get_edge(&Key::Name("remote".into()))
        .await
        .unwrap()
        .id;
    for session in &connector.sessions {
        assert_eq!(session.pop, "remote");
        assert_eq!(session.edge_id, Some(edge_id));
    }
    assert_eq!(
        (shown.edges.known, shown.edges.reporting),
        (1, 1),
        "{:?}",
        shown.edges
    );
    let shown: Tunnel = socket
        .call(
            http::Method::GET,
            "/v1/owners/default/tunnels/app",
            None::<&()>,
        )
        .await
        .unwrap();
    assert_eq!(shown.connectors, Some(1));

    // Deleting a site reaches the edge.
    store
        .delete_site(DEFAULT_OWNER, &Key::Name("plain".into()))
        .await
        .unwrap();
    eventually("the site gone on the edge", || async {
        get(&client, edge.http_addr, "plain.test").await.0 == StatusCode::MISDIRECTED_REQUEST
    })
    .await;
    add_site(&store, "plain", "plain.test", &format!("http://{origin}")).await;
    eventually("the site back", || async {
        get(&client, edge.http_addr, "plain.test").await.0 == StatusCode::OK
    })
    .await;
    agent.shutdown().await;

    // API down: the edge serves on, and after a restart from its disk copy.
    server.shutdown();
    edge.shutdown().await;
    let edge = mycel::Edge::start_remote(&config).await.unwrap();
    assert_eq!(
        get(&client, edge.http_addr, "plain.test").await.0,
        StatusCode::OK
    );

    // A change while the API is down arrives once it is back.
    add_site(&store, "late", "late.test", &format!("http://{origin}")).await;
    let server = start_api(&store, &api_dir, api_addr).await;
    eventually("catching up after the outage", || async {
        get(&client, edge.http_addr, "late.test").await.0 == StatusCode::OK
    })
    .await;

    // Deleting the edge revokes its certificate; it keeps serving what it has.
    store
        .delete_edge(&Key::Name("remote".into()))
        .await
        .unwrap();
    assert!(
        store.edge_listeners().await.unwrap().is_empty(),
        "a deleted edge is not listed"
    );
    let api = mycel::remote::RemoteApi::new(&sync, state).unwrap();
    let err = api.me().await.unwrap_err();
    assert!(err.is_refused(), "{err}");
    assert_eq!(
        get(&client, edge.http_addr, "late.test").await.0,
        StatusCode::OK
    );

    edge.shutdown().await;
    server.shutdown();
}

/// The server certificate chain the edge's tunnel listener presents to a
/// new connection; `None` when the handshake fails (an expired one).
async fn presented_chain(
    edge: SocketAddr,
    edge_ca: &CertificateDer<'static>,
) -> Option<Vec<CertificateDer<'static>>> {
    let client = tls::quic_client(vec![edge_ca.clone()], None, mycel_tunnel::ALPN_ENROLL).unwrap();
    let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let conn = endpoint
        .connect_with(client, edge, "edge.test")
        .unwrap()
        .await
        .ok()?;
    let chain = conn
        .peer_identity()
        .unwrap()
        .downcast::<Vec<CertificateDer<'static>>>()
        .unwrap();
    conn.close(0u32.into(), b"done");
    Some(*chain)
}

/// A remote edge whose server certificate has expired renews it through the
/// API when it starts (the API takes the edge by its client certificate):
/// on its key, for the names it enrolled with, in `edge.pem`, and presented
/// to new connections with the edge CA after it, so an agent with a tunnel
/// token still finds the CA there.
#[tokio::test(flavor = "multi_thread")]
async fn remote_edge_renews_its_server_certificate_through_the_api() {
    let dir = TempDir(std::env::temp_dir().join(format!("mycel-remote-{}", Uuid::new_v4())));
    let (store, server, api_ca_path) = api_node(&dir.0.join("api")).await;
    let (_, enrollment) = store.create_edge("remote").await.unwrap();
    let config = edge_config(
        &dir.0.join("edge"),
        server.tcp_addr.unwrap().port(),
        &api_ca_path,
    );
    let state = config.state();
    let names = vec!["edge.test".to_owned(), "remote.edge.test".to_owned()];
    mycel::remote::enroll(
        config.sync.as_ref().unwrap(),
        &state,
        &enrollment.token,
        &names,
    )
    .await
    .unwrap();

    // Expired a day ago, on the enrolled key, for one of the names only:
    // the renewal takes the names from the API.
    let key_path = dir.0.join("edge").join("edge.key");
    let key_pem = std::fs::read_to_string(&key_path).unwrap();
    let (_, key) = state.server_identity().unwrap();
    let cas = store.cas().await.unwrap().unwrap();
    let csr = pki::csr_for_key(&key, "test").unwrap();
    let short = cas
        .edge
        .issue_server_for_csr_days(&csr, &names[..1], -1)
        .unwrap();
    state.replace_server_cert(&short).unwrap();
    let short = pki::certs_from_pem(&short).unwrap().remove(0);

    let edge = mycel::Edge::start_remote(&config).await.unwrap();
    let tunnel_addr = edge.tunnel_addr.unwrap();
    let mut renewed = short.clone();
    eventually("the renewed server certificate in edge.pem", || {
        renewed = state.server_chain().unwrap().remove(0);
        let done = renewed != short;
        async move { done }
    })
    .await;
    assert_eq!(std::fs::read_to_string(&key_path).unwrap(), key_pem);
    assert!(pki::same_key(&short, &renewed));
    assert_eq!(pki::dns_names(&renewed), names);
    let left = pki::not_after(&renewed).unwrap() - mycel::store::now();
    assert!(left > 700 * 86_400, "{left} s left");
    let known = store.get_edge(&Key::Name("remote".into())).await.unwrap();
    assert_eq!(known.server_cert_not_after, pki::not_after(&renewed));

    let edge_ca = cas.edge.cert_der().clone();
    let mut chain = Vec::new();
    for _ in 0..200 {
        chain = presented_chain(tunnel_addr, &edge_ca)
            .await
            .unwrap_or_default();
        if chain.first() == Some(&renewed) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(chain, vec![renewed, edge_ca]);

    // An agent with a tunnel token enrolls (it pins the CA in the chain)
    // and serves through the edge.
    let origin = origin().await;
    let (tunnel, token) = store.create_tunnel(DEFAULT_OWNER, "app").await.unwrap();
    add_site(&store, "app", "app.test", "tunnel:app").await;
    let token = TunnelToken::new(&tunnel_addr.to_string(), cas.edge.cert_der(), &token.token);
    let creds = dir.0.join("hypha");
    let id = hypha::credentials::enroll_with_token(&token.to_string(), &creds)
        .await
        .unwrap();
    assert_eq!(id, tunnel.id);
    let agent: hypha::Config = toml::from_str(&format!(
        r#"
        credentials_dir = "{}"
        [[edge]]
        address = "{tunnel_addr}"
        server_name = "remote.edge.test"
        [[ingress]]
        service = "http://{origin}"
        "#,
        creds.display()
    ))
    .unwrap();
    let agent = hypha::Agent::start(&agent).unwrap();
    eventually("agent sessions", || async { edge.sessions(tunnel.id) == 2 }).await;
    let client: TestClient = Client::builder(TokioExecutor::new()).build_http();
    eventually("the tunnel site on the edge", || async {
        get(&client, edge.http_addr, "app.test").await == (StatusCode::OK, "hello /".into())
    })
    .await;

    agent.shutdown().await;
    edge.shutdown().await;
    server.shutdown();
}
