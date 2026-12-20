//! Visitor -> edge -> tunnel -> hypha -> a local `https://` service, with
//! the service's certificate passing (`ca`, `server_name`) or failing the
//! check (526) or not speaking TLS at all (525).

use std::{
    convert::Infallible,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response, StatusCode, body::Incoming, service::service_fn};
use hyper_util::{
    client::legacy::Client,
    rt::{TokioExecutor, TokioIo},
};
use hypha::credentials;
use mycel_tunnel::pki;
use tokio::{io::AsyncWriteExt, net::TcpListener};
use uuid::Uuid;

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("hypha-e2e-https-{}", Uuid::new_v4()));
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

/// An HTTPS service whose certificate (for `localhost`) comes from a fresh
/// CA, written to `ca_file`. It answers with the `Host` it got.
async fn tls_service(ca_file: &Path) -> SocketAddr {
    let ca = pki::Ca::generate("hypha e2e ca").unwrap();
    let (cert, key) = ca.issue_server(&["localhost".to_owned()]).unwrap();
    std::fs::write(ca_file, ca.cert_pem()).unwrap();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        pki::certs_from_pem(&cert).unwrap(),
        pki::key_from_pem(&key).unwrap(),
    )
    .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let service = service_fn(|request: Request<Incoming>| async move {
                    let host = request
                        .headers()
                        .get("host")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_owned();
                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(format!(
                        "secure {host}"
                    )))))
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tls), service)
                    .await;
            });
        }
    });
    addr
}

/// A service that answers plain text to anything, TLS or not.
async fn plain_service() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let _ = tcp
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nhi")
                .await;
        }
    });
    addr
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

/// An edge with site `app` (app.test) on tunnel `app`, and hypha with the
/// given `[[ingress]]` rules connected to it. Returns what the visitor
/// sees for `GET /`.
async fn visit(rules: &str) -> (StatusCode, String) {
    let dir = TempDir::new();
    let state_dir = dir.join("edge");
    let config: mycel::Config = toml::from_str(&format!(
        r#"
        pop = "test"
        state_dir = "{}"
        tunnel_listen = "127.0.0.1:0"
        http_listen = "127.0.0.1:0"
        https_listen = "127.0.0.1:0"
        "#,
        state_dir.display()
    ))
    .unwrap();
    let store = config.open_store().await.unwrap();
    let cas = store.init_cas().await.unwrap();
    config
        .state()
        .write_server(&cas.edge, &["edge.test".into()])
        .unwrap();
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
    let edge = mycel::Edge::start(&config, store).await.unwrap();
    let edge_ca = std::fs::read_to_string(config.state().edge_ca_path()).unwrap();
    let creds = dir.join("hypha");
    credentials::enroll(
        &edge.tunnel_addr.unwrap().to_string(),
        "edge.test",
        &edge_ca,
        &enrollment.token,
        &creds,
    )
    .await
    .unwrap();
    let hypha_config: hypha::Config = toml::from_str(&format!(
        r#"
        credentials_dir = "{}"

        [[edge]]
        address = "{}"
        server_name = "edge.test"

        {rules}
        "#,
        creds.display(),
        edge.tunnel_addr.unwrap()
    ))
    .unwrap();
    let agent = hypha::Agent::start(&hypha_config).unwrap();
    wait_for("an agent session", || edge.sessions(tunnel.id) > 0).await;

    let client: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new()).build_http();
    let request = Request::builder()
        .uri(format!("http://{}/", edge.http_addr))
        .header("host", "app.test")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let response = client.request(request).await.unwrap();
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();

    agent.shutdown().await;
    edge.shutdown().await;
    (status, String::from_utf8_lossy(&body).into_owned())
}

#[tokio::test(flavor = "multi_thread")]
async fn trusted_service_answers_with_the_visitors_host() {
    let ca_file = std::env::temp_dir().join(format!("hypha-e2e-ca-{}.pem", Uuid::new_v4()));
    let service = tls_service(&ca_file).await;
    let (status, body) = visit(&format!(
        r#"
        [[ingress]]
        service = "https://{service}"
        ca = "{}"
        server_name = "localhost"
        "#,
        ca_file.display()
    ))
    .await;
    let _ = std::fs::remove_file(&ca_file);
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body, "secure app.test");
}

#[tokio::test(flavor = "multi_thread")]
async fn untrusted_certificate_gives_526() {
    let ca_file = std::env::temp_dir().join(format!("hypha-e2e-ca-{}.pem", Uuid::new_v4()));
    let service = tls_service(&ca_file).await;

    // The public roots do not know the test CA.
    let (status, body) = visit(&format!(
        r#"
        [[ingress]]
        service = "https://{service}"
        server_name = "localhost"
        "#
    ))
    .await;
    assert_eq!(status.as_u16(), 526, "{body}");
    assert!(body.contains("526"), "{body}");

    // The CA is trusted, the name is not.
    let (status, body) = visit(&format!(
        r#"
        [[ingress]]
        service = "https://{service}"
        ca = "{}"
        server_name = "other.test"
        "#,
        ca_file.display()
    ))
    .await;
    let _ = std::fs::remove_file(&ca_file);
    assert_eq!(status.as_u16(), 526, "{body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn non_tls_service_gives_525() {
    let service = plain_service().await;
    let (status, body) = visit(&format!(
        r#"
        [[ingress]]
        service = "https://{service}"
        verify = "none"
        "#
    ))
    .await;
    assert_eq!(status.as_u16(), 525, "{body}");
}
