//! The API's listeners: the local socket (admin, peer checked) and optional
//! TCP (tokens; TLS unless on loopback, see `Config::check`). Over TLS,
//! remote edges authenticate with client certificates from the edge CA.

use std::{
    io,
    net::SocketAddr,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Arc,
};

use axum::{Router, extract::Request};
use hyper::body::Incoming;
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto,
    service::TowerToHyperService,
};
use mycel_tunnel::pki;
use rustls::{pki_types::CertificateDer, server::WebPkiClientVerifier};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::{TcpListener, UnixListener, UnixStream},
    task::JoinHandle,
};
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;
use tracing::{debug, info, warn};

use super::{Api, Caller};
use crate::config::ApiConfig;

#[derive(Debug, thiserror::Error)]
pub enum ServeError {
    #[error("API socket {path}: {source}")]
    Socket { path: PathBuf, source: io::Error },
    #[error("API socket {0} is in use: is another mycel running?")]
    InUse(PathBuf),
    #[error("API cannot listen on {addr}: {source}")]
    Listen { addr: SocketAddr, source: io::Error },
    #[error("API TLS: {0}")]
    Tls(String),
}

/// The running API listeners.
pub struct ApiServer {
    socket: PathBuf,
    /// The TCP addresses as bound, when `[api] listen` is set.
    pub tcp_addrs: Vec<SocketAddr>,
    /// The first of `tcp_addrs`.
    pub tcp_addr: Option<SocketAddr>,
    tasks: Vec<JoinHandle<()>>,
}

impl ApiServer {
    pub async fn start(api: Api, config: &ApiConfig, socket: &Path) -> Result<Self, ServeError> {
        // Edges' client certificates chain to the edge CA, when it exists.
        let edge_roots = match api.store.cas().await {
            Ok(Some(cas)) => vec![cas.edge.cert_der().clone()],
            Ok(None) => Vec::new(),
            Err(err) => return Err(ServeError::Tls(format!("cannot read the CAs: {err}"))),
        };
        let router = api.router();
        let unix = bind_socket(socket).await?;
        let mut tasks = vec![tokio::spawn(serve_unix(
            unix,
            socket.to_owned(),
            router.clone(),
        ))];
        let mut tcp_addrs = Vec::new();
        if let Some(listen) = &config.listen {
            let tls = match config.tls() {
                Some((cert, key)) => {
                    if edge_roots.is_empty() {
                        info!("no CAs yet: edges cannot sync until `mycel ca init` and a restart");
                    }
                    Some(tls_acceptor(cert, key, edge_roots)?)
                }
                None => None,
            };
            for &addr in listen.addrs() {
                let listener = TcpListener::bind(addr)
                    .await
                    .map_err(|source| ServeError::Listen { addr, source })?;
                tcp_addrs.push(
                    listener
                        .local_addr()
                        .map_err(|source| ServeError::Listen { addr, source })?,
                );
                tasks.push(tokio::spawn(serve_tcp(
                    listener,
                    tls.clone(),
                    router.clone(),
                )));
            }
        }
        Ok(Self {
            socket: socket.to_owned(),
            tcp_addr: tcp_addrs.first().copied(),
            tcp_addrs,
            tasks,
        })
    }

    pub fn socket(&self) -> &Path {
        &self.socket
    }

    /// Stops the listeners and removes the socket.
    pub fn shutdown(self) {
        for task in &self.tasks {
            task.abort();
        }
        let _ = std::fs::remove_file(&self.socket);
    }
}

/// Binds the socket, owner-only. A leftover file from a crash is removed;
/// one a running process answers on is not.
async fn bind_socket(path: &Path) -> Result<UnixListener, ServeError> {
    let err = |source| ServeError::Socket {
        path: path.to_owned(),
        source,
    };
    if path.exists() {
        if UnixStream::connect(path).await.is_ok() {
            return Err(ServeError::InUse(path.to_owned()));
        }
        std::fs::remove_file(path).map_err(err)?;
    }
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir).map_err(err)?;
    }
    let listener = UnixListener::bind(path).map_err(err)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(err)?;
    Ok(listener)
}

/// Accepts root and the socket's owner (the user mycel runs as).
async fn serve_unix(listener: UnixListener, path: PathBuf, router: Router) {
    let owner = std::fs::metadata(&path).map(|m| m.uid()).ok();
    loop {
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(err) => {
                debug!("API socket accept: {err}");
                continue;
            }
        };
        let uid = stream.peer_cred().ok().map(|c| c.uid());
        if !uid.is_some_and(|uid| uid == 0 || Some(uid) == owner) {
            warn!(?uid, "API socket: refused a connection from another user");
            continue;
        }
        tokio::spawn(serve_connection(stream, router.clone(), Caller::Local));
    }
}

async fn serve_tcp(listener: TcpListener, tls: Option<TlsAcceptor>, router: Router) {
    loop {
        let (stream, remote) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(err) => {
                debug!("API accept: {err}");
                continue;
            }
        };
        match tls.clone() {
            Some(tls) => {
                let router = router.clone();
                tokio::spawn(async move {
                    match tls.accept(stream).await {
                        Ok(stream) => {
                            let caller = stream
                                .get_ref()
                                .1
                                .peer_certificates()
                                .and_then(|chain| chain.first())
                                .and_then(edge_caller)
                                .unwrap_or(Caller::Remote(remote));
                            serve_connection(stream, router, caller).await;
                        }
                        Err(err) => debug!(%remote, "API TLS handshake: {err}"),
                    }
                });
            }
            None => {
                tokio::spawn(serve_connection(
                    stream,
                    router.clone(),
                    Caller::Remote(remote),
                ));
            }
        }
    }
}

/// Serves one connection; its requests carry `caller`.
async fn serve_connection<I>(io: I, router: Router, caller: Caller)
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let service = router.map_request(move |mut request: Request<Incoming>| {
        request.extensions_mut().insert(caller.clone());
        request
    });
    if let Err(err) = auto::Builder::new(TokioExecutor::new())
        .serve_connection(TokioIo::new(io), TowerToHyperService::new(service))
        .await
    {
        debug!("API connection: {err}");
    }
}

/// The edge a verified client certificate belongs to.
fn edge_caller(cert: &CertificateDer<'_>) -> Option<Caller> {
    Some(Caller::Edge {
        id: pki::edge_id(cert)?,
        cert_sha256: mycel_tunnel::token::fingerprint(cert),
    })
}

/// HTTPS with the API's certificate. With `edge_roots`, clients may present
/// a certificate (edges must, on `/v1/edge/*`); it has to chain to them.
fn tls_acceptor(
    cert: &Path,
    key: &Path,
    edge_roots: Vec<CertificateDer<'static>>,
) -> Result<TlsAcceptor, ServeError> {
    let read = |path: &Path| {
        std::fs::read_to_string(path)
            .map_err(|err| ServeError::Tls(format!("{}: {err}", path.display())))
    };
    let chain = mycel_tunnel::pki::certs_from_pem(&read(cert)?)
        .map_err(|err| ServeError::Tls(format!("{}: {err}", cert.display())))?;
    let key = mycel_tunnel::pki::key_from_pem(&read(key)?)
        .map_err(|err| ServeError::Tls(format!("{}: {err}", key.display())))?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|err| ServeError::Tls(err.to_string()))?;
    let builder = if edge_roots.is_empty() {
        builder.with_no_client_auth()
    } else {
        let mut roots = rustls::RootCertStore::empty();
        for root in edge_roots {
            roots
                .add(root)
                .map_err(|err| ServeError::Tls(format!("edge CA: {err}")))?;
        }
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
            .allow_unauthenticated()
            .build()
            .map_err(|err| ServeError::Tls(format!("edge CA: {err}")))?;
        builder.with_client_cert_verifier(verifier)
    };
    let mut config = builder
        .with_single_cert(chain, key)
        .map_err(|err| ServeError::Tls(err.to_string()))?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(config)))
}
