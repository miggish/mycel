//! The CLI's way to the API: a remote URL with a token, the local socket of
//! the running daemon, or (no daemon) the API run in-process on the store.

use std::{path::PathBuf, sync::Arc};

use axum::Router;
use bytes::Bytes;
use http::{Method, Request, StatusCode, Uri, header};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use mycel_api::types::addresses::bare_host;
use serde::{Serialize, de::DeserializeOwned};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::{TcpStream, UnixStream},
};
use tower::ServiceExt;

use crate::api::{Caller, ErrorBody};

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// The API answered with an error.
    #[error("{message} ({status})")]
    Api {
        status: StatusCode,
        code: String,
        message: String,
    },
    #[error("{0}")]
    Transport(String),
    /// A bad argument, found before any request.
    #[error("{0}")]
    Usage(String),
}

/// Where requests go.
#[derive(Clone)]
pub enum Client {
    /// `--api URL` with a token.
    Remote {
        base: Uri,
        token: String,
        tls: Option<Arc<rustls::ClientConfig>>,
    },
    /// The running daemon's socket.
    Socket(PathBuf),
    /// No daemon: the API on the store, in this process.
    InProcess(Router),
}

impl Client {
    /// A client for `url` (`https://…`, or `http://…`, which is meant for loopback).
    /// `extra_ca` is PEM for a private CA; the system roots are used too.
    pub fn remote(url: &str, token: String, extra_ca: Option<&str>) -> Result<Self, ClientError> {
        let base = parse_base(url)?;
        let tls = match base.scheme_str() {
            Some("https") => Some(Arc::new(tls_config(extra_ca, None)?)),
            _ => None,
        };
        Ok(Self::Remote { base, token, tls })
    }

    pub fn describe(&self) -> String {
        match self {
            Self::Remote { base, .. } => base.to_string(),
            Self::Socket(path) => path.display().to_string(),
            Self::InProcess(_) => "the store (no running mycel)".into(),
        }
    }

    /// Sends a request and decodes the JSON answer.
    pub async fn call<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<&impl Serialize>,
    ) -> Result<T, ClientError> {
        self.call_with_status(method, path, body)
            .await
            .map(|(_, value)| value)
    }

    /// Like [`Client::call`], with the answer's status.
    pub async fn call_with_status<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<&impl Serialize>,
    ) -> Result<(StatusCode, T), ClientError> {
        let (status, bytes) = self.exchange(method, path, json_body(body)?).await?;
        let value = serde_json::from_slice(&bytes).map_err(|err| {
            ClientError::Transport(format!("unexpected answer from the API: {err}"))
        })?;
        Ok((status, value))
    }

    /// Like [`Client::call`], for answers without a body.
    pub async fn call_empty(
        &self,
        method: Method,
        path: &str,
        body: Option<&impl Serialize>,
    ) -> Result<(), ClientError> {
        self.send_bytes(method, path, json_body(body)?)
            .await
            .map(drop)
    }

    /// Sends a raw body (`content_type`, bytes); the answer's body.
    pub async fn send_bytes(
        &self,
        method: Method,
        path: &str,
        body: Option<(&str, Bytes)>,
    ) -> Result<Bytes, ClientError> {
        self.exchange(method, path, body)
            .await
            .map(|(_, bytes)| bytes)
    }

    /// Sends a raw body; the status and body of a successful answer.
    async fn exchange(
        &self,
        method: Method,
        path: &str,
        body: Option<(&str, Bytes)>,
    ) -> Result<(StatusCode, Bytes), ClientError> {
        let mut request = Request::builder().method(method);
        let body = match body {
            Some((content_type, bytes)) => {
                request = request.header(header::CONTENT_TYPE, content_type);
                bytes
            }
            None => Bytes::new(),
        };
        let response = match self {
            Self::InProcess(router) => {
                let mut request = request
                    .uri(path)
                    .body(axum::body::Body::from(body))
                    .map_err(transport)?;
                request.extensions_mut().insert(Caller::Local);
                let response = router.clone().oneshot(request).await.map_err(transport)?;
                let (parts, body) = response.into_parts();
                let bytes = body.collect().await.map_err(transport)?.to_bytes();
                (parts.status, bytes)
            }
            Self::Socket(socket) => {
                let stream = UnixStream::connect(socket).await.map_err(|err| {
                    ClientError::Transport(format!("{}: {err}", socket.display()))
                })?;
                let request = request
                    .uri(path)
                    .header(header::HOST, "localhost")
                    .body(Full::new(body))
                    .map_err(transport)?;
                send_http1(stream, request).await?
            }
            Self::Remote { base, token, tls } => {
                let request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
                send_tcp(base, tls.as_ref(), request, path, body).await?
            }
        };
        let (status, bytes) = response;
        if status.is_success() {
            return Ok((status, bytes));
        }
        Err(api_error(status, &bytes))
    }
}

/// `body` as a JSON request body.
fn json_body(body: Option<&impl Serialize>) -> Result<Option<(&'static str, Bytes)>, ClientError> {
    Ok(body
        .map(|body| serde_json::to_vec(body).map_err(transport))
        .transpose()?
        .map(|bytes| ("application/json", Bytes::from(bytes))))
}

/// A transport failure as a [`ClientError`].
fn transport(err: impl std::fmt::Display) -> ClientError {
    ClientError::Transport(err.to_string())
}

/// The [`ClientError`] for an error answer.
pub(crate) fn api_error(status: StatusCode, bytes: &[u8]) -> ClientError {
    match serde_json::from_slice::<ErrorBody>(bytes) {
        Ok(error) => ClientError::Api {
            status,
            code: error.code,
            message: error.message,
        },
        Err(_) => ClientError::Api {
            status,
            code: "unknown".into(),
            message: String::from_utf8_lossy(bytes).trim().to_owned(),
        },
    }
}

/// `url` as a base for API paths: `http://` or `https://` with a host.
pub(crate) fn parse_base(url: &str) -> Result<Uri, ClientError> {
    let base: Uri = url
        .trim_end_matches('/')
        .parse()
        .map_err(|err| ClientError::Transport(format!("API URL {url}: {err}")))?;
    if !matches!(base.scheme_str(), Some("http" | "https")) {
        return Err(ClientError::Transport(format!(
            "API URL {url}: use http:// or https://"
        )));
    }
    if base.host().is_none() {
        return Err(ClientError::Transport(format!("API URL {url}: no host")));
    }
    Ok(base)
}

/// Sends one request to the API at `base` over a new TCP (and, with `tls`,
/// TLS) connection: the status and the whole body.
pub(crate) async fn send_tcp(
    base: &Uri,
    tls: Option<&Arc<rustls::ClientConfig>>,
    request: http::request::Builder,
    path: &str,
    body: Bytes,
) -> Result<(StatusCode, Bytes), ClientError> {
    let host = base.host().unwrap_or_default();
    let port = base
        .port_u16()
        .unwrap_or(if tls.is_some() { 443 } else { 80 });
    let prefix = base.path().trim_end_matches('/');
    let authority = base
        .authority()
        .map_or_else(|| host.to_owned(), |a| a.to_string());
    let bare = bare_host(host);
    let request = request
        .uri(format!("{prefix}{path}"))
        .header(header::HOST, authority)
        .body(Full::new(body))
        .map_err(transport)?;
    let tcp = TcpStream::connect((bare, port))
        .await
        .map_err(|err| ClientError::Transport(format!("{base}: {err}")))?;
    match tls {
        Some(config) => {
            let name =
                rustls::pki_types::ServerName::try_from(bare.to_owned()).map_err(transport)?;
            let stream = tokio_rustls::TlsConnector::from(config.clone())
                .connect(name, tcp)
                .await
                .map_err(|err| ClientError::Transport(format!("{base}: {err}")))?;
            send_http1(stream, request).await
        }
        None => send_http1(tcp, request).await,
    }
}

async fn send_http1<I>(
    io: I,
    request: Request<Full<Bytes>>,
) -> Result<(StatusCode, Bytes), ClientError>
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(io))
        .await
        .map_err(transport)?;
    tokio::spawn(connection);
    let response = sender.send_request(request).await.map_err(transport)?;
    let status = response.status();
    let bytes = response
        .into_body()
        .collect()
        .await
        .map_err(transport)?
        .to_bytes();
    Ok((status, bytes))
}

/// TLS to the API: the system roots plus `extra_ca` (PEM), and a client
/// certificate (an edge's) when given.
pub(crate) fn tls_config(
    extra_ca: Option<&str>,
    identity: Option<(
        Vec<rustls::pki_types::CertificateDer<'static>>,
        rustls::pki_types::PrivateKeyDer<'static>,
    )>,
) -> Result<rustls::ClientConfig, ClientError> {
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls_native_certs::load_native_certs().certs {
        let _ = roots.add(cert);
    }
    if let Some(pem) = extra_ca {
        for cert in mycel_tunnel::pki::certs_from_pem(pem)
            .map_err(|err| ClientError::Transport(format!("API CA: {err}")))?
        {
            roots
                .add(cert)
                .map_err(|err| ClientError::Transport(format!("API CA: {err}")))?;
        }
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| ClientError::Transport(err.to_string()))?
        .with_root_certificates(roots);
    match identity {
        Some((chain, key)) => builder
            .with_client_auth_cert(chain, key)
            .map_err(|err| ClientError::Transport(format!("client certificate: {err}"))),
        None => Ok(builder.with_no_client_auth()),
    }
}
