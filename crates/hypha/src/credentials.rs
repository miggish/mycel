//! Enrollment and the credentials it writes.
//!
//! ```text
//! hypha.key     the agent's private key (created here, never sent anywhere)
//! hypha.pem     its client certificate, signed by the edge's tunnel CA
//! edge-ca.pem   the CA the edges' server certificates must chain to
//! endpoint      host:port to dial first (edge discovery): the token's, or --edge
//! edges.json    the edges hypha learned (see `crate::discovery`)
//! ```

use std::{
    fs, io,
    net::SocketAddr,
    path::{Path, PathBuf},
    time::Duration,
};

use futures_util::{SinkExt, StreamExt};
use mycel_tunnel::{
    ALPN_ENROLL,
    conn::Connection,
    frame::{Enroll, Frame, RejectCode},
    pki::{self, PkiError},
    tls::{self, EdgeTrust, TlsError},
    token::{TokenError, TunnelToken, split_endpoint},
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use uuid::Uuid;

use crate::dial;

pub const KEY_FILE: &str = "hypha.key";
pub const CERT_FILE: &str = "hypha.pem";
pub const EDGE_CA_FILE: &str = "edge-ca.pem";
pub const ENDPOINT_FILE: &str = "endpoint";

const ENROLL_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, thiserror::Error)]
pub enum CredentialsError {
    #[error("{path}: {source}")]
    Io { path: PathBuf, source: io::Error },
    #[error(transparent)]
    Pki(#[from] PkiError),
    #[error(transparent)]
    Tls(#[from] TlsError),
    #[error("{0} exists: this agent is already enrolled")]
    AlreadyEnrolled(PathBuf),
    #[error("{0} has no tunnel ID")]
    NoTunnelId(PathBuf),
    #[error("cannot resolve {0}")]
    Resolve(String),
    #[error("cannot reach the edge: {0}")]
    Connect(String),
    #[error("edge refused the enrollment ({code:?}): {reason}")]
    Rejected { code: RejectCode, reason: String },
    #[error("unexpected answer from the edge: {0}")]
    Protocol(String),
    #[error(transparent)]
    Token(#[from] TokenError),
}

/// What the agent needs to connect.
#[derive(Debug)]
pub struct Credentials {
    pub tunnel_id: Uuid,
    pub chain: Vec<CertificateDer<'static>>,
    pub key: PrivateKeyDer<'static>,
    pub edge_ca: Vec<CertificateDer<'static>>,
    /// Where to dial first, from the enrollment.
    pub endpoint: Option<String>,
}

impl Credentials {
    pub fn load(dir: &Path) -> Result<Self, CredentialsError> {
        let cert_path = dir.join(CERT_FILE);
        let chain = pki::certs_from_pem(&read(&cert_path)?)?;
        let tunnel_id = pki::tunnel_id(&chain[0]).ok_or(CredentialsError::NoTunnelId(cert_path))?;
        Ok(Self {
            tunnel_id,
            chain,
            key: pki::key_from_pem(&read(&dir.join(KEY_FILE))?)?,
            edge_ca: pki::certs_from_pem(&read(&dir.join(EDGE_CA_FILE))?)?,
            endpoint: read_endpoint(dir)?,
        })
    }
}

/// The `endpoint` file, if there is one.
fn read_endpoint(dir: &Path) -> Result<Option<String>, CredentialsError> {
    let path = dir.join(ENDPOINT_FILE);
    match fs::read_to_string(&path) {
        Ok(text) => Ok(Some(text.trim().to_owned()).filter(|e| !e.is_empty())),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(CredentialsError::Io { path, source }),
    }
}

/// Enrolls with a tunnel token (`hypha1_…`) and writes the credentials to
/// `dir`: dials the token's endpoint, trusts the edge if it presents the
/// edge CA with the token's fingerprint, and keeps that CA. Returns the
/// tunnel ID.
pub async fn enroll_with_token(token: &str, dir: &Path) -> Result<Uuid, CredentialsError> {
    let token: TunnelToken = token.parse()?;
    let sha256 = token.ca_sha256();
    let (host, _) = split_endpoint(&token.endpoint).map_err(CredentialsError::Resolve)?;
    let client = tls::quic_client_with(EdgeTrust::Pinned(sha256), false, None, &[ALPN_ENROLL])?;
    let pinned = move |conn: &Connection| {
        let chain = conn.peer_certificates().unwrap_or_default();
        tls::find_pinned(&chain, &sha256).map(|ca| pki::cert_to_pem(ca))
    };
    enroll_at(&token.endpoint, host, client, &pinned, &token.secret, dir).await
}

/// Enrolls with `token` at the edge and writes the credentials to `dir`.
/// Returns the tunnel ID.
pub async fn enroll(
    edge: &str,
    server_name: &str,
    edge_ca_pem: &str,
    token: &str,
    dir: &Path,
) -> Result<Uuid, CredentialsError> {
    let edge_ca = pki::certs_from_pem(edge_ca_pem)?;
    let client = tls::quic_client(edge_ca, None, ALPN_ENROLL)?;
    let edge_ca_pem = edge_ca_pem.to_owned();
    let known = move |_: &Connection| Some(edge_ca_pem.clone());
    enroll_at(edge, server_name, client, &known, token, dir).await
}

/// Enrolls at `edge` with `secret`; `edge_ca` gives the CA to keep once
/// the connection is up.
async fn enroll_at(
    edge: &str,
    server_name: &str,
    client: quinn::ClientConfig,
    edge_ca: &(dyn Fn(&Connection) -> Option<String> + Sync),
    secret: &str,
    dir: &Path,
) -> Result<Uuid, CredentialsError> {
    let cert_path = dir.join(CERT_FILE);
    if cert_path.exists() {
        return Err(CredentialsError::AlreadyEnrolled(cert_path));
    }
    let (key_pem, csr_der) = pki::new_agent_key()?;

    let addrs = dial::order(resolve_all(edge).await?, 0, None);
    let (_, endpoint, conn) = dial::quic(&client, &addrs, server_name, ENROLL_TIMEOUT)
        .await
        .map_err(CredentialsError::Connect)?;
    let conn = Connection::from(conn);
    let edge_ca_pem = edge_ca(&conn);

    let answer = tokio::time::timeout(ENROLL_TIMEOUT, async {
        let (mut writer, mut reader) = conn.open().await?;
        writer
            .send(Frame::Enroll(Enroll {
                token: secret.to_owned(),
                csr_der,
            }))
            .await?;
        Ok::<_, io::Error>(reader.next().await)
    })
    .await;
    conn.close("enrollment done");
    endpoint.wait_idle().await;

    let enrolled = match answer {
        Ok(Ok(Some(Ok(Frame::Enrolled(enrolled))))) => enrolled,
        Ok(Ok(Some(Ok(Frame::Reject(reject))))) => {
            return Err(CredentialsError::Rejected {
                code: reject.code,
                reason: reject.reason,
            });
        }
        Ok(Ok(Some(Ok(other)))) => return Err(CredentialsError::Protocol(other.name().into())),
        Ok(Ok(Some(Err(err)))) => return Err(CredentialsError::Protocol(err.to_string())),
        Ok(Ok(None)) => return Err(CredentialsError::Protocol("no answer".into())),
        Ok(Err(err)) => return Err(CredentialsError::Connect(err.to_string())),
        Err(_) => return Err(CredentialsError::Connect("no answer in time".into())),
    };
    let cert = CertificateDer::from(enrolled.cert_der);
    if pki::tunnel_id(&cert) != Some(enrolled.tunnel_id) {
        return Err(CredentialsError::Protocol(
            "certificate does not name the tunnel".into(),
        ));
    }
    let edge_ca_pem = edge_ca_pem
        .ok_or_else(|| CredentialsError::Protocol("the edge did not present its CA".into()))?;

    fs::create_dir_all(dir).map_err(|source| CredentialsError::Io {
        path: dir.into(),
        source,
    })?;
    write(&dir.join(KEY_FILE), &key_pem, true)?;
    write(&dir.join(EDGE_CA_FILE), &edge_ca_pem, false)?;
    write(&dir.join(ENDPOINT_FILE), &format!("{edge}\n"), false)?;
    // Last: its presence means "enrolled".
    write(&cert_path, &pki::cert_to_pem(&cert), false)?;
    Ok(enrolled.tunnel_id)
}

/// Every address of `host:port`, at least one.
pub(crate) async fn resolve_all(address: &str) -> Result<Vec<SocketAddr>, CredentialsError> {
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host(address)
        .await
        .map_err(|_| CredentialsError::Resolve(address.into()))?
        .collect();
    if addrs.is_empty() {
        return Err(CredentialsError::Resolve(address.into()));
    }
    Ok(addrs)
}

/// A client endpoint on an ephemeral port of the same address family.
pub(crate) fn client_endpoint(remote: SocketAddr) -> io::Result<quinn::Endpoint> {
    let local: SocketAddr = if remote.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    quinn::Endpoint::client(local)
}

fn read(path: &Path) -> Result<String, CredentialsError> {
    fs::read_to_string(path).map_err(|source| CredentialsError::Io {
        path: path.into(),
        source,
    })
}

pub(crate) fn write(path: &Path, contents: &str, private: bool) -> Result<(), CredentialsError> {
    mycel_tunnel::write_atomic(path, contents, private).map_err(|source| CredentialsError::Io {
        path: path.into(),
        source,
    })
}
