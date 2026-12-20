//! The edge's state directory.
//!
//! ```text
//! mycel.db                      the store (SQLite), unless [store] url is set
//! api.sock                      the local API socket (admin)
//! edge.pem      edge.key        server certificate of the tunnel listener
//! server-name                   the name in edge.pem, for `hypha enroll --server-name`
//! edge-ca.pem                   the edge CA certificate; agents pin it
//! node.pem      node.key        a remote edge's client certificate for the API
//! edge-config.json              a remote edge's last config (has certificate keys)
//! ```
//!
//! The CAs themselves live in the store.

use std::{
    fs, io,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use mycel_tunnel::pki::{self, Ca, PkiError};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use sha2::{Digest, Sha256};

use crate::sync::SyncUpdate;

/// How long an enrollment token stays valid.
pub const TOKEN_LIFETIME_SECS: u64 = 24 * 60 * 60;
/// Prefix of enrollment tokens, so they are recognizable (and greppable in
/// leaks).
pub const ENROLL_TOKEN_PREFIX: &str = "mycel_enroll_";

const EDGE_CA: &str = "edge-ca";
const SERVER: &str = "edge";
const SERVER_NAME: &str = "server-name";
const NODE: &str = "node";
/// A remote edge's last config from the API.
pub const EDGE_CONFIG: &str = "edge-config.json";
/// The local API socket.
pub const API_SOCKET: &str = "api.sock";

#[derive(Debug, thiserror::Error)]
pub enum StateError {
    #[error("{path}: {source}")]
    Io { path: PathBuf, source: io::Error },
    #[error(transparent)]
    Pki(#[from] PkiError),
    #[error("{0} already exists; remove it to start over")]
    AlreadyInitialized(PathBuf),
    #[error("{0}")]
    Invalid(String),
}

/// The state directory.
#[derive(Debug, Clone)]
pub struct State {
    dir: PathBuf,
}

impl State {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    /// Issues this edge's server certificate for `server_names` from the
    /// edge CA and writes it with `edge-ca.pem`.
    pub fn write_server(&self, edge_ca: &Ca, server_names: &[String]) -> Result<(), StateError> {
        if server_names.is_empty() {
            return Err(StateError::Invalid(
                "at least one server name is needed".into(),
            ));
        }
        let server_path = self.path(&format!("{SERVER}.pem"));
        if server_path.exists() {
            return Err(StateError::AlreadyInitialized(server_path));
        }
        self.create_dir()?;
        let (server_pem, server_key) = edge_ca.issue_server(server_names)?;
        write_file(&self.path(&format!("{SERVER}.key")), &server_key, true)?;
        write_file(
            &self.path(SERVER_NAME),
            &format!("{}\n", server_names[0]),
            false,
        )?;
        write_file(&self.edge_ca_path(), edge_ca.cert_pem(), false)?;
        // Last: its presence marks a complete server identity.
        write_file(&server_path, &server_pem, false)
    }

    /// Writes what `mycel edge enroll` got: the client certificate for the
    /// API, the server certificate for agents (both with the keys made
    /// here), the server name and the edge CA. Replaces earlier ones.
    pub fn write_enrolled(
        &self,
        node: (&str, &str),
        server: (&str, &str),
        server_names: &[String],
        edge_ca_pem: &str,
    ) -> Result<(), StateError> {
        let Some(first) = server_names.first() else {
            return Err(StateError::Invalid(
                "at least one server name is needed".into(),
            ));
        };
        self.create_dir()?;
        self.write_node(node.0, node.1)?;
        write_file(&self.path(&format!("{SERVER}.key")), server.1, true)?;
        write_file(&self.path(SERVER_NAME), &format!("{first}\n"), false)?;
        write_file(&self.edge_ca_path(), edge_ca_pem, false)?;
        write_file(&self.path(&format!("{SERVER}.pem")), server.0, false)
    }

    /// Replaces the client certificate for the API (renewal).
    pub fn write_node(&self, cert_pem: &str, key_pem: &str) -> Result<(), StateError> {
        write_file(&self.path(&format!("{NODE}.key")), key_pem, true)?;
        write_file(&self.path(&format!("{NODE}.pem")), cert_pem, false)
    }

    /// Whether this node enrolled as a remote edge.
    pub fn has_node_identity(&self) -> bool {
        self.path(&format!("{NODE}.pem")).exists()
    }

    /// The client certificate chain and key for the API.
    pub fn node_identity(
        &self,
    ) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), StateError> {
        let chain = pki::certs_from_pem(&read_file(&self.path(&format!("{NODE}.pem")))?)?;
        let key = pki::key_from_pem(&read_file(&self.path(&format!("{NODE}.key")))?)?;
        Ok((chain, key))
    }

    /// The last config a remote edge got, if any.
    pub fn load_edge_config(&self) -> Result<Option<SyncUpdate>, StateError> {
        let path = self.path(EDGE_CONFIG);
        match fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map(Some)
                .map_err(|err| StateError::Invalid(format!("{}: {err}", path.display()))),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(source) => Err(StateError::Io { path, source }),
        }
    }

    /// Saves a remote edge's config (a full update; owner-only, it has
    /// certificate keys).
    pub fn save_edge_config(&self, update: &SyncUpdate) -> Result<(), StateError> {
        let text = serde_json::to_string(update)
            .map_err(|err| StateError::Invalid(format!("cannot write {EDGE_CONFIG}: {err}")))?;
        self.create_dir()?;
        write_file(&self.path(EDGE_CONFIG), &text, true)
    }

    /// Whether [`State::write_server`] ran (the tunnel listener needs it).
    pub fn has_server_identity(&self) -> bool {
        self.path(&format!("{SERVER}.pem")).exists()
    }

    pub fn edge_ca_path(&self) -> PathBuf {
        self.path(&format!("{EDGE_CA}.pem"))
    }

    pub fn socket_path(&self) -> PathBuf {
        self.path(API_SOCKET)
    }

    pub fn server_name(&self) -> Result<String, StateError> {
        Ok(read_file(&self.path(SERVER_NAME))?.trim().to_owned())
    }

    pub fn server_identity(
        &self,
    ) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), StateError> {
        let chain = pki::certs_from_pem(&read_file(&self.path(&format!("{SERVER}.pem")))?)?;
        let key = pki::key_from_pem(&read_file(&self.path(&format!("{SERVER}.key")))?)?;
        Ok((chain, key))
    }

    fn create_dir(&self) -> Result<(), StateError> {
        fs::create_dir_all(&self.dir).map_err(|source| StateError::Io {
            path: self.dir.clone(),
            source,
        })
    }
}

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// A new one-time token for `hypha enroll`.
pub fn new_enrollment_token() -> String {
    let bytes: [u8; 32] = rand::random();
    format!("{ENROLL_TOKEN_PREFIX}{}", hex(&bytes))
}

pub fn sha256_hex(text: &str) -> String {
    hex(&Sha256::digest(text.as_bytes()))
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn read_file(path: &Path) -> Result<String, StateError> {
    fs::read_to_string(path).map_err(|source| StateError::Io {
        path: path.into(),
        source,
    })
}

/// Writes atomically ([`mycel_tunnel::write_atomic`]). `private` files are
/// readable by the owner only.
fn write_file(path: &Path, contents: &str, private: bool) -> Result<(), StateError> {
    mycel_tunnel::write_atomic(path, contents, private).map_err(|source| StateError::Io {
        path: path.into(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::*;

    fn temp_state() -> State {
        State::new(std::env::temp_dir().join(format!("mycel-state-{}", Uuid::new_v4())))
    }

    #[test]
    fn server_identity() {
        let state = temp_state();
        let edge_ca = Ca::generate("mycel edge CA").unwrap();
        state.write_server(&edge_ca, &["edge.test".into()]).unwrap();
        assert!(state.has_server_identity());
        assert!(matches!(
            state.write_server(&Ca::generate("x").unwrap(), &["edge.test".into()]),
            Err(StateError::AlreadyInitialized(_))
        ));
        assert_eq!(state.server_name().unwrap(), "edge.test");
        state.server_identity().unwrap();
        assert_eq!(
            read_file(&state.edge_ca_path()).unwrap(),
            edge_ca.cert_pem()
        );
        fs::remove_dir_all(state.dir()).unwrap();
    }
}
