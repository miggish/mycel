//! The edges hypha learned, kept in `edges.json` next to the credentials
//! so a restart starts from them (and not only from the endpoint).
//!
//! ```json
//! {
//!   "updated_at": 1763300000,
//!   "edges": [
//!     {"pop": "pop-c", "address": "192.0.2.10:443", "server_name": "pop-c.edge.example.com"}
//!   ]
//! }
//! ```

use std::{
    io,
    path::{Path, PathBuf},
};

use mycel_tunnel::frame::EdgeInfo;
use serde::{Deserialize, Serialize};

use crate::credentials::{self, CredentialsError};

pub const EDGES_FILE: &str = "edges.json";

/// The contents of `edges.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownEdges {
    /// Unix seconds of the last change.
    pub updated_at: u64,
    pub edges: Vec<EdgeInfo>,
}

impl KnownEdges {
    pub fn path(dir: &Path) -> PathBuf {
        dir.join(EDGES_FILE)
    }

    /// The saved list; empty when there is none or it does not parse (it
    /// is only a cache).
    pub fn load(dir: &Path) -> Self {
        let path = Self::path(dir);
        let loaded = match std::fs::read(&path) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Self::default(),
            read => read
                .map_err(|err| err.to_string())
                .and_then(|bytes| serde_json::from_slice(&bytes).map_err(|err| err.to_string())),
        };
        loaded.unwrap_or_else(|err| {
            tracing::warn!("ignoring {}: {err}", path.display());
            Self::default()
        })
    }

    pub fn save(&self, dir: &Path) -> Result<(), CredentialsError> {
        let text = serde_json::to_string_pretty(self).unwrap_or_default();
        credentials::write(&Self::path(dir), &format!("{text}\n"), false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn save_and_load() {
        let dir = std::env::temp_dir().join(format!("hypha-edges-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(KnownEdges::load(&dir), KnownEdges::default());
        let known = KnownEdges {
            updated_at: 1,
            edges: vec![EdgeInfo {
                pop: "pop-c".into(),
                address: "192.0.2.10:443".into(),
                server_name: "pop-c.edge.test".into(),
            }],
        };
        known.save(&dir).unwrap();
        assert_eq!(KnownEdges::load(&dir), known);
        std::fs::write(KnownEdges::path(&dir), "{").unwrap();
        assert_eq!(KnownEdges::load(&dir), KnownEdges::default());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
