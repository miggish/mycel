//! The last applied desired state, kept in `<state-dir>/state.json` so a
//! reboot brings the mesh up even while mycel or the API is down.

use std::{
    fs::{File, OpenOptions},
    io::{ErrorKind, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

use crate::proto::DesiredState;

/// File name of the state in the state directory.
pub const FILE_NAME: &str = "state.json";

/// The state file of a state directory.
#[derive(Debug, Clone)]
pub struct StateFile {
    path: PathBuf,
}

impl StateFile {
    /// `<dir>/state.json`.
    pub fn new(dir: &Path) -> Self {
        Self {
            path: dir.join(FILE_NAME),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The saved state, `None` when there is none yet. An unreadable or
    /// broken file is an error (the caller decides what that means).
    pub fn load(&self) -> Result<Option<DesiredState>, String> {
        let text = match std::fs::read_to_string(&self.path) {
            Ok(text) => text,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(format!("{}: {err}", self.path.display())),
        };
        serde_json::from_str(&text)
            .map(Some)
            .map_err(|err| format!("{}: {err}", self.path.display()))
    }

    /// Saves `state` atomically: a temporary file next to it, synced, then
    /// renamed over the old one, so a crash leaves the old or the new state,
    /// never half of one.
    pub fn save(&self, state: &DesiredState) -> Result<(), String> {
        let tmp = self.path.with_extension("json.tmp");
        let err = |path: &Path, err: std::io::Error| format!("{}: {err}", path.display());
        let mut text = serde_json::to_string(state).map_err(|e| e.to_string())?;
        text.push('\n');
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| err(&tmp, e))?;
        file.write_all(text.as_bytes())
            .and_then(|()| file.sync_all())
            .map_err(|e| err(&tmp, e))?;
        std::fs::rename(&tmp, &self.path).map_err(|e| err(&self.path, e))?;
        if let Some(dir) = self.path.parent() {
            File::open(dir)
                .and_then(|dir| dir.sync_all())
                .map_err(|e| err(dir, e))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::PeerSpec;

    #[test]
    fn round_trip() {
        let dir = std::env::temp_dir().join(format!("anasto-state-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = StateFile::new(&dir);
        assert_eq!(file.load(), Ok(None));
        let mut state = DesiredState {
            address: "fe80::1".into(),
            peers: vec![PeerSpec {
                pop: Some("pop-2".into()),
                address: "fe80::2".into(),
                public_key: "CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk=".into(),
                endpoint_v6: Some("[2001:db8::9]:9535".into()),
                endpoint_v4: None,
            }],
        };
        file.save(&state).unwrap();
        assert_eq!(file.load(), Ok(Some(state.clone())));
        state.peers.clear();
        file.save(&state).unwrap();
        assert_eq!(file.load(), Ok(Some(state)));
        assert!(!dir.join("state.json.tmp").exists());
        std::fs::write(file.path(), "{broken").unwrap();
        assert!(file.load().is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
