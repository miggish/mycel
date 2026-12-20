//! The node's WireGuard key pair. The private key lives in
//! `<state-dir>/private.key` (base64, one line, mode 0600) and never leaves
//! the box: it is not logged, not sent, and [`KeyPair`]'s `Debug` hides it.

use std::{
    fs::{File, OpenOptions},
    io::{ErrorKind, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

use base64::{Engine, engine::general_purpose::STANDARD};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::Key;

/// File name of the private key in the state directory.
pub const FILE_NAME: &str = "private.key";

/// A new key is written here first and linked to [`FILE_NAME`] once it is
/// complete on disk.
const TEMP_NAME: &str = "private.key.tmp";

/// Why the key could not be loaded or made.
#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    #[error("{path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("{path}: readable by group or others (mode {mode:04o}), expected 0600")]
    Permissions { path: PathBuf, mode: u32 },
    #[error("{path}: not a WireGuard private key ({reason}); move it away to make a new key")]
    Invalid { path: PathBuf, reason: String },
    #[error("cannot get random bytes: {0}")]
    Random(String),
}

/// The node's key pair.
#[derive(Clone)]
pub struct KeyPair {
    private: Key,
    public: Key,
}

impl std::fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyPair")
            .field("public", &self.public_base64())
            .finish_non_exhaustive()
    }
}

impl KeyPair {
    /// The pair for `private`, stored as given; x25519 clamps it when deriving
    /// the public key, as WireGuard does, so an unclamped key works too.
    pub fn from_private(private: Key) -> Self {
        let public = PublicKey::from(&StaticSecret::from(private)).to_bytes();
        Self { private, public }
    }

    /// The private key, for the kernel only.
    pub fn private(&self) -> &Key {
        &self.private
    }

    pub fn public(&self) -> &Key {
        &self.public
    }

    /// The public key in base64, as `wg` prints it.
    pub fn public_base64(&self) -> String {
        STANDARD.encode(self.public)
    }
}

/// Clamps `key` as an x25519 secret, like `wg genkey`.
fn clamp(mut key: Key) -> Key {
    key[0] &= 248;
    key[31] = (key[31] & 127) | 64;
    key
}

/// The key pair from `<dir>/private.key`, made when the file is missing.
/// A file readable by group or others, or one without a valid key, is an
/// error: never use a key that may have leaked, never silently replace one
/// peers know.
pub fn load_or_create(dir: &Path) -> Result<KeyPair, KeyError> {
    let path = dir.join(FILE_NAME);
    // A temp file left by a crash in `create` is safe to remove: either it
    // was never linked, or it is a second link to the key in `path`.
    remove_temp(dir)?;
    match load(&path) {
        Err(KeyError::Io { source, .. }) if source.kind() == ErrorKind::NotFound => create(&path),
        result => result,
    }
}

/// The key pair from the key file at `path`.
fn load(path: &Path) -> Result<KeyPair, KeyError> {
    let io = |source| KeyError::Io {
        path: path.to_owned(),
        source,
    };
    let file = File::open(path).map_err(io)?;
    let meta = file.metadata().map_err(io)?;
    if !meta.is_file() {
        return Err(KeyError::Invalid {
            path: path.to_owned(),
            reason: "not a regular file".into(),
        });
    }
    let mode = meta.mode() & 0o7777;
    if mode & 0o077 != 0 {
        return Err(KeyError::Permissions {
            path: path.to_owned(),
            mode,
        });
    }
    let text = std::io::read_to_string(file).map_err(io)?;
    let invalid = |reason: &str| KeyError::Invalid {
        path: path.to_owned(),
        reason: reason.into(),
    };
    let bytes = STANDARD
        .decode(text.trim())
        .map_err(|_| invalid("not base64"))?;
    let private: Key = bytes.try_into().map_err(|_| invalid("not 32 bytes"))?;
    if private == [0; 32] {
        return Err(invalid("all zero"));
    }
    Ok(KeyPair::from_private(private))
}

/// Removes `<dir>/private.key.tmp` if it is there.
fn remove_temp(dir: &Path) -> Result<(), KeyError> {
    let temp = dir.join(TEMP_NAME);
    match std::fs::remove_file(&temp) {
        Err(err) if err.kind() != ErrorKind::NotFound => Err(KeyError::Io {
            path: temp,
            source: err,
        }),
        _ => Ok(()),
    }
}

/// Makes a new key and writes it to `path`: first, complete and synced, to
/// a temp file next to it, then hard-linked to `path`. A crash on the way
/// leaves at most the temp file (removed at the next start), never a
/// `path` that is empty or half written and would block the start. Both
/// files are made with mode 0600 at open time, so the key never exists with
/// wider permissions; the link fails when `path` exists, so a key another
/// process wrote in the meantime is never overwritten.
fn create(path: &Path) -> Result<KeyPair, KeyError> {
    let mut private = [0u8; 32];
    getrandom::fill(&mut private).map_err(|err| KeyError::Random(err.to_string()))?;
    let pair = KeyPair::from_private(clamp(private));
    let dir = path.parent().unwrap_or(Path::new("."));
    let temp = dir.join(TEMP_NAME);
    let io = |path: &Path| {
        let path = path.to_owned();
        move |source| KeyError::Io { path, source }
    };
    remove_temp(dir)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp)
        .map_err(io(&temp))?;
    file.write_all(format!("{}\n", STANDARD.encode(pair.private)).as_bytes())
        .map_err(io(&temp))?;
    file.sync_all().map_err(io(&temp))?;
    drop(file);
    let linked = std::fs::hard_link(&temp, path).map_err(io(path));
    // Linked or not, the temp file is removed.
    remove_temp(dir)?;
    linked?;
    // The directory entry too, so the key survives a crash right after.
    File::open(dir)
        .and_then(|dir| dir.sync_all())
        .map_err(io(dir))?;
    Ok(pair)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("anasto-key-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn derives_the_public_key() {
        // RFC 7748, section 6.1 (Alice).
        let private: Key = STANDARD
            .decode("dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=")
            .unwrap()
            .try_into()
            .unwrap();
        let pair = KeyPair::from_private(private);
        assert_eq!(
            pair.public_base64(),
            "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo="
        );
        assert!(!format!("{pair:?}").contains("dwdt"));
    }

    #[test]
    fn creates_once_then_loads() {
        let dir = temp_dir("create");
        let pair = load_or_create(&dir).unwrap();
        let path = dir.join(FILE_NAME);
        let meta = std::fs::metadata(&path).unwrap();
        assert_eq!(meta.mode() & 0o777, 0o600);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.ends_with('\n'));
        let private = STANDARD.decode(text.trim()).unwrap();
        assert_eq!(private[0] & 7, 0);
        assert_eq!(private[31] & 0xc0, 0x40);
        let again = load_or_create(&dir).unwrap();
        assert_eq!(again.public(), pair.public());
        assert_eq!(again.private(), pair.private());
        assert!(!dir.join(TEMP_NAME).exists());
        // The link never overwrites.
        assert!(create(&path).is_err());
        assert_eq!(load_or_create(&dir).unwrap().private(), pair.private());
        assert!(!dir.join(TEMP_NAME).exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_crash_while_creating_does_not_block_the_start() {
        let dir = temp_dir("crash");
        let path = dir.join(FILE_NAME);
        let temp = dir.join(TEMP_NAME);
        // Crash before the link: an empty or half-written temp file, no key.
        for left in ["", "Bwc"] {
            std::fs::write(&temp, left).unwrap();
            std::fs::set_permissions(&temp, std::fs::Permissions::from_mode(0o644)).unwrap();
            let pair = load_or_create(&dir).unwrap();
            assert!(!temp.exists());
            assert_eq!(std::fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
            assert_eq!(load_or_create(&dir).unwrap().public(), pair.public());
            std::fs::remove_file(&path).unwrap();
        }
        // Crash after the link, before the temp file was removed: the key
        // stays, the second copy is removed.
        let pair = load_or_create(&dir).unwrap();
        std::fs::hard_link(&path, &temp).unwrap();
        assert_eq!(load_or_create(&dir).unwrap().private(), pair.private());
        assert!(!temp.exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn refuses_bad_files() {
        let dir = temp_dir("bad");
        let path = dir.join(FILE_NAME);
        let write = |text: &str, mode: u32| {
            if path.exists() {
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            }
            std::fs::write(&path, text).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        let good = STANDARD.encode([5u8; 32]);
        write(&good, 0o640);
        assert!(matches!(
            load_or_create(&dir),
            Err(KeyError::Permissions { mode: 0o640, .. })
        ));
        write(&good, 0o604);
        assert!(matches!(
            load_or_create(&dir),
            Err(KeyError::Permissions { .. })
        ));
        write(&good, 0o400);
        assert_eq!(load_or_create(&dir).unwrap().private(), &[5; 32]);
        for bad in [
            "",
            "not base64!",
            &STANDARD.encode([5u8; 31]),
            &STANDARD.encode([0u8; 32]),
        ] {
            write(bad, 0o600);
            assert!(
                matches!(load_or_create(&dir), Err(KeyError::Invalid { .. })),
                "{bad:?}"
            );
        }
        // The bad file is left alone.
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            STANDARD.encode([0u8; 32])
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
