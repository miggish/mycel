//! Content-addressed file bodies on disk, for Pages: the API keeps what
//! owners upload, each edge keeps what its sites' versions need.
//!
//! Layout under the directory: `blobs/ab/cd/<hash>` (BLAKE3, lowercase hex)
//! and `tmp/` for bodies being written (leftovers older than an hour are
//! dropped at open). A body is written to `tmp/`, hashed and counted on the
//! way, synced, then renamed into place: a file under `blobs/` is always
//! complete and matches its name.

use std::{
    io,
    path::{Path, PathBuf},
};

use bytes::Bytes;
use futures_util::{Stream, StreamExt};
use tokio::io::AsyncWriteExt;
use uuid::Uuid;

/// Why a body was not stored.
#[derive(Debug, thiserror::Error)]
pub enum PutError {
    #[error("body larger than {0} bytes")]
    TooLarge(u64),
    #[error("body hashes to {got}, not {expected}")]
    Mismatch { expected: String, got: String },
    #[error("reading the body: {0}")]
    Body(String),
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// A directory of bodies by hash. Cheap to clone.
#[derive(Debug, Clone)]
pub struct Blobs {
    dir: PathBuf,
}

impl Blobs {
    /// Opens (creates) `dir`; drops leftovers in `tmp/` older than an hour
    /// (younger ones may be uploads of another process on the same
    /// directory, such as the CLI next to the daemon).
    pub fn open(dir: impl Into<PathBuf>) -> io::Result<Self> {
        let dir = dir.into();
        let tmp = dir.join("tmp");
        std::fs::create_dir_all(&tmp)?;
        for entry in std::fs::read_dir(&tmp)?.flatten() {
            let stale = entry
                .metadata()
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.elapsed().ok())
                .is_none_or(|age| age.as_secs() > 3600);
            if stale {
                let _ = std::fs::remove_file(entry.path());
            }
        }
        std::fs::create_dir_all(dir.join("blobs"))?;
        Ok(Self { dir })
    }

    /// Where the body of `hash` lives (whether it is there or not). `hash`
    /// must be checked (`mycel_api::types::pages::check_hash`).
    pub fn path(&self, hash: &str) -> PathBuf {
        self.dir
            .join("blobs")
            .join(&hash[0..2])
            .join(&hash[2..4])
            .join(hash)
    }

    pub fn has(&self, hash: &str) -> bool {
        self.path(hash).is_file()
    }

    /// The body's size, if it is there.
    pub fn size(&self, hash: &str) -> Option<u64> {
        std::fs::metadata(self.path(hash)).ok().map(|m| m.len())
    }

    /// When the body was put in place (Unix seconds), if it is there.
    pub fn modified(&self, hash: &str) -> Option<i64> {
        let at = std::fs::metadata(self.path(hash)).ok()?.modified().ok()?;
        let secs = at.duration_since(std::time::UNIX_EPOCH).ok()?.as_secs();
        i64::try_from(secs).ok()
    }

    /// Stores a body from `stream`; at most `max` bytes, and it must hash
    /// to `hash`. Returns its size. A body that is there already is still
    /// read and checked (the caller proves it has the bytes).
    pub async fn put_stream<S, E>(
        &self,
        hash: &str,
        mut stream: S,
        max: u64,
    ) -> Result<u64, PutError>
    where
        S: Stream<Item = Result<Bytes, E>> + Unpin,
        E: std::fmt::Display,
    {
        let tmp = self.tmp_path();
        let result = async {
            let mut file = tokio::fs::File::create(&tmp).await?;
            let mut hasher = blake3::Hasher::new();
            let mut size = 0u64;
            while let Some(chunk) = stream.next().await {
                let chunk = chunk.map_err(|err| PutError::Body(err.to_string()))?;
                size += chunk.len() as u64;
                if size > max {
                    return Err(PutError::TooLarge(max));
                }
                hasher.update(&chunk);
                file.write_all(&chunk).await?;
            }
            let got = hasher.finalize().to_hex().to_string();
            if got != hash {
                return Err(PutError::Mismatch {
                    expected: hash.to_owned(),
                    got,
                });
            }
            file.sync_all().await?;
            drop(file);
            self.place(&tmp, hash).await?;
            Ok(size)
        }
        .await;
        if result.is_err() || tmp.exists() {
            let _ = tokio::fs::remove_file(&tmp).await;
        }
        result
    }

    /// Stores `data`, which must hash to `hash`.
    pub async fn put_bytes(&self, hash: &str, data: Bytes) -> Result<u64, PutError> {
        let max = data.len() as u64;
        let stream = futures_util::stream::iter([Ok::<_, io::Error>(data)]);
        self.put_stream(hash, stream, max).await
    }

    /// Stores a copy of `other`'s body of `hash`: a hard link where both
    /// are on one file system, else a copy (checked again).
    pub async fn link_from(&self, other: &Blobs, hash: &str) -> Result<u64, PutError> {
        let source = other.path(hash);
        let target = self.path(hash);
        if let Some(parent) = target.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        match tokio::fs::hard_link(&source, &target).await {
            Ok(()) => return Ok(tokio::fs::metadata(&target).await?.len()),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                return Ok(tokio::fs::metadata(&target).await?.len());
            }
            Err(_) => {}
        }
        let data = tokio::fs::read(&source).await?;
        self.put_bytes(hash, Bytes::from(data)).await
    }

    /// The whole body.
    pub async fn read(&self, hash: &str) -> io::Result<Vec<u8>> {
        tokio::fs::read(self.path(hash)).await
    }

    /// Removes a body (and nothing if it is not there).
    pub fn remove(&self, hash: &str) -> io::Result<()> {
        match std::fs::remove_file(self.path(hash)) {
            Err(err) if err.kind() != io::ErrorKind::NotFound => Err(err),
            _ => Ok(()),
        }
    }

    /// Every hash stored (for clean-ups).
    pub fn list(&self) -> io::Result<Vec<String>> {
        let mut out = Vec::new();
        for a in std::fs::read_dir(self.dir.join("blobs"))? {
            for b in std::fs::read_dir(a?.path())? {
                for file in std::fs::read_dir(b?.path())? {
                    let name = file?.file_name();
                    if let Some(name) = name.to_str()
                        && mycel_api::types::pages::check_hash(name).is_ok()
                    {
                        out.push(name.to_owned());
                    }
                }
            }
        }
        Ok(out)
    }

    fn tmp_path(&self) -> PathBuf {
        self.dir.join("tmp").join(Uuid::new_v4().to_string())
    }

    /// Renames a complete, checked file into place and syncs its directory.
    async fn place(&self, tmp: &Path, hash: &str) -> io::Result<()> {
        let target = self.path(hash);
        let parent = target.parent().expect("blob paths have a parent");
        tokio::fs::create_dir_all(parent).await?;
        tokio::fs::rename(tmp, &target).await?;
        // Best effort: the rename survives a crash once the directory is
        // synced; a lost rename only means the body is uploaded again.
        if let Ok(dir) = tokio::fs::File::open(parent).await {
            let _ = dir.sync_all().await;
        }
        Ok(())
    }
}

/// BLAKE3 of `data`, lowercase hex.
pub fn hash_hex(data: &[u8]) -> String {
    blake3::hash(data).to_hex().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp() -> (Blobs, PathBuf) {
        let dir = std::env::temp_dir().join(format!("mycel-blobs-{}", Uuid::new_v4()));
        (Blobs::open(&dir).unwrap(), dir)
    }

    #[tokio::test]
    async fn put_checks_hash_and_size() {
        let (blobs, dir) = temp();
        let data = Bytes::from_static(b"hello pages");
        let hash = hash_hex(&data);
        assert_eq!(blobs.put_bytes(&hash, data.clone()).await.unwrap(), 11);
        assert!(blobs.has(&hash));
        assert_eq!(blobs.read(&hash).await.unwrap(), b"hello pages");
        assert_eq!(blobs.list().unwrap(), vec![hash.clone()]);

        let wrong = hash_hex(b"other");
        assert!(matches!(
            blobs.put_bytes(&wrong, data.clone()).await,
            Err(PutError::Mismatch { .. })
        ));
        assert!(!blobs.has(&wrong));

        let chunks = futures_util::stream::iter([
            Ok::<_, io::Error>(Bytes::from_static(b"hello ")),
            Ok(Bytes::from_static(b"pages")),
        ]);
        assert!(matches!(
            blobs.put_stream(&hash, chunks, 5).await,
            Err(PutError::TooLarge(5))
        ));
        // Nothing left behind in tmp/.
        assert_eq!(std::fs::read_dir(dir.join("tmp")).unwrap().count(), 0);

        let (other, other_dir) = temp();
        assert_eq!(other.link_from(&blobs, &hash).await.unwrap(), 11);
        assert_eq!(other.link_from(&blobs, &hash).await.unwrap(), 11);
        assert_eq!(other.read(&hash).await.unwrap(), b"hello pages");
        blobs.remove(&hash).unwrap();
        blobs.remove(&hash).unwrap();
        assert!(!blobs.has(&hash));
        assert!(other.has(&hash));
        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(other_dir);
    }
}
