//! The store: bodies by content hash (BLAKE3), an index in redb, and small
//! hot bodies in RAM. An entry holds the identity body and the compressed
//! copies made from it (brotli, zstd, gzip), each a body of its own.
//!
//! Layout of the cache directory:
//!
//! - `index.redb`: the index (tables below)
//! - `blobs/ab/cd/<hash>`: one file per distinct body above [`MAX_INLINE`], immutable; smaller
//!   bodies live in the index
//! - `tmp/`: bodies being filled; emptied at start
//!
//! Index tables:
//!
//! - `urls`: URL key → the header names its responses vary by
//! - `entries`: entry key (URL key ‖ variant) → [`Meta`]
//! - `lru`: last access (big endian) ‖ entry key → (), oldest first
//! - `blobs`: hash → (references, size)
//! - `inline`: hash → body, for bodies up to [`MAX_INLINE`]
//! - `derived`: identity hash ‖ coding → hash of its compressed copy (zero when compressing does
//!   not pay), so a body is compressed once however many URLs serve it
//! - `tags`: site ‖ tag ‖ 0 ‖ entry key → (), from `Cache-Tag`
//! - `marks`: name → bytes (the index format; the caller's own marks)
//!
//! Writes go through one lock (redb has one writer anyway), so a body file
//! is never deleted while another write starts to use it. Nothing is
//! flushed to disk per write: [`Cache::maintain`] syncs the body files
//! written since its last run and then commits the index durably, every few
//! seconds. A crash loses at most those seconds; it cannot leave an entry
//! whose body is missing or half written.

use std::{
    collections::HashMap,
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{
        Mutex, MutexGuard,
        atomic::{AtomicU64, Ordering},
    },
};

use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use lru::LruCache;
use redb::{
    Database, Durability, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition,
    WriteTransaction,
};
use serde::{Deserialize, Serialize};
use tracing::{debug, warn};

use crate::{
    compress,
    key::{Accepted, Encoding, UrlKey, Variant, scope},
    policy::{self, Freshness, State},
};

const URLS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("urls");
const ENTRIES: TableDefinition<&[u8], &[u8]> = TableDefinition::new("entries");
const LRU: TableDefinition<&[u8], ()> = TableDefinition::new("lru");
const BLOBS: TableDefinition<&[u8; 32], (u64, u64)> = TableDefinition::new("blobs");
const TAGS: TableDefinition<&[u8], ()> = TableDefinition::new("tags");
const MARKS: TableDefinition<&str, &[u8]> = TableDefinition::new("marks");
const INLINE: TableDefinition<&[u8; 32], &[u8]> = TableDefinition::new("inline");
const DERIVED: TableDefinition<&[u8], &[u8; 32]> = TableDefinition::new("derived");

/// Bodies up to this size live in the index instead of files.
pub const MAX_INLINE: u64 = 16 * 1024;
/// Format of the index; another one is thrown away at open.
const FORMAT: &[u8] = b"2";
/// `derived` value for "compressing does not pay".
const NOT_WORTH: [u8; 32] = [0; 32];

/// Response header with the tags of a response (comma-separated), for
/// purges by tag. Not passed on to visitors.
pub const CACHE_TAG: HeaderName = HeaderName::from_static("cache-tag");
/// Tags per response beyond this are ignored.
const MAX_TAGS: usize = 64;
/// Longer tags are ignored.
const MAX_TAG_LEN: usize = 256;

/// Entries evicted per write transaction.
const EVICT_BATCH: usize = 256;

/// Cache directory and size limits.
#[derive(Debug, Clone)]
pub struct Config {
    pub dir: PathBuf,
    /// Bodies on disk, bytes. Eviction brings it down to 90 %.
    pub max_disk: u64,
    /// Bodies in RAM, bytes.
    pub max_ram: u64,
    /// Bigger responses are not stored.
    pub max_object: u64,
    /// Bodies up to this size are kept in RAM after a hit.
    pub max_ram_object: u64,
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("cache index: {0}")]
    Index(#[from] redb::Error),
    #[error("cache I/O: {0}")]
    Io(#[from] io::Error),
    #[error("larger than the cache's object limit ({0} bytes)")]
    TooLarge(u64),
    #[error("cache index: entry does not decode")]
    Corrupt,
    #[error("cannot decode the origin's {0:?} body: {1}")]
    Decode(Encoding, io::Error),
}

macro_rules! from_redb {
    ($($error:ty),*) => {
        $(impl From<$error> for Error {
            fn from(err: $error) -> Self {
                Self::Index(err.into())
            }
        })*
    };
}
from_redb!(
    redb::DatabaseError,
    redb::TransactionError,
    redb::TableError,
    redb::StorageError,
    redb::CommitError,
    redb::SetDurabilityError
);

/// A stored response without its body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Meta {
    pub status: u16,
    /// End-to-end headers as the origin sent them, minus `Content-Length`
    /// and `Age` (the edge sets both).
    pub headers: Vec<(String, Vec<u8>)>,
    pub blob: [u8; 32],
    pub size: u64,
    /// When the response came in (ms since the epoch).
    pub response_time: u64,
    /// Its age then (ms).
    pub initial_age: u64,
    pub freshness: Freshness,
    pub last_access: u64,
    /// From `Cache-Tag`.
    pub tags: Vec<String>,
    /// Compressed copies of the body, smallest first.
    pub variants: Vec<StoredVariant>,
    /// The coding the origin sent the body in (asked for again when
    /// revalidating, so its validators match).
    pub fetched_encoding: Encoding,
}

/// A compressed copy of an entry's body.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredVariant {
    pub encoding: Encoding,
    pub blob: [u8; 32],
    pub size: u64,
}

impl Meta {
    /// Current age in ms (RFC 9111 §4.2.3).
    pub fn age(&self, now: u64) -> u64 {
        self.initial_age
            .saturating_add(now.saturating_sub(self.response_time))
    }

    pub fn state(&self, now: u64) -> State {
        self.freshness.state(self.age(now))
    }

    pub fn status(&self) -> StatusCode {
        StatusCode::from_u16(self.status).unwrap_or(StatusCode::OK)
    }

    /// The smallest copy the visitor accepts: coding, body, size.
    pub fn choose(&self, accepted: Accepted) -> (Encoding, [u8; 32], u64) {
        self.variants
            .iter()
            .find(|v| accepted.contains(v.encoding))
            .map_or((Encoding::Identity, self.blob, self.size), |v| {
                (v.encoding, v.blob, v.size)
            })
    }

    fn bodies(&self) -> impl Iterator<Item = [u8; 32]> + '_ {
        std::iter::once(self.blob).chain(self.variants.iter().map(|v| v.blob))
    }

    pub fn header_map(&self) -> HeaderMap {
        let mut map = HeaderMap::with_capacity(self.headers.len());
        for (name, value) in &self.headers {
            if let (Ok(name), Ok(value)) = (
                HeaderName::from_bytes(name.as_bytes()),
                HeaderValue::from_bytes(value),
            ) {
                map.append(name, value);
            }
        }
        map
    }

    /// Takes the headers of a 304 into the stored ones (RFC 9111 §4.3.4):
    /// each field in the 304 replaces the stored field of that name.
    pub fn merge_not_modified(&mut self, not_modified: &HeaderMap) {
        let mut headers = self.header_map();
        for name in not_modified.keys() {
            if !keep_header(name) || *name == header::CONTENT_ENCODING {
                continue;
            }
            headers.remove(name);
            for value in not_modified.get_all(name) {
                headers.append(name.clone(), value.clone());
            }
        }
        self.headers = stored_headers(&headers);
    }
}

/// Whether a response header is stored with the body.
fn keep_header(name: &HeaderName) -> bool {
    !matches!(
        name.as_str(),
        "connection"
            | "keep-alive"
            | "proxy-connection"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
            | "content-length"
            | "age"
            | "cache-tag"
    )
}

/// The tags of a response: `Cache-Tag` values, comma-separated, trimmed,
/// deduplicated. No zero bytes (they end a tag in the index).
fn tags_of(headers: &HeaderMap) -> Vec<String> {
    let mut tags: Vec<String> = headers
        .get_all(CACHE_TAG)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(str::trim)
        .filter(|t| !t.is_empty() && t.len() <= MAX_TAG_LEN && !t.contains('\0'))
        .map(str::to_owned)
        .collect();
    tags.sort();
    tags.dedup();
    tags.truncate(MAX_TAGS);
    tags
}

fn tag_prefix(site: &[u8], tag: &str) -> Vec<u8> {
    let mut key = Vec::with_capacity(site.len() + tag.len() + 1);
    key.extend_from_slice(site);
    key.extend_from_slice(tag.as_bytes());
    key.push(0);
    key
}

/// The `tags` row of entry `key` (its site first) for `tag`.
fn tag_row(key: &[u8], tag: &str) -> Vec<u8> {
    let mut row = tag_prefix(&key[..16], tag);
    row.extend_from_slice(key);
    row
}

/// Headers stored for a body that was decoded from `fetched`: no
/// `Content-Encoding`, and a strong `ETag` turns weak (it named the encoded
/// bytes).
fn decoded_headers(headers: &HeaderMap, fetched: Encoding) -> Vec<(String, Vec<u8>)> {
    if fetched == Encoding::Identity {
        return stored_headers(headers);
    }
    let mut headers = headers.clone();
    headers.remove(header::CONTENT_ENCODING);
    if let Some(etag) = headers.get(header::ETAG)
        && !etag.as_bytes().starts_with(b"W/")
        && let Ok(weak) = HeaderValue::from_bytes(&[b"W/", etag.as_bytes()].concat())
    {
        headers.insert(header::ETAG, weak);
    }
    stored_headers(&headers)
}

fn stored_headers(headers: &HeaderMap) -> Vec<(String, Vec<u8>)> {
    headers
        .iter()
        .filter(|(name, _)| keep_header(name))
        .map(|(name, value)| (name.as_str().to_owned(), value.as_bytes().to_vec()))
        .collect()
}

/// A response to store, besides its body.
pub struct NewEntry<'a> {
    pub status: StatusCode,
    pub headers: &'a HeaderMap,
    pub freshness: Freshness,
    /// When the request to the origin went out (ms since the epoch).
    pub request_time: u64,
    /// When its response head came in.
    pub response_time: u64,
    /// The coding of the filled body (`Content-Encoding`); anything but
    /// identity is decoded at commit.
    pub encoding: Encoding,
}

/// A stored response found by [`Cache::lookup`].
pub struct Hit {
    /// Its entry key, for [`Cache::update`] after a revalidation.
    pub key: Vec<u8>,
    pub meta: Meta,
    /// The coding of `body`.
    pub encoding: Encoding,
    /// Bytes in `body`.
    pub size: u64,
    pub body: Body,
}

/// What [`Cache::link_variant`] and [`Cache::add_variant`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Derived {
    /// The entry has this copy now.
    Added,
    /// Compressing this body does not pay; nothing added.
    NotWorth,
    /// Not compressed yet: compress and call `add_variant`.
    Unknown,
    /// The entry is gone, holds another body now, or has this coding
    /// already.
    Gone,
}

pub enum Body {
    Ram(Bytes),
    /// The body file, positioned at 0; `Meta::size` bytes long.
    File(File),
}

/// A body on its way into the store. Dropped without
/// [`Cache::commit`], its temporary file is removed.
pub struct Fill {
    path: PathBuf,
    file: Option<File>,
    hasher: blake3::Hasher,
    size: u64,
    max: u64,
}

impl Fill {
    pub fn write(&mut self, chunk: &[u8]) -> Result<(), Error> {
        self.size += chunk.len() as u64;
        if self.size > self.max {
            return Err(Error::TooLarge(self.max));
        }
        self.hasher.update(chunk);
        self.file
            .as_mut()
            .expect("file is there until commit")
            .write_all(chunk)?;
        Ok(())
    }

    /// The temporary file; readers can follow it while it grows.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Bytes written so far.
    pub fn size(&self) -> u64 {
        self.size
    }
}

impl Drop for Fill {
    fn drop(&mut self) {
        if self.file.is_some() {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// What to purge.
#[derive(Debug, Clone, Copy)]
pub enum Scope<'a> {
    Site([u8; 16]),
    Host([u8; 16], &'a str),
    /// Every URL on the host whose path (and query) starts with this.
    Prefix([u8; 16], &'a str, &'a str),
    Url(&'a UrlKey),
    /// Every response of the site that carried this tag in `Cache-Tag`.
    Tag([u8; 16], &'a str),
    /// Everything.
    All,
}

impl Scope<'_> {
    /// The key prefix in `entries` (`None` for tags: they have their own
    /// table).
    fn prefix(&self) -> Option<Vec<u8>> {
        Some(match *self {
            Self::Site(site) => scope(site, None, None),
            Self::Host(site, host) => scope(site, Some(host), None),
            Self::Prefix(site, host, path) => scope(site, Some(host), Some(path)),
            Self::Url(url) => url.as_bytes().to_vec(),
            Self::All => Vec::new(),
            Self::Tag(..) => return None,
        })
    }
}

/// Numbers for logs and metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Usage {
    pub disk: u64,
    pub ram: u64,
    pub entries: u64,
}

struct Ram {
    bodies: LruCache<[u8; 32], Bytes>,
    used: u64,
}

pub struct Cache {
    config: Config,
    db: Database,
    write: Mutex<()>,
    disk_used: AtomicU64,
    ram: Mutex<Ram>,
    /// Entry key → last access, not yet in the index.
    accessed: Mutex<HashMap<Vec<u8>, u64>>,
    /// Body files written since the last [`Cache::maintain`], not synced.
    unsynced: Mutex<Vec<PathBuf>>,
}

impl Cache {
    /// Opens (or creates) the cache in `config.dir`. An index that cannot be
    /// opened is thrown away together with the bodies: a cache can always
    /// start empty.
    pub fn open(config: Config) -> Result<Self, Error> {
        let tmp = config.dir.join("tmp");
        if tmp.exists() {
            fs::remove_dir_all(&tmp)?;
        }
        fs::create_dir_all(&tmp)?;
        fs::create_dir_all(config.dir.join("blobs"))?;

        let index = config.dir.join("index.redb");
        let db = match Database::create(&index) {
            Ok(db) => db,
            // In use (another process or another `Cache`): not ours to reset.
            Err(
                err @ (redb::DatabaseError::DatabaseAlreadyOpen
                | redb::DatabaseError::LockProtocolMismatch),
            ) => return Err(err.into()),
            Err(err) => {
                warn!(
                    "cache index {} unusable, starting empty: {err}",
                    index.display()
                );
                fs::remove_file(&index)?;
                fs::remove_dir_all(config.dir.join("blobs"))?;
                fs::create_dir_all(config.dir.join("blobs"))?;
                Database::create(&index)?
            }
        };

        let format = {
            let txn = db.begin_write()?;
            let format = txn
                .open_table(MARKS)?
                .get("format")?
                .map(|v| v.value().to_vec());
            txn.commit()?;
            format
        };
        let db = if format.as_deref() == Some(FORMAT) {
            db
        } else {
            if format.is_some() {
                warn!("cache index has another format, starting empty");
            }
            drop(db);
            fs::remove_file(&index)?;
            fs::remove_dir_all(config.dir.join("blobs"))?;
            fs::create_dir_all(config.dir.join("blobs"))?;
            let db = Database::create(&index)?;
            let txn = db.begin_write()?;
            txn.open_table(MARKS)?.insert("format", FORMAT)?;
            txn.commit()?;
            db
        };

        let mut disk_used = 0;
        let mut known = std::collections::HashSet::new();
        {
            let txn = db.begin_write()?;
            {
                txn.open_table(URLS)?;
                txn.open_table(ENTRIES)?;
                txn.open_table(LRU)?;
                txn.open_table(TAGS)?;
                txn.open_table(MARKS)?;
                txn.open_table(INLINE)?;
                txn.open_table(DERIVED)?;
                let blobs = txn.open_table(BLOBS)?;
                for row in blobs.iter()? {
                    let (hash, value) = row?;
                    disk_used += value.value().1;
                    known.insert(*hash.value());
                }
            }
            txn.commit()?;
        }
        let orphans = remove_orphans(&config.dir.join("blobs"), &known)?;
        if orphans > 0 {
            debug!(orphans, "removed body files without index rows");
        }

        let ram = Ram {
            bodies: LruCache::unbounded(),
            used: 0,
        };
        Ok(Self {
            config,
            db,
            write: Mutex::new(()),
            disk_used: AtomicU64::new(disk_used),
            ram: Mutex::new(ram),
            accessed: Mutex::new(HashMap::new()),
            unsynced: Mutex::new(Vec::new()),
        })
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    /// The stored response for `url` that matches `request` (by its `Vary`),
    /// fresh or not ([`Meta::state`] tells), with the smallest copy of its
    /// body that `accepted` allows.
    pub fn lookup(
        &self,
        url: &UrlKey,
        request: &HeaderMap,
        now: u64,
        accepted: Accepted,
    ) -> Result<Option<Hit>, Error> {
        let txn = self.db.begin_read()?;
        let names: Vec<String> = {
            let urls = txn.open_table(URLS)?;
            let Some(names) = urls.get(url.as_bytes())? else {
                return Ok(None);
            };
            decode(names.value())?
        };
        let key = url.entry(&Variant::of(&names, request));
        let meta: Meta = {
            let entries = txn.open_table(ENTRIES)?;
            let Some(meta) = entries.get(key.as_slice())? else {
                return Ok(None);
            };
            decode(meta.value())?
        };
        drop(txn);

        let (encoding, blob, size) = meta.choose(accepted);
        let Some(body) = self.open_body(&blob, size)? else {
            warn!("cache body {} missing, dropping its entry", hex(&blob));
            self.forget(&key)?;
            return Ok(None);
        };
        lock(&self.accessed).insert(key.clone(), now);
        Ok(Some(Hit {
            key,
            meta,
            encoding,
            size,
            body,
        }))
    }

    /// A body: from the index (small ones), RAM or its file. `None` if it
    /// is gone.
    fn open_body(&self, hash: &[u8; 32], size: u64) -> Result<Option<Body>, Error> {
        if size <= MAX_INLINE {
            let txn = self.db.begin_read()?;
            let inline = txn.open_table(INLINE)?;
            return Ok(inline
                .get(hash)?
                .map(|v| Body::Ram(Bytes::copy_from_slice(v.value()))));
        }
        if let Some(bytes) = self.ram_get(hash) {
            return Ok(Some(Body::Ram(bytes)));
        }
        match File::open(self.blob_path(hash)) {
            Ok(file) => Ok(Some(self.maybe_to_ram(hash, size, file)?)),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err.into()),
        }
    }

    /// A whole body in memory (to compress it). `None` if it is gone.
    pub fn read_body(&self, hash: &[u8; 32], size: u64) -> Result<Option<Vec<u8>>, Error> {
        Ok(match self.open_body(hash, size)? {
            None => None,
            Some(Body::Ram(bytes)) => Some(bytes.to_vec()),
            Some(Body::File(mut file)) => {
                let mut out = Vec::with_capacity(usize::try_from(size).unwrap_or(0));
                file.read_to_end(&mut out)?;
                Some(out)
            }
        })
    }

    /// The header names the stored responses of `url` vary by; `None` if
    /// nothing is stored for it.
    pub fn vary_of(&self, url: &UrlKey) -> Result<Option<Vec<String>>, Error> {
        let txn = self.db.begin_read()?;
        let urls = txn.open_table(URLS)?;
        let Some(names) = urls.get(url.as_bytes())? else {
            return Ok(None);
        };
        Ok(Some(decode(names.value())?))
    }

    /// Starts storing a body.
    pub fn fill(&self) -> Result<Fill, Error> {
        let path = self.tmp_path("");
        let file = File::create(&path)?;
        Ok(Fill {
            path,
            file: Some(file),
            hasher: blake3::Hasher::new(),
            size: 0,
            max: self.config.max_object,
        })
    }

    /// Stores a complete body as the response for `url` in the variant
    /// `request` selects by `vary` (from [`crate::key::vary_names`]).
    /// Replaces what was stored there. Returns the entry key and what was
    /// stored.
    pub fn commit(
        &self,
        mut fill: Fill,
        url: &UrlKey,
        vary: &[String],
        request: &HeaderMap,
        entry: NewEntry<'_>,
    ) -> Result<(Vec<u8>, Meta), Error> {
        let mut file = fill.file.take().expect("file is there until commit");
        file.flush()?;
        drop(file);
        let (path, hash, size) = if entry.encoding == Encoding::Identity {
            (
                fill.path.clone(),
                *fill.hasher.finalize().as_bytes(),
                fill.size,
            )
        } else {
            // The encoded file is not needed after decoding, either way.
            let decoded = self.decode_fill(&fill.path, entry.encoding);
            let _ = fs::remove_file(&fill.path);
            decoded?
        };
        let now = policy::now();
        let meta = Meta {
            status: entry.status.as_u16(),
            headers: decoded_headers(entry.headers, entry.encoding),
            blob: hash,
            size,
            response_time: entry.response_time,
            initial_age: policy::initial_age(
                entry.headers,
                entry.request_time,
                entry.response_time,
            ),
            freshness: entry.freshness,
            last_access: now,
            tags: tags_of(entry.headers),
            variants: Vec::new(),
            fetched_encoding: entry.encoding,
        };
        let key = url.entry(&Variant::of(vary, request));
        let inline = self.inline_bytes(&path, size)?;

        let _write = lock(&self.write);
        let mut freed = Vec::new();
        let txn = self.begin_write(Durability::None)?;
        let added = self.put_body(&txn, &hash, size, &path, inline.as_deref())?;
        {
            let mut urls = txn.open_table(URLS)?;
            let old_names: Option<Vec<String>> = match urls.get(url.as_bytes())? {
                Some(names) => Some(decode(names.value())?),
                None => None,
            };
            if old_names.as_deref().is_some_and(|old| old != vary) {
                // The URL varies differently now: its old variants are
                // unreachable.
                remove_range(&txn, url.as_bytes(), &mut freed)?;
            }
            urls.insert(url.as_bytes(), encode(&vary.to_vec()).as_slice())?;
            drop(urls);

            remove_entry(&txn, &key, &mut freed)?;
            txn.open_table(ENTRIES)?
                .insert(key.as_slice(), encode(&meta).as_slice())?;
            txn.open_table(LRU)?
                .insert(lru_key(now, &key).as_slice(), ())?;
            let mut tags = txn.open_table(TAGS)?;
            for tag in &meta.tags {
                tags.insert(tag_row(&key, tag).as_slice(), ())?;
            }
        }
        txn.commit()?;
        self.disk_used.fetch_add(added, Ordering::Relaxed);
        self.delete_bodies(&freed);
        Ok((key, meta))
    }

    /// Decodes a filled body into a new temporary file: (path, hash, size).
    fn decode_fill(
        &self,
        path: &Path,
        encoding: Encoding,
    ) -> Result<(PathBuf, [u8; 32], u64), Error> {
        struct Hashing {
            file: io::BufWriter<File>,
            hasher: blake3::Hasher,
        }
        impl Write for Hashing {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                let n = self.file.write(buf)?;
                self.hasher.update(&buf[..n]);
                Ok(n)
            }
            fn flush(&mut self) -> io::Result<()> {
                self.file.flush()
            }
        }
        let out = self.tmp_path(".d");
        let mut writer = Hashing {
            file: io::BufWriter::new(File::create(&out)?),
            hasher: blake3::Hasher::new(),
        };
        let input = io::BufReader::new(File::open(path)?);
        let result = compress::decode(encoding, input, &mut writer, self.config.max_object)
            .and_then(|size| writer.flush().map(|()| size));
        match result {
            Ok(size) => Ok((out, *writer.hasher.finalize().as_bytes(), size)),
            Err(err) => {
                let _ = fs::remove_file(&out);
                Err(Error::Decode(encoding, err))
            }
        }
    }

    /// A small body's bytes (it goes into the index); its file is removed.
    fn inline_bytes(&self, path: &Path, size: u64) -> Result<Option<Vec<u8>>, Error> {
        if size > MAX_INLINE {
            return Ok(None);
        }
        let bytes = fs::read(path)?;
        let _ = fs::remove_file(path);
        Ok(Some(bytes))
    }

    /// Takes one more reference on body `hash` inside `txn`: a new body
    /// goes into the index (`inline`) or from `path` to its place (synced
    /// by the next `maintain`); a known one just counts up and `path` is
    /// deleted. Returns the bytes newly on disk. Call with the write lock.
    fn put_body(
        &self,
        txn: &WriteTransaction,
        hash: &[u8; 32],
        size: u64,
        path: &Path,
        inline: Option<&[u8]>,
    ) -> Result<u64, Error> {
        let mut blobs = txn.open_table(BLOBS)?;
        let known = blobs.get(hash)?.map(|row| row.value().0);
        blobs.insert(hash, (known.unwrap_or(0) + 1, size))?;
        if known.is_some() {
            if inline.is_none() {
                let _ = fs::remove_file(path);
            }
            return Ok(0);
        }
        match inline {
            Some(bytes) => {
                txn.open_table(INLINE)?.insert(hash, bytes)?;
            }
            None => {
                let target = self.blob_path(hash);
                fs::create_dir_all(target.parent().expect("blob paths have a parent"))?;
                fs::rename(path, &target)?;
                lock(&self.unsynced).push(target);
            }
        }
        Ok(size)
    }

    /// Gives entry `key` the compressed copy of `identity` in `encoding`
    /// that an equal body got already, if any.
    pub fn link_variant(
        &self,
        key: &[u8],
        identity: &[u8; 32],
        encoding: Encoding,
    ) -> Result<Derived, Error> {
        let _write = lock(&self.write);
        let txn = self.begin_write(Durability::None)?;
        let known = txn
            .open_table(DERIVED)?
            .get(derived_key(identity, encoding).as_slice())?
            .map(|v| *v.value());
        let result = match known {
            None => Derived::Unknown,
            Some(NOT_WORTH) => Derived::NotWorth,
            Some(hash) => {
                let size = txn.open_table(BLOBS)?.get(&hash)?.map(|row| row.value().1);
                match size {
                    // The copy was evicted meanwhile.
                    None => Derived::Unknown,
                    Some(size) => {
                        let attached = attach_variant(&txn, key, identity, encoding, hash, size)?;
                        if attached == Derived::Added {
                            let mut blobs = txn.open_table(BLOBS)?;
                            let refs = blobs.get(&hash)?.map_or(0, |row| row.value().0);
                            blobs.insert(&hash, (refs + 1, size))?;
                        }
                        attached
                    }
                }
            }
        };
        txn.commit()?;
        Ok(result)
    }

    /// Stores a compressed copy of `identity` for entry `key`; `None` records
    /// that compressing it in `encoding` does not pay.
    pub fn add_variant(
        &self,
        key: &[u8],
        identity: &[u8; 32],
        encoding: Encoding,
        bytes: Option<Vec<u8>>,
    ) -> Result<Derived, Error> {
        let Some(bytes) = bytes else {
            let _write = lock(&self.write);
            let txn = self.begin_write(Durability::None)?;
            txn.open_table(DERIVED)?
                .insert(derived_key(identity, encoding).as_slice(), &NOT_WORTH)?;
            txn.commit()?;
            return Ok(Derived::NotWorth);
        };
        let hash = *blake3::hash(&bytes).as_bytes();
        let size = bytes.len() as u64;
        let path = self.tmp_path(".v");
        let inline = if size <= MAX_INLINE {
            Some(bytes)
        } else {
            fs::write(&path, &bytes)?;
            None
        };

        let _write = lock(&self.write);
        let txn = self.begin_write(Durability::None)?;
        let attached = attach_variant(&txn, key, identity, encoding, hash, size)?;
        let added = if attached == Derived::Added {
            self.put_body(&txn, &hash, size, &path, inline.as_deref())?
        } else {
            let _ = fs::remove_file(&path);
            0
        };
        txn.open_table(DERIVED)?
            .insert(derived_key(identity, encoding).as_slice(), &hash)?;
        txn.commit()?;
        self.disk_used.fetch_add(added, Ordering::Relaxed);
        Ok(attached)
    }

    /// Changes a stored entry (after a revalidation). `None` if it is gone.
    pub fn update(
        &self,
        key: &[u8],
        change: impl FnOnce(&mut Meta),
    ) -> Result<Option<Meta>, Error> {
        let _write = lock(&self.write);
        let txn = self.begin_write(Durability::None)?;
        let meta = {
            let mut entries = txn.open_table(ENTRIES)?;
            let Some(old) = entries.get(key)? else {
                return Ok(None);
            };
            let mut meta: Meta = decode(old.value())?;
            drop(old);
            let last_access = meta.last_access;
            change(&mut meta);
            // The LRU row belongs to `last_access`; keep them in step.
            meta.last_access = last_access;
            entries.insert(key, encode(&meta).as_slice())?;
            meta
        };
        txn.commit()?;
        Ok(Some(meta))
    }

    /// Removes everything in `scope`. Returns the number of entries removed.
    pub fn purge(&self, scope: Scope<'_>) -> Result<u64, Error> {
        let _write = lock(&self.write);
        let mut freed = Vec::new();
        let txn = self.begin_write(Durability::None)?;
        let removed = match scope.prefix() {
            Some(prefix) => {
                let removed = remove_range(&txn, &prefix, &mut freed)?;
                let mut urls = txn.open_table(URLS)?;
                for key in keys_with_prefix(&urls, &prefix)? {
                    urls.remove(key.as_slice())?;
                }
                removed
            }
            None => {
                let Scope::Tag(site, tag) = scope else {
                    unreachable!("only tags have no prefix")
                };
                let prefix = tag_prefix(&site, tag);
                let keys: Vec<Vec<u8>> = txn
                    .open_table(TAGS)?
                    .range::<&[u8]>(prefix.as_slice()..)?
                    .map_while(|row| {
                        let row = row.ok()?.0.value().to_vec();
                        row.strip_prefix(prefix.as_slice()).map(<[u8]>::to_vec)
                    })
                    .collect();
                let mut removed = 0;
                for key in &keys {
                    if remove_entry(&txn, key, &mut freed)? {
                        removed += 1;
                    }
                }
                removed
            }
        };
        txn.commit()?;
        self.delete_bodies(&freed);
        Ok(removed)
    }

    /// Housekeeping, every few seconds: records accesses in the LRU order,
    /// evicts the least recently used entries while the disk is over its
    /// limit, and makes all commits so far durable.
    pub fn maintain(&self) -> Result<u64, Error> {
        let accessed = std::mem::take(&mut *lock(&self.accessed));
        let _write = lock(&self.write);
        // Bodies first: the durable commit below must not name a body that
        // a crash could lose. Under the write lock, so no commit slips in
        // between.
        self.sync_bodies();
        let txn = self.begin_write(Durability::Immediate)?;
        {
            let mut entries = txn.open_table(ENTRIES)?;
            let mut lru = txn.open_table(LRU)?;
            for (key, at) in accessed {
                let Some(row) = entries.get(key.as_slice())? else {
                    continue;
                };
                let mut meta: Meta = decode(row.value())?;
                drop(row);
                if meta.last_access >= at {
                    continue;
                }
                lru.remove(lru_key(meta.last_access, &key).as_slice())?;
                meta.last_access = at;
                lru.insert(lru_key(at, &key).as_slice(), ())?;
                entries.insert(key.as_slice(), encode(&meta).as_slice())?;
            }
        }
        txn.commit()?;
        drop(_write);
        self.evict()
    }

    /// Evicts down to 90 % of `max_disk` if the disk is over it.
    fn evict(&self) -> Result<u64, Error> {
        if self.disk_used.load(Ordering::Relaxed) <= self.config.max_disk {
            return Ok(0);
        }
        let target = self.config.max_disk / 10 * 9;
        let mut evicted = 0;
        while self.disk_used.load(Ordering::Relaxed) > target {
            let _write = lock(&self.write);
            let mut freed = Vec::new();
            let txn = self.begin_write(Durability::None)?;
            let oldest: Vec<Vec<u8>> = txn
                .open_table(LRU)?
                .iter()?
                .take(EVICT_BATCH)
                .filter_map(|row| Some(row.ok()?.0.value()[8..].to_vec()))
                .collect();
            if oldest.is_empty() {
                break;
            }
            let used = self.disk_used.load(Ordering::Relaxed);
            for key in &oldest {
                remove_entry(&txn, key, &mut freed)?;
                evicted += 1;
                let freed_bytes: u64 = freed.iter().map(|(_, size)| size).sum();
                if used.saturating_sub(freed_bytes) <= target {
                    break;
                }
            }
            txn.commit()?;
            self.delete_bodies(&freed);
        }
        debug!(
            evicted,
            disk = self.disk_used.load(Ordering::Relaxed),
            "cache eviction"
        );
        Ok(evicted)
    }

    /// A value the caller stored with [`Cache::set_mark`].
    pub fn mark(&self, name: &str) -> Result<Option<Vec<u8>>, Error> {
        let txn = self.db.begin_read()?;
        let marks = txn.open_table(MARKS)?;
        Ok(marks.get(name)?.map(|v| v.value().to_vec()))
    }

    /// Stores a small value next to the index (durable with the next
    /// [`Cache::maintain`], in order with the changes before it).
    pub fn set_mark(&self, name: &str, value: &[u8]) -> Result<(), Error> {
        let _write = lock(&self.write);
        let txn = self.begin_write(Durability::None)?;
        txn.open_table(MARKS)?.insert(name, value)?;
        txn.commit()?;
        Ok(())
    }

    pub fn usage(&self) -> Result<Usage, Error> {
        let entries = self.db.begin_read()?.open_table(ENTRIES)?.len()?;
        Ok(Usage {
            disk: self.disk_used.load(Ordering::Relaxed),
            ram: lock(&self.ram).used,
            entries,
        })
    }

    /// Drops one entry (its body file is gone).
    fn forget(&self, key: &[u8]) -> Result<(), Error> {
        let _write = lock(&self.write);
        let mut freed = Vec::new();
        let txn = self.begin_write(Durability::None)?;
        remove_entry(&txn, key, &mut freed)?;
        txn.commit()?;
        self.delete_bodies(&freed);
        Ok(())
    }

    /// Syncs the body files written since the last call, and their
    /// directories (for the renames).
    fn sync_bodies(&self) {
        let paths = std::mem::take(&mut *lock(&self.unsynced));
        let mut dirs = std::collections::BTreeSet::new();
        for path in paths {
            match File::open(&path).and_then(|f| f.sync_data()) {
                Ok(()) => {}
                // Evicted or purged meanwhile.
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) => warn!("cache sync {}: {err}", path.display()),
            }
            if let Some(dir) = path.parent() {
                dirs.insert(dir.to_owned());
            }
        }
        for dir in dirs {
            if let Err(err) = File::open(&dir).and_then(|d| d.sync_all()) {
                warn!("cache sync {}: {err}", dir.display());
            }
        }
    }

    fn begin_write(&self, durability: Durability) -> Result<WriteTransaction, Error> {
        let mut txn = self.db.begin_write()?;
        txn.set_durability(durability)?;
        Ok(txn)
    }

    /// A new file name under `tmp/`, ending in `suffix`.
    fn tmp_path(&self, suffix: &str) -> PathBuf {
        let name = format!("{:016x}{:016x}{suffix}", rand_u64(), rand_u64());
        self.config.dir.join("tmp").join(name)
    }

    /// Deletes the files of bodies no entry refers to any more. Called with
    /// the write lock held, after the commit that freed them.
    fn delete_bodies(&self, freed: &[([u8; 32], u64)]) {
        let mut ram = lock(&self.ram);
        for (hash, size) in freed {
            if let Some(bytes) = ram.bodies.pop(hash) {
                ram.used -= bytes.len() as u64;
            }
            self.disk_used.fetch_sub(*size, Ordering::Relaxed);
            if *size <= MAX_INLINE {
                continue;
            }
            if let Err(err) = fs::remove_file(self.blob_path(hash))
                && err.kind() != io::ErrorKind::NotFound
            {
                warn!("cache body {}: {err}", hex(hash));
            }
        }
    }

    fn blob_path(&self, hash: &[u8; 32]) -> PathBuf {
        let hex = hex(hash);
        self.config
            .dir
            .join("blobs")
            .join(&hex[0..2])
            .join(&hex[2..4])
            .join(hex)
    }

    fn ram_get(&self, hash: &[u8; 32]) -> Option<Bytes> {
        lock(&self.ram).bodies.get(hash).cloned()
    }

    /// Small bodies go to RAM on their first hit and are served from there.
    fn maybe_to_ram(&self, hash: &[u8; 32], size: u64, mut file: File) -> Result<Body, Error> {
        if size > self.config.max_ram_object || size > self.config.max_ram {
            return Ok(Body::File(file));
        }
        let mut buf = Vec::with_capacity(usize::try_from(size).unwrap_or(0));
        file.read_to_end(&mut buf)?;
        let bytes = Bytes::from(buf);
        let mut ram = lock(&self.ram);
        if let Some(old) = ram.bodies.put(*hash, bytes.clone()) {
            ram.used -= old.len() as u64;
        }
        ram.used += bytes.len() as u64;
        while ram.used > self.config.max_ram {
            let Some((_, old)) = ram.bodies.pop_lru() else {
                break;
            };
            ram.used -= old.len() as u64;
        }
        Ok(Body::Ram(bytes))
    }
}

/// Removes the entry `key` inside `txn`; bodies left without references go
/// to `freed`.
fn remove_entry(
    txn: &WriteTransaction,
    key: &[u8],
    freed: &mut Vec<([u8; 32], u64)>,
) -> Result<bool, Error> {
    let meta: Meta = {
        let mut entries = txn.open_table(ENTRIES)?;
        let Some(old) = entries.remove(key)? else {
            return Ok(false);
        };
        decode(old.value())?
    };
    txn.open_table(LRU)?
        .remove(lru_key(meta.last_access, key).as_slice())?;
    let mut tags = txn.open_table(TAGS)?;
    for tag in &meta.tags {
        tags.remove(tag_row(key, tag).as_slice())?;
    }
    drop(tags);
    for hash in meta.bodies() {
        release(txn, &hash, freed)?;
    }
    Ok(true)
}

/// Drops one reference on body `hash`; the last one frees it (its inline
/// bytes and, for an identity body, what was derived from it).
fn release(
    txn: &WriteTransaction,
    hash: &[u8; 32],
    freed: &mut Vec<([u8; 32], u64)>,
) -> Result<(), Error> {
    let mut blobs = txn.open_table(BLOBS)?;
    let row = blobs.get(hash)?.map(|row| row.value());
    match row {
        Some((refs, size)) if refs > 1 => {
            blobs.insert(hash, (refs - 1, size))?;
        }
        Some((_, size)) => {
            blobs.remove(hash)?;
            if size <= MAX_INLINE {
                txn.open_table(INLINE)?.remove(hash)?;
            }
            let mut derived = txn.open_table(DERIVED)?;
            for encoding in crate::key::COMPRESSED {
                derived.remove(derived_key(hash, encoding).as_slice())?;
            }
            freed.push((*hash, size));
        }
        None => {}
    }
    Ok(())
}

/// Adds a compressed copy to entry `key` if it still holds `identity` and
/// lacks that coding. Does not touch the body's references.
fn attach_variant(
    txn: &WriteTransaction,
    key: &[u8],
    identity: &[u8; 32],
    encoding: Encoding,
    hash: [u8; 32],
    size: u64,
) -> Result<Derived, Error> {
    let mut entries = txn.open_table(ENTRIES)?;
    let Some(row) = entries.get(key)? else {
        return Ok(Derived::Gone);
    };
    let mut meta: Meta = decode(row.value())?;
    drop(row);
    if meta.blob != *identity {
        return Ok(Derived::Gone);
    }
    if meta.variants.iter().any(|v| v.encoding == encoding) {
        return Ok(Derived::Gone);
    }
    meta.variants.push(StoredVariant {
        encoding,
        blob: hash,
        size,
    });
    meta.variants.sort_by_key(|v| v.size);
    entries.insert(key, encode(&meta).as_slice())?;
    Ok(Derived::Added)
}

fn derived_key(identity: &[u8; 32], encoding: Encoding) -> Vec<u8> {
    let mut key = identity.to_vec();
    key.extend_from_slice(encoding.as_str().as_bytes());
    key
}

/// The keys of `table` that start with `prefix`, in order.
fn keys_with_prefix<V: redb::Value + 'static>(
    table: &impl ReadableTable<&'static [u8], V>,
    prefix: &[u8],
) -> Result<Vec<Vec<u8>>, Error> {
    Ok(table
        .range::<&[u8]>(prefix..)?
        .map_while(|row| {
            let key = row.ok()?.0.value().to_vec();
            key.starts_with(prefix).then_some(key)
        })
        .collect())
}

/// Removes every entry whose key starts with `prefix`.
fn remove_range(
    txn: &WriteTransaction,
    prefix: &[u8],
    freed: &mut Vec<([u8; 32], u64)>,
) -> Result<u64, Error> {
    let keys = keys_with_prefix(&txn.open_table(ENTRIES)?, prefix)?;
    for key in &keys {
        remove_entry(txn, key, freed)?;
    }
    Ok(keys.len() as u64)
}

/// Deletes body files the index does not know (a crash between the rename
/// and the commit). Returns how many.
fn remove_orphans(blobs: &Path, known: &std::collections::HashSet<[u8; 32]>) -> io::Result<u64> {
    let mut removed = 0;
    for a in fs::read_dir(blobs)? {
        let a = a?.path();
        if !a.is_dir() {
            continue;
        }
        for b in fs::read_dir(&a)? {
            let b = b?.path();
            if !b.is_dir() {
                continue;
            }
            for file in fs::read_dir(&b)? {
                let path = file?.path();
                let hash = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .and_then(|n| blake3::Hash::from_hex(n).ok());
                if hash.is_none_or(|h| !known.contains(h.as_bytes())) {
                    fs::remove_file(&path)?;
                    removed += 1;
                }
            }
        }
    }
    Ok(removed)
}

fn lru_key(at: u64, key: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + key.len());
    out.extend_from_slice(&at.to_be_bytes());
    out.extend_from_slice(key);
    out
}

fn hex(hash: &[u8; 32]) -> String {
    blake3::Hash::from_bytes(*hash).to_hex().to_string()
}

fn encode<T: Serialize>(value: &T) -> Vec<u8> {
    postcard::to_stdvec(value).expect("index values serialize")
}

fn decode<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> Result<T, Error> {
    postcard::from_bytes(bytes).map_err(|_| Error::Corrupt)
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Names for temporary files; no need for a real RNG.
fn rand_u64() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
    hasher.write_u64(policy::now());
    hasher.finish()
}

#[cfg(test)]
mod tests {
    use std::io::Read;

    use super::*;

    const SITE_A: [u8; 16] = [1; 16];
    const SITE_B: [u8; 16] = [2; 16];
    const MIB: u64 = 1024 * 1024;

    struct Dir(PathBuf);

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn dir() -> Dir {
        Dir(std::env::temp_dir().join(format!("mycel-cache-{}", uuid::Uuid::new_v4())))
    }

    fn config(dir: &Dir, max_disk: u64) -> Config {
        Config {
            dir: dir.0.clone(),
            max_disk,
            max_ram: MIB,
            max_object: MIB,
            max_ram_object: 64 * 1024,
        }
    }

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.append(*name, HeaderValue::from_str(value).unwrap());
        }
        map
    }

    fn store(
        cache: &Cache,
        url: &UrlKey,
        body: &[u8],
        response: &HeaderMap,
        request: &HeaderMap,
    ) -> Vec<u8> {
        let mut fill = cache.fill().unwrap();
        fill.write(body).unwrap();
        let now = policy::now();
        let vary = crate::key::vary_names(response).unwrap();
        cache
            .commit(
                fill,
                url,
                &vary,
                request,
                NewEntry {
                    status: StatusCode::OK,
                    headers: response,
                    freshness: Freshness {
                        lifetime: 60_000,
                        stale_while_revalidate: 0,
                        stale_if_error: 0,
                    },
                    request_time: now,
                    response_time: now,
                    encoding: Encoding::Identity,
                },
            )
            .unwrap()
            .0
    }

    fn body(hit: Hit) -> Vec<u8> {
        match hit.body {
            Body::Ram(bytes) => bytes.to_vec(),
            Body::File(mut file) => {
                let mut out = Vec::new();
                file.read_to_end(&mut out).unwrap();
                out
            }
        }
    }

    fn get(cache: &Cache, url: &UrlKey, request: &HeaderMap) -> Option<Vec<u8>> {
        cache
            .lookup(url, request, policy::now(), Accepted::default())
            .unwrap()
            .map(body)
    }

    /// Distinct bodies in the index (inline or files).
    fn bodies(cache: &Cache) -> u64 {
        let txn = cache.db.begin_read().unwrap();
        txn.open_table(BLOBS).unwrap().len().unwrap()
    }

    fn files(dir: &Dir) -> usize {
        fn count(path: &Path) -> usize {
            fs::read_dir(path)
                .unwrap()
                .map(|e| {
                    let p = e.unwrap().path();
                    if p.is_dir() { count(&p) } else { 1 }
                })
                .sum()
        }
        count(&dir.0.join("blobs"))
    }

    #[test]
    fn round_trip_and_headers() {
        let dir = dir();
        let cache = Cache::open(config(&dir, 10 * MIB)).unwrap();
        let url = UrlKey::new(SITE_A, "a.example", "/index.html");
        let response = headers(&[
            ("content-type", "text/html"),
            ("content-length", "5"),
            ("connection", "close"),
            ("etag", "\"v1\""),
        ]);
        store(&cache, &url, b"hello", &response, &HeaderMap::new());

        let hit = cache
            .lookup(&url, &HeaderMap::new(), policy::now(), Accepted::default())
            .unwrap()
            .unwrap();
        assert_eq!(hit.meta.state(policy::now()), State::Fresh);
        assert_eq!(hit.meta.size, 5);
        let stored = hit.meta.header_map();
        assert_eq!(stored["content-type"], "text/html");
        assert_eq!(stored["etag"], "\"v1\"");
        assert!(!stored.contains_key("content-length"));
        assert!(!stored.contains_key("connection"));
        assert_eq!(body(hit), b"hello");
        assert_eq!(
            get(
                &cache,
                &UrlKey::new(SITE_A, "a.example", "/other"),
                &HeaderMap::new()
            ),
            None
        );
    }

    #[test]
    fn same_body_is_stored_once() {
        let dir = dir();
        let cache = Cache::open(config(&dir, 10 * MIB)).unwrap();
        let a = UrlKey::new(SITE_A, "a.example", "/lib.js");
        let b = UrlKey::new(SITE_B, "b.example", "/vendor/lib.js");
        store(
            &cache,
            &a,
            b"same bytes",
            &HeaderMap::new(),
            &HeaderMap::new(),
        );
        store(
            &cache,
            &b,
            b"same bytes",
            &HeaderMap::new(),
            &HeaderMap::new(),
        );
        assert_eq!(bodies(&cache), 1);
        assert_eq!(cache.usage().unwrap().disk, 10);
        assert_eq!(cache.usage().unwrap().entries, 2);

        assert_eq!(cache.purge(Scope::Site(SITE_A)).unwrap(), 1);
        assert_eq!(bodies(&cache), 1);
        assert_eq!(
            get(&cache, &b, &HeaderMap::new()).as_deref(),
            Some(&b"same bytes"[..])
        );
        assert_eq!(cache.purge(Scope::Url(&b)).unwrap(), 1);
        assert_eq!(bodies(&cache), 0);
        assert_eq!(cache.usage().unwrap().disk, 0);
    }

    #[test]
    fn replacing_frees_the_old_body() {
        let dir = dir();
        let cache = Cache::open(config(&dir, 10 * MIB)).unwrap();
        let url = UrlKey::new(SITE_A, "a.example", "/");
        store(&cache, &url, b"one", &HeaderMap::new(), &HeaderMap::new());
        store(&cache, &url, b"two!", &HeaderMap::new(), &HeaderMap::new());
        assert_eq!(
            get(&cache, &url, &HeaderMap::new()).as_deref(),
            Some(&b"two!"[..])
        );
        assert_eq!(bodies(&cache), 1);
        assert_eq!(cache.usage().unwrap().disk, 4);
        // Same body again: nothing freed, nothing added.
        store(&cache, &url, b"two!", &HeaderMap::new(), &HeaderMap::new());
        assert_eq!(bodies(&cache), 1);
        assert_eq!(cache.usage().unwrap().disk, 4);
    }

    #[test]
    fn variants() {
        let dir = dir();
        let cache = Cache::open(config(&dir, 10 * MIB)).unwrap();
        let url = UrlKey::new(SITE_A, "a.example", "/app.js");
        let vary = headers(&[("vary", "Accept-Encoding")]);
        let br = headers(&[("accept-encoding", "gzip, br")]);
        let plain = HeaderMap::new();
        store(&cache, &url, b"brotli", &vary, &br);
        store(&cache, &url, b"identity", &vary, &plain);
        assert_eq!(get(&cache, &url, &br).as_deref(), Some(&b"brotli"[..]));
        assert_eq!(get(&cache, &url, &plain).as_deref(), Some(&b"identity"[..]));
        assert_eq!(
            get(&cache, &url, &headers(&[("accept-encoding", "gzip")])),
            None
        );

        // The origin stops varying: the old variants go.
        store(&cache, &url, b"one for all", &HeaderMap::new(), &plain);
        assert_eq!(cache.usage().unwrap().entries, 1);
        assert_eq!(get(&cache, &url, &br).as_deref(), Some(&b"one for all"[..]));
        assert_eq!(bodies(&cache), 1);
    }

    #[test]
    fn purge_scopes() {
        let dir = dir();
        let cache = Cache::open(config(&dir, 10 * MIB)).unwrap();
        let none = HeaderMap::new();
        let urls = [
            UrlKey::new(SITE_A, "a.example", "/img/1.png"),
            UrlKey::new(SITE_A, "a.example", "/img/2.png"),
            UrlKey::new(SITE_A, "a.example", "/css/site.css"),
            UrlKey::new(SITE_A, "www.a.example", "/img/1.png"),
            UrlKey::new(SITE_B, "b.example", "/img/1.png"),
        ];
        for (i, url) in urls.iter().enumerate() {
            store(&cache, url, format!("body {i}").as_bytes(), &none, &none);
        }
        assert_eq!(
            cache
                .purge(Scope::Prefix(SITE_A, "a.example", "/img/"))
                .unwrap(),
            2
        );
        assert_eq!(
            cache.purge(Scope::Host(SITE_A, "www.a.example")).unwrap(),
            1
        );
        assert!(get(&cache, &urls[2], &none).is_some());
        assert_eq!(cache.purge(Scope::Site(SITE_A)).unwrap(), 1);
        assert!(get(&cache, &urls[4], &none).is_some());
        assert_eq!(cache.usage().unwrap().entries, 1);
        assert_eq!(bodies(&cache), 1);
        // The URL table follows: a later store does not find stale Vary names.
        store(&cache, &urls[0], b"again", &none, &none);
        assert_eq!(get(&cache, &urls[0], &none).as_deref(), Some(&b"again"[..]));
    }

    #[test]
    fn eviction_keeps_recently_used() {
        let dir = dir();
        // Room for 4 bodies of 1000 bytes; eviction goes down to 90 %.
        let cache = Cache::open(config(&dir, 4_000)).unwrap();
        let none = HeaderMap::new();
        let urls: Vec<UrlKey> = (0..4)
            .map(|i| UrlKey::new(SITE_A, "a.example", &format!("/{i}")))
            .collect();
        for (i, url) in urls.iter().enumerate() {
            store(&cache, url, &[i as u8; 1000], &none, &none);
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        // Touch /0 so /1 is now the least recently used.
        std::thread::sleep(std::time::Duration::from_millis(2));
        assert!(get(&cache, &urls[0], &none).is_some());
        assert_eq!(cache.maintain().unwrap(), 0);

        store(
            &cache,
            &UrlKey::new(SITE_A, "a.example", "/4"),
            &[9; 1000],
            &none,
            &none,
        );
        assert_eq!(cache.maintain().unwrap(), 2);
        assert!(get(&cache, &urls[0], &none).is_some());
        assert!(get(&cache, &urls[1], &none).is_none());
        assert!(get(&cache, &urls[2], &none).is_none());
        assert!(get(&cache, &urls[3], &none).is_some());
        assert_eq!(cache.usage().unwrap().disk, 3_000);
        assert_eq!(bodies(&cache), 3);
    }

    #[test]
    fn survives_a_restart() {
        let dir = dir();
        let url = UrlKey::new(SITE_A, "a.example", "/");
        {
            let cache = Cache::open(config(&dir, 10 * MIB)).unwrap();
            store(&cache, &url, b"kept", &HeaderMap::new(), &HeaderMap::new());
            cache.maintain().unwrap();
            // A fill that never finished.
            let mut fill = cache.fill().unwrap();
            fill.write(b"partial").unwrap();
            std::mem::forget(fill);
        }
        // A body file the index does not know.
        let orphan = dir.0.join("blobs/00/00").join("0".repeat(64));
        fs::create_dir_all(orphan.parent().unwrap()).unwrap();
        fs::write(&orphan, b"orphan").unwrap();

        let cache = Cache::open(config(&dir, 10 * MIB)).unwrap();
        assert_eq!(
            get(&cache, &url, &HeaderMap::new()).as_deref(),
            Some(&b"kept"[..])
        );
        assert_eq!(cache.usage().unwrap().disk, 4);
        assert!(!orphan.exists());
        assert_eq!(fs::read_dir(dir.0.join("tmp")).unwrap().count(), 0);
    }

    #[test]
    fn broken_index_starts_empty() {
        let dir = dir();
        fs::create_dir_all(&dir.0).unwrap();
        fs::write(dir.0.join("index.redb"), b"not a database").unwrap();
        let cache = Cache::open(config(&dir, 10 * MIB)).unwrap();
        assert_eq!(cache.usage().unwrap().entries, 0);
    }

    #[test]
    fn open_twice_is_refused_and_keeps_the_cache() {
        let dir = dir();
        let url = UrlKey::new(SITE_A, "a.example", "/");
        let first = Cache::open(config(&dir, 10 * MIB)).unwrap();
        store(&first, &url, b"kept", &HeaderMap::new(), &HeaderMap::new());
        assert!(Cache::open(config(&dir, 10 * MIB)).is_err());
        assert_eq!(
            get(&first, &url, &HeaderMap::new()).as_deref(),
            Some(&b"kept"[..])
        );
    }

    #[test]
    fn missing_body_drops_the_entry() {
        let dir = dir();
        let cache = Cache::open(config(&dir, 10 * MIB)).unwrap();
        let url = UrlKey::new(SITE_A, "a.example", "/gone");
        store(
            &cache,
            &url,
            &vec![7; 20 * 1024],
            &HeaderMap::new(),
            &HeaderMap::new(),
        );
        fs::remove_dir_all(dir.0.join("blobs")).unwrap();
        fs::create_dir_all(dir.0.join("blobs")).unwrap();
        assert_eq!(get(&cache, &url, &HeaderMap::new()), None);
        assert_eq!(cache.usage().unwrap().entries, 0);
        assert_eq!(cache.usage().unwrap().disk, 0);
    }

    #[test]
    fn object_limit() {
        let dir = dir();
        let cache = Cache::open(config(&dir, 10 * MIB)).unwrap();
        let mut fill = cache.fill().unwrap();
        fill.write(&vec![0; MIB as usize]).unwrap();
        assert!(matches!(fill.write(b"x"), Err(Error::TooLarge(_))));
        let path = fill.path().to_owned();
        drop(fill);
        assert!(!path.exists());
    }

    #[test]
    fn revalidation_updates_headers() {
        let dir = dir();
        let cache = Cache::open(config(&dir, 10 * MIB)).unwrap();
        let url = UrlKey::new(SITE_A, "a.example", "/");
        let response = headers(&[
            ("etag", "\"v1\""),
            ("cache-control", "max-age=60"),
            ("x-a", "1"),
        ]);
        let key = store(&cache, &url, b"body", &response, &HeaderMap::new());
        let not_modified = headers(&[
            ("cache-control", "max-age=120"),
            ("content-length", "0"),
            ("x-b", "2"),
        ]);
        let meta = cache
            .update(&key, |meta| {
                meta.merge_not_modified(&not_modified);
                meta.freshness.lifetime = 120_000;
            })
            .unwrap()
            .unwrap();
        let stored = meta.header_map();
        assert_eq!(stored["cache-control"], "max-age=120");
        assert_eq!(stored["etag"], "\"v1\"");
        assert_eq!(stored["x-a"], "1");
        assert_eq!(stored["x-b"], "2");
        assert!(!stored.contains_key("content-length"));
        let hit = cache
            .lookup(&url, &HeaderMap::new(), policy::now(), Accepted::default())
            .unwrap()
            .unwrap();
        assert_eq!(hit.meta.freshness.lifetime, 120_000);
        assert_eq!(cache.update(b"nope", |_| {}).unwrap(), None);
    }

    #[test]
    fn purge_by_tag() {
        let dir = dir();
        let cache = Cache::open(config(&dir, 10 * MIB)).unwrap();
        let none = HeaderMap::new();
        let a = UrlKey::new(SITE_A, "a.example", "/post/1");
        let b = UrlKey::new(SITE_A, "a.example", "/");
        let c = UrlKey::new(SITE_A, "a.example", "/about");
        let other_site = UrlKey::new(SITE_B, "b.example", "/post/1");
        store(
            &cache,
            &a,
            b"post",
            &headers(&[("cache-tag", "post-1, posts")]),
            &none,
        );
        store(
            &cache,
            &b,
            b"index",
            &headers(&[("cache-tag", "posts"), ("cache-tag", "home")]),
            &none,
        );
        store(&cache, &c, b"about", &none, &none);
        store(
            &cache,
            &other_site,
            b"theirs",
            &headers(&[("cache-tag", "posts")]),
            &none,
        );
        let hit = cache
            .lookup(&b, &none, policy::now(), Accepted::default())
            .unwrap()
            .unwrap();
        assert_eq!(hit.meta.tags, vec!["home".to_owned(), "posts".to_owned()]);
        assert!(!hit.meta.header_map().contains_key("cache-tag"));

        assert_eq!(cache.purge(Scope::Tag(SITE_A, "post-1")).unwrap(), 1);
        assert!(get(&cache, &a, &none).is_none());
        assert_eq!(cache.purge(Scope::Tag(SITE_A, "posts")).unwrap(), 1);
        assert!(get(&cache, &b, &none).is_none());
        assert!(get(&cache, &c, &none).is_some());
        assert!(get(&cache, &other_site, &none).is_some());
        // The tag rows went with the entries.
        assert_eq!(cache.purge(Scope::Tag(SITE_A, "home")).unwrap(), 0);
        // Re-storing replaces the old tag rows.
        store(
            &cache,
            &c,
            b"about v2",
            &headers(&[("cache-tag", "pages")]),
            &none,
        );
        store(
            &cache,
            &c,
            b"about v3",
            &headers(&[("cache-tag", "other")]),
            &none,
        );
        assert_eq!(cache.purge(Scope::Tag(SITE_A, "pages")).unwrap(), 0);
        assert_eq!(cache.purge(Scope::Tag(SITE_A, "other")).unwrap(), 1);
    }

    #[test]
    fn purge_all_and_marks() {
        let dir = dir();
        let none = HeaderMap::new();
        {
            let cache = Cache::open(config(&dir, 10 * MIB)).unwrap();
            assert_eq!(cache.mark("applied").unwrap(), None);
            store(
                &cache,
                &UrlKey::new(SITE_A, "a.example", "/"),
                b"a",
                &none,
                &none,
            );
            store(
                &cache,
                &UrlKey::new(SITE_B, "b.example", "/"),
                b"b",
                &none,
                &none,
            );
            assert_eq!(cache.purge(Scope::All).unwrap(), 2);
            assert_eq!(bodies(&cache), 0);
            cache.set_mark("applied", b"store-1:42").unwrap();
            cache.maintain().unwrap();
        }
        let cache = Cache::open(config(&dir, 10 * MIB)).unwrap();
        assert_eq!(
            cache.mark("applied").unwrap().as_deref(),
            Some(&b"store-1:42"[..])
        );
    }

    fn text(kib: usize) -> Vec<u8> {
        b"<p>hello compressible world</p>\n".repeat(kib * 1024 / 32)
    }

    fn body_of(hit: Hit) -> (Encoding, Vec<u8>) {
        (hit.encoding, body(hit))
    }

    #[test]
    fn compressed_copies() {
        let dir = dir();
        let cache = Cache::open(config(&dir, 10 * MIB)).unwrap();
        let none = HeaderMap::new();
        let a = UrlKey::new(SITE_A, "a.example", "/app.js");
        let b = UrlKey::new(SITE_B, "b.example", "/same.js");
        let identity = text(40);
        let key_a = store(&cache, &a, &identity, &none, &none);
        let key_b = store(&cache, &b, &identity, &none, &none);
        let hash = *blake3::hash(&identity).as_bytes();
        let br = Accepted {
            br: true,
            ..Accepted::default()
        };
        let all = Accepted {
            br: true,
            zstd: true,
            gzip: true,
        };

        assert_eq!(
            cache.link_variant(&key_a, &hash, Encoding::Br).unwrap(),
            Derived::Unknown
        );
        let packed =
            crate::compress::compress(Encoding::Br, crate::compress::Effort::Fast, &identity)
                .unwrap()
                .unwrap();
        assert_eq!(
            cache
                .add_variant(&key_a, &hash, Encoding::Br, Some(packed.clone()))
                .unwrap(),
            Derived::Added
        );
        // The same body at another URL gets the copy without compressing.
        assert_eq!(
            cache.link_variant(&key_b, &hash, Encoding::Br).unwrap(),
            Derived::Added
        );
        assert_eq!(
            cache.link_variant(&key_b, &hash, Encoding::Br).unwrap(),
            Derived::Gone
        );
        assert_eq!(
            cache
                .add_variant(&key_a, &hash, Encoding::Gzip, None)
                .unwrap(),
            Derived::NotWorth
        );
        assert_eq!(
            cache.link_variant(&key_b, &hash, Encoding::Gzip).unwrap(),
            Derived::NotWorth
        );
        assert_eq!(bodies(&cache), 2, "identity + one brotli copy");

        let lookup = |url: &UrlKey, accepted| {
            cache
                .lookup(url, &none, policy::now(), accepted)
                .unwrap()
                .unwrap()
        };
        assert_eq!(body_of(lookup(&a, br)), (Encoding::Br, packed.clone()));
        assert_eq!(body_of(lookup(&b, all)), (Encoding::Br, packed.clone()));
        assert_eq!(
            body_of(lookup(&b, Accepted::default())),
            (Encoding::Identity, identity.clone())
        );
        let hit = lookup(&a, br);
        assert_eq!(hit.size, packed.len() as u64);

        // Variants survive a restart; purging frees them with the last user.
        cache.maintain().unwrap();
        drop(cache);
        let cache = Cache::open(config(&dir, 10 * MIB)).unwrap();
        let hit = cache.lookup(&a, &none, policy::now(), br).unwrap().unwrap();
        assert_eq!(hit.encoding, Encoding::Br);
        cache.purge(Scope::Url(&a)).unwrap();
        assert_eq!(bodies(&cache), 2);
        cache.purge(Scope::Url(&b)).unwrap();
        assert_eq!(bodies(&cache), 0);
        assert_eq!(cache.usage().unwrap().disk, 0);
        // What was derived went with the identity body.
        let key = store(&cache, &a, &identity, &none, &none);
        assert_eq!(
            cache.link_variant(&key, &hash, Encoding::Br).unwrap(),
            Derived::Unknown
        );
        assert_eq!(
            cache.link_variant(&key, &hash, Encoding::Gzip).unwrap(),
            Derived::Unknown
        );
        // A refill with another body drops the old copies and refuses stale
        // ones.
        store(&cache, &a, b"other", &none, &none);
        assert_eq!(
            cache
                .add_variant(&key, &hash, Encoding::Br, Some(packed))
                .unwrap(),
            Derived::Gone
        );
    }

    #[test]
    fn origin_codings_are_decoded() {
        let dir = dir();
        let cache = Cache::open(config(&dir, 10 * MIB)).unwrap();
        let identity = text(30);
        let gz =
            crate::compress::compress(Encoding::Gzip, crate::compress::Effort::Fast, &identity)
                .unwrap()
                .unwrap();
        let url = UrlKey::new(SITE_A, "a.example", "/gz");
        let response = headers(&[("content-encoding", "gzip"), ("etag", "\"e1\"")]);
        let mut fill = cache.fill().unwrap();
        fill.write(&gz).unwrap();
        let now = policy::now();
        let new = |encoding| NewEntry {
            status: StatusCode::OK,
            headers: &response,
            freshness: Freshness {
                lifetime: 60_000,
                stale_while_revalidate: 0,
                stale_if_error: 0,
            },
            request_time: now,
            response_time: now,
            encoding,
        };
        cache
            .commit(fill, &url, &[], &HeaderMap::new(), new(Encoding::Gzip))
            .unwrap();
        let hit = cache
            .lookup(&url, &HeaderMap::new(), now, Accepted::default())
            .unwrap()
            .unwrap();
        let stored = hit.meta.header_map();
        assert!(!stored.contains_key("content-encoding"));
        assert_eq!(stored["etag"], "W/\"e1\"");
        assert_eq!(hit.meta.fetched_encoding, Encoding::Gzip);
        assert_eq!(body(hit), identity);

        // Bombs and garbage are refused; nothing stays behind.
        let mut small = config(&dir, 10 * MIB);
        small.dir = dir.0.join("small");
        let cache = Cache::open(small.clone()).unwrap();
        let mut fill = cache.fill().unwrap();
        fill.write(
            &crate::compress::compress(
                Encoding::Zstd,
                crate::compress::Effort::Fast,
                &vec![0; 4 * MIB as usize],
            )
            .unwrap()
            .unwrap(),
        )
        .unwrap();
        assert!(matches!(
            cache.commit(fill, &url, &[], &HeaderMap::new(), new(Encoding::Zstd)),
            Err(Error::Decode(..))
        ));
        let mut fill = cache.fill().unwrap();
        fill.write(b"not gzip at all").unwrap();
        assert!(
            cache
                .commit(fill, &url, &[], &HeaderMap::new(), new(Encoding::Gzip))
                .is_err()
        );
        assert_eq!(fs::read_dir(small.dir.join("tmp")).unwrap().count(), 0);
    }

    #[test]
    fn another_format_starts_empty() {
        let dir = dir();
        let url = UrlKey::new(SITE_A, "a.example", "/");
        {
            let cache = Cache::open(config(&dir, 10 * MIB)).unwrap();
            store(
                &cache,
                &url,
                &text(20),
                &HeaderMap::new(),
                &HeaderMap::new(),
            );
            cache.set_mark("format", b"1").unwrap();
            cache.maintain().unwrap();
        }
        let cache = Cache::open(config(&dir, 10 * MIB)).unwrap();
        assert_eq!(cache.usage().unwrap().entries, 0);
        assert_eq!(files(&dir), 0);
        assert_eq!(cache.mark("format").unwrap().as_deref(), Some(FORMAT));
    }

    #[test]
    fn small_bodies_live_in_the_index_and_ram() {
        let dir = dir();
        let cache = Cache::open(config(&dir, 10 * MIB)).unwrap();
        let none = HeaderMap::new();
        let small = UrlKey::new(SITE_A, "a.example", "/small");
        let medium = UrlKey::new(SITE_A, "a.example", "/medium");
        let big = UrlKey::new(SITE_A, "a.example", "/big");
        store(&cache, &small, b"tiny", &none, &none);
        store(&cache, &medium, &vec![2; 32 * 1024], &none, &none);
        store(&cache, &big, &vec![1; 100 * 1024], &none, &none);
        assert_eq!(files(&dir), 2, "only bodies above MAX_INLINE are files");
        let hit = |url| {
            cache
                .lookup(url, &none, policy::now(), Accepted::default())
                .unwrap()
                .unwrap()
        };
        assert!(matches!(hit(&small).body, Body::Ram(_)));
        assert!(matches!(hit(&medium).body, Body::Ram(_)));
        assert!(matches!(hit(&big).body, Body::File(_)));
        assert_eq!(cache.usage().unwrap().ram, 32 * 1024);
        assert_eq!(cache.usage().unwrap().disk, 4 + 32 * 1024 + 100 * 1024);
    }
}
