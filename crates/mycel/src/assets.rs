//! Pages on the edge: the files of the versions this edge's sites serve,
//! fetched once per version and served without the origin.
//!
//! A site's wanted version comes with the config sync (`EdgeSite::pages`).
//! The fill task fetches the version's manifest and every body the edge
//! lacks (from the store in this process, or the API over mTLS), checks
//! each hash, makes brotli/zstd/gzip copies of compressible files, and only
//! then switches the site to it. Until then the site keeps its previous
//! version, or its origin on a first deploy. A version never mixes old and
//! new files, so a deploy needs no purge.
//!
//! On disk (`[pages] edge_dir`, default `assets` in the state directory):
//! `blobs/` (see [`Blobs`]), `derived/<hash>.<br|zst|gz>`,
//! `manifests/<version>.json` and `ready.json` (site -> current and
//! previous version). Per site the current and the previous version are
//! kept; everything else is deleted after each switch.

use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, RwLock},
    time::{Duration, Instant},
};

use futures_util::{StreamExt, TryStreamExt};
use http::{HeaderMap, HeaderValue, Method, Response, StatusCode, Uri, header};
use http_body_util::{BodyExt, StreamBody};
use hyper::body::Frame;
use mycel_api::{
    negotiate::{markdown_sibling, request_prefers_markdown},
    resolve::{Resolved, encode_path, not_found, resolve},
    types::{HtmlHandling, NotFoundHandling, PagesManifest},
};
use mycel_cache::{
    Accepted, Encoding,
    compress::{self, Effort},
    key::COMPRESSED,
};
use mycel_tunnel::body::{TunnelBody, full_body};
use serde::{Deserialize, Serialize};
use tracing::{info, warn};
use uuid::Uuid;

use crate::{
    blobs::Blobs,
    edge::{Control, Ctx},
    pages,
};

/// How often the fill task compares wanted and ready versions.
const POLL: Duration = Duration::from_secs(1);
/// First pause after a failed fill (doubling, at most [`MAX_BACKOFF`]).
const FIRST_BACKOFF: Duration = Duration::from_secs(5);
const MAX_BACKOFF: Duration = Duration::from_secs(300);
/// Bodies fetched at once.
const PARALLEL: usize = 8;
/// What a file is served with unless a header rule says otherwise:
/// browsers and caches ask again every time (cheap: 304 by ETag).
const DEFAULT_CACHE_CONTROL: &str = "public, max-age=0, must-revalidate";
/// The version that answered, on every Pages answer.
const X_MYCEL_PAGES: header::HeaderName = header::HeaderName::from_static("x-mycel-pages");

/// One file as served.
#[derive(Debug, Clone)]
struct File {
    hash: String,
    /// The hash in quotes; `None` if it is no valid header value.
    etag: Option<HeaderValue>,
    size: u64,
    content_type: HeaderValue,
    /// Compressed copies on disk, in order of preference.
    encodings: Vec<Encoding>,
}

/// A version ready to serve.
#[derive(Debug)]
pub(crate) struct Served {
    pub version: Uuid,
    /// `version` for `x-mycel-pages`, built once.
    version_header: Option<HeaderValue>,
    not_found: NotFoundHandling,
    html: HtmlHandling,
    /// `markdown_negotiation`: a page may be answered by its `.md` sibling.
    markdown: bool,
    files: HashMap<String, File>,
}

/// `ready.json`: per site its current and previous version.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct ReadyFile {
    sites: HashMap<Uuid, ReadyEntry>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
struct ReadyEntry {
    current: Uuid,
    #[serde(default)]
    previous: Option<Uuid>,
}

/// A failed fill and when to try again.
struct Failure {
    next: Instant,
    backoff: Duration,
}

/// The edge's Pages files.
pub(crate) struct EdgeAssets {
    dir: PathBuf,
    blobs: Blobs,
    /// Site -> the version it serves.
    served: RwLock<HashMap<Uuid, Arc<Served>>>,
    /// As on disk.
    ready: Mutex<ReadyFile>,
    /// Version -> its last failed fill.
    failures: Mutex<HashMap<Uuid, Failure>>,
}

impl EdgeAssets {
    /// Opens `dir` and loads the versions that were ready (those whose
    /// files are all still there).
    pub fn open(dir: &Path) -> std::io::Result<Self> {
        let blobs = Blobs::open(dir)?;
        std::fs::create_dir_all(dir.join("derived"))?;
        std::fs::create_dir_all(dir.join("manifests"))?;
        let ready: ReadyFile = match std::fs::read(dir.join("ready.json")) {
            Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_else(|err| {
                warn!("assets: ready.json unreadable, starting empty: {err}");
                ReadyFile::default()
            }),
            Err(_) => ReadyFile::default(),
        };
        let assets = Self {
            dir: dir.to_owned(),
            blobs,
            served: RwLock::default(),
            ready: Mutex::new(ReadyFile::default()),
            failures: Mutex::default(),
        };
        let mut kept = ReadyFile::default();
        let mut served = HashMap::new();
        for (site, entry) in ready.sites {
            match assets.load(entry.current) {
                Ok(version) => {
                    served.insert(site, Arc::new(version));
                    kept.sites.insert(site, entry);
                }
                Err(err) => warn!(%site, version = %entry.current, "assets: dropped: {err}"),
            }
        }
        *assets.served.write().unwrap() = served;
        *assets.ready.lock().unwrap() = kept;
        Ok(assets)
    }

    /// The version `site` serves, if one is ready.
    pub fn served(&self, site: Uuid) -> Option<Arc<Served>> {
        self.served.read().unwrap().get(&site).cloned()
    }

    fn manifest_path(&self, version: Uuid) -> PathBuf {
        self.dir.join("manifests").join(format!("{version}.json"))
    }

    fn derived_path(&self, hash: &str, encoding: Encoding) -> PathBuf {
        let ext = match encoding {
            Encoding::Br => "br",
            Encoding::Zstd => "zst",
            Encoding::Gzip => "gz",
            Encoding::Identity => "id",
        };
        self.dir.join("derived").join(format!("{hash}.{ext}"))
    }

    /// A version from its manifest on disk; every body must be there.
    fn load(&self, version: Uuid) -> Result<Served, String> {
        let bytes = std::fs::read(self.manifest_path(version)).map_err(|e| e.to_string())?;
        let manifest: PagesManifest = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
        self.served_from(&manifest)
    }

    fn served_from(&self, manifest: &PagesManifest) -> Result<Served, String> {
        let mut files = HashMap::with_capacity(manifest.files.len());
        for file in &manifest.files {
            if self.blobs.size(&file.hash) != Some(file.size) {
                return Err(format!("{}: body {} missing", file.path, file.hash));
            }
            let encodings = COMPRESSED
                .into_iter()
                .filter(|e| self.derived_path(&file.hash, *e).is_file())
                .collect();
            let content_type = HeaderValue::from_str(&file.content_type)
                .unwrap_or(HeaderValue::from_static("application/octet-stream"));
            files.insert(
                file.path.clone(),
                File {
                    hash: file.hash.clone(),
                    etag: HeaderValue::from_str(&format!("\"{}\"", file.hash)).ok(),
                    size: file.size,
                    content_type,
                    encodings,
                },
            );
        }
        Ok(Served {
            version: manifest.version,
            version_header: HeaderValue::from_str(&manifest.version.to_string()).ok(),
            not_found: manifest.not_found_handling,
            html: manifest.html_handling,
            markdown: manifest.markdown_negotiation,
            files,
        })
    }

    fn save_ready(&self, ready: &ReadyFile) {
        let path = self.dir.join("ready.json");
        let result = serde_json::to_vec_pretty(ready)
            .map_err(std::io::Error::other)
            .and_then(|bytes| write_atomic(&path, &bytes));
        if let Err(err) = result {
            warn!("assets: cannot save ready.json: {err}");
        }
    }

    /// Compares what the snapshot wants with what is ready: fills new
    /// versions, drops sites without one, cleans up.
    async fn step(&self, ctx: &Ctx) {
        let snapshot = ctx.live.current();
        let wanted: HashMap<Uuid, Uuid> = snapshot
            .sites()
            .filter_map(|site| site.pages.map(|v| (site.id, v)))
            .collect();
        let mut changed = false;
        let gone: Vec<Uuid> = self
            .served
            .read()
            .unwrap()
            .keys()
            .filter(|site| !wanted.contains_key(site))
            .copied()
            .collect();
        for site in gone {
            self.served.write().unwrap().remove(&site);
            self.ready.lock().unwrap().sites.remove(&site);
            changed = true;
        }
        for (site, version) in wanted {
            if self.served(site).is_some_and(|s| s.version == version) {
                continue;
            }
            if self
                .failures
                .lock()
                .unwrap()
                .get(&version)
                .is_some_and(|f| f.next > Instant::now())
            {
                continue;
            }
            let started = Instant::now();
            match self.fill(&ctx.control, version).await {
                Ok(served) => {
                    self.failures.lock().unwrap().remove(&version);
                    info!(
                        %site,
                        %version,
                        files = served.files.len(),
                        took_ms = started.elapsed().as_millis() as u64,
                        "pages version ready"
                    );
                    let mut ready = self.ready.lock().unwrap();
                    let previous = ready
                        .sites
                        .get(&site)
                        .map(|e| e.current)
                        .filter(|p| *p != version);
                    ready.sites.insert(
                        site,
                        ReadyEntry {
                            current: version,
                            previous,
                        },
                    );
                    self.served.write().unwrap().insert(site, Arc::new(served));
                    changed = true;
                }
                Err(err) => {
                    let mut failures = self.failures.lock().unwrap();
                    let backoff = failures
                        .get(&version)
                        .map_or(FIRST_BACKOFF, |f| (f.backoff * 2).min(MAX_BACKOFF));
                    warn!(%site, %version, retry_in = ?backoff, "pages version not ready: {err}");
                    failures.insert(
                        version,
                        Failure {
                            next: Instant::now() + backoff,
                            backoff,
                        },
                    );
                }
            }
        }
        if changed {
            let ready = self.ready.lock().unwrap().clone();
            self.save_ready(&ready);
            if let Err(err) = self.clean(&ready) {
                warn!("assets: clean-up: {err}");
            }
        }
    }

    /// Fetches a version's manifest and missing bodies, checks them and
    /// makes the compressed copies.
    async fn fill(&self, control: &Control, version: Uuid) -> Result<Served, String> {
        let manifest = match control {
            Control::Store(store) => store
                .pages_manifest(version)
                .await
                .map_err(|e| e.to_string())?,
            Control::Remote(api) => api
                .pages_manifest(version)
                .await
                .map_err(|e| e.to_string())?,
        };
        if manifest.version != version {
            return Err(format!("asked for {version}, got {}", manifest.version));
        }
        let mut needed: Vec<(String, u64)> = Vec::new();
        let mut seen = HashSet::new();
        for file in &manifest.files {
            mycel_api::types::pages::check_hash(&file.hash)?;
            if seen.insert(file.hash.as_str()) && self.blobs.size(&file.hash) != Some(file.size) {
                needed.push((file.hash.clone(), file.size));
            }
        }
        futures_util::stream::iter(needed)
            .map(|(hash, size): (String, u64)| async move {
                let hash = hash.as_str();
                let got = match control {
                    Control::Store(store) => {
                        let source = store.blobs().map_err(|e| e.to_string())?;
                        self.blobs
                            .link_from(source, hash)
                            .await
                            .map_err(|e| format!("body {hash}: {e}"))?
                    }
                    Control::Remote(api) => {
                        let data = api
                            .pages_blob(hash)
                            .await
                            .map_err(|e| format!("body {hash}: {e}"))?;
                        self.blobs
                            .put_bytes(hash, data)
                            .await
                            .map_err(|e| format!("body {hash}: {e}"))?
                    }
                };
                if got != size {
                    self.blobs.remove(hash).ok();
                    return Err(format!("body {hash}: {got} bytes, manifest says {size}"));
                }
                Ok(())
            })
            .buffer_unordered(PARALLEL)
            .try_collect::<Vec<()>>()
            .await?;

        // Compressed copies, once per body.
        let mut done = HashSet::new();
        for file in &manifest.files {
            if !compress::compressible(Some(&file.content_type))
                || file.size < compress::MIN_SIZE
                || file.size > compress::MAX_SIZE
                || !done.insert(file.hash.as_str())
                || COMPRESSED
                    .iter()
                    .all(|e| self.derived_path(&file.hash, *e).is_file())
            {
                continue;
            }
            let data = self
                .blobs
                .read(&file.hash)
                .await
                .map_err(|e| format!("body {}: {e}", file.hash))?;
            let targets: Vec<(Encoding, PathBuf)> = COMPRESSED
                .into_iter()
                .map(|e| (e, self.derived_path(&file.hash, e)))
                .collect();
            tokio::task::spawn_blocking(move || -> std::io::Result<()> {
                for (encoding, path) in targets {
                    if path.is_file() {
                        continue;
                    }
                    if let Some(packed) = compress::compress(encoding, Effort::Best, &data)? {
                        write_atomic(&path, &packed)?;
                    }
                }
                Ok(())
            })
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| format!("compressing {}: {e}", file.path))?;
        }

        let bytes = serde_json::to_vec(&manifest).map_err(|e| e.to_string())?;
        let path = self.manifest_path(version);
        tokio::task::spawn_blocking(move || write_atomic(&path, &bytes))
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| format!("saving the manifest: {e}"))?;
        self.served_from(&manifest)
    }

    /// Deletes manifests, bodies and copies no kept version uses.
    fn clean(&self, ready: &ReadyFile) -> std::io::Result<()> {
        let kept: HashSet<Uuid> = ready
            .sites
            .values()
            .flat_map(|e| [Some(e.current), e.previous])
            .flatten()
            .collect();
        let mut hashes = HashSet::new();
        for entry in std::fs::read_dir(self.dir.join("manifests"))?.flatten() {
            let name = entry.file_name();
            let id = name
                .to_str()
                .and_then(|n| n.strip_suffix(".json"))
                .and_then(|n| Uuid::parse_str(n).ok());
            match id {
                Some(id) if kept.contains(&id) => {
                    let manifest: PagesManifest =
                        serde_json::from_slice(&std::fs::read(entry.path())?)
                            .map_err(std::io::Error::other)?;
                    hashes.extend(manifest.files.into_iter().map(|f| f.hash));
                }
                _ => std::fs::remove_file(entry.path())?,
            }
        }
        for hash in self.blobs.list()? {
            if !hashes.contains(&hash) {
                self.blobs.remove(&hash)?;
            }
        }
        for entry in std::fs::read_dir(self.dir.join("derived"))?.flatten() {
            let name = entry.file_name();
            let hash = name
                .to_str()
                .and_then(|n| n.split('.').next())
                .unwrap_or("");
            if !hashes.contains(hash) {
                std::fs::remove_file(entry.path())?;
            }
        }
        Ok(())
    }

    /// The answer to a visitor's request from `served`; `path` is the request's path
    /// percent-decoded (`normalize_path`), which picks the file and the nearest 404 page.
    /// `rewritten`: a site's rewrite set `path` (and `uri`); a path that `html_handling` would
    /// redirect is then served the file it redirects to, as the visitor never asked for that URL.
    /// It is a cache hit (`x-mycel-cache: HIT`): the edge answers from its own copy and never asks
    /// the origin. The stats count it as one only when the site and the edge have the cache on.
    pub async fn serve(
        &self,
        served: &Served,
        method: &Method,
        uri: &Uri,
        path: &str,
        rewritten: bool,
        request: &HeaderMap,
    ) -> Response<TunnelBody> {
        let mut response = self
            .answer(served, method, uri, path, rewritten, request)
            .await;
        crate::cache::Status::Hit.set(&mut response);
        if let Some(version) = &served.version_header {
            response
                .headers_mut()
                .insert(X_MYCEL_PAGES, version.clone());
        }
        response
    }

    async fn answer(
        &self,
        served: &Served,
        method: &Method,
        uri: &Uri,
        decoded: &str,
        rewritten: bool,
        request: &HeaderMap,
    ) -> Response<TunnelBody> {
        if !matches!(*method, Method::GET | Method::HEAD) {
            let mut response = plain(StatusCode::METHOD_NOT_ALLOWED, "method not allowed\n");
            response
                .headers_mut()
                .insert(header::ALLOW, HeaderValue::from_static("GET, HEAD"));
            return response;
        }
        let head = *method == Method::HEAD;
        let found = match resolve(&served.files, served.html, decoded) {
            // The canonical path resolves to the file itself; anything else is not found.
            Some(Resolved::Redirect(to)) if rewritten => {
                match resolve(&served.files, served.html, &to) {
                    file @ Some(Resolved::File { .. }) => file,
                    _ => None,
                }
            }
            found => found,
        };
        let mut negotiated = false;
        let (file, status) = match found {
            Some(Resolved::File { path, file }) => {
                // A page (`.html`) with a `.md` sibling is one URL with two
                // bodies, chosen by `Accept`; both carry `Vary: Accept`.
                match markdown_sibling_of(served, path) {
                    Some(markdown) => {
                        negotiated = true;
                        if request_prefers_markdown(request) {
                            (markdown, StatusCode::OK)
                        } else {
                            (file, StatusCode::OK)
                        }
                    }
                    None => (file, StatusCode::OK),
                }
            }
            Some(Resolved::Redirect(to)) => return redirect(&to, uri.query()),
            None => match not_found(&served.files, served.not_found, decoded) {
                Some((_, file, status)) => (file, status),
                None => return plain(StatusCode::NOT_FOUND, "not found\n"),
            },
        };
        let mut headers = HeaderMap::new();
        headers.insert(header::CONTENT_TYPE, file.content_type.clone());
        headers.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static(DEFAULT_CACHE_CONTROL),
        );
        if let Some(etag) = &file.etag {
            headers.insert(header::ETAG, etag.clone());
        }
        match (negotiated, file.encodings.is_empty()) {
            (true, false) => {
                headers.insert(
                    header::VARY,
                    HeaderValue::from_static("Accept, Accept-Encoding"),
                );
            }
            (true, true) => {
                headers.insert(header::VARY, HeaderValue::from_static("Accept"));
            }
            (false, false) => {
                headers.insert(header::VARY, HeaderValue::from_static("Accept-Encoding"));
            }
            (false, true) => {}
        }
        if status == StatusCode::OK && etag_matches(request, &file.hash) {
            let mut response = pages::empty(StatusCode::NOT_MODIFIED);
            *response.headers_mut() = headers;
            return response;
        }
        let accepted = Accepted::of(request);
        let encoding = file
            .encodings
            .iter()
            .copied()
            .find(|e| accepted.contains(*e))
            .unwrap_or(Encoding::Identity);
        let (body_path, size) = match encoding {
            Encoding::Identity => (self.blobs.path(&file.hash), file.size),
            other => {
                let path = self.derived_path(&file.hash, other);
                match std::fs::metadata(&path) {
                    Ok(meta) => {
                        headers.insert(header::CONTENT_ENCODING, other.header_value());
                        (path, meta.len())
                    }
                    Err(_) => (self.blobs.path(&file.hash), file.size),
                }
            }
        };
        headers.insert(header::CONTENT_LENGTH, HeaderValue::from(size));
        let body = if head {
            full_body("")
        } else {
            match tokio::fs::File::open(&body_path).await {
                Ok(file) => {
                    let frames = tokio_util::io::ReaderStream::new(file).map_ok(Frame::data);
                    StreamBody::new(frames).boxed_unsync()
                }
                Err(err) => {
                    warn!(path = %body_path.display(), "assets: cannot open a body: {err}");
                    return plain(StatusCode::INTERNAL_SERVER_ERROR, "file unavailable\n");
                }
            }
        };
        let mut response = Response::new(body);
        *response.status_mut() = status;
        *response.headers_mut() = headers;
        response
    }
}

/// The `.md` sibling of the page at `path` when the version negotiates
/// Markdown and has it.
fn markdown_sibling_of<'a>(served: &'a Served, path: &str) -> Option<&'a File> {
    if !served.markdown {
        return None;
    }
    served.files.get(&markdown_sibling(path)?)
}

/// Follows the snapshot: fills and switches versions, every [`POLL`].
pub(crate) async fn follow(ctx: Arc<Ctx>) {
    let Some(assets) = ctx.assets.clone() else {
        return;
    };
    loop {
        assets.step(&ctx).await;
        tokio::time::sleep(POLL).await;
    }
}

fn plain(status: StatusCode, text: &'static str) -> Response<TunnelBody> {
    let mut response = Response::new(full_body(text));
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// A 308 to `path` (decoded; encoded here), keeping the query: the canonical
/// URL of a page is permanent, so search engines index only that one.
fn redirect(path: &str, query: Option<&str>) -> Response<TunnelBody> {
    let mut location = encode_path(path);
    if let Some(query) = query {
        location.push('?');
        location.push_str(query);
    }
    // `//host` would leave the site; resolve never builds one.
    let value = match HeaderValue::from_str(&location) {
        Ok(value) if location.starts_with('/') && !location.starts_with("//") => value,
        _ => return plain(StatusCode::NOT_FOUND, "not found\n"),
    };
    let mut response = pages::empty(StatusCode::PERMANENT_REDIRECT);
    let headers = response.headers_mut();
    headers.insert(header::LOCATION, value);
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(DEFAULT_CACHE_CONTROL),
    );
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(0));
    response
}

/// Writes `contents` to `path` through `<path>.tmp` and a rename: a reader
/// never sees a partial file, and a failed write leaves `path` as it was.
fn write_atomic(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    std::fs::write(&tmp, contents)?;
    std::fs::rename(&tmp, path)
}

/// `If-None-Match` names this body (`*`, or its ETag, weak or not).
fn etag_matches(request: &HeaderMap, hash: &str) -> bool {
    request
        .get_all(header::IF_NONE_MATCH)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|tag| tag.trim().trim_start_matches("W/").trim_matches('"'))
        .any(|tag| tag == "*" || tag == hash)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redirects_keep_the_query_and_stay_on_the_site() {
        let r = redirect("/a b/", Some("x=1&y=%20"));
        assert_eq!(r.status(), StatusCode::PERMANENT_REDIRECT);
        assert_eq!(r.headers()[header::LOCATION], "/a%20b/?x=1&y=%20");
        assert_eq!(redirect("/ä", None).headers()[header::LOCATION], "/%C3%A4");
        assert_eq!(redirect("//evil", None).status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn a_failed_write_keeps_the_old_file() {
        let dir = std::env::temp_dir().join(format!("mycel-assets-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("manifest.json");
        write_atomic(&path, b"old").unwrap();
        assert!(!dir.join("manifest.json.tmp").exists());
        // The temporary file cannot be written: a directory is in its way.
        std::fs::create_dir(dir.join("manifest.json.tmp")).unwrap();
        assert!(write_atomic(&path, b"new").is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"old");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn etags() {
        let mut h = HeaderMap::new();
        h.insert(header::IF_NONE_MATCH, "\"x\", W/\"abc\"".parse().unwrap());
        assert!(etag_matches(&h, "abc"));
        assert!(!etag_matches(&h, "abd"));
        h.insert(header::IF_NONE_MATCH, "*".parse().unwrap());
        assert!(etag_matches(&h, "anything"));
    }
}
