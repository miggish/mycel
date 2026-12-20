//! The cache in front of the origins. Storage, freshness and rules are in
//! the `mycel-cache` crate; this is the request side:
//!
//! - lookup: fresh → `HIT`; within stale-while-revalidate → `STALE` plus one revalidation in the
//!   background; otherwise revalidate first (a 304 refreshes the entry: `REVALIDATED`), and use the
//!   stale copy only if the origin fails and stale-if-error allows it
//! - miss: one fill per key. The first visitor (the leader) gets the origin's response as it
//!   streams; later ones (followers) read the growing file. A fill goes on when the leader leaves,
//!   up to a limit.
//! - purges arrive with the config updates (`SyncUpdate::purges`)
//! - compression: the store keeps the identity body (an origin's coding is decoded on commit); a
//!   worker thread makes brotli, zstd and gzip copies of compressible bodies after they are stored,
//!   and each visitor gets the smallest copy it accepts. Until then, and for ranges, visitors get
//!   the identity body.
//!
//! With the edge's cache on, each answer from the cache or the origin carries `x-mycel-cache`:
//! `HIT`, `STALE`, `REVALIDATED`, `MISS` (no usable copy, fetched from the origin), `UNCACHEABLE`
//! (the origin's response may not be stored) or `BYPASS` (sent to the origin without a fill: a
//! `HEAD` or range miss here, and in `visitor` whatever skips the cache). Redirects from the site's
//! settings and rules, and the edge's own error pages, carry none.

use std::{
    collections::HashMap,
    io::{self, SeekFrom},
    net::IpAddr,
    path::PathBuf,
    pin::Pin,
    sync::{Arc, Mutex},
};

use bytes::Bytes;
use futures_util::{StreamExt, stream};
use http::{
    HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri, header,
};
use http_body_util::{BodyExt, StreamBody};
use hyper::body::Frame;
use mycel_cache::{
    Accepted, Cache, Derived, Hit, NewEntry, Scope, State, UrlKey, Variant,
    compress::{self, Effort},
    key::{COMPRESSED, Encoding},
    policy, rules,
    store::{Body as CachedBody, CACHE_TAG, Config as StoreConfig, Fill},
    vary_names,
};
use mycel_tunnel::body::{TunnelBody, full_body};
use tokio::{
    io::{AsyncReadExt, AsyncSeekExt},
    sync::{mpsc, watch},
};
use tokio_util::io::ReaderStream;
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::{
    config::CacheConfig,
    edge::Ctx,
    origin::{self, FetchError, OriginRequest},
    pages,
    stats::Meter,
    store::{EdgeSite, Target},
    sync::{PurgeWhat, SyncPurge},
};

pub(crate) const X_MYCEL_CACHE: HeaderName = HeaderName::from_static("x-mycel-cache");
/// A fill whose leader left goes on up to this size.
const DETACHED_FILL_LIMIT: u64 = 64 << 20;
/// How much longer than `response_timeout` a follower waits for its fill
/// to start (the origin's head) before it fetches alone.
const FOLLOW_GRACE: std::time::Duration = std::time::Duration::from_secs(10);
/// Bytes read from a file per chunk.
const READ_CHUNK: usize = 64 * 1024;
/// Mark with the store and version whose purges the cache has applied.
const APPLIED: &str = "applied";
/// Request headers that make a response depend on the visitor's own copy
/// or ask for a part; a fill never sends them.
const CONDITIONAL: [HeaderName; 5] = [
    header::IF_NONE_MATCH,
    header::IF_MODIFIED_SINCE,
    header::IF_MATCH,
    header::IF_UNMODIFIED_SINCE,
    header::IF_RANGE,
];

/// The value of `x-mycel-cache`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Status {
    Hit,
    Stale,
    Revalidated,
    Miss,
    Uncacheable,
    Bypass,
}

impl Status {
    fn header(self) -> HeaderValue {
        HeaderValue::from_static(match self {
            Self::Hit => "HIT",
            Self::Stale => "STALE",
            Self::Revalidated => "REVALIDATED",
            Self::Miss => "MISS",
            Self::Uncacheable => "UNCACHEABLE",
            Self::Bypass => "BYPASS",
        })
    }

    pub(crate) fn set(self, response: &mut Response<TunnelBody>) {
        response.headers_mut().insert(X_MYCEL_CACHE, self.header());
        response.headers_mut().remove(CACHE_TAG);
    }

    /// The status a response got (its header), for the stats.
    pub(crate) fn of(response: &Response<TunnelBody>) -> Option<Self> {
        Some(match response.headers().get(X_MYCEL_CACHE)?.as_bytes() {
            b"HIT" => Self::Hit,
            b"STALE" => Self::Stale,
            b"REVALIDATED" => Self::Revalidated,
            b"MISS" => Self::Miss,
            b"UNCACHEABLE" => Self::Uncacheable,
            b"BYPASS" => Self::Bypass,
            _ => return None,
        })
    }
}

/// A visitor request, kept to build requests to the origin from (fills and
/// revalidations have no body).
pub(crate) struct Visit {
    pub method: Method,
    pub uri: Uri,
    pub headers: HeaderMap,
    /// Bare lowercase host.
    pub host: String,
    /// As sent, for the origin.
    pub authority: String,
    pub client_ip: IpAddr,
    pub request_id: String,
    pub scheme: &'static str,
    /// The stats of the request's site; fills and revalidations count
    /// their origin time and bytes there.
    pub meter: Meter,
}

impl Visit {
    fn origin_request(&self, method: Method, headers: HeaderMap) -> OriginRequest {
        let (mut parts, ()) = Request::new(()).into_parts();
        parts.method = method;
        parts.uri = self.uri.clone();
        parts.headers = headers;
        OriginRequest {
            parts,
            body: full_body(Bytes::new()),
            authority: self.authority.clone(),
            client_ip: self.client_ip,
            request_id: self.request_id.clone(),
            scheme: self.scheme,
        }
    }

    fn path_and_query(&self) -> &str {
        self.uri.path_and_query().map_or("/", |p| p.as_str())
    }
}

/// Whether a request goes through the cache, and the site rule's TTL.
pub(crate) enum Decision {
    Use { rule_ttl: Option<u64> },
    Bypass,
}

/// What the cache does with a request to `site`; `path` is the request's
/// path percent-decoded, as the site's rules see it.
pub(crate) fn decide(
    method: &Method,
    headers: &HeaderMap,
    path: &str,
    site: &EdgeSite,
) -> Decision {
    if !site.cache
        || !matches!(*method, Method::GET | Method::HEAD)
        || headers.contains_key(header::AUTHORIZATION)
        || headers.contains_key(header::UPGRADE)
    {
        return Decision::Bypass;
    }
    let rule_ttl = match rules::first_match(&site.cache_rules, path).map(|r| r.action) {
        Some(rules::Action::Bypass) => return Decision::Bypass,
        // A rule must not make personal pages shared ones: with cookies,
        // only the origin's own headers count.
        Some(rules::Action::Ttl(_)) if headers.contains_key(header::COOKIE) => None,
        Some(rules::Action::Ttl(seconds)) => Some(seconds.saturating_mul(1000)),
        None => None,
    };
    Decision::Use { rule_ttl }
}

/// How far a fill is, for its followers.
#[derive(Clone)]
enum Progress {
    /// No response head yet.
    Waiting,
    /// Being written to `path`; `written` bytes are there.
    Body {
        head: Arc<FillHead>,
        path: Arc<PathBuf>,
        written: u64,
    },
    /// Stored (or refreshed): look it up.
    Done,
    /// Nothing fetched: a copy was stored meanwhile; decide again by it.
    Released,
    /// Nothing stored: fetch alone.
    Failed,
}

struct FillHead {
    status: StatusCode,
    headers: HeaderMap,
    /// The coding of the body being filled (the origin's choice).
    encoding: Encoding,
    vary: Vec<String>,
    /// The variant the leader's request selected.
    variant: Variant,
}

type Fills = Mutex<HashMap<Vec<u8>, Arc<watch::Sender<Progress>>>>;

/// A running fill's place in [`Fills`], held by its leader and then by its
/// [`FillTask`]. Dropped without [`FillLease::finish`] (the leader's visitor
/// left while it waited for the origin, a fill task panicked), it ends the
/// fill as failed: otherwise the key stays taken and every later request for
/// it follows a fill nobody runs.
struct FillLease {
    cache: Arc<EdgeCache>,
    key: Vec<u8>,
    sender: Arc<watch::Sender<Progress>>,
    finished: bool,
}

impl FillLease {
    /// Ends the fill: later requests look the key up again.
    fn finish(&mut self, progress: Progress) {
        self.finished = true;
        {
            let mut fills = self
                .cache
                .fills
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if fills
                .get(&self.key)
                .is_some_and(|s| Arc::ptr_eq(s, &self.sender))
            {
                fills.remove(&self.key);
            }
        }
        self.sender.send_replace(progress);
    }
}

impl Drop for FillLease {
    fn drop(&mut self) {
        if !self.finished {
            self.finish(Progress::Failed);
        }
    }
}

/// Entry key and identity body.
type Done = Mutex<std::collections::HashSet<(Vec<u8>, [u8; 32])>>;

pub(crate) struct EdgeCache {
    store: Arc<Cache>,
    fills: Fills,
    /// The compression worker; `None` with `compress = false`.
    compressor: Option<std::sync::mpsc::SyncSender<CompressJob>>,
    /// Entries queued for compression (no duplicates in the queue).
    queued: Arc<Mutex<std::collections::HashSet<Vec<u8>>>>,
    /// Entries (key and identity body) the worker went through (all copies
    /// made or not worth it): hits on them queue nothing. Cleared when it
    /// gets big.
    done: Arc<Done>,
}

/// An entry whose body the worker should compress.
struct CompressJob {
    key: Vec<u8>,
    identity: [u8; 32],
    size: u64,
    effort: Effort,
}

/// Jobs waiting for the worker; more are dropped (a later hit queues them
/// again).
const COMPRESS_QUEUE: usize = 1024;
/// Freshness from which bodies get the best (slowest) compression.
const BEST_EFFORT_FROM: u64 = 3_600_000;
/// Bigger bodies get the fast levels (brotli 11 on many MB takes seconds
/// and a lot of memory on a small VM).
const BEST_EFFORT_MAX: u64 = 4 << 20;
/// Entries in `EdgeCache::done` before it is cleared.
const DONE_MAX: usize = 100_000;

impl EdgeCache {
    pub(crate) fn open(
        config: &CacheConfig,
        state_dir: &std::path::Path,
    ) -> Result<Self, mycel_cache::Error> {
        let store = Cache::open(StoreConfig {
            dir: config.dir(state_dir),
            max_disk: config.max_disk.0,
            max_ram: config.max_ram.0,
            max_object: config.max_object.0,
            max_ram_object: config.max_ram_object.0,
        })?;
        let usage = store.usage()?;
        info!(
            dir = %config.dir(state_dir).display(),
            entries = usage.entries,
            disk = usage.disk,
            "cache opened"
        );
        let store = Arc::new(store);
        let queued = Arc::default();
        let done = Arc::default();
        let compressor = if config.compress {
            let (tx, rx) = std::sync::mpsc::sync_channel(COMPRESS_QUEUE);
            let (store, queued, done) = (store.clone(), Arc::clone(&queued), Arc::clone(&done));
            std::thread::Builder::new()
                .name("mycel-compress".into())
                .spawn(move || compress_worker(&store, &queued, &done, &rx))
                .map_err(mycel_cache::Error::Io)?;
            Some(tx)
        } else {
            None
        };
        Ok(Self {
            store,
            fills: Mutex::default(),
            compressor,
            queued,
            done,
        })
    }

    /// Queues an entry for compression if its body is worth it and it lacks
    /// copies.
    fn queue_compression(&self, key: &[u8], meta: &mycel_cache::Meta) {
        let Some(tx) = &self.compressor else { return };
        // The cheap checks first: this runs on every hit.
        if meta.variants.len() == COMPRESSED.len()
            || meta.size < compress::MIN_SIZE
            || meta.size > compress::MAX_SIZE
            || self
                .done
                .lock()
                .unwrap()
                .contains(&(key.to_vec(), meta.blob))
        {
            return;
        }
        let headers = meta.header_map();
        let content_type = headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok());
        if !compress::compressible(content_type) {
            return;
        }
        if !self.queued.lock().unwrap().insert(key.to_vec()) {
            return;
        }
        let effort = if meta.freshness.lifetime >= BEST_EFFORT_FROM && meta.size <= BEST_EFFORT_MAX
        {
            Effort::Best
        } else {
            Effort::Fast
        };
        let job = CompressJob {
            key: key.to_vec(),
            identity: meta.blob,
            size: meta.size,
            effort,
        };
        if tx.try_send(job).is_err() {
            self.queued.lock().unwrap().remove(key);
        }
    }

    /// Housekeeping, every few seconds (LRU order, eviction, durability).
    pub(crate) async fn maintain(&self) {
        let store = self.store.clone();
        match joined(tokio::task::spawn_blocking(move || store.maintain()).await) {
            Ok(0) => {}
            Ok(evicted) => debug!(evicted, "cache eviction"),
            Err(err) => warn!("cache maintenance: {err}"),
        }
    }

    /// The store and version whose purges are applied.
    pub(crate) fn applied(&self) -> Option<(String, i64)> {
        let mark = self.store.mark(APPLIED).ok()??;
        let text = String::from_utf8(mark).ok()?;
        let (store_id, version) = text.split_once(' ')?;
        Some((store_id.to_owned(), version.parse().ok()?))
    }

    /// Applies purges from a config update and remembers how far.
    pub(crate) fn apply_purges(
        &self,
        purges: &[SyncPurge],
        purge_all: bool,
        gone_sites: &[Uuid],
        store_id: &str,
        version: i64,
    ) {
        let mut removed = 0;
        let mut run = |scope: Scope<'_>| match self.store.purge(scope) {
            Ok(n) => removed += n,
            Err(err) => warn!("cache purge: {err}"),
        };
        if purge_all {
            run(Scope::All);
        } else {
            for purge in purges {
                let site = *purge.site.as_bytes();
                match &purge.what {
                    PurgeWhat::Site => run(Scope::Site(site)),
                    PurgeWhat::Tag(tag) => run(Scope::Tag(site, tag)),
                    PurgeWhat::Url(value) | PurgeWhat::Prefix(value) => {
                        let Some((host, path)) = split_host_path(value) else {
                            continue;
                        };
                        if matches!(purge.what, PurgeWhat::Url(_)) {
                            run(Scope::Url(&UrlKey::new(site, host, &path)));
                        } else {
                            run(Scope::Prefix(site, host, &path));
                        }
                    }
                }
            }
            for site in gone_sites {
                run(Scope::Site(*site.as_bytes()));
            }
        }
        if purge_all || !purges.is_empty() {
            info!(purges = purges.len(), purge_all, removed, "cache purged");
        }
        if let Err(err) = self
            .store
            .set_mark(APPLIED, format!("{store_id} {version}").as_bytes())
        {
            warn!("cache mark: {err}");
        }
    }

    /// Serves a request through the cache.
    pub(crate) async fn serve(
        self: &Arc<Self>,
        ctx: &Arc<Ctx>,
        visit: Visit,
        site: Uuid,
        rule_ttl: Option<u64>,
        targets: Arc<[Target]>,
    ) -> Result<Response<TunnelBody>, FetchError> {
        let url = UrlKey::new(*site.as_bytes(), &visit.host, visit.path_and_query());
        let job = Job {
            cache: self.clone(),
            ctx: ctx.clone(),
            visit: Arc::new(visit),
            url: Arc::new(url),
            rule_ttl,
            targets,
        };
        let now = policy::now();
        let hit = job.lookup(now).await;
        job.answer(hit, now, true).await
    }
}

/// One request through the cache; cheap to clone for background work.
#[derive(Clone)]
struct Job {
    cache: Arc<EdgeCache>,
    ctx: Arc<Ctx>,
    visit: Arc<Visit>,
    url: Arc<UrlKey>,
    rule_ttl: Option<u64>,
    /// The site's origin and its fallbacks.
    targets: Arc<[Target]>,
}

impl Job {
    fn store(&self) -> &Cache {
        &self.cache.store
    }

    async fn lookup(&self, now: u64) -> Option<Hit> {
        let store = self.cache.store.clone();
        let url = self.url.clone();
        let visit = self.visit.clone();
        // A range is served from the identity body.
        let accepted = if visit.headers.contains_key(header::RANGE) {
            Accepted::default()
        } else {
            Accepted::of(&visit.headers)
        };
        let found =
            tokio::task::spawn_blocking(move || store.lookup(&url, &visit.headers, now, accepted));
        joined(found.await).unwrap_or_else(|err| {
            warn!("cache lookup: {err}");
            None
        })
    }

    async fn fetch(&self, request: OriginRequest) -> Result<Response<TunnelBody>, FetchError> {
        origin::fetch_site(&self.ctx, &self.targets, request, None, &self.visit.meter).await
    }

    /// Straight to the origin, nothing stored.
    async fn alone(&self, status: Status) -> Result<Response<TunnelBody>, FetchError> {
        let request = self
            .visit
            .origin_request(self.visit.method.clone(), self.visit.headers.clone());
        let mut response = self.fetch(request).await?;
        status.set(&mut response);
        Ok(response)
    }

    /// Answers by `hit`, what a lookup at `now` found: serves it as its
    /// freshness allows, revalidates it or fills. With `recheck`, a request
    /// that takes a fill looks the copy up once more first (see
    /// [`Job::fill`]).
    async fn answer(
        &self,
        hit: Option<Hit>,
        now: u64,
        recheck: bool,
    ) -> Result<Response<TunnelBody>, FetchError> {
        let Some(hit) = hit else {
            // A part or only the head: not worth a fill of its own.
            if self.visit.method == Method::HEAD || self.visit.headers.contains_key(header::RANGE) {
                return self.alone(Status::Bypass).await;
            }
            return self.fill(None, false, recheck).await;
        };
        match hit.meta.state(now) {
            State::Fresh => Ok(self.serve_hit(hit, Status::Hit, now).await),
            State::StaleWhileRevalidate => {
                self.clone().revalidate_in_background();
                Ok(self.serve_hit(hit, Status::Stale, now).await)
            }
            State::Stale { .. } => self.fill(Some(hit), false, recheck).await,
        }
    }

    /// [`Job::answer`] without a recheck, for a request whose fill was
    /// released (boxed: it is reached from `answer` itself).
    fn answer_again(
        &self,
        hit: Option<Hit>,
        now: u64,
    ) -> Pin<Box<dyn Future<Output = Result<Response<TunnelBody>, FetchError>> + Send + '_>> {
        Box::pin(self.answer(hit, now, false))
    }

    /// The coalescing key: the URL and the variant this request selects by
    /// what the URL varies on so far.
    fn fill_key(&self) -> Vec<u8> {
        let names = self
            .store()
            .vary_of(&self.url)
            .ok()
            .flatten()
            .unwrap_or_default();
        self.url.entry(&Variant::of(&names, &self.visit.headers))
    }

    /// Fetches into the cache, or follows a fill that is already running.
    /// With `stale`, the request is conditional and the stale copy may be
    /// served when the origin fails.
    ///
    /// The caller's lookup ran before this request takes the key: a fill
    /// that stored a copy and ended in between left nothing to follow. With
    /// `recheck`, a request that takes the key looks up again; if the copy
    /// is not the one the caller found, it releases the key and it and its
    /// followers decide again by the copy.
    async fn fill(
        &self,
        stale: Option<Hit>,
        detached: bool,
        recheck: bool,
    ) -> Result<Response<TunnelBody>, FetchError> {
        let key = self.fill_key();
        let (sender, leader) = {
            let mut fills = self.cache.fills.lock().unwrap();
            match fills.get(&key) {
                Some(sender) => (sender.clone(), false),
                None => {
                    let sender = Arc::new(watch::channel(Progress::Waiting).0);
                    fills.insert(key.clone(), sender.clone());
                    (sender, true)
                }
            }
        };
        if leader {
            let mut lease = FillLease {
                cache: self.cache.clone(),
                key,
                sender,
                finished: false,
            };
            if recheck {
                let now = policy::now();
                let found = self.lookup(now).await;
                if !same_copy(found.as_ref(), stale.as_ref(), &lease.key) {
                    lease.finish(Progress::Released);
                    if detached {
                        // The copy was revalidated or replaced meanwhile.
                        return Err(FetchError::new(
                            crate::pages::Problem::Unreachable,
                            "copy changed",
                        ));
                    }
                    return self.answer_again(found, now).await;
                }
            }
            self.lead(lease, stale, detached).await
        } else if detached {
            // Another fill for this key is running.
            Err(FetchError::new(
                crate::pages::Problem::Unreachable,
                "fill running",
            ))
        } else {
            self.follow(sender.subscribe(), stale, recheck).await
        }
    }

    async fn lead(
        &self,
        mut lease: FillLease,
        stale: Option<Hit>,
        detached: bool,
    ) -> Result<Response<TunnelBody>, FetchError> {
        let headers = fill_headers(&self.visit.headers, stale.as_ref());
        let request_time = policy::now();
        let result = self
            .fetch(self.visit.origin_request(Method::GET, headers))
            .await;
        let response_time = policy::now();
        let usable_on_error = stale.as_ref().is_some_and(|hit| {
            matches!(
                hit.meta.state(response_time),
                State::Stale {
                    usable_on_error: true
                } | State::StaleWhileRevalidate
            )
        });
        let response = match result {
            Ok(response) => response,
            Err(err) => {
                lease.finish(Progress::Failed);
                return match stale {
                    Some(hit) if usable_on_error => {
                        debug!(id = %self.visit.request_id, "origin failed, serving stale: {}", err.detail);
                        Ok(self.serve_hit(hit, Status::Stale, response_time).await)
                    }
                    _ => Err(err),
                };
            }
        };
        let (parts, body) = response.into_parts();

        if let Some(hit) = stale {
            if parts.status == StatusCode::NOT_MODIFIED {
                let refreshed = self
                    .refresh(&hit, &parts.headers, request_time, response_time)
                    .await;
                lease.finish(Progress::Done);
                return Ok(match refreshed {
                    Some(meta) => {
                        let hit = Hit { meta, ..hit };
                        self.serve_hit(hit, Status::Revalidated, response_time)
                            .await
                    }
                    None => self.serve_hit(hit, Status::Stale, response_time).await,
                });
            }
            if parts.status.is_server_error() && usable_on_error {
                lease.finish(Progress::Failed);
                return Ok(self.serve_hit(hit, Status::Stale, response_time).await);
            }
        }

        let encoding = match parts.headers.get(header::CONTENT_ENCODING) {
            None => Some(Encoding::Identity),
            Some(value) => value.to_str().ok().and_then(Encoding::from_token),
        };
        let storable = match encoding {
            Some(_) => self.storable(parts.status, &parts.headers),
            None => Err("a content coding the edge cannot decode".into()),
        };
        let encoding = encoding.unwrap_or(Encoding::Identity);
        let freshness = match storable {
            Ok(freshness) => freshness,
            Err(reason) => {
                debug!(id = %self.visit.request_id, %reason, "not stored");
                return Ok(self.uncacheable(lease, parts, body));
            }
        };
        let fill = {
            let store = self.cache.store.clone();
            tokio::task::spawn_blocking(move || store.fill()).await
        };
        let fill = match joined(fill) {
            Ok(fill) => fill,
            Err(err) => {
                warn!("cache fill: {err}");
                return Ok(self.uncacheable(lease, parts, body));
            }
        };
        let vary = effective_vary(&parts.headers);
        let head = Arc::new(FillHead {
            status: parts.status,
            headers: parts.headers.clone(),
            encoding,
            variant: Variant::of(&vary, &self.visit.headers),
            vary,
        });
        let path = Arc::new(fill.path().to_owned());
        lease.sender.send_replace(Progress::Body {
            head: head.clone(),
            path,
            written: 0,
        });

        let (tx, rx) = mpsc::channel::<Result<Bytes, io::Error>>(8);
        let task = FillTask {
            job: self.clone(),
            lease,
            head,
            freshness,
            request_time,
            response_time,
            detached,
        };
        tokio::spawn(task.run(fill, body, tx));

        let body = StreamBody::new(tokio_stream_from(rx).map(|chunk| chunk.map(Frame::data)))
            .boxed_unsync();
        let mut response = Response::from_parts(parts, body);
        Status::Miss.set(&mut response);
        Ok(head_only(&self.visit.method, response))
    }

    /// The origin's response, passed on without storing it; the fill ends
    /// as failed.
    fn uncacheable(
        &self,
        mut lease: FillLease,
        parts: http::response::Parts,
        body: TunnelBody,
    ) -> Response<TunnelBody> {
        lease.finish(Progress::Failed);
        let mut response = Response::from_parts(parts, body);
        Status::Uncacheable.set(&mut response);
        head_only(&self.visit.method, response)
    }

    fn storable(
        &self,
        status: StatusCode,
        headers: &HeaderMap,
    ) -> Result<mycel_cache::Freshness, String> {
        if let Some(length) = headers
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok()?.parse::<u64>().ok())
            && length > self.store().config().max_object
        {
            return Err("larger than max_object".into());
        }
        mycel_cache::storable(
            &Method::GET,
            &self.visit.headers,
            status,
            headers,
            self.rule_ttl,
        )
        .map_err(|reason| reason.to_string())
    }

    /// Takes a 304 into the stored entry.
    async fn refresh(
        &self,
        hit: &Hit,
        not_modified: &HeaderMap,
        request_time: u64,
        response_time: u64,
    ) -> Option<mycel_cache::Meta> {
        let store = self.cache.store.clone();
        let key = hit.key.clone();
        let not_modified = not_modified.clone();
        let visit = self.visit.clone();
        let rule_ttl = self.rule_ttl;
        let result = tokio::task::spawn_blocking(move || {
            store.update(&key, |meta| {
                meta.merge_not_modified(&not_modified);
                let headers = meta.header_map();
                meta.freshness = mycel_cache::storable(
                    &Method::GET,
                    &visit.headers,
                    meta.status(),
                    &headers,
                    rule_ttl,
                )
                .unwrap_or(mycel_cache::Freshness {
                    lifetime: 0,
                    stale_while_revalidate: 0,
                    stale_if_error: 0,
                });
                meta.response_time = response_time;
                meta.initial_age = policy::initial_age(&not_modified, request_time, response_time);
            })
        })
        .await;
        joined(result).unwrap_or_else(|err| {
            warn!("cache refresh: {err}");
            None
        })
    }

    /// Waits for the leader's fill and streams it, or fetches alone. With
    /// `recheck`, a released fill makes this request decide again.
    async fn follow(
        &self,
        mut progress: watch::Receiver<Progress>,
        stale: Option<Hit>,
        recheck: bool,
    ) -> Result<Response<TunnelBody>, FetchError> {
        // A follower waits for the fill's head up to `response_timeout` plus `FOLLOW_GRACE`, then
        // goes on without the fill (`without_fill`). This bounds the follower's wait only: the
        // leader may try several origins or agents, each within its own `response_timeout`. Once
        // the body flows the lease ends the fill with `Done` or `Failed`.
        let deadline = tokio::time::Instant::now() + self.ctx.response_timeout + FOLLOW_GRACE;
        loop {
            let current = progress.borrow_and_update().clone();
            let waiting = matches!(current, Progress::Waiting);
            match current {
                Progress::Waiting => {}
                Progress::Released if recheck => {
                    let now = policy::now();
                    let hit = self.lookup(now).await;
                    return self.answer_again(hit, now).await;
                }
                Progress::Released | Progress::Failed => return self.without_fill(stale).await,
                Progress::Done => {
                    let now = policy::now();
                    return match self.lookup(now).await {
                        Some(hit) => Ok(self.serve_hit(hit, Status::Hit, now).await),
                        None => self.alone(Status::Miss).await,
                    };
                }
                Progress::Body { head, path, .. } => {
                    if Variant::of(&head.vary, &self.visit.headers) != head.variant {
                        return self.alone(Status::Miss).await;
                    }
                    // A coding this visitor cannot read: wait for the stored
                    // (decoded) copy instead.
                    if Accepted::of(&self.visit.headers).contains(head.encoding)
                        && let Ok(file) = std::fs::File::open(&*path)
                    {
                        return Ok(self.stream_growing(&head, file, progress));
                    }
                    // Committed (renamed) or dropped meanwhile: the next
                    // state says which.
                }
            }
            let changed = if waiting {
                tokio::time::timeout_at(deadline, progress.changed()).await
            } else {
                Ok(progress.changed().await)
            };
            match changed {
                Ok(Ok(())) => {}
                Ok(Err(_)) => return self.alone(Status::Miss).await,
                Err(_) => {
                    warn!(id = %self.visit.request_id, "fill did not start in time, fetching alone");
                    return self.without_fill(stale).await;
                }
            }
        }
    }

    /// A follower whose fill failed: the stale copy if it may serve on
    /// error, otherwise straight from the origin.
    async fn without_fill(&self, stale: Option<Hit>) -> Result<Response<TunnelBody>, FetchError> {
        let now = policy::now();
        match stale {
            Some(hit)
                if matches!(
                    hit.meta.state(now),
                    State::Stale {
                        usable_on_error: true
                    }
                ) =>
            {
                Ok(self.serve_hit(hit, Status::Stale, now).await)
            }
            _ => self.alone(Status::Miss).await,
        }
    }

    /// A follower's response: the leader's head, the body from the file as
    /// it grows.
    fn stream_growing(
        &self,
        head: &FillHead,
        file: std::fs::File,
        progress: watch::Receiver<Progress>,
    ) -> Response<TunnelBody> {
        struct Follow {
            file: tokio::fs::File,
            progress: watch::Receiver<Progress>,
            pos: u64,
            ended: bool,
        }
        let state = Follow {
            file: tokio::fs::File::from_std(file),
            progress,
            pos: 0,
            ended: false,
        };
        let chunks = stream::unfold(state, |mut st| async move {
            if st.ended {
                return None;
            }
            loop {
                let now = match &*st.progress.borrow() {
                    Progress::Body { written, .. } => Some((Some(*written), false)),
                    Progress::Done => Some((None, true)),
                    Progress::Failed | Progress::Released | Progress::Waiting => None,
                };
                let Some((limit, done)) = now else {
                    st.ended = true;
                    return Some((Err(io::Error::other("cache fill failed")), st));
                };
                let room = limit.map_or(READ_CHUNK as u64, |w| w.saturating_sub(st.pos));
                if room > 0 {
                    let mut buf = vec![0; room.min(READ_CHUNK as u64) as usize];
                    match st.file.read(&mut buf).await {
                        Ok(0) if done => return None,
                        Ok(0) => {}
                        Ok(n) => {
                            buf.truncate(n);
                            st.pos += n as u64;
                            return Some((Ok(Bytes::from(buf)), st));
                        }
                        Err(err) => {
                            st.ended = true;
                            return Some((Err(err), st));
                        }
                    }
                }
                if done {
                    return None;
                }
                if st.progress.changed().await.is_err() {
                    st.ended = true;
                    return Some((Err(io::Error::other("cache fill ended")), st));
                }
            }
        });
        let body = StreamBody::new(chunks.map(|chunk| chunk.map(Frame::data))).boxed_unsync();
        let mut response = Response::new(body);
        *response.status_mut() = head.status;
        *response.headers_mut() = head.headers.clone();
        response.headers_mut().remove(header::CONTENT_LENGTH);
        if let Some(length) = head.headers.get(header::CONTENT_LENGTH) {
            response
                .headers_mut()
                .insert(header::CONTENT_LENGTH, length.clone());
        }
        Status::Miss.set(&mut response);
        head_only(&self.visit.method, response)
    }

    /// One revalidation in the background (stale-while-revalidate).
    fn revalidate_in_background(self) {
        tokio::spawn(async move {
            let Some(hit) = self.lookup(policy::now()).await else {
                return;
            };
            // Dropping the response leaves the fill running detached.
            let _ = self.fill(Some(hit), true, true).await;
        });
    }

    /// A response from a stored entry: conditional requests, ranges, HEAD.
    async fn serve_hit(&self, hit: Hit, status: Status, now: u64) -> Response<TunnelBody> {
        self.cache.queue_compression(&hit.key, &hit.meta);
        let meta = &hit.meta;
        let mut headers = meta.header_map();
        headers.insert(header::AGE, HeaderValue::from(meta.age(now) / 1000));
        headers.insert(X_MYCEL_CACHE, status.header());
        let content_type = headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok());
        if compress::compressible(content_type) {
            add_vary_accept_encoding(&mut headers);
        }
        if hit.encoding != Encoding::Identity {
            headers.insert(header::CONTENT_ENCODING, hit.encoding.header_value());
            if let Some(etag) = headers
                .get(header::ETAG)
                .and_then(|v| coded_etag(v, hit.encoding))
            {
                headers.insert(header::ETAG, etag);
            }
        }
        let request = &self.visit.headers;

        if not_modified(request, &headers) && meta.status == 200 {
            let mut response = pages::empty(StatusCode::NOT_MODIFIED);
            headers.remove(header::CONTENT_TYPE);
            *response.headers_mut() = headers;
            return response;
        }

        let size = hit.size;
        let range = (meta.status == 200 && hit.encoding == Encoding::Identity)
            .then(|| byte_range(request, &headers, size))
            .flatten();
        let (code, start, len) = match range {
            Some(Ok((start, end))) => {
                headers.insert(
                    header::CONTENT_RANGE,
                    HeaderValue::from_str(&format!("bytes {start}-{end}/{size}")).expect("digits"),
                );
                (StatusCode::PARTIAL_CONTENT, start, end - start + 1)
            }
            Some(Err(())) => {
                let mut response = pages::empty(StatusCode::RANGE_NOT_SATISFIABLE);
                response.headers_mut().insert(
                    header::CONTENT_RANGE,
                    HeaderValue::from_str(&format!("bytes */{size}")).expect("digits"),
                );
                response
                    .headers_mut()
                    .insert(X_MYCEL_CACHE, status.header());
                return response;
            }
            None => (meta.status(), 0, size),
        };
        if code == StatusCode::PARTIAL_CONTENT || meta.status == 200 {
            headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
        }
        headers.insert(header::CONTENT_LENGTH, HeaderValue::from(len));

        let body = if self.visit.method == Method::HEAD {
            full_body(Bytes::new())
        } else {
            match hit.body {
                CachedBody::Ram(bytes) => {
                    let start = usize::try_from(start).unwrap_or(usize::MAX);
                    let end = start.saturating_add(usize::try_from(len).unwrap_or(0));
                    full_body(bytes.slice(start..end.min(bytes.len())))
                }
                CachedBody::File(file) => file_body(file, start, len).await,
            }
        };
        let mut response = Response::new(body);
        *response.status_mut() = code;
        *response.headers_mut() = headers;
        response
    }
}

/// The rest of a fill: reads the origin's body, hands it to the leader's
/// visitor and to the file, commits at the end.
struct FillTask {
    job: Job,
    lease: FillLease,
    head: Arc<FillHead>,
    freshness: mycel_cache::Freshness,
    request_time: u64,
    response_time: u64,
    detached: bool,
}

impl FillTask {
    async fn run(
        mut self,
        fill: Fill,
        mut body: TunnelBody,
        tx: mpsc::Sender<Result<Bytes, io::Error>>,
    ) {
        // The file is written on a blocking thread; the async side only
        // hands chunks over.
        let (to_disk, mut chunks) = mpsc::channel::<Bytes>(16);
        let progress = self.lease.sender.clone();
        let writer = tokio::task::spawn_blocking(move || {
            let mut fill = fill;
            while let Some(chunk) = chunks.blocking_recv() {
                fill.write(&chunk)?;
                let written = fill.size();
                progress.send_modify(|p| {
                    if let Progress::Body { written: w, .. } = p {
                        *w = written;
                    }
                });
            }
            Ok::<_, mycel_cache::Error>(fill)
        });
        let mut to_disk = Some(to_disk);
        let mut visitor = Some(tx);
        let mut complete = false;
        let mut read: u64 = 0;
        loop {
            let Some(frame) = body.frame().await else {
                complete = true;
                break;
            };
            let data = match frame {
                Ok(frame) => match frame.into_data() {
                    Ok(data) => data,
                    // Trailers are not stored.
                    Err(_) => continue,
                },
                Err(err) => {
                    debug!(id = %self.job.visit.request_id, "origin body: {err}");
                    if let Some(tx) = &visitor {
                        let _ = tx.send(Err(err)).await;
                    }
                    break;
                }
            };
            read += data.len() as u64;
            if let Some(disk) = &to_disk
                && disk.send(data.clone()).await.is_err()
            {
                // The writer stopped (too large, disk error): the entry is not stored.
                to_disk = None;
                self.lease.finish(Progress::Failed);
            }
            if let Some(tx) = &visitor
                && tx.send(Ok(data)).await.is_err()
            {
                visitor = None;
            }
            if visitor.is_none() {
                let wanted = self.detached
                    || self.lease.sender.receiver_count() > 0
                    || read <= DETACHED_FILL_LIMIT;
                if to_disk.is_none() || !wanted {
                    break;
                }
            }
        }
        drop(visitor);
        let stored = to_disk.is_some();
        drop(to_disk);
        let fill = match joined(writer.await) {
            Ok(fill) if complete && stored => fill,
            Ok(_) => {
                self.lease.finish(Progress::Failed);
                return;
            }
            Err(err) => {
                debug!(id = %self.job.visit.request_id, "not stored: {err}");
                self.lease.finish(Progress::Failed);
                return;
            }
        };
        let store = self.job.cache.store.clone();
        let url = self.job.url.clone();
        let visit = self.job.visit.clone();
        let head = self.head.clone();
        let (freshness, request_time, response_time) =
            (self.freshness, self.request_time, self.response_time);
        let result = tokio::task::spawn_blocking(move || {
            store.commit(
                fill,
                &url,
                &head.vary,
                &visit.headers,
                NewEntry {
                    status: head.status,
                    headers: &head.headers,
                    freshness,
                    request_time,
                    response_time,
                    encoding: head.encoding,
                },
            )
        })
        .await;
        match joined(result) {
            Ok((key, meta)) => {
                self.lease.finish(Progress::Done);
                // Stored afresh (e.g. after a purge): no compressed copies yet, even if the same
                // body had them before.
                self.job
                    .cache
                    .done
                    .lock()
                    .unwrap()
                    .remove(&(key.clone(), meta.blob));
                self.job.cache.queue_compression(&key, &meta);
            }
            Err(err) => {
                warn!("cache commit: {err}");
                self.lease.finish(Progress::Failed);
            }
        }
    }
}

/// Makes the compressed copies, one entry at a time, on its own thread.
fn compress_worker(
    store: &Cache,
    queued: &Mutex<std::collections::HashSet<Vec<u8>>>,
    done: &Done,
    jobs: &std::sync::mpsc::Receiver<CompressJob>,
) {
    while let Ok(job) = jobs.recv() {
        let mut body: Option<Vec<u8>> = None;
        let mut finished = true;
        for encoding in COMPRESSED {
            let linked = store.link_variant(&job.key, &job.identity, encoding);
            match linked {
                Ok(Derived::Unknown) => {}
                Ok(_) => continue,
                Err(err) => {
                    warn!("cache compression: {err}");
                    finished = false;
                    break;
                }
            }
            if body.is_none() {
                body = match store.read_body(&job.identity, job.size) {
                    Ok(Some(data)) => Some(data),
                    Ok(None) => break,
                    Err(err) => {
                        warn!("cache compression: {err}");
                        break;
                    }
                };
            }
            let data = body.as_deref().expect("read above");
            let started = std::time::Instant::now();
            let packed = match compress::compress(encoding, job.effort, data) {
                Ok(packed) => packed,
                Err(err) => {
                    warn!("cache compression ({encoding:?}): {err}");
                    continue;
                }
            };
            debug!(
                ?encoding,
                effort = ?job.effort,
                size = job.size,
                packed = packed.as_ref().map(Vec::len),
                ms = started.elapsed().as_millis(),
                "compressed"
            );
            match store.add_variant(&job.key, &job.identity, encoding, packed) {
                Ok(Derived::Gone) => {
                    finished = false;
                    break;
                }
                Ok(_) => {}
                Err(err) => {
                    warn!("cache compression: {err}");
                    finished = false;
                }
            }
        }
        if finished {
            let mut done = done.lock().unwrap();
            if done.len() >= DONE_MAX {
                done.clear();
            }
            done.insert((job.key.clone(), job.identity));
        }
        queued.lock().unwrap().remove(&job.key);
    }
}

/// Adds `Accept-Encoding` to `Vary`: the body depends on it.
fn add_vary_accept_encoding(headers: &mut HeaderMap) {
    let listed = headers
        .get_all(header::VARY)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|n| {
            let n = n.trim();
            n == "*" || n.eq_ignore_ascii_case("accept-encoding")
        });
    if !listed {
        headers.append(header::VARY, HeaderValue::from_static("Accept-Encoding"));
    }
}

/// The `ETag` of a compressed copy: the identity tag with the coding
/// appended (`"abc"` -> `"abc-br"`), so caches and conditionals tell the
/// copies apart.
fn coded_etag(etag: &HeaderValue, encoding: Encoding) -> Option<HeaderValue> {
    let text = etag.to_str().ok()?;
    let (weak, quoted) = match text.strip_prefix("W/") {
        Some(rest) => ("W/", rest),
        None => ("", text),
    };
    let inner = quoted.strip_prefix('"')?.strip_suffix('"')?;
    HeaderValue::from_str(&format!("{weak}\"{inner}-{}\"", encoding.as_str())).ok()
}

/// What a stored response varies by: its `Vary` without `Accept-Encoding`.
/// The store keeps the identity body and the edge picks the coding itself,
/// so codings are never separate entries (whether or not the origin says
/// `Vary: Accept-Encoding`).
fn effective_vary(response: &HeaderMap) -> Vec<String> {
    let mut names = vary_names(response).unwrap_or_default();
    names.retain(|n| n != header::ACCEPT_ENCODING.as_str());
    names
}

/// Headers for a fill: the visitor's, without conditionals and ranges, with
/// one content coding; the stored entry's validators when revalidating.
fn fill_headers(visitor: &HeaderMap, stale: Option<&Hit>) -> HeaderMap {
    let mut headers = visitor.clone();
    for name in &CONDITIONAL {
        headers.remove(name);
    }
    headers.remove(header::RANGE);
    // Any coding the visitor reads is fine: the leader streams it, the
    // store decodes it. A revalidation asks for the coding the stored body
    // came in, so the origin's validators match.
    let accepted = Accepted::of(visitor);
    let coding = match stale.map(|hit| hit.meta.fetched_encoding) {
        Some(fetched) if accepted.contains(fetched) => fetched.header_value(),
        _ => accepted.header_value(),
    };
    headers.insert(header::ACCEPT_ENCODING, coding);
    if let Some(hit) = stale {
        let stored = hit.meta.header_map();
        if let Some(etag) = stored.get(header::ETAG) {
            headers.insert(header::IF_NONE_MATCH, etag.clone());
        }
        if let Some(modified) = stored.get(header::LAST_MODIFIED) {
            headers.insert(header::IF_MODIFIED_SINCE, modified.clone());
        }
    }
    headers
}

/// Whether the visitor's copy is current (RFC 9110 §13.1.2, §13.1.3).
fn not_modified(request: &HeaderMap, stored: &HeaderMap) -> bool {
    if let Some(inm) = request.get(header::IF_NONE_MATCH) {
        let Some(etag) = stored.get(header::ETAG).and_then(|v| v.to_str().ok()) else {
            return false;
        };
        fn weak(tag: &str) -> &str {
            tag.trim().trim_start_matches("W/")
        }
        let etag = weak(etag);
        return inm
            .to_str()
            .is_ok_and(|list| list.split(',').any(|t| t.trim() == "*" || weak(t) == etag));
    }
    let (Some(since), Some(modified)) = (
        request
            .get(header::IF_MODIFIED_SINCE)
            .and_then(|v| httpdate::parse_http_date(v.to_str().ok()?).ok()),
        stored
            .get(header::LAST_MODIFIED)
            .and_then(|v| httpdate::parse_http_date(v.to_str().ok()?).ok()),
    ) else {
        return false;
    };
    modified <= since
}

/// The one byte range asked for, as inclusive `(start, end)`; `Err` when it
/// cannot be satisfied, `None` to send the whole body (no range, several,
/// or an `If-Range` that does not match).
fn byte_range(
    request: &HeaderMap,
    stored: &HeaderMap,
    size: u64,
) -> Option<Result<(u64, u64), ()>> {
    let range = request.get(header::RANGE)?.to_str().ok()?.trim();
    if let Some(if_range) = request.get(header::IF_RANGE) {
        let etag = stored.get(header::ETAG)?;
        // Strong comparison only.
        if if_range != etag || etag.as_bytes().starts_with(b"W/") {
            return None;
        }
    }
    let spec = range.strip_prefix("bytes=")?;
    if spec.contains(',') {
        return None;
    }
    let (first, last) = spec.split_once('-')?;
    let (first, last) = (first.trim(), last.trim());
    let range = if first.is_empty() {
        let suffix: u64 = last.parse().ok()?;
        if suffix == 0 || size == 0 {
            return Some(Err(()));
        }
        (size.saturating_sub(suffix), size - 1)
    } else {
        let start: u64 = first.parse().ok()?;
        let end = if last.is_empty() {
            size.saturating_sub(1)
        } else {
            last.parse::<u64>().ok()?.min(size.saturating_sub(1))
        };
        if start >= size || end < start {
            return Some(Err(()));
        }
        (start, end)
    };
    Some(Ok(range))
}

async fn file_body(file: std::fs::File, start: u64, len: u64) -> TunnelBody {
    let mut file = tokio::fs::File::from_std(file);
    if start > 0
        && let Err(err) = file.seek(SeekFrom::Start(start)).await
    {
        let failed = stream::once(async move { Err::<Frame<Bytes>, _>(err) });
        return StreamBody::new(failed).boxed_unsync();
    }
    let chunks = ReaderStream::with_capacity(file.take(len), READ_CHUNK);
    StreamBody::new(chunks.map(|chunk| chunk.map(Frame::data))).boxed_unsync()
}

/// The result of blocking cache work, errors as text.
pub(crate) fn joined<T>(
    result: Result<Result<T, mycel_cache::Error>, tokio::task::JoinError>,
) -> Result<T, String> {
    match result {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(err)) => Err(err.to_string()),
        Err(err) => Err(err.to_string()),
    }
}

/// HEAD gets the head only.
fn head_only(method: &Method, response: Response<TunnelBody>) -> Response<TunnelBody> {
    if *method != Method::HEAD {
        return response;
    }
    let (parts, _) = response.into_parts();
    Response::from_parts(parts, full_body(Bytes::new()))
}

/// Whether `found`, a lookup after taking fill `key`, is the copy the
/// caller decided by (`stale`, or none). Access times and compressed
/// variants change without the copy changing; a revalidation changes its
/// response time.
fn same_copy(found: Option<&Hit>, stale: Option<&Hit>, key: &[u8]) -> bool {
    match (found, stale) {
        (None, None) => true,
        (Some(found), Some(stale)) => {
            let (a, b) = (&found.meta, &stale.meta);
            found.key == key
                && found.key == stale.key
                && a.blob == b.blob
                && a.response_time == b.response_time
                && a.initial_age == b.initial_age
                && a.freshness == b.freshness
        }
        _ => false,
    }
}

fn tokio_stream_from<T: Send + 'static>(
    rx: mpsc::Receiver<T>,
) -> impl futures_util::Stream<Item = T> + Send {
    stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    })
}

/// `host/path?q` -> (`host`, `/path?q`).
fn split_host_path(value: &str) -> Option<(&str, String)> {
    let (host, path) = value.split_once('/')?;
    Some((host, format!("/{path}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.append(*name, HeaderValue::from_str(value).unwrap());
        }
        map
    }

    #[test]
    fn ranges() {
        let none = HeaderMap::new();
        let r = |v: &str| byte_range(&headers(&[("range", v)]), &none, 100);
        assert_eq!(r("bytes=0-9"), Some(Ok((0, 9))));
        assert_eq!(r("bytes=90-"), Some(Ok((90, 99))));
        assert_eq!(r("bytes=-10"), Some(Ok((90, 99))));
        assert_eq!(r("bytes=95-200"), Some(Ok((95, 99))));
        assert_eq!(r("bytes=100-"), Some(Err(())));
        assert_eq!(r("bytes=-0"), Some(Err(())));
        assert_eq!(r("bytes=0-1,5-6"), None);
        assert_eq!(r("items=0-1"), None);
        assert_eq!(byte_range(&none, &none, 100), None);

        let etag = headers(&[("etag", "\"v1\"")]);
        let with = |if_range: &str| {
            byte_range(
                &headers(&[("range", "bytes=0-0"), ("if-range", if_range)]),
                &etag,
                100,
            )
        };
        assert_eq!(with("\"v1\""), Some(Ok((0, 0))));
        assert_eq!(with("\"v2\""), None);
    }

    #[test]
    fn conditionals() {
        let stored = headers(&[
            ("etag", "W/\"abc\""),
            ("last-modified", "Mon, 16 Nov 2026 10:00:00 GMT"),
        ]);
        assert!(not_modified(
            &headers(&[("if-none-match", "\"abc\"")]),
            &stored
        ));
        assert!(not_modified(
            &headers(&[("if-none-match", "\"x\", W/\"abc\"")]),
            &stored
        ));
        assert!(!not_modified(
            &headers(&[("if-none-match", "\"x\"")]),
            &stored
        ));
        assert!(not_modified(
            &headers(&[("if-modified-since", "Mon, 16 Nov 2026 10:00:00 GMT")]),
            &stored
        ));
        assert!(!not_modified(
            &headers(&[("if-modified-since", "Mon, 16 Nov 2026 09:00:00 GMT")]),
            &stored
        ));
        // If-None-Match wins over If-Modified-Since.
        assert!(!not_modified(
            &headers(&[
                ("if-none-match", "\"x\""),
                ("if-modified-since", "Mon, 16 Nov 2026 10:00:00 GMT")
            ]),
            &stored
        ));
    }

    #[test]
    fn codings_are_not_entries() {
        assert_eq!(effective_vary(&HeaderMap::new()), Vec::<String>::new());
        assert_eq!(
            effective_vary(&headers(&[("vary", "Accept-Encoding, Origin")])),
            vec!["origin"]
        );
    }

    #[test]
    fn coded_copies_get_their_own_etag_and_vary() {
        let tag = |v: &str, e| coded_etag(&HeaderValue::from_str(v).unwrap(), e);
        assert_eq!(tag("\"abc\"", Encoding::Br).unwrap(), "\"abc-br\"");
        assert_eq!(tag("W/\"abc\"", Encoding::Zstd).unwrap(), "W/\"abc-zstd\"");
        assert_eq!(tag("abc", Encoding::Gzip), None);

        let mut h = headers(&[("vary", "Origin")]);
        add_vary_accept_encoding(&mut h);
        let all: Vec<_> = h.get_all("vary").iter().collect();
        assert_eq!(all, ["Origin", "Accept-Encoding"]);
        let mut h = headers(&[("vary", "accept-encoding")]);
        add_vary_accept_encoding(&mut h);
        assert_eq!(h.get_all("vary").iter().count(), 1);
    }

    #[test]
    fn fill_requests() {
        let visitor = headers(&[
            ("accept-encoding", "gzip, deflate, br, zstd"),
            ("if-none-match", "\"mine\""),
            ("range", "bytes=0-1"),
            ("cookie", "a=b"),
        ]);
        let out = fill_headers(&visitor, None);
        assert_eq!(out["accept-encoding"], "br, zstd, gzip");
        assert!(!out.contains_key("if-none-match"));
        assert!(!out.contains_key("range"));
        assert_eq!(out["cookie"], "a=b");
    }

    #[test]
    fn decisions() {
        let site = |rules: &[(&str, &str)]| EdgeSite {
            id: Uuid::nil(),
            owner: "o".into(),
            name: "s".into(),
            hostnames: vec![],
            target: Target::Tunnel(Uuid::nil()),
            owner_hints: None,
            cache: true,
            cache_rules: rules
                .iter()
                .map(|(p, a)| rules::Rule {
                    path: (*p).into(),
                    action: a.parse().unwrap(),
                })
                .collect(),
            https_redirect: false,
            canonical_hostname: None,
            header_rules: Vec::new(),
            fallbacks: Vec::new(),
            access: Default::default(),
            rules: Default::default(),
            http3: true,
            hsts: None,
            routes: Vec::new(),
            pages: None,
            paused: false,
            path_rules: Default::default(),
        };
        let none = HeaderMap::new();
        let ttl = |d: Decision| match d {
            Decision::Use { rule_ttl } => Some(rule_ttl),
            Decision::Bypass => None,
        };
        let s = site(&[("/api/*", "bypass"), ("*", "5m")]);
        assert_eq!(
            ttl(decide(&Method::GET, &none, "/", &s)),
            Some(Some(300_000))
        );
        assert_eq!(ttl(decide(&Method::GET, &none, "/api/x", &s)), None);
        assert_eq!(ttl(decide(&Method::POST, &none, "/", &s)), None);
        assert_eq!(
            ttl(decide(
                &Method::GET,
                &headers(&[("cookie", "a=b")]),
                "/",
                &s
            )),
            Some(None)
        );
        assert_eq!(
            ttl(decide(
                &Method::GET,
                &headers(&[("authorization", "x")]),
                "/",
                &s
            )),
            None
        );
        assert_eq!(
            ttl(decide(
                &Method::GET,
                &headers(&[("upgrade", "websocket")]),
                "/",
                &s
            )),
            None
        );
        let mut off = site(&[]);
        off.cache = false;
        assert_eq!(ttl(decide(&Method::GET, &none, "/", &off)), None);
    }
}
