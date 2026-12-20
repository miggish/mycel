//! Traffic counts at the edge, per minute: per site and configured hostname
//! entry (requests by status class, edge errors, cache results, bytes, origin
//! times), per tunnel (requests, bytes, errors, agent sessions) and per relay
//! peer (what went over the relay to and from it).
//!
//! Visitors only add to counters in memory: a few short lock holds per
//! request, on one of several shards (by thread), never across an await.
//! Every minute the edge takes the closed minutes ([`Stats::take`]) and
//! reports them (`crate::edge`); a write for a minute already taken goes to
//! the oldest open one, so a minute's report never changes once taken.
//! Bodies are counted as they stream ([`Stats::count_body`]), into the
//! minute the bytes flow in.

use std::{
    collections::{BTreeMap, HashMap},
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicI64, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::body::{Body, Frame, SizeHint};
use mycel_tunnel::body::TunnelBody;
use uuid::Uuid;

use crate::{
    cache,
    sync::{RelayMinute, SiteCounts, SiteMinute, StatsReport, TopDim, TopMinute, TunnelMinute},
};

/// Buckets of a time histogram: bucket 0 holds the times below 16 µs, bucket
/// i (0 < i < 23) those in [16 µs << (i - 1), 16 µs << i), bucket 23 those
/// from 16 µs << 22 (about 67 s) on. The origin's response timeout (100 s by
/// default) falls in the last one.
pub const TIME_BUCKETS: usize = 24;
/// Upper bound of bucket 0, in microseconds.
const TIME_BASE_MICROS: f64 = 16.0;

/// A time histogram (see [`TIME_BUCKETS`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Times(pub [u64; TIME_BUCKETS]);

impl Default for Times {
    fn default() -> Self {
        Self([0; TIME_BUCKETS])
    }
}

impl Times {
    pub fn count(&mut self, took: Duration) {
        let micros = u64::try_from(took.as_micros()).unwrap_or(u64::MAX);
        let slot = (u64::BITS - (micros >> 4).leading_zeros()) as usize;
        self.0[slot.min(TIME_BUCKETS - 1)] += 1;
    }

    /// Adds bucket counts as stored or sent (possibly shorter; longer ones
    /// fold into the last bucket).
    pub fn add_counts(&mut self, counts: &[u64]) {
        for (i, n) in counts.iter().enumerate() {
            self.0[i.min(TIME_BUCKETS - 1)] += n;
        }
    }

    /// Adds `other`'s counts.
    pub fn add(&mut self, other: &Times) {
        for (a, b) in self.0.iter_mut().zip(other.0) {
            *a += b;
        }
    }

    /// Without the trailing zero counts.
    pub fn to_vec(self) -> Vec<u64> {
        let n = self.0.iter().rposition(|&c| c > 0).map_or(0, |i| i + 1);
        self.0[..n].to_vec()
    }

    /// Total and percentile estimates; `None` when empty. Within a bucket (a
    /// factor of two wide) the times are assumed to spread evenly on a log
    /// scale; a time in the last bucket reads as its lower bound.
    pub fn latency(&self) -> Option<mycel_api::types::Latency> {
        let total: u64 = self.0.iter().sum();
        if total == 0 {
            return None;
        }
        let percentile = |p: f64| {
            let rank = p * total as f64;
            let mut below = 0u64;
            for (i, &n) in self.0.iter().enumerate() {
                if n == 0 || ((below + n) as f64) < rank {
                    below += n;
                    continue;
                }
                let frac = (rank - below as f64) / n as f64;
                let upper = TIME_BASE_MICROS * f64::powi(2.0, i as i32);
                let micros = match i {
                    0 => upper * frac,
                    _ if i == TIME_BUCKETS - 1 => upper / 2.0,
                    _ => upper / 2.0 * frac.exp2(),
                };
                // To the hundredth.
                return (micros * 100.0).round() / 100.0;
            }
            0.0
        };
        Some(mycel_api::types::Latency {
            count: total,
            p50: percentile(0.5),
            p90: percentile(0.9),
            p99: percentile(0.99),
        })
    }
}

impl SiteCounts {
    /// Adds `other`, histogram included.
    pub fn add(&mut self, other: &SiteCounts) {
        self.requests += other.requests;
        self.other += other.other;
        self.s2xx += other.s2xx;
        self.s3xx += other.s3xx;
        self.s4xx += other.s4xx;
        self.s5xx += other.s5xx;
        self.edge_errors += other.edge_errors;
        self.hit += other.hit;
        self.stale += other.stale;
        self.revalidated += other.revalidated;
        self.miss += other.miss;
        self.uncacheable += other.uncacheable;
        self.bypass += other.bypass;
        self.bytes_out += other.bytes_out;
        self.bytes_in += other.bytes_in;
        if !other.origin_time.is_empty() {
            let mut times = Times::default();
            times.add_counts(&self.origin_time);
            times.add_counts(&other.origin_time);
            self.origin_time = times.to_vec();
        }
    }
}

impl TunnelMinute {
    /// Adds `other`'s counts; sessions are a gauge (the larger one).
    pub fn add(&mut self, other: &TunnelMinute) {
        self.requests += other.requests;
        self.bytes_out += other.bytes_out;
        self.bytes_in += other.bytes_in;
        self.errors += other.errors;
        self.sessions = self.sessions.max(other.sessions);
        self.relayed += other.relayed;
    }
}

impl RelayMinute {
    /// Adds `other`'s counts.
    pub fn add(&mut self, other: &RelayMinute) {
        self.sent += other.sent;
        self.refused += other.refused;
        self.failed += other.failed;
        self.served += other.served;
        self.bytes_to += other.bytes_to;
        self.bytes_from += other.bytes_from;
    }

    /// Nothing counted.
    pub fn is_empty(&self) -> bool {
        [
            self.sent,
            self.refused,
            self.failed,
            self.served,
            self.bytes_to,
            self.bytes_from,
        ]
        .iter()
        .all(|n| *n == 0)
    }
}

/// What became of a visitor's request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// An answer from the origin or the cache, with the cache's result if
    /// the request went through it.
    Answered(u16, Option<cache::Status>),
    /// An error page of the edge.
    EdgeError,
    /// 403 by the site's access rules: a 4xx, `blocked` in the status
    /// list.
    Blocked,
    /// 429 by a rate limit of the site's access rules: a 4xx,
    /// `rate_limited` in the status list.
    RateLimited,
}

/// A site's counts in memory.
#[derive(Debug, Default)]
struct SiteTally {
    counts: SiteCounts,
    origin_time: Times,
    /// The busiest keys, per [`TopDim`] (in the order of `TopDim::ALL`).
    top: [Top; 5],
}

/// Keys one shard keeps per (minute, site, hostname entry) and dimension.
const TOP_TRACKED: usize = 64;
/// Keys a report has per site, hostname entry and dimension (the busiest).
pub const TOP_REPORTED: usize = 50;
/// Paths are cut to this many bytes (at a character boundary).
const PATH_MAX: usize = 200;

/// One key's counts in memory.
#[derive(Debug, Default)]
struct TopTally {
    counts: SiteCounts,
    origin_time: Times,
    /// Requests, plus those of the key it replaced (see [`Top`]).
    weight: u64,
}

impl TopTally {
    fn add(&mut self, other: &TopTally) {
        self.counts.add(&other.counts);
        self.origin_time.add(&other.origin_time);
        self.weight += other.weight;
    }
}

/// The busiest keys of one dimension, at most [`TOP_TRACKED`]
/// ("space-saving"): a new key past that takes the place of the one with
/// the least weight and inherits its weight, so a key requested often
/// enough in the minute is kept, however many rare keys come along (a
/// scanner's random paths take each other's places).
#[derive(Debug, Default)]
struct Top(HashMap<Box<str>, TopTally>);

impl Top {
    /// The tally of `key`, made if needed (replacing the lightest).
    fn entry(&mut self, key: &str) -> &mut TopTally {
        if !self.0.contains_key(key) {
            let mut weight = 0;
            if self.0.len() >= TOP_TRACKED
                && let Some(lightest) = self
                    .0
                    .iter()
                    .min_by_key(|(_, t)| t.weight)
                    .map(|(k, _)| k.clone())
                && let Some(gone) = self.0.remove(&lightest)
            {
                weight = gone.weight;
            }
            self.0.insert(
                key.into(),
                TopTally {
                    weight,
                    ..TopTally::default()
                },
            );
        }
        self.0.get_mut(key).expect("just inserted")
    }

    /// Adds `other`'s keys (no limit: shards are merged, then cut).
    fn merge(&mut self, other: Top) {
        for (key, tally) in other.0 {
            self.0.entry(key).or_default().add(&tally);
        }
    }

    /// The [`TOP_REPORTED`] busiest keys by requests.
    fn report(self, dim: TopDim) -> impl Iterator<Item = TopMinute> {
        let mut keys: Vec<_> = self.0.into_iter().collect();
        keys.sort_by(|a, b| {
            b.1.counts
                .requests
                .cmp(&a.1.counts.requests)
                .then_with(|| a.0.cmp(&b.0))
        });
        keys.truncate(TOP_REPORTED);
        keys.into_iter().map(move |(key, tally)| {
            let mut counts = tally.counts;
            counts.origin_time = tally.origin_time.to_vec();
            TopMinute {
                dim,
                key: key.into(),
                counts,
            }
        })
    }
}

/// A request's keys in the top lists, except its status (known only once answered).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct TopKeys {
    pub path: Box<str>,
    pub referrer: Box<str>,
    pub agent: &'static str,
    /// `h1`, `h2` or `h3`.
    pub protocol: &'static str,
}

impl TopKeys {
    /// From the request's path (without its query), headers and HTTP
    /// version.
    pub(crate) fn of(path: &str, headers: &http::HeaderMap, version: http::Version) -> Self {
        let text = |name| headers.get(name).and_then(|v| v.to_str().ok());
        Self {
            path: cut(path, PATH_MAX).into(),
            referrer: referrer_key(text(http::header::REFERER)).into(),
            agent: agent_family(text(http::header::USER_AGENT)),
            protocol: protocol_key(version),
        }
    }
}

/// The visitor's HTTP version: `h3` for HTTP/3, `h2` for HTTP/2, `h1` for
/// anything before.
fn protocol_key(version: http::Version) -> &'static str {
    match version {
        http::Version::HTTP_3 => "h3",
        http::Version::HTTP_2 => "h2",
        _ => "h1",
    }
}

/// `text`, at most `max` bytes (cut at a character boundary).
fn cut(text: &str, max: usize) -> &str {
    if text.len() <= max {
        return text;
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// The host of a Referer, lowercase: `(none)` without one, `(other)` for
/// one without a host.
fn referrer_key(referer: Option<&str>) -> String {
    let Some(referer) = referer.map(str::trim).filter(|r| !r.is_empty()) else {
        return "(none)".into();
    };
    match referer.parse::<http::Uri>().ok().and_then(|uri| {
        uri.host()
            .map(|h| h.trim_end_matches('.').to_ascii_lowercase())
    }) {
        Some(host) if !host.is_empty() => cut(&host, 253).to_owned(),
        _ => "(other)".into(),
    }
}

/// A coarse family of a User-Agent: well-known crawlers, HTTP libraries
/// and tools, then browsers. Bots come first: many also say `Chrome/`.
fn agent_family(agent: Option<&str>) -> &'static str {
    let Some(agent) = agent.filter(|a| !a.trim().is_empty()) else {
        return "(none)";
    };
    let agent = agent.to_ascii_lowercase();
    const FAMILIES: &[(&str, &str)] = &[
        ("googlebot", "Googlebot"),
        ("google-inspectiontool", "Googlebot"),
        ("bingbot", "Bingbot"),
        ("applebot", "Applebot"),
        ("duckduckbot", "DuckDuckBot"),
        ("yandex", "YandexBot"),
        ("baiduspider", "Baiduspider"),
        ("gptbot", "GPTBot"),
        ("chatgpt-user", "ChatGPT"),
        ("oai-searchbot", "ChatGPT"),
        ("claudebot", "ClaudeBot"),
        ("claude-user", "Claude"),
        ("perplexitybot", "PerplexityBot"),
        ("ccbot", "CCBot"),
        ("bytespider", "Bytespider"),
        ("meta-externalagent", "Meta"),
        ("facebookexternalhit", "Meta"),
        ("twitterbot", "Twitterbot"),
        ("slackbot", "Slackbot"),
        ("discordbot", "Discordbot"),
        ("ahrefsbot", "AhrefsBot"),
        ("semrushbot", "SemrushBot"),
        ("petalbot", "PetalBot"),
        ("mj12bot", "MJ12bot"),
        ("dotbot", "DotBot"),
        ("uptimerobot", "Monitoring"),
        ("pingdom", "Monitoring"),
        ("statuscake", "Monitoring"),
        ("bot", "Other bot"),
        ("crawler", "Other bot"),
        ("spider", "Other bot"),
        ("curl/", "curl"),
        ("wget/", "Wget"),
        ("python", "Python"),
        ("aiohttp", "Python"),
        ("go-http-client", "Go"),
        ("node-fetch", "Node.js"),
        ("undici", "Node.js"),
        ("axios", "Node.js"),
        ("node", "Node.js"),
        ("okhttp", "OkHttp"),
        ("java/", "Java"),
        ("apache-httpclient", "Java"),
        ("postmanruntime", "Postman"),
        ("insomnia", "Insomnia"),
        ("reqwest", "Rust"),
        ("hyper", "Rust"),
        ("edg/", "Edge"),
        ("edga/", "Edge"),
        ("edgios/", "Edge"),
        ("opr/", "Opera"),
        ("opera", "Opera"),
        ("samsungbrowser", "Samsung Internet"),
        ("firefox/", "Firefox"),
        ("fxios/", "Firefox"),
        ("chrome/", "Chrome"),
        ("crios/", "Chrome"),
        ("chromium/", "Chrome"),
        ("safari/", "Safari"),
    ];
    FAMILIES
        .iter()
        .find(|(needle, _)| agent.contains(needle))
        .map_or("Other", |(_, family)| family)
}

/// The key of an outcome in the status list.
fn status_key(outcome: Outcome) -> std::borrow::Cow<'static, str> {
    match outcome {
        Outcome::EdgeError => "edge".into(),
        Outcome::Blocked => "blocked".into(),
        Outcome::RateLimited => "rate_limited".into(),
        Outcome::Answered(status, _) => status.to_string().into(),
    }
}

/// Counts `outcome` in `c` (`cache`: the site and edge have the cache on).
fn count_outcome(c: &mut SiteCounts, outcome: Outcome, cache: bool) {
    c.requests += 1;
    let status = match outcome {
        Outcome::EdgeError => {
            c.edge_errors += 1;
            return;
        }
        Outcome::Blocked => 403,
        Outcome::RateLimited => 429,
        Outcome::Answered(status, cache_status) => {
            if cache && let Some(cache_status) = cache_status {
                *match cache_status {
                    cache::Status::Hit => &mut c.hit,
                    cache::Status::Stale => &mut c.stale,
                    cache::Status::Revalidated => &mut c.revalidated,
                    cache::Status::Miss => &mut c.miss,
                    cache::Status::Uncacheable => &mut c.uncacheable,
                    cache::Status::Bypass => &mut c.bypass,
                } += 1;
            }
            status
        }
    };
    *match status {
        200..=299 => &mut c.s2xx,
        300..=399 => &mut c.s3xx,
        400..=499 => &mut c.s4xx,
        500..=599 => &mut c.s5xx,
        _ => &mut c.other,
    } += 1;
}

#[derive(Debug, Default)]
struct Shard {
    /// (minute, site) -> hostname entry -> counts.
    sites: HashMap<(i64, Uuid), HashMap<Arc<str>, SiteTally>>,
    tunnels: HashMap<(i64, Uuid), TunnelMinute>,
    /// (minute, peer PoP) -> relay counts.
    relay: HashMap<(i64, String), RelayMinute>,
}

/// One minute's counts, taken from all shards.
#[derive(Default)]
struct Taken {
    sites: BTreeMap<(Uuid, Arc<str>), SiteTally>,
    tunnels: BTreeMap<Uuid, TunnelMinute>,
    relay: BTreeMap<String, RelayMinute>,
}

const SHARDS: usize = 16;

static NEXT_SHARD: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// The shard of this thread: threads spread over the shards.
    static SHARD: usize = NEXT_SHARD.fetch_add(1, Ordering::Relaxed) % SHARDS;
}

/// The edge's counters.
#[derive(Debug)]
pub(crate) struct Stats {
    shards: Vec<Mutex<Shard>>,
    /// Minutes before this were taken; writes for them go here instead.
    open_from: AtomicI64,
}

impl Default for Stats {
    fn default() -> Self {
        Self {
            shards: (0..SHARDS).map(|_| Mutex::default()).collect(),
            open_from: AtomicI64::new(i64::MIN),
        }
    }
}

/// Start of the current minute, Unix seconds.
pub(crate) fn this_minute() -> i64 {
    crate::store::now().div_euclid(60) * 60
}

impl Stats {
    fn with_shard<T>(&self, f: impl FnOnce(&mut Shard, i64) -> T) -> T {
        let index = SHARD.with(|s| *s);
        let mut shard = self.shards[index].lock().unwrap();
        // Read under the shard lock: `take` raises it before it drains
        // the shard, so no write lands in a minute already taken.
        let open_from = self.open_from.load(Ordering::Relaxed);
        f(&mut shard, open_from)
    }

    /// Adds to a site's counts for `minute` (or the oldest open one).
    fn site_at(&self, minute: i64, site: Uuid, entry: &Arc<str>, f: impl FnOnce(&mut SiteTally)) {
        self.with_shard(|shard, open_from| {
            let entries = shard
                .sites
                .entry((minute.max(open_from), site))
                .or_default();
            match entries.get_mut(&**entry) {
                Some(tally) => f(tally),
                None => f(entries.entry(entry.clone()).or_default()),
            }
        });
    }

    fn tunnel_at(&self, minute: i64, tunnel: Uuid, f: impl FnOnce(&mut TunnelMinute)) {
        self.with_shard(|shard, open_from| {
            let counts = shard
                .tunnels
                .entry((minute.max(open_from), tunnel))
                .or_insert_with(|| TunnelMinute {
                    tunnel_id: tunnel,
                    ..TunnelMinute::default()
                });
            f(counts);
        });
    }

    /// A request proxied through `tunnel`; `failed`: it got no answer (no
    /// session, timeout, the agent's error); `relayed`: an agent on a relay
    /// peer answered it.
    pub(crate) fn tunnel_request(&self, tunnel: Uuid, failed: bool, relayed: bool) {
        self.tunnel_at(this_minute(), tunnel, |t| {
            t.requests += 1;
            t.errors += u64::from(failed);
            t.relayed += u64::from(relayed);
        });
    }

    /// Adds `counts` (its `peer` names the relay peer) to `minute` (or the
    /// oldest open one).
    pub(crate) fn relay_at(&self, minute: i64, counts: &RelayMinute) {
        if counts.is_empty() {
            return;
        }
        self.with_shard(|shard, open_from| {
            shard
                .relay
                .entry((minute.max(open_from), counts.peer.clone()))
                .or_insert_with(|| RelayMinute {
                    peer: counts.peer.clone(),
                    ..RelayMinute::default()
                })
                .add(counts);
        });
    }

    /// Notes `sessions` agent sessions of `tunnel` in `minute`; the minute
    /// keeps the highest count.
    pub(crate) fn tunnel_sessions(&self, minute: i64, tunnel: Uuid, sessions: usize) {
        self.tunnel_at(minute, tunnel, |t| {
            t.sessions = t.sessions.max(sessions as u64);
        });
    }

    /// Takes every minute before `before`: one report per minute, oldest
    /// first. Later writes for those minutes go to `before`.
    pub(crate) fn take(&self, pop: &str, before: i64) -> Vec<StatsReport> {
        self.open_from.fetch_max(before, Ordering::Relaxed);
        let mut minutes: BTreeMap<i64, Taken> = BTreeMap::new();
        for shard in &self.shards {
            let mut shard = shard.lock().unwrap();
            let taken: Vec<(i64, Uuid)> = shard
                .sites
                .keys()
                .filter(|(minute, _)| *minute < before)
                .copied()
                .collect();
            for key in taken {
                let entries = shard.sites.remove(&key).unwrap_or_default();
                let sites = &mut minutes.entry(key.0).or_default().sites;
                for (entry, tally) in entries {
                    let sum = sites.entry((key.1, entry)).or_default();
                    sum.counts.add(&tally.counts);
                    sum.origin_time.add(&tally.origin_time);
                    for (sum, top) in sum.top.iter_mut().zip(tally.top) {
                        sum.merge(top);
                    }
                }
            }
            let taken: Vec<(i64, Uuid)> = shard
                .tunnels
                .keys()
                .filter(|(minute, _)| *minute < before)
                .copied()
                .collect();
            for key in taken {
                let Some(counts) = shard.tunnels.remove(&key) else {
                    continue;
                };
                minutes
                    .entry(key.0)
                    .or_default()
                    .tunnels
                    .entry(key.1)
                    .or_insert_with(|| TunnelMinute {
                        tunnel_id: key.1,
                        ..TunnelMinute::default()
                    })
                    .add(&counts);
            }
            let taken: Vec<(i64, String)> = shard
                .relay
                .keys()
                .filter(|(minute, _)| *minute < before)
                .cloned()
                .collect();
            for key in taken {
                let Some(counts) = shard.relay.remove(&key) else {
                    continue;
                };
                minutes
                    .entry(key.0)
                    .or_default()
                    .relay
                    .entry(key.1)
                    .or_insert_with(|| RelayMinute {
                        peer: counts.peer.clone(),
                        ..RelayMinute::default()
                    })
                    .add(&counts);
            }
        }
        minutes
            .into_iter()
            .map(
                |(
                    minute,
                    Taken {
                        sites,
                        tunnels,
                        relay,
                    },
                )| StatsReport {
                    pop: pop.to_owned(),
                    minute,
                    sites: sites
                        .into_iter()
                        .map(|((site_id, entry), tally)| {
                            let mut counts = tally.counts;
                            counts.origin_time = tally.origin_time.to_vec();
                            let top = TopDim::ALL
                                .into_iter()
                                .zip(tally.top)
                                .flat_map(|(dim, top)| top.report(dim))
                                .collect();
                            SiteMinute {
                                site_id,
                                hostname: entry.to_string(),
                                counts,
                                top,
                            }
                        })
                        .collect(),
                    tunnels: tunnels.into_values().collect(),
                    relay: relay.into_values().collect(),
                    relay_peers: Vec::new(),
                },
            )
            .collect()
    }
}

/// Where one visitor request's counts go: its site, the configured
/// hostname entry that matched and its keys in the top lists. Cheap to
/// clone.
#[derive(Debug, Clone)]
pub(crate) struct Meter {
    stats: Arc<Stats>,
    site: Uuid,
    entry: Arc<str>,
    /// The request may go through the cache (site and edge have it on).
    cache: bool,
    keys: Arc<TopKeys>,
}

/// Where a dimension's list is in [`SiteTally::top`].
const PATHS: usize = 0;
const STATUSES: usize = 1;
const REFERRERS: usize = 2;
const AGENTS: usize = 3;
const PROTOCOLS: usize = 4;

impl Meter {
    pub(crate) fn new(
        stats: &Arc<Stats>,
        site: Uuid,
        entry: Arc<str>,
        cache: bool,
        keys: TopKeys,
    ) -> Self {
        Self {
            stats: stats.clone(),
            site,
            entry,
            cache,
            keys: Arc::new(keys),
        }
    }

    fn site(&self, minute: i64, f: impl FnOnce(&mut SiteTally)) {
        self.stats.site_at(minute, self.site, &self.entry, f);
    }

    /// `f` on the site's counts and on the request's entries in the path,
    /// referrer, user agent and protocol lists (the status is not known
    /// before the answer).
    fn site_and_keys(&self, minute: i64, f: impl Fn(&mut SiteCounts, &mut Times)) {
        self.site(minute, |t| {
            f(&mut t.counts, &mut t.origin_time);
            for (dim, key) in [
                (PATHS, &*self.keys.path),
                (REFERRERS, &*self.keys.referrer),
                (AGENTS, self.keys.agent),
                (PROTOCOLS, self.keys.protocol),
            ] {
                let entry = t.top[dim].entry(key);
                f(&mut entry.counts, &mut entry.origin_time);
            }
        });
    }

    /// The request was answered (its response head is out).
    pub(crate) fn answered(&self, outcome: Outcome) {
        let status = status_key(outcome);
        self.site(this_minute(), |t| {
            count_outcome(&mut t.counts, outcome, self.cache);
            for (dim, key) in [
                (PATHS, &*self.keys.path),
                (STATUSES, &*status),
                (REFERRERS, &*self.keys.referrer),
                (AGENTS, self.keys.agent),
                (PROTOCOLS, self.keys.protocol),
            ] {
                let entry = t.top[dim].entry(key);
                entry.weight += 1;
                count_outcome(&mut entry.counts, outcome, self.cache);
            }
        });
    }

    /// An origin round trip took `took` (to the response head).
    pub(crate) fn origin_time(&self, took: Duration) {
        self.site_and_keys(this_minute(), |_, times| times.count(took));
    }

    /// `body` counted as it goes to the visitor.
    pub(crate) fn count_out(&self, body: TunnelBody) -> TunnelBody {
        Stats::count_body(body, Flow::Out(self.clone()))
    }

    /// `body` counted as it comes from the origin (through `tunnel`, if
    /// any: its bytes in, and its errors when the stream fails).
    pub(crate) fn count_in(&self, body: TunnelBody, tunnel: Option<Uuid>) -> TunnelBody {
        Stats::count_body(
            body,
            Flow::In {
                meter: self.clone(),
                tunnel,
            },
        )
    }
}

/// Which way a counted body goes.
#[derive(Debug)]
pub(crate) enum Flow {
    /// To the visitor.
    Out(Meter),
    /// From the origin.
    In { meter: Meter, tunnel: Option<Uuid> },
    /// To a tunnel's agent (a request body).
    ToAgent(Arc<Stats>, Uuid),
}

/// Counters of an upgraded connection (a WebSocket after its 101): bytes
/// from the origin count like a response body (in from the origin, out to
/// the visitor), bytes from the visitor like a request body (only a
/// tunnel's, as bytes to its agent).
#[derive(Debug)]
pub(crate) struct UpgradeCounters {
    out: Counter,
    from_origin: Counter,
    to_agent: Option<Counter>,
}

impl UpgradeCounters {
    pub(crate) fn new(meter: &Meter, tunnel: Option<Uuid>) -> Self {
        Self {
            out: Counter::new(Flow::Out(meter.clone())),
            from_origin: Counter::new(Flow::In {
                meter: meter.clone(),
                tunnel,
            }),
            to_agent: tunnel.map(|id| Counter::new(Flow::ToAgent(meter.stats.clone(), id))),
        }
    }

    /// `bytes` went from the origin to the visitor.
    pub(crate) fn towards_visitor(&mut self, bytes: usize) {
        self.out.add(bytes);
        self.from_origin.add(bytes);
    }

    /// `bytes` went from the visitor to the origin.
    pub(crate) fn towards_origin(&mut self, bytes: usize) {
        if let Some(counter) = &mut self.to_agent {
            counter.add(bytes);
        }
    }
}

/// A body whose data bytes go to its counter as they pass. Size hint and
/// end of stream are the inner body's (hyper sets Content-Length from
/// them).
struct Counted {
    inner: TunnelBody,
    counter: Counter,
}

/// Bytes on their way to `flow`'s counters: added when the minute turns,
/// and when the counter is flushed or dropped.
#[derive(Debug)]
struct Counter {
    flow: Flow,
    /// Not yet added to the counters.
    bytes: u64,
    /// The minute `bytes` belong to.
    minute: i64,
}

impl Counter {
    fn new(flow: Flow) -> Self {
        Self {
            flow,
            bytes: 0,
            minute: this_minute(),
        }
    }

    fn add(&mut self, bytes: usize) {
        let minute = this_minute();
        if minute != self.minute {
            self.flush();
            self.minute = minute;
        }
        self.bytes += bytes as u64;
    }

    fn flush(&mut self) {
        let bytes = std::mem::take(&mut self.bytes);
        if bytes == 0 {
            return;
        }
        let minute = self.minute;
        match &self.flow {
            Flow::Out(meter) => meter.site_and_keys(minute, |c, _| c.bytes_out += bytes),
            Flow::In { meter, tunnel } => {
                meter.site_and_keys(minute, |c, _| c.bytes_in += bytes);
                if let Some(tunnel) = tunnel {
                    meter
                        .stats
                        .tunnel_at(minute, *tunnel, |t| t.bytes_in += bytes);
                }
            }
            Flow::ToAgent(stats, tunnel) => {
                stats.tunnel_at(minute, *tunnel, |t| t.bytes_out += bytes)
            }
        }
    }
}

impl Drop for Counter {
    fn drop(&mut self) {
        self.flush();
    }
}

impl Body for Counted {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, std::io::Error>>> {
        let polled = Pin::new(&mut self.inner).poll_frame(cx);
        match &polled {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    let len = data.len();
                    self.counter.add(len);
                }
            }
            // A tunnel's response stream failed after its head.
            Poll::Ready(Some(Err(_))) => {
                if let Flow::In {
                    meter,
                    tunnel: Some(tunnel),
                } = &self.counter.flow
                {
                    meter
                        .stats
                        .tunnel_at(this_minute(), *tunnel, |t| t.errors += 1);
                }
            }
            Poll::Ready(None) => self.counter.flush(),
            Poll::Pending => {}
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

impl Stats {
    /// `body`, counted for `flow` as it passes (see [`Counted`]).
    pub(crate) fn count_body(body: TunnelBody, flow: Flow) -> TunnelBody {
        Counted {
            inner: body,
            counter: Counter::new(flow),
        }
        .boxed_unsync()
    }
}

#[cfg(test)]
mod tests {
    use mycel_tunnel::body::full_body;

    use super::*;

    fn meter(stats: &Arc<Stats>, entry: &str, cache: bool) -> Meter {
        Meter::new(
            stats,
            Uuid::from_u128(1),
            entry.into(),
            cache,
            TopKeys::default(),
        )
    }

    #[test]
    fn time_buckets_and_percentiles() {
        let mut times = Times::default();
        times.count(Duration::from_micros(3));
        times.count(Duration::from_micros(16));
        times.count(Duration::from_micros(31));
        times.count(Duration::from_millis(5));
        times.count(Duration::from_secs(300));
        assert_eq!(times.0[0], 1);
        assert_eq!(times.0[1], 2);
        // 5000 µs: [4096, 8192) = 16 << 8 .. 16 << 9.
        assert_eq!(times.0[9], 1);
        assert_eq!(times.0[TIME_BUCKETS - 1], 1);
        assert_eq!(times.to_vec().len(), TIME_BUCKETS);

        let mut times = Times::default();
        for _ in 0..100 {
            times.count(Duration::from_millis(5));
        }
        let latency = times.latency().unwrap();
        assert_eq!(latency.count, 100);
        assert!((4096.0..8192.0).contains(&latency.p50), "{latency:?}");
        assert!(latency.p50 < latency.p90 && latency.p90 < latency.p99);
        assert_eq!(Times::default().latency(), None);

        let mut short = Times::default();
        short.add_counts(&[1, 0, 2]);
        assert_eq!(short.to_vec(), vec![1, 0, 2]);
    }

    #[test]
    fn requests_add_up_and_minutes_close() {
        let stats = Arc::new(Stats::default());
        let wild = meter(&stats, "*.example.com", true);
        let off = meter(&stats, "off.example.com", false);
        wild.answered(Outcome::Answered(200, Some(cache::Status::Hit)));
        wild.answered(Outcome::Answered(304, Some(cache::Status::Revalidated)));
        wild.answered(Outcome::Answered(101, None));
        wild.answered(Outcome::EdgeError);
        wild.origin_time(Duration::from_millis(2));
        // A site with the cache off counts no cache results.
        off.answered(Outcome::Answered(502, Some(cache::Status::Bypass)));
        stats.tunnel_request(Uuid::from_u128(9), true, false);

        let now = this_minute();
        assert!(stats.take("pop-c", now).is_empty(), "nothing closed yet");
        let reports = stats.take("pop-c", now + 60);
        assert_eq!(reports.len(), 1);
        let report = &reports[0];
        assert_eq!((report.pop.as_str(), report.minute), ("pop-c", now));
        let wild = &report.sites[0];
        assert_eq!(wild.hostname, "*.example.com");
        let c = &wild.counts;
        assert_eq!(
            (c.requests, c.s2xx, c.s3xx, c.other, c.edge_errors),
            (4, 1, 1, 1, 1)
        );
        assert_eq!((c.hit, c.revalidated, c.miss), (1, 1, 0));
        assert_eq!(c.origin_time.iter().sum::<u64>(), 1);
        let off = &report.sites[1].counts;
        assert_eq!((off.requests, off.s5xx, off.bypass), (1, 1, 0));
        assert_eq!(report.tunnels[0].requests, 1);
        assert_eq!(report.tunnels[0].errors, 1);

        // Late writes for a taken minute go to the next one.
        let late = meter(&stats, "late.example.com", true);
        late.site(now, |t| t.counts.requests += 1);
        let reports = stats.take("pop-c", now + 120);
        assert_eq!(reports[0].minute, now + 60);
        assert_eq!(reports[0].sites[0].counts.requests, 1);
    }

    #[test]
    fn relay_counts_close_with_the_minute() {
        let stats = Arc::new(Stats::default());
        let now = this_minute();
        let counts = |peer: &str, sent, served| RelayMinute {
            peer: peer.into(),
            sent,
            served,
            ..RelayMinute::default()
        };
        stats.relay_at(now, &counts("pop-b", 2, 0));
        stats.relay_at(now, &counts("pop-b", 1, 4));
        stats.relay_at(now, &counts("pop-d", 0, 0));
        stats.tunnel_request(Uuid::from_u128(9), false, true);
        stats.tunnel_request(Uuid::from_u128(9), false, false);
        // Only relay counts: still a report.
        let reports = stats.take("pop-c", now + 60);
        assert_eq!(reports.len(), 1);
        assert_eq!(
            reports[0].relay,
            vec![counts("pop-b", 3, 4)],
            "nothing for pop-d"
        );
        assert!(reports[0].relay_peers.is_empty());
        let tunnel = &reports[0].tunnels[0];
        assert_eq!((tunnel.requests, tunnel.relayed), (2, 1));

        // Counts for a taken minute go to the next one.
        stats.relay_at(now, &counts("pop-b", 1, 0));
        let reports = stats.take("pop-c", now + 120);
        assert_eq!(reports[0].minute, now + 60);
        assert_eq!(reports[0].relay, vec![counts("pop-b", 1, 0)]);
    }

    #[tokio::test]
    async fn bodies_count_as_they_stream() {
        let stats = Arc::new(Stats::default());
        let m = meter(&stats, "a.example.com", false);
        let tunnel = Uuid::from_u128(5);
        let body = m.count_in(
            m.count_out(full_body(Bytes::from_static(b"hello"))),
            Some(tunnel),
        );
        let collected = body.collect().await.unwrap().to_bytes();
        assert_eq!(&collected[..], b"hello");
        let agent = Stats::count_body(full_body("abc"), Flow::ToAgent(stats.clone(), tunnel));
        drop(agent);
        let reports = stats.take("pop-c", this_minute() + 60);
        let site = &reports[0].sites[0].counts;
        assert_eq!((site.bytes_out, site.bytes_in), (5, 5));
        assert_eq!(reports[0].tunnels[0].bytes_in, 5);
        // A body dropped unread sent nothing.
        assert_eq!(reports[0].tunnels[0].bytes_out, 0);
    }

    fn keyed(stats: &Arc<Stats>, path: &str, referer: Option<&str>, agent: &str) -> Meter {
        let mut headers = http::HeaderMap::new();
        if let Some(referer) = referer {
            headers.insert(http::header::REFERER, referer.parse().unwrap());
        }
        headers.insert(http::header::USER_AGENT, agent.parse().unwrap());
        Meter::new(
            stats,
            Uuid::from_u128(1),
            "example.com".into(),
            true,
            TopKeys::of(path, &headers, http::Version::HTTP_11),
        )
    }

    fn list(site: &SiteMinute, dim: TopDim) -> Vec<(&str, &SiteCounts)> {
        site.top
            .iter()
            .filter(|t| t.dim == dim)
            .map(|t| (t.key.as_str(), &t.counts))
            .collect()
    }

    #[tokio::test]
    async fn top_lists() {
        let stats = Arc::new(Stats::default());
        let chrome =
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36";
        let page = keyed(&stats, "/", Some("https://News.example.org/a?b"), chrome);
        page.answered(Outcome::Answered(200, Some(cache::Status::Hit)));
        page.answered(Outcome::Answered(200, Some(cache::Status::Miss)));
        page.origin_time(Duration::from_millis(3));
        let body = page.count_out(full_body("hello"));
        body.collect().await.unwrap();
        let api = keyed(&stats, "/api", None, "curl/8.5.0");
        api.answered(Outcome::EdgeError);

        let reports = stats.take("pop-c", this_minute() + 60);
        let site = &reports[0].sites[0];
        let paths = list(site, TopDim::Path);
        assert_eq!(paths[0].0, "/");
        let root = paths[0].1;
        assert_eq!(
            (root.requests, root.hit, root.miss, root.bytes_out),
            (2, 1, 1, 5)
        );
        assert_eq!(root.origin_time.iter().sum::<u64>(), 1);
        assert_eq!((paths[1].0, paths[1].1.edge_errors), ("/api", 1));
        let statuses = list(site, TopDim::Status);
        assert_eq!(
            statuses
                .iter()
                .map(|(k, c)| (*k, c.requests))
                .collect::<Vec<_>>(),
            [("200", 2), ("edge", 1)]
        );
        let referrers: Vec<_> = list(site, TopDim::Referrer)
            .iter()
            .map(|(k, _)| *k)
            .collect();
        assert_eq!(referrers, ["news.example.org", "(none)"]);
        let agents: Vec<_> = list(site, TopDim::Agent).iter().map(|(k, _)| *k).collect();
        assert_eq!(agents, ["Chrome", "curl"]);
    }

    #[test]
    fn access_rule_answers() {
        let stats = Arc::new(Stats::default());
        let login = keyed(&stats, "/login", None, "curl/8.5.0");
        login.answered(Outcome::Blocked);
        login.answered(Outcome::RateLimited);
        login.answered(Outcome::RateLimited);
        login.answered(Outcome::Answered(403, None));

        let reports = stats.take("pop-c", this_minute() + 60);
        let site = &reports[0].sites[0];
        let c = &site.counts;
        assert_eq!((c.requests, c.s4xx, c.edge_errors), (4, 4, 0));
        let statuses: Vec<_> = list(site, TopDim::Status)
            .iter()
            .map(|(k, c)| (*k, c.requests, c.s4xx))
            .collect();
        assert_eq!(
            statuses,
            [("rate_limited", 2, 2), ("403", 1, 1), ("blocked", 1, 1)]
        );
    }

    #[test]
    fn protocols_are_counted() {
        let stats = Arc::new(Stats::default());
        for (version, n) in [
            (http::Version::HTTP_10, 1),
            (http::Version::HTTP_11, 2),
            (http::Version::HTTP_2, 4),
            (http::Version::HTTP_3, 1),
        ] {
            let meter = Meter::new(
                &stats,
                Uuid::from_u128(1),
                "example.com".into(),
                true,
                TopKeys::of("/", &http::HeaderMap::new(), version),
            );
            for _ in 0..n {
                meter.answered(Outcome::Answered(200, None));
            }
        }
        let reports = stats.take("pop-c", this_minute() + 60);
        let protocols: Vec<_> = list(&reports[0].sites[0], TopDim::Protocol)
            .iter()
            .map(|(k, c)| (*k, c.requests))
            .collect();
        assert_eq!(protocols, [("h2", 4), ("h1", 3), ("h3", 1)]);
    }

    #[test]
    fn busy_keys_stay_among_many_rare_ones() {
        // Requests count in the minute they end in; when a minute ends
        // during the loop, the counts are split over two reports, so run
        // it again.
        let (stats, minute) = loop {
            let minute = this_minute();
            let stats = Arc::new(Stats::default());
            let busy = keyed(&stats, "/busy", None, "x");
            for i in 0..2000 {
                if i % 10 == 0 {
                    busy.answered(Outcome::Answered(200, None));
                }
                keyed(&stats, &format!("/scan/{i}"), None, "x")
                    .answered(Outcome::Answered(404, None));
            }
            if this_minute() == minute {
                break (stats, minute);
            }
        };
        let reports = stats.take("pop-c", minute + 60);
        assert_eq!(reports.len(), 1);
        let site = &reports[0].sites[0];
        let paths = list(site, TopDim::Path);
        assert_eq!(paths.len(), TOP_REPORTED);
        assert_eq!((paths[0].0, paths[0].1.requests), ("/busy", 200));
        // The site's own counts are exact.
        assert_eq!(site.counts.requests, 2200);
    }

    #[test]
    fn keys() {
        assert_eq!(cut("/ä", 2), "/");
        assert_eq!(
            TopKeys::of(
                &"/x".repeat(150),
                &http::HeaderMap::new(),
                http::Version::HTTP_11
            )
            .path
            .len(),
            200
        );
        assert_eq!(referrer_key(None), "(none)");
        assert_eq!(
            referrer_key(Some("https://WWW.Example.com./x")),
            "www.example.com"
        );
        assert_eq!(referrer_key(Some("not a url")), "(other)");
        for (agent, family) in [
            (None, "(none)"),
            (
                Some(
                    "Mozilla/5.0 (Linux; Android 6.0.1; Nexus 5X) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Mobile Safari/537.36 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
                ),
                "Googlebot",
            ),
            (
                Some(
                    "Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/131.0 Safari/537.36 Edg/131.0",
                ),
                "Edge",
            ),
            (
                Some("Mozilla/5.0 (Macintosh) AppleWebKit/605.1.15 Version/18.1 Safari/605.1.15"),
                "Safari",
            ),
            (
                Some("Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0"),
                "Firefox",
            ),
            (Some("python-requests/2.32"), "Python"),
            (Some("SomeCrawler/1.0"), "Other bot"),
            (Some("whatever"), "Other"),
        ] {
            assert_eq!(agent_family(agent), family, "{agent:?}");
        }
    }
}
