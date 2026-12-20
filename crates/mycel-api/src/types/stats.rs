//! Traffic and cache stats of sites and tunnels, per minute (kept 48 hours)
//! or per hour (kept 90 days). Times are Unix seconds, latencies
//! microseconds.

use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// The query of a stats request: `[from, to)` in Unix seconds, one point
/// per `step` seconds. Absent values take the server's defaults (`to` =
/// now, `from` = `to` - 1 hour, a step that suits the span). A `step` that
/// is a multiple of 3600 reads the hour buckets, any other multiple of 60
/// the minute buckets.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatsQuery {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step: Option<i64>,
    /// Only these sites (IDs); none = every site of the owner. Edge stats
    /// only.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sites: Vec<Uuid>,
    /// Only these configured hostname entries (as stored: lowercase,
    /// `*.example.com` for a wildcard); none = all. Edge stats only.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hostnames: Vec<String>,
}

impl StatsQuery {
    /// As a query string (without `?`): `from=…&to=…&step=…&site=…&hostname=…`,
    /// `site` and `hostname` once per value. Empty when nothing is set.
    pub fn to_query_string(&self) -> String {
        let mut out = String::new();
        let mut add = |name: &str, value: &str| {
            if !out.is_empty() {
                out.push('&');
            }
            out.push_str(name);
            out.push('=');
            out.push_str(&percent_encode(value));
        };
        for (name, value) in [("from", self.from), ("to", self.to), ("step", self.step)] {
            if let Some(value) = value {
                add(name, &value.to_string());
            }
        }
        for site in &self.sites {
            add("site", &site.to_string());
        }
        for hostname in &self.hostnames {
            add("hostname", hostname);
        }
        out
    }

    /// Reads a query string (without `?`). Unknown names are ignored;
    /// `site` and `hostname` may repeat. Hostnames are lowercased.
    pub fn parse(query: &str) -> Result<Self, String> {
        let mut parsed = Self::default();
        for (name, value) in query_pairs(query) {
            let name = decode(name)?;
            let value = decode(value)?;
            let number = |value: &str| {
                value
                    .parse::<i64>()
                    .map_err(|_| format!("bad {name}: {value:?} is not a whole number"))
            };
            match name.as_str() {
                "from" => parsed.from = Some(number(&value)?),
                "to" => parsed.to = Some(number(&value)?),
                "step" => parsed.step = Some(number(&value)?),
                "site" => parsed.sites.push(
                    Uuid::parse_str(&value)
                        .map_err(|_| format!("bad site: {value:?} is not a site ID"))?,
                ),
                "hostname" => {
                    let hostname = value.trim().trim_end_matches('.').to_ascii_lowercase();
                    if hostname.is_empty() {
                        return Err("bad hostname: empty".into());
                    }
                    parsed.hostnames.push(hostname);
                }
                _ => {}
            }
        }
        Ok(parsed)
    }
}

/// The `name=value` pairs of a query string, not decoded yet (a pair
/// without `=` has an empty value).
fn query_pairs(query: &str) -> impl Iterator<Item = (&str, &str)> {
    query
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|pair| pair.split_once('=').unwrap_or((pair, "")))
}

/// Percent-encodes everything but letters, digits and `-._~`.
pub(crate) fn percent_encode(text: &str) -> String {
    let mut encoded = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(byte as char);
        } else {
            let _ = write!(encoded, "%{byte:02X}");
        }
    }
    encoded
}

/// Percent-decoding of a query component (`+` is a space).
fn decode(text: &str) -> Result<String, String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                let hex = bytes
                    .get(i + 1..i + 3)
                    .and_then(|h| std::str::from_utf8(h).ok())
                    .and_then(|h| u8::from_str_radix(h, 16).ok())
                    .ok_or_else(|| format!("bad percent-encoding in {text:?}"))?;
                out.push(hex);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            byte => {
                out.push(byte);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| format!("{text:?} is not UTF-8"))
}

/// A time histogram summed up: how many, and percentile estimates in
/// microseconds (within a bucket, a factor of two wide, times are taken to
/// spread evenly on a log scale).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Latency {
    pub count: u64,
    pub p50: f64,
    pub p90: f64,
    pub p99: f64,
}

/// Requests to sites and what became of them.
///
/// `requests` = `s2xx` + `s3xx` + `s4xx` + `s5xx` + `other` + `edge_errors`.
/// The cache counts cover only requests through the cache (all 0 for a
/// site with the cache off); hit ratio = (`hit` + `stale` + `revalidated`)
/// / (those + `miss`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct EdgeCounts {
    /// Every request routed to a site (ACME challenges and unknown hosts
    /// are not).
    pub requests: u64,
    /// 1xx and other statuses from the origin (normally 0).
    pub other: u64,
    pub s2xx: u64,
    pub s3xx: u64,
    pub s4xx: u64,
    pub s5xx: u64,
    /// Error pages of the edge itself: origin unreachable or too slow, no
    /// tunnel session, …
    pub edge_errors: u64,
    pub hit: u64,
    pub stale: u64,
    pub revalidated: u64,
    pub miss: u64,
    pub uncacheable: u64,
    pub bypass: u64,
    /// Body bytes to visitors.
    pub bytes_out: u64,
    /// Body bytes from the origin.
    pub bytes_in: u64,
    /// Origin round trips (to the response head): uncached requests, fills
    /// and revalidations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_time: Option<Latency>,
}

/// One step of a series: the counts of `[t, t + step)`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EdgePoint {
    pub t: i64,
    #[serde(flatten)]
    pub counts: EdgeCounts,
}

/// One PoP's share of the range.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PopStats {
    pub pop: String,
    pub requests: u64,
    pub bytes_out: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_time: Option<Latency>,
}

/// One site's share of the range.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteTotals {
    pub site_id: Uuid,
    /// The site's name.
    pub site: String,
    pub requests: u64,
    pub bytes_out: u64,
    pub hit: u64,
    pub stale: u64,
    pub revalidated: u64,
    pub miss: u64,
}

/// One configured hostname entry's share of the range.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostnameTotals {
    pub site_id: Uuid,
    /// The entry as configured (`*.example.com` for a wildcard), never the
    /// visitor's Host.
    pub hostname: String,
    pub requests: u64,
    pub bytes_out: u64,
}

/// `GET /v1/owners/{owner}/stats`: sites' traffic and cache results.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EdgeStats {
    /// The query's `from`, floored to a multiple of `step`.
    pub from: i64,
    /// The query's `to` (exclusive).
    pub to: i64,
    pub step: i64,
    /// Steps with requests only, ascending `t` (a multiple of `step`). The
    /// totals also have bytes and origin times of steps without requests.
    pub series: Vec<EdgePoint>,
    /// The whole range.
    pub totals: EdgeCounts,
    /// Busiest first.
    pub pops: Vec<PopStats>,
    /// Busiest first.
    pub sites: Vec<SiteTotals>,
    /// Busiest first.
    pub hostnames: Vec<HostnameTotals>,
}

/// Traffic through a tunnel. `bytes_out` goes to the agent (request
/// bodies), `bytes_in` comes from it (response bodies). `errors`: no agent
/// session, timeouts, failed streams. `sessions`: connected agent sessions,
/// the most at once (summed over PoPs).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelCounts {
    pub requests: u64,
    pub bytes_out: u64,
    pub bytes_in: u64,
    pub errors: u64,
    pub sessions: u64,
}

/// One step of a tunnel's series.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelPoint {
    pub t: i64,
    #[serde(flatten)]
    pub counts: TunnelCounts,
}

/// One PoP's share of a tunnel's range.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelPop {
    pub pop: String,
    pub requests: u64,
    /// Sessions in the range's latest step.
    pub sessions: u64,
}

/// `GET /v1/owners/{owner}/tunnels/{tunnel}/stats`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelStats {
    pub from: i64,
    pub to: i64,
    pub step: i64,
    /// Steps with traffic or sessions only, ascending `t`.
    pub series: Vec<TunnelPoint>,
    /// The whole range; `sessions` is the most in any step.
    pub totals: TunnelCounts,
    /// Busiest first.
    pub pops: Vec<TunnelPop>,
}

/// What a top list ranks: request paths (without the query string, at most
/// 200 bytes), exact statuses (`502`; `edge` for the edge's own error pages,
/// `blocked` and `rate_limited` for requests refused by access rules),
/// referring hosts (`(none)` without a Referer), user agent families
/// (`Chrome`, `curl`, `Googlebot`, `Other bot`, …, `(none)`) or the visitor's
/// HTTP version (`h1`, `h2` or `h3`).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum TopDim {
    #[default]
    Path,
    Status,
    Referrer,
    Agent,
    Protocol,
    /// A dimension this version does not know, from a newer edge: accepted so
    /// that edge's report still parses, never produced, listed or stored.
    #[serde(other)]
    Unknown,
}

impl TopDim {
    /// The dimensions of the lists (not [`Self::Unknown`]).
    pub const ALL: [TopDim; 5] = [
        Self::Path,
        Self::Status,
        Self::Referrer,
        Self::Agent,
        Self::Protocol,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Path => "path",
            Self::Status => "status",
            Self::Referrer => "referrer",
            Self::Agent => "agent",
            Self::Protocol => "protocol",
            Self::Unknown => "unknown",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|d| d.as_str() == text)
    }
}

/// How a top list is ordered (largest first; entries with 0 left out).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TopOrder {
    #[default]
    Requests,
    /// `hit` + `stale` + `revalidated`.
    Cached,
    /// `miss` + `uncacheable` + `bypass`: requests through the cache that
    /// went to the origin.
    Uncached,
    /// `s4xx` + `s5xx` + `edge_errors`.
    Errors,
    /// `bytes_out`.
    Bytes,
    /// Origin time p90, of entries with at least [`TOP_SLOW_MIN`] origin
    /// round trips.
    Slow,
}

/// Origin round trips an entry needs to rank by [`TopOrder::Slow`].
pub const TOP_SLOW_MIN: u64 = 10;

impl TopOrder {
    pub const ALL: [TopOrder; 6] = [
        Self::Requests,
        Self::Cached,
        Self::Uncached,
        Self::Errors,
        Self::Bytes,
        Self::Slow,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Requests => "requests",
            Self::Cached => "cached",
            Self::Uncached => "uncached",
            Self::Errors => "errors",
            Self::Bytes => "bytes",
            Self::Slow => "slow",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|o| o.as_str() == text)
    }
}

/// The highest `limit` a top list query may give.
pub const TOP_MAX_LIMIT: u32 = 100;
/// Entries in a top list when `limit` is not given.
pub const TOP_DEFAULT_LIMIT: u32 = 10;

/// What a top list shows, beside a [`StatsQuery`] (whose `step` picks minute
/// or hour rows, as for the stats): `dim=…&by=…&limit=…`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopQuery {
    pub dim: TopDim,
    pub by: TopOrder,
    /// [`TOP_DEFAULT_LIMIT`] if absent, at most [`TOP_MAX_LIMIT`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
}

impl TopQuery {
    /// As a query string (without `?`).
    pub fn to_query_string(&self) -> String {
        let mut out = format!("dim={}&by={}", self.dim.as_str(), self.by.as_str());
        if let Some(limit) = self.limit {
            let _ = write!(out, "&limit={limit}");
        }
        out
    }

    /// Reads `dim`, `by` and `limit` from a query string; other names are
    /// ignored (the [`StatsQuery`] reads those).
    pub fn parse(query: &str) -> Result<Self, String> {
        let mut parsed = Self::default();
        for (name, value) in query_pairs(query) {
            let value = decode(value)?;
            match decode(name)?.as_str() {
                "dim" => {
                    parsed.dim = TopDim::parse(&value).ok_or_else(|| {
                        format!("bad dim: {value:?} (path, status, referrer, agent or protocol)")
                    })?
                }
                "by" => {
                    parsed.by = TopOrder::parse(&value).ok_or_else(|| {
                        format!(
                            "bad by: {value:?} (requests, cached, uncached, errors, bytes or slow)"
                        )
                    })?
                }
                "limit" => {
                    let limit = value
                        .parse::<u32>()
                        .ok()
                        .filter(|l| (1..=TOP_MAX_LIMIT).contains(l))
                        .ok_or_else(|| format!("bad limit: {value:?} (1 to {TOP_MAX_LIMIT})"))?;
                    parsed.limit = Some(limit);
                }
                _ => {}
            }
        }
        Ok(parsed)
    }
}

/// One entry of a top list and its counts in the range.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TopEntry {
    pub key: String,
    #[serde(flatten)]
    pub counts: EdgeCounts,
}

/// `GET /v1/owners/{owner}/stats/top`: the busiest paths, statuses,
/// referrers, user agents or HTTP versions of the owner's sites (filters
/// as for the stats).
///
/// Approximate: each edge keeps the busiest entries of each site and
/// hostname entry per minute (by requests), so rare entries are left out
/// and an entry's counts may miss the minutes it was not among them. Bytes
/// and origin times count while the entry is kept. Hours keep their busiest
/// entries too.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EdgeTop {
    pub from: i64,
    pub to: i64,
    pub step: i64,
    pub dim: TopDim,
    pub by: TopOrder,
    /// Largest first by `by`.
    pub entries: Vec<TopEntry>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn top_query_strings() {
        assert_eq!(TopDim::parse("protocol"), Some(TopDim::Protocol));
        let query = TopQuery {
            dim: TopDim::Referrer,
            by: TopOrder::Uncached,
            limit: Some(25),
        };
        let text = query.to_query_string();
        assert_eq!(text, "dim=referrer&by=uncached&limit=25");
        assert_eq!(TopQuery::parse(&format!("from=5&{text}")).unwrap(), query);
        assert_eq!(TopQuery::parse("").unwrap(), TopQuery::default());
        assert_eq!(TopDim::parse("unknown"), None);
        for bad in ["dim=host", "by=size", "limit=0", "limit=101", "limit=x"] {
            assert!(TopQuery::parse(bad).is_err(), "{bad}");
        }
    }

    /// A newer peer's dimension reads as `Unknown`; the API does not take it.
    #[test]
    fn unknown_dim_is_tolerated_when_read() {
        let dim: TopDim = serde_json::from_str(r#""somewhere_new""#).unwrap();
        assert_eq!(dim, TopDim::Unknown);
        let dim: TopDim = serde_json::from_str(r#""referrer""#).unwrap();
        assert_eq!(dim, TopDim::Referrer);
        assert!(!TopDim::ALL.contains(&TopDim::Unknown));
    }

    #[test]
    fn query_strings() {
        let site = Uuid::from_u128(7);
        let query = StatsQuery {
            from: Some(1_700_000_000),
            to: None,
            step: Some(300),
            sites: vec![site, site],
            hostnames: vec!["*.demo.example.com".into(), "a b".into()],
        };
        let text = query.to_query_string();
        assert_eq!(
            text,
            format!(
                "from=1700000000&step=300&site={site}&site={site}&hostname=%2A.demo.example.com&\
                 hostname=a%20b"
            )
        );
        assert_eq!(StatsQuery::parse(&text).unwrap(), query);
        assert_eq!(StatsQuery::default().to_query_string(), "");
        assert_eq!(StatsQuery::parse("").unwrap(), StatsQuery::default());

        let parsed = StatsQuery::parse("hostname=*.Example.COM.&other=1&to=-5").unwrap();
        assert_eq!(parsed.hostnames, ["*.example.com"]);
        assert_eq!(parsed.to, Some(-5));
        for bad in ["from=x", "step=1.5", "site=web", "hostname=", "to=%zz"] {
            assert!(StatsQuery::parse(bad).is_err(), "{bad}");
        }
    }
}
