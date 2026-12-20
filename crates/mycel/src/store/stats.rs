//! Traffic counts the edges report, per minute (kept 48 hours) and per hour
//! (90 days), and the owners' views of them.
//!
//! An edge reports each closed minute (`StatsReport`) until it is stored;
//! a report replaces the rows of its (key, PoP, minute), so a resend never
//! counts twice. The hour rows of that hour are computed again from its
//! minute rows in the same transaction (sums, the highest session count,
//! histograms count by count). Origin times are stored as histogram counts;
//! percentiles only come out when answering. Sums happen here, not in SQL:
//! the same on SQLite and Postgres.

use std::collections::{BTreeMap, HashMap, HashSet};

use mycel_api::types::{
    EdgeCounts, EdgePoint, EdgeStats, HostnameTotals, PopStats, SiteTotals, StatsQuery,
    TunnelCounts, TunnelPoint, TunnelPop, TunnelStats,
};
use sea_orm::{ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, Set, sea_query::OnConflict};
use tracing::debug;
use uuid::Uuid;

use super::{
    CHUNK, Key, Store, StoreError,
    entity::{edge_stats_hour, edge_stats_minute, site, tunnel_stats_hour, tunnel_stats_minute},
};
use crate::{
    stats::Times,
    sync::{SiteCounts, StatsReport, TunnelMinute},
};

/// How long minute rows are kept.
pub const MINUTE_RETENTION: i64 = 48 * 3600;
/// How long hour rows are kept.
pub const HOUR_RETENTION: i64 = 90 * 86_400;
/// The most points one answer has.
pub const MAX_POINTS: i64 = 1500;
/// The most rows (sites and tunnels) one report may carry.
const MAX_REPORT_ROWS: usize = 50_000;
/// How far in the future a reported minute may start (clock skew).
const FUTURE_SLACK: i64 = 300;

/// The range of an answer: `[from, to)`, one point per `step` seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatsRange {
    /// The query's `from`, floored to a multiple of `step`.
    pub from: i64,
    pub to: i64,
    pub step: i64,
}

impl StatsRange {
    /// The query's range with defaults: `to` = `now`, `from` = `to` - 1 h, a
    /// step by span (up to 6 h: 60 s, 48 h: 300 s, 14 days: 1 h, else 1 day).
    pub fn of(query: &StatsQuery, now: i64) -> Result<Self, StoreError> {
        let bad = |message: String| Err(StoreError::Invalid(message));
        let to = query.to.unwrap_or(now);
        let from = query.from.unwrap_or(to.saturating_sub(3600));
        if from < 0 || to < 0 {
            return bad("from and to are Unix seconds, not negative".into());
        }
        if from >= to {
            return bad(format!("from ({from}) must be before to ({to})"));
        }
        let step = match query.step {
            Some(step) => step,
            None => match to - from {
                span if span <= 6 * 3600 => 60,
                span if span <= 48 * 3600 => 300,
                span if span <= 14 * 86_400 => 3600,
                _ => 86_400,
            },
        };
        if step < 60 || step % 60 != 0 {
            return bad(format!("step ({step}) must be a multiple of 60 seconds"));
        }
        let from = from / step * step;
        // i128: `to` may be as large as i64::MAX, so i64 math could overflow.
        let points = (i128::from(to) - i128::from(from) + i128::from(step) - 1) / i128::from(step);
        if points > i128::from(MAX_POINTS) {
            return bad(format!(
                "{points} points; at most {MAX_POINTS}: use a larger step or a shorter range"
            ));
        }
        Ok(Self { from, to, step })
    }

    /// Whether the hour rows answer (a step of whole hours).
    pub fn hourly(&self) -> bool {
        self.step % 3600 == 0
    }

    /// The start of the step `time` falls in.
    pub(super) fn step_of(&self, time: i64) -> i64 {
        time.div_euclid(self.step) * self.step
    }
}

pub(super) fn to_i64(n: u64) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

pub(super) fn to_u64(n: i64) -> u64 {
    u64::try_from(n).unwrap_or(0)
}

/// Histogram counts as stored: comma-separated, without trailing zeros.
pub(super) fn times_to_text(counts: &[u64]) -> String {
    let mut times = Times::default();
    times.add_counts(counts);
    times
        .to_vec()
        .iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

pub(super) fn times_from_text(text: &str) -> Times {
    let mut times = Times::default();
    let counts: Vec<u64> = text
        .split(',')
        .filter(|c| !c.is_empty())
        .map(|c| c.parse().unwrap_or(0))
        .collect();
    times.add_counts(&counts);
    times
}

/// One stored site row, whichever table.
struct SiteRow {
    site_id: Uuid,
    time: i64,
    hostname: String,
    pop: String,
    counts: SiteCounts,
    origin_time: Times,
}

/// The counts of a stored row (site stats or top lists, either table);
/// origin times apart.
macro_rules! site_counts {
    ($row:expr) => {{
        let row = &$row;
        SiteCounts {
            requests: to_u64(row.requests),
            other: to_u64(row.other),
            s2xx: to_u64(row.s2xx),
            s3xx: to_u64(row.s3xx),
            s4xx: to_u64(row.s4xx),
            s5xx: to_u64(row.s5xx),
            edge_errors: to_u64(row.edge_errors),
            hit: to_u64(row.hit),
            stale: to_u64(row.stale),
            revalidated: to_u64(row.revalidated),
            miss: to_u64(row.miss),
            uncacheable: to_u64(row.uncacheable),
            bypass: to_u64(row.bypass),
            bytes_out: to_u64(row.bytes_out),
            bytes_in: to_u64(row.bytes_in),
            origin_time: Vec::new(),
        }
    }};
}
pub(super) use site_counts;

/// A row to store (site stats or top lists, either table): the key
/// fields as given, the counts `$c` and the origin times `$times`.
macro_rules! counts_model {
    ($entity:ident { $($field:ident: $value:expr),* $(,)? }, $c:expr, $times:expr) => {{
        let c: &SiteCounts = $c;
        $entity::ActiveModel {
            $($field: Set($value),)*
            requests: Set(to_i64(c.requests)),
            other: Set(to_i64(c.other)),
            s2xx: Set(to_i64(c.s2xx)),
            s3xx: Set(to_i64(c.s3xx)),
            s4xx: Set(to_i64(c.s4xx)),
            s5xx: Set(to_i64(c.s5xx)),
            edge_errors: Set(to_i64(c.edge_errors)),
            hit: Set(to_i64(c.hit)),
            stale: Set(to_i64(c.stale)),
            revalidated: Set(to_i64(c.revalidated)),
            miss: Set(to_i64(c.miss)),
            uncacheable: Set(to_i64(c.uncacheable)),
            bypass: Set(to_i64(c.bypass)),
            bytes_out: Set(to_i64(c.bytes_out)),
            bytes_in: Set(to_i64(c.bytes_in)),
            origin_time: Set(times_to_text($times)),
        }
    }};
}
pub(super) use counts_model;

macro_rules! site_row {
    ($row:expr, $time:ident) => {{
        let row = $row;
        SiteRow {
            site_id: row.site_id,
            time: row.$time,
            origin_time: times_from_text(&row.origin_time),
            counts: site_counts!(row),
            hostname: row.hostname,
            pop: row.pop,
        }
    }};
}

/// Every column but the key, for the upserts.
macro_rules! site_values {
    ($entity:ident) => {
        [
            $entity::Column::Requests,
            $entity::Column::Other,
            $entity::Column::S2xx,
            $entity::Column::S3xx,
            $entity::Column::S4xx,
            $entity::Column::S5xx,
            $entity::Column::EdgeErrors,
            $entity::Column::Hit,
            $entity::Column::Stale,
            $entity::Column::Revalidated,
            $entity::Column::Miss,
            $entity::Column::Uncacheable,
            $entity::Column::Bypass,
            $entity::Column::BytesOut,
            $entity::Column::BytesIn,
            $entity::Column::OriginTime,
        ]
    };
}

macro_rules! tunnel_model {
    ($entity:ident, $time:ident, $at:expr, $pop:expr, $t:expr) => {{
        let t: &TunnelMinute = $t;
        $entity::ActiveModel {
            tunnel_id: Set(t.tunnel_id),
            $time: Set($at),
            pop: Set($pop),
            requests: Set(to_i64(t.requests)),
            bytes_out: Set(to_i64(t.bytes_out)),
            bytes_in: Set(to_i64(t.bytes_in)),
            errors: Set(to_i64(t.errors)),
            sessions: Set(to_i64(t.sessions)),
            relayed: Set(to_i64(t.relayed)),
        }
    }};
}

macro_rules! tunnel_values {
    ($entity:ident) => {
        [
            $entity::Column::Requests,
            $entity::Column::BytesOut,
            $entity::Column::BytesIn,
            $entity::Column::Errors,
            $entity::Column::Sessions,
            $entity::Column::Relayed,
        ]
    };
}

/// The counts of a stored tunnel row, either table.
macro_rules! tunnel_counts {
    ($row:expr) => {{
        let row = &$row;
        TunnelMinute {
            tunnel_id: row.tunnel_id,
            requests: to_u64(row.requests),
            bytes_out: to_u64(row.bytes_out),
            bytes_in: to_u64(row.bytes_in),
            errors: to_u64(row.errors),
            sessions: to_u64(row.sessions),
            relayed: to_u64(row.relayed),
        }
    }};
}

impl Store {
    /// Stores an edge's minute: replaces that PoP's rows of the minute and
    /// computes the hour again. A minute whose hour is past the minute
    /// retention is skipped (its hour could not be computed whole).
    pub async fn record_stats(&self, report: &StatsReport) -> Result<(), StoreError> {
        let invalid = |message: String| Err(StoreError::Invalid(message));
        if report.pop.is_empty() || report.pop.len() > 64 {
            return invalid(format!("bad PoP {:?}", report.pop));
        }
        if report.minute % 60 != 0 {
            return invalid(format!("minute {} is not a minute start", report.minute));
        }
        let now = super::now();
        if report.minute > now + FUTURE_SLACK {
            return invalid(format!("minute {} is in the future", report.minute));
        }
        let hour = report.minute.div_euclid(3600) * 3600;
        if hour < now - MINUTE_RETENTION {
            debug!(
                pop = report.pop,
                minute = report.minute,
                "stats too old, skipped"
            );
            return Ok(());
        }
        let rows = report.sites.len()
            + report.tunnels.len()
            + report.relay.len()
            + report.relay_peers.len();
        if rows > MAX_REPORT_ROWS {
            return invalid(format!("more than {MAX_REPORT_ROWS} rows in one report"));
        }
        if let Some(site) = report
            .sites
            .iter()
            .find(|s| s.hostname.is_empty() || s.hostname.len() > 255)
        {
            return invalid(format!("bad hostname {:?}", site.hostname));
        }
        super::relay::check_peers(report)?;
        let pop = &report.pop;
        let write = self.begin_write().await?;

        let mut seen = HashSet::new();
        let minutes: Vec<_> = report
            .sites
            .iter()
            // One row per key: the first one wins.
            .filter(|s| seen.insert((s.site_id, s.hostname.as_str())))
            .map(|s| {
                counts_model!(
                    edge_stats_minute {
                        site_id: s.site_id,
                        minute: report.minute,
                        hostname: s.hostname.clone(),
                        pop: pop.clone(),
                    },
                    &s.counts,
                    &s.counts.origin_time
                )
            })
            .collect();
        for chunk in minutes.chunks(CHUNK) {
            edge_stats_minute::Entity::insert_many(chunk.to_vec())
                .on_conflict(
                    OnConflict::columns([
                        edge_stats_minute::Column::SiteId,
                        edge_stats_minute::Column::Minute,
                        edge_stats_minute::Column::Hostname,
                        edge_stats_minute::Column::Pop,
                    ])
                    .update_columns(site_values!(edge_stats_minute))
                    .to_owned(),
                )
                .exec_without_returning(&*write)
                .await?;
        }
        let mut seen = HashSet::new();
        let minutes: Vec<_> = report
            .tunnels
            .iter()
            .filter(|t| seen.insert(t.tunnel_id))
            .map(|t| tunnel_model!(tunnel_stats_minute, minute, report.minute, pop.clone(), t))
            .collect();
        for chunk in minutes.chunks(CHUNK) {
            tunnel_stats_minute::Entity::insert_many(chunk.to_vec())
                .on_conflict(
                    OnConflict::columns([
                        tunnel_stats_minute::Column::TunnelId,
                        tunnel_stats_minute::Column::Minute,
                        tunnel_stats_minute::Column::Pop,
                    ])
                    .update_columns(tunnel_values!(tunnel_stats_minute))
                    .to_owned(),
                )
                .exec_without_returning(&*write)
                .await?;
        }

        let sites: HashSet<Uuid> = report.sites.iter().map(|s| s.site_id).collect();
        recompute_site_hour(&*write, pop, hour, sites).await?;
        let tunnels: HashSet<Uuid> = report.tunnels.iter().map(|t| t.tunnel_id).collect();
        recompute_tunnel_hour(&*write, pop, hour, tunnels).await?;
        super::top::record_top(&*write, report, hour).await?;
        super::relay::record_relay(&*write, report, hour).await?;
        write.commit().await
    }

    /// Drops minute rows older than 48 hours, hour rows older than 90 days,
    /// relay peer states not reported for 48 hours and usage day rows older
    /// than 400 days; returns how many.
    pub async fn prune_stats(&self, now: i64) -> Result<u64, StoreError> {
        let minutes = now - MINUTE_RETENTION;
        let hours = now - HOUR_RETENTION;
        let write = self.begin_write().await?;
        let mut pruned = 0;
        pruned += edge_stats_minute::Entity::delete_many()
            .filter(edge_stats_minute::Column::Minute.lt(minutes))
            .exec(&*write)
            .await?
            .rows_affected;
        pruned += tunnel_stats_minute::Entity::delete_many()
            .filter(tunnel_stats_minute::Column::Minute.lt(minutes))
            .exec(&*write)
            .await?
            .rows_affected;
        pruned += edge_stats_hour::Entity::delete_many()
            .filter(edge_stats_hour::Column::Hour.lt(hours))
            .exec(&*write)
            .await?
            .rows_affected;
        pruned += tunnel_stats_hour::Entity::delete_many()
            .filter(tunnel_stats_hour::Column::Hour.lt(hours))
            .exec(&*write)
            .await?
            .rows_affected;
        pruned += super::top::prune_top(&*write, minutes, hours).await?;
        pruned += super::relay::prune_relay(&*write, minutes, hours).await?;
        pruned += super::usage::prune_usage(&*write, now).await?;
        write.commit().await?;
        Ok(pruned)
    }

    /// Stats of the owner's sites, or of `query.sites` (each must be the owner's, else
    /// not found). If `query.hostnames` is given, only those hostname entries count.
    pub async fn edge_stats(
        &self,
        owner: &str,
        query: &StatsQuery,
        now: i64,
    ) -> Result<EdgeStats, StoreError> {
        let range = StatsRange::of(query, now)?;
        let (names, ids) = self.owned_sites(owner, query).await?;
        let rows = match ids.is_empty() {
            true => Vec::new(),
            false => self.site_rows(&range, &ids, &query.hostnames).await?,
        };
        Ok(edge_answer(range, rows, &names))
    }

    /// The owner's sites' names, and the IDs a query covers:
    /// `query.sites` (each the owner's, else not found) or all of them.
    pub(super) async fn owned_sites(
        &self,
        owner: &str,
        query: &StatsQuery,
    ) -> Result<(HashMap<Uuid, String>, Vec<Uuid>), StoreError> {
        let names: HashMap<Uuid, String> = site::Entity::find()
            .filter(site::Column::Owner.eq(owner))
            .all(self.db())
            .await?
            .into_iter()
            .map(|s| (s.id, s.name))
            .collect();
        if let Some(id) = query.sites.iter().find(|id| !names.contains_key(id)) {
            return Err(StoreError::NotFound(format!("no site {id}")));
        }
        let ids: Vec<Uuid> = match query.sites.is_empty() {
            true => names.keys().copied().collect(),
            false => query.sites.clone(),
        };
        Ok((names, ids))
    }

    async fn site_rows(
        &self,
        range: &StatsRange,
        ids: &[Uuid],
        hostnames: &[String],
    ) -> Result<Vec<SiteRow>, StoreError> {
        let db = self.db();
        // The same for the hour and the minute table.
        macro_rules! rows {
            ($entity:ident, $time:ident, $column:ident) => {{
                use $entity::{Column, Entity};
                let mut select = Entity::find()
                    .filter(Column::SiteId.is_in(ids.iter().copied()))
                    .filter(Column::$column.gte(range.from))
                    .filter(Column::$column.lt(range.to));
                if !hostnames.is_empty() {
                    select = select.filter(Column::Hostname.is_in(hostnames.iter().cloned()));
                }
                select
                    .all(db)
                    .await?
                    .into_iter()
                    .map(|row| site_row!(row, $time))
                    .collect()
            }};
        }
        Ok(match range.hourly() {
            true => rows!(edge_stats_hour, hour, Hour),
            false => rows!(edge_stats_minute, minute, Minute),
        })
    }

    /// One of the owner's tunnels (name or ID).
    pub async fn tunnel_stats(
        &self,
        owner: &str,
        tunnel: &Key,
        query: &StatsQuery,
        now: i64,
    ) -> Result<TunnelStats, StoreError> {
        let range = StatsRange::of(query, now)?;
        let id = super::tunnels::require(self.db(), owner, tunnel).await?.id;
        let db = self.db();
        // The same for the hour and the minute table.
        macro_rules! rows {
            ($entity:ident, $time:ident, $column:ident) => {{
                use $entity::{Column, Entity};
                Entity::find()
                    .filter(Column::TunnelId.eq(id))
                    .filter(Column::$column.gte(range.from))
                    .filter(Column::$column.lt(range.to))
                    .all(db)
                    .await?
                    .into_iter()
                    .map(|r| {
                        let counts = tunnel_counts!(r);
                        (r.$time, r.pop, counts)
                    })
                    .collect()
            }};
        }
        let rows: Vec<(i64, String, TunnelMinute)> = match range.hourly() {
            true => rows!(tunnel_stats_hour, hour, Hour),
            false => rows!(tunnel_stats_minute, minute, Minute),
        };
        Ok(tunnel_answer(range, id, rows))
    }
}

/// The hour rows of `pop` and `hour` for `sites`, from their minute rows.
async fn recompute_site_hour(
    db: &impl ConnectionTrait,
    pop: &str,
    hour: i64,
    sites: HashSet<Uuid>,
) -> Result<(), StoreError> {
    if sites.is_empty() {
        return Ok(());
    }
    use edge_stats_minute::{Column, Entity};
    let rows = Entity::find()
        .filter(Column::Pop.eq(pop))
        .filter(Column::Minute.gte(hour))
        .filter(Column::Minute.lt(hour + 3600))
        .filter(Column::SiteId.is_in(sites))
        .all(db)
        .await?;
    let mut sums: BTreeMap<(Uuid, String), (SiteCounts, Times)> = BTreeMap::new();
    for row in rows {
        let row = site_row!(row, minute);
        let (counts, times) = sums.entry((row.site_id, row.hostname)).or_default();
        counts.add(&row.counts);
        times.add(&row.origin_time);
    }
    let models: Vec<_> = sums
        .into_iter()
        .map(|((site_id, hostname), (counts, times))| {
            counts_model!(
                edge_stats_hour {
                    site_id: site_id,
                    hour: hour,
                    hostname: hostname,
                    pop: pop.to_owned(),
                },
                &counts,
                &times.0
            )
        })
        .collect();
    for chunk in models.chunks(CHUNK) {
        edge_stats_hour::Entity::insert_many(chunk.to_vec())
            .on_conflict(
                OnConflict::columns([
                    edge_stats_hour::Column::SiteId,
                    edge_stats_hour::Column::Hour,
                    edge_stats_hour::Column::Hostname,
                    edge_stats_hour::Column::Pop,
                ])
                .update_columns(site_values!(edge_stats_hour))
                .to_owned(),
            )
            .exec_without_returning(db)
            .await?;
    }
    Ok(())
}

/// The hour rows of `pop` and `hour` for `tunnels`, from their minute rows.
async fn recompute_tunnel_hour(
    db: &impl ConnectionTrait,
    pop: &str,
    hour: i64,
    tunnels: HashSet<Uuid>,
) -> Result<(), StoreError> {
    if tunnels.is_empty() {
        return Ok(());
    }
    use tunnel_stats_minute::{Column, Entity};
    let rows = Entity::find()
        .filter(Column::Pop.eq(pop))
        .filter(Column::Minute.gte(hour))
        .filter(Column::Minute.lt(hour + 3600))
        .filter(Column::TunnelId.is_in(tunnels))
        .all(db)
        .await?;
    let mut sums: BTreeMap<Uuid, TunnelMinute> = BTreeMap::new();
    for r in rows {
        let counts = tunnel_counts!(r);
        sums.entry(r.tunnel_id)
            .or_insert_with(|| TunnelMinute {
                tunnel_id: r.tunnel_id,
                ..TunnelMinute::default()
            })
            .add(&counts);
    }
    let models: Vec<_> = sums
        .values()
        .map(|t| tunnel_model!(tunnel_stats_hour, hour, hour, pop.to_owned(), t))
        .collect();
    for chunk in models.chunks(CHUNK) {
        tunnel_stats_hour::Entity::insert_many(chunk.to_vec())
            .on_conflict(
                OnConflict::columns([
                    tunnel_stats_hour::Column::TunnelId,
                    tunnel_stats_hour::Column::Hour,
                    tunnel_stats_hour::Column::Pop,
                ])
                .update_columns(tunnel_values!(tunnel_stats_hour))
                .to_owned(),
            )
            .exec_without_returning(db)
            .await?;
    }
    Ok(())
}

/// The API's counts from stored ones.
pub(super) fn edge_counts(counts: &SiteCounts, times: &Times) -> EdgeCounts {
    EdgeCounts {
        requests: counts.requests,
        other: counts.other,
        s2xx: counts.s2xx,
        s3xx: counts.s3xx,
        s4xx: counts.s4xx,
        s5xx: counts.s5xx,
        edge_errors: counts.edge_errors,
        hit: counts.hit,
        stale: counts.stale,
        revalidated: counts.revalidated,
        miss: counts.miss,
        uncacheable: counts.uncacheable,
        bypass: counts.bypass,
        bytes_out: counts.bytes_out,
        bytes_in: counts.bytes_in,
        origin_time: times.latency(),
    }
}

/// Sums `rows` into an answer. Steps without requests are left out.
fn edge_answer(range: StatsRange, rows: Vec<SiteRow>, names: &HashMap<Uuid, String>) -> EdgeStats {
    let mut series: BTreeMap<i64, (SiteCounts, Times)> = BTreeMap::new();
    let mut total = (SiteCounts::default(), Times::default());
    let mut pops: HashMap<String, (SiteCounts, Times)> = HashMap::new();
    let mut sites: HashMap<Uuid, SiteCounts> = HashMap::new();
    let mut hostnames: HashMap<(Uuid, String), SiteCounts> = HashMap::new();
    for row in rows {
        for (counts, times) in [
            series.entry(range.step_of(row.time)).or_default(),
            &mut total,
            pops.entry(row.pop).or_default(),
        ] {
            counts.add(&row.counts);
            times.add(&row.origin_time);
        }
        sites.entry(row.site_id).or_default().add(&row.counts);
        hostnames
            .entry((row.site_id, row.hostname))
            .or_default()
            .add(&row.counts);
    }

    let series = series
        .into_iter()
        // Bytes or origin times alone (a long download, a background
        // revalidation) make no point; the totals have them.
        .filter(|(_, (counts, _))| counts.requests > 0)
        .map(|(t, (counts, times))| EdgePoint {
            t,
            counts: edge_counts(&counts, &times),
        })
        .collect();
    let mut pops: Vec<PopStats> = pops
        .into_iter()
        .map(|(pop, (counts, times))| PopStats {
            pop,
            requests: counts.requests,
            bytes_out: counts.bytes_out,
            origin_time: times.latency(),
        })
        .collect();
    pops.sort_by(|a, b| {
        (b.requests, b.bytes_out)
            .cmp(&(a.requests, a.bytes_out))
            .then_with(|| a.pop.cmp(&b.pop))
    });
    let mut sites: Vec<SiteTotals> = sites
        .into_iter()
        .map(|(site_id, c)| SiteTotals {
            site_id,
            site: names.get(&site_id).cloned().unwrap_or_default(),
            requests: c.requests,
            bytes_out: c.bytes_out,
            hit: c.hit,
            stale: c.stale,
            revalidated: c.revalidated,
            miss: c.miss,
        })
        .collect();
    sites.sort_by(|a, b| {
        (b.requests, b.bytes_out)
            .cmp(&(a.requests, a.bytes_out))
            .then_with(|| a.site.cmp(&b.site))
    });
    let mut hostnames: Vec<HostnameTotals> = hostnames
        .into_iter()
        .map(|((site_id, hostname), c)| HostnameTotals {
            site_id,
            hostname,
            requests: c.requests,
            bytes_out: c.bytes_out,
        })
        .collect();
    hostnames.sort_by(|a, b| {
        (b.requests, b.bytes_out)
            .cmp(&(a.requests, a.bytes_out))
            .then_with(|| a.hostname.cmp(&b.hostname))
    });
    EdgeStats {
        from: range.from,
        to: range.to,
        step: range.step,
        series,
        totals: edge_counts(&total.0, &total.1),
        pops,
        sites,
        hostnames,
    }
}

/// Sums a tunnel's rows into an answer: per step, sessions are the maximum per
/// PoP, summed over the PoPs.
fn tunnel_answer(
    range: StatsRange,
    id: Uuid,
    rows: Vec<(i64, String, TunnelMinute)>,
) -> TunnelStats {
    let empty = || TunnelMinute {
        tunnel_id: id,
        ..TunnelMinute::default()
    };
    let mut steps: BTreeMap<i64, BTreeMap<String, TunnelMinute>> = BTreeMap::new();
    for (time, pop, counts) in rows {
        steps
            .entry(range.step_of(time))
            .or_default()
            .entry(pop)
            .or_insert_with(empty)
            .add(&counts);
    }
    let mut series = Vec::new();
    let mut totals = TunnelCounts::default();
    let mut pops: BTreeMap<String, u64> = BTreeMap::new();
    for (t, by_pop) in &steps {
        let mut step = TunnelCounts::default();
        for (pop, c) in by_pop {
            step.requests += c.requests;
            step.bytes_out += c.bytes_out;
            step.bytes_in += c.bytes_in;
            step.errors += c.errors;
            step.sessions += c.sessions;
            *pops.entry(pop.clone()).or_default() += c.requests;
        }
        if step == TunnelCounts::default() {
            continue;
        }
        totals.requests += step.requests;
        totals.bytes_out += step.bytes_out;
        totals.bytes_in += step.bytes_in;
        totals.errors += step.errors;
        totals.sessions = totals.sessions.max(step.sessions);
        series.push(TunnelPoint {
            t: *t,
            counts: step,
        });
    }
    let latest = steps.values().next_back();
    let mut pops: Vec<TunnelPop> = pops
        .into_iter()
        .map(|(pop, requests)| TunnelPop {
            sessions: latest
                .and_then(|by_pop| by_pop.get(&pop))
                .map_or(0, |c| c.sessions),
            pop,
            requests,
        })
        .collect();
    pops.sort_by(|a, b| {
        (b.requests, b.sessions)
            .cmp(&(a.requests, a.sessions))
            .then_with(|| a.pop.cmp(&b.pop))
    });
    TunnelStats {
        from: range.from,
        to: range.to,
        step: range.step,
        series,
        totals,
        pops,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        store::{now, testing},
        sync::SiteMinute,
    };

    fn query(from: i64, to: i64, step: i64) -> StatsQuery {
        StatsQuery {
            from: Some(from),
            to: Some(to),
            step: Some(step),
            ..StatsQuery::default()
        }
    }

    fn site_minute(site_id: Uuid, hostname: &str, requests: u64, bytes_out: u64) -> SiteMinute {
        SiteMinute {
            site_id,
            hostname: hostname.into(),
            counts: SiteCounts {
                requests,
                s2xx: requests,
                hit: requests,
                bytes_out,
                origin_time: vec![0, 0, requests],
                ..SiteCounts::default()
            },
            top: Vec::new(),
        }
    }

    fn report(pop: &str, minute: i64, sites: Vec<SiteMinute>) -> StatsReport {
        StatsReport {
            pop: pop.into(),
            minute,
            sites,
            tunnels: Vec::new(),
            ..StatsReport::default()
        }
    }

    async fn add_site(store: &Store, owner: &str, name: &str, hostnames: &[&str]) -> Uuid {
        store
            .create_site(
                owner,
                testing::site_spec(name, hostnames, "http://10.0.0.1:8080"),
            )
            .await
            .unwrap()
            .id
    }

    #[test]
    fn ranges() {
        let now = 1_800_000_000 + 1234;
        let q = StatsQuery::default();
        // Defaults: the last hour, one point per minute.
        let range = StatsRange::of(&q, now).unwrap();
        assert_eq!(range.step, 60);
        assert_eq!(range.from, (now - 3600) / 60 * 60);
        assert_eq!(range.to, now);
        assert!(!range.hourly());

        // `from` floored to the step, `to` as given.
        let range = StatsRange::of(&query(7250, 7300 + 86_400, 3600), now).unwrap();
        assert_eq!((range.from, range.to), (7200, 7300 + 86_400));
        assert!(range.hourly());
        assert_eq!(range.step_of(7200 + 3599), 7200);
        let range = StatsRange::of(&query(610, 1000, 300), now).unwrap();
        assert_eq!(range.from, 600);

        let default_step = |span: i64| {
            let q = StatsQuery {
                from: Some(now - span),
                to: Some(now),
                ..StatsQuery::default()
            };
            StatsRange::of(&q, now).unwrap().step
        };
        assert_eq!(default_step(6 * 3600), 60);
        assert_eq!(default_step(24 * 3600), 300);
        assert_eq!(default_step(7 * 86_400), 3600);
        assert_eq!(default_step(30 * 86_400), 86_400);

        for bad in [
            query(100, 100, 60),
            query(200, 100, 60),
            query(-60, 100, 60),
            query(0, 6000, 0),
            query(0, 6000, 90),
            query(0, 6000, -60),
            // 1501 points.
            query(0, 1501 * 60, 60),
            // Extreme values must not overflow.
            query(0, i64::MAX, 60),
            query(60, i64::MAX, 86_400),
            query(0, 6000, i64::MAX),
        ] {
            let err = StatsRange::of(&bad, now).unwrap_err();
            assert!(matches!(err, StoreError::Invalid(_)), "{bad:?}: {err}");
        }
        assert!(StatsRange::of(&query(0, 1500 * 60, 60), now).is_ok());
    }

    #[tokio::test]
    async fn reports_replace_and_hours_follow() {
        for test in testing::all().await {
            let store = &test.store;
            let site = add_site(store, "acme", "web", &["web.example.com", "*.example.com"]).await;
            let hour = (now() - 7200).div_euclid(3600) * 3600;

            let first = report(
                "pop-c",
                hour,
                vec![
                    site_minute(site, "web.example.com", 3, 300),
                    site_minute(site, "*.example.com", 1, 10),
                ],
            );
            store.record_stats(&first).await.unwrap();
            // The same minute again: replaced, not added.
            store.record_stats(&first).await.unwrap();
            store
                .record_stats(&report(
                    "pop-c",
                    hour + 60,
                    vec![site_minute(site, "web.example.com", 2, 200)],
                ))
                .await
                .unwrap();
            // Another PoP, same minute: its own rows.
            store
                .record_stats(&report(
                    "pop-b",
                    hour,
                    vec![site_minute(site, "web.example.com", 5, 500)],
                ))
                .await
                .unwrap();

            let minutes = store
                .edge_stats("acme", &query(hour, hour + 3600, 60), now())
                .await
                .unwrap();
            assert_eq!(minutes.totals.requests, 3 + 1 + 2 + 5);
            assert_eq!(minutes.series.len(), 2);
            assert_eq!(minutes.series[0].t, hour);
            assert_eq!(minutes.series[0].counts.requests, 9);
            assert_eq!(minutes.totals.origin_time.as_ref().unwrap().count, 11);
            assert_eq!(minutes.pops[0].pop, "pop-c");
            assert_eq!(minutes.pops[0].requests, 6);
            assert_eq!(minutes.hostnames[0].hostname, "web.example.com");
            assert_eq!(minutes.hostnames[0].requests, 10);
            assert_eq!(minutes.sites[0].site, "web");
            assert_eq!(minutes.sites[0].hit, 11);

            let hours = store
                .edge_stats("acme", &query(hour, hour + 3600, 3600), now())
                .await
                .unwrap();
            assert_eq!(hours.series.len(), 1);
            assert_eq!(hours.series[0].counts, minutes.totals);

            // A corrected minute: the hour is computed again.
            store
                .record_stats(&report(
                    "pop-c",
                    hour + 60,
                    vec![site_minute(site, "web.example.com", 7, 700)],
                ))
                .await
                .unwrap();
            let hours = store
                .edge_stats("acme", &query(hour, hour + 3600, 3600), now())
                .await
                .unwrap();
            assert_eq!(hours.totals.requests, 3 + 1 + 7 + 5);
            assert_eq!(hours.totals.bytes_out, 300 + 10 + 700 + 500);

            // Only the wildcard entry.
            let only = StatsQuery {
                hostnames: vec!["*.example.com".into()],
                ..query(hour, hour + 3600, 300)
            };
            let wild = store.edge_stats("acme", &only, now()).await.unwrap();
            assert_eq!(wild.totals.requests, 1);
            assert_eq!(wild.hostnames.len(), 1);
            assert_eq!(wild.series[0].t, hour);
        }
    }

    #[tokio::test]
    async fn bad_and_old_reports() {
        let test = testing::sqlite().await;
        let store = &test.store;
        let site = add_site(store, "acme", "web", &["web.example.com"]).await;
        let minute = now() / 60 * 60;
        let rows = || vec![site_minute(site, "web.example.com", 1, 1)];
        for bad in [
            report("", minute, rows()),
            report("pop-c", minute + 1, rows()),
            report("pop-c", minute + 3600, rows()),
            report("pop-c", minute, vec![site_minute(site, "", 1, 1)]),
        ] {
            let err = store.record_stats(&bad).await.unwrap_err();
            assert!(matches!(err, StoreError::Invalid(_)), "{err}");
        }
        // Past the minute retention: skipped, without an error.
        store
            .record_stats(&report("pop-c", minute - MINUTE_RETENTION - 3600, rows()))
            .await
            .unwrap();
        let stats = store
            .edge_stats("acme", &query(0, now(), 86_400 * 30), now())
            .await
            .unwrap();
        assert_eq!(stats.totals.requests, 0);
        assert!(stats.series.is_empty());
    }

    #[tokio::test]
    async fn old_rows_are_pruned() {
        for test in testing::all().await {
            let store = &test.store;
            let site = add_site(store, "acme", "web", &["web.example.com"]).await;
            let now = now();
            let hour = now.div_euclid(3600) * 3600 - 3600;
            store
                .record_stats(&report(
                    "pop-c",
                    hour,
                    vec![site_minute(site, "web.example.com", 1, 1)],
                ))
                .await
                .unwrap();
            let tunnel_report = StatsReport {
                tunnels: vec![TunnelMinute {
                    tunnel_id: Uuid::from_u128(1),
                    requests: 1,
                    ..TunnelMinute::default()
                }],
                ..report("pop-c", hour, Vec::new())
            };
            store.record_stats(&tunnel_report).await.unwrap();
            assert_eq!(store.prune_stats(now).await.unwrap(), 0);
            // Two days on: the minutes go, the hours stay.
            assert_eq!(store.prune_stats(now + MINUTE_RETENTION).await.unwrap(), 2);
            let hours = query(hour, hour + 3600, 3600);
            let stats = store.edge_stats("acme", &hours, now).await.unwrap();
            assert_eq!(stats.totals.requests, 1);
            let minutes = query(hour, hour + 3600, 60);
            let stats = store.edge_stats("acme", &minutes, now).await.unwrap();
            assert_eq!(stats.totals.requests, 0);
            // 90 days on: the hours too.
            assert_eq!(store.prune_stats(now + HOUR_RETENTION).await.unwrap(), 2);
            let stats = store.edge_stats("acme", &hours, now).await.unwrap();
            assert_eq!(stats.totals.requests, 0);
        }
    }

    #[tokio::test]
    async fn owners_see_their_own() {
        let test = testing::sqlite().await;
        let store = &test.store;
        let mine = add_site(store, "acme", "web", &["web.example.com"]).await;
        let theirs = add_site(store, "other", "web", &["other.example.com"]).await;
        let minute = now() / 60 * 60 - 60;
        store
            .record_stats(&report(
                "pop-c",
                minute,
                vec![
                    site_minute(mine, "web.example.com", 1, 1),
                    site_minute(theirs, "other.example.com", 5, 5),
                ],
            ))
            .await
            .unwrap();
        let all = store
            .edge_stats("acme", &StatsQuery::default(), now())
            .await
            .unwrap();
        assert_eq!(all.totals.requests, 1);
        assert_eq!(all.sites.len(), 1);
        for ids in [vec![theirs], vec![mine, Uuid::new_v4()]] {
            let q = StatsQuery {
                sites: ids,
                ..StatsQuery::default()
            };
            let err = store.edge_stats("acme", &q, now()).await.unwrap_err();
            assert!(matches!(err, StoreError::NotFound(ref m) if m.starts_with("no site ")));
        }
        // An owner without sites: an empty answer.
        let none = store
            .edge_stats("nobody", &StatsQuery::default(), now())
            .await
            .unwrap();
        assert!(none.series.is_empty() && none.sites.is_empty());

        let (tunnel, _) = store.create_tunnel("other", "t").await.unwrap();
        let err = store
            .tunnel_stats("acme", &Key::Id(tunnel.id), &StatsQuery::default(), now())
            .await
            .unwrap_err();
        assert!(matches!(err, StoreError::NotFound(_)), "{err}");
    }

    #[tokio::test]
    async fn tunnel_sessions_are_a_gauge() {
        for test in testing::all().await {
            let store = &test.store;
            let (tunnel, _) = store.create_tunnel("acme", "app").await.unwrap();
            let hour = (now() - 7200).div_euclid(3600) * 3600;
            let counts = |requests, sessions| TunnelMinute {
                tunnel_id: tunnel.id,
                requests,
                bytes_out: requests * 10,
                bytes_in: requests * 100,
                errors: 1,
                sessions,
                relayed: 0,
            };
            for (pop, minute, requests, sessions) in [
                ("pop-c", hour, 4, 2),
                ("pop-c", hour + 60, 1, 3),
                ("pop-b", hour, 2, 1),
                ("pop-b", hour + 120, 0, 1),
            ] {
                let report = StatsReport {
                    tunnels: vec![counts(requests, sessions)],
                    ..report(pop, minute, Vec::new())
                };
                store.record_stats(&report).await.unwrap();
            }
            let key = Key::Name("app".into());
            let minutes = store
                .tunnel_stats("acme", &key, &query(hour, hour + 3600, 60), now())
                .await
                .unwrap();
            assert_eq!(minutes.series.len(), 3);
            // pop-c 2 + pop-b 1 in the first minute.
            assert_eq!(minutes.series[0].counts.sessions, 3);
            assert_eq!(minutes.totals.sessions, 3);
            assert_eq!(minutes.totals.requests, 7);
            assert_eq!(minutes.totals.errors, 4);
            // The latest step has pop-b only.
            assert_eq!(minutes.pops[0].pop, "pop-c");
            assert_eq!((minutes.pops[0].requests, minutes.pops[0].sessions), (5, 0));
            assert_eq!((minutes.pops[1].requests, minutes.pops[1].sessions), (2, 1));

            let hours = store
                .tunnel_stats("acme", &key, &query(hour, hour + 3600, 3600), now())
                .await
                .unwrap();
            // The maximum per PoP in the hour (pop-c 3, pop-b 1), summed.
            assert_eq!(hours.series[0].counts.sessions, 4);
            assert_eq!(hours.totals.requests, 7);
            assert_eq!(hours.totals.bytes_in, 700);
        }
    }
}
