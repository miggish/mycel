//! Top lists the edges report with their minutes (busiest paths, statuses,
//! referrers, user agents and protocols per site and hostname entry), and
//! the owners' views of them. Stored like the stats: a minute's rows are
//! replaced when the edge reports it again; the hour's rows are computed
//! again from its minutes, keeping the busiest [`HOUR_KEPT`] per (site,
//! hostname entry, PoP, dimension).

use std::collections::{BTreeMap, HashMap, HashSet};

use mycel_api::types::{
    EdgeTop, StatsQuery, TOP_DEFAULT_LIMIT, TOP_SLOW_MIN, TopDim, TopEntry, TopOrder, TopQuery,
};
use sea_orm::{ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, Set};
use uuid::Uuid;

use super::{
    CHUNK, Store, StoreError,
    entity::{edge_top_hour, edge_top_minute},
    stats::{
        StatsRange, counts_model, edge_counts, site_counts, times_from_text, times_to_text, to_i64,
        to_u64,
    },
};
use crate::{
    stats::{TOP_REPORTED, Times},
    sync::{SiteCounts, StatsReport},
};

/// Entries an hour keeps per (site, hostname entry, PoP, dimension).
pub const HOUR_KEPT: usize = TOP_REPORTED;
/// The longest key stored (paths are cut to 200 bytes at the edge,
/// referring hosts to 253).
const KEY_MAX: usize = 255;

/// Sums per key, of one list.
type KeySums = HashMap<String, (SiteCounts, Times)>;

/// One stored row, whichever table.
struct TopRow {
    site_id: Uuid,
    hostname: String,
    dim: String,
    key: String,
    counts: SiteCounts,
    origin_time: Times,
}

macro_rules! top_row {
    ($row:expr) => {{
        let row = $row;
        TopRow {
            site_id: row.site_id,
            origin_time: times_from_text(&row.origin_time),
            counts: site_counts!(row),
            hostname: row.hostname,
            dim: row.dim,
            key: row.key,
        }
    }};
}

macro_rules! top_model {
    ($entity:ident, $time:ident, $at:expr, $pop:expr, $row:expr) => {{
        let row: TopRow = $row;
        counts_model!(
            $entity {
                site_id: row.site_id,
                $time: $at,
                hostname: row.hostname,
                pop: $pop,
                dim: row.dim,
                key: row.key,
            },
            &row.counts,
            &row.origin_time.0
        )
    }};
}

/// Stores the top lists of `report` (in the stats' transaction): replaces
/// the PoP's rows of the minute for the report's sites and computes their
/// hour again. Nothing to do for a report without top lists (e.g. tunnels
/// only).
pub(super) async fn record_top(
    db: &impl ConnectionTrait,
    report: &StatsReport,
    hour: i64,
) -> Result<(), StoreError> {
    if report.sites.iter().all(|s| s.top.is_empty()) {
        return Ok(());
    }
    let pop = &report.pop;
    let sites: HashSet<Uuid> = report.sites.iter().map(|s| s.site_id).collect();
    edge_top_minute::Entity::delete_many()
        .filter(edge_top_minute::Column::Pop.eq(pop))
        .filter(edge_top_minute::Column::Minute.eq(report.minute))
        .filter(edge_top_minute::Column::SiteId.is_in(sites.iter().copied()))
        .exec(db)
        .await?;

    let mut seen = HashSet::new();
    let mut per_list: HashMap<(Uuid, &str, TopDim), usize> = HashMap::new();
    let mut models = Vec::new();
    for site in &report.sites {
        for top in &site.top {
            // A dimension of a newer edge has no list here.
            if top.dim == TopDim::Unknown || top.key.is_empty() || top.key.len() > KEY_MAX {
                continue;
            }
            // One row per key (the first one wins), at most TOP_REPORTED
            // per list.
            if !seen.insert((site.site_id, &site.hostname, top.dim, &top.key)) {
                continue;
            }
            let n = per_list
                .entry((site.site_id, &site.hostname, top.dim))
                .or_default();
            if *n >= TOP_REPORTED {
                continue;
            }
            *n += 1;
            let mut origin_time = Times::default();
            origin_time.add_counts(&top.counts.origin_time);
            let row = TopRow {
                site_id: site.site_id,
                hostname: site.hostname.clone(),
                dim: top.dim.as_str().to_owned(),
                key: top.key.clone(),
                counts: top.counts.clone(),
                origin_time,
            };
            models.push(top_model!(
                edge_top_minute,
                minute,
                report.minute,
                pop.clone(),
                row
            ));
        }
    }
    for chunk in models.chunks(CHUNK) {
        edge_top_minute::Entity::insert_many(chunk.to_vec())
            .exec_without_returning(db)
            .await?;
    }
    recompute_hour(db, pop, hour, sites).await
}

/// The hour rows of `pop` and `hour` for `sites`: each key's minute rows of
/// the hour, summed; only the keys with the most requests are kept.
async fn recompute_hour(
    db: &impl ConnectionTrait,
    pop: &str,
    hour: i64,
    sites: HashSet<Uuid>,
) -> Result<(), StoreError> {
    use edge_top_minute::{Column, Entity};
    let rows = Entity::find()
        .filter(Column::Pop.eq(pop))
        .filter(Column::Minute.gte(hour))
        .filter(Column::Minute.lt(hour + 3600))
        .filter(Column::SiteId.is_in(sites.iter().copied()))
        .all(db)
        .await?;
    // (site, hostname entry, dim) -> key -> sums
    let mut lists: BTreeMap<(Uuid, String, String), KeySums> = BTreeMap::new();
    for row in rows {
        let row = top_row!(row);
        let (counts, times) = lists
            .entry((row.site_id, row.hostname, row.dim))
            .or_default()
            .entry(row.key)
            .or_default();
        counts.add(&row.counts);
        times.add(&row.origin_time);
    }
    edge_top_hour::Entity::delete_many()
        .filter(edge_top_hour::Column::Pop.eq(pop))
        .filter(edge_top_hour::Column::Hour.eq(hour))
        .filter(edge_top_hour::Column::SiteId.is_in(sites))
        .exec(db)
        .await?;
    let mut models = Vec::new();
    for ((site_id, hostname, dim), keys) in lists {
        let mut keys: Vec<_> = keys.into_iter().collect();
        keys.sort_by(|a, b| {
            b.1.0
                .requests
                .cmp(&a.1.0.requests)
                .then_with(|| a.0.cmp(&b.0))
        });
        keys.truncate(HOUR_KEPT);
        for (key, (counts, origin_time)) in keys {
            let row = TopRow {
                site_id,
                hostname: hostname.clone(),
                dim: dim.clone(),
                key,
                counts,
                origin_time,
            };
            models.push(top_model!(edge_top_hour, hour, hour, pop.to_owned(), row));
        }
    }
    for chunk in models.chunks(CHUNK) {
        edge_top_hour::Entity::insert_many(chunk.to_vec())
            .exec_without_returning(db)
            .await?;
    }
    Ok(())
}

/// Drops minute rows before `minutes` and hour rows before `hours`; how
/// many.
pub(super) async fn prune_top(
    db: &impl ConnectionTrait,
    minutes: i64,
    hours: i64,
) -> Result<u64, StoreError> {
    let mut pruned = edge_top_minute::Entity::delete_many()
        .filter(edge_top_minute::Column::Minute.lt(minutes))
        .exec(db)
        .await?
        .rows_affected;
    pruned += edge_top_hour::Entity::delete_many()
        .filter(edge_top_hour::Column::Hour.lt(hours))
        .exec(db)
        .await?
        .rows_affected;
    Ok(pruned)
}

/// What `by` ranks an entry by; `None` leaves it out.
fn rank(by: TopOrder, c: &SiteCounts, times: &Times) -> Option<f64> {
    let value = match by {
        TopOrder::Requests => c.requests,
        TopOrder::Cached => c.hit + c.stale + c.revalidated,
        TopOrder::Uncached => c.miss + c.uncacheable + c.bypass,
        TopOrder::Errors => c.s4xx + c.s5xx + c.edge_errors,
        TopOrder::Bytes => c.bytes_out,
        TopOrder::Slow => {
            return times
                .latency()
                .filter(|l| l.count >= TOP_SLOW_MIN)
                .map(|l| l.p90);
        }
    };
    (value > 0).then_some(value as f64)
}

impl Store {
    /// The top list of the owner's sites (or `query.sites`, each the
    /// owner's: else not found), counting only the hostname entries in
    /// `query.hostnames` if any.
    pub async fn edge_top(
        &self,
        owner: &str,
        query: &StatsQuery,
        top: &TopQuery,
        now: i64,
    ) -> Result<EdgeTop, StoreError> {
        let range = StatsRange::of(query, now)?;
        let ids = self.owned_sites(owner, query).await?.1;
        // `Unknown` is never stored, so it has no rows.
        let rows = match ids.is_empty() || top.dim == TopDim::Unknown {
            true => Vec::new(),
            false => {
                self.top_rows(&range, &ids, &query.hostnames, top.dim)
                    .await?
            }
        };
        let mut sums: KeySums = HashMap::new();
        for row in rows {
            let (counts, times) = sums.entry(row.key).or_default();
            counts.add(&row.counts);
            times.add(&row.origin_time);
        }
        let mut ranked: Vec<(f64, String, SiteCounts, Times)> = sums
            .into_iter()
            .filter_map(|(key, (counts, times))| {
                rank(top.by, &counts, &times).map(|r| (r, key, counts, times))
            })
            .collect();
        ranked.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        ranked.truncate(top.limit.unwrap_or(TOP_DEFAULT_LIMIT) as usize);
        Ok(EdgeTop {
            from: range.from,
            to: range.to,
            step: range.step,
            dim: top.dim,
            by: top.by,
            entries: ranked
                .into_iter()
                .map(|(_, key, counts, times)| TopEntry {
                    key,
                    counts: edge_counts(&counts, &times),
                })
                .collect(),
        })
    }

    async fn top_rows(
        &self,
        range: &StatsRange,
        ids: &[Uuid],
        hostnames: &[String],
        dim: TopDim,
    ) -> Result<Vec<TopRow>, StoreError> {
        let db = self.db();
        // The same for the hour and the minute table.
        macro_rules! rows {
            ($entity:ident, $column:ident) => {{
                use $entity::{Column, Entity};
                let mut select = Entity::find()
                    .filter(Column::SiteId.is_in(ids.iter().copied()))
                    .filter(Column::$column.gte(range.from))
                    .filter(Column::$column.lt(range.to))
                    .filter(Column::Dim.eq(dim.as_str()));
                if !hostnames.is_empty() {
                    select = select.filter(Column::Hostname.is_in(hostnames.iter().cloned()));
                }
                select
                    .all(db)
                    .await?
                    .into_iter()
                    .map(|r| top_row!(r))
                    .collect()
            }};
        }
        Ok(match range.hourly() {
            true => rows!(edge_top_hour, Hour),
            false => rows!(edge_top_minute, Minute),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        store::{now, testing},
        sync::{SiteMinute, TopMinute},
    };

    fn entry(dim: TopDim, key: &str, requests: u64, miss: u64, s5xx: u64) -> TopMinute {
        TopMinute {
            dim,
            key: key.into(),
            counts: SiteCounts {
                requests,
                hit: requests - miss,
                miss,
                s2xx: requests - s5xx,
                s5xx,
                bytes_out: requests * 100,
                origin_time: vec![0, 0, 0, 0, 0, 0, 0, 0, 0, 0, miss],
                ..SiteCounts::default()
            },
        }
    }

    fn report(
        pop: &str,
        minute: i64,
        site_id: Uuid,
        hostname: &str,
        top: Vec<TopMinute>,
    ) -> StatsReport {
        let requests = top
            .iter()
            .filter(|t| t.dim == TopDim::Path)
            .map(|t| t.counts.requests)
            .sum();
        StatsReport {
            pop: pop.into(),
            minute,
            sites: vec![SiteMinute {
                site_id,
                hostname: hostname.into(),
                counts: SiteCounts {
                    requests,
                    ..SiteCounts::default()
                },
                top,
            }],
            tunnels: Vec::new(),
            ..StatsReport::default()
        }
    }

    fn query(from: i64, step: i64, hostnames: &[&str]) -> StatsQuery {
        StatsQuery {
            from: Some(from),
            to: Some(from + 3600),
            step: Some(step),
            hostnames: hostnames.iter().map(|h| (*h).to_owned()).collect(),
            ..StatsQuery::default()
        }
    }

    fn top(dim: TopDim, by: TopOrder) -> TopQuery {
        TopQuery {
            dim,
            by,
            limit: None,
        }
    }

    fn keys(top: &EdgeTop) -> Vec<(&str, u64)> {
        top.entries
            .iter()
            .map(|e| (e.key.as_str(), e.counts.requests))
            .collect()
    }

    #[tokio::test]
    async fn top_lists_rank_and_hours_follow() {
        for test in testing::all().await {
            let store = &test.store;
            let site = store
                .create_site(
                    "acme",
                    testing::site_spec(
                        "web",
                        &["web.example.com", "api.example.com"],
                        "http://10.0.0.1:8080",
                    ),
                )
                .await
                .unwrap()
                .id;
            let hour = (now() - 7200).div_euclid(3600) * 3600;
            let first = report(
                "pop-c",
                hour,
                site,
                "web.example.com",
                vec![
                    entry(TopDim::Path, "/", 50, 0, 0),
                    entry(TopDim::Path, "/search", 20, 20, 2),
                    entry(TopDim::Path, "/broken", 5, 5, 5),
                    entry(TopDim::Status, "200", 68, 0, 0),
                ],
            );
            store.record_stats(&first).await.unwrap();
            // Sent again: replaced, not added.
            store.record_stats(&first).await.unwrap();
            store
                .record_stats(&report(
                    "pop-b",
                    hour + 60,
                    site,
                    "web.example.com",
                    vec![entry(TopDim::Path, "/search", 15, 15, 0)],
                ))
                .await
                .unwrap();
            store
                .record_stats(&report(
                    "pop-c",
                    hour + 120,
                    site,
                    "api.example.com",
                    vec![entry(TopDim::Path, "/v1", 30, 30, 0)],
                ))
                .await
                .unwrap();
            // A report without top lists: nothing changes.
            store
                .record_stats(&report(
                    "pop-c",
                    hour + 180,
                    site,
                    "web.example.com",
                    Vec::new(),
                ))
                .await
                .unwrap();

            for step in [60, 3600] {
                let q = query(hour, step, &[]);
                let q = &q;
                let by = |by| async move {
                    let top = top(TopDim::Path, by);
                    store.edge_top("acme", q, &top, now()).await
                };
                let requests = by(TopOrder::Requests).await.unwrap();
                assert_eq!(
                    keys(&requests),
                    [("/", 50), ("/search", 35), ("/v1", 30), ("/broken", 5)],
                    "step {step}"
                );
                let search = &requests.entries[1].counts;
                assert_eq!((search.miss, search.s5xx, search.bytes_out), (35, 2, 3500));
                assert_eq!(search.origin_time.as_ref().unwrap().count, 35);
                let uncached = by(TopOrder::Uncached).await.unwrap();
                assert_eq!(
                    keys(&uncached),
                    [("/search", 35), ("/v1", 30), ("/broken", 5)]
                );
                let cached = by(TopOrder::Cached).await.unwrap();
                assert_eq!(keys(&cached), [("/", 50)]);
                let errors = by(TopOrder::Errors).await.unwrap();
                assert_eq!(keys(&errors), [("/broken", 5), ("/search", 35)]);
                // At least TOP_SLOW_MIN origin round trips.
                let slow = by(TopOrder::Slow).await.unwrap();
                assert_eq!(keys(&slow), [("/search", 35), ("/v1", 30)]);

                let statuses = store
                    .edge_top("acme", q, &top(TopDim::Status, TopOrder::Requests), now())
                    .await
                    .unwrap();
                assert_eq!(keys(&statuses), [("200", 68)]);

                // One hostname entry only.
                let api = store
                    .edge_top(
                        "acme",
                        &query(hour, step, &["api.example.com"]),
                        &top(TopDim::Path, TopOrder::Requests),
                        now(),
                    )
                    .await
                    .unwrap();
                assert_eq!(keys(&api), [("/v1", 30)]);
            }

            let mut limited = top(TopDim::Path, TopOrder::Requests);
            limited.limit = Some(1);
            let one = store
                .edge_top("acme", &query(hour, 60, &[]), &limited, now())
                .await
                .unwrap();
            assert_eq!(keys(&one), [("/", 50)]);

            // Other owners see nothing; foreign sites are not found.
            let other = store
                .edge_top(
                    "other",
                    &query(hour, 60, &[]),
                    &top(TopDim::Path, TopOrder::Requests),
                    now(),
                )
                .await
                .unwrap();
            assert!(other.entries.is_empty());
            let mut foreign = query(hour, 60, &[]);
            foreign.sites = vec![site];
            assert!(matches!(
                store
                    .edge_top(
                        "other",
                        &foreign,
                        &top(TopDim::Path, TopOrder::Requests),
                        now()
                    )
                    .await,
                Err(StoreError::NotFound(_))
            ));

            // Pruned with the stats.
            store.prune_stats(now() + 100 * 86_400).await.unwrap();
            let gone = store
                .edge_top(
                    "acme",
                    &query(hour, 3600, &[]),
                    &top(TopDim::Path, TopOrder::Requests),
                    now(),
                )
                .await
                .unwrap();
            assert!(gone.entries.is_empty());
        }
    }

    #[tokio::test]
    async fn hours_keep_the_busiest() {
        let test = testing::sqlite().await;
        let store = &test.store;
        let site = store
            .create_site(
                "acme",
                testing::site_spec("web", &["web.example.com"], "http://10.0.0.1:8080"),
            )
            .await
            .unwrap()
            .id;
        let hour = (now() - 7200).div_euclid(3600) * 3600;
        // Two minutes with TOP_REPORTED different paths each.
        for (m, prefix) in [(0, "a"), (1, "b")] {
            let top = (0..TOP_REPORTED as u64)
                .map(|i| entry(TopDim::Path, &format!("/{prefix}{i}"), i + 1 + m, 0, 0))
                .collect();
            store
                .record_stats(&report(
                    "pop-c",
                    hour + 60 * m as i64,
                    site,
                    "web.example.com",
                    top,
                ))
                .await
                .unwrap();
        }
        let mut all = top(TopDim::Path, TopOrder::Requests);
        all.limit = Some(100);
        let minutes = store
            .edge_top("acme", &query(hour, 60, &[]), &all, now())
            .await
            .unwrap();
        assert_eq!(minutes.entries.len(), 2 * TOP_REPORTED);
        let hours = store
            .edge_top("acme", &query(hour, 3600, &[]), &all, now())
            .await
            .unwrap();
        assert_eq!(hours.entries.len(), HOUR_KEPT);
        assert_eq!(hours.entries[0].key, format!("/b{}", TOP_REPORTED - 1));
    }

    #[tokio::test]
    async fn newer_dimensions_are_skipped() {
        let test = testing::sqlite().await;
        let store = &test.store;
        let site = store
            .create_site(
                "acme",
                testing::site_spec("web", &["web.example.com"], "http://10.0.0.1:8080"),
            )
            .await
            .unwrap()
            .id;
        let hour = (now() - 7200).div_euclid(3600) * 3600;
        let minute = vec![
            entry(TopDim::Unknown, "h9", 5, 0, 0),
            entry(TopDim::Path, "/", 5, 0, 0),
        ];
        store
            .record_stats(&report("pop-d", hour, site, "web.example.com", minute))
            .await
            .unwrap();
        let by = |dim| async move {
            let q = query(hour, 60, &[]);
            store
                .edge_top("acme", &q, &top(dim, TopOrder::Requests), now())
                .await
                .unwrap()
        };
        assert_eq!(keys(&by(TopDim::Path).await), [("/", 5)]);
        assert!(by(TopDim::Unknown).await.entries.is_empty());
    }
}
