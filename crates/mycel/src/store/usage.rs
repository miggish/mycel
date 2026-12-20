//! Delivered bytes per site and UTC day (`usage_days`).
//!
//! A day's row is the sum of the site's hour rows of that day (every
//! hostname entry, every PoP): the site's `bytes_out` and `requests`, never
//! the tunnel counts (the same traffic seen from the tunnel). Today and the
//! 3 days before are summed again on every rollup, so minutes that arrive
//! late count; older days stay as they are, except for the backfill at
//! start, which sums every day the hour rows still hold whole.
//!
//! The owner of a row is kept once set; else it is the site's owner, else,
//! for a site deleted meanwhile, the owner of the site's latest change. So a
//! site moved to another owner mid-day counts that whole day for the owner it
//! had at the day's first rollup. The site's name is kept the same way
//! (`changes` has none: `""` for a site deleted before its day was first
//! summed). Sums happen here, not in SQL: the same on SQLite and Postgres.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use mycel_api::types::{
    UsageDay, UsageDays, UsageSite,
    events::{KEPT_DAYS, kinds::USAGE_DAY_FINAL},
};
use sea_orm::{
    ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, QueryOrder, QuerySelect, Set,
};
use tracing::warn;
use uuid::Uuid;

use super::{
    CHUNK, Store, StoreError, Write,
    entity::{change, edge_stats_hour, meta, site, usage_day},
    kind, set_meta,
    stats::{HOUR_RETENTION, to_u64},
};

/// `meta` key: the newest day (its start, Unix seconds) whose
/// `usage.day_final` events are written.
const USAGE_FINAL_THROUGH: &str = "usage_final_through";

pub const DAY: i64 = 86_400;
/// Days before today that every rollup sums again.
pub const ROLLUP_DAYS: i64 = 3;
/// How long day rows are kept.
pub const USAGE_RETENTION: i64 = 400 * DAY;
/// The most days one answer covers (both ends included).
pub const MAX_USAGE_DAYS: i64 = 400;
/// A day is final this long after its end: edges keep at most an hour of
/// minutes they could not deliver yet.
pub const FINAL_AFTER: i64 = 2 * 3600;

/// 00:00 UTC of the day `time` falls in.
pub fn day_of(time: i64) -> i64 {
    time.div_euclid(DAY) * DAY
}

/// `YYYY-MM-DD` (UTC) as 00:00 UTC of that day, Unix seconds.
pub fn parse_day(text: &str) -> Option<i64> {
    let bytes = text.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return None;
    }
    let number = |range: std::ops::Range<usize>| -> Option<u16> {
        let part = &text[range];
        match part.bytes().all(|b| b.is_ascii_digit()) {
            true => part.parse().ok(),
            false => None,
        }
    };
    let month = time::Month::try_from(u8::try_from(number(5..7)?).ok()?).ok()?;
    let day = u8::try_from(number(8..10)?).ok()?;
    let date = time::Date::from_calendar_date(i32::from(number(0..4)?), month, day).ok()?;
    Some(date.midnight().assume_utc().unix_timestamp())
}

/// A day start as `YYYY-MM-DD` (UTC).
pub fn format_day(day: i64) -> String {
    match time::OffsetDateTime::from_unix_timestamp(day) {
        Ok(time) => {
            let date = time.date();
            format!(
                "{:04}-{:02}-{:02}",
                date.year(),
                u8::from(date.month()),
                date.day()
            )
        }
        Err(_) => day.to_string(),
    }
}

/// The days of `from=YYYY-MM-DD&to=YYYY-MM-DD` (UTC, both included, at
/// most [`MAX_USAGE_DAYS`]) as day starts. Other names are ignored.
pub fn usage_range(query: &str) -> Result<(i64, i64), StoreError> {
    let bad = |message: String| Err(StoreError::Invalid(message));
    let (mut from, mut to) = (None, None);
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        let slot = match name {
            "from" => &mut from,
            "to" => &mut to,
            _ => continue,
        };
        match parse_day(value) {
            Some(day) => *slot = Some(day),
            None => return bad(format!("bad {name}: {value:?} is not a date (YYYY-MM-DD)")),
        }
    }
    let (Some(from), Some(to)) = (from, to) else {
        return bad("from and to are required (YYYY-MM-DD, UTC)".into());
    };
    if from > to {
        return bad(format!(
            "from ({}) must not be after to ({})",
            format_day(from),
            format_day(to)
        ));
    }
    let days = (to - from) / DAY + 1;
    if days > MAX_USAGE_DAYS {
        return bad(format!("{days} days; at most {MAX_USAGE_DAYS}"));
    }
    Ok((from, to))
}

impl Store {
    /// Sums today and the [`ROLLUP_DAYS`] days before again from the hour
    /// rows; how many day rows these days have now. Days that became final
    /// since the last rollup get their `usage.day_final` events, in the same
    /// write ([`final_day_events`]).
    pub async fn rollup_usage(&self, now: i64) -> Result<usize, StoreError> {
        self.rollup(now, false).await
    }

    /// [`Store::rollup_usage`], from the oldest day the hour rows still
    /// hold whole (at start: days the rollup missed, and the first run).
    /// Owners and names already set stay.
    pub async fn backfill_usage(&self, now: i64) -> Result<usize, StoreError> {
        self.rollup(now, true).await
    }

    async fn rollup(&self, now: i64, backfill: bool) -> Result<usize, StoreError> {
        let mut write = self.begin_write().await?;
        let today = day_of(now);
        let end = today + DAY;
        let mut first = today - ROLLUP_DAYS * DAY;
        if backfill {
            let oldest = edge_stats_hour::Entity::find()
                .order_by_asc(edge_stats_hour::Column::Hour)
                .one(&*write)
                .await?;
            if let Some(oldest) = oldest {
                // A day that pruning cut into would sum to less than it had:
                // only days whose hours are all still kept.
                let whole = day_of(now - HOUR_RETENTION + DAY - 1);
                first = first.min(day_of(oldest.hour).max(whole));
            }
        }

        let hours: Vec<(Uuid, i64, i64, i64)> = edge_stats_hour::Entity::find()
            .select_only()
            .column(edge_stats_hour::Column::SiteId)
            .column(edge_stats_hour::Column::Hour)
            .column(edge_stats_hour::Column::BytesOut)
            .column(edge_stats_hour::Column::Requests)
            .filter(edge_stats_hour::Column::Hour.gte(first))
            .filter(edge_stats_hour::Column::Hour.lt(end))
            .into_tuple()
            .all(&*write)
            .await?;
        // (day, site) -> (bytes out, requests)
        let mut sums: BTreeMap<(i64, Uuid), (i64, i64)> = BTreeMap::new();
        for (site_id, hour, bytes_out, requests) in hours {
            let sum = sums.entry((day_of(hour), site_id)).or_default();
            sum.0 = sum.0.saturating_add(bytes_out);
            sum.1 = sum.1.saturating_add(requests);
        }

        let existing: HashMap<(i64, Uuid), usage_day::Model> = usage_day::Entity::find()
            .filter(usage_day::Column::Day.gte(first))
            .filter(usage_day::Column::Day.lt(end))
            .all(&*write)
            .await?
            .into_iter()
            .map(|row| ((row.day, row.site_id), row))
            .collect();
        let missing: BTreeSet<Uuid> = sums
            .keys()
            .filter(|key| {
                existing
                    .get(key)
                    .is_none_or(|row| row.owner.is_empty() || row.site_name.is_empty())
            })
            .map(|(_, site_id)| *site_id)
            .collect();
        let found = site_owners(&*write, &missing).await?;

        let mut ownerless = BTreeSet::new();
        let models: Vec<_> = sums
            .into_iter()
            .map(|((day, site_id), (bytes_out, requests))| {
                let row = existing.get(&(day, site_id));
                let site = found.get(&site_id);
                let kept = |value: Option<&String>| value.filter(|v| !v.is_empty()).cloned();
                let owner = kept(row.map(|r| &r.owner))
                    .or_else(|| site.map(|(owner, _)| owner.clone()))
                    .unwrap_or_default();
                if owner.is_empty() {
                    ownerless.insert(site_id);
                }
                let site_name = kept(row.map(|r| &r.site_name))
                    .or_else(|| site.and_then(|(_, name)| name.clone()))
                    .unwrap_or_default();
                usage_day::ActiveModel {
                    day: Set(day),
                    site_id: Set(site_id),
                    owner: Set(owner),
                    site_name: Set(site_name),
                    bytes_out: Set(bytes_out),
                    requests: Set(requests),
                    computed_at: Set(now),
                }
            })
            .collect();
        for site_id in ownerless {
            warn!(%site_id, "usage: traffic of a site with no owner on record, owner left empty");
        }

        // Replaces the days: rows of sites without hour rows any more go too.
        usage_day::Entity::delete_many()
            .filter(usage_day::Column::Day.gte(first))
            .filter(usage_day::Column::Day.lt(end))
            .exec(&*write)
            .await?;
        for chunk in models.chunks(CHUNK) {
            usage_day::Entity::insert_many(chunk.to_vec())
                .exec_without_returning(&*write)
                .await?;
        }
        final_day_events(&mut write, now).await?;
        write.commit().await?;
        Ok(models.len())
    }

    /// Delivered bytes per day and owner from `from` to `to` (day starts,
    /// both included), from the day rows. A day is final once
    /// [`FINAL_AFTER`] passed after its end.
    pub async fn usage(&self, from: i64, to: i64, now: i64) -> Result<UsageDays, StoreError> {
        let rows = usage_day::Entity::find()
            .filter(usage_day::Column::Day.gte(from))
            .filter(usage_day::Column::Day.lte(to))
            .all(self.db())
            .await?;
        Ok(usage_answer(rows, now))
    }
}

/// The owner and name (`None`: deleted) of each of `ids`: from `sites`, else
/// the owner of the site's latest change.
async fn site_owners(
    db: &impl ConnectionTrait,
    ids: &BTreeSet<Uuid>,
) -> Result<HashMap<Uuid, (String, Option<String>)>, StoreError> {
    let mut found = HashMap::new();
    let ids: Vec<Uuid> = ids.iter().copied().collect();
    for chunk in ids.chunks(CHUNK) {
        let sites = site::Entity::find()
            .filter(site::Column::Id.is_in(chunk.iter().copied()))
            .all(db)
            .await?;
        for s in sites {
            found.insert(s.id, (s.owner, Some(s.name)));
        }
    }
    let gone: Vec<Uuid> = ids
        .into_iter()
        .filter(|id| !found.contains_key(id))
        .collect();
    for chunk in gone.chunks(CHUNK) {
        let changes = change::Entity::find()
            .filter(change::Column::Kind.eq(kind::SITE))
            .filter(change::Column::EntityId.is_in(chunk.iter().copied()))
            .order_by_desc(change::Column::Version)
            .all(db)
            .await?;
        for c in changes {
            found.entry(c.entity_id).or_insert((c.owner, None));
        }
    }
    Ok(found)
}

/// Writes `usage.day_final` for each day that became final since the
/// newest one noted in meta `usage_final_through` (one per owner with
/// usage that day, its totals as [`Store::usage`] lists them), and notes
/// the newest final day. Without a note only the newest final day gets
/// events; after a long stop at most [`KEPT_DAYS`] days. In the rollup's
/// write: the days are summed and noted once, also with several API nodes.
async fn final_day_events(write: &mut Write<'_>, now: i64) -> Result<usize, StoreError> {
    let newest = day_of(now - FINAL_AFTER) - DAY;
    let through: Option<i64> = meta::Entity::find_by_id(USAGE_FINAL_THROUGH.to_owned())
        .one(&**write)
        .await?
        .and_then(|m| m.value.parse().ok());
    let first = through
        .map_or(newest, |t| t + DAY)
        .max(newest - (i64::from(KEPT_DAYS) - 1) * DAY);
    if first > newest {
        return Ok(0);
    }
    let rows = usage_day::Entity::find()
        .filter(usage_day::Column::Day.gte(first))
        .filter(usage_day::Column::Day.lte(newest))
        .all(&**write)
        .await?;
    let mut written = 0;
    for day in usage_answer(rows, now).days {
        if day.owner.is_empty() {
            continue;
        }
        let owner = day.owner.clone();
        let data = serde_json::to_value(&day).expect("plain fields");
        write
            .event(Some(&owner), USAGE_DAY_FINAL, None, data)
            .await?;
        written += 1;
    }
    set_meta(&**write, USAGE_FINAL_THROUGH, newest.to_string()).await?;
    Ok(written)
}

/// Drops day rows older than [`USAGE_RETENTION`]; how many.
pub(super) async fn prune_usage(db: &impl ConnectionTrait, now: i64) -> Result<u64, StoreError> {
    Ok(usage_day::Entity::delete_many()
        .filter(usage_day::Column::Day.lt(now - USAGE_RETENTION))
        .exec(db)
        .await?
        .rows_affected)
}

/// Day rows per (day, owner), by day, then owner; sites busiest first.
fn usage_answer(rows: Vec<usage_day::Model>, now: i64) -> UsageDays {
    let mut days: BTreeMap<(i64, String), Vec<UsageSite>> = BTreeMap::new();
    for row in rows {
        days.entry((row.day, row.owner))
            .or_default()
            .push(UsageSite {
                site_id: row.site_id,
                site: row.site_name,
                bytes_out: to_u64(row.bytes_out),
                requests: to_u64(row.requests),
            });
    }
    let days = days
        .into_iter()
        .map(|((day, owner), mut sites)| {
            sites.sort_by(|a, b| {
                b.bytes_out
                    .cmp(&a.bytes_out)
                    .then_with(|| a.site_id.cmp(&b.site_id))
            });
            UsageDay {
                day: format_day(day),
                owner,
                bytes_out: sites.iter().map(|s| s.bytes_out).sum(),
                requests: sites.iter().map(|s| s.requests).sum(),
                is_final: now >= day + DAY + FINAL_AFTER,
                sites,
            }
        })
        .collect();
    UsageDays { days }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        store::{Key, now, testing},
        sync::{SiteCounts, SiteMinute, StatsReport, TunnelMinute},
    };

    fn site_minute(site_id: Uuid, hostname: &str, requests: u64, bytes_out: u64) -> SiteMinute {
        SiteMinute {
            site_id,
            hostname: hostname.into(),
            counts: SiteCounts {
                requests,
                s2xx: requests,
                bytes_out,
                bytes_in: bytes_out * 3,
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

    async fn add_site(
        store: &Store,
        owner: &str,
        name: &str,
        hostname: &str,
        origin: &str,
    ) -> Uuid {
        store
            .create_site(owner, testing::site_spec(name, &[hostname], origin))
            .await
            .unwrap()
            .id
    }

    /// Every day row, by day and site.
    async fn rows(store: &Store) -> Vec<usage_day::Model> {
        usage_day::Entity::find()
            .order_by_asc(usage_day::Column::Day)
            .order_by_asc(usage_day::Column::SiteId)
            .all(store.db())
            .await
            .unwrap()
    }

    async fn row(store: &Store, day: i64, site_id: Uuid) -> Option<usage_day::Model> {
        usage_day::Entity::find_by_id((day, site_id))
            .one(store.db())
            .await
            .unwrap()
    }

    /// Without `computed_at`.
    fn numbers(rows: &[usage_day::Model]) -> Vec<(i64, Uuid, String, String, i64, i64)> {
        rows.iter()
            .map(|r| {
                (
                    r.day,
                    r.site_id,
                    r.owner.clone(),
                    r.site_name.clone(),
                    r.bytes_out,
                    r.requests,
                )
            })
            .collect()
    }

    async fn add_hour(store: &Store, site_id: Uuid, hour: i64, pop: &str, bytes_out: i64) {
        edge_stats_hour::Entity::insert(edge_stats_hour::ActiveModel {
            site_id: Set(site_id),
            hour: Set(hour),
            hostname: Set("web.example.com".into()),
            pop: Set(pop.into()),
            requests: Set(1),
            other: Set(0),
            s2xx: Set(1),
            s3xx: Set(0),
            s4xx: Set(0),
            s5xx: Set(0),
            edge_errors: Set(0),
            hit: Set(0),
            stale: Set(0),
            revalidated: Set(0),
            miss: Set(0),
            uncacheable: Set(0),
            bypass: Set(0),
            bytes_out: Set(bytes_out),
            bytes_in: Set(0),
            origin_time: Set(String::new()),
        })
        .exec_without_returning(store.db())
        .await
        .unwrap();
    }

    #[test]
    fn days_and_ranges() {
        assert_eq!(parse_day("1970-01-01"), Some(0));
        assert_eq!(parse_day("2026-11-21"), Some(1_795_219_200));
        assert_eq!(format_day(1_795_219_200), "2026-11-21");
        assert_eq!(parse_day("2028-02-29"), Some(1_835_395_200));
        assert_eq!(format_day(day_of(1_795_219_200 + DAY - 1)), "2026-11-21");
        for bad in [
            "",
            "2026-11-1",
            "2026-11-001",
            "2026/11/21",
            "2026-13-01",
            "2026-00-10",
            "2026-02-29",
            "2026-02-30",
            "2026-11-32",
            "+026-11-21",
            "2026-1a-01",
            "２026-11-2",
        ] {
            assert_eq!(parse_day(bad), None, "{bad:?}");
        }

        assert_eq!(
            usage_range("from=2026-11-20&to=2026-11-21&x=1").unwrap(),
            (1_795_132_800, 1_795_219_200)
        );
        assert_eq!(
            usage_range("from=2026-11-21&to=2026-11-21").unwrap(),
            (1_795_219_200, 1_795_219_200)
        );
        // 400 days, both ends included.
        let (from, to) = usage_range("from=2025-10-18&to=2026-11-21").unwrap();
        assert_eq!((to - from) / DAY + 1, MAX_USAGE_DAYS);
        for bad in [
            "",
            "from=2026-11-21",
            "to=2026-11-21",
            "from=2026-11-21&to=",
            "from=yesterday&to=2026-11-21",
            "from=2026-11-22&to=2026-11-21",
            // 401 days.
            "from=2025-10-17&to=2026-11-21",
        ] {
            let err = usage_range(bad).unwrap_err();
            assert!(matches!(err, StoreError::Invalid(_)), "{bad:?}: {err}");
        }
    }

    #[test]
    fn answers_per_day_and_owner() {
        let day = 1_795_219_200;
        let row = |day, site: u128, owner: &str, bytes_out| usage_day::Model {
            day,
            site_id: Uuid::from_u128(site),
            owner: owner.into(),
            site_name: format!("s{site}"),
            bytes_out,
            requests: 2,
            computed_at: 0,
        };
        let rows = vec![
            row(day, 1, "b", 10),
            row(day, 2, "a", 5),
            row(day, 3, "a", 50),
            row(day, 4, "a", 5),
            row(day - DAY, 5, "b", 7),
            row(day, 6, "", 1),
        ];
        let answer = usage_answer(rows.clone(), day + DAY + FINAL_AFTER - 1);
        let keys: Vec<_> = answer
            .days
            .iter()
            .map(|d| (d.day.as_str(), d.owner.as_str(), d.is_final))
            .collect();
        assert_eq!(
            keys,
            [
                ("2026-11-20", "b", true),
                ("2026-11-21", "", false),
                ("2026-11-21", "a", false),
                ("2026-11-21", "b", false),
            ]
        );
        let a = &answer.days[2];
        assert_eq!((a.bytes_out, a.requests), (60, 6));
        let sites: Vec<_> = a
            .sites
            .iter()
            .map(|s| (s.site.as_str(), s.bytes_out))
            .collect();
        // Busiest first, then by ID.
        assert_eq!(sites, [("s3", 50), ("s2", 5), ("s4", 5)]);
        let answer = usage_answer(rows, day + DAY + FINAL_AFTER);
        assert!(answer.days.iter().all(|d| d.is_final));
    }

    /// Minutes on both sides of the last midnight, late minutes, a re-run,
    /// and tunnel bytes that never count.
    #[tokio::test]
    async fn days_follow_the_hours() {
        for test in testing::all().await {
            let store = &test.store;
            let (tunnel, _) = store.create_tunnel("acme", "app").await.unwrap();
            let web = add_site(
                store,
                "acme",
                "web",
                "web.example.com",
                "http://10.0.0.1:80",
            )
            .await;
            let other_tunnel = store.create_tunnel("other", "app").await.unwrap().0;
            let api = add_site(store, "other", "api", "api.example.com", "tunnel:app").await;
            let now = now();
            let today = day_of(now);
            let yesterday = today - DAY;

            let mut late = report(
                "pop-c",
                today - 60,
                vec![
                    site_minute(web, "web.example.com", 3, 300),
                    site_minute(web, "*.example.com", 1, 10),
                ],
            );
            late.tunnels = vec![TunnelMinute {
                tunnel_id: tunnel.id,
                requests: 100,
                bytes_out: 1_000_000,
                bytes_in: 2_000_000,
                ..TunnelMinute::default()
            }];
            store.record_stats(&late).await.unwrap();
            let mut first = report(
                "pop-c",
                today,
                vec![
                    site_minute(web, "web.example.com", 2, 200),
                    site_minute(api, "api.example.com", 5, 5000),
                ],
            );
            first.tunnels = vec![TunnelMinute {
                tunnel_id: other_tunnel.id,
                requests: 5,
                bytes_out: 6_000_000,
                bytes_in: 7_000_000,
                ..TunnelMinute::default()
            }];
            store.record_stats(&first).await.unwrap();
            store
                .record_stats(&report(
                    "pop-b",
                    today,
                    vec![site_minute(web, "web.example.com", 4, 40)],
                ))
                .await
                .unwrap();

            assert_eq!(store.rollup_usage(now).await.unwrap(), 3);
            let got = rows(store).await;
            let (y, t) = (
                row(store, yesterday, web).await.unwrap(),
                row(store, today, web).await.unwrap(),
            );
            assert_eq!((y.bytes_out, y.requests), (310, 4));
            assert_eq!((t.bytes_out, t.requests), (240, 6));
            assert_eq!((y.owner.as_str(), y.site_name.as_str()), ("acme", "web"));
            assert_eq!(y.computed_at, now);
            let a = row(store, today, api).await.unwrap();
            assert_eq!(
                (a.owner.as_str(), a.bytes_out, a.requests),
                ("other", 5000, 5)
            );
            assert_eq!(got.len(), 3);

            // Again: the same rows.
            store.rollup_usage(now).await.unwrap();
            assert_eq!(rows(store).await, got);

            // A minute sent again (replaced) and one more in the same hour.
            store
                .record_stats(&report(
                    "pop-c",
                    today - 60,
                    vec![site_minute(web, "web.example.com", 1, 100)],
                ))
                .await
                .unwrap();
            store
                .record_stats(&report(
                    "pop-c",
                    today - 120,
                    vec![site_minute(web, "web.example.com", 2, 20)],
                ))
                .await
                .unwrap();
            store.rollup_usage(now + 60).await.unwrap();
            // web.example.com 100 + 20; the wildcard entry's row stays.
            let y = row(store, yesterday, web).await.unwrap();
            assert_eq!((y.bytes_out, y.requests), (130, 4));
            assert_eq!(y.computed_at, now + 60);
            let after = rows(store).await;
            store.rollup_usage(now + 120).await.unwrap();
            assert_eq!(numbers(&rows(store).await), numbers(&after));

            let answer = store.usage(yesterday, today, now).await.unwrap();
            let days: Vec<_> = answer
                .days
                .iter()
                .map(|d| (d.day.clone(), d.owner.as_str(), d.bytes_out))
                .collect();
            assert_eq!(
                days,
                [
                    (format_day(yesterday), "acme", 130),
                    (format_day(today), "acme", 240),
                    (format_day(today), "other", 5000),
                ]
            );
            assert!(!answer.days[1].is_final);
        }
    }

    #[tokio::test]
    async fn owners_stay_with_their_days() {
        for test in testing::all().await {
            let store = &test.store;
            let now = now();
            let today = day_of(now);
            let yesterday = today - DAY;
            let gone = add_site(
                store,
                "acme",
                "gone",
                "gone.example.com",
                "http://10.0.0.1:80",
            )
            .await;
            let never = add_site(
                store,
                "acme",
                "never",
                "never.example.com",
                "http://10.0.0.1:80",
            )
            .await;
            store.create_tunnel("acme", "home").await.unwrap();
            let moved = add_site(store, "acme", "moved", "moved.example.com", "tunnel:home").await;
            let nobody = Uuid::new_v4();
            store
                .record_stats(&report(
                    "pop-c",
                    today,
                    vec![
                        site_minute(gone, "gone.example.com", 1, 10),
                        site_minute(moved, "moved.example.com", 1, 20),
                        site_minute(nobody, "nobody.example.com", 1, 30),
                    ],
                ))
                .await
                .unwrap();
            store.rollup_usage(now).await.unwrap();

            // Deleted after its day was summed: owner and name stay.
            store.delete_site("acme", &Key::Id(gone)).await.unwrap();
            // Deleted before: the owner from its changes, no name.
            store
                .record_stats(&report(
                    "pop-c",
                    today + 60,
                    vec![site_minute(never, "never.example.com", 1, 40)],
                ))
                .await
                .unwrap();
            store.delete_site("acme", &Key::Id(never)).await.unwrap();
            // Moved after the day was summed: the day stays with acme; a day
            // summed after the move goes to the new owner.
            store
                .move_tunnel(
                    "acme",
                    &Key::Name("home".into()),
                    "other",
                    &crate::store::PagesLimits::default(),
                )
                .await
                .unwrap();
            store
                .record_stats(&report(
                    "pop-c",
                    yesterday + 3600,
                    vec![site_minute(moved, "moved.example.com", 1, 50)],
                ))
                .await
                .unwrap();
            store.rollup_usage(now + 60).await.unwrap();

            let owner = |row: Option<usage_day::Model>| {
                let row = row.unwrap();
                (row.owner, row.site_name, row.bytes_out)
            };
            assert_eq!(
                owner(row(store, today, gone).await),
                ("acme".into(), "gone".into(), 10)
            );
            assert_eq!(
                owner(row(store, today, never).await),
                ("acme".into(), String::new(), 40)
            );
            assert_eq!(
                owner(row(store, today, moved).await),
                ("acme".into(), "moved".into(), 20)
            );
            assert_eq!(
                owner(row(store, yesterday, moved).await),
                ("other".into(), "moved".into(), 50)
            );
            // No site and no change on record: no owner (warned).
            assert_eq!(
                owner(row(store, today, nobody).await),
                (String::new(), String::new(), 30)
            );
            let answer = store.usage(today, today, now).await.unwrap();
            assert_eq!(answer.days[0].owner, "");
            assert_eq!(answer.days[1].owner, "acme");
            assert_eq!(answer.days[1].bytes_out, 70);
        }
    }

    #[tokio::test]
    async fn backfill_sums_the_days_the_hours_hold() {
        for test in testing::all().await {
            let store = &test.store;
            // Noon, so that pruning cuts into the oldest day.
            let today = day_of(now());
            let now = today + 12 * 3600;
            store.create_tunnel("acme", "home").await.unwrap();
            let site = add_site(store, "acme", "web", "web.example.com", "tunnel:home").await;

            // Nothing summed yet: the backfill is the usual rollup.
            assert_eq!(store.backfill_usage(now).await.unwrap(), 0);

            let cut = day_of(now - HOUR_RETENTION);
            add_hour(store, site, cut + 13 * 3600, "pop-c", 1).await;
            add_hour(store, site, cut + DAY, "pop-c", 2).await;
            add_hour(store, site, today - 10 * DAY, "pop-c", 3).await;
            add_hour(store, site, today - 10 * DAY + 3600, "pop-b", 4).await;
            add_hour(store, site, today - 5 * DAY + 23 * 3600, "pop-c", 5).await;
            add_hour(store, site, today - DAY, "pop-c", 6).await;

            assert_eq!(store.rollup_usage(now).await.unwrap(), 1);
            assert_eq!(store.backfill_usage(now).await.unwrap(), 4);
            let days: Vec<_> = rows(store)
                .await
                .iter()
                .map(|r| ((today - r.day) / DAY, r.bytes_out, r.owner.clone()))
                .collect();
            let acme = || "acme".to_owned();
            // Not the day pruning cut into.
            assert_eq!(
                days,
                [
                    ((today - cut) / DAY - 1, 2, acme()),
                    (10, 7, acme()),
                    (5, 5, acme()),
                    (1, 6, acme()),
                ]
            );

            // Days before the last 3 stay as they are on the usual rollup.
            edge_stats_hour::Entity::update_many()
                .col_expr(edge_stats_hour::Column::BytesOut, 30.into())
                .filter(edge_stats_hour::Column::Hour.eq(today - 10 * DAY))
                .exec(store.db())
                .await
                .unwrap();
            store.rollup_usage(now).await.unwrap();
            assert_eq!(
                row(store, today - 10 * DAY, site).await.unwrap().bytes_out,
                7
            );
            // The backfill sums them again, keeping the owners.
            store
                .move_tunnel(
                    "acme",
                    &Key::Name("home".into()),
                    "other",
                    &crate::store::PagesLimits::default(),
                )
                .await
                .unwrap();
            store.backfill_usage(now).await.unwrap();
            let old = row(store, today - 10 * DAY, site).await.unwrap();
            assert_eq!((old.owner.as_str(), old.bytes_out), ("acme", 34));

            // Hour rows gone (a site's stats deleted): so is its day row.
            edge_stats_hour::Entity::delete_many()
                .filter(edge_stats_hour::Column::Hour.eq(today - DAY))
                .exec(store.db())
                .await
                .unwrap();
            assert_eq!(store.rollup_usage(now).await.unwrap(), 0);
            assert_eq!(row(store, today - DAY, site).await, None);
            assert_eq!(rows(store).await.len(), 3);
        }
    }

    #[tokio::test]
    async fn day_rows_are_pruned_after_400_days() {
        for test in testing::all().await {
            let store = &test.store;
            let now = day_of(now()) + 12 * 3600;
            let oldest = day_of(now - USAGE_RETENTION);
            for day in [oldest, oldest + DAY] {
                usage_day::Entity::insert(usage_day::ActiveModel {
                    day: Set(day),
                    site_id: Set(Uuid::from_u128(1)),
                    owner: Set("acme".into()),
                    site_name: Set("web".into()),
                    bytes_out: Set(1),
                    requests: Set(1),
                    computed_at: Set(day),
                })
                .exec_without_returning(store.db())
                .await
                .unwrap();
            }
            assert_eq!(store.prune_stats(now).await.unwrap(), 1);
            let left: Vec<i64> = rows(store).await.iter().map(|r| r.day).collect();
            assert_eq!(left, [oldest + DAY]);
        }
    }
}
