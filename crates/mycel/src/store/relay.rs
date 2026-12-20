//! What went over the relay between the edges, as the edges report it with
//! their minutes of stats (`StatsReport::relay`, kept as long as the other
//! stats), and the state of each edge's relay peers from its latest report
//! (`StatsReport::relay_peers`). Visitors' requests are counted once, in the
//! site and tunnel stats of the edge they reached.

use std::collections::{BTreeMap, HashSet};

use mycel_api::types::StatsQuery;
use sea_orm::{
    ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, Set,
    sea_query::{Alias, Expr, ExprTrait, OnConflict},
};
use serde::{Deserialize, Serialize};

use super::{
    Store, StoreError,
    entity::{relay_peer, relay_stats_hour, relay_stats_minute},
    stats::{StatsRange, to_i64, to_u64},
};
use crate::sync::{RelayMinute, StatsReport};

/// `GET /v1/relay/stats`: per pair of edges what went over the relay in
/// `[from, to)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayStats {
    pub from: i64,
    pub to: i64,
    pub step: i64,
    /// Sorted by `pop`, then `peer`.
    pub pairs: Vec<RelayPair>,
}

/// What `pop` counted with `peer`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayPair {
    /// The reporting edge.
    pub pop: String,
    /// The peer edge.
    pub peer: String,
    /// Sums over the whole range.
    pub totals: RelayCounts,
    /// Steps with counts only, ascending `t`.
    pub series: Vec<RelayPoint>,
    /// The peer's state from `pop`'s latest report, however old.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<RelayPeerInfo>,
}

/// Counts of one edge with one peer, both roles. `sent`: relayed requests
/// the peer took; `refused`: the peer had no session or was busy;
/// `failed`: the peer did not answer; `served`: requests from the peer
/// this edge answered as the holder; bytes are request and response
/// bodies.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayCounts {
    pub sent: u64,
    pub refused: u64,
    pub failed: u64,
    pub served: u64,
    pub bytes_to: u64,
    pub bytes_from: u64,
}

impl RelayCounts {
    fn add(&mut self, other: &RelayCounts) {
        self.sent += other.sent;
        self.refused += other.refused;
        self.failed += other.failed;
        self.served += other.served;
        self.bytes_to += other.bytes_to;
        self.bytes_from += other.bytes_from;
    }
}

/// One step of a pair's series.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayPoint {
    pub t: i64,
    #[serde(flatten)]
    pub counts: RelayCounts,
}

/// A relay peer's state as an edge last reported it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayPeerInfo {
    /// The edge had a relay connection to it.
    pub connected: bool,
    /// A relayed request failed on it lately, so the edge tried it last for a
    /// while (longer after each failure in a row).
    pub backed_off: bool,
    /// Tunnels it held agent sessions of.
    pub holders: u64,
    /// The minute of the report this state comes from, Unix seconds.
    pub as_of: i64,
}

/// The counts of a stored row, either table.
macro_rules! relay_counts {
    ($row:expr) => {{
        let row = &$row;
        RelayCounts {
            sent: to_u64(row.sent),
            refused: to_u64(row.refused),
            failed: to_u64(row.failed),
            served: to_u64(row.served),
            bytes_to: to_u64(row.bytes_to),
            bytes_from: to_u64(row.bytes_from),
        }
    }};
}

macro_rules! relay_model {
    ($entity:ident, $time:ident, $at:expr, $pop:expr, $peer:expr, $c:expr) => {{
        let c: &RelayCounts = $c;
        $entity::ActiveModel {
            pop: Set($pop),
            peer: Set($peer),
            $time: Set($at),
            sent: Set(to_i64(c.sent)),
            refused: Set(to_i64(c.refused)),
            failed: Set(to_i64(c.failed)),
            served: Set(to_i64(c.served)),
            bytes_to: Set(to_i64(c.bytes_to)),
            bytes_from: Set(to_i64(c.bytes_from)),
        }
    }};
}

macro_rules! relay_values {
    ($entity:ident) => {
        [
            $entity::Column::Sent,
            $entity::Column::Refused,
            $entity::Column::Failed,
            $entity::Column::Served,
            $entity::Column::BytesTo,
            $entity::Column::BytesFrom,
        ]
    };
}

impl From<&RelayMinute> for RelayCounts {
    fn from(m: &RelayMinute) -> Self {
        Self {
            sent: m.sent,
            refused: m.refused,
            failed: m.failed,
            served: m.served,
            bytes_to: m.bytes_to,
            bytes_from: m.bytes_from,
        }
    }
}

/// Refuses a report with an empty relay peer name or one longer than a PoP
/// name may be (64 bytes).
pub(super) fn check_peers(report: &StatsReport) -> Result<(), StoreError> {
    let names = report
        .relay
        .iter()
        .map(|r| &r.peer)
        .chain(report.relay_peers.iter().map(|p| &p.peer));
    for name in names {
        if name.is_empty() || name.len() > 64 {
            return Err(StoreError::Invalid(format!("bad relay peer {name:?}")));
        }
    }
    Ok(())
}

/// Stores the report's relay rows (replacing those of its PoP, peer and
/// minute), computes their hours again and takes its peers' states unless
/// a newer report already set them.
pub(super) async fn record_relay(
    db: &impl ConnectionTrait,
    report: &StatsReport,
    hour: i64,
) -> Result<(), StoreError> {
    let pop = &report.pop;
    let mut seen = HashSet::new();
    let minutes: Vec<_> = report
        .relay
        .iter()
        // One row per peer: the first one wins.
        .filter(|r| seen.insert(r.peer.as_str()))
        .map(|r| {
            relay_model!(
                relay_stats_minute,
                minute,
                report.minute,
                pop.clone(),
                r.peer.clone(),
                &RelayCounts::from(r)
            )
        })
        .collect();
    if !minutes.is_empty() {
        relay_stats_minute::Entity::insert_many(minutes)
            .on_conflict(
                OnConflict::columns([
                    relay_stats_minute::Column::Pop,
                    relay_stats_minute::Column::Peer,
                    relay_stats_minute::Column::Minute,
                ])
                .update_columns(relay_values!(relay_stats_minute))
                .to_owned(),
            )
            .exec_without_returning(db)
            .await?;
        recompute_hour(db, pop, hour, seen).await?;
    }

    if report.relay_peers.is_empty() {
        return Ok(());
    }
    let mut seen = HashSet::new();
    let states: Vec<_> = report
        .relay_peers
        .iter()
        .filter(|p| seen.insert(p.peer.as_str()))
        .map(|p| relay_peer::ActiveModel {
            pop: Set(pop.clone()),
            peer: Set(p.peer.clone()),
            connected: Set(p.connected),
            backed_off: Set(p.backed_off),
            holders: Set(to_i64(p.holders)),
            as_of: Set(report.minute),
        })
        .collect();
    if !states.is_empty() {
        relay_peer::Entity::insert_many(states)
            .on_conflict(
                OnConflict::columns([relay_peer::Column::Pop, relay_peer::Column::Peer])
                    .update_columns([
                        relay_peer::Column::Connected,
                        relay_peer::Column::BackedOff,
                        relay_peer::Column::Holders,
                        relay_peer::Column::AsOf,
                    ])
                    // A report older than the stored state changes nothing
                    // (checked in the same statement).
                    .action_and_where(
                        Expr::col((relay_peer::Entity, relay_peer::Column::AsOf)).lte(Expr::col((
                            Alias::new("excluded"),
                            relay_peer::Column::AsOf,
                        ))),
                    )
                    .to_owned(),
            )
            .exec_without_returning(db)
            .await?;
    }
    Ok(())
}

/// The hour rows of `pop` and `hour` for `peers`, from their minute rows.
async fn recompute_hour(
    db: &impl ConnectionTrait,
    pop: &str,
    hour: i64,
    peers: HashSet<&str>,
) -> Result<(), StoreError> {
    use relay_stats_minute::{Column, Entity};
    let rows = Entity::find()
        .filter(Column::Pop.eq(pop))
        .filter(Column::Minute.gte(hour))
        .filter(Column::Minute.lt(hour + 3600))
        .filter(Column::Peer.is_in(peers))
        .all(db)
        .await?;
    let mut sums: BTreeMap<String, RelayCounts> = BTreeMap::new();
    for row in rows {
        sums.entry(row.peer.clone())
            .or_default()
            .add(&relay_counts!(row));
    }
    let models: Vec<_> = sums
        .into_iter()
        .map(|(peer, counts)| {
            relay_model!(relay_stats_hour, hour, hour, pop.to_owned(), peer, &counts)
        })
        .collect();
    if models.is_empty() {
        return Ok(());
    }
    relay_stats_hour::Entity::insert_many(models)
        .on_conflict(
            OnConflict::columns([
                relay_stats_hour::Column::Pop,
                relay_stats_hour::Column::Peer,
                relay_stats_hour::Column::Hour,
            ])
            .update_columns(relay_values!(relay_stats_hour))
            .to_owned(),
        )
        .exec_without_returning(db)
        .await?;
    Ok(())
}

/// Drops minute rows before `minutes`, hour rows before `hours` and peer
/// states not reported since `minutes`; returns how many.
pub(super) async fn prune_relay(
    db: &impl ConnectionTrait,
    minutes: i64,
    hours: i64,
) -> Result<u64, StoreError> {
    let mut pruned = relay_stats_minute::Entity::delete_many()
        .filter(relay_stats_minute::Column::Minute.lt(minutes))
        .exec(db)
        .await?
        .rows_affected;
    pruned += relay_stats_hour::Entity::delete_many()
        .filter(relay_stats_hour::Column::Hour.lt(hours))
        .exec(db)
        .await?
        .rows_affected;
    pruned += relay_peer::Entity::delete_many()
        .filter(relay_peer::Column::AsOf.lt(minutes))
        .exec(db)
        .await?
        .rows_affected;
    Ok(pruned)
}

impl Store {
    /// What went over the relay in the query's range (its `sites` and
    /// `hostnames` do not apply), with each edge's peers as last reported.
    pub async fn relay_stats(
        &self,
        query: &StatsQuery,
        now: i64,
    ) -> Result<RelayStats, StoreError> {
        let range = StatsRange::of(query, now)?;
        let db = self.db();
        macro_rules! rows {
            ($entity:ident, $time:ident, $column:ident) => {{
                use $entity::{Column, Entity};
                Entity::find()
                    .filter(Column::$column.gte(range.from))
                    .filter(Column::$column.lt(range.to))
                    .all(db)
                    .await?
                    .into_iter()
                    .map(|r| {
                        let counts = relay_counts!(r);
                        ((r.pop, r.peer), r.$time, counts)
                    })
                    .collect()
            }};
        }
        let rows: Vec<((String, String), i64, RelayCounts)> = match range.hourly() {
            true => rows!(relay_stats_hour, hour, Hour),
            false => rows!(relay_stats_minute, minute, Minute),
        };
        // pair -> step -> counts
        let mut pairs: BTreeMap<(String, String), BTreeMap<i64, RelayCounts>> = BTreeMap::new();
        for (pair, time, counts) in rows {
            pairs
                .entry(pair)
                .or_default()
                .entry(range.step_of(time))
                .or_default()
                .add(&counts);
        }
        let mut states: BTreeMap<(String, String), RelayPeerInfo> = relay_peer::Entity::find()
            .all(db)
            .await?
            .into_iter()
            .map(|p| {
                (
                    (p.pop, p.peer),
                    RelayPeerInfo {
                        connected: p.connected,
                        backed_off: p.backed_off,
                        holders: to_u64(p.holders),
                        as_of: p.as_of,
                    },
                )
            })
            .collect();
        for pair in states.keys() {
            if !pairs.contains_key(pair) {
                pairs.insert(pair.clone(), BTreeMap::new());
            }
        }
        let pairs = pairs
            .into_iter()
            .map(|((pop, peer), steps)| {
                let mut totals = RelayCounts::default();
                let series = steps
                    .into_iter()
                    .filter(|(_, counts)| *counts != RelayCounts::default())
                    .map(|(t, counts)| {
                        totals.add(&counts);
                        RelayPoint { t, counts }
                    })
                    .collect();
                let state = states.remove(&(pop.clone(), peer.clone()));
                RelayPair {
                    pop,
                    peer,
                    totals,
                    series,
                    state,
                }
            })
            .collect();
        Ok(RelayStats {
            from: range.from,
            to: range.to,
            step: range.step,
            pairs,
        })
    }
}

#[cfg(test)]
mod tests {
    use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};
    use uuid::Uuid;

    use super::*;
    use crate::{
        store::{MINUTE_RETENTION, entity::tunnel_stats_minute, now, testing},
        sync::{RelayPeerState, TunnelMinute},
    };

    fn query(from: i64, to: i64, step: i64) -> StatsQuery {
        StatsQuery {
            from: Some(from),
            to: Some(to),
            step: Some(step),
            ..StatsQuery::default()
        }
    }

    fn counts(peer: &str, sent: u64, served: u64) -> RelayMinute {
        RelayMinute {
            peer: peer.into(),
            sent,
            served,
            bytes_to: sent * 10,
            ..RelayMinute::default()
        }
    }

    fn state(peer: &str, connected: bool, holders: u64) -> RelayPeerState {
        RelayPeerState {
            peer: peer.into(),
            connected,
            backed_off: false,
            holders,
        }
    }

    fn report(pop: &str, minute: i64, relay: Vec<RelayMinute>) -> StatsReport {
        StatsReport {
            pop: pop.into(),
            minute,
            relay,
            ..StatsReport::default()
        }
    }

    #[tokio::test]
    async fn relay_counts_add_up_per_pair() {
        for test in testing::all().await {
            let store = &test.store;
            let hour = (now() - 7200).div_euclid(3600) * 3600;
            store
                .record_stats(&report("pop-a", hour, vec![counts("pop-b", 2, 1)]))
                .await
                .unwrap();
            // A resend replaces the minute; the first row of a peer wins.
            let resend = report(
                "pop-a",
                hour,
                vec![counts("pop-b", 3, 1), counts("pop-b", 100, 100)],
            );
            store.record_stats(&resend).await.unwrap();
            store
                .record_stats(&report("pop-a", hour + 60, vec![counts("pop-b", 1, 0)]))
                .await
                .unwrap();
            store
                .record_stats(&report("pop-b", hour + 60, vec![counts("pop-a", 0, 4)]))
                .await
                .unwrap();

            let want = |sent, served| RelayCounts {
                sent,
                served,
                bytes_to: sent * 10,
                ..RelayCounts::default()
            };
            for step in [60, 3600] {
                let stats = store
                    .relay_stats(&query(hour, hour + 3600, step), now())
                    .await
                    .unwrap();
                let pairs: Vec<_> = stats
                    .pairs
                    .iter()
                    .map(|p| (p.pop.as_str(), p.peer.as_str(), p.totals.clone()))
                    .collect();
                assert_eq!(
                    pairs,
                    [
                        ("pop-a", "pop-b", want(4, 1)),
                        ("pop-b", "pop-a", want(0, 4))
                    ],
                    "step {step}"
                );
                let points = stats.pairs[0].series.len();
                assert_eq!(points, if step == 60 { 2 } else { 1 }, "step {step}");
                assert!(stats.pairs.iter().all(|p| p.state.is_none()));
            }
        }
    }

    #[tokio::test]
    async fn peer_states_keep_the_newest() {
        for test in testing::all().await {
            let store = &test.store;
            let minute = this_minute() - 120;
            let mut newer = report("pop-a", minute + 60, Vec::new());
            newer.relay_peers = vec![state("pop-b", true, 3), state("pop-c", false, 0)];
            store.record_stats(&newer).await.unwrap();
            // An older report sent late changes nothing.
            let mut older = report("pop-a", minute, Vec::new());
            older.relay_peers = vec![state("pop-b", false, 0)];
            store.record_stats(&older).await.unwrap();

            let stats = store
                .relay_stats(&query(minute, minute + 120, 60), now())
                .await
                .unwrap();
            assert_eq!(stats.pairs.len(), 2);
            let b = &stats.pairs[0];
            assert_eq!(
                (b.peer.as_str(), b.totals.clone()),
                ("pop-b", RelayCounts::default())
            );
            assert!(b.series.is_empty());
            assert_eq!(
                b.state,
                Some(RelayPeerInfo {
                    connected: true,
                    backed_off: false,
                    holders: 3,
                    as_of: minute + 60,
                })
            );
            assert!(!stats.pairs[1].state.as_ref().unwrap().connected);

            // Pruned together with the minute stats.
            let pruned = store.prune_stats(now() + MINUTE_RETENTION).await.unwrap();
            assert_eq!(pruned, 2);
            let stats = store.relay_stats(&query(0, 60, 60), now()).await.unwrap();
            assert!(stats.pairs.is_empty());
        }
    }

    #[tokio::test]
    async fn bad_peers_are_refused_and_relayed_requests_are_stored() {
        for test in testing::all().await {
            let store = &test.store;
            let minute = this_minute() - 60;
            for peer in ["", &"p".repeat(65)] {
                let err = store
                    .record_stats(&report("pop-a", minute, vec![counts(peer, 1, 0)]))
                    .await
                    .unwrap_err();
                assert!(matches!(err, StoreError::Invalid(_)), "{err:?}");
            }

            let tunnel_id = Uuid::from_u128(7);
            let tunnel = TunnelMinute {
                tunnel_id,
                requests: 5,
                relayed: 3,
                ..TunnelMinute::default()
            };
            let tunnels = StatsReport {
                tunnels: vec![tunnel],
                ..report("pop-a", minute, Vec::new())
            };
            store.record_stats(&tunnels).await.unwrap();
            let rows = tunnel_stats_minute::Entity::find()
                .filter(tunnel_stats_minute::Column::TunnelId.eq(tunnel_id))
                .all(store.db())
                .await
                .unwrap();
            assert_eq!(rows.len(), 1);
            assert_eq!((rows[0].requests, rows[0].relayed), (5, 3));
            let hours = super::super::entity::tunnel_stats_hour::Entity::find()
                .all(store.db())
                .await
                .unwrap();
            assert_eq!(hours[0].relayed, 3);
        }
    }

    fn this_minute() -> i64 {
        now().div_euclid(60) * 60
    }
}
