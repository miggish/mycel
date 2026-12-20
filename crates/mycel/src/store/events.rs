//! The events feed (`events`): read by cursor, pruned after
//! [`KEPT_DAYS`](mycel_api::types::events::KEPT_DAYS) days. Events are
//! written with [`Write::event`](super::Write::event) in the transaction of
//! what they report, so IDs grow in commit order (writers take the write
//! lock): a reader that saw ID `n` never sees a smaller one appear later.
//!
//! A cursor is `<store ID>.<event ID>`. Pruning notes the highest ID it
//! deleted (meta `events_pruned_through`); a cursor below it, or from
//! another store, has expired.

use std::collections::HashMap;

use mycel_api::types::events::{AFTER_HEAD, Event, EventPage, KEPT_DAYS, kinds};
use sea_orm::{ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, QueryOrder, QuerySelect};
use serde_json::{Value, json};
use uuid::Uuid;

use super::{
    IN_CHUNK, Store, StoreError,
    entity::{event, meta, site, tunnel, zone},
    kind, set_meta,
    usage::DAY,
};

/// `meta` key: the highest event ID pruned (absent: none yet).
const EVENTS_PRUNED_THROUGH: &str = "events_pruned_through";

/// Where a page of the feed starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum After {
    /// From the oldest event kept (no `after`).
    Oldest,
    /// No events, only the current cursor (`after=head`).
    Head,
    /// After this event ID (a cursor of this store).
    Id(i64),
}

/// Which events a page lists.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EventFilter {
    /// One owner's events; none = every event, also those of no owner.
    pub owner: Option<String>,
    /// Only these kinds (exact names); none = every kind.
    pub kinds: Option<Vec<String>>,
}

impl EventFilter {
    /// `kinds=` of the events routes: a comma-separated list, an entry
    /// ending in `.` takes every kind it starts. Kinds this node does not
    /// know match nothing (a client may know newer ones).
    pub fn parse_kinds(text: &str) -> Result<Option<Vec<String>>, StoreError> {
        let mut wanted = Vec::new();
        let mut any = false;
        for entry in text.split(',').map(str::trim).filter(|e| !e.is_empty()) {
            let ok = entry
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'.');
            if !ok {
                return Err(StoreError::Invalid(format!(
                    "bad kinds entry {entry:?}: use event kinds such as site.created, or cert. \
                     for every kind it starts"
                )));
            }
            any = true;
            match entry.ends_with('.') {
                true => wanted.extend(
                    kinds::ALL
                        .iter()
                        .filter(|k| k.starts_with(entry))
                        .map(|k| (*k).to_owned()),
                ),
                false => wanted.push(entry.to_owned()),
            }
        }
        wanted.sort_unstable();
        wanted.dedup();
        Ok(any.then_some(wanted))
    }
}

/// An event for [`Store::add_tunnel_events`]: the tunnel, the kind and its
/// data.
pub type TunnelEvent = (Uuid, &'static str, Value);

impl Store {
    /// The cursor of event `id`.
    fn cursor(&self, id: i64) -> String {
        format!("{}.{id}", self.store_id())
    }

    /// `after=` of the events routes: none (from the oldest kept),
    /// [`AFTER_HEAD`] or a cursor. A malformed one is invalid; one of
    /// another store has expired.
    pub fn parse_after(&self, text: Option<&str>) -> Result<After, StoreError> {
        let Some(text) = text else {
            return Ok(After::Oldest);
        };
        if text == AFTER_HEAD {
            return Ok(After::Head);
        }
        let parsed = text
            .rsplit_once('.')
            .filter(|(store, _)| !store.is_empty())
            .and_then(|(store, id)| Some((store, id.parse::<i64>().ok().filter(|n| *n >= 0)?)));
        let Some((store, id)) = parsed else {
            return Err(StoreError::Invalid(format!(
                "bad cursor {text:?}: use the cursor of an earlier page, or after={AFTER_HEAD}"
            )));
        };
        if store != self.store_id() {
            return Err(expired("the cursor is from another store"));
        }
        Ok(After::Id(id))
    }

    /// Up to `limit` events matching `filter` after `after`, oldest first,
    /// and the cursor to go on from: the last event's when the page is
    /// full, else the current end of the feed, so events the filter skips
    /// are not read again.
    pub async fn events_page(
        &self,
        filter: &EventFilter,
        after: After,
        limit: u64,
    ) -> Result<EventPage, StoreError> {
        // The end first: an event committed after this has a higher ID.
        let top: i64 = event::Entity::find()
            .select_only()
            .column(event::Column::Id)
            .order_by_desc(event::Column::Id)
            .limit(1)
            .into_tuple()
            .one(self.db())
            .await?
            .unwrap_or(0);
        let from = match after {
            After::Head => {
                let end = top.max(self.events_pruned_through().await?);
                return Ok(EventPage {
                    events: Vec::new(),
                    cursor: self.cursor(end),
                });
            }
            After::Oldest => 0,
            After::Id(id) => id,
        };
        let rows = match &filter.kinds {
            Some(kinds) if kinds.is_empty() => Vec::new(),
            kinds => {
                let mut query = event::Entity::find()
                    .filter(event::Column::Id.gt(from))
                    .filter(event::Column::Id.lte(top));
                if let Some(owner) = &filter.owner {
                    query = query.filter(event::Column::Owner.eq(owner.as_str()));
                }
                if let Some(kinds) = kinds {
                    query =
                        query.filter(event::Column::Kind.is_in(kinds.iter().map(String::as_str)));
                }
                query
                    .order_by_asc(event::Column::Id)
                    .limit(limit)
                    .all(self.db())
                    .await?
            }
        };
        // After the rows: a prune that deleted some of them shows here.
        let pruned = self.events_pruned_through().await?;
        if let After::Id(id) = after {
            if id < pruned {
                return Err(expired("the events after this cursor are no longer kept"));
            }
            if id > top.max(pruned) {
                return Err(expired("the cursor is ahead of this store"));
            }
        }
        let full = u64::try_from(rows.len()).unwrap_or(u64::MAX) >= limit;
        let end = match rows.last() {
            Some(last) if full => last.id,
            _ => top.max(pruned).max(from),
        };
        Ok(EventPage {
            events: rows.into_iter().map(|row| self.to_event(row)).collect(),
            cursor: self.cursor(end),
        })
    }

    fn to_event(&self, row: event::Model) -> Event {
        Event {
            cursor: self.cursor(row.id),
            at: row.at,
            kind: row.kind,
            owner: row.owner,
            subject: row.subject,
            data: serde_json::from_str(&row.data).unwrap_or(Value::Null),
        }
    }

    /// The highest event ID pruned (0 for none).
    async fn events_pruned_through(&self) -> Result<i64, StoreError> {
        Ok(self
            .meta(EVENTS_PRUNED_THROUGH)
            .await?
            .and_then(|v| v.parse().ok())
            .unwrap_or(0))
    }

    /// Drops the events older than [`KEPT_DAYS`] days at `now`: every ID up
    /// to the newest such event, so the pruned ones are exactly those up to
    /// `events_pruned_through`; how many.
    pub async fn prune_events(&self, now: i64) -> Result<u64, StoreError> {
        let write = self.begin_write().await?;
        let cutoff = now - i64::from(KEPT_DAYS) * DAY;
        let boundary: Option<i64> = event::Entity::find()
            .select_only()
            .column(event::Column::Id)
            .filter(event::Column::At.lt(cutoff))
            .order_by_desc(event::Column::Id)
            .limit(1)
            .into_tuple()
            .one(&*write)
            .await?;
        let Some(boundary) = boundary else {
            return Ok(0);
        };
        let pruned = event::Entity::delete_many()
            .filter(event::Column::Id.lte(boundary))
            .exec(&*write)
            .await?
            .rows_affected;
        let before: i64 = meta::Entity::find_by_id(EVENTS_PRUNED_THROUGH.to_owned())
            .one(&*write)
            .await?
            .and_then(|m| m.value.parse().ok())
            .unwrap_or(0);
        set_meta(
            &*write,
            EVENTS_PRUNED_THROUGH,
            boundary.max(before).to_string(),
        )
        .await?;
        write.commit().await?;
        Ok(pruned)
    }

    /// Writes tunnel events, each for the tunnel's owner and with the
    /// tunnel's ID as subject, in one write; tunnels gone meanwhile are
    /// skipped. How many were written.
    pub async fn add_tunnel_events(&self, events: Vec<TunnelEvent>) -> Result<usize, StoreError> {
        if events.is_empty() {
            return Ok(0);
        }
        let mut write = self.begin_write().await?;
        let mut ids: Vec<Uuid> = events.iter().map(|(id, _, _)| *id).collect();
        ids.sort_unstable();
        ids.dedup();
        let mut owners: HashMap<Uuid, String> = HashMap::new();
        for chunk in ids.chunks(IN_CHUNK) {
            let found: Vec<(Uuid, String)> = tunnel::Entity::find()
                .select_only()
                .column(tunnel::Column::Id)
                .column(tunnel::Column::Owner)
                .filter(tunnel::Column::Id.is_in(chunk.iter().copied()))
                .into_tuple()
                .all(&*write)
                .await?;
            owners.extend(found);
        }
        let mut written = 0;
        for (id, kind, data) in events {
            let Some(owner) = owners.get(&id) else {
                continue;
            };
            let subject = id.to_string();
            write.event(Some(owner), kind, Some(&subject), data).await?;
            written += 1;
        }
        write.commit().await?;
        Ok(written)
    }
}

fn expired(why: &str) -> StoreError {
    StoreError::CursorExpired(format!(
        "{why}: read the current state again and go on from after={AFTER_HEAD}"
    ))
}

/// The event a recorded change makes: sites, tunnels and zones created,
/// changed (also a Pages version activated) or deleted, as (kind, subject,
/// data). Subject: the site's or tunnel's ID, the zone's name; data: the
/// site's or tunnel's name (`{name}`). Deletes record while the row is
/// there; a zone's row gone already makes no event, a site's or tunnel's
/// one with `null` data. Other changes (certificates, challenges, the CAs,
/// ...) make none.
pub(super) async fn config_event(
    db: &impl ConnectionTrait,
    change: &str,
    id: Uuid,
    op: &str,
) -> Result<Option<(&'static str, String, Value)>, StoreError> {
    let event = match (change, op) {
        (kind::SITE, "create") => kinds::SITE_CREATED,
        (kind::SITE, "update" | "pages") => kinds::SITE_UPDATED,
        (kind::SITE, "delete") => kinds::SITE_DELETED,
        (kind::TUNNEL, "create") => kinds::TUNNEL_CREATED,
        (kind::TUNNEL, "update") => kinds::TUNNEL_UPDATED,
        (kind::TUNNEL, "delete") => kinds::TUNNEL_DELETED,
        (kind::ZONE, "create") => kinds::ZONE_CREATED,
        (kind::ZONE, "update") => kinds::ZONE_UPDATED,
        (kind::ZONE, "delete") => kinds::ZONE_DELETED,
        _ => return Ok(None),
    };
    let named = |name: Option<String>| name.map_or(Value::Null, |name| json!({ "name": name }));
    Ok(Some(match change {
        kind::SITE => {
            let name = site::Entity::find_by_id(id).one(db).await?.map(|s| s.name);
            (event, id.to_string(), named(name))
        }
        kind::TUNNEL => {
            let name = tunnel::Entity::find_by_id(id)
                .one(db)
                .await?
                .map(|t| t.name);
            (event, id.to_string(), named(name))
        }
        _ => match zone::Entity::find_by_id(id).one(db).await? {
            Some(zone) => (event, zone.name, Value::Null),
            None => return Ok(None),
        },
    }))
}

#[cfg(test)]
mod tests;
