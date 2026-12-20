//! The events feed: what happened to sites, tunnels, zones, certificates
//! and owners, in the order it happened. `GET /v1/events` (a token for any
//! owner) lists every owner's events, `GET /v1/owners/{owner}/events` one
//! owner's.
//!
//! A client keeps the [`EventPage::cursor`] of the last page and asks for
//! what came after it (`after=<cursor>`), waiting up to `wait` seconds when
//! there is nothing yet (long poll). Cursors are opaque. Events are kept
//! for [`KEPT_DAYS`] days: a cursor older than that, or from another store,
//! is answered with 410 `cursor_expired`. The client then gets the head
//! cursor (`after=head`) first, reads the current state again (sites,
//! tunnels, owners, ...) and goes on from that cursor. An event may then
//! be seen twice, which is harmless.

use serde::{Deserialize, Serialize, de::DeserializeOwned};

use super::{
    owners::{OwnerLimits, OwnerStateKind},
    stats::percent_encode,
    usage::UsageDay,
};

/// Days the events are kept.
pub const KEPT_DAYS: u32 = 30;
/// The longest `wait`, in seconds.
pub const MAX_WAIT: u64 = 60;
/// Events per page when `limit` is not given.
pub const DEFAULT_LIMIT: u32 = 100;
/// The most events per page.
pub const MAX_LIMIT: u32 = 1000;
/// `after=head`: no events, only the current cursor (to follow the feed
/// from now on).
pub const AFTER_HEAD: &str = "head";

/// One event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    /// Where this event is in the feed: `after=<cursor>` lists the events
    /// after it.
    pub cursor: String,
    /// When it happened (Unix seconds).
    pub at: i64,
    /// One of [`kinds`]; a client skips kinds it does not know.
    pub kind: String,
    /// The owner it belongs to; none for events of the whole node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    /// What it is about, as its kind says (e.g. a site's ID).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    /// Details as its kind says (see [`kinds`]); `null` for none.
    #[serde(default)]
    pub data: serde_json::Value,
}

impl Event {
    /// [`Event::data`] as the type its kind names.
    pub fn data_as<T: DeserializeOwned>(&self) -> Result<T, serde_json::Error> {
        T::deserialize(&self.data)
    }
}

/// The answer of the events routes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventPage {
    /// Oldest first.
    pub events: Vec<Event>,
    /// The cursor to ask with next: the last event's when the page is
    /// full, otherwise the end of the feed (past events the filter
    /// skipped; also for `after=head`).
    pub cursor: String,
}

/// The query of the events routes:
/// `after=…&wait=…&limit=…&kinds=…`. Absent values take the server's
/// defaults: from the oldest event kept, no waiting, [`DEFAULT_LIMIT`]
/// events, every kind.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventsQuery {
    /// A cursor from an earlier page, or [`AFTER_HEAD`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
    /// Seconds to wait for an event when there is none yet (at most
    /// [`MAX_WAIT`]); the answer comes as soon as there is one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait: Option<u64>,
    /// Events per page, 1 to [`MAX_LIMIT`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    /// Only these kinds: a comma-separated list; an entry ending in `.`
    /// matches every kind that starts with it (`cert.,owner.state_changed`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kinds: Option<String>,
}

impl EventsQuery {
    /// As a query string (without `?`). Empty when nothing is set.
    pub fn to_query_string(&self) -> String {
        let wait = self.wait.map(|w| w.to_string());
        let limit = self.limit.map(|l| l.to_string());
        [
            ("after", self.after.as_deref()),
            ("wait", wait.as_deref()),
            ("limit", limit.as_deref()),
            ("kinds", self.kinds.as_deref()),
        ]
        .into_iter()
        .filter_map(|(name, value)| Some(format!("{name}={}", percent_encode(value?))))
        .collect::<Vec<_>>()
        .join("&")
    }
}

/// The event kinds (stored, never renamed), with what their `subject` and
/// `data` hold. A site, tunnel or zone moved to another owner is deleted
/// for the owner it leaves and created for the one it joins.
pub mod kinds {
    /// A site was created (subject: the site's ID; data: `{name}`).
    pub const SITE_CREATED: &str = "site.created";
    /// A site was changed, also its active Pages version (subject: the
    /// site's ID; data: `{name}`).
    pub const SITE_UPDATED: &str = "site.updated";
    /// A site was deleted (subject: the site's ID; data: `{name}`).
    pub const SITE_DELETED: &str = "site.deleted";
    /// A tunnel was created (subject: the tunnel's ID; data: `{name}`).
    pub const TUNNEL_CREATED: &str = "tunnel.created";
    /// A tunnel was changed (subject: the tunnel's ID; data: `{name}`).
    pub const TUNNEL_UPDATED: &str = "tunnel.updated";
    /// A tunnel was deleted (subject: the tunnel's ID; data: `{name}`).
    pub const TUNNEL_DELETED: &str = "tunnel.deleted";
    /// A zone was added (subject: the zone's name).
    pub const ZONE_CREATED: &str = "zone.created";
    /// A zone or its certificate was changed (subject: the zone's name).
    pub const ZONE_UPDATED: &str = "zone.updated";
    /// A zone was removed (subject: the zone's name).
    pub const ZONE_DELETED: &str = "zone.deleted";
    /// A certificate was issued or renewed; data:
    /// [`CertIssued`](super::CertIssued).
    pub const CERT_ISSUED: &str = "cert.issued";
    /// Ordering a certificate failed; data: [`CertFailed`](super::CertFailed).
    pub const CERT_FAILED: &str = "cert.failed";
    /// A certificate expires soon and has not been renewed; once per
    /// certificate; data: [`CertExpiring`](super::CertExpiring).
    pub const CERT_EXPIRING: &str = "cert.expiring";
    /// An agent connected to a tunnel on an edge (subject: the tunnel's
    /// ID); data: [`TunnelAgent`](super::TunnelAgent).
    pub const TUNNEL_AGENT_CONNECTED: &str = "tunnel.agent_connected";
    /// An agent's connection to an edge ended (subject: the tunnel's ID);
    /// data: [`TunnelAgent`](super::TunnelAgent).
    pub const TUNNEL_AGENT_DISCONNECTED: &str = "tunnel.agent_disconnected";
    /// No edge has an agent session of the tunnel any more, as this API
    /// node sees the edges' reports (subject: the tunnel's ID).
    pub const TUNNEL_DOWN: &str = "tunnel.down";
    /// An edge has an agent session of the tunnel again (subject: the
    /// tunnel's ID).
    pub const TUNNEL_UP: &str = "tunnel.up";
    /// The owner's state changed; data:
    /// [`OwnerStateChanged`](super::OwnerStateChanged).
    pub const OWNER_STATE_CHANGED: &str = "owner.state_changed";
    /// The owner's limits were set; data:
    /// [`OwnerLimitsChanged`](super::OwnerLimitsChanged).
    pub const OWNER_LIMITS_CHANGED: &str = "owner.limits_changed";
    /// An owner's usage of a UTC day is final, one per owner with traffic
    /// that day; data: [`UsageDayFinal`](super::UsageDayFinal).
    pub const USAGE_DAY_FINAL: &str = "usage.day_final";

    /// Every kind.
    pub const ALL: [&str; 19] = [
        SITE_CREATED,
        SITE_UPDATED,
        SITE_DELETED,
        TUNNEL_CREATED,
        TUNNEL_UPDATED,
        TUNNEL_DELETED,
        ZONE_CREATED,
        ZONE_UPDATED,
        ZONE_DELETED,
        CERT_ISSUED,
        CERT_FAILED,
        CERT_EXPIRING,
        TUNNEL_AGENT_CONNECTED,
        TUNNEL_AGENT_DISCONNECTED,
        TUNNEL_DOWN,
        TUNNEL_UP,
        OWNER_STATE_CHANGED,
        OWNER_LIMITS_CHANGED,
        USAGE_DAY_FINAL,
    ];
}

/// `cert.issued`: a site's certificate (subject: the site's ID) or a
/// zone's (subject and `zone`: the zone's name).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertIssued {
    /// The names the certificate covers.
    pub hostnames: Vec<String>,
    /// Expiry (Unix seconds).
    pub not_after: i64,
    /// It replaces an earlier certificate for the same names.
    pub renewal: bool,
    /// The zone, for a zone's certificate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone: Option<String>,
}

/// `cert.failed`: subject as for [`CertIssued`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertFailed {
    /// What went wrong, as the issuer saw it.
    pub error: String,
    /// When the issuer tries again (Unix seconds); none = at its next pass.
    #[serde(default)]
    pub next_attempt_at: Option<i64>,
    /// The names the certificate was ordered for.
    pub hostnames: Vec<String>,
}

/// `cert.expiring`: subject as for [`CertIssued`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertExpiring {
    /// Expiry (Unix seconds).
    pub not_after: i64,
}

/// `tunnel.agent_connected` and `tunnel.agent_disconnected`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelAgent {
    /// The edge's PoP name.
    pub edge: String,
    /// The agent's name, as it reports it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
}

/// `owner.state_changed`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerStateChanged {
    pub state: OwnerStateKind,
    /// The state's reason, only for callers that may act for any owner (the
    /// socket or a token not bound to an owner); the owner's own tokens get
    /// the event without it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub previous: OwnerStateKind,
}

/// `owner.limits_changed`: the owner's own limits as set now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerLimitsChanged {
    pub overrides: OwnerLimits,
}

/// `usage.day_final`: the owner's traffic on the day (`final` is true), as
/// `GET /v1/usage` lists it.
pub type UsageDayFinal = UsageDay;

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn query_strings() {
        assert_eq!(EventsQuery::default().to_query_string(), "");
        let query = EventsQuery {
            after: Some("s1.42".into()),
            wait: Some(30),
            limit: Some(500),
            kinds: Some("cert.,owner.state_changed".into()),
        };
        assert_eq!(
            query.to_query_string(),
            "after=s1.42&wait=30&limit=500&kinds=cert.%2Cowner.state_changed"
        );
        let head = EventsQuery {
            after: Some(AFTER_HEAD.into()),
            ..EventsQuery::default()
        };
        assert_eq!(head.to_query_string(), "after=head");
    }

    #[test]
    fn events_read_with_and_without_details() {
        let event: Event = serde_json::from_value(json!({
            "cursor": "s1.7",
            "at": 1_700_000_000,
            "kind": kinds::OWNER_STATE_CHANGED,
            "owner": "acme",
            "data": {"state": "frozen", "reason": "review", "previous": "active"},
            "added_later": true
        }))
        .unwrap();
        assert_eq!(
            event.data_as::<OwnerStateChanged>().unwrap(),
            OwnerStateChanged {
                state: OwnerStateKind::Frozen,
                reason: Some("review".into()),
                previous: OwnerStateKind::Active,
            }
        );
        let bare: Event =
            serde_json::from_value(json!({"cursor": "s1.8", "at": 1, "kind": "tunnel.down"}))
                .unwrap();
        assert_eq!((bare.owner, bare.subject), (None, None));
        assert_eq!(bare.data, serde_json::Value::Null);
        let text = serde_json::to_value(&event).unwrap();
        assert!(text.get("subject").is_none());
    }

    #[test]
    fn kinds_are_unique() {
        let mut all = kinds::ALL.to_vec();
        all.sort_unstable();
        all.dedup();
        assert_eq!(all.len(), kinds::ALL.len());
        assert!(all.iter().all(|k| k.split_once('.').is_some()));
    }
}
