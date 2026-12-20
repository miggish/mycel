//! Owners are the tenants of a Mycel: every site, tunnel, zone and
//! owner-bound token belongs to one. Mycel keeps no other data about them.
//!
//! An owner's state ([`OwnerStateKind`]) and its limits ([`OwnerLimits`])
//! are set only by a token valid for every owner (`owner:any`) or the local
//! socket; the owner's own tokens may read them. A paused owner's sites
//! serve the edge's "paused" page instead of their origin.
//!
//! Only an admin for every owner may move zones, sites and tunnels to
//! another owner.

use std::{fmt, str::FromStr};

use serde::{Deserialize, Serialize};

/// What an owner may do.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OwnerStateKind {
    /// Everything its tokens' scopes allow.
    #[default]
    Active,
    /// Its sites keep serving, but nothing new comes in: creating a
    /// site or a tunnel, a Pages upload or commit, and moving sites or
    /// tunnels to it are refused (409 `owner_frozen`).
    Frozen,
    /// Refuses all a frozen owner refuses (409 `owner_paused`), and its
    /// sites serve the edge's "paused" page.
    Paused,
}

impl OwnerStateKind {
    /// Every state.
    pub const ALL: [Self; 3] = [Self::Active, Self::Frozen, Self::Paused];

    /// The state as written in JSON and stored, e.g. `frozen`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Frozen => "frozen",
            Self::Paused => "paused",
        }
    }
}

impl fmt::Display for OwnerStateKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for OwnerStateKind {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|s| s.as_str() == text)
            .ok_or_else(|| format!("unknown owner state {text:?} (active, frozen or paused)"))
    }
}

/// What `PUT /v1/owners/{owner}/state` takes. Setting the current state
/// again updates only the reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerStateSpec {
    pub state: OwnerStateKind,
    /// Why, in the caller's words (internal notes are fine): returned only
    /// to callers for any owner, never to the owner's own tokens, in error
    /// messages or to visitors. Ignored for `active`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// An owner's state: the answer of `PUT /v1/owners/{owner}/state`, and one
/// entry of `GET /v1/owner-states` (which lists frozen and paused owners
/// only, by name).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerState {
    pub owner: String,
    pub state: OwnerStateKind,
    /// As set ([`OwnerStateSpec::reason`]); only for callers for any owner,
    /// left out for the owner's own tokens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Since when the owner has this state (Unix seconds); none when
    /// active.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<i64>,
}

/// An owner's own limits, each replacing the node's default for this owner;
/// `null` (or missing) keeps the default. The body of
/// `PUT /v1/owners/{owner}/limits`, which replaces all three; all `null`
/// leaves the owner with the defaults. Also part of answers, so it reads
/// limits a newer server adds (the API refuses unknown keys in the PUT).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerLimits {
    /// Bytes of Pages bodies the owner may keep [default: `[pages]
    /// max_stored_per_owner`]. Uploads beyond are refused (413
    /// `too_large`).
    #[serde(default)]
    pub pages_storage: Option<u64>,
    /// Most sites [default: `[owners] max_sites`, unlimited when unset].
    /// More are refused (409 `limit_reached`).
    #[serde(default)]
    pub max_sites: Option<u64>,
    /// Most tunnels [default: `[owners] max_tunnels`, unlimited when
    /// unset]. More are refused (409 `limit_reached`).
    #[serde(default)]
    pub max_tunnels: Option<u64>,
}

/// The limits that apply to an owner: its own where set, else the node's
/// defaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectiveLimits {
    /// Bytes of Pages bodies.
    pub pages_storage: u64,
    /// `null` = unlimited.
    pub max_sites: Option<u64>,
    /// `null` = unlimited.
    pub max_tunnels: Option<u64>,
}

/// What an owner has, counted as its limits count it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerUsed {
    pub sites: u64,
    pub tunnels: u64,
    /// Bytes of Pages bodies the owner keeps.
    pub pages_stored: u64,
}

/// `GET /v1/owners/{owner}/limits`, and the answer of the PUT.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerLimitsView {
    pub owner: String,
    /// As set for the owner.
    pub overrides: OwnerLimits,
    /// What applies.
    pub effective: EffectiveLimits,
    pub used: OwnerUsed,
}

/// `GET /v1/owners/{owner}`: an owner's state and limits. An owner Mycel
/// has nothing of is active, with the defaults.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Owner {
    pub owner: String,
    pub state: OwnerState,
    pub limits: OwnerLimitsView,
}

/// What `PUT /v1/owners/{owner}/pause` takes: `true` pauses the owner,
/// `false` makes a paused owner active again (a frozen one stays frozen).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerPauseSpec {
    pub paused: bool,
    /// Why, in the caller's words: kept and returned to API clients, never
    /// shown to visitors.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// An owner's pause: the answer of `PUT /v1/owners/{owner}/pause`, and one
/// entry of `GET /v1/paused-owners` (paused owners only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerPause {
    pub owner: String,
    pub paused: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Since when (Unix seconds); none when not paused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<i64>,
}

/// What happens to a tunnel that a moving site uses and a site staying
/// behind uses too (see [`OwnerMove`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MoveTunnels {
    /// The tunnel moves with the sites, which a site staying behind
    /// blocks: the move is refused (409), naming the tunnel and the sites
    /// that stay. A tunnel all of whose sites move moves with them either
    /// way.
    #[default]
    Move,
    /// The moving sites lose that tunnel as their origin (they serve their
    /// Pages version, or "Nothing deployed yet"); the tunnel stays. Refused
    /// (409) for a site whose routes send paths to its origin.
    Detach,
}

/// `POST /v1/owners/{owner}/move` (an admin for every owner): hands zones,
/// sites and the tunnels they use from `{owner}` to `to`, all or nothing.
/// Same IDs and names; certificates, Pages versions and past purges go
/// along, past usage stays.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerMove {
    /// The new owner: an active owner other than `{owner}`.
    pub to: String,
    /// Names of `{owner}`'s zones.
    #[serde(default)]
    pub zones: Vec<String>,
    /// `{owner}`'s sites, by ID or name (as in the paths).
    #[serde(default)]
    pub sites: Vec<String>,
    #[serde(default)]
    pub tunnels: MoveTunnels,
    /// Checks and answers what would move, changing nothing.
    #[serde(default)]
    pub dry_run: bool,
}

/// A moving site that lost its tunnel origin ([`MoveTunnels::Detach`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetachedSite {
    /// The site's ID.
    pub site: String,
    /// The tunnel's ID; the tunnel stays with the old owner.
    pub tunnel: String,
}

/// What a [`OwnerMove`] moved (or, with `dry_run`, would move).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerMoved {
    pub from: String,
    pub to: String,
    /// Zone names, sorted.
    #[serde(default)]
    pub zones: Vec<String>,
    /// Site IDs, by site name.
    #[serde(default)]
    pub sites: Vec<String>,
    /// IDs of the tunnels that moved along, by tunnel name.
    #[serde(default)]
    pub tunnels: Vec<String>,
    #[serde(default)]
    pub detached: Vec<DetachedSite>,
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn owner_states_parse() {
        for state in OwnerStateKind::ALL {
            assert_eq!(state.as_str().parse::<OwnerStateKind>(), Ok(state));
            assert_eq!(serde_json::to_value(state).unwrap(), json!(state.as_str()));
        }
        assert!("closed".parse::<OwnerStateKind>().is_err());
        let spec: OwnerStateSpec = serde_json::from_value(json!({"state": "frozen"})).unwrap();
        assert_eq!((spec.state, spec.reason), (OwnerStateKind::Frozen, None));
        assert!(serde_json::from_value::<OwnerStateSpec>(json!({"state": "gone"})).is_err());
        assert!(
            serde_json::from_value::<OwnerStateSpec>(json!({"state": "active", "x": 1})).is_err()
        );
    }

    #[test]
    fn limits_take_null_or_missing_as_default() {
        let limits: OwnerLimits =
            serde_json::from_value(json!({"max_sites": 5, "max_tunnels": null})).unwrap();
        assert_eq!(
            limits,
            OwnerLimits {
                max_sites: Some(5),
                ..OwnerLimits::default()
            }
        );
        assert_eq!(
            serde_json::to_value(limits).unwrap(),
            json!({"pages_storage": null, "max_sites": 5, "max_tunnels": null})
        );
        // A newer server's answer, with limits this version does not know, still parses.
        let newer: OwnerLimits =
            serde_json::from_value(json!({"max_sites": 2, "max_zones": 1})).unwrap();
        assert_eq!(newer.max_sites, Some(2));
    }
}
