//! Zones: DNS zones whose sites Mycel can serve with one certificate for
//! `<zone>` and `*.<zone>` (DNS-01), as the DNS operator reports them.
//! Mycel does not guess zones from site names.
//!
//! A zone's certificate serves a site's hostname when the zone is the
//! closest one holding it (the name itself or one label under the zone)
//! and the site has the zone's owner. A subzone of another owner is its
//! own zone and never gets the parent's certificate.

use serde::{Deserialize, Serialize};

use super::Dns01Delegation;

/// `PUT /v1/zones/{zone}` (a token for any owner): the zone and the owner
/// its DNS belongs to. A zone another owner has is a conflict (409): move it
/// with `POST /v1/owners/{owner}/move`, which keeps its certificate, or
/// delete it first (`DELETE /v1/zones/{zone}`), and it starts again without
/// a certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZoneSpec {
    pub owner: String,
    /// The per-zone switch; absent: as it is (on for a new zone).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
}

/// `PATCH /v1/owners/{owner}/zones/{zone}`: changes the fields given.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZonePatch {
    /// The per-zone switch: off stops the zone's certificate from being
    /// ordered or renewed; the sites get their own certificates again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
}

/// A zone as the API shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Zone {
    /// Lower case, without the trailing dot.
    pub name: String,
    pub owner: String,
    /// The per-zone switch.
    pub enabled: bool,
    /// The CNAME the zone's certificate needs (`_acme-challenge.<zone>`
    /// to the challenge zone); absent when the API has no DNS-01 or the
    /// zone is off. Whoever runs the zone's DNS creates it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns01: Option<Dns01Delegation>,
    pub cert: ZoneCertStatus,
    pub created_at: i64,
    pub updated_at: i64,
}

/// The zone's certificate and the issuer's bookkeeping for it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZoneCertStatus {
    /// The names the current certificate covers (`<zone>` and `*.<zone>`);
    /// empty before the first one.
    pub covered: Vec<String>,
    /// Expiry of the current certificate (Unix seconds).
    pub not_after: Option<i64>,
    /// Installed and not close to its expiry: it serves the zone's sites,
    /// which then need no certificate of their own.
    pub live: bool,
    pub failures: i32,
    pub last_error: Option<String>,
    /// When the issuer looks again (Unix seconds); `None` = at its next pass.
    pub next_attempt_at: Option<i64>,
}
