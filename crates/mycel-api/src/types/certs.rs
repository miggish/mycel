//! Certificates for visitors, as the API reports them per site.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// A site's certificate as the API shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertStatus {
    pub site_id: Uuid,
    pub site: String,
    /// The site's names.
    pub hostnames: Vec<String>,
    /// The names the current certificate covers.
    pub covered: Vec<String>,
    /// Expiry of the current certificate (Unix seconds).
    pub not_after: Option<i64>,
    pub failures: i32,
    pub last_error: Option<String>,
    /// When the issuer looks again (Unix seconds); `None` = at its next pass.
    pub next_attempt_at: Option<i64>,
    /// The CNAMEs the site's wildcard names need (see [`Dns01Delegation`]);
    /// absent when the API has no DNS-01 or the site no wildcard.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns01: Vec<Dns01Delegation>,
    /// The site's names a zone's certificate serves (see [`ZoneServed`]), in
    /// the order of `hostnames`, at most one entry per name.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub zone_served: Vec<ZoneServed>,
}

/// One of a site's names that a zone's certificate serves.
///
/// Without `fallback`, the zone takes the name over: the closest zone
/// holding the name has the site's owner, is switched on, and its
/// certificate is live and covers the name (the zone or one label under
/// it), and the issuer has zone certificates on. The site orders nothing
/// of its own for the name.
///
/// With `fallback`, the zone does not take the name over (it is switched
/// off, its certificate is renewing, the issuer has zone certificates off,
/// or the zone was deleted: `retired`), but the edges still serve its
/// unexpired certificate for the name, because the site has no unexpired
/// certificate of its own covering it. The site orders its own; the entry
/// goes once that is there.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZoneServed {
    /// The site's name.
    pub hostname: String,
    /// The zone whose certificate serves it (the deleted zone's name when
    /// `retired`).
    pub zone: String,
    /// Expiry of that certificate's leaf (Unix seconds), as the edges read
    /// it.
    pub not_after: i64,
    /// Served only until the site has a certificate of its own for the
    /// name (see above).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub fallback: bool,
    /// The certificate of a deleted zone, kept until it expires (always
    /// with `fallback`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub retired: bool,
}

/// A CNAME, created by whoever runs the DNS of a name, that lets the edges get
/// a wildcard certificate over ACME DNS-01: `name` (e.g.
/// `_acme-challenge.example.com` for `*.example.com`) points to `target` in
/// the edges' challenge zone, where they write the challenge's TXT records.
/// Names without a trailing dot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Dns01Delegation {
    pub name: String,
    pub target: String,
}
