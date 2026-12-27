//! What the API sends edges (`GET /v1/edge/sync`): the whole config, or
//! what changed since a version. The edge applies it to its
//! [`Snapshot`](crate::store::Snapshot) and keeps the last whole config on
//! disk, so it serves through API outages.

use std::{collections::HashMap, net::SocketAddr};

use mycel_api::types::tunnels::SessionHealth;
pub use mycel_api::types::{AgentInfo, OriginTls, PurgeWhat, TopDim};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// One answer of the sync endpoint.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncUpdate {
    /// The store this comes from: a different one (database replaced) means
    /// versions do not compare, the edge asks for everything again.
    pub store_id: String,
    /// The change version this includes (at least).
    pub version: i64,
    /// Replaces everything; otherwise only the entities below changed.
    pub full: bool,
    /// The CA certificates (no keys); in every update.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cas: Option<SyncCas>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sites: Vec<SyncSite>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tunnels: Vec<SyncTunnel>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub certs: Vec<SyncCert>,
    /// All open ACME challenges (token -> key authorization), when any
    /// changed; `None` = unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenges: Option<HashMap<String, SyncChallenge>>,
    /// Deleted sites (their certificates go with them).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gone_sites: Vec<Uuid>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gone_tunnels: Vec<Uuid>,
    /// Sites that have no certificate any more.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gone_certs: Vec<Uuid>,
    /// The tunnel listeners of all edges (agents learn them), when any
    /// changed; `None` = unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edges: Option<Vec<SyncEdge>>,
    /// Cache purges after `since`, oldest first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub purges: Vec<SyncPurge>,
    /// The purges since `since` are not known any more (another store, or
    /// pruned): the edge drops its whole cache.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub purge_all: bool,
    /// Zones with their certificates.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub zones: Vec<SyncZone>,
    /// Deleted zones (their certificates go with them, or into
    /// `retired_zone_certs`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gone_zones: Vec<Uuid>,
    /// Certificates of deleted zones, until they expire (see [`SyncRetiredZoneCert`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub retired_zone_certs: Vec<SyncRetiredZoneCert>,
    /// Retired zone certificates that went (expired), by deleted zone ID.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gone_retired_zone_certs: Vec<Uuid>,
    /// The operator's name and help link for the edge's own pages; in every
    /// full update once the API node has set them, in a delta when they
    /// changed. `None` = unchanged (or never set: the edge uses its own
    /// mycel.toml). Edges that do not know the field ignore it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branding: Option<crate::store::Branding>,
}

/// An edge's tunnel listener, as agents see it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncEdge {
    /// Its PoP (`pop` in its mycel.toml).
    pub pop: String,
    /// `host:port` agents dial.
    pub address: String,
    /// Name in its tunnel server certificate.
    pub server_name: String,
    /// Its place in the WireGuard mesh between the edges; `None` until the
    /// API has one for it. Edges only: agents never see it
    /// ([`Self::to_info`]). Edges that do not know the field ignore it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mesh: Option<SyncMesh>,
}

/// An edge in the WireGuard mesh (`mycel-mesh`), see [`crate::mesh`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncMesh {
    /// Its link-local address in fe80::/64, without a zone.
    pub address: String,
    /// Its WireGuard public key (base64); `None` until the edge reported
    /// one (peers skip it until then).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    /// `[ip]:port` peers send to first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint_v6: Option<String>,
    /// `ip:port`, when IPv6 gets no handshake.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint_v4: Option<String>,
}

/// `PUT /v1/edge/mesh`: the calling edge's WireGuard public key and where
/// peers reach it. A new key replaces the old one (e.g. after a leak). No
/// `deny_unknown_fields`, unlike [`ListenerReport`]: an API from before a
/// new field must still take reports from newer edges.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshReport {
    pub public_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint_v6: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint_v4: Option<String>,
}

impl MeshReport {
    /// The report with its endpoints in canonical form, or why it is bad.
    pub fn checked(&self) -> Result<Self, String> {
        crate::mesh::check_public_key(&self.public_key)?;
        Ok(Self {
            public_key: self.public_key.clone(),
            endpoint_v6: self
                .endpoint_v6
                .as_deref()
                .map(crate::mesh::check_endpoint_v6)
                .transpose()?,
            endpoint_v4: self
                .endpoint_v4
                .as_deref()
                .map(crate::mesh::check_endpoint_v4)
                .transpose()?,
        })
    }
}

impl SyncEdge {
    pub fn to_info(&self) -> mycel_tunnel::frame::EdgeInfo {
        mycel_tunnel::frame::EdgeInfo {
            pop: self.pop.clone(),
            address: self.address.clone(),
            server_name: self.server_name.clone(),
        }
    }
}

/// `PUT /v1/edge/listener`: where agents reach a remote edge; `null` while
/// its tunnels are off.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListenerReport {
    pub listener: Option<SyncEdge>,
}

/// A cache purge to apply.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncPurge {
    pub version: i64,
    pub site: Uuid,
    #[serde(flatten)]
    pub what: PurgeWhat,
}

impl SyncUpdate {
    /// Adds the purges an edge has to replay.
    pub fn with_purges(mut self, replay: crate::store::PurgeReplay) -> Self {
        self.purges = replay.purges;
        self.purge_all = replay.purge_all;
        self
    }

    /// Nothing but the version moved (e.g. a change undone meanwhile).
    pub fn is_empty(&self) -> bool {
        !self.full
            && self.sites.is_empty()
            && self.tunnels.is_empty()
            && self.certs.is_empty()
            && self.challenges.is_none()
            && self.edges.is_none()
            && self.gone_sites.is_empty()
            && self.gone_tunnels.is_empty()
            && self.purges.is_empty()
            && !self.purge_all
            && self.gone_certs.is_empty()
            && self.zones.is_empty()
            && self.gone_zones.is_empty()
            && self.retired_zone_certs.is_empty()
            && self.gone_retired_zone_certs.is_empty()
            && self.branding.is_none()
    }
}

/// The CA certificates edges need: the edge CA (agents pin it) and the
/// tunnel CA (agents' client certificates chain to it).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncCas {
    pub edge_ca_pem: String,
    pub tunnel_ca_pem: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncSite {
    pub id: Uuid,
    pub owner: String,
    pub name: String,
    pub hostnames: Vec<String>,
    /// `None` = the site has no origin and serves its Pages version only.
    /// Edges that require an origin refuse such a site.
    #[serde(default)]
    pub origin: Option<SyncOrigin>,
    #[serde(default, skip_serializing_if = "OriginTls::is_default")]
    pub origin_tls: OriginTls,
    pub owner_hints: Option<bool>,
    pub cache: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cache_rules: Vec<mycel_cache::Rule>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub https_redirect: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canonical_hostname: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub header_rules: Vec<mycel_api::types::HeaderRule>,
    /// Tried in order after `origin` (`origin_tls` applies to every HTTPS
    /// one). Left out when empty; edges that do not know the field ignore
    /// it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fallback_origins: Vec<SyncOrigin>,
    /// The site's access rules, in order (see [`mycel_api::types::rules`]);
    /// left out when none. A rule with a field or action this edge does not
    /// know still parses (see [`mycel_api::types::AccessRule::unknown`]),
    /// one that does not parse at all is dropped (see `lenient_rules`)
    /// instead of failing the sync.
    #[serde(
        default,
        deserialize_with = "lenient_rules",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub rules: Vec<mycel_api::types::AccessRule>,
    /// HTTP/3 is offered for the site; `false` opts out. Edges without this
    /// field offer HTTP/3 for every site.
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub http3: bool,
    /// The HSTS header for HTTPS responses; absent = none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hsts: Option<mycel_api::types::Hsts>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<mycel_api::types::Route>,
    /// The site's redirects (see [`mycel_api::types::redirects`]); left out
    /// when empty. Edges that do not know the field ignore it (`SyncSite`
    /// takes unknown fields).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redirects: Vec<mycel_api::types::Redirect>,
    /// The site's rewrites, as for `redirects`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rewrites: Vec<mycel_api::types::Rewrite>,
    /// The Pages version edges serve instead of the origin, once they have all its files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pages: Option<Uuid>,
    /// Its owner is paused: edges serve the "paused" page instead of the origin.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub paused: bool,
}

fn yes() -> bool {
    true
}

/// [`SyncSite::rules`], one rule at a time: a rule this edge cannot read
/// (a newer Mycel changed a field's type) is dropped with a warning, so the
/// site and the rest of its rules still sync.
fn lenient_rules<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<mycel_api::types::AccessRule>, D::Error> {
    let values = Vec::<serde_json::Value>::deserialize(deserializer)?;
    Ok(values
        .into_iter()
        .filter_map(|value| {
            serde_json::from_value(value)
                .inspect_err(|err| {
                    tracing::warn!("skipping an access rule this edge cannot read: {err}");
                })
                .ok()
        })
        .collect())
}

fn is_true(value: &bool) -> bool {
    *value
}

/// Where a site's requests go.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncOrigin {
    /// `host[:port]` of a plain HTTP origin.
    Http(String),
    /// `host[:port]` of an HTTPS origin (checked as the site's `origin_tls`
    /// says).
    Https(String),
    Tunnel(Uuid),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncTunnel {
    pub id: Uuid,
    pub owner: String,
    pub name: String,
    pub enabled: bool,
}

/// A site's certificate for visitors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncCert {
    pub site_id: Uuid,
    /// The names it covers.
    pub hostnames: Vec<String>,
    /// Chain, leaf first.
    pub cert_pem: String,
    pub key_pem: String,
}

/// A zone: its certificate serves the sites of its owner whose names are
/// the zone or one label under it (see [`crate::store::serving_zone`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncZone {
    pub id: Uuid,
    /// Lower case, without the trailing dot.
    pub name: String,
    pub owner: String,
    /// The per-zone switch (the certificate serves either way).
    pub enabled: bool,
    /// The issued certificate; absent before the first one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert: Option<SyncZoneCert>,
}

/// The certificate of a deleted zone, until it expires: it serves the
/// sites of the zone's old owner whose names the zone's certificate served
/// (see [`crate::store::retired_serves`]), only while such a site has no
/// unexpired certificate of its own and no zone's certificate serves the
/// name. So deleting a zone leaves no TLS gap while the sites get their
/// own.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncRetiredZoneCert {
    /// The deleted zone's ID.
    pub zone_id: Uuid,
    pub name: String,
    /// The zone's owner when it was deleted.
    pub owner: String,
    pub cert: SyncZoneCert,
}

/// A zone's certificate for visitors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncZoneCert {
    /// The names it covers (the zone and `*.<zone>`).
    pub hostnames: Vec<String>,
    /// Chain, leaf first.
    pub cert_pem: String,
    pub key_pem: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncChallenge {
    pub key_authorization: String,
    /// Unix seconds.
    pub expires_at: i64,
}

/// Query of `GET /v1/edge/sync`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncQuery {
    /// The version the edge has (0 = none); also its acknowledgement.
    pub since: i64,
    /// The store that version is from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store: Option<String>,
    /// Seconds to hold the request when nothing changed [default 30,
    /// at most 60]; then 204.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait: Option<u64>,
}

/// `POST /v1/edge/enroll` (the token is the only credential).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EdgeEnrollRequest {
    pub token: String,
    /// CSR for the client certificate the edge syncs with.
    pub node_csr_pem: String,
    /// CSR for the server certificate agents connect to.
    pub server_csr_pem: String,
    pub server_names: Vec<String>,
}

/// `POST /v1/edge/renew`: a new client certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RenewRequest {
    pub csr_pem: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Renewed {
    pub node_cert_pem: String,
}

/// `POST /v1/edge/server-renew`: a new server certificate on the key of
/// `csr_pem`, for the names the edge enrolled with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerRenewRequest {
    pub csr_pem: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerRenewed {
    pub server_cert_pem: String,
}

/// `POST /v1/edge/agent-enrollments`: an agent's enrollment, relayed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentEnrollRequest {
    pub token: String,
    pub csr_pem: String,
}

/// Answer to `POST /v1/edge/agent-enrollments` and
/// `POST /v1/edge/agent-renewals`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentEnrolled {
    pub tunnel_id: Uuid,
    pub cert_pem: String,
}

/// `POST /v1/edge/agent-renewals`: an agent's certificate renewal,
/// relayed. The API checks `cert_pem` itself and takes the tunnel from it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentRenewRequest {
    /// The certificate the agent presented on its connection.
    pub cert_pem: String,
    /// On the key of `cert_pem`.
    pub csr_pem: String,
}

/// `PUT /v1/edge/sessions`: the agent sessions an edge has, per tunnel,
/// and each one in detail. Unknown fields are ignored.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionReport {
    pub tunnels: HashMap<Uuid, usize>,
    /// Every session; `None` when the details were too large (413) and the
    /// edge sent the counts alone. Sent also when empty, so the API tells
    /// "none" from "not reported".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sessions: Option<Vec<SessionInfo>>,
}

/// One agent session on an edge, as the edge reports it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionInfo {
    /// As in the agent's `Welcome`.
    pub id: Uuid,
    pub tunnel_id: Uuid,
    pub connector_id: Uuid,
    /// The edge's PoP.
    pub pop: String,
    /// The agent's address as the edge sees it (never from the agent).
    pub remote_addr: SocketAddr,
    /// Start, Unix seconds by the edge's clock.
    pub connected_at: i64,
    pub conn_index: u8,
    /// What the agent reported about itself.
    pub agent: AgentInfo,
    /// How the edge sees the session; left out when healthy (and in
    /// reports of older edges).
    #[serde(default, skip_serializing_if = "SessionHealth::is_healthy")]
    pub health: SessionHealth,
    /// Expiry of the agent's client certificate on this session, Unix
    /// seconds: the one it presented, or the one it renewed to over it. `0`
    /// when unknown (reports without it).
    #[serde(default)]
    pub cert_not_after: i64,
}

/// `PUT /v1/edge/stats`: an edge's counts of one closed minute. Sent again
/// until stored; the API replaces what it has for (key, PoP, minute), so a
/// resend never counts twice. Unknown fields are ignored.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatsReport {
    pub pop: String,
    /// Start of the minute, Unix seconds (a multiple of 60).
    pub minute: i64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sites: Vec<SiteMinute>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tunnels: Vec<TunnelMinute>,
    /// The relay's counts per peer edge in the minute (edges with `[relay]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relay: Vec<RelayMinute>,
    /// The relay's peers as they were when the minute was taken: only in
    /// the newest report of each batch the edge sends.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relay_peers: Vec<RelayPeerState>,
}

/// What went over the relay between this edge and one peer edge in a
/// minute, both roles (see `crate::relay::RelayCount`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayMinute {
    /// The peer's PoP.
    pub peer: String,
    /// Relayed requests the peer took.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub sent: u64,
    /// Refusals from the peer (no session, busy).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub refused: u64,
    /// Relayed requests the peer did not answer.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub failed: u64,
    /// Requests from the peer this edge took as the holder.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub served: u64,
    /// Body bytes this edge sent to the peer.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub bytes_to: u64,
    /// Body bytes this edge got from the peer.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub bytes_from: u64,
}

/// A relay peer as this edge saw it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayPeerState {
    /// The peer's PoP.
    pub peer: String,
    /// This edge has a relay connection to it.
    #[serde(default)]
    pub connected: bool,
    /// Requests failed on it in a row; it comes last for a while.
    #[serde(default)]
    pub backed_off: bool,
    /// Tunnels it holds agent sessions of, as it last reported.
    #[serde(default)]
    pub holders: u64,
}

/// A site's counts for one configured hostname entry.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteMinute {
    pub site_id: Uuid,
    /// The entry that matched (`*.example.com` for a wildcard).
    pub hostname: String,
    #[serde(flatten)]
    pub counts: SiteCounts,
    /// The minute's busiest paths, statuses, referrers, user agents and
    /// protocols (see `mycel_api::types::EdgeTop`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub top: Vec<TopMinute>,
}

/// One entry of a top list: its key and counts in the minute.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopMinute {
    pub dim: TopDim,
    pub key: String,
    #[serde(flatten)]
    pub counts: SiteCounts,
}

/// See `mycel_api::types::EdgeCounts`; zeros are left out on the wire.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteCounts {
    #[serde(default, skip_serializing_if = "is_zero")]
    pub requests: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub other: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub s2xx: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub s3xx: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub s4xx: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub s5xx: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub edge_errors: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub hit: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub stale: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub revalidated: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub miss: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub uncacheable: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub bypass: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub bytes_out: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub bytes_in: u64,
    /// Origin times as histogram counts (see `crate::stats::Times`),
    /// without trailing zeros.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub origin_time: Vec<u64>,
}

/// A tunnel's counts (see `mycel_api::types::TunnelCounts`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelMinute {
    pub tunnel_id: Uuid,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub requests: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub bytes_out: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub bytes_in: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub errors: u64,
    /// The most agent sessions at once.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub sessions: u64,
    /// Requests answered by an agent on another edge, through the relay
    /// (counted in `requests` too).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub relayed: u64,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn purges_on_the_wire() {
        let site = Uuid::nil();
        let update = SyncUpdate {
            store_id: "s".into(),
            version: 9,
            purges: vec![
                SyncPurge {
                    version: 7,
                    site,
                    what: PurgeWhat::Url("a.test/x?y=1".into()),
                },
                SyncPurge {
                    version: 8,
                    site,
                    what: PurgeWhat::Site,
                },
            ],
            ..SyncUpdate::default()
        };
        let json = serde_json::to_value(&update).unwrap();
        assert_eq!(json["purges"][0]["kind"], "url");
        assert_eq!(json["purges"][0]["value"], "a.test/x?y=1");
        assert_eq!(json["purges"][1]["kind"], "site");
        assert!(json.get("purge_all").is_none());
        let back: SyncUpdate = serde_json::from_value(json).unwrap();
        assert_eq!(back, update);
        assert!(!back.is_empty());

        // A site with the defaults left out; an unknown route target still parses.
        let site: SyncSite = serde_json::from_str(
            r#"{"id":"00000000-0000-0000-0000-000000000000","owner":"o","name":"n",
                "hostnames":[],"origin":{"http":"127.0.0.1:1"},"owner_hints":null,
                "cache":true,"routes":[{"path":"/x","target":"worker"}]}"#,
        )
        .unwrap();
        assert!(site.cache && site.cache_rules.is_empty() && site.header_rules.is_empty());
        assert_eq!(site.routes.len(), 1);
        assert_eq!(
            site.routes[0].target,
            mycel_api::types::RouteTarget::Unknown
        );

        // Redirects and rewrites with keys from a newer Mycel still parse.
        let site: SyncSite = serde_json::from_str(
            r#"{"id":"00000000-0000-0000-0000-000000000000","owner":"o","name":"n",
                "hostnames":[],"owner_hints":null,"cache":true,
                "redirects":[{"source":"/a","destination":"/b","statusCode":301}],
                "rewrites":[{"source":"/c","destination":"/d","extra":1}]}"#,
        )
        .unwrap();
        assert_eq!(site.redirects[0].status_code(), 307);
        assert_eq!(site.rewrites[0].destination, "/d");
    }

    /// Fallback origins and access rules: left out when none (older edges
    /// and newer ones read the same sync); a newer API's rules parse,
    /// and one this edge cannot read at all is dropped, never the site.
    #[test]
    fn fallbacks_and_access_rules_on_the_wire() {
        use mycel_api::types::AccessAction;

        let old: SyncSite = serde_json::from_str(
            r#"{"id":"00000000-0000-0000-0000-000000000000","owner":"o","name":"n",
                "hostnames":[],"origin":{"http":"127.0.0.1:1"},"owner_hints":null,
                "cache":true}"#,
        )
        .unwrap();
        assert!(old.fallback_origins.is_empty() && old.rules.is_empty());
        let json = serde_json::to_value(&old).unwrap();
        assert!(json.get("fallback_origins").is_none() && json.get("rules").is_none());

        let newer: SyncSite = serde_json::from_str(
            r#"{"id":"00000000-0000-0000-0000-000000000000","owner":"o","name":"n",
                "hostnames":[],"origin":{"http":"127.0.0.1:1"},"owner_hints":null,
                "cache":true,
                "fallback_origins":[{"https":"b.test:443"},
                    {"tunnel":"00000000-0000-0000-0000-000000000001"}],
                "rules":[{"path":"/login","action":"rate_limit",
                          "rate":{"requests":10,"period":60}},
                         {"action":"challenge","future":1},
                         {"path":7,"action":"block"},
                         {"action":"rate_limit","rate":{"requests":1,"period":1,"burst":3}},
                         {"countries":["XX"],"action":"block"}]}"#,
        )
        .unwrap();
        assert_eq!(
            newer.fallback_origins,
            [
                SyncOrigin::Https("b.test:443".into()),
                SyncOrigin::Tunnel(Uuid::from_u128(1))
            ]
        );
        // The one with a number for a path is dropped.
        assert_eq!(newer.rules.len(), 4);
        assert_eq!(newer.rules[0].unknown(), None);
        assert_eq!(newer.rules[1].action, AccessAction::Unknown);
        assert!(newer.rules[1].unknown().is_some());
        assert!(newer.rules[2].unknown().is_some(), "unknown rate field");
        assert_eq!(newer.rules[3].countries, ["XX"]);
        // Written back as they came (the edge's disk copy).
        let back: SyncSite = serde_json::from_value(serde_json::to_value(&newer).unwrap()).unwrap();
        assert_eq!(back, newer);
    }

    /// A report with a top list of a dimension this API does not know (a
    /// newer edge) still parses: the entry reads as `Unknown`, the rest
    /// counts.
    #[test]
    fn stats_report_with_a_newer_top_dim() {
        let report: StatsReport = serde_json::from_str(
            r#"{"pop":"pop-3","minute":60,"sites":[{"site_id":"00000000-0000-0000-0000-000000000001",
                "hostname":"example.com","requests":3,"top":[
                {"dim":"path","key":"/","requests":2},
                {"dim":"from_the_future","key":"x","requests":3},
                {"dim":"agent","key":"curl","requests":3}]}]}"#,
        )
        .unwrap();
        let dims: Vec<_> = report.sites[0].top.iter().map(|t| t.dim).collect();
        assert_eq!(dims, [TopDim::Path, TopDim::Unknown, TopDim::Agent]);
        assert_eq!(report.sites[0].top[2].counts.requests, 3);
    }

    #[test]
    fn branding_on_the_wire() {
        use crate::store::Branding;

        // An update from an API without branding still parses, and a newer
        // one's field is left out when unset.
        let old: SyncUpdate =
            serde_json::from_str(r#"{"store_id":"s","version":3,"full":false}"#).unwrap();
        assert_eq!(old.branding, None);
        assert!(
            serde_json::to_value(&old)
                .unwrap()
                .get("branding")
                .is_none()
        );

        let update = SyncUpdate {
            store_id: "s".into(),
            version: 4,
            branding: Some(Branding {
                operator: "Example CDN".into(),
                help_url: None,
            }),
            ..SyncUpdate::default()
        };
        assert!(!update.is_empty());
        let json = serde_json::to_value(&update).unwrap();
        assert_eq!(
            json["branding"],
            serde_json::json!({"operator": "Example CDN"})
        );
        assert_eq!(serde_json::from_value::<SyncUpdate>(json).unwrap(), update);
    }

    #[test]
    fn zones_on_the_wire() {
        let none: SyncUpdate =
            serde_json::from_str(r#"{"store_id":"s","version":3,"full":false}"#).unwrap();
        assert!(none.zones.is_empty() && none.gone_zones.is_empty() && none.is_empty());
        // Unknown fields are ignored.
        let _: SyncUpdate =
            serde_json::from_str(r#"{"store_id":"s","version":3,"full":false,"newer":[{"id":1}]}"#)
                .unwrap();

        let zone = SyncZone {
            id: Uuid::nil(),
            name: "example.com".into(),
            owner: "o".into(),
            enabled: true,
            cert: None,
        };
        let update = SyncUpdate {
            store_id: "s".into(),
            version: 4,
            zones: vec![zone.clone()],
            ..SyncUpdate::default()
        };
        assert!(!update.is_empty());
        let json = serde_json::to_value(&update).unwrap();
        assert!(json["zones"][0].get("cert").is_none());
        assert!(json.get("gone_zones").is_none());
        assert_eq!(serde_json::from_value::<SyncUpdate>(json).unwrap(), update);
        let gone = SyncUpdate {
            gone_zones: vec![zone.id],
            ..SyncUpdate::default()
        };
        assert!(!gone.is_empty());
        // Without zones, nothing about them on the wire.
        let json = serde_json::to_value(SyncUpdate::default()).unwrap();
        assert!(json.get("zones").is_none() && json.get("gone_zones").is_none());
        assert!(json.get("retired_zone_certs").is_none());
        assert!(json.get("gone_retired_zone_certs").is_none());

        let retired = SyncUpdate {
            retired_zone_certs: vec![SyncRetiredZoneCert {
                zone_id: Uuid::nil(),
                name: "example.com".into(),
                owner: "o".into(),
                cert: SyncZoneCert {
                    hostnames: vec!["example.com".into()],
                    cert_pem: "CERT".into(),
                    key_pem: "KEY".into(),
                },
            }],
            ..SyncUpdate::default()
        };
        assert!(!retired.is_empty());
        let json = serde_json::to_value(&retired).unwrap();
        assert_eq!(json["retired_zone_certs"][0]["owner"], "o");
        assert_eq!(serde_json::from_value::<SyncUpdate>(json).unwrap(), retired);
        let gone = SyncUpdate {
            gone_retired_zone_certs: vec![Uuid::nil()],
            ..SyncUpdate::default()
        };
        assert!(!gone.is_empty());
    }

    #[test]
    fn mesh_on_the_wire() {
        let old: SyncEdge = serde_json::from_str(
            r#"{"pop":"pop-a","address":"192.0.2.1:443","server_name":"a.edge.test"}"#,
        )
        .unwrap();
        assert_eq!(old.mesh, None);
        let json = serde_json::to_value(&old).unwrap();
        assert!(json.get("mesh").is_none());
        // Fields from a newer API are ignored.
        let newer: SyncEdge = serde_json::from_str(
            r#"{"pop":"pop-a","address":"192.0.2.1:443","server_name":"a.edge.test",
                "mesh":{"address":"fe80::1","newer":1},"newer":true}"#,
        )
        .unwrap();
        assert_eq!(newer.mesh.as_ref().unwrap().address, "fe80::1");
        assert_eq!(newer.mesh.as_ref().unwrap().public_key, None);

        let edge = SyncEdge {
            mesh: Some(SyncMesh {
                address: "fe80::1".into(),
                public_key: Some("a2V5".into()),
                endpoint_v6: Some("[2001:db8::7]:9535".into()),
                endpoint_v4: None,
            }),
            ..old.clone()
        };
        let update = SyncUpdate {
            store_id: "s".into(),
            version: 5,
            edges: Some(vec![edge.clone(), old.clone()]),
            ..SyncUpdate::default()
        };
        let json = serde_json::to_value(&update).unwrap();
        assert_eq!(json["edges"][0]["mesh"]["address"], "fe80::1");
        assert!(json["edges"][0]["mesh"].get("endpoint_v4").is_none());
        assert!(json["edges"][1].get("mesh").is_none());
        assert_eq!(serde_json::from_value::<SyncUpdate>(json).unwrap(), update);

        // Agents never see it.
        assert_eq!(edge.to_info(), old.to_info());
        assert_eq!(
            serde_json::to_value(edge.to_info()).unwrap(),
            serde_json::to_value(old.to_info()).unwrap()
        );
    }
}
