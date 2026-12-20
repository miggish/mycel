//! Tunnels (origins reached through `hypha` agents) and their one-time
//! enrollment tokens.

use std::net::SocketAddr;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// A tunnel as the API shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tunnel {
    pub id: Uuid,
    pub owner: String,
    pub name: String,
    pub enabled: bool,
    /// Last time an agent enrolled; `null` = never.
    pub enrolled_at: Option<i64>,
    /// Unused, unexpired enrollment tokens.
    pub pending_enrollments: u64,
    /// Names of the sites with this tunnel as origin.
    pub sites: Vec<String>,
    /// Agent sessions on the edge in the API's process and the remote edges
    /// that report them; absent while none does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connections: Option<usize>,
    /// Agents (distinct connectors) on the edges that report sessions in
    /// detail (see `…/connectors`); absent while no edge reports them (no
    /// edge runs in the API's process and the remote ones send counts only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connectors: Option<usize>,
    pub created_at: i64,
    pub updated_at: i64,
}

/// Fields to change; absent ones stay.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TunnelPatch {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
}

/// A new enrollment token, shown once.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Enrollment {
    pub token: String,
    pub expires_at: i64,
}

/// A new enrollment token (shown once) and the edge details for
/// `hypha enroll`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentInfo {
    #[serde(flatten)]
    pub enrollment: Enrollment,
    /// For `hypha enroll --server-name`, when known.
    pub server_name: Option<String>,
    /// For `hypha enroll --edge-ca`, once the CAs exist.
    pub edge_ca_pem: Option<String>,
    /// Everything for `hypha enroll <tunnel_token>` in one string: where
    /// to connect, the edge CA's fingerprint and `token`. Absent until the
    /// CAs exist and the API knows an endpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tunnel_token: Option<String>,
}

/// `POST /v1/owners/{owner}/tunnels`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewTunnel {
    pub name: String,
}

/// A new tunnel with its first enrollment token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreatedTunnel {
    pub tunnel: Tunnel,
    pub enrollment: EnrollmentInfo,
}

/// `POST /v1/owners/{owner}/tunnels/{tunnel}/move` (admin): hands the tunnel
/// and the sites that use it to another owner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TunnelMove {
    pub to: String,
}

/// What an agent reports about itself.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentInfo {
    /// Version of the agent, e.g. `0.1.0`.
    pub version: String,
    /// Name of its host; empty when the agent could not tell.
    pub hostname: String,
    /// Operating system (`linux`, `macos`, …).
    pub os: String,
    /// CPU architecture (`x86_64`, `aarch64`, …).
    pub arch: String,
}

/// `GET /v1/owners/{owner}/tunnels/{tunnel}/connectors`: the agents
/// connected to a tunnel, across the edges.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelConnectors {
    /// Oldest first.
    pub connectors: Vec<Connector>,
    /// Which edges the list covers.
    pub edges: EdgeCoverage,
}

/// One agent process (its `connector_id`) and its sessions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Connector {
    pub connector_id: Uuid,
    /// What the agent reported about itself; Mycel always sets it.
    pub agent: Option<AgentInfo>,
    /// Its oldest session's start.
    pub connected_at: i64,
    /// Oldest first.
    pub sessions: Vec<ConnectorSession>,
}

/// One connection of a [`Connector`] to an edge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectorSession {
    /// As the agent logs it (`Welcome`).
    pub session_id: Uuid,
    /// The edge's PoP.
    pub pop: String,
    /// The edge; `null` for the edge in the API's process.
    pub edge_id: Option<Uuid>,
    /// The agent's address as the edge sees it.
    pub remote_addr: SocketAddr,
    /// Start, by the edge's clock.
    pub connected_at: i64,
    /// Index of the connection among the agent's connections to this edge.
    pub conn_index: u8,
    /// As this edge sees it; left out when healthy (and by older edges).
    #[serde(default, skip_serializing_if = "SessionHealth::is_healthy")]
    pub health: SessionHealth,
    /// Expiry of the client certificate this edge holds for the session (the
    /// one the session started with, or the one the agent renewed to over
    /// it), Unix seconds; left out when the edge does not report it. The
    /// agent's own certificate is newer until it replaced the session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_not_after: Option<i64>,
}

impl Connector {
    /// The newest certificate expiry among the sessions; `None` when no edge
    /// reports it.
    pub fn cert_not_after(&self) -> Option<i64> {
        self.sessions.iter().filter_map(|s| s.cert_not_after).max()
    }
}

/// How an edge sees a connector's health: what the agent reports about
/// its local services, and the edge's own back-off after failed requests.
/// Requests go elsewhere while another connector is healthy.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionHealth {
    /// Ingress rules whose health check fails, as the agent reports them
    /// (`hostname path`, `*` and `/*` for any; hypha's `health`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failing: Vec<String>,
    /// The edge skips the connector until then (Unix seconds): its origin
    /// was unreachable or slow.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backoff_until: Option<i64>,
}

impl SessionHealth {
    pub fn is_healthy(&self) -> bool {
        self.failing.is_empty() && self.backoff_until.is_none()
    }
}

/// The edges a [`TunnelConnectors`] covers. With `missing` empty the list
/// is complete: no connector there means none is connected.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeCoverage {
    /// Edges with a tunnel listener the API knows.
    pub known: usize,
    /// Of those, the ones whose sessions the API has: the edge in its
    /// process and remote edges with a fresh, detailed report.
    pub reporting: usize,
    /// PoPs of the known edges that are not reporting (down, cut off, or
    /// with counts alone), sorted.
    pub missing: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A healthy session has no `health`; reports of older edges (without
    /// it) read as healthy.
    #[test]
    fn session_health_on_the_wire() {
        let session = ConnectorSession {
            session_id: Uuid::nil(),
            pop: "pop-a".into(),
            edge_id: None,
            remote_addr: "[2001:db8::10]:51234".parse().unwrap(),
            connected_at: 1,
            conn_index: 0,
            health: SessionHealth::default(),
            cert_not_after: None,
        };
        let json = serde_json::to_value(&session).unwrap();
        assert_eq!(json.get("health"), None);
        assert_eq!(json.get("cert_not_after"), None);
        let back: ConnectorSession = serde_json::from_value(json).unwrap();
        assert_eq!(back, session);

        let sick = ConnectorSession {
            health: SessionHealth {
                failing: vec!["app.example.com /api/*".into()],
                backoff_until: None,
            },
            ..session
        };
        let json = serde_json::to_value(&sick).unwrap();
        assert_eq!(
            json["health"],
            serde_json::json!({"failing": ["app.example.com /api/*"]})
        );
        assert!(!sick.health.is_healthy());
        let backed_off = SessionHealth {
            failing: Vec::new(),
            backoff_until: Some(60),
        };
        assert_eq!(
            serde_json::to_value(&backed_off).unwrap(),
            serde_json::json!({"backoff_until": 60})
        );
    }
}
