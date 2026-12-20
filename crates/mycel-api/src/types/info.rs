//! `GET /v1/info` (any valid token): what this Mycel is and runs, for
//! clients that adapt to it instead of probing routes or copying its
//! configuration.

use std::net::{Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

/// The version of the API's routes and bodies. Grows only with an
/// incompatible change; additions show up in [`Info::features`].
pub const API_VERSION: u32 = 1;

/// Names in [`Info::features`].
pub mod features {
    /// `PUT /v1/zones/{zone}` and the zone routes.
    pub const ZONES: &str = "zones";
    /// Frozen and paused owners (`PUT /v1/owners/{owner}/state`).
    pub const OWNER_STATE: &str = "owner_state";
    /// Limits per owner (`PUT /v1/owners/{owner}/limits`).
    pub const OWNER_LIMITS: &str = "owner_limits";
    /// The events feed (`GET /v1/events`).
    pub const EVENTS: &str = "events";
    /// The operator's name and help link on the edges' own pages.
    pub const BRANDING: &str = "branding";
    /// Pages: static files uploaded to sites.
    pub const PAGES: &str = "pages";
    /// Tunnels to origins without a public address.
    pub const TUNNELS: &str = "tunnels";
}

/// The answer of `GET /v1/info`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Info {
    /// The server's version.
    pub version: String,
    /// [`API_VERSION`] of the server.
    pub api_version: u32,
    /// What the server offers beyond the basic routes (see [`features`]);
    /// a client ignores names it does not know.
    #[serde(default)]
    pub features: Vec<String>,
    /// Who runs this Mycel, as its edges' own pages name it (`operator` in
    /// mycel.toml).
    pub operator: String,
    /// Where visitors and site owners get help (`help_url` in mycel.toml).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub help_url: Option<String>,
    #[serde(default)]
    pub edges: InfoEdges,
    #[serde(default)]
    pub acme: InfoAcme,
}

impl Info {
    /// Whether the server offers `feature` (one of [`features`]).
    pub fn has(&self, feature: &str) -> bool {
        self.features.iter().any(|f| f == feature)
    }
}

/// Where visitors' DNS points to reach the edges (`[public]` in
/// mycel.toml): A and AAAA records with these addresses, or a CNAME to the
/// target zone.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InfoEdges {
    #[serde(default)]
    pub ipv4: Vec<Ipv4Addr>,
    #[serde(default)]
    pub ipv6: Vec<Ipv6Addr>,
    /// A name whose records lead to the edges, for CNAMEs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_zone: Option<String>,
}

/// Certificates for visitors.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InfoAcme {
    /// The zone DNS-01 challenges are answered in (`[acme.dns01] zone`):
    /// `_acme-challenge.<name>` of a wildcard name points there with a
    /// CNAME. None without DNS-01.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge_zone: Option<String>,
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn info_reads_with_the_minimum() {
        let info: Info = serde_json::from_value(json!({
            "version": "0.1.0",
            "api_version": 1,
            "operator": "Mycel",
            "features": [features::EVENTS, "from_a_newer_server"]
        }))
        .unwrap();
        assert!(info.has(features::EVENTS) && !info.has(features::PAGES));
        assert_eq!(info.edges, InfoEdges::default());
        assert_eq!(info.acme.challenge_zone, None);
        let edges: InfoEdges = serde_json::from_value(json!({
            "ipv4": ["192.0.2.1"],
            "ipv6": ["2001:db8::1"],
            "target_zone": "edge.example.net"
        }))
        .unwrap();
        assert_eq!(edges.ipv4, [Ipv4Addr::new(192, 0, 2, 1)]);
        assert_eq!(edges.ipv6, ["2001:db8::1".parse::<Ipv6Addr>().unwrap()]);
    }
}
