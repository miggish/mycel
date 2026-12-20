//! The socket protocol between anasto and mycel: line-delimited JSON, one
//! exchange per connection.
//!
//! 1. anasto writes a [`Hello`] (its public key and listen port).
//! 2. mycel writes one [`DesiredState`] line, or closes its write side (EOF: it only wanted the
//!    key).
//! 3. anasto applies the state and answers with a [`Reply`], then closes.
//!
//! Unknown fields are ignored on both sides (no `deny_unknown_fields`), so
//! either side can be newer. mycel keeps its own copy of these types; both
//! test against the same JSON literals.

use std::{
    collections::HashSet,
    net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
};

use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::Key;

/// What anasto writes first on every connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hello {
    /// This node's WireGuard public key (base64).
    pub public_key: String,
    /// The UDP port `mycel-mesh` listens on.
    pub port: u16,
}

/// The full mesh as mycel wants it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesiredState {
    /// This node's own mesh address, in fe80::/64 without a zone.
    pub address: String,
    /// The other edges. An empty list leaves the peers as they are (see
    /// [`Desired::peers`]).
    #[serde(default)]
    pub peers: Vec<PeerSpec>,
}

/// One peer of [`DesiredState`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerSpec {
    /// Its PoP, for logs only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pop: Option<String>,
    /// Its mesh address in fe80::/64; becomes its only allowed IP (/128).
    pub address: String,
    /// Its WireGuard public key (base64).
    pub public_key: String,
    /// `[ip]:port`, tried first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint_v6: Option<String>,
    /// `ip:port`, when IPv6 gets no handshake.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint_v4: Option<String>,
}

/// anasto's answer to a [`DesiredState`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reply {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl Reply {
    /// `{"ok":true}`.
    pub fn ok() -> Self {
        Self {
            ok: true,
            error: None,
        }
    }

    /// `{"ok":false,"error":…}`.
    pub fn error(error: impl Into<String>) -> Self {
        Self {
            ok: false,
            error: Some(error.into()),
        }
    }
}

/// A [`DesiredState`] after validation: what anasto applies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Desired {
    /// This node's mesh address.
    pub address: Ipv6Addr,
    /// The peers to have, `None` for "leave the peers alone": mycel sent
    /// an empty list, or none of its entries was a valid peer other than
    /// this node. A real mesh always has other edges, so an empty list
    /// is far more likely a half-loaded edge list than the wish to drop
    /// every peer; dropping them would cut the mesh.
    pub peers: Option<Vec<Peer>>,
}

/// A validated peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    pub pop: Option<String>,
    pub address: Ipv6Addr,
    pub public_key: Key,
    pub endpoints: Endpoints,
}

/// A peer's endpoint pair, as mycel last sent it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Endpoints {
    pub v6: Option<SocketAddrV6>,
    pub v4: Option<SocketAddrV4>,
}

impl Endpoints {
    /// The endpoint to set first: IPv6 when there is one.
    pub fn preferred(&self) -> Option<SocketAddr> {
        self.v6.map(SocketAddr::V6).or(self.v4.map(SocketAddr::V4))
    }
}

/// fe80::/64, the network part.
const PREFIX: u128 = 0xfe80 << 112;
/// The interface ID of an address in fe80::/64.
const HOST_MASK: u128 = u64::MAX as u128;

/// `address` as a mesh address: in fe80::/64 (without a zone), not fe80::
/// itself. Same rule as mycel's `mesh::parse_address`.
pub fn parse_address(address: &str) -> Result<Ipv6Addr, String> {
    let ip: Ipv6Addr = address
        .trim()
        .parse()
        .map_err(|_| format!("mesh address {address:?} is not an IPv6 address"))?;
    let bits = u128::from(ip);
    if bits & !HOST_MASK != PREFIX {
        return Err(format!("mesh address {address:?} is not in fe80::/64"));
    }
    if bits & HOST_MASK == 0 {
        return Err(format!("mesh address {address:?} has no interface ID"));
    }
    Ok(ip)
}

/// A WireGuard public key: standard base64 of 32 bytes, not all zero.
pub fn parse_public_key(key: &str) -> Result<Key, String> {
    let bytes = STANDARD
        .decode(key)
        .map_err(|_| "public key is not base64".to_owned())?;
    let key: Key = bytes
        .try_into()
        .map_err(|bytes: Vec<u8>| format!("public key has {} bytes, not 32", bytes.len()))?;
    if key == [0; 32] {
        return Err("public key is all zero".into());
    }
    Ok(key)
}

/// An `ip:port` endpoint, IPv6 if `v6` else IPv4, port not 0. Loopback and
/// the like are allowed: the worst a bad endpoint does is send handshakes
/// nowhere.
fn parse_endpoint(endpoint: &str, v6: bool) -> Result<SocketAddr, String> {
    let addr: SocketAddr = endpoint
        .parse()
        .map_err(|_| format!("endpoint {endpoint:?} is not ip:port"))?;
    if addr.is_ipv6() != v6 {
        let family = if v6 { "IPv6" } else { "IPv4" };
        return Err(format!("endpoint {endpoint:?} is not {family}"));
    }
    if addr.port() == 0 {
        return Err(format!("endpoint {endpoint:?}: port 0"));
    }
    Ok(addr)
}

impl PeerSpec {
    /// This entry as a [`Peer`], or why it is invalid.
    pub fn validate(&self) -> Result<Peer, String> {
        let address = parse_address(&self.address)?;
        let public_key = parse_public_key(&self.public_key)?;
        let v6 = match &self.endpoint_v6 {
            Some(endpoint) => match parse_endpoint(endpoint, true)? {
                // Rust's parser never yields a scope ID; drop flow info too.
                SocketAddr::V6(addr) => Some(SocketAddrV6::new(*addr.ip(), addr.port(), 0, 0)),
                SocketAddr::V4(_) => None,
            },
            None => None,
        };
        let v4 = match &self.endpoint_v4 {
            Some(endpoint) => match parse_endpoint(endpoint, false)? {
                SocketAddr::V4(addr) => Some(addr),
                SocketAddr::V6(_) => None,
            },
            None => None,
        };
        Ok(Peer {
            pop: self.pop.clone(),
            address,
            public_key,
            endpoints: Endpoints { v6, v4 },
        })
    }

    /// A name for logs: the PoP, else the address as sent.
    fn label(&self) -> &str {
        self.pop.as_deref().unwrap_or(&self.address)
    }
}

impl DesiredState {
    /// Checks the state against this node's public key. An invalid own
    /// address fails the whole request; invalid peers are skipped with a
    /// warning, as are this node itself (by key or by address) and repeats
    /// of a key or an address already taken by an earlier entry. A list
    /// with no peer left counts as empty (see [`Desired::peers`]).
    pub fn validate(&self, own_key: &Key) -> Result<Desired, String> {
        let address = parse_address(&self.address)?;
        let mut keys = HashSet::new();
        let mut addresses = HashSet::from([address]);
        let mut peers = Vec::with_capacity(self.peers.len());
        for spec in &self.peers {
            let peer = match spec.validate() {
                Ok(peer) => peer,
                Err(err) => {
                    warn!(peer = spec.label(), error = %err, "invalid mesh peer skipped");
                    continue;
                }
            };
            if &peer.public_key == own_key {
                continue;
            }
            if peer.address == address {
                warn!(peer = spec.label(), address = %peer.address, "mesh peer with this node's address skipped");
                continue;
            }
            if !keys.insert(peer.public_key) {
                warn!(
                    peer = spec.label(),
                    "mesh peer with a repeated public key skipped"
                );
                continue;
            }
            if !addresses.insert(peer.address) {
                warn!(peer = spec.label(), address = %peer.address, "mesh peer with a repeated address skipped");
                continue;
            }
            peers.push(peer);
        }
        Ok(Desired {
            address,
            peers: (!peers.is_empty()).then_some(peers),
        })
    }
}

/// `ip/prefix_len` of a peer's only allowed IP.
pub fn allowed_ip(address: Ipv6Addr) -> (IpAddr, u8) {
    (IpAddr::V6(address), 128)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The request literal mycel's tests use too.
    const REQUEST: &str = r#"{"address":"fe80::1:1","peers":[{"pop":"pop-2","address":"fe80::2:1","public_key":"CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk=","endpoint_v6":"[2001:db8::9]:9535","endpoint_v4":"192.0.2.9:9535"}]}"#;

    fn key(byte: u8) -> String {
        STANDARD.encode([byte; 32])
    }

    fn spec(address: &str, byte: u8) -> PeerSpec {
        PeerSpec {
            pop: None,
            address: address.into(),
            public_key: key(byte),
            endpoint_v6: None,
            endpoint_v4: None,
        }
    }

    #[test]
    fn literals() {
        let state: DesiredState = serde_json::from_str(REQUEST).unwrap();
        assert_eq!(state.address, "fe80::1:1");
        assert_eq!(
            state.peers,
            vec![PeerSpec {
                pop: Some("pop-2".into()),
                address: "fe80::2:1".into(),
                public_key: key(9),
                endpoint_v6: Some("[2001:db8::9]:9535".into()),
                endpoint_v4: Some("192.0.2.9:9535".into()),
            }]
        );
        let desired = state.validate(&[7; 32]).unwrap();
        let peers = desired.peers.unwrap();
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].public_key, [9; 32]);
        assert_eq!(
            peers[0].endpoints.preferred(),
            Some("[2001:db8::9]:9535".parse().unwrap())
        );

        let hello = Hello {
            public_key: STANDARD.encode([7u8; 32]),
            port: 9535,
        };
        assert_eq!(
            serde_json::to_string(&hello).unwrap(),
            r#"{"public_key":"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=","port":9535}"#
        );
        assert_eq!(
            serde_json::to_string(&Reply::ok()).unwrap(),
            r#"{"ok":true}"#
        );
        assert_eq!(
            serde_json::to_string(&Reply::error("no")).unwrap(),
            r#"{"ok":false,"error":"no"}"#
        );
    }

    #[test]
    fn unknown_fields_and_optionals() {
        let state: DesiredState = serde_json::from_str(
            r#"{"address":"fe80::1","new":1,"peers":[{"address":"fe80::2","public_key":"CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk=","later":true}]}"#,
        )
        .unwrap();
        let peer = state.peers[0].validate().unwrap();
        assert_eq!(peer.pop, None);
        assert_eq!(peer.endpoints, Endpoints::default());
        assert_eq!(peer.endpoints.preferred(), None);
        // No peers field: same as an empty list.
        let state: DesiredState = serde_json::from_str(r#"{"address":"fe80::1"}"#).unwrap();
        assert_eq!(state.validate(&[7; 32]).unwrap().peers, None);
        assert!(serde_json::from_str::<DesiredState>(r#"{"peers":[]}"#).is_err());
        let hello: Hello =
            serde_json::from_str(r#"{"public_key":"k","port":1,"extra":"x"}"#).unwrap();
        assert_eq!(hello.port, 1);
    }

    #[test]
    fn addresses() {
        assert_eq!(parse_address("fe80::1:1").unwrap().to_string(), "fe80::1:1");
        for bad in [
            "fe80::",
            "fe80:0:0:1::1",
            "fe81::1",
            "2001:db8::1",
            "fe80::1%mycel-mesh",
            "10.0.0.1",
            "",
        ] {
            assert!(parse_address(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn public_keys() {
        assert_eq!(parse_public_key(&key(7)), Ok([7; 32]));
        assert!(parse_public_key(&key(0)).is_err());
        assert!(parse_public_key(&STANDARD.encode([7u8; 31])).is_err());
        assert!(parse_public_key(&STANDARD.encode([7u8; 33])).is_err());
        assert!(parse_public_key(key(7).trim_end_matches('=')).is_err());
        assert!(parse_public_key("not base64!").is_err());
    }

    #[test]
    fn endpoints() {
        let mut peer = spec("fe80::2", 2);
        peer.endpoint_v6 = Some("[::1]:19535".into());
        peer.endpoint_v4 = Some("127.0.0.1:19535".into());
        let valid = peer.validate().unwrap();
        assert_eq!(valid.endpoints.v6, Some("[::1]:19535".parse().unwrap()));
        assert_eq!(valid.endpoints.v4, Some("127.0.0.1:19535".parse().unwrap()));
        for (v6, v4) in [
            (Some("192.0.2.1:9535"), None),
            (None, Some("[2001:db8::1]:9535")),
            (Some("[2001:db8::1]:0"), None),
            (None, Some("192.0.2.1:0")),
            (Some("[2001:db8::1]"), None),
            (None, Some("edge.example.com:9535")),
        ] {
            peer.endpoint_v6 = v6.map(Into::into);
            peer.endpoint_v4 = v4.map(Into::into);
            assert!(peer.validate().is_err(), "{v6:?} {v4:?}");
        }
    }

    #[test]
    fn skips() {
        let own = [1; 32];
        let mut bad_endpoint = spec("fe80::7", 7);
        bad_endpoint.endpoint_v4 = Some("[::1]:1".into());
        let state = DesiredState {
            address: "fe80::1".into(),
            peers: vec![
                spec("fe80::2", 2),
                // Ourselves, by key and by address.
                spec("fe80::9", 1),
                spec("fe80::1", 3),
                // Repeats of an earlier key or address.
                spec("fe80::4", 2),
                spec("fe80::2", 5),
                // Invalid.
                spec("2001:db8::6", 6),
                bad_endpoint,
                PeerSpec {
                    public_key: "short".into(),
                    ..spec("fe80::8", 8)
                },
                spec("fe80::a", 10),
            ],
        };
        let desired = state.validate(&own).unwrap();
        assert_eq!(desired.address, "fe80::1".parse::<Ipv6Addr>().unwrap());
        let kept: Vec<_> = desired
            .peers
            .unwrap()
            .iter()
            .map(|peer| (peer.address.to_string(), peer.public_key[0]))
            .collect();
        assert_eq!(
            kept,
            [("fe80::2".to_owned(), 2), ("fe80::a".to_owned(), 10)]
        );
        // A bad own address fails the request.
        let bad = DesiredState {
            address: "2001:db8::1".into(),
            peers: vec![spec("fe80::2", 2)],
        };
        assert!(bad.validate(&own).is_err());
        // Only ourselves and invalid entries: like an empty list.
        let nothing = DesiredState {
            address: "fe80::1".into(),
            peers: vec![spec("fe80::9", 1), spec("2001:db8::6", 6)],
        };
        assert_eq!(nothing.validate(&own).unwrap().peers, None);
    }
}
