//! The WireGuard mesh between the edges (`mycel-mesh`): every node has its own
//! key pair (the private key never leaves the node), a link-local address
//! in fe80::/64 the API hands out (or an admin sets), and up to two unicast
//! endpoints (IPv6 preferred, IPv4 as the fallback). The API keeps them per
//! node and sends them to every edge with the edge list
//! ([`SyncEdge::mesh`](crate::sync::SyncEdge::mesh)).
//!
//! Do not use the host's anycast addresses as endpoints: a peer must reach
//! this node itself.

use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6},
    path::Path,
    time::Duration,
};

use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
};

use crate::{
    config::MeshConfig,
    sync::{MeshReport, SyncEdge},
};

/// UDP port of `mycel-mesh` unless anasto is started with another `--port` (not
/// WireGuard's usual 51820, which another tunnel on the host may hold). Mycel takes the
/// real one from anasto's hello.
pub const DEFAULT_PORT: u16 = 9535;

/// fe80::/64, the network part.
const PREFIX: u128 = 0xfe80 << 112;
/// The interface ID of an address in fe80::/64.
const HOST_MASK: u128 = u64::MAX as u128;

/// `address` as a mesh address: in fe80::/64 (without a zone), not fe80::
/// itself. Compare and store its canonical form (`to_string()`).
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

/// fe80::`n`.
pub fn nth_address(n: u64) -> Ipv6Addr {
    Ipv6Addr::from(PREFIX | u128::from(n))
}

/// The first of fe80::1, fe80::2, … that is not in `used`.
pub fn next_free(used: impl IntoIterator<Item = Ipv6Addr>) -> Ipv6Addr {
    let used: HashSet<Ipv6Addr> = used.into_iter().collect();
    (1..=u64::MAX)
        .map(nth_address)
        .find(|address| !used.contains(address))
        .expect("fewer than 2^64 addresses are in use")
}

/// A WireGuard public key: standard base64 of 32 bytes, not all zero.
pub fn check_public_key(key: &str) -> Result<(), String> {
    let bytes = STANDARD
        .decode(key)
        .map_err(|_| "public key is not base64".to_owned())?;
    if bytes.len() != 32 {
        return Err(format!(
            "public key has {} bytes, a WireGuard key has 32",
            bytes.len()
        ));
    }
    if bytes.iter().all(|&b| b == 0) {
        return Err("public key is all zero".into());
    }
    Ok(())
}

/// An IPv6 address peers can reach this node on: unicast, not loopback,
/// link-local or IPv4-mapped.
pub fn check_unicast_v6(ip: Ipv6Addr) -> Result<(), String> {
    let bad = if ip.is_unspecified() {
        Some("unspecified")
    } else if ip.is_loopback() {
        Some("loopback")
    } else if ip.is_multicast() {
        Some("multicast")
    } else if ip.is_unicast_link_local() {
        Some("link-local")
    } else if ip.to_ipv4_mapped().is_some() {
        Some("IPv4-mapped")
    } else {
        None
    };
    match bad {
        Some(what) => Err(format!("{ip} is {what}, not a unicast address")),
        None => Ok(()),
    }
}

/// An IPv4 address peers can reach this node on: unicast, not loopback or
/// link-local.
pub fn check_unicast_v4(ip: Ipv4Addr) -> Result<(), String> {
    let bad = if ip.is_unspecified() {
        Some("unspecified")
    } else if ip.is_loopback() {
        Some("loopback")
    } else if ip.is_multicast() {
        Some("multicast")
    } else if ip.is_broadcast() {
        Some("broadcast")
    } else if ip.is_link_local() {
        Some("link-local")
    } else {
        None
    };
    match bad {
        Some(what) => Err(format!("{ip} is {what}, not a unicast address")),
        None => Ok(()),
    }
}

/// The first line anasto (the mesh daemon, which makes the key pair and
/// owns `mycel-mesh`) writes on a connection. Unknown fields are ignored.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Hello {
    /// Its WireGuard public key (base64).
    pub public_key: String,
    /// The UDP port `mycel-mesh` listens on.
    pub port: u16,
}

/// The mesh state this node wants: what mycel hands to anasto after the
/// hello. Anasto keeps the last one it applied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Desired {
    /// This node's own mesh address (fe80::/64).
    pub address: String,
    /// The other edges that have a key, by PoP.
    pub peers: Vec<Peer>,
}

/// An edge in the mesh, as anasto needs it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Peer {
    pub pop: String,
    pub address: String,
    /// Its WireGuard public key (base64).
    pub public_key: String,
    /// `[ip]:port`, tried first.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoint_v6: Option<String>,
    /// `ip:port`, the fallback.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoint_v4: Option<String>,
}

/// Anasto's answer to the desired state. Unknown fields are ignored.
#[derive(Debug, Clone, Deserialize)]
struct Reply {
    ok: bool,
    #[serde(default)]
    error: Option<String>,
}

/// The longest line read from anasto.
const MAX_LINE: u64 = 64 * 1024;
/// How long one exchange with anasto may take.
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(5);

/// The state edge `pop` wants from `edges`: its own address and every other
/// edge that has a key. `None` while the API has no mesh entry for it.
pub fn desired(pop: &str, edges: &[SyncEdge]) -> Option<Desired> {
    let own = edges.iter().find(|edge| edge.pop == pop)?.mesh.as_ref()?;
    let mut peers: Vec<Peer> = edges
        .iter()
        .filter(|edge| edge.pop != pop)
        .filter_map(|edge| {
            let mesh = edge.mesh.as_ref()?;
            Some(Peer {
                pop: edge.pop.clone(),
                address: mesh.address.clone(),
                public_key: mesh.public_key.clone()?,
                endpoint_v6: mesh.endpoint_v6.clone(),
                endpoint_v4: mesh.endpoint_v4.clone(),
            })
        })
        .collect();
    // The order of the edge list is not promised; a reorder is no change.
    peers.sort_by(|a, b| a.pop.cmp(&b.pop));
    Some(Desired {
        address: own.address.clone(),
        peers,
    })
}

/// One exchange with anasto on `socket`: reads its hello, then sends
/// `desired` (`None`: only the key is wanted, the write side is shut down).
/// Gives the hello and, when anasto refused the state, its error text (the
/// key is still good then). A missing or unreachable socket is an error.
pub async fn exchange(
    socket: &Path,
    desired: Option<&Desired>,
) -> Result<(Hello, Option<String>), String> {
    let run = async {
        let stream = UnixStream::connect(socket)
            .await
            .map_err(|err| format!("{}: {err}", socket.display()))?;
        let (read, mut write) = stream.into_split();
        let mut read = BufReader::new(read.take(MAX_LINE));
        let hello = read_line(&mut read, "hello").await?;
        let hello: Hello =
            serde_json::from_str(&hello).map_err(|err| format!("anasto hello: {err}"))?;
        check_public_key(&hello.public_key).map_err(|err| format!("anasto hello: {err}"))?;
        if hello.port == 0 {
            return Err("anasto hello: port 0".to_owned());
        }
        let Some(desired) = desired else {
            write
                .shutdown()
                .await
                .map_err(|err| format!("anasto: {err}"))?;
            return Ok((hello, None));
        };
        let mut line = serde_json::to_string(desired).expect("plain data serializes");
        line.push('\n');
        write
            .write_all(line.as_bytes())
            .await
            .map_err(|err| format!("anasto: {err}"))?;
        read.get_mut().set_limit(MAX_LINE);
        let reply = read_line(&mut read, "reply").await?;
        let reply: Reply =
            serde_json::from_str(&reply).map_err(|err| format!("anasto reply: {err}"))?;
        let refused =
            (!reply.ok).then(|| reply.error.unwrap_or_else(|| "no reason given".to_owned()));
        Ok((hello, refused))
    };
    tokio::time::timeout(EXCHANGE_TIMEOUT, run)
        .await
        .map_err(|_| "anasto did not answer in time".to_owned())?
}

/// The next line (without the newline); a closed connection or a line past
/// [`MAX_LINE`] is an error.
async fn read_line<R: tokio::io::AsyncRead + Unpin>(
    read: &mut BufReader<tokio::io::Take<R>>,
    what: &str,
) -> Result<String, String> {
    let mut line = String::new();
    let n = read
        .read_line(&mut line)
        .await
        .map_err(|err| format!("anasto {what}: {err}"))?;
    if n == 0 || !line.ends_with('\n') {
        return Err(format!("anasto {what}: connection closed or line too long"));
    }
    Ok(line)
}

/// The report for `key` with the endpoints from `[mesh]` on `port` (the one
/// anasto listens on).
pub fn report(config: &MeshConfig, key: String, port: u16) -> MeshReport {
    MeshReport {
        public_key: key,
        endpoint_v6: config.endpoint_v6.map(|ip| endpoint(ip.into(), port)),
        endpoint_v4: config.endpoint_v4.map(|ip| endpoint(ip.into(), port)),
    }
}

/// `ip:port` (`[ip]:port` for IPv6) as a mesh endpoint.
pub fn endpoint(ip: IpAddr, port: u16) -> String {
    SocketAddr::new(ip, port).to_string()
}

/// An IPv6 endpoint `[ip]:port`, in canonical form.
pub fn check_endpoint_v6(endpoint: &str) -> Result<String, String> {
    let addr: SocketAddr = endpoint
        .parse()
        .map_err(|_| format!("endpoint_v6 {endpoint:?} is not [ip]:port"))?;
    let SocketAddr::V6(addr) = addr else {
        return Err(format!("endpoint_v6 {endpoint:?} is not IPv6"));
    };
    check_unicast_v6(*addr.ip()).map_err(|err| format!("endpoint_v6: {err}"))?;
    if addr.port() == 0 {
        return Err(format!("endpoint_v6 {endpoint:?}: port 0"));
    }
    Ok(SocketAddrV6::new(*addr.ip(), addr.port(), 0, 0).to_string())
}

/// An IPv4 endpoint `ip:port`, in canonical form.
pub fn check_endpoint_v4(endpoint: &str) -> Result<String, String> {
    let addr: SocketAddr = endpoint
        .parse()
        .map_err(|_| format!("endpoint_v4 {endpoint:?} is not ip:port"))?;
    let SocketAddr::V4(addr) = addr else {
        return Err(format!("endpoint_v4 {endpoint:?} is not IPv4"));
    };
    check_unicast_v4(*addr.ip()).map_err(|err| format!("endpoint_v4: {err}"))?;
    if addr.port() == 0 {
        return Err(format!("endpoint_v4 {endpoint:?}: port 0"));
    }
    Ok(addr.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses() {
        let own = parse_address("fe80::1:1").unwrap();
        assert_eq!(own.to_string(), "fe80::1:1");
        assert_eq!(parse_address("FE80:0:0:0::0001").unwrap(), nth_address(1));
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
        assert_eq!(nth_address(10).to_string(), "fe80::a");
        assert_eq!(next_free([]), nth_address(1));
        assert_eq!(next_free([nth_address(1), own]), nth_address(2));
        assert_eq!(
            next_free([nth_address(1), nth_address(3), nth_address(2)]),
            nth_address(4)
        );
    }

    #[test]
    fn public_keys() {
        let key = STANDARD.encode([7u8; 32]);
        assert!(check_public_key(&key).is_ok());
        assert!(check_public_key(&STANDARD.encode([0u8; 32])).is_err());
        assert!(check_public_key(&STANDARD.encode([7u8; 31])).is_err());
        assert!(check_public_key(key.trim_end_matches('=')).is_err());
        assert!(check_public_key("not base64!").is_err());
        assert!(check_public_key("").is_err());
    }

    const HELLO: &str =
        r#"{"public_key":"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=","port":9535}"#;
    const REQUEST: &str = r#"{"address":"fe80::1:1","peers":[{"pop":"pop-2","address":"fe80::2:1","public_key":"CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk=","endpoint_v6":"[2001:db8::9]:9535","endpoint_v4":"192.0.2.9:9535"}]}"#;

    fn sync_edge(pop: &str, n: u64, key: Option<u8>) -> SyncEdge {
        SyncEdge {
            pop: pop.into(),
            address: "x:443".into(),
            server_name: "x".into(),
            mesh: Some(crate::sync::SyncMesh {
                address: nth_address(n).to_string(),
                public_key: key.map(|b| STANDARD.encode([b; 32])),
                endpoint_v6: None,
                endpoint_v4: None,
            }),
        }
    }

    #[test]
    fn hello_and_request() {
        let hello: Hello = serde_json::from_str(HELLO).unwrap();
        assert_eq!(hello.public_key, STANDARD.encode([7u8; 32]));
        assert_eq!(hello.port, 9535);
        let extra: Hello =
            serde_json::from_str(r#"{"public_key":"k","port":1,"version":2}"#).unwrap();
        assert_eq!(extra.port, 1);
        let desired = Desired {
            address: "fe80::1:1".into(),
            peers: vec![Peer {
                pop: "pop-2".into(),
                address: "fe80::2:1".into(),
                public_key: STANDARD.encode([9u8; 32]),
                endpoint_v6: Some("[2001:db8::9]:9535".into()),
                endpoint_v4: Some("192.0.2.9:9535".into()),
            }],
        };
        assert_eq!(serde_json::to_string(&desired).unwrap(), REQUEST);
        let bare = Peer {
            endpoint_v6: None,
            endpoint_v4: None,
            ..desired.peers[0].clone()
        };
        let bare = serde_json::to_string(&bare).unwrap();
        assert!(!bare.contains("endpoint"), "{bare}");
    }

    #[test]
    fn desired_state() {
        let list = vec![
            sync_edge("pop-3", 3, Some(3)),
            sync_edge("pop-1", 1, Some(1)),
            sync_edge("pop-2", 2, None),
        ];
        let desired = desired("pop-1", &list).unwrap();
        assert_eq!(desired.address, "fe80::1");
        // Its own entry and the one without a key are left out.
        assert_eq!(desired.peers.len(), 1);
        assert_eq!(desired.peers[0].pop, "pop-3");
        assert_eq!(desired.peers[0].address, "fe80::3");
        // Without a key of its own it still gets an address.
        assert_eq!(super::desired("pop-2", &list).unwrap().peers.len(), 2);
        // No entry, or one without mesh data: nothing to apply.
        assert!(super::desired("pop-4", &list).is_none());
        let mut bare = list.clone();
        bare[1].mesh = None;
        assert!(super::desired("pop-1", &bare).is_none());
        // Peers are ordered by PoP.
        let pops: Vec<_> = super::desired("pop-2", &list)
            .unwrap()
            .peers
            .into_iter()
            .map(|p| p.pop)
            .collect();
        assert_eq!(pops, ["pop-1", "pop-3"]);
    }

    /// Serves one connection: writes `hello`, reads a line unless `eof`
    /// comes first, answers `reply`. Gives the line it read.
    async fn fake(
        socket: &Path,
        hello: &str,
        reply: Option<&'static str>,
    ) -> tokio::task::JoinHandle<String> {
        let hello = hello.to_owned();
        let listener = tokio::net::UnixListener::bind(socket).unwrap();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (read, mut write) = stream.into_split();
            write
                .write_all(format!("{hello}\n").as_bytes())
                .await
                .unwrap();
            let mut line = String::new();
            BufReader::new(read).read_line(&mut line).await.unwrap();
            if let Some(reply) = reply {
                write
                    .write_all(format!("{reply}\n").as_bytes())
                    .await
                    .unwrap();
            }
            line
        })
    }

    #[tokio::test]
    async fn exchanges() {
        let dir = std::env::temp_dir().join(format!("mycel-mesh-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let socket = dir.join("anasto.sock");
        // Not running.
        assert!(exchange(&socket, None).await.is_err());

        // Key only: EOF, no state.
        let server = fake(&socket, HELLO, None).await;
        let (hello, refused) = exchange(&socket, None).await.unwrap();
        assert_eq!(hello.port, 9535);
        assert_eq!(refused, None);
        assert_eq!(server.await.unwrap(), "");
        std::fs::remove_file(&socket).unwrap();

        // State, accepted.
        let desired = Desired {
            address: "fe80::1".into(),
            peers: vec![],
        };
        let server = fake(&socket, HELLO, Some(r#"{"ok":true}"#)).await;
        let (_, refused) = exchange(&socket, Some(&desired)).await.unwrap();
        assert_eq!(refused, None);
        assert_eq!(
            server.await.unwrap(),
            "{\"address\":\"fe80::1\",\"peers\":[]}\n"
        );
        std::fs::remove_file(&socket).unwrap();

        // State, refused: the key is still there.
        let server = fake(&socket, HELLO, Some(r#"{"ok":false,"error":"bad peer"}"#)).await;
        let (hello, refused) = exchange(&socket, Some(&desired)).await.unwrap();
        assert_eq!(hello.port, 9535);
        assert_eq!(refused.as_deref(), Some("bad peer"));
        server.await.unwrap();
        std::fs::remove_file(&socket).unwrap();

        // An unusable hello.
        let server = fake(&socket, r#"{"public_key":"nope","port":9535}"#, None).await;
        assert!(exchange(&socket, None).await.is_err());
        server.await.unwrap();
        std::fs::remove_file(&socket).unwrap();
        let server = fake(&socket, &HELLO.replace("9535", "0"), None).await;
        assert!(exchange(&socket, None).await.is_err());
        server.await.unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn reports() {
        let config = |extra: &str| -> MeshConfig { toml::from_str(extra).unwrap() };
        let both = config("endpoint_v6 = \"2001:DB8::7\"\nendpoint_v4 = \"192.0.2.7\"");
        let report = report(&both, "KEY".into(), 9600);
        assert_eq!(report.endpoint_v6.as_deref(), Some("[2001:db8::7]:9600"));
        assert_eq!(report.endpoint_v4.as_deref(), Some("192.0.2.7:9600"));
        let none = super::report(&config(""), "KEY".into(), 9535);
        assert_eq!(none.public_key, "KEY");
        assert!(none.endpoint_v6.is_none() && none.endpoint_v4.is_none());
        let key = STANDARD.encode([7u8; 32]);
        assert!(super::report(&both, key, 9535).checked().is_ok());
    }

    #[test]
    fn endpoints() {
        assert_eq!(
            check_endpoint_v6("[2001:DB8::7]:9535").unwrap(),
            "[2001:db8::7]:9535"
        );
        assert_eq!(
            check_endpoint_v4("192.0.2.10:9535").unwrap(),
            "192.0.2.10:9535"
        );
        for bad in [
            "192.0.2.10:9535",
            "[::]:9535",
            "[::1]:9535",
            "[fe80::1]:9535",
            "[ff02::1]:9535",
            "[::ffff:192.0.2.1]:9535",
            "[2001:db8::7]:0",
            "[2001:db8::7]",
            "edge.example.com:9535",
        ] {
            assert!(check_endpoint_v6(bad).is_err(), "{bad}");
        }
        for bad in [
            "[2001:db8::7]:9535",
            "0.0.0.0:9535",
            "127.0.0.1:9535",
            "169.254.1.1:9535",
            "224.0.0.1:9535",
            "255.255.255.255:9535",
            "192.0.2.10:0",
            "192.0.2.10",
        ] {
            assert!(check_endpoint_v4(bad).is_err(), "{bad}");
        }
        assert_eq!(
            endpoint("2001:db8::7".parse().unwrap(), DEFAULT_PORT),
            "[2001:db8::7]:9535"
        );
    }
}
