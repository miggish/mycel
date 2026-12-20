//! Two mesh interfaces in one network namespace, on the real kernel.
//!
//! Needs CAP_NET_ADMIN in a throwaway network namespace and the wireguard
//! kernel module, so it only runs with `ANASTO_TEST_NETNS=1`, e.g.:
//!
//! ```text
//! cargo test -p anasto --test netns --no-run   # prints the binary
//! ANASTO_TEST_NETNS=1 unshare -Urn <binary> --nocapture
//! ```
//!
//! Never run it with the variable in the host's own namespace: it creates
//! links there.

use std::{
    net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use anasto::{
    device::{Device, DeviceError},
    key::{self, KeyPair},
    mesh::Mesh,
    netlink::NetlinkDevice,
    proto::{DesiredState, PeerSpec, allowed_ip},
    server,
    state::StateFile,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use futures_util::TryStreamExt;
use netlink_packet_route::{
    AddressFamily,
    address::AddressAttribute,
    link::{AfSpecInet6, AfSpecUnspec, In6AddrGenMode, LinkAttribute, LinkFlags, LinkMessage},
};
use rtnetlink::LinkUnspec;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UdpSocket, UnixStream},
    sync::Mutex,
};

const A: &str = "wgt-a";
const B: &str = "wgt-b";
const PORT_A: u16 = 19535;
const PORT_B: u16 = 19536;

#[test]
fn mesh_in_a_netns() {
    if std::env::var("ANASTO_TEST_NETNS").as_deref() != Ok("1") {
        eprintln!(
            "netns test skipped: set ANASTO_TEST_NETNS=1 and run it inside `unshare -Urn` (see \
             the file's docs)"
        );
        return;
    }
    tokio::runtime::Runtime::new().unwrap().block_on(run());
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("anasto-netns-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn ip(text: &str) -> Ipv6Addr {
    text.parse().unwrap()
}

/// A desired state with `address` and peers of (pop, address, key, port).
fn desired(address: &str, peers: &[(&str, &str, &KeyPair, u16)]) -> DesiredState {
    DesiredState {
        address: address.into(),
        peers: peers
            .iter()
            .map(|(pop, address, key, port)| PeerSpec {
                pop: Some((*pop).into()),
                address: (*address).into(),
                public_key: key.public_base64(),
                endpoint_v6: Some(format!("[::1]:{port}")),
                endpoint_v4: Some(format!("127.0.0.1:{port}")),
            })
            .collect(),
    }
}

async fn start(name: &str, port: u16, dir: &Path) -> Mesh<NetlinkDevice> {
    let key = key::load_or_create(dir).unwrap();
    let device = NetlinkDevice::connect(name).unwrap();
    Mesh::start(device, key, port, StateFile::new(dir))
        .await
        .unwrap_or_else(|err| panic!("cannot start {name}: {err}"))
}

/// The link `name`.
async fn link(route: &rtnetlink::Handle, name: &str) -> LinkMessage {
    route
        .link()
        .get()
        .match_name(name.to_owned())
        .execute()
        .try_next()
        .await
        .unwrap()
        .unwrap()
}

/// The IPv6 addresses of link `index` as (address, prefix length).
async fn addresses(route: &rtnetlink::Handle, index: u32) -> Vec<(Ipv6Addr, u8)> {
    let messages: Vec<_> = route
        .address()
        .get()
        .set_link_index_filter(index)
        .execute()
        .try_collect()
        .await
        .unwrap();
    messages
        .iter()
        .filter(|m| m.header.index == index && m.header.family == AddressFamily::Inet6)
        .filter_map(|m| {
            m.attributes.iter().find_map(|attr| match attr {
                AddressAttribute::Address(IpAddr::V6(ip)) => Some((*ip, m.header.prefix_len)),
                _ => None,
            })
        })
        .collect()
}

/// The peer keys of `mesh`'s interface.
async fn peer_keys(mesh: &mut Mesh<NetlinkDevice>) -> Vec<String> {
    let info = mesh.device().get().await.unwrap();
    info.peers
        .iter()
        .map(|p| STANDARD.encode(p.public_key))
        .collect()
}

/// One exchange on the socket: the hello and the reply.
async fn talk(path: &Path, request: Option<&str>) -> String {
    let mut stream = UnixStream::connect(path).await.unwrap();
    if let Some(request) = request {
        stream.write_all(request.as_bytes()).await.unwrap();
        stream.write_all(b"\n").await.unwrap();
    }
    stream.shutdown().await.unwrap();
    let mut text = String::new();
    stream.read_to_string(&mut text).await.unwrap();
    text
}

async fn run() {
    let (conn, route, _) = rtnetlink::new_connection().unwrap();
    tokio::spawn(conn);
    // A fresh namespace has lo down; the endpoints are on it.
    let lo = link(&route, "lo").await;
    route
        .link()
        .set(LinkUnspec::new_with_index(lo.header.index).up().build())
        .execute()
        .await
        .unwrap();

    // lo is not a WireGuard link: setup refuses it and leaves it alone.
    let mut wrong = NetlinkDevice::connect("lo").unwrap();
    match wrong.setup(None).await {
        Err(DeviceError::WrongKind { name, .. }) => assert_eq!(name, "lo"),
        other => panic!("lo was not refused: {other:?}"),
    }

    let dir_a = temp_dir("a");
    let dir_b = temp_dir("b");
    let mut mesh_a = start(A, PORT_A, &dir_a).await;
    let mut mesh_b = start(B, PORT_B, &dir_b).await;
    let key_a = mesh_a.key().clone();
    let key_b = mesh_b.key().clone();
    let link_a = link(&route, A).await;
    let index_a = link_a.header.index;
    let index_b = link(&route, B).await.header.index;
    // Created: up, MTU 1420, no address generation, no address yet.
    assert!(link_a.header.flags.contains(LinkFlags::Up));
    assert!(link_a.attributes.contains(&LinkAttribute::Mtu(1420)));
    assert!(link_a.attributes.iter().any(|attr| matches!(
        attr,
        LinkAttribute::AfSpecUnspec(specs) if specs.iter().any(|spec| matches!(
            spec,
            AfSpecUnspec::Inet6(inet6) if inet6.contains(&AfSpecInet6::AddrGenMode(In6AddrGenMode::None))
        ))
    )));
    assert_eq!(addresses(&route, index_a).await, []);
    let info = mesh_a.device().get().await.unwrap();
    assert_eq!(info.listen_port, PORT_A);
    assert_eq!(info.public_key, Some(*key_a.public()));

    mesh_a
        .apply(desired("fe80::a:1", &[("b", "fe80::b:1", &key_b, PORT_B)]))
        .await
        .unwrap();
    mesh_b
        .apply(desired("fe80::b:1", &[("a", "fe80::a:1", &key_a, PORT_A)]))
        .await
        .unwrap();
    assert_eq!(addresses(&route, index_a).await, [(ip("fe80::a:1"), 64)]);
    assert_eq!(addresses(&route, index_b).await, [(ip("fe80::b:1"), 64)]);
    let info = mesh_a.device().get().await.unwrap();
    assert_eq!(info.peers.len(), 1);
    assert_eq!(&info.peers[0].public_key, key_b.public());
    assert_eq!(info.peers[0].allowed_ips, [allowed_ip(ip("fe80::b:1"))]);
    assert_eq!(
        info.peers[0].endpoint,
        Some(SocketAddr::from((Ipv6Addr::LOCALHOST, PORT_B)))
    );
    assert_eq!(info.peers[0].keepalive, 0);
    assert_eq!(info.peers[0].last_handshake, None);
    let info = mesh_b.device().get().await.unwrap();
    assert_eq!(&info.peers[0].public_key, key_a.public());
    assert_eq!(info.peers[0].allowed_ips, [allowed_ip(ip("fe80::a:1"))]);

    // A datagram from fe80::a:1 to fe80::b:1, out through wgt-a (the
    // scope of the destination is the outgoing interface).
    let receiver = UdpSocket::bind(SocketAddrV6::new(ip("fe80::b:1"), 0, 0, index_b))
        .await
        .unwrap();
    let port = receiver.local_addr().unwrap().port();
    let sender = UdpSocket::bind(SocketAddrV6::new(ip("fe80::a:1"), 0, 0, index_a))
        .await
        .unwrap();
    sender
        .send_to(
            b"ping",
            SocketAddrV6::new(ip("fe80::b:1"), port, 0, index_a),
        )
        .await
        .unwrap();
    let mut buf = [0u8; 16];
    let (len, from) = tokio::time::timeout(Duration::from_secs(10), receiver.recv_from(&mut buf))
        .await
        .expect("no datagram through the mesh within 10 s")
        .unwrap();
    assert_eq!(&buf[..len], b"ping");
    assert_eq!(from.ip(), IpAddr::V6(ip("fe80::a:1")));
    let info = mesh_a.device().get().await.unwrap();
    assert!(
        info.peers[0].last_handshake.is_some(),
        "no handshake on {A}"
    );
    assert!(info.peers[0].tx_bytes > 0);
    let info = mesh_b.device().get().await.unwrap();
    assert!(
        info.peers[0].last_handshake.is_some(),
        "no handshake on {B}"
    );
    // The IPv4 endpoint fallback counts this as a working path: b received
    // from a.
    assert!(info.peers[0].rx_bytes > 0, "no rx_bytes on {B}");
    eprintln!("handshake ok, a -> b datagram delivered");

    // An admin's extra address and a downed link are fixed by the tick.
    route
        .address()
        .add(index_a, IpAddr::V6(ip("fe80::dead")), 64)
        .execute()
        .await
        .unwrap();
    mesh_a.tick().await;
    assert_eq!(addresses(&route, index_a).await, [(ip("fe80::a:1"), 64)]);
    route
        .link()
        .set(LinkUnspec::new_with_index(index_a).down().build())
        .execute()
        .await
        .unwrap();
    mesh_a.tick().await;
    assert!(link(&route, A).await.header.flags.contains(LinkFlags::Up));
    assert_eq!(addresses(&route, index_a).await, [(ip("fe80::a:1"), 64)]);

    // A key-only exchange over the socket, an empty peer list and a restart
    // from the saved state (adopting the interface) all keep the peer.
    let socket = dir_a.join("anasto.sock");
    let listener = server::bind(&socket).unwrap();
    let shared = Arc::new(Mutex::new(mesh_a));
    let serving = tokio::spawn(server::serve(listener, shared.clone()));
    let text = talk(&socket, None).await;
    let hello = format!(
        "{{\"public_key\":\"{}\",\"port\":{PORT_A}}}\n{{\"ok\":true}}\n",
        key_a.public_base64()
    );
    assert_eq!(text, hello);
    let empty = serde_json::to_string(&desired("fe80::a:1", &[])).unwrap();
    assert!(
        talk(&socket, Some(&empty))
            .await
            .ends_with("{\"ok\":true}\n")
    );
    serving.abort();
    let _ = serving.await;
    let mut mesh_a = Arc::into_inner(shared).unwrap().into_inner();
    mesh_a.tick().await;
    assert_eq!(peer_keys(&mut mesh_a).await, [key_b.public_base64()]);
    drop(mesh_a);
    let mut mesh_a = start(A, PORT_A, &dir_a).await;
    assert_eq!(link(&route, A).await.header.index, index_a, "recreated");
    mesh_a.tick().await;
    assert_eq!(peer_keys(&mut mesh_a).await, [key_b.public_base64()]);
    assert_eq!(addresses(&route, index_a).await, [(ip("fe80::a:1"), 64)]);

    // A fresh list without b removes it.
    let key_c = KeyPair::from_private([3; 32]);
    mesh_a
        .apply(desired("fe80::a:1", &[("c", "fe80::c:1", &key_c, 19999)]))
        .await
        .unwrap();
    assert_eq!(peer_keys(&mut mesh_a).await, [key_c.public_base64()]);
    // b still has a; untouched by a's list.
    assert_eq!(peer_keys(&mut mesh_b).await, [key_a.public_base64()]);
    // The saved state now has c only.
    let saved = StateFile::new(&dir_a).load().unwrap().unwrap();
    assert_eq!(saved.peers.len(), 1);
    assert_eq!(saved.peers[0].address, "fe80::c:1");

    std::fs::remove_dir_all(&dir_a).unwrap();
    std::fs::remove_dir_all(&dir_b).unwrap();
    eprintln!("netns test passed");
}
