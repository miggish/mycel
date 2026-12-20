//! [`Device`] on the kernel: rtnetlink for the link and its addresses,
//! WireGuard's generic netlink family for keys and peers. Pure Rust, no
//! `ip` or `wg` needed.
//!
//! Requests and replies are never formatted into logs or errors: the
//! WireGuard ones carry the private key.

use std::{
    future::Future,
    net::{IpAddr, Ipv6Addr},
    time::{Duration, SystemTime},
};

use futures_util::{StreamExt, TryStreamExt};
use genetlink::{GenetlinkError, GenetlinkHandle};
use netlink_packet_core::{NLM_F_ACK, NLM_F_DUMP, NLM_F_REQUEST, NetlinkMessage, NetlinkPayload};
use netlink_packet_generic::GenlMessage;
use netlink_packet_route::{
    AddressFamily,
    address::{AddressAttribute, AddressFlags, AddressMessage},
    link::{
        AfSpecInet6, AfSpecUnspec, In6AddrGenMode, InfoKind, LinkAttribute, LinkFlags, LinkInfo,
        LinkMessage,
    },
};
use netlink_packet_wireguard::{
    WireguardAddressFamily, WireguardAllowedIp, WireguardAllowedIpAttr, WireguardAttribute,
    WireguardCmd, WireguardMessage, WireguardPeer, WireguardPeerAttribute, WireguardPeerFlags,
    WireguardTimeSpec,
};
use rtnetlink::{LinkUnspec, LinkWireguard};
use tracing::info;

use crate::{
    device::{Device, DeviceError, DeviceInfo, MTU, PeerInfo, PeerOp},
    key::KeyPair,
};

/// How long one request may take before it counts as failed (a lost reply
/// must not hang the daemon).
const TIMEOUT: Duration = Duration::from_secs(10);

// errno values (Linux, all architectures anasto runs on).
const EPERM: i32 = 1;
const ENOENT: i32 = 2;
const ENODEV: i32 = 19;
const EOPNOTSUPP: i32 = 95;

/// The mesh interface on this host's kernel.
pub struct NetlinkDevice {
    name: String,
    route: rtnetlink::Handle,
    genl: GenetlinkHandle,
}

impl NetlinkDevice {
    /// Opens the netlink sockets for interface `name`; their connection
    /// tasks run on the current tokio runtime.
    pub fn connect(name: &str) -> Result<Self, DeviceError> {
        let io = |what: &str, err: std::io::Error| DeviceError::Netlink {
            what: what.into(),
            errno: err.raw_os_error(),
            message: err.to_string(),
        };
        let (conn, route, _) =
            rtnetlink::new_connection().map_err(|err| io("rtnetlink socket", err))?;
        tokio::spawn(conn);
        let (conn, genl, _) =
            genetlink::new_connection().map_err(|err| io("generic netlink socket", err))?;
        tokio::spawn(conn);
        Ok(Self {
            name: name.to_owned(),
            route,
            genl,
        })
    }

    /// The link with the interface name, `None` when there is none.
    async fn find_link(&self) -> Result<Option<LinkMessage>, DeviceError> {
        let request = self
            .route
            .link()
            .get()
            .match_name(self.name.clone())
            .execute();
        let mut links = std::pin::pin!(request);
        match timed("look up the link", links.try_next()).await? {
            Ok(link) => Ok(link),
            Err(err) if route_errno(&err) == Some(ENODEV) => Ok(None),
            Err(err) => Err(route_error(&format!("look up {}", self.name), err)),
        }
    }

    /// Sets the link attributes in `message` on the mesh interface.
    async fn set_link(&self, what: &str, message: LinkMessage) -> Result<(), DeviceError> {
        let what = format!("{} {}", what, self.name);
        timed(&what, self.route.link().set(message).execute())
            .await?
            .map_err(|err| route_error(&what, err))
    }

    /// Makes `address`/64 the only IPv6 address of link `index`.
    async fn ensure_address(&self, index: u32, address: Ipv6Addr) -> Result<(), DeviceError> {
        let what = format!("list the addresses of {}", self.name);
        let request = self
            .route
            .address()
            .get()
            .set_link_index_filter(index)
            .execute()
            .try_collect::<Vec<_>>();
        let addresses = timed(&what, request)
            .await?
            .map_err(|err| route_error(&what, err))?;
        let mut present = false;
        for message in addresses {
            // The kernel dumps every address and rtnetlink filters by link
            // only, so the family is checked here as well.
            if message.header.index != index || message.header.family != AddressFamily::Inet6 {
                continue;
            }
            let ip = address_of(&message);
            if ip == Some(address) && message.header.prefix_len == 64 {
                present = true;
                continue;
            }
            let what = format!("remove an address from {}", self.name);
            let prefix_len = message.header.prefix_len;
            timed(&what, self.route.address().del(message).execute())
                .await?
                .map_err(|err| route_error(&what, err))?;
            info!(
                interface = %self.name,
                address = ?ip,
                prefix_len,
                "removed an address that is not the mesh address"
            );
        }
        if !present {
            let what = format!("add {address}/64 to {}", self.name);
            let mut request = self.route.address().add(index, IpAddr::V6(address), 64);
            // No duplicate address detection: the address would stay
            // tentative (unusable) for a while, and the mesh is point to
            // point with addresses the API hands out uniquely.
            request
                .message_mut()
                .attributes
                .push(AddressAttribute::Flags(AddressFlags::Nodad));
            timed(&what, request.execute())
                .await?
                .map_err(|err| route_error(&what, err))?;
            info!(interface = %self.name, %address, "mesh address set");
        }
        Ok(())
    }

    /// Sends one WireGuard request and collects the replies.
    async fn wg_request(
        &mut self,
        what: &str,
        message: WireguardMessage,
        flags: u16,
    ) -> Result<Vec<WireguardMessage>, DeviceError> {
        let mut request = NetlinkMessage::from(GenlMessage::from_payload(message));
        request.header.flags = flags;
        let genl = &mut self.genl;
        let exchange = async move {
            let mut replies = genl
                .request(request)
                .await
                .map_err(|err| genl_error(what, err))?;
            let mut messages = Vec::new();
            while let Some(reply) = replies.next().await {
                // Never format the reply or its decode error: it may hold
                // the private key.
                let reply = reply.map_err(|_| DeviceError::Netlink {
                    what: what.into(),
                    errno: None,
                    message: "cannot decode the kernel's reply".into(),
                })?;
                match reply.payload {
                    NetlinkPayload::InnerMessage(message) => messages.push(message.payload),
                    NetlinkPayload::Error(err) if err.code.is_some() => {
                        return Err(errno_error(what, -err.raw_code()));
                    }
                    _ => {}
                }
            }
            Ok(messages)
        };
        timed(what, exchange).await?
    }
}

/// `future`, or a timeout error for `what` after [`TIMEOUT`].
async fn timed<T>(what: &str, future: impl Future<Output = T>) -> Result<T, DeviceError> {
    tokio::time::timeout(TIMEOUT, future)
        .await
        .map_err(|_| DeviceError::Netlink {
            what: what.into(),
            errno: None,
            message: format!("no answer from the kernel in {} s", TIMEOUT.as_secs()),
        })
}

/// The errno of an rtnetlink error, if the kernel sent one.
fn route_errno(err: &rtnetlink::Error) -> Option<i32> {
    match err {
        rtnetlink::Error::NetlinkError(message) if message.code.is_some() => {
            Some(-message.raw_code())
        }
        _ => None,
    }
}

/// An rtnetlink error as a [`DeviceError`].
fn route_error(what: &str, err: rtnetlink::Error) -> DeviceError {
    match route_errno(&err) {
        Some(errno) => errno_error(what, errno),
        None => DeviceError::Netlink {
            what: what.into(),
            errno: None,
            message: err.to_string(),
        },
    }
}

/// A generic netlink error as a [`DeviceError`].
fn genl_error(what: &str, err: GenetlinkError) -> DeviceError {
    match err {
        GenetlinkError::NetlinkError(err) => match err.raw_os_error() {
            // The family lookup fails like this without the module.
            Some(ENOENT) => DeviceError::Netlink {
                what: what.into(),
                errno: Some(ENOENT),
                message: "no wireguard generic netlink family (is the wireguard kernel module \
                          loaded?)"
                    .into(),
            },
            Some(errno) => errno_error(what, errno),
            None => DeviceError::Netlink {
                what: what.into(),
                errno: None,
                message: err.to_string(),
            },
        },
        GenetlinkError::AttributeNotFound(_) | GenetlinkError::NoMessageReceived => {
            DeviceError::Netlink {
                what: what.into(),
                errno: None,
                message: "no wireguard generic netlink family (is the wireguard kernel module \
                          loaded?)"
                    .into(),
            }
        }
        // Not formatted with details: they could carry the request.
        _ => DeviceError::Netlink {
            what: what.into(),
            errno: None,
            message: "generic netlink request failed".into(),
        },
    }
}

/// A kernel errno as a [`DeviceError`], with a hint for the usual causes.
fn errno_error(what: &str, errno: i32) -> DeviceError {
    let mut message = std::io::Error::from_raw_os_error(errno).to_string();
    match errno {
        EPERM => message.push_str(" (anasto needs CAP_NET_ADMIN)"),
        EOPNOTSUPP => message.push_str(" (is the wireguard kernel module loaded?)"),
        _ => {}
    }
    DeviceError::Netlink {
        what: what.into(),
        errno: Some(errno),
        message,
    }
}

/// The kind of a link (`wireguard`, `veth`, …), `None` for a device
/// without one (a physical NIC).
fn kind_of(link: &LinkMessage) -> Option<&InfoKind> {
    link.attributes.iter().find_map(|attr| match attr {
        LinkAttribute::LinkInfo(infos) => infos.iter().find_map(|info| match info {
            LinkInfo::Kind(kind) => Some(kind),
            _ => None,
        }),
        _ => None,
    })
}

fn mtu_of(link: &LinkMessage) -> Option<u32> {
    link.attributes.iter().find_map(|attr| match attr {
        LinkAttribute::Mtu(mtu) => Some(*mtu),
        _ => None,
    })
}

/// A link's IPv6 address generation mode.
fn addr_gen_mode_of(link: &LinkMessage) -> Option<In6AddrGenMode> {
    link.attributes.iter().find_map(|attr| match attr {
        LinkAttribute::AfSpecUnspec(specs) => specs.iter().find_map(|spec| match spec {
            AfSpecUnspec::Inet6(inet6) => inet6.iter().find_map(|attr| match attr {
                AfSpecInet6::AddrGenMode(mode) => Some(*mode),
                _ => None,
            }),
            _ => None,
        }),
        _ => None,
    })
}

/// The IPv6 address of an address message.
fn address_of(message: &AddressMessage) -> Option<Ipv6Addr> {
    message.attributes.iter().find_map(|attr| match attr {
        AddressAttribute::Address(IpAddr::V6(ip)) => Some(*ip),
        _ => None,
    })
}

/// A kernel handshake time; 0 means never.
fn handshake_time(time: &WireguardTimeSpec) -> Option<SystemTime> {
    if time.seconds <= 0 && time.nano_seconds <= 0 {
        return None;
    }
    let secs = u64::try_from(time.seconds).unwrap_or(0);
    let nanos = u32::try_from(time.nano_seconds).unwrap_or(0);
    SystemTime::UNIX_EPOCH.checked_add(Duration::new(secs, nanos))
}

/// A peer of a GET_DEVICE reply.
fn peer_info(peer: &WireguardPeer) -> Option<PeerInfo> {
    let mut info = PeerInfo {
        public_key: [0; 32],
        endpoint: None,
        allowed_ips: Vec::new(),
        last_handshake: None,
        tx_bytes: 0,
        rx_bytes: 0,
        keepalive: 0,
        preshared_key: false,
    };
    let mut has_key = false;
    for attr in peer.iter() {
        match attr {
            WireguardPeerAttribute::PublicKey(key) => {
                info.public_key = *key;
                has_key = true;
            }
            WireguardPeerAttribute::Endpoint(endpoint) => info.endpoint = Some(*endpoint),
            WireguardPeerAttribute::LastHandshake(time) => {
                info.last_handshake = handshake_time(time);
            }
            WireguardPeerAttribute::TxBytes(bytes) => info.tx_bytes = *bytes,
            WireguardPeerAttribute::RxBytes(bytes) => info.rx_bytes = *bytes,
            WireguardPeerAttribute::PersistentKeepalive(secs) => info.keepalive = *secs,
            WireguardPeerAttribute::PresharedKey(key) => info.preshared_key = key != &[0; 32],
            WireguardPeerAttribute::AllowedIps(ips) => info.allowed_ips.extend(allowed_ips(ips)),
            _ => {}
        }
    }
    has_key.then_some(info)
}

/// The allowed IPs of a peer as (address, prefix length).
fn allowed_ips(ips: &[WireguardAllowedIp]) -> impl Iterator<Item = (IpAddr, u8)> + '_ {
    ips.iter().filter_map(|ip| {
        let addr = ip.iter().find_map(|attr| match attr {
            WireguardAllowedIpAttr::IpAddr(addr) => Some(*addr),
            _ => None,
        })?;
        let cidr = ip.iter().find_map(|attr| match attr {
            WireguardAllowedIpAttr::Cidr(cidr) => Some(*cidr),
            _ => None,
        })?;
        Some((addr, cidr))
    })
}

/// The device state from a GET_DEVICE dump. The kernel splits a long peer
/// list over several messages, and may continue a peer's allowed IPs in
/// the next one (same public key again), like `wg` merges them.
fn device_info(messages: &[WireguardMessage]) -> DeviceInfo {
    let mut info = DeviceInfo::default();
    for message in messages {
        for attr in &message.attributes {
            match attr {
                WireguardAttribute::PublicKey(key) => info.public_key = Some(*key),
                WireguardAttribute::ListenPort(port) => info.listen_port = *port,
                WireguardAttribute::Peers(peers) => {
                    for peer in peers.iter().filter_map(peer_info) {
                        match info.peers.last_mut() {
                            Some(last) if last.public_key == peer.public_key => {
                                last.allowed_ips.extend(peer.allowed_ips);
                            }
                            _ => info.peers.push(peer),
                        }
                    }
                }
                _ => {}
            }
        }
    }
    // Without a private key the kernel reports no public key; an all-zero
    // one would mean the same.
    if info.public_key == Some([0; 32]) {
        info.public_key = None;
    }
    info
}

/// The SET_DEVICE peer for `op`.
fn peer_attributes(op: &PeerOp) -> WireguardPeer {
    let mut attrs = vec![WireguardPeerAttribute::PublicKey(*op.public_key())];
    match op {
        PeerOp::Remove(_) => {
            attrs.push(WireguardPeerAttribute::Flags(WireguardPeerFlags::RemoveMe));
        }
        PeerOp::Set {
            allowed_ip,
            endpoint,
            reset,
            update_only,
            ..
        } => {
            let mut flags = WireguardPeerFlags::empty();
            if allowed_ip.is_some() {
                flags |= WireguardPeerFlags::ReplaceAllowedIps;
            }
            if *update_only {
                flags |= WireguardPeerFlags::UpdateOnly;
            }
            attrs.push(WireguardPeerAttribute::Flags(flags));
            if let Some(endpoint) = endpoint {
                attrs.push(WireguardPeerAttribute::Endpoint(*endpoint));
            }
            if *reset {
                attrs.push(WireguardPeerAttribute::PersistentKeepalive(0));
                attrs.push(WireguardPeerAttribute::PresharedKey([0; 32]));
            }
            if let Some(address) = allowed_ip {
                attrs.push(WireguardPeerAttribute::AllowedIps(vec![
                    WireguardAllowedIp(vec![
                        WireguardAllowedIpAttr::Family(WireguardAddressFamily::Ipv6),
                        WireguardAllowedIpAttr::IpAddr(IpAddr::V6(*address)),
                        WireguardAllowedIpAttr::Cidr(128),
                    ]),
                ]));
            }
        }
    }
    WireguardPeer(attrs)
}

impl Device for NetlinkDevice {
    async fn setup(&mut self, address: Option<Ipv6Addr>) -> Result<(), DeviceError> {
        let link = match self.find_link().await? {
            Some(link) => link,
            None => {
                let what = format!("create {}", self.name);
                // Created down: address generation goes off before it is up.
                let message = LinkWireguard::new(&self.name).mtu(MTU).build();
                timed(&what, self.route.link().add(message).execute())
                    .await?
                    .map_err(|err| route_error(&what, err))?;
                info!(interface = %self.name, "created the mesh interface");
                self.find_link()
                    .await?
                    .ok_or_else(|| DeviceError::Netlink {
                        what,
                        errno: Some(ENODEV),
                        message: "gone right after it was created".into(),
                    })?
            }
        };
        match kind_of(&link) {
            Some(InfoKind::Wireguard) => {}
            kind => {
                return Err(DeviceError::WrongKind {
                    name: self.name.clone(),
                    kind: kind.map_or_else(|| "none".into(), |kind| kind.to_string()),
                });
            }
        }
        let index = link.header.index;
        // Over netlink, not /proc/sys: works with ProtectKernelTunables.
        if addr_gen_mode_of(&link) != Some(In6AddrGenMode::None) {
            let spec = LinkAttribute::AfSpecUnspec(vec![AfSpecUnspec::Inet6(vec![
                AfSpecInet6::AddrGenMode(In6AddrGenMode::None),
            ])]);
            let message = LinkUnspec::new_with_index(index)
                .append_extra_attribute(spec)
                .build();
            self.set_link("turn off address generation on", message)
                .await?;
        }
        if mtu_of(&link) != Some(MTU) {
            let message = LinkUnspec::new_with_index(index).mtu(MTU).build();
            self.set_link("set the MTU of", message).await?;
        }
        if !link.header.flags.contains(LinkFlags::Up) {
            let message = LinkUnspec::new_with_index(index).up().build();
            self.set_link("bring up", message).await?;
            info!(interface = %self.name, "mesh interface up");
        }
        if let Some(address) = address {
            self.ensure_address(index, address).await?;
        }
        Ok(())
    }

    async fn configure(&mut self, key: &KeyPair, port: u16) -> Result<(), DeviceError> {
        let message = WireguardMessage {
            cmd: WireguardCmd::SetDevice,
            attributes: vec![
                WireguardAttribute::IfName(self.name.clone()),
                WireguardAttribute::PrivateKey(*key.private()),
                WireguardAttribute::ListenPort(port),
            ],
        };
        let what = format!("set the key and port of {}", self.name);
        self.wg_request(&what, message, NLM_F_REQUEST | NLM_F_ACK)
            .await?;
        Ok(())
    }

    async fn get(&mut self) -> Result<DeviceInfo, DeviceError> {
        // GET_DEVICE only exists as a dump.
        let message = WireguardMessage {
            cmd: WireguardCmd::GetDevice,
            attributes: vec![WireguardAttribute::IfName(self.name.clone())],
        };
        let what = format!("read {}", self.name);
        let replies = self
            .wg_request(&what, message, NLM_F_REQUEST | NLM_F_DUMP)
            .await?;
        Ok(device_info(&replies))
    }

    async fn apply(&mut self, op: &PeerOp) -> Result<(), DeviceError> {
        let message = WireguardMessage {
            cmd: WireguardCmd::SetDevice,
            attributes: vec![
                WireguardAttribute::IfName(self.name.clone()),
                WireguardAttribute::Peers(vec![peer_attributes(op)]),
            ],
        };
        let what = format!("change a peer of {}", self.name);
        self.wg_request(&what, message, NLM_F_REQUEST | NLM_F_ACK)
            .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(key: u8, ips: &[(&str, u8)]) -> WireguardPeer {
        let ips = ips
            .iter()
            .map(|(ip, cidr)| {
                WireguardAllowedIp(vec![
                    WireguardAllowedIpAttr::Family(WireguardAddressFamily::Ipv6),
                    WireguardAllowedIpAttr::IpAddr(ip.parse().unwrap()),
                    WireguardAllowedIpAttr::Cidr(*cidr),
                ])
            })
            .collect();
        WireguardPeer(vec![
            WireguardPeerAttribute::PublicKey([key; 32]),
            WireguardPeerAttribute::LastHandshake(WireguardTimeSpec::default()),
            WireguardPeerAttribute::TxBytes(u64::from(key)),
            WireguardPeerAttribute::RxBytes(u64::from(key) * 2),
            WireguardPeerAttribute::PresharedKey([0; 32]),
            WireguardPeerAttribute::AllowedIps(ips),
        ])
    }

    #[test]
    fn merges_split_dumps() {
        let messages = [
            WireguardMessage {
                cmd: WireguardCmd::GetDevice,
                attributes: vec![
                    WireguardAttribute::PublicKey([1; 32]),
                    WireguardAttribute::ListenPort(9535),
                    WireguardAttribute::Peers(vec![
                        peer(2, &[("fe80::2", 128)]),
                        peer(3, &[("fe80::3", 128)]),
                    ]),
                ],
            },
            // The next message continues peer 3.
            WireguardMessage {
                cmd: WireguardCmd::GetDevice,
                attributes: vec![WireguardAttribute::Peers(vec![
                    peer(3, &[("fe80::33", 128)]),
                    peer(4, &[]),
                ])],
            },
        ];
        let info = device_info(&messages);
        assert_eq!(info.public_key, Some([1; 32]));
        assert_eq!(info.listen_port, 9535);
        let peers: Vec<_> = info
            .peers
            .iter()
            .map(|p| {
                (
                    p.public_key[0],
                    p.allowed_ips.len(),
                    p.last_handshake,
                    p.preshared_key,
                )
            })
            .collect();
        assert_eq!(
            peers,
            [
                (2, 1, None, false),
                (3, 2, None, false),
                (4, 0, None, false)
            ]
        );
        assert_eq!(info.peers[1].tx_bytes, 3);
        assert_eq!(info.peers[1].rx_bytes, 6);
    }

    #[test]
    fn handshake_times() {
        assert_eq!(handshake_time(&WireguardTimeSpec::default()), None);
        let time = WireguardTimeSpec {
            seconds: 1_700_000_000,
            nano_seconds: 5,
        };
        assert_eq!(
            handshake_time(&time),
            Some(SystemTime::UNIX_EPOCH + Duration::new(1_700_000_000, 5))
        );
    }

    #[test]
    fn peer_ops() {
        let remove = peer_attributes(&PeerOp::Remove([2; 32]));
        assert_eq!(
            remove.0,
            [
                WireguardPeerAttribute::PublicKey([2; 32]),
                WireguardPeerAttribute::Flags(WireguardPeerFlags::RemoveMe),
            ]
        );
        let add = peer_attributes(&PeerOp::Set {
            public_key: [2; 32],
            allowed_ip: Some("fe80::2".parse().unwrap()),
            endpoint: Some("[2001:db8::2]:9535".parse().unwrap()),
            reset: true,
            update_only: false,
        });
        assert!(add.0.contains(&WireguardPeerAttribute::Flags(
            WireguardPeerFlags::ReplaceAllowedIps
        )));
        assert!(
            add.0
                .contains(&WireguardPeerAttribute::PersistentKeepalive(0))
        );
        let switch = peer_attributes(&PeerOp::Set {
            public_key: [2; 32],
            allowed_ip: None,
            endpoint: Some("192.0.2.2:9535".parse().unwrap()),
            reset: false,
            update_only: true,
        });
        assert_eq!(switch.0.len(), 3);
        assert!(switch.0.contains(&WireguardPeerAttribute::Flags(
            WireguardPeerFlags::UpdateOnly
        )));
    }
}
