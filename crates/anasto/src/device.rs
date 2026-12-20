//! The WireGuard interface as anasto sees it: a small trait, so the mesh
//! logic runs against the kernel ([`crate::netlink::NetlinkDevice`]) or a
//! fake in tests.

use std::{
    future::Future,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    time::SystemTime,
};

use crate::{Key, key::KeyPair};

/// MTU of the mesh interface: 1500 minus WireGuard over IPv6 (80 bytes).
pub const MTU: u32 = 1420;

/// A peer as the kernel reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerInfo {
    pub public_key: Key,
    pub endpoint: Option<SocketAddr>,
    pub allowed_ips: Vec<(IpAddr, u8)>,
    /// `None` for never.
    pub last_handshake: Option<SystemTime>,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    /// Persistent keepalive in seconds, 0 for off.
    pub keepalive: u16,
    /// Whether the peer has a preshared key.
    pub preshared_key: bool,
}

/// The interface's WireGuard settings and peers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeviceInfo {
    /// Its public key, `None` without a private key.
    pub public_key: Option<Key>,
    pub listen_port: u16,
    pub peers: Vec<PeerInfo>,
}

/// A change to one peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerOp {
    /// Remove the peer (WGPEER_F_REMOVE_ME).
    Remove(Key),
    /// Add the peer or change it.
    Set {
        public_key: Key,
        /// Replace its allowed IPs with this address /128.
        allowed_ip: Option<Ipv6Addr>,
        endpoint: Option<SocketAddr>,
        /// Turn off keepalive and the preshared key.
        reset: bool,
        /// Only change an existing peer, never create one
        /// (WGPEER_F_UPDATE_ONLY): a peer removed meanwhile stays removed.
        update_only: bool,
    },
}

impl PeerOp {
    pub fn public_key(&self) -> &Key {
        match self {
            Self::Remove(key)
            | Self::Set {
                public_key: key, ..
            } => key,
        }
    }
}

/// Why an operation on the interface failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DeviceError {
    /// A link of that name that is not WireGuard: never touched.
    #[error("{name} is a link of kind {kind:?}, not wireguard; anasto leaves it alone")]
    WrongKind { name: String, kind: String },
    /// The kernel refused, or netlink broke.
    #[error("{what}: {message}")]
    Netlink {
        what: String,
        /// The errno, when the kernel sent one.
        errno: Option<i32>,
        message: String,
    },
}

/// The WireGuard interface. Every method only touches this one interface.
pub trait Device: Send {
    /// Creates the interface or adopts an existing WireGuard link of that
    /// name (never deletes or recreates it). Then sets the MTU to [`MTU`],
    /// turns IPv6 address generation off before the link first goes up,
    /// brings it up and, with `address`, makes that address /64 its only IPv6
    /// address. Cheap when everything is in place already.
    fn setup(
        &mut self,
        address: Option<Ipv6Addr>,
    ) -> impl Future<Output = Result<(), DeviceError>> + Send;

    /// Sets the private key and listen port (the fwmark stays as it is).
    fn configure(
        &mut self,
        key: &KeyPair,
        port: u16,
    ) -> impl Future<Output = Result<(), DeviceError>> + Send;

    /// The interface's WireGuard state.
    fn get(&mut self) -> impl Future<Output = Result<DeviceInfo, DeviceError>> + Send;

    /// Applies one peer change.
    fn apply(&mut self, op: &PeerOp) -> impl Future<Output = Result<(), DeviceError>> + Send;
}
