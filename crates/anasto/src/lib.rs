//! anasto: the WireGuard mesh daemon of a Mycel edge.
//!
//! A small privileged process (CAP_NET_ADMIN) next to the unprivileged
//! `mycel` edge. It owns the node's WireGuard key, creates and keeps the
//! kernel interface (`mycel-mesh`), and sets its peers from the desired state
//! mycel hands over on a unix socket ([`proto`]). The name: anastomosis,
//! hyphae fusing into a network.

pub mod device;
pub mod endpoint;
pub mod key;
pub mod mesh;
pub mod netlink;
pub mod proto;
pub mod reconcile;
pub mod server;
pub mod state;

/// A WireGuard key (private or public), 32 bytes.
pub type Key = [u8; 32];
