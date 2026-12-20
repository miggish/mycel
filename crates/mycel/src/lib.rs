//! Mycel: the edge, which serves sites to visitors and fetches their
//! requests from the sites' origins (over HTTP or through agent tunnels),
//! and the control plane behind it (store, API, certificates, sync).

mod access;
pub mod acme;
pub mod api;
mod assets;
pub mod blobs;
mod cache;
pub mod client;
pub mod config;
pub mod deploy;
pub mod dns;
pub mod edge;
mod http3;
mod https;
pub mod mesh;
mod origin;
mod pages;
pub mod registry;
pub mod relay;
pub mod remote;
pub mod sites;
pub mod state;
mod stats;
pub mod store;
pub mod sync;
mod tunnel;
mod visitor;

pub use config::Config;
pub use edge::Edge;

/// An interval for a periodic job: the first tick is now, and a late tick
/// moves the later ones back instead of catching up in a burst.
pub fn ticker(period: std::time::Duration) -> tokio::time::Interval {
    let mut tick = tokio::time::interval(period);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    tick
}
