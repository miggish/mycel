//! hypha, the Mycel origin agent.
//!
//! It runs next to an origin, dials out to Mycel edges and answers their
//! requests from local services, so the origin needs no public IP and no open
//! port.

pub mod agent;
pub mod config;
pub mod credentials;
mod dial;
pub mod discovery;
mod health;
pub mod ingress;
mod proxy;
mod renewal;
mod tls;

pub use agent::Agent;
pub use config::Config;
