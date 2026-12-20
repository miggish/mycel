//! The commands besides the daemon. Most talk to the API (see
//! [`local::client`]).

pub(crate) mod args;
pub(crate) mod edge;
pub(crate) mod local;
pub(crate) mod output;
pub(crate) mod owner;
pub(crate) mod pages;
pub(crate) mod site;
pub(crate) mod store;
pub(crate) mod token;
pub(crate) mod tunnel;
