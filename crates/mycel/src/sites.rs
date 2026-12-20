//! Site rules shared by the store and the API: names, hostnames, origins
//! (defined in [`mycel_api::types::sites`]).

pub use mycel_api::types::sites::{Origin, check_name, normalize_hostname};
