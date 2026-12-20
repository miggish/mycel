//! SeaORM entities, one per table. The schema itself is in
//! `crate::store::migration`; keep both in step.

pub mod acme_account;
pub mod acme_challenge;
pub mod api_token;
pub mod ca;
pub mod cache_purge;
pub mod change;
pub mod edge;
pub mod edge_enrollment;
pub mod edge_listener;
pub mod edge_mesh;
pub mod edge_stats_hour;
pub mod edge_stats_minute;
pub mod edge_top_hour;
pub mod edge_top_minute;
pub mod enrollment;
pub mod event;
pub mod meta;
pub mod owner_limit;
pub mod owner_state;
pub mod pages_blob;
pub mod pages_file;
pub mod pages_version;
pub mod relay_peer;
pub mod relay_stats_hour;
pub mod relay_stats_minute;
pub mod retired_zone_cert;
pub mod site;
pub mod site_cert;
pub mod site_hostname;
pub mod tunnel;
pub mod tunnel_stats_hour;
pub mod tunnel_stats_minute;
pub mod usage_day;
pub mod zone;
pub mod zone_cert;
