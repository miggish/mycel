//! The HTTP cache of the Mycel edge, without the HTTP server around it.
//!
//! - [`compress`]: brotli, zstd and gzip copies; decoding origin bodies
//! - [`control`]: `Cache-Control` and `CDN-Cache-Control` directives
//! - [`policy`]: what may be stored, for how long, and stale use (RFC 9111, RFC 5861, RFC 9213)
//! - [`rules`]: a site's cache rules (path pattern → TTL or bypass)
//! - [`key`]: cache keys, `Vary` and `Accept-Encoding` buckets
//! - [`store`]: bodies on disk by BLAKE3 hash (stored once, however many URLs and sites serve
//!   them), an index in redb, hot small bodies in RAM, LRU eviction and purges by site, host, path
//!   prefix, URL or tag

pub mod compress;
pub mod control;
pub mod key;
pub mod policy;
pub mod rules;
pub mod store;

pub use key::{Accepted, Encoding, UrlKey, Variant, vary_names};
pub use policy::{Freshness, NotStored, State, storable};
pub use rules::{Action, Rule};
pub use store::{
    Body, CACHE_TAG, Cache, Config, Derived, Error, Fill, Hit, Meta, NewEntry, Scope,
    StoredVariant, Usage,
};
