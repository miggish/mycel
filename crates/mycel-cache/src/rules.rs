//! A site's cache rules: an ordered list of path patterns, each with a TTL
//! for responses that bring no freshness of their own, or `bypass` (never
//! cached). The first rule whose pattern matches the path wins.
//!
//! They are part of the Mycel API and live in [`mycel_api::types::cache`];
//! this module re-exports them.

pub use mycel_api::types::cache::{
    Action, MAX_RULES, MAX_TTL, Rule, first_match, format_duration, parse_duration,
};
