//! Cache purges: what a client asks to purge, and the purge as recorded.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// What to purge (API body). At most one field; none = the whole site.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PurgeSpec {
    /// One URL, `https://host/path?query`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Every URL starting with this, `https://host/path`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    /// Every response that carried this `Cache-Tag`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
}

/// A recorded purge, as the API shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Purge {
    pub version: i64,
    pub site_id: Uuid,
    #[serde(flatten)]
    pub what: PurgeWhat,
    pub created_at: i64,
}

/// What a purge covers: `{"kind": "url", "value": "host/path?query"}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum PurgeWhat {
    /// Everything of the site.
    Site,
    /// One URL: `host/path?query`.
    Url(String),
    /// Every URL starting with `host/path`.
    Prefix(String),
    /// Every response that carried this `Cache-Tag`.
    Tag(String),
}
