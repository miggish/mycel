//! Delivered bytes per owner and UTC day: `GET /v1/usage`
//! (a token for any owner, or the local socket). Each day's numbers are the
//! sums of the hour stats of its sites; the owner is the one a site had when
//! its day was first summed.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// The answer of `GET /v1/usage?from=YYYY-MM-DD&to=YYYY-MM-DD`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageDays {
    /// One entry per day and owner with traffic, by day, then owner.
    pub days: Vec<UsageDay>,
}

/// One owner's traffic on one UTC day.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageDay {
    /// `YYYY-MM-DD` (UTC).
    pub day: String,
    /// The owner; `""` where it could not be found.
    pub owner: String,
    /// Body bytes delivered to visitors, summed over `sites`.
    pub bytes_out: u64,
    /// Requests, summed over `sites`.
    pub requests: u64,
    /// The day ended more than 2 hours ago: edges have delivered all they
    /// counted (they keep at most an hour of unsent minutes).
    #[serde(rename = "final")]
    pub is_final: bool,
    /// The owner's sites with traffic that day, busiest first.
    pub sites: Vec<UsageSite>,
}

/// One site's share of a [`UsageDay`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageSite {
    pub site_id: Uuid,
    /// The site's name when the day was first summed (`""` for a site that
    /// was deleted before that).
    pub site: String,
    pub bytes_out: u64,
    pub requests: u64,
}
