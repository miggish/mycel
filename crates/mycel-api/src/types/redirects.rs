//! A site's redirects and rewrites (Next.js style), matched against the
//! visitor's path after the canonical-hostname and HTTPS redirects:
//!
//! - `redirects`: the first rule whose `source` matches answers with a redirect to its
//!   `destination` (a path on the site or an absolute `http(s)://` URL); 308 when `permanent`, else
//!   307; `status` (301, 302, 303, 307 or 308) overrides both.
//! - `rewrites`: when no redirect matched, the first rule whose `source` matches serves its
//!   `destination` path instead (same site, applied once, never chained); routes, the Pages
//!   version, the cache and the origin then see the rewritten path. Header rules still match the
//!   visitor's path.
//!
//! A `source` starting with `^` is a regex (`regex` crate syntax, linear
//! time), its captures used in the destination as `$1` or `${name}` (`$$`
//! = a literal `$`); any other source is a `*` pattern as in routes and
//! cache rules, whose star the destination uses as `:splat` (only with a
//! single star). Rules match the percent-decoded path without the query;
//! the visitor's query is appended to the destination unless the
//! destination has a query of its own.
//!
//! The engine (compiling, matching, the deploy-time checks) is
//! [`crate::redirects`].

use serde::{Deserialize, Serialize};

/// Most redirects a site may have.
pub const MAX_REDIRECTS: usize = 100;
/// Most rewrites a site may have.
pub const MAX_REWRITES: usize = 100;
/// Most tests a project file may have.
pub const MAX_TESTS: usize = 100;
/// Longest chain of redirects on the site itself the loop check accepts.
pub const MAX_HOPS: usize = 10;
/// Longest `source`.
pub const MAX_SOURCE_LEN: usize = 1024;
/// Longest `destination`.
pub const MAX_DESTINATION_LEN: usize = 2048;
/// The statuses `status` may set.
pub const REDIRECT_STATUSES: [u16; 5] = [301, 302, 303, 307, 308];

/// One redirect of a site.
/// Not `deny_unknown_fields`: redirects travel to edges inside the sync
/// (a file is parsed strictly, see `deploy::Project`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Redirect {
    /// `^...` = regex, else a `*` pattern; matched against the
    /// percent-decoded path without the query.
    pub source: String,
    /// A path on the site (`/new/$1`) or an absolute `http://` /
    /// `https://` URL; placeholders `$1`, `${name}`, `:splat`.
    pub destination: String,
    /// 308 (`true`) or 307 (`false`, the default).
    #[serde(default)]
    pub permanent: bool,
    /// 301, 302, 303, 307 or 308; overrides `permanent`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
}

impl Redirect {
    /// The status the edge answers with: `status`, else 308 / 307 by
    /// `permanent`.
    pub fn status_code(&self) -> u16 {
        self.status
            .unwrap_or(if self.permanent { 308 } else { 307 })
    }
}

/// One rewrite of a site (lenient like [`Redirect`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rewrite {
    /// As in [`Redirect::source`].
    pub source: String,
    /// A path on the site (may carry a query), placeholders as in
    /// [`Redirect::destination`].
    pub destination: String,
}

/// A redirect as a client writes it (a site spec, patch or project body):
/// unknown keys are refused, so a typo (`statusCode`) is a 400 instead of
/// a silent 307. [`Redirect`] stays lenient for the sync and API answers.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RedirectSpec {
    source: String,
    destination: String,
    #[serde(default)]
    permanent: bool,
    #[serde(default)]
    status: Option<u16>,
}

impl From<RedirectSpec> for Redirect {
    fn from(spec: RedirectSpec) -> Self {
        Self {
            source: spec.source,
            destination: spec.destination,
            permanent: spec.permanent,
            status: spec.status,
        }
    }
}

/// A rewrite as a client writes it (strict like [`RedirectSpec`]).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RewriteSpec {
    source: String,
    destination: String,
}

impl From<RewriteSpec> for Rewrite {
    fn from(spec: RewriteSpec) -> Self {
        Self {
            source: spec.source,
            destination: spec.destination,
        }
    }
}

/// `serde(deserialize_with)` for the redirects of a client-written body:
/// unknown keys inside a redirect are refused.
pub fn deserialize_redirects<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<Redirect>, D::Error> {
    let specs = Vec::<RedirectSpec>::deserialize(deserializer)?;
    Ok(specs.into_iter().map(Redirect::from).collect())
}

/// [`deserialize_redirects`] for an optional list (a patch).
pub fn deserialize_optional_redirects<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Vec<Redirect>>, D::Error> {
    let specs = Option::<Vec<RedirectSpec>>::deserialize(deserializer)?;
    Ok(specs.map(|list| list.into_iter().map(Redirect::from).collect()))
}

/// `serde(deserialize_with)` for the rewrites of a client-written body:
/// unknown keys inside a rewrite are refused.
pub fn deserialize_rewrites<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<Rewrite>, D::Error> {
    let specs = Vec::<RewriteSpec>::deserialize(deserializer)?;
    Ok(specs.into_iter().map(Rewrite::from).collect())
}

/// [`deserialize_rewrites`] for an optional list (a patch).
pub fn deserialize_optional_rewrites<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Vec<Rewrite>>, D::Error> {
    let specs = Option::<Vec<RewriteSpec>>::deserialize(deserializer)?;
    Ok(specs.map(|list| list.into_iter().map(Rewrite::from).collect()))
}

/// One entry of `tests` in a project file (`mycel.jsonc`): a path (as in
/// a URL, may carry a query) and what the rules must do with it. Checked
/// by the deploy clients before anything is sent; not stored.
/// `redirect` = the `Location` the edge answers with; `rewrite` = the path
/// (and query) it serves instead; neither = the path is neither redirected
/// nor rewritten. Both at once are refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleTest {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rewrite: Option<String>,
}
