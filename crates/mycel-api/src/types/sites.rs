//! Sites: hostnames served from an origin (with fallbacks), a Pages version
//! or both, with their cache, header and request rules. Also the rules for
//! names, hostnames and origins, so clients can check input before they
//! send it.

use std::{fmt, str::FromStr};

use http::uri::{Authority, Uri};
use serde::{Deserialize, Deserializer, Serialize};
use uuid::Uuid;

use super::{
    addresses::bare_host,
    cache::Rule,
    certs::Dns01Delegation,
    headers::HeaderRule,
    redirects::{Redirect, Rewrite},
    routes::Route,
    rules::AccessRule,
};

/// Fallback origins per site.
pub const MAX_FALLBACK_ORIGINS: usize = 4;

/// A site as the API shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Site {
    pub id: Uuid,
    pub owner: String,
    pub name: String,
    /// Lowercase, in the order given. `*.example.com` matches one label.
    pub hostnames: Vec<String>,
    /// `tunnel:<name>`, `http://host[:port]` or `https://host[:port]`;
    /// `null` = none: the site serves its Pages version only.
    pub origin: Option<Origin>,
    /// How the edge checks the certificate of an `https://` origin (and of
    /// the `https://` fallback origins); the default for other origins.
    #[serde(default, skip_serializing_if = "OriginTls::is_default")]
    pub origin_tls: OriginTls,
    /// The tunnel behind a `tunnel:` origin.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tunnel_id: Option<Uuid>,
    /// Hints for the owner on error pages; `null` = the edge's default.
    pub owner_hints: Option<bool>,
    /// Edges cache responses (what the origin's headers and the rules
    /// allow).
    pub cache: bool,
    /// Path pattern -> TTL for responses without freshness, or bypass;
    /// first match wins.
    pub cache_rules: Vec<Rule>,
    /// Edges answer plain HTTP with a redirect to HTTPS (301 for GET and
    /// HEAD, 308 for the rest) for names their certificate covers; ACME
    /// challenges are answered over HTTP still.
    pub https_redirect: bool,
    /// One of the site's exact hostnames: requests for its other exact
    /// hostnames are redirected there (301 for GET and HEAD, 308 for the
    /// rest), path and query kept; wildcard names never redirect. Absent =
    /// every name serves.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canonical_hostname: Option<String>,
    /// Path pattern -> headers to set or remove on responses; every match
    /// applies, in order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub header_rules: Vec<HeaderRule>,
    /// Tried in order when the origin (or the fallback before) fails; at
    /// most [`MAX_FALLBACK_ORIGINS`], only with an origin.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fallback_origins: Vec<Origin>,
    /// Requests to block, allow or rate-limit by path, method, client
    /// address, country and User-Agent; checked in order (see
    /// [`rules`](super::rules)).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<AccessRule>,
    /// Edges offer HTTP/3 for the site's names (Alt-Svc); `false` opts out.
    /// Left out when on.
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub http3: bool,
    /// The HSTS header edges add to HTTPS responses; absent = off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hsts: Option<Hsts>,
    /// The Pages version the edges serve instead of the origin; absent =
    /// none (the origin serves).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pages_version: Option<Uuid>,
    /// Path pattern -> origin or Pages version; first match wins. Set
    /// through `/v1/owners/{owner}/sites/{site}/routes` (or a deploy), not
    /// through a site spec.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<Route>,
    /// Path -> redirect; first match wins (see
    /// [`redirects`](super::redirects)).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redirects: Vec<Redirect>,
    /// Path -> the path served instead; first match wins, applied once.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rewrites: Vec<Rewrite>,
    /// Set from a project file (`mycel.jsonc`) through
    /// `PUT /v1/owners/{owner}/sites/{site}/project`: while set, a PUT of
    /// the site or its routes and a non-empty PATCH of the site are refused
    /// with 409. A deploy of the file keeps it set; an unlink
    /// (`DELETE .../sites/{site}/managed`) clears it. Absent = not managed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub managed: Option<Managed>,
    pub created_at: i64,
    pub updated_at: i64,
    /// The CNAMEs the site's wildcard names need for their certificate;
    /// absent when the API has no DNS-01 or the site no wildcard.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns01: Vec<Dns01Delegation>,
}

/// Everything a client sets on a site (create, replace). Unknown keys are
/// refused, also inside an access rule, a redirect or a rewrite (see
/// [`deserialize_access_rules`](super::rules::deserialize_access_rules)).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SiteSpec {
    pub name: String,
    pub hostnames: Vec<String>,
    /// Absent or `null` = none: the site serves its Pages version only
    /// (and answers 404 "Nothing deployed yet" without one).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<Origin>,
    /// Ignored for origins other than `https://`.
    #[serde(default, skip_serializing_if = "OriginTls::is_default")]
    pub origin_tls: OriginTls,
    #[serde(default)]
    pub owner_hints: Option<bool>,
    #[serde(default = "yes")]
    pub cache: bool,
    #[serde(default)]
    pub cache_rules: Vec<Rule>,
    /// Off unless a spec turns it on.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub https_redirect: bool,
    /// Must be one of `hostnames` (exact, not a wildcard).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canonical_hostname: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub header_rules: Vec<HeaderRule>,
    /// Checked by [`check_fallback_origins`]; a `tunnel:` one names a
    /// tunnel of the site's owner.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fallback_origins: Vec<Origin>,
    #[serde(
        default,
        deserialize_with = "super::rules::deserialize_access_rules",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub rules: Vec<AccessRule>,
    /// On unless a spec turns it off.
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub http3: bool,
    /// Absent = off; checked by [`Hsts::check`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hsts: Option<Hsts>,
    /// Checked as a set by [`crate::redirects::check`].
    #[serde(
        default,
        deserialize_with = "super::redirects::deserialize_redirects",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub redirects: Vec<Redirect>,
    #[serde(
        default,
        deserialize_with = "super::redirects::deserialize_rewrites",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub rewrites: Vec<Rewrite>,
}

/// When and by whom a site was last set from a project file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Managed {
    /// Unix seconds of the last apply.
    pub at: i64,
    /// Who applied it: `local`, `token:<id>`, or, for a caller trusted for
    /// every owner, the principal it named in `x-mycel-on-behalf-of` (as for
    /// Pages versions).
    pub by: String,
}

/// `PUT /v1/owners/{owner}/sites/{site}/project`: a whole site as a project
/// file (`mycel.jsonc`) describes it. Every setting of [`SiteSpec`] but the
/// name (the `{site}` key names the site), with the same defaults: a key
/// left out is reset to its default. `routes` present (also `[]`) replaces
/// the site's routes, absent keeps them. Creates the site when missing and
/// marks it [`Managed`]. Unknown keys are refused as in [`SiteSpec`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SiteProject {
    pub hostnames: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<Origin>,
    #[serde(default, skip_serializing_if = "OriginTls::is_default")]
    pub origin_tls: OriginTls,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_hints: Option<bool>,
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub cache: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cache_rules: Vec<Rule>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub https_redirect: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canonical_hostname: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub header_rules: Vec<HeaderRule>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fallback_origins: Vec<Origin>,
    #[serde(
        default,
        deserialize_with = "super::rules::deserialize_access_rules",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub rules: Vec<AccessRule>,
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub http3: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hsts: Option<Hsts>,
    #[serde(
        default,
        deserialize_with = "super::redirects::deserialize_redirects",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub redirects: Vec<Redirect>,
    #[serde(
        default,
        deserialize_with = "super::redirects::deserialize_rewrites",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub rewrites: Vec<Rewrite>,
    /// Checked as for `PUT .../routes`, against the site as this project
    /// sets it (an origin removed together with its routes is fine).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "super::routes::deserialize_specs"
    )]
    pub routes: Option<Vec<Route>>,
}

impl SiteProject {
    /// The spec for the site named `name`.
    pub fn spec(&self, name: impl Into<String>) -> SiteSpec {
        SiteSpec {
            name: name.into(),
            hostnames: self.hostnames.clone(),
            origin: self.origin.clone(),
            origin_tls: self.origin_tls.clone(),
            owner_hints: self.owner_hints,
            cache: self.cache,
            cache_rules: self.cache_rules.clone(),
            https_redirect: self.https_redirect,
            canonical_hostname: self.canonical_hostname.clone(),
            header_rules: self.header_rules.clone(),
            fallback_origins: self.fallback_origins.clone(),
            rules: self.rules.clone(),
            http3: self.http3,
            hsts: self.hsts.clone(),
            redirects: self.redirects.clone(),
            rewrites: self.rewrites.clone(),
        }
    }
}

/// `cache` and `http3` are on unless a spec says otherwise.
fn yes() -> bool {
    true
}

fn is_true(value: &bool) -> bool {
    *value
}

/// The `Strict-Transport-Security` header edges add to HTTPS responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hsts {
    /// Seconds browsers remember; 0 makes them forget (the way out).
    #[serde(default = "default_hsts_max_age")]
    pub max_age: u32,
    /// Also for every subdomain of the site's names.
    #[serde(default)]
    pub include_subdomains: bool,
    /// Asks for the browsers' preload lists; needs `include_subdomains`
    /// and a `max_age` of a year.
    #[serde(default)]
    pub preload: bool,
}

/// 180 days.
const DEFAULT_HSTS_MAX_AGE: u32 = 15_552_000;

/// What the preload lists ask for: one year.
const PRELOAD_MAX_AGE: u32 = 31_536_000;

fn default_hsts_max_age() -> u32 {
    DEFAULT_HSTS_MAX_AGE
}

impl Default for Hsts {
    fn default() -> Self {
        Self {
            max_age: DEFAULT_HSTS_MAX_AGE,
            include_subdomains: false,
            preload: false,
        }
    }
}

impl Hsts {
    /// `preload` needs `include_subdomains` and a `max_age` of a year.
    pub fn check(&self) -> Result<(), String> {
        if !self.preload {
            return Ok(());
        }
        if !self.include_subdomains {
            return Err("hsts.preload needs hsts.include_subdomains".into());
        }
        if self.max_age < PRELOAD_MAX_AGE {
            return Err("hsts.preload needs hsts.max_age of at least 31536000 (1 year)".into());
        }
        Ok(())
    }

    /// The header value: `max-age=<n>[; includeSubDomains][; preload]`.
    pub fn header_value(&self) -> String {
        let mut value = format!("max-age={}", self.max_age);
        if self.include_subdomains {
            value.push_str("; includeSubDomains");
        }
        if self.preload {
            value.push_str("; preload");
        }
        value
    }
}

/// Fields to change; absent ones stay. `origin: null` removes the origin
/// (the site serves its Pages version only), `owner_hints: null` resets to
/// the edge's default, `canonical_hostname: null` removes it, `hsts: null`
/// turns it off. Unknown keys are refused as in [`SiteSpec`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SitePatch {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostnames: Option<Vec<String>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub origin: Option<Option<Origin>>,
    /// Replaces the whole object; `{}` resets to the default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_tls: Option<OriginTls>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub owner_hints: Option<Option<bool>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache: Option<bool>,
    /// Replaces all rules.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_rules: Option<Vec<Rule>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub https_redirect: Option<bool>,
    /// `null` removes it (every name serves again).
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub canonical_hostname: Option<Option<String>>,
    /// Replaces all header rules.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header_rules: Option<Vec<HeaderRule>>,
    /// Replaces all fallback origins; `[]` removes them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_origins: Option<Vec<Origin>>,
    /// Replaces all access rules.
    #[serde(
        default,
        deserialize_with = "super::rules::deserialize_optional_access_rules",
        skip_serializing_if = "Option::is_none"
    )]
    pub rules: Option<Vec<AccessRule>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http3: Option<bool>,
    /// `null` turns it off; an object replaces the whole setting (fields
    /// left out take their defaults).
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub hsts: Option<Option<Hsts>>,
    /// Replaces all redirects.
    #[serde(
        default,
        deserialize_with = "super::redirects::deserialize_optional_redirects",
        skip_serializing_if = "Option::is_none"
    )]
    pub redirects: Option<Vec<Redirect>>,
    /// Replaces all rewrites.
    #[serde(
        default,
        deserialize_with = "super::redirects::deserialize_optional_rewrites",
        skip_serializing_if = "Option::is_none"
    )]
    pub rewrites: Option<Vec<Rewrite>>,
}

/// `Some(value)` for a field that is present, even when it is `null`.
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<Option<T>>, D::Error> {
    Option::<T>::deserialize(deserializer).map(Some)
}

impl SitePatch {
    /// The spec `site` has once the patch is applied.
    pub fn apply(self, site: Site) -> SiteSpec {
        SiteSpec {
            name: self.name.unwrap_or(site.name),
            hostnames: self.hostnames.unwrap_or(site.hostnames),
            origin: self.origin.unwrap_or(site.origin),
            origin_tls: self.origin_tls.unwrap_or(site.origin_tls),
            owner_hints: self.owner_hints.unwrap_or(site.owner_hints),
            cache: self.cache.unwrap_or(site.cache),
            cache_rules: self.cache_rules.unwrap_or(site.cache_rules),
            https_redirect: self.https_redirect.unwrap_or(site.https_redirect),
            canonical_hostname: self.canonical_hostname.unwrap_or(site.canonical_hostname),
            header_rules: self.header_rules.unwrap_or(site.header_rules),
            fallback_origins: self.fallback_origins.unwrap_or(site.fallback_origins),
            rules: self.rules.unwrap_or(site.rules),
            http3: self.http3.unwrap_or(site.http3),
            hsts: self.hsts.unwrap_or(site.hsts),
            redirects: self.redirects.unwrap_or(site.redirects),
            rewrites: self.rewrites.unwrap_or(site.rewrites),
        }
    }
}

/// Where a site's requests go.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum Origin {
    /// Through the agent sessions of the tunnel with this name.
    Tunnel(String),
    /// To a plain HTTP server the edge can reach itself.
    Http(Authority),
    /// To an HTTPS server the edge can reach itself; its certificate is
    /// checked as the site's [`OriginTls`] says (port 443 unless given).
    Https(Authority),
}

impl Origin {
    /// The authority of an `http://` or `https://` origin.
    pub fn authority(&self) -> Option<&Authority> {
        match self {
            Self::Tunnel(_) => None,
            Self::Http(authority) | Self::Https(authority) => Some(authority),
        }
    }

    /// Checks the port of an `http://` or `https://` origin the way Mycel
    /// wants new ones: ASCII digits only, no leading zero, 1 to 65535 (an
    /// origin without a port is fine, as is a tunnel). [`FromStr`] is laxer
    /// (it takes `:+80`, `:0080`) so that stored origins load.
    pub fn check_port(&self) -> Result<(), String> {
        let Some(authority) = self.authority() else {
            return Ok(());
        };
        let rest = &authority.as_str()[authority.host().len()..];
        let Some(port) = rest.strip_prefix(':') else {
            return Ok(());
        };
        let digits = !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit());
        if digits && !port.starts_with('0') && port.parse::<u16>().is_ok() {
            Ok(())
        } else {
            Err(format!(
                "origin {self}: bad port {port:?} (digits, 1 to 65535, no leading zero)"
            ))
        }
    }
}

/// Checks a site's fallback origins: an error for any fallback on a site
/// without an origin, more than [`MAX_FALLBACK_ORIGINS`], one given twice,
/// one equal to `origin`, or a bad port (see [`Origin::check_port`]).
/// Whether a `tunnel:` one names a tunnel of the owner is the server's to
/// check.
pub fn check_fallback_origins(origin: Option<&Origin>, fallbacks: &[Origin]) -> Result<(), String> {
    check_fallback_origins_with(origin, fallbacks, |_| true)
}

/// [`check_fallback_origins`], with the port checked only where
/// `check_port` says so (a stored fallback that loads is let through, as
/// the origin is).
pub fn check_fallback_origins_with(
    origin: Option<&Origin>,
    fallbacks: &[Origin],
    check_port: impl Fn(&Origin) -> bool,
) -> Result<(), String> {
    if fallbacks.is_empty() {
        return Ok(());
    }
    let Some(origin) = origin else {
        return Err(
            "a site without an origin has no fallback origins: remove them too (or keep the \
             origin)"
                .into(),
        );
    };
    if fallbacks.len() > MAX_FALLBACK_ORIGINS {
        return Err(format!(
            "at most {MAX_FALLBACK_ORIGINS} fallback origins per site"
        ));
    }
    for (index, fallback) in fallbacks.iter().enumerate() {
        if fallback == origin {
            return Err(format!(
                "fallback origin {fallback} is the site's origin already"
            ));
        }
        if fallbacks[..index].contains(fallback) {
            return Err(format!("fallback origin {fallback} given twice"));
        }
        if check_port(fallback) {
            fallback
                .check_port()
                .map_err(|error| format!("fallback origin {}: {error}", index + 1))?;
        }
    }
    Ok(())
}

/// Whether the origin or one of the fallbacks is an `https://` origin (the
/// site's `origin_tls` applies to them).
pub fn any_https(origin: Option<&Origin>, fallbacks: &[Origin]) -> bool {
    origin
        .into_iter()
        .chain(fallbacks)
        .any(|o| matches!(o, Origin::Https(_)))
}

/// How the edge checks an `https://` origin's certificate. Ignored (and not
/// stored) for other origins.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OriginTls {
    /// `public` (the default): a certificate from a public CA (the webpki
    /// roots) for [`Self::server_name`]. `none`: any certificate, for
    /// self-hosted setups whose origin has a self-signed one.
    #[serde(default, skip_serializing_if = "OriginVerify::is_public")]
    pub verify: OriginVerify,
    /// Name sent as SNI and checked against the certificate; `None` = the
    /// origin's host (a DNS name or an IP address).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_name: Option<String>,
}

impl OriginTls {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// `server_name` must be a DNS name (no wildcard) or an IP address;
    /// returns the settings with the name normalized (lowercase, no
    /// trailing dot).
    pub fn checked(self) -> Result<Self, String> {
        let server_name = match self.server_name {
            None => None,
            Some(name) => {
                let trimmed = bare_host(name.trim());
                if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
                    Some(ip.to_string())
                } else {
                    let host = normalize_hostname(trimmed)
                        .map_err(|err| format!("origin_tls.server_name: {err}"))?;
                    if host.starts_with("*.") {
                        return Err(format!(
                            "origin_tls.server_name {name:?}: a name, not a wildcard"
                        ));
                    }
                    Some(host)
                }
            }
        };
        Ok(Self {
            verify: self.verify,
            server_name,
        })
    }
}

/// See [`OriginTls::verify`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OriginVerify {
    #[default]
    Public,
    /// No certificate check: encrypted, but open to anyone on the path.
    None,
}

impl OriginVerify {
    pub fn is_public(&self) -> bool {
        *self == Self::Public
    }
}

impl FromStr for OriginVerify {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text {
            "public" => Ok(Self::Public),
            "none" => Ok(Self::None),
            _ => Err(format!("origin verify {text:?}: expected public or none")),
        }
    }
}

impl fmt::Display for OriginVerify {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Public => "public",
            Self::None => "none",
        })
    }
}

impl FromStr for Origin {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if let Some(name) = text.strip_prefix("tunnel:") {
            check_name(name)?;
            return Ok(Self::Tunnel(name.to_owned()));
        }
        let uri: Uri = text
            .parse()
            .map_err(|err| format!("origin {text}: {err}"))?;
        let https = match uri.scheme_str() {
            Some("http") => false,
            Some("https") => true,
            _ => {
                return Err(format!(
                    "origin {text}: expected tunnel:<name>, http://host[:port] or \
                     https://host[:port]"
                ));
            }
        };
        if uri.path_and_query().is_some_and(|p| p.as_str() != "/") {
            return Err(format!("origin {text}: an origin has no path"));
        }
        let authority = uri
            .authority()
            .ok_or_else(|| format!("origin {text}: host missing"))?;
        if authority.as_str().contains('@') {
            return Err(format!("origin {text}: no user info in origins"));
        }
        // Whatever follows the host is `:<port>`, a port of 1 to 65535.
        let rest = &authority.as_str()[authority.host().len()..];
        if !rest.is_empty() && authority.port_u16().is_none_or(|port| port == 0) {
            return Err(format!(
                "origin {text}: bad port {:?} (1 to 65535)",
                rest.trim_start_matches(':')
            ));
        }
        if https {
            Ok(Self::Https(authority.clone()))
        } else {
            Ok(Self::Http(authority.clone()))
        }
    }
}

impl fmt::Display for Origin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tunnel(name) => write!(f, "tunnel:{name}"),
            Self::Http(authority) => write!(f, "http://{authority}"),
            Self::Https(authority) => write!(f, "https://{authority}"),
        }
    }
}

impl TryFrom<String> for Origin {
    type Error = String;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        text.parse()
    }
}

impl From<Origin> for String {
    fn from(origin: Origin) -> Self {
        origin.to_string()
    }
}

/// Site and tunnel names: letters, digits, `-`, `_`, `.`. (The server also
/// refuses names that parse as UUIDs: paths take an ID or a name.)
pub fn check_name(name: &str) -> Result<(), String> {
    let ok = !name.is_empty()
        && name.len() <= 63
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if ok {
        Ok(())
    } else {
        Err(format!(
            "bad name {name:?}: use 1-63 letters, digits, '-', '_' or '.'"
        ))
    }
}

/// Lowercase, no trailing dot; checks the labels (`*` only as the first one).
pub fn normalize_hostname(host: &str) -> Result<String, String> {
    let lower = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let bad = |why: &str| Err(format!("bad hostname {host:?}: {why}"));
    if lower.is_empty() || lower.len() > 253 {
        return bad("empty or too long");
    }
    let labels: Vec<&str> = lower.split('.').collect();
    if labels.len() < 2 {
        return bad("needs at least one dot");
    }
    for (i, label) in labels.iter().enumerate() {
        if *label == "*" && i == 0 && labels.len() > 2 {
            continue;
        }
        let valid = !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-');
        if !valid {
            return bad("labels are letters, digits and '-' (IDN as xn--)");
        }
    }
    Ok(lower)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hsts_serde_and_header() {
        let hsts: Hsts = serde_json::from_str("{}").unwrap();
        assert_eq!(hsts, Hsts::default());
        assert_eq!(hsts.max_age, 15_552_000);
        assert_eq!(hsts.header_value(), "max-age=15552000");
        assert_eq!(
            serde_json::to_string(&hsts).unwrap(),
            r#"{"max_age":15552000,"include_subdomains":false,"preload":false}"#
        );
        assert!(serde_json::from_str::<Hsts>(r#"{"maxage": 1}"#).is_err());
        let full = Hsts {
            max_age: 63_072_000,
            include_subdomains: true,
            preload: true,
        };
        assert_eq!(
            full.header_value(),
            "max-age=63072000; includeSubDomains; preload"
        );
        assert_eq!(full.check(), Ok(()));
        let sub = Hsts {
            include_subdomains: true,
            ..Hsts::default()
        };
        assert_eq!(sub.header_value(), "max-age=15552000; includeSubDomains");
    }

    #[test]
    fn hsts_check() {
        let preload = Hsts {
            max_age: 31_536_000,
            include_subdomains: false,
            preload: true,
        };
        assert_eq!(
            preload.check(),
            Err("hsts.preload needs hsts.include_subdomains".into())
        );
        let short = Hsts {
            max_age: 31_535_999,
            include_subdomains: true,
            preload: true,
        };
        assert_eq!(
            short.check(),
            Err("hsts.preload needs hsts.max_age of at least 31536000 (1 year)".into())
        );
        let year = Hsts {
            include_subdomains: true,
            max_age: 31_536_000,
            preload: true,
        };
        assert_eq!(year.check(), Ok(()));
        let off = Hsts {
            max_age: 0,
            ..Hsts::default()
        };
        assert_eq!(off.check(), Ok(()));
        assert_eq!(off.header_value(), "max-age=0");
    }

    #[test]
    fn an_origin_is_optional() {
        let spec: SiteSpec = serde_json::from_str(r#"{"name": "w", "hostnames": []}"#).unwrap();
        assert_eq!(spec.origin, None);
        let json = serde_json::to_string(&spec).unwrap();
        assert!(!json.contains("origin"), "{json}");
        let spec: SiteSpec =
            serde_json::from_str(r#"{"name": "w", "hostnames": [], "origin": null}"#).unwrap();
        assert_eq!(spec.origin, None);

        let patch: SitePatch = serde_json::from_str(r#"{"origin": null}"#).unwrap();
        assert_eq!(patch.origin, Some(None));
        let patch: SitePatch = serde_json::from_str(r#"{"origin": "tunnel:a"}"#).unwrap();
        assert_eq!(patch.origin, Some(Some(Origin::Tunnel("a".into()))));
        let patch: SitePatch = serde_json::from_str("{}").unwrap();
        assert_eq!(patch.origin, None);
        // Removing it round-trips (clients send what they parse).
        let removed = SitePatch {
            origin: Some(None),
            ..SitePatch::default()
        };
        let json = serde_json::to_string(&removed).unwrap();
        assert_eq!(json, r#"{"origin":null}"#);
        assert_eq!(serde_json::from_str::<SitePatch>(&json).unwrap(), removed);
    }

    #[test]
    fn http3_and_hsts_in_specs_and_patches() {
        let spec: SiteSpec =
            serde_json::from_str(r#"{"name": "w", "hostnames": [], "origin": "tunnel:a"}"#)
                .unwrap();
        assert!(spec.http3);
        assert_eq!(spec.hsts, None);
        let json = serde_json::to_string(&spec).unwrap();
        assert!(!json.contains("http3") && !json.contains("hsts"), "{json}");
        let spec: SiteSpec = serde_json::from_str(
            r#"{"name": "w", "hostnames": [], "origin": "tunnel:a", "http3": false,
                "hsts": {"include_subdomains": true}}"#,
        )
        .unwrap();
        assert!(!spec.http3);
        assert_eq!(
            spec.hsts,
            Some(Hsts {
                include_subdomains: true,
                ..Hsts::default()
            })
        );
        let json = serde_json::to_string(&spec).unwrap();
        assert!(json.contains(r#""http3":false"#), "{json}");
        assert!(json.contains(r#""max_age":15552000"#), "{json}");

        let patch: SitePatch = serde_json::from_str(r#"{"hsts": null}"#).unwrap();
        assert_eq!(patch.hsts, Some(None));
        assert_eq!(patch.http3, None);
        let patch: SitePatch = serde_json::from_str(r#"{"hsts": {}, "http3": true}"#).unwrap();
        assert_eq!(patch.hsts, Some(Some(Hsts::default())));
        assert_eq!(patch.http3, Some(true));
        assert_eq!(SitePatch::default().hsts, None);
    }

    #[test]
    fn origins_parse_and_print() {
        let origin: Origin = "tunnel:app".parse().unwrap();
        assert_eq!(origin, Origin::Tunnel("app".into()));
        assert_eq!(origin.to_string(), "tunnel:app");

        let origin: Origin = "http://127.0.0.1:8080".parse().unwrap();
        assert_eq!(origin.to_string(), "http://127.0.0.1:8080");
        assert_eq!(
            "http://[::1]:8080/".parse::<Origin>().unwrap().to_string(),
            "http://[::1]:8080"
        );

        let origin: Origin = "https://origin.example.com".parse().unwrap();
        assert_eq!(origin, Origin::Https("origin.example.com".parse().unwrap()));
        assert_eq!(origin.to_string(), "https://origin.example.com");
        assert_eq!(
            "https://[2001:db8::1]:8443/"
                .parse::<Origin>()
                .unwrap()
                .to_string(),
            "https://[2001:db8::1]:8443"
        );

        for bad in [
            "https://a.example/path",
            "https://user@a.example",
            "ftp://a.example",
            "a.example",
            "http://a.example/path",
            "http://user@a.example",
            "tunnel:",
            "tunnel:a b",
            "http://a.example:0",
            "https://a.example:99999",
            "http://a.example:",
            "http://[::1]:0",
            "http://[::1]:",
        ] {
            assert!(bad.parse::<Origin>().is_err(), "{bad}");
        }
    }

    #[test]
    fn origin_tls() {
        let tls: OriginTls = serde_json::from_str("{}").unwrap();
        assert!(tls.is_default());
        assert_eq!(serde_json::to_string(&tls).unwrap(), "{}");
        let tls: OriginTls =
            serde_json::from_str(r#"{"verify": "none", "server_name": "App.Example.com."}"#)
                .unwrap();
        assert_eq!(tls.verify, OriginVerify::None);
        assert_eq!(
            tls.checked().unwrap().server_name.as_deref(),
            Some("app.example.com")
        );
        assert!(serde_json::from_str::<OriginTls>(r#"{"verify": "mycel"}"#).is_err());
        assert!(serde_json::from_str::<OriginTls>(r#"{"sni": "a.example"}"#).is_err());
        let ip = OriginTls {
            server_name: Some("[2001:db8::1]".into()),
            ..OriginTls::default()
        };
        assert_eq!(
            ip.checked().unwrap().server_name.as_deref(),
            Some("2001:db8::1")
        );
        for bad in ["*.example.com", "localhost", "a b", ""] {
            let tls = OriginTls {
                server_name: Some(bad.into()),
                ..OriginTls::default()
            };
            assert!(tls.checked().is_err(), "{bad}");
        }
        assert_eq!("none".parse::<OriginVerify>().unwrap(), OriginVerify::None);
        assert!("strict".parse::<OriginVerify>().is_err());
    }

    #[test]
    fn hostnames() {
        assert_eq!(
            normalize_hostname(" App.Example.com. ").unwrap(),
            "app.example.com"
        );
        assert_eq!(
            normalize_hostname("*.example.com").unwrap(),
            "*.example.com"
        );
        for bad in ["localhost", "*.com", "a.*.com", "-a.com", "a_b.com", ""] {
            assert!(normalize_hostname(bad).is_err(), "{bad}");
        }
        assert!(check_name("web-1.prod_a").is_ok());
        for bad in ["", "a b", "a/b", &"a".repeat(64)] {
            assert!(check_name(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn origin_port_check() {
        for ok in [
            "http://origin.invalid",
            "http://origin.invalid:80",
            "https://origin.invalid:8080",
            "http://origin.invalid:65535",
            "http://[::1]:8080",
            "http://[::1]",
            "tunnel:x",
        ] {
            let origin: Origin = ok.parse().unwrap();
            assert_eq!(origin.check_port(), Ok(()), "{ok}");
        }
        for bad in [
            "http://origin.invalid:+80",
            "http://origin.invalid:0080",
            "http://origin.invalid:080",
            "http://[::1]:+80",
        ] {
            // Still parsed, so stored origins load; only the check refuses.
            let origin: Origin = bad.parse().unwrap();
            let err = origin.check_port().unwrap_err();
            assert!(err.contains("bad port"), "{bad}: {err}");
        }
        let err = "http://origin.invalid:+80"
            .parse::<Origin>()
            .unwrap()
            .check_port()
            .unwrap_err();
        assert_eq!(
            err,
            r#"origin http://origin.invalid:+80: bad port "+80" (digits, 1 to 65535, no leading zero)"#
        );
        // Refused by the parser already: zero, too big, nothing after the colon.
        for bad in [
            "http://origin.invalid:0",
            "http://origin.invalid:65536",
            "http://origin.invalid:",
        ] {
            let parsed = bad.parse::<Origin>();
            assert!(
                parsed.is_err() || parsed.unwrap().check_port().is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn fallback_origins_checked() {
        let origin: Origin = "tunnel:main".parse().unwrap();
        let parse = |list: &[&str]| -> Vec<Origin> {
            list.iter().map(|text| text.parse().unwrap()).collect()
        };
        let check = |fallbacks: &[&str]| check_fallback_origins(Some(&origin), &parse(fallbacks));
        assert_eq!(check(&[]), Ok(()));
        assert_eq!(check_fallback_origins(None, &[]), Ok(()));
        assert_eq!(
            check(&["tunnel:spare", "https://b.example", "http://[::1]:8080"]),
            Ok(())
        );
        let err = check(&["tunnel:main"]).unwrap_err();
        assert!(err.contains("the site's origin"), "{err}");
        let err = check(&["http://b.example", "http://B.example"]).unwrap_err();
        assert!(err.contains("twice"), "{err}");
        let err = check(&["http://b.example:0080"]).unwrap_err();
        assert!(err.starts_with("fallback origin 1: "), "{err}");
        // A stored one is let through.
        let stored = parse(&["http://b.example:0080"]);
        assert_eq!(
            check_fallback_origins_with(Some(&origin), &stored, |_| false),
            Ok(())
        );
        let five = [
            "http://a.example",
            "http://b.example",
            "http://c.example",
            "http://d.example",
            "http://e.example",
        ];
        assert!(check(&five).unwrap_err().contains("at most 4"));
        assert_eq!(check(&five[..4]), Ok(()));
        // Only with an origin.
        let err = check_fallback_origins(None, &parse(&["http://a.example"])).unwrap_err();
        assert!(err.contains("without an origin"), "{err}");

        assert!(!any_https(Some(&origin), &parse(&["http://a.example"])));
        assert!(any_https(Some(&origin), &parse(&["https://a.example"])));
        assert!(!any_https(None, &[]));
    }

    #[test]
    fn fallbacks_and_rules_omitted_when_empty() {
        let spec: SiteSpec = serde_json::from_str(
            r#"{"name": "web", "hostnames": ["a.example"], "origin": "tunnel:t"}"#,
        )
        .unwrap();
        assert!(spec.fallback_origins.is_empty() && spec.rules.is_empty());
        let json = serde_json::to_string(&spec).unwrap();
        assert!(
            !json.contains("fallback_origins") && !json.contains(r#""rules""#),
            "{json}"
        );
        let spec: SiteSpec = serde_json::from_str(
            r#"{"name": "web", "hostnames": ["a.example"], "origin": "tunnel:t",
                "fallback_origins": ["https://b.example"],
                "rules": [{"path": "/login", "methods": ["POST"], "action": "rate_limit",
                           "rate": {"requests": 10, "period": 60}},
                          {"countries": ["XX"], "action": "block"}]}"#,
        )
        .unwrap();
        assert_eq!(
            spec.fallback_origins,
            vec!["https://b.example".parse::<Origin>().unwrap()]
        );
        assert_eq!(spec.rules.len(), 2);
        assert_eq!(spec.rules[1].path, "*");
        let patch: SitePatch = serde_json::from_str(r#"{"fallback_origins": []}"#).unwrap();
        assert_eq!(patch.fallback_origins, Some(Vec::new()));
        assert_eq!(patch.rules, None);
        let patch: SitePatch = serde_json::from_str(
            r#"{"rules": [{"action": "rate_limit", "rate": {"requests": 5, "period": 1}}]}"#,
        )
        .unwrap();
        assert_eq!(
            patch.rules.unwrap()[0].rate.as_ref().unwrap().to_string(),
            "5/s"
        );
        // A round trip keeps them.
        let json = serde_json::to_string(&spec).unwrap();
        assert_eq!(serde_json::from_str::<SiteSpec>(&json).unwrap(), spec);
        // A project carries them into its spec.
        let project: SiteProject = serde_json::from_str(
            r#"{"hostnames": ["a.example"], "origin": "tunnel:t",
                "fallback_origins": ["https://b.example"],
                "rules": [{"action": "block"}]}"#,
        )
        .unwrap();
        let from_project = project.spec("web");
        assert_eq!(from_project.fallback_origins, spec.fallback_origins);
        assert_eq!(from_project.rules.len(), 1);
    }

    #[test]
    fn unknown_rule_keys_are_refused_from_clients() {
        // A condition this server does not know must not be dropped: the
        // rule would match more than meant. Also inside the rate.
        let base = r#""name": "w", "hostnames": ["w.example.com"], "origin": "tunnel:t""#;
        for rules in [
            r#""rules": [{"asn": [64496], "action": "block"}]"#,
            r#""rules": [{"action": "rate_limit",
                          "rate": {"requests": 1, "period": 1, "burst": 5}}]"#,
        ] {
            let err = serde_json::from_str::<SitePatch>(&format!("{{{rules}}}")).unwrap_err();
            assert!(err.to_string().contains("unknown field"), "{rules}: {err}");
            let err =
                serde_json::from_str::<SiteSpec>(&format!("{{{base}, {rules}}}")).unwrap_err();
            assert!(err.to_string().contains("unknown field"), "{rules}: {err}");
            let err = serde_json::from_str::<SiteProject>(&format!(
                r#"{{"hostnames": ["w.example.com"], {rules}}}"#
            ))
            .unwrap_err();
            assert!(err.to_string().contains("unknown field"), "{rules}: {err}");
        }
        // A site as the API shows and syncs it keeps unknown conditions as they
        // came, so a saved copy matches no more than the rule does.
        let site: Site = serde_json::from_str(
            r#"{"id": "00000000-0000-0000-0000-000000000000", "owner": "o", "name": "w",
                "hostnames": [], "origin": null, "owner_hints": null, "cache": true,
                "cache_rules": [], "https_redirect": false, "created_at": 1, "updated_at": 1,
                "rules": [{"asn": [64496], "action": "block"}]}"#,
        )
        .unwrap();
        assert_eq!(
            site.rules[0].action,
            super::super::rules::AccessAction::Block
        );
        assert_eq!(site.rules[0].extra.names(), ["asn"]);
        let json = serde_json::to_string(&site.rules).unwrap();
        assert_eq!(json, r#"[{"path":"*","action":"block","asn":[64496]}]"#);
        // Clients' rules never have any.
        let patch: SitePatch = serde_json::from_str(r#"{"rules": [{"action": "block"}]}"#).unwrap();
        assert!(patch.rules.unwrap()[0].extra.is_empty());
    }

    #[test]
    fn patch_tells_null_from_absent() {
        let patch: SitePatch = serde_json::from_str(r#"{"owner_hints": null}"#).unwrap();
        assert_eq!(patch.owner_hints, Some(None));
        let patch: SitePatch = serde_json::from_str("{}").unwrap();
        assert_eq!(patch.owner_hints, None);
        assert!(serde_json::from_str::<SitePatch>(r#"{"nme": "x"}"#).is_err());
    }

    /// Rules a client writes are strict (a typo is refused, not dropped);
    /// the site as the API answers it stays lenient.
    #[test]
    fn rules_in_bodies_are_strict() {
        let redirect = r#"{"source": "/a", "destination": "/b", "statusCode": 301}"#;
        let rewrite = r#"{"source": "/a", "destination": "/b", "extra": 1}"#;
        let base = r#""name": "w", "hostnames": ["w.example.com"]"#;
        for (rules, what) in [
            (format!(r#""redirects": [{redirect}]"#), "redirect"),
            (format!(r#""rewrites": [{rewrite}]"#), "rewrite"),
        ] {
            let spec = format!("{{{base}, {rules}}}");
            assert!(
                serde_json::from_str::<SiteSpec>(&spec).is_err(),
                "spec {what}"
            );
            let patch = format!("{{{rules}}}");
            assert!(
                serde_json::from_str::<SitePatch>(&patch).is_err(),
                "patch {what}"
            );
            let project = format!(r#"{{"hostnames": ["w.example.com"], {rules}}}"#);
            assert!(
                serde_json::from_str::<SiteProject>(&project).is_err(),
                "project {what}"
            );
        }

        // Without the typo all three parse; `permanent` defaults to false.
        let good = r#""redirects": [{"source": "/a", "destination": "/b", "status": 301}],
            "rewrites": [{"source": "/c", "destination": "/d"}]"#;
        let spec: SiteSpec = serde_json::from_str(&format!("{{{base}, {good}}}")).unwrap();
        assert_eq!(spec.redirects[0].status, Some(301));
        assert!(!spec.redirects[0].permanent);
        assert_eq!(spec.rewrites[0].destination, "/d");
        let patch: SitePatch = serde_json::from_str(&format!("{{{good}}}")).unwrap();
        assert_eq!(patch.redirects.unwrap().len(), 1);
        assert_eq!(patch.rewrites.unwrap().len(), 1);
        let patch: SitePatch =
            serde_json::from_str(r#"{"redirects": null, "rewrites": []}"#).unwrap();
        assert_eq!((patch.redirects, patch.rewrites), (None, Some(Vec::new())));
        let project: SiteProject =
            serde_json::from_str(&format!(r#"{{"hostnames": ["w.example.com"], {good}}}"#))
                .unwrap();
        assert_eq!(project.spec("w").redirects, spec.redirects);
        // Serialized and parsed again, as clients send them.
        let json = serde_json::to_string(&spec).unwrap();
        assert_eq!(serde_json::from_str::<SiteSpec>(&json).unwrap(), spec);

        // An answer with a key from a newer Mycel still parses.
        let site: Site = serde_json::from_str(&format!(
            r#"{{"id": "00000000-0000-0000-0000-000000000000", "owner": "o", {base},
                "origin": null, "owner_hints": null, "cache": true, "cache_rules": [],
                "https_redirect": false, "created_at": 1, "updated_at": 1,
                "redirects": [{redirect}], "rewrites": [{rewrite}]}}"#
        ))
        .unwrap();
        assert_eq!(site.redirects[0].status, None);
        assert_eq!(site.rewrites.len(), 1);
    }
}
