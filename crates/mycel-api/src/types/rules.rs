//! A site's access rules: an ordered list, each matching requests by path,
//! method, client address, country and User-Agent, and blocking them (403),
//! allowing them (the rest is skipped) or limiting their rate per client
//! (429 with `Retry-After`). Edges check them right after the site lookup,
//! before cache, pages and origin, so cached content is covered too.
//!
//! Evaluation, top to bottom: the first matching `block` or `allow` decides;
//! a matching `rate_limit` counts the request and answers 429 when the
//! client is over the limit, else evaluation goes on (so a site can stack a
//! limit for `/login` on one for `*`, and a later `block` still applies).
//! Limits are counted per edge (PoP), not globally.

use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    str::FromStr,
};

use http::Method;
use serde::{Deserialize, Serialize};

use super::cache::{check_pattern, format_duration, glob, parse_duration};

/// Access rules per site.
pub const MAX_ACCESS_RULES: usize = 100;
/// Addresses and networks one rule may list.
pub const MAX_IPS_PER_RULE: usize = 1000;
/// Countries one rule may list (ISO 3166 has 249).
pub const MAX_COUNTRIES_PER_RULE: usize = 300;
/// Methods one rule may list.
pub const MAX_METHODS_PER_RULE: usize = 16;
/// Longest User-Agent substring.
pub const MAX_USER_AGENT_LEN: usize = 256;
/// Most requests a rate may allow per period.
pub const MAX_RATE_REQUESTS: u32 = 1_000_000;
/// Longest rate period: one day.
pub const MAX_RATE_PERIOD: u32 = 86_400;

/// One access rule of a site. All given conditions must match (AND); the
/// values inside one list are alternatives (OR); an empty list matches
/// everything.
///
/// Not `deny_unknown_fields`: rules travel to edges inside the sync, and an
/// older edge must keep parsing them when a field is added. Fields it does
/// not know are kept in [`AccessRule::extra`] (and written back); edges
/// skip such a rule (see [`AccessRule::unknown`]), since without the
/// condition it would match more.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AccessRule {
    /// Path pattern as in cache rules (`*` = any run of characters); edges
    /// match it against the percent-decoded path without the query.
    #[serde(default = "all_paths")]
    pub path: String,
    /// Uppercase request methods; `HEAD` is not implied by `GET`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub methods: Vec<String>,
    /// Client addresses: `203.0.113.7`, `203.0.113.0/24`, `2001:db8::/32`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ips: Vec<String>,
    /// Uppercase ISO 3166-1 alpha-2 codes of the client's country (GeoIP).
    /// An edge without a GeoIP database knows no country: such conditions
    /// never match there.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub countries: Vec<String>,
    /// Substring of the User-Agent, ASCII case-insensitive; a request
    /// without one does not match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
    pub action: AccessAction,
    /// The limit of a `rate_limit` rule; absent for the other actions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate: Option<Rate>,
    /// Fields of a newer version (a condition this one does not know).
    /// Empty for every rule this version makes or stores (clients' unknown
    /// keys are refused).
    #[serde(flatten)]
    pub extra: ExtraFields,
}

/// Unknown fields of an [`AccessRule`] or a [`Rate`], as they came.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ExtraFields(pub serde_json::Map<String, serde_json::Value>);

impl ExtraFields {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The field names, for logs.
    pub fn names(&self) -> Vec<&str> {
        self.0.keys().map(String::as_str).collect()
    }
}

impl std::hash::Hash for ExtraFields {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        // Keys are sorted (no `preserve_order`), so equal maps print alike.
        serde_json::Value::Object(self.0.clone())
            .to_string()
            .hash(state);
    }
}

fn all_paths() -> String {
    "*".into()
}

/// What a matching rule does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessAction {
    /// 403.
    Block,
    /// Let the request through and skip the remaining rules.
    Allow,
    /// Count the request against [`AccessRule::rate`]; 429 over it.
    RateLimit,
    /// An action from a newer version: never stored, and edges skip the
    /// rule (it neither blocks nor allows).
    #[serde(other)]
    Unknown,
}

/// A rate: `requests` per `period` seconds, a burst of `requests` allowed.
/// Takes unknown keys like [`AccessRule`] (kept in [`Rate::extra`]).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Rate {
    pub requests: u32,
    /// Seconds.
    pub period: u32,
    /// Whom a limit counts.
    #[serde(default, skip_serializing_if = "RateKey::is_ip")]
    pub key: RateKey,
    /// Fields of a newer version; edges skip a rule whose rate has any.
    #[serde(flatten)]
    pub extra: ExtraFields,
}

/// Whom a limit counts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RateKey {
    /// The client address; IPv6 by its /64.
    #[default]
    Ip,
    /// A key from a newer version: never stored; edges count by `ip`.
    #[serde(other)]
    Unknown,
}

impl RateKey {
    fn is_ip(&self) -> bool {
        *self == Self::Ip
    }
}

impl AccessRule {
    /// A rule for `path` with no other condition.
    pub fn new(path: impl Into<String>, action: AccessAction) -> Self {
        Self {
            path: path.into(),
            methods: Vec::new(),
            ips: Vec::new(),
            countries: Vec::new(),
            user_agent: None,
            action,
            rate: None,
            extra: ExtraFields::default(),
        }
    }

    /// Whether the pattern matches `path` (without the query).
    pub fn matches_path(&self, path: &str) -> bool {
        glob(&self.path, path)
    }

    /// What of the rule this version does not know (a newer version's
    /// field or action), for the edge's log; `None` when it knows it all.
    /// Edges skip such a rule: it neither blocks, allows nor limits.
    pub fn unknown(&self) -> Option<String> {
        let mut parts = Vec::new();
        if self.action == AccessAction::Unknown {
            parts.push("action".to_owned());
        }
        parts.extend(
            self.extra
                .names()
                .iter()
                .map(|name| format!("field {name:?}")),
        );
        if let Some(rate) = &self.rate {
            parts.extend(
                rate.extra
                    .names()
                    .iter()
                    .map(|name| format!("rate field {name:?}")),
            );
        }
        (!parts.is_empty()).then(|| parts.join(", "))
    }

    /// Uppercases methods and countries, writes addresses in their short
    /// form (`203.0.113.5/24` -> `203.0.113.0/24`, `/32` dropped) and
    /// drops duplicates. Entries that do not parse stay for
    /// [`AccessRule::check`] to report.
    pub fn normalize(mut self) -> Self {
        fn dedup(list: &mut Vec<String>) {
            let mut seen = std::collections::HashSet::new();
            list.retain(|item| seen.insert(item.clone()));
        }
        for method in &mut self.methods {
            method.make_ascii_uppercase();
        }
        for country in &mut self.countries {
            *country = country.trim().to_ascii_uppercase();
        }
        for ip in &mut self.ips {
            if let Ok(cidr) = ip.parse::<Cidr>() {
                *ip = cidr.to_string();
            }
        }
        dedup(&mut self.methods);
        dedup(&mut self.countries);
        dedup(&mut self.ips);
        self
    }

    /// Why the rule cannot be stored, if it cannot (methods and countries
    /// uppercase, see [`AccessRule::normalize`]).
    pub fn check(&self) -> Result<(), String> {
        check_pattern(&self.path)?;
        let at = &self.path;
        if !self.extra.is_empty() {
            return Err(format!(
                "rule {at:?}: unknown field(s) {}",
                self.extra.names().join(", ")
            ));
        }
        if self.methods.len() > MAX_METHODS_PER_RULE {
            return Err(format!(
                "rule {at:?}: at most {MAX_METHODS_PER_RULE} methods"
            ));
        }
        for method in &self.methods {
            if method.is_empty()
                || method.len() > 32
                || method.bytes().any(|b| b.is_ascii_lowercase())
                || Method::from_bytes(method.as_bytes()).is_err()
            {
                return Err(format!(
                    "rule {at:?}: {method:?} is not an uppercase HTTP method"
                ));
            }
        }
        if self.ips.len() > MAX_IPS_PER_RULE {
            return Err(format!(
                "rule {at:?}: at most {MAX_IPS_PER_RULE} addresses or networks"
            ));
        }
        for ip in &self.ips {
            ip.parse::<Cidr>()
                .map_err(|error| format!("rule {at:?}: {error}"))?;
        }
        if self.countries.len() > MAX_COUNTRIES_PER_RULE {
            return Err(format!(
                "rule {at:?}: at most {MAX_COUNTRIES_PER_RULE} countries"
            ));
        }
        for country in &self.countries {
            if country.len() != 2 || !country.bytes().all(|b| b.is_ascii_uppercase()) {
                return Err(format!(
                    "rule {at:?}: {country:?} is not an uppercase two-letter country code"
                ));
            }
        }
        if let Some(agent) = &self.user_agent
            && (agent.is_empty()
                || agent.len() > MAX_USER_AGENT_LEN
                || agent.chars().any(char::is_control))
        {
            return Err(format!(
                "rule {at:?}: the User-Agent substring must be 1 to {MAX_USER_AGENT_LEN} bytes \
                 without control characters"
            ));
        }
        match (self.action, &self.rate) {
            (AccessAction::Unknown, _) => Err(format!("rule {at:?}: unknown action")),
            (AccessAction::RateLimit, None) => Err(format!(
                "rule {at:?}: rate_limit needs a rate (e.g. 10/min)"
            )),
            (AccessAction::RateLimit, Some(rate)) => rate
                .check()
                .map_err(|error| format!("rule {at:?}: {error}")),
            (_, Some(_)) => Err(format!("rule {at:?}: only rate_limit rules have a rate")),
            (_, None) => Ok(()),
        }
    }
}

/// Whether an access rule's path pattern matches `path`, for edges that
/// keep the pattern apart from the rule.
pub fn path_matches(pattern: &str, path: &str) -> bool {
    glob(pattern, path)
}

/// Why a site's rule list cannot be stored, if it cannot.
pub fn check_access_rules(rules: &[AccessRule]) -> Result<(), String> {
    if rules.len() > MAX_ACCESS_RULES {
        return Err(format!("at most {MAX_ACCESS_RULES} access rules per site"));
    }
    for (index, rule) in rules.iter().enumerate() {
        rule.check()
            .map_err(|error| format!("access rule {}: {error}", index + 1))?;
    }
    Ok(())
}

/// An access rule as a client writes it (a site spec, patch, project body
/// or file): unknown keys are refused, so a condition this version does not
/// know is a 400 instead of a rule that matches more than meant.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AccessRuleSpec {
    #[serde(default = "all_paths")]
    path: String,
    #[serde(default)]
    methods: Vec<String>,
    #[serde(default)]
    ips: Vec<String>,
    #[serde(default)]
    countries: Vec<String>,
    #[serde(default)]
    user_agent: Option<String>,
    action: AccessAction,
    #[serde(default)]
    rate: Option<RateSpec>,
}

/// A rate as a client writes it (strict like [`AccessRuleSpec`]).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RateSpec {
    requests: u32,
    period: u32,
    #[serde(default)]
    key: RateKey,
}

impl From<AccessRuleSpec> for AccessRule {
    fn from(spec: AccessRuleSpec) -> Self {
        Self {
            path: spec.path,
            methods: spec.methods,
            ips: spec.ips,
            countries: spec.countries,
            user_agent: spec.user_agent,
            action: spec.action,
            rate: spec.rate.map(|rate| Rate {
                requests: rate.requests,
                period: rate.period,
                key: rate.key,
                extra: ExtraFields::default(),
            }),
            extra: ExtraFields::default(),
        }
    }
}

/// `serde(deserialize_with)` for the access rules of a client-written body:
/// unknown keys inside a rule or its rate are refused.
pub fn deserialize_access_rules<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<AccessRule>, D::Error> {
    let specs = Vec::<AccessRuleSpec>::deserialize(deserializer)?;
    Ok(specs.into_iter().map(AccessRule::from).collect())
}

/// [`deserialize_access_rules`] for an optional list (a patch, a file).
pub fn deserialize_optional_access_rules<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Vec<AccessRule>>, D::Error> {
    let specs = Option::<Vec<AccessRuleSpec>>::deserialize(deserializer)?;
    Ok(specs.map(|list| list.into_iter().map(AccessRule::from).collect()))
}

impl Rate {
    /// `requests` per `period` seconds, by client address.
    pub fn new(requests: u32, period: u32) -> Self {
        Self {
            requests,
            period,
            key: RateKey::Ip,
            extra: ExtraFields::default(),
        }
    }

    /// Why the rate cannot be stored, if it cannot.
    pub fn check(&self) -> Result<(), String> {
        if self.requests == 0 || self.requests > MAX_RATE_REQUESTS {
            return Err(format!(
                "a rate allows 1 to {MAX_RATE_REQUESTS} requests per period"
            ));
        }
        if self.period == 0 || self.period > MAX_RATE_PERIOD {
            return Err("a rate's period is 1 s to 1 day".into());
        }
        if self.key == RateKey::Unknown {
            return Err("unknown rate key".into());
        }
        if !self.extra.is_empty() {
            return Err(format!(
                "unknown rate field(s) {}",
                self.extra.names().join(", ")
            ));
        }
        Ok(())
    }
}

impl fmt::Display for Rate {
    /// `10/s`, `10/min`, `10/h`, `10/d`, else `10/30s` (the key is not
    /// shown).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let per = match self.period {
            1 => "s".into(),
            60 => "min".into(),
            3_600 => "h".into(),
            86_400 => "d".into(),
            seconds => format_duration(seconds.into()),
        };
        write!(f, "{}/{per}", self.requests)
    }
}

impl FromStr for Rate {
    type Err = String;

    /// `<requests>/<period>`: the period a unit (`s`, `sec`, `second`, `m`,
    /// `min`, `minute`, `h`, `hour`, `d`, `day`) or a duration (`30s`, `5m`,
    /// `2h`); keyed by IP.
    fn from_str(s: &str) -> Result<Self, String> {
        let bad = || format!("bad rate {s:?} (e.g. 10/s, 100/min, 1000/h, 20/30s)");
        let (requests, per) = s.trim().split_once('/').ok_or_else(bad)?;
        let requests = requests.trim().parse::<u32>().map_err(|_| bad())?;
        let per = per.trim().to_ascii_lowercase();
        let period = match per.as_str() {
            "s" | "sec" | "second" => 1,
            "m" | "min" | "minute" => 60,
            "h" | "hour" => 3_600,
            "d" | "day" => 86_400,
            other => parse_duration(other)
                .ok()
                .and_then(|seconds| u32::try_from(seconds).ok())
                .ok_or_else(bad)?,
        };
        let rate = Self::new(requests, period);
        rate.check()?;
        Ok(rate)
    }
}

/// An address network; a bare address is a /32 or /128. IPv4-mapped IPv6
/// networks (`::ffff:192.0.2.0/120`) are IPv4 ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Cidr {
    /// With the host bits zero.
    network: IpAddr,
    len: u8,
}

impl Cidr {
    pub fn network(&self) -> IpAddr {
        self.network
    }

    pub fn prefix_len(&self) -> u8 {
        self.len
    }

    /// Whether `ip` is inside; an IPv4-mapped IPv6 address counts as IPv4.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.network, ip.to_canonical()) {
            (IpAddr::V4(network), IpAddr::V4(ip)) => {
                u32::from(ip) & mask_v4(self.len) == u32::from(network)
            }
            (IpAddr::V6(network), IpAddr::V6(ip)) => {
                u128::from(ip) & mask_v6(self.len) == u128::from(network)
            }
            _ => false,
        }
    }
}

/// The netmask of a /`len` IPv4 network.
pub fn mask_v4(len: u8) -> u32 {
    u32::MAX
        .checked_shl(32 - u32::from(len.min(32)))
        .unwrap_or(0)
}

/// The netmask of a /`len` IPv6 network.
pub fn mask_v6(len: u8) -> u128 {
    u128::MAX
        .checked_shl(128 - u32::from(len.min(128)))
        .unwrap_or(0)
}

impl FromStr for Cidr {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let bad = || format!("{s:?} is not an address or network (e.g. 203.0.113.0/24)");
        let (ip, len) = match s.trim().split_once('/') {
            Some((ip, len)) => (ip, Some(len)),
            None => (s.trim(), None),
        };
        let ip = ip.parse::<IpAddr>().map_err(|_| bad())?;
        let max = if ip.is_ipv4() { 32 } else { 128 };
        let len = match len {
            Some(len) if !len.is_empty() && len.bytes().all(|b| b.is_ascii_digit()) => len
                .parse::<u8>()
                .ok()
                .filter(|&n| n <= max)
                .ok_or_else(bad)?,
            Some(_) => return Err(bad()),
            None => max,
        };
        let (ip, len) = match ip {
            IpAddr::V6(v6) if len >= 96 => match v6.to_ipv4_mapped() {
                Some(v4) => (IpAddr::V4(v4), len - 96),
                None => (ip, len),
            },
            ip => (ip, len),
        };
        let network = match ip {
            IpAddr::V4(v4) => IpAddr::V4(Ipv4Addr::from(u32::from(v4) & mask_v4(len))),
            IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask_v6(len))),
        };
        Ok(Self { network, len })
    }
}

impl fmt::Display for Cidr {
    /// A host network as a bare address, else `network/len`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let host = if self.network.is_ipv4() { 32 } else { 128 };
        if self.len == host {
            write!(f, "{}", self.network)
        } else {
            write!(f, "{}/{}", self.network, self.len)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(action: AccessAction) -> AccessRule {
        AccessRule::new("*", action)
    }

    fn limit(requests: u32, period: u32) -> AccessRule {
        AccessRule {
            rate: Some(Rate::new(requests, period)),
            ..rule(AccessAction::RateLimit)
        }
    }

    #[test]
    fn cidrs() {
        let net: Cidr = "203.0.113.5/24".parse().unwrap();
        assert_eq!(net.to_string(), "203.0.113.0/24");
        assert!(net.contains("203.0.113.200".parse().unwrap()));
        assert!(net.contains("::ffff:203.0.113.1".parse().unwrap()));
        assert!(!net.contains("203.0.114.1".parse().unwrap()));
        assert!(!net.contains("2001:db8::1".parse().unwrap()));

        let host: Cidr = "192.0.2.7".parse().unwrap();
        assert_eq!(host.to_string(), "192.0.2.7");
        assert!(host.contains("192.0.2.7".parse().unwrap()));
        assert!(!host.contains("192.0.2.8".parse().unwrap()));
        assert_eq!("192.0.2.7/32".parse::<Cidr>().unwrap(), host);

        let v6: Cidr = "2001:db8:1:2:3::/64".parse().unwrap();
        assert_eq!(v6.to_string(), "2001:db8:1:2::/64");
        assert!(v6.contains("2001:db8:1:2:ffff::1".parse().unwrap()));
        assert!(!v6.contains("2001:db8:1:3::1".parse().unwrap()));
        assert!(!v6.contains("192.0.2.7".parse().unwrap()));

        let all: Cidr = "0.0.0.0/0".parse().unwrap();
        assert!(all.contains("198.51.100.1".parse().unwrap()));
        assert!(!all.contains("::1".parse().unwrap()));
        let all6: Cidr = "::/0".parse().unwrap();
        assert!(all6.contains("2001:db8::1".parse().unwrap()));

        let mapped: Cidr = "::ffff:198.51.100.0/120".parse().unwrap();
        assert_eq!(mapped.to_string(), "198.51.100.0/24");

        for bad in [
            "",
            "1.2.3",
            "1.2.3.4/33",
            "::/129",
            "1.2.3.4/",
            "1.2.3.4/+8",
            "x/8",
        ] {
            assert!(bad.parse::<Cidr>().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn rates() {
        let rate: Rate = "10/min".parse().unwrap();
        assert_eq!((rate.requests, rate.period), (10, 60));
        assert_eq!(rate.to_string(), "10/min");
        assert_eq!("5/s".parse::<Rate>().unwrap().period, 1);
        assert_eq!("5/hour".parse::<Rate>().unwrap().period, 3_600);
        assert_eq!("5/D".parse::<Rate>().unwrap().period, 86_400);
        let odd: Rate = "20/30s".parse().unwrap();
        assert_eq!(odd.period, 30);
        assert_eq!(odd.to_string(), "20/30s");
        assert_eq!("20/90m".parse::<Rate>().unwrap().to_string(), "20/90m");
        for bad in [
            "10",
            "0/min",
            "10/0s",
            "10/2d",
            "x/min",
            "10/fortnight",
            "-1/s",
        ] {
            assert!(bad.parse::<Rate>().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn checks() {
        assert!(rule(AccessAction::Block).check().is_ok());
        assert!(rule(AccessAction::Allow).check().is_ok());
        assert!(limit(10, 60).check().is_ok());
        assert!(limit(0, 60).check().is_err());
        assert!(limit(10, 0).check().is_err());
        assert!(limit(10, MAX_RATE_PERIOD + 1).check().is_err());
        assert!(rule(AccessAction::RateLimit).check().is_err());
        let mut with_rate = limit(10, 60);
        with_rate.action = AccessAction::Block;
        assert!(with_rate.check().is_err());
        assert!(rule(AccessAction::Unknown).check().is_err());

        let mut bad_path = rule(AccessAction::Block);
        bad_path.path = "login".into();
        assert!(bad_path.check().is_err());

        let with = |f: &dyn Fn(&mut AccessRule)| {
            let mut rule = rule(AccessAction::Block);
            f(&mut rule);
            rule.check()
        };
        assert!(with(&|r| r.methods = vec!["POST".into()]).is_ok());
        assert!(with(&|r| r.methods = vec!["post".into()]).is_err());
        assert!(with(&|r| r.methods = vec!["PO ST".into()]).is_err());
        assert!(with(&|r| r.methods = vec!["GET".into(); MAX_METHODS_PER_RULE + 1]).is_err());
        assert!(with(&|r| r.ips = vec!["10.0.0.0/8".into(), "2001:db8::/32".into()]).is_ok());
        assert!(with(&|r| r.ips = vec!["10.0.0.0/40".into()]).is_err());
        assert!(with(&|r| r.ips = vec!["10.0.0.1".into(); MAX_IPS_PER_RULE]).is_ok());
        assert!(with(&|r| r.ips = vec!["10.0.0.1".into(); MAX_IPS_PER_RULE + 1]).is_err());
        assert!(with(&|r| r.countries = vec!["DE".into(), "AT".into()]).is_ok());
        assert!(with(&|r| r.countries = vec!["de".into()]).is_err());
        assert!(with(&|r| r.countries = vec!["DEU".into()]).is_err());
        assert!(with(&|r| r.countries = vec!["DE".into(); MAX_COUNTRIES_PER_RULE + 1]).is_err());
        assert!(with(&|r| r.user_agent = Some("curl/".into())).is_ok());
        assert!(with(&|r| r.user_agent = Some(String::new())).is_err());
        assert!(with(&|r| r.user_agent = Some("a\nb".into())).is_err());
        assert!(with(&|r| r.user_agent = Some("a".repeat(MAX_USER_AGENT_LEN + 1))).is_err());

        let many = vec![rule(AccessAction::Block); MAX_ACCESS_RULES];
        assert!(check_access_rules(&many).is_ok());
        let too_many = vec![rule(AccessAction::Block); MAX_ACCESS_RULES + 1];
        assert!(check_access_rules(&too_many).is_err());
        let error = check_access_rules(&[rule(AccessAction::Allow), limit(0, 1)]).unwrap_err();
        assert!(error.starts_with("access rule 2:"), "{error}");
    }

    #[test]
    fn normalizes() {
        let rule = AccessRule {
            methods: vec!["post".into(), "POST".into()],
            ips: vec![
                "203.0.113.9/24".into(),
                "192.0.2.1/32".into(),
                "nope".into(),
            ],
            countries: vec!["de".into(), " at ".into()],
            ..rule(AccessAction::Block)
        }
        .normalize();
        assert_eq!(rule.methods, ["POST"]);
        assert_eq!(rule.ips, ["203.0.113.0/24", "192.0.2.1", "nope"]);
        assert_eq!(rule.countries, ["DE", "AT"]);
        assert!(rule.check().is_err());
    }

    #[test]
    fn json_shape() {
        let rule: AccessRule = serde_json::from_str(
            r#"{"path":"/login","methods":["POST"],"action":"rate_limit","rate":{"requests":10,"period":60}}"#,
        )
        .unwrap();
        assert_eq!(rule.action, AccessAction::RateLimit);
        assert_eq!(rule.rate.as_ref().unwrap().to_string(), "10/min");
        assert!(rule.check().is_ok());
        assert_eq!(rule.unknown(), None);
        assert_eq!(
            serde_json::to_string(&rule).unwrap(),
            r#"{"path":"/login","methods":["POST"],"action":"rate_limit","rate":{"requests":10,"period":60}}"#
        );

        // Path defaults to everything; empty lists stay out.
        let rule: AccessRule =
            serde_json::from_str(r#"{"countries":["XX"],"action":"block"}"#).unwrap();
        assert_eq!(rule.path, "*");
        assert_eq!(
            serde_json::to_string(&rule).unwrap(),
            r#"{"path":"*","countries":["XX"],"action":"block"}"#
        );
        let back: AccessRule =
            serde_json::from_str(&serde_json::to_string(&rule).unwrap()).unwrap();
        assert_eq!(back, rule);
    }

    /// Rules from a newer version: an older edge still parses the list,
    /// keeps what it does not know (also inside the rate) and knows to skip
    /// those rules; a store refuses them.
    #[test]
    fn future_fields_and_actions_parse() {
        let rules: Vec<AccessRule> = serde_json::from_str(
            r#"[{"path":"*","asns":[64496],"action":"challenge","difficulty":3},
                {"action":"rate_limit","rate":{"requests":1,"period":1,"key":"cookie"}},
                {"action":"rate_limit","rate":{"requests":1,"period":1,"burst":5}},
                {"action":"block"}]"#,
        )
        .unwrap();
        assert_eq!(rules[0].action, AccessAction::Unknown);
        assert_eq!(
            rules[0].unknown().as_deref(),
            Some(r#"action, field "asns", field "difficulty""#)
        );
        assert_eq!(rules[1].rate.as_ref().unwrap().key, RateKey::Unknown);
        assert_eq!(rules[1].unknown(), None, "an unknown key counts by ip");
        assert_eq!(rules[2].unknown().as_deref(), Some(r#"rate field "burst""#));
        assert_eq!(rules[3].unknown(), None);
        // Written back as they came.
        let json = serde_json::to_string(&rules[2]).unwrap();
        assert_eq!(
            json,
            r#"{"path":"*","action":"rate_limit","rate":{"requests":1,"period":1,"burst":5}}"#
        );
        for rule in &rules[..3] {
            assert!(rule.check().is_err(), "{rule:?}");
        }
        assert!(check_access_rules(&rules).is_err());
    }

    /// What clients write is strict: an unknown key inside a rule or its
    /// rate is refused, not dropped.
    #[test]
    fn client_rules_are_strict() {
        #[derive(Deserialize)]
        struct Body {
            #[serde(default, deserialize_with = "deserialize_optional_access_rules")]
            rules: Option<Vec<AccessRule>>,
        }
        for bad in [
            r#"{"rules": [{"asn": [64496], "action": "block"}]}"#,
            r#"{"rules": [{"action": "rate_limit",
                           "rate": {"requests": 1, "period": 1, "burst": 5}}]}"#,
        ] {
            let err = serde_json::from_str::<Body>(bad).err().unwrap();
            assert!(err.to_string().contains("unknown field"), "{bad}: {err}");
        }
        let body: Body = serde_json::from_str(
            r#"{"rules": [{"action": "rate_limit", "rate": {"requests": 5, "period": 1}}]}"#,
        )
        .unwrap();
        let rules = body.rules.unwrap();
        assert_eq!(rules[0].rate.as_ref().unwrap().to_string(), "5/s");
        assert!(rules[0].extra.is_empty());
        let body: Body = serde_json::from_str(r#"{"rules": null}"#).unwrap();
        assert_eq!(body.rules, None);
        let body: Body = serde_json::from_str("{}").unwrap();
        assert_eq!(body.rules, None);
    }
}
