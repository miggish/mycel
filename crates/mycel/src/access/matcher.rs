//! A site's access rules compiled for matching: addresses parsed, countries
//! and methods as values, the User-Agent substring lowercase, each rate as
//! GCRA timings. Compiled once per snapshot, not per request.

use std::{
    collections::HashMap,
    hash::{DefaultHasher, Hash, Hasher},
    net::IpAddr,
};

use http::Method;
use mycel_api::types::{AccessAction, AccessRule, Cidr, rules::path_matches};

use super::{geoip::CountryCode, limiter::Gcra};

/// `path` with runs of `/` as one: many origins serve `//admin/users` (or
/// `/%2Fadmin/users`, decoded) as `/admin/users`, so rules must see that.
pub(crate) fn collapse_slashes(path: &str) -> std::borrow::Cow<'_, str> {
    if !path.contains("//") {
        return path.into();
    }
    let mut out = String::with_capacity(path.len());
    for c in path.chars() {
        if !(c == '/' && out.ends_with('/')) {
            out.push(c);
        }
    }
    out.into()
}

/// What the rules look at in a request.
pub(crate) struct RequestFacts<'a> {
    /// Percent-decoded, without the query (runs of `/` are collapsed
    /// before matching).
    pub path: &'a str,
    pub method: &'a Method,
    /// The client (the TCP or QUIC peer).
    pub ip: IpAddr,
    /// The `User-Agent` header's bytes.
    pub user_agent: Option<&'a [u8]>,
}

/// A site's rules, ready to match. `Default` = none.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct AccessRules {
    rules: Vec<Compiled>,
}

/// One rule. `None` = no such condition; `Some` of an empty list = the
/// condition was given but nothing in it was valid, so it never matches.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Compiled {
    /// Position in the site's list, from 0.
    pub index: usize,
    path: String,
    methods: Option<Vec<Method>>,
    ips: Option<Vec<Cidr>>,
    countries: Option<Vec<CountryCode>>,
    /// ASCII-lowercase.
    user_agent: Option<String>,
    pub act: Act,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Act {
    Block,
    Allow,
    /// `rule` identifies the rule's limiter keys (see
    /// [`AccessRules::compile`]).
    Limit {
        rate: Gcra,
        rule: u64,
    },
}

fn list<T>(values: &[String], parse: impl Fn(&str) -> Option<T>) -> Option<Vec<T>> {
    (!values.is_empty()).then(|| values.iter().filter_map(|v| parse(v)).collect())
}

impl AccessRules {
    /// Compiles `rules` as synced. Rules with something this edge does not
    /// know (see [`AccessRule::unknown`]) are skipped (logged): without
    /// the condition they would match more than meant. Entries that do not
    /// parse (never stored, but the list may come from a newer Mycel API) are
    /// left out of their condition.
    ///
    /// A rate rule's limiter key is a hash of its content plus how many
    /// identical rules come before it: two identical rules count apart,
    /// and a rule that a site update leaves as it is (moved or not, others
    /// around it changed) keeps its counts; an edited one starts over.
    pub(crate) fn compile(rules: &[AccessRule]) -> Self {
        let mut seen: HashMap<&AccessRule, u64> = HashMap::new();
        let rules: Vec<Compiled> = rules
            .iter()
            .enumerate()
            .filter_map(|(index, rule)| {
                if let Some(unknown) = rule.unknown() {
                    tracing::warn!(
                        rule = index + 1,
                        path = %rule.path,
                        "access rule skipped: unknown to this edge ({unknown})"
                    );
                    return None;
                }
                let act = match (rule.action, &rule.rate) {
                    (AccessAction::Block, _) => Act::Block,
                    (AccessAction::Allow, _) => Act::Allow,
                    (AccessAction::RateLimit, Some(rate)) => {
                        let twins = seen.entry(rule).or_default();
                        let mut hasher = DefaultHasher::new();
                        rule.hash(&mut hasher);
                        twins.hash(&mut hasher);
                        *twins += 1;
                        Act::Limit {
                            rate: Gcra::new(rate.requests, rate.period),
                            rule: hasher.finish(),
                        }
                    }
                    (AccessAction::RateLimit, None) | (AccessAction::Unknown, _) => {
                        tracing::warn!(
                            rule = index + 1,
                            path = %rule.path,
                            "access rule skipped: a rate limit without a rate"
                        );
                        return None;
                    }
                };
                Some(Compiled {
                    index,
                    path: rule.path.clone(),
                    methods: list(&rule.methods, |m| {
                        Method::from_bytes(m.to_ascii_uppercase().as_bytes()).ok()
                    }),
                    ips: list(&rule.ips, |ip| ip.parse().ok()),
                    countries: list(&rule.countries, CountryCode::parse),
                    user_agent: rule
                        .user_agent
                        .as_ref()
                        .map(|agent| agent.to_ascii_lowercase()),
                    act,
                })
            })
            .collect();
        Self { rules }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Whether some rule needs the client's country.
    #[cfg(test)]
    pub(crate) fn uses_countries(&self) -> bool {
        self.rules.iter().any(|rule| rule.countries.is_some())
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = &Compiled> {
        self.rules.iter()
    }
}

/// A request's facts plus what is worked out only when a rule asks: the
/// country and the lowercase User-Agent.
pub(crate) struct Context<'a, F> {
    facts: &'a RequestFacts<'a>,
    ip: IpAddr,
    country_of: F,
    country: Option<Option<CountryCode>>,
    agent: Option<Option<String>>,
}

impl<'a, F: Fn(IpAddr) -> Option<CountryCode>> Context<'a, F> {
    pub(crate) fn new(facts: &'a RequestFacts<'a>, country_of: F) -> Self {
        Self {
            facts,
            ip: facts.ip.to_canonical(),
            country_of,
            country: None,
            agent: None,
        }
    }

    /// The client address, IPv4-mapped ones as IPv4.
    pub(crate) fn ip(&self) -> IpAddr {
        self.ip
    }

    fn country(&mut self) -> Option<CountryCode> {
        let ip = self.ip;
        *self.country.get_or_insert_with(|| (self.country_of)(ip))
    }

    fn agent(&mut self) -> Option<&str> {
        let facts = self.facts;
        self.agent
            .get_or_insert_with(|| {
                facts
                    .user_agent
                    .map(|bytes| String::from_utf8_lossy(bytes).to_ascii_lowercase())
            })
            .as_deref()
    }
}

impl Compiled {
    /// Whether every condition holds, the cheap ones first.
    pub(crate) fn matches<F: Fn(IpAddr) -> Option<CountryCode>>(
        &self,
        cx: &mut Context<'_, F>,
    ) -> bool {
        if let Some(methods) = &self.methods
            && !methods.contains(cx.facts.method)
        {
            return false;
        }
        if !path_matches(&self.path, cx.facts.path) {
            return false;
        }
        if let Some(ips) = &self.ips
            && !ips.iter().any(|net| net.contains(cx.ip))
        {
            return false;
        }
        if let Some(needle) = &self.user_agent
            && !cx
                .agent()
                .is_some_and(|agent| agent.contains(needle.as_str()))
        {
            return false;
        }
        if let Some(countries) = &self.countries
            && !cx
                .country()
                .is_some_and(|country| countries.contains(&country))
        {
            return false;
        }
        true
    }
}
