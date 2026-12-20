//! Per-site access rules: block, allow and rate limits. The rules are
//! defined in `mycel_api::types::rules`; here the edge compiles them
//! ([`AccessRules`]), matches requests against them and keeps the rate
//! limits ([`Limiter`], per edge, not global) and the GeoIP database
//! ([`GeoIp`]).
//!
//! Top to bottom: a matching `block` answers 403 and a matching `allow`
//! lets the request through, both ending the evaluation; a matching
//! `rate_limit` answers 429 when the client is over it, else evaluation
//! goes on. Rules with an action this edge does not know are skipped.

mod geoip;
mod limiter;
mod matcher;

use std::{net::IpAddr, path::PathBuf, time::Duration};

#[cfg(test)]
pub(crate) use geoip::test_db;
pub(crate) use geoip::{CountryCode, GEOIP_FILE, GeoIp};
pub(crate) use limiter::{DEFAULT_MAX_KEYS, Limiter};
use limiter::{Key, client_key};
pub use matcher::AccessRules;
pub(crate) use matcher::RequestFacts;
use matcher::{Act, Context, collapse_slashes};
use uuid::Uuid;

/// What the rules say about a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// No rule stopped it (none matched, an `allow` did, or it is within
    /// its limits).
    Pass,
    /// 403 by the rule at `rule` (from 0, in the site's list).
    Block { rule: usize },
    /// 429 by the rule at `rule`; `retry_after` in whole seconds, at least
    /// 1, for `Retry-After`.
    Limited { rule: usize, retry_after: u64 },
}

/// The edge's access state: one per edge, shared by all sites.
pub(crate) struct Access {
    limiter: Limiter,
    geoip: GeoIp,
}

impl Access {
    /// With the GeoIP database at `geoip` (usually `state_dir` joined with
    /// [`GEOIP_FILE`]; loaded by the first [`GeoIp::refresh`]) and a limiter
    /// of about `max_keys` keys (see [`DEFAULT_MAX_KEYS`]).
    pub(crate) fn new(geoip: Option<PathBuf>, max_keys: usize) -> Self {
        Self::with_limiter(geoip, Limiter::new(max_keys))
    }

    pub(crate) fn with_limiter(geoip: Option<PathBuf>, limiter: Limiter) -> Self {
        Self {
            limiter,
            geoip: GeoIp::new(geoip),
        }
    }

    pub(crate) fn geoip(&self) -> &GeoIp {
        &self.geoip
    }

    /// Checks a request to `site` against its rules, counting it in the
    /// rate limits it matches.
    pub(crate) fn check(
        &self,
        site: Uuid,
        rules: &AccessRules,
        facts: &RequestFacts<'_>,
    ) -> Verdict {
        if rules.is_empty() {
            return Verdict::Pass;
        }
        evaluate(
            site,
            rules,
            facts,
            |ip| self.geoip.lookup(ip),
            &self.limiter,
            self.limiter.now(),
        )
    }
}

/// [`Access::check`] with the country lookup and the clock given.
pub(crate) fn evaluate(
    site: Uuid,
    rules: &AccessRules,
    facts: &RequestFacts<'_>,
    country_of: impl Fn(IpAddr) -> Option<CountryCode>,
    limiter: &Limiter,
    now: Duration,
) -> Verdict {
    let path = collapse_slashes(facts.path);
    let facts = RequestFacts {
        path: &path,
        method: facts.method,
        ip: facts.ip,
        user_agent: facts.user_agent,
    };
    let mut cx = Context::new(&facts, country_of);
    for rule in rules.iter() {
        if !rule.matches(&mut cx) {
            continue;
        }
        match rule.act {
            Act::Block => return Verdict::Block { rule: rule.index },
            Act::Allow => return Verdict::Pass,
            Act::Limit { rate, rule: hash } => {
                let key = Key {
                    site,
                    rule: hash,
                    client: client_key(cx.ip()),
                };
                if let Err(wait) = limiter.check_at(key, rate, now) {
                    return Verdict::Limited {
                        rule: rule.index,
                        retry_after: wait.as_secs_f64().ceil().max(1.0) as u64,
                    };
                }
            }
        }
    }
    Verdict::Pass
}

#[cfg(test)]
mod tests {
    use http::Method;
    use mycel_api::types::{AccessAction, AccessRule, Rate, RateKey};

    use super::{
        geoip::test_db::{self, TempDir},
        *,
    };

    fn block(path: &str) -> AccessRule {
        AccessRule::new(path, AccessAction::Block)
    }

    fn allow(path: &str) -> AccessRule {
        AccessRule::new(path, AccessAction::Allow)
    }

    fn limit(path: &str, rate: &str) -> AccessRule {
        AccessRule {
            rate: Some(rate.parse().unwrap()),
            ..AccessRule::new(path, AccessAction::RateLimit)
        }
    }

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    /// Countries of the test networks, without a database.
    fn country_of(ip: IpAddr) -> Option<CountryCode> {
        match ip {
            IpAddr::V4(v4) if v4.octets()[0] == 192 => CountryCode::parse("DE"),
            IpAddr::V4(v4) if v4.octets()[0] == 198 => CountryCode::parse("FR"),
            _ => None,
        }
    }

    struct Edge {
        limiter: Limiter,
        site: Uuid,
    }

    impl Edge {
        fn new() -> Self {
            Self {
                limiter: Limiter::new(1000),
                site: Uuid::from_u128(1),
            }
        }

        fn at(&self, rules: &AccessRules, req: Req<'_>, secs: u64) -> Verdict {
            let method = Method::from_bytes(req.method.as_bytes()).unwrap();
            let facts = RequestFacts {
                path: req.path,
                method: &method,
                ip: req.ip.parse().unwrap(),
                user_agent: req.agent.map(str::as_bytes),
            };
            evaluate(
                self.site,
                rules,
                &facts,
                country_of,
                &self.limiter,
                Duration::from_secs(secs),
            )
        }

        fn check(&self, rules: &AccessRules, req: Req<'_>) -> Verdict {
            self.at(rules, req, 0)
        }
    }

    #[derive(Clone, Copy)]
    struct Req<'a> {
        path: &'a str,
        method: &'a str,
        ip: &'a str,
        agent: Option<&'a str>,
    }

    fn get(path: &str) -> Req<'_> {
        Req {
            path,
            method: "GET",
            ip: "203.0.113.1",
            agent: None,
        }
    }

    fn from<'a>(ip: &'a str, path: &'a str) -> Req<'a> {
        Req { ip, ..get(path) }
    }

    #[test]
    fn first_block_or_allow_decides() {
        let edge = Edge::new();
        let rules = AccessRules::compile(&[allow("/admin/health"), block("/admin/*"), block("/x")]);
        assert_eq!(edge.check(&rules, get("/admin/health")), Verdict::Pass);
        assert_eq!(
            edge.check(&rules, get("/admin/users")),
            Verdict::Block { rule: 1 }
        );
        assert_eq!(edge.check(&rules, get("/x")), Verdict::Block { rule: 2 });
        assert_eq!(edge.check(&rules, get("/")), Verdict::Pass);
        assert_eq!(
            edge.check(&AccessRules::default(), get("/x")),
            Verdict::Pass
        );
    }

    #[test]
    fn limits_stack_and_later_blocks_apply() {
        let edge = Edge::new();
        let mut blocked = block("*");
        blocked.ips = strings(&["198.51.100.0/24"]);
        let rules = AccessRules::compile(&[limit("/login", "2/min"), limit("*", "3/min"), blocked]);
        // Within the limit a rate rule lets evaluation go on.
        assert_eq!(
            edge.check(&rules, from("198.51.100.1", "/login")),
            Verdict::Block { rule: 2 }
        );
        assert_eq!(edge.check(&rules, get("/login")), Verdict::Pass);
        assert_eq!(edge.check(&rules, get("/login")), Verdict::Pass);
        assert_eq!(
            edge.check(&rules, get("/login")),
            Verdict::Limited {
                rule: 0,
                retry_after: 30
            }
        );
        // `*` counted both /login requests that passed the first rule.
        assert_eq!(edge.check(&rules, get("/")), Verdict::Pass);
        assert_eq!(
            edge.check(&rules, get("/")),
            Verdict::Limited {
                rule: 1,
                retry_after: 20
            }
        );
        // Refilled over time.
        assert_eq!(edge.at(&rules, get("/"), 20), Verdict::Pass);
        assert_eq!(edge.at(&rules, get("/login"), 60), Verdict::Pass);
    }

    #[test]
    fn retry_after_is_whole_seconds_at_least_one() {
        let edge = Edge::new();
        let rules = AccessRules::compile(&[limit("*", "10/s")]);
        for _ in 0..10 {
            assert_eq!(edge.check(&rules, get("/")), Verdict::Pass);
        }
        assert_eq!(
            edge.check(&rules, get("/")),
            Verdict::Limited {
                rule: 0,
                retry_after: 1
            }
        );
    }

    #[test]
    fn limits_are_per_site_client_and_rule() {
        let mut edge = Edge::new();
        let rules = AccessRules::compile(&[limit("*", "1/h")]);
        assert_eq!(edge.check(&rules, get("/")), Verdict::Pass);
        assert!(matches!(
            edge.check(&rules, get("/")),
            Verdict::Limited { .. }
        ));
        // Another client.
        assert_eq!(edge.check(&rules, from("203.0.113.2", "/")), Verdict::Pass);
        // An IPv6 client by its /64.
        assert_eq!(
            edge.check(&rules, from("2001:db8:0:1::1", "/")),
            Verdict::Pass
        );
        assert!(matches!(
            edge.check(&rules, from("2001:db8:0:1::2", "/")),
            Verdict::Limited { .. }
        ));
        assert_eq!(
            edge.check(&rules, from("2001:db8:0:2::1", "/")),
            Verdict::Pass
        );
        // The same rule moved keeps its count; an edited one starts over.
        let moved = AccessRules::compile(&[block("/never"), limit("*", "1/h")]);
        assert!(matches!(
            edge.check(&moved, get("/")),
            Verdict::Limited { rule: 1, .. }
        ));
        let edited = AccessRules::compile(&[limit("*", "2/h")]);
        assert_eq!(edge.check(&edited, get("/")), Verdict::Pass);
        // Another site.
        edge.site = Uuid::from_u128(2);
        assert_eq!(edge.check(&rules, get("/")), Verdict::Pass);
    }

    #[test]
    fn identical_rules_count_apart() {
        let edge = Edge::new();
        // Two limits of 1/h on the same requests: the second is only
        // reached by what the first lets through, so each holds its own
        // count (one shared bucket would let the second refuse at once).
        let rules = AccessRules::compile(&[limit("*", "1/h"), limit("*", "1/h")]);
        assert_eq!(edge.check(&rules, get("/")), Verdict::Pass);
        assert_eq!(
            edge.check(&rules, get("/")),
            Verdict::Limited {
                rule: 0,
                retry_after: 3600
            }
        );
        // A list with only one of them has the first one's bucket: spent.
        let one = AccessRules::compile(&[limit("*", "1/h")]);
        assert!(matches!(
            edge.check(&one, get("/")),
            Verdict::Limited { rule: 0, .. }
        ));
        // Three identical rules at once: one request passes all three, each
        // counting it once.
        let edge = Edge::new();
        let rules =
            AccessRules::compile(&[limit("*", "2/h"), limit("*", "2/h"), limit("*", "2/h")]);
        assert_eq!(edge.check(&rules, get("/")), Verdict::Pass);
        assert_eq!(edge.check(&rules, get("/")), Verdict::Pass);
        assert_eq!(
            edge.check(&rules, get("/")),
            Verdict::Limited {
                rule: 0,
                retry_after: 1800
            }
        );
    }

    #[test]
    fn rules_around_a_limit_do_not_reset_it() {
        let edge = Edge::new();
        let before = AccessRules::compile(&[limit("/a", "1/h"), limit("*", "1/h")]);
        assert_eq!(edge.check(&before, get("/a")), Verdict::Pass);
        // The site is updated: another rule in front, the first unchanged.
        let after = AccessRules::compile(&[block("/never"), limit("/a", "1/h"), limit("*", "1/h")]);
        assert_eq!(
            edge.check(&after, get("/a")),
            Verdict::Limited {
                rule: 1,
                retry_after: 3600
            }
        );
    }

    #[test]
    fn addresses_v4_and_v6() {
        let edge = Edge::new();
        let mut rule = block("*");
        rule.ips = strings(&["192.0.2.0/24", "198.51.100.7", "2001:db8:1::/48"]);
        let rules = AccessRules::compile(&[rule]);
        let blocked = Verdict::Block { rule: 0 };
        assert_eq!(edge.check(&rules, from("192.0.2.200", "/")), blocked);
        assert_eq!(edge.check(&rules, from("::ffff:192.0.2.1", "/")), blocked);
        assert_eq!(edge.check(&rules, from("198.51.100.7", "/")), blocked);
        assert_eq!(edge.check(&rules, from("198.51.100.8", "/")), Verdict::Pass);
        assert_eq!(edge.check(&rules, from("2001:db8:1:ffff::1", "/")), blocked);
        assert_eq!(
            edge.check(&rules, from("2001:db8:2::1", "/")),
            Verdict::Pass
        );
    }

    #[test]
    fn methods_paths_and_user_agents() {
        let edge = Edge::new();
        let mut post = block("/api/*");
        post.methods = strings(&["POST", "PUT"]);
        let mut bot = block("*");
        bot.user_agent = Some("BadBot".into());
        let rules = AccessRules::compile(&[post, bot]);
        let req = |method, path, agent| Req {
            method,
            agent,
            ..get(path)
        };
        assert_eq!(
            edge.check(&rules, req("POST", "/api/x", None)),
            Verdict::Block { rule: 0 }
        );
        assert_eq!(
            edge.check(&rules, req("PUT", "/api/x", None)),
            Verdict::Block { rule: 0 }
        );
        assert_eq!(
            edge.check(&rules, req("GET", "/api/x", None)),
            Verdict::Pass
        );
        assert_eq!(edge.check(&rules, req("POST", "/web", None)), Verdict::Pass);
        assert_eq!(
            edge.check(
                &rules,
                req("GET", "/", Some("Mozilla/5.0 (compatible; badbot/2.1)"))
            ),
            Verdict::Block { rule: 1 }
        );
        assert_eq!(
            edge.check(&rules, req("GET", "/", Some("Mozilla/5.0"))),
            Verdict::Pass
        );
    }

    #[test]
    fn all_conditions_must_match() {
        let edge = Edge::new();
        let mut rule = block("/admin/*");
        rule.methods = strings(&["POST"]);
        rule.ips = strings(&["192.0.2.0/24"]);
        rule.countries = strings(&["DE"]);
        let rules = AccessRules::compile(&[rule]);
        let hit = Req {
            method: "POST",
            ..from("192.0.2.1", "/admin/x")
        };
        assert_eq!(edge.check(&rules, hit), Verdict::Block { rule: 0 });
        assert_eq!(
            edge.check(
                &rules,
                Req {
                    method: "GET",
                    ..hit
                }
            ),
            Verdict::Pass
        );
        assert_eq!(edge.check(&rules, Req { path: "/x", ..hit }), Verdict::Pass);
        assert_eq!(
            edge.check(
                &rules,
                Req {
                    ip: "198.51.100.1",
                    ..hit
                }
            ),
            Verdict::Pass
        );
    }

    #[test]
    fn countries_and_unknown_ones() {
        let edge = Edge::new();
        let mut de = allow("*");
        de.countries = strings(&["DE", "AT"]);
        let rules = AccessRules::compile(&[de, block("*")]);
        assert!(rules.uses_countries());
        assert_eq!(edge.check(&rules, from("192.0.2.1", "/")), Verdict::Pass);
        assert_eq!(
            edge.check(&rules, from("198.51.100.1", "/")),
            Verdict::Block { rule: 1 }
        );
        // No country known: the condition does not match.
        assert_eq!(
            edge.check(&rules, from("2001:db8::1", "/")),
            Verdict::Block { rule: 1 }
        );
        assert!(!AccessRules::compile(&[block("*")]).uses_countries());
    }

    #[test]
    fn unknown_actions_and_bad_entries_are_safe() {
        let edge = Edge::new();
        let rules: Vec<AccessRule> = serde_json::from_str(
            r#"[{"action":"challenge"},
                {"ips":["not-an-ip"],"action":"block"},
                {"countries":["???"],"action":"block"},
                {"action":"rate_limit"},
                {"path":"/b","action":"block"}]"#,
        )
        .unwrap();
        let rules = AccessRules::compile(&rules);
        assert_eq!(edge.check(&rules, get("/a")), Verdict::Pass);
        // Positions stay those of the stored list.
        assert_eq!(edge.check(&rules, get("/b")), Verdict::Block { rule: 4 });

        // A future rate key counts by address.
        let mut rule = limit("*", "1/h");
        rule.rate = Some(Rate {
            key: RateKey::Unknown,
            ..rule.rate.unwrap()
        });
        let rules = AccessRules::compile(&[rule]);
        assert_eq!(edge.check(&rules, get("/")), Verdict::Pass);
        assert!(matches!(
            edge.check(&rules, get("/")),
            Verdict::Limited { .. }
        ));
    }

    #[test]
    fn empty_segments_do_not_dodge_a_rule() {
        let edge = Edge::new();
        let rules = AccessRules::compile(&[block("/admin/*")]);
        for path in ["//admin/users", "/admin//users", "///admin/x"] {
            assert_eq!(
                edge.check(&rules, get(path)),
                Verdict::Block { rule: 0 },
                "{path}"
            );
        }
        assert_eq!(edge.check(&rules, get("/public//x")), Verdict::Pass);
        assert_eq!(collapse_slashes("/a/b"), "/a/b");
        assert_eq!(collapse_slashes("//a///b/"), "/a/b/");
    }

    #[test]
    fn rules_with_unknown_conditions_never_match() {
        let edge = Edge::new();
        // As a newer Mycel API would sync them: `asns` narrows the block
        // and the allow; dropping it would block or allow everything.
        let rules: Vec<AccessRule> = serde_json::from_str(
            r#"[{"asns":[64496],"action":"block"},
                {"path":"/x","asns":[64496],"action":"allow"},
                {"path":"/y","action":"rate_limit","rate":{"requests":1,"period":3600,"burst":3}},
                {"path":"/x","action":"block"}]"#,
        )
        .unwrap();
        let rules = AccessRules::compile(&rules);
        assert_eq!(edge.check(&rules, get("/")), Verdict::Pass);
        // A newer rate (here with a field this edge lacks) is skipped, so
        // /y is never limited.
        for _ in 0..3 {
            assert_eq!(edge.check(&rules, get("/y")), Verdict::Pass);
        }
        assert_eq!(edge.check(&rules, get("/x")), Verdict::Block { rule: 3 });
    }

    #[test]
    fn access_uses_the_geoip_file() {
        let dir = TempDir::new();
        // As the edge lays it out: the state directory plus GEOIP_FILE.
        let path = dir.0.join(GEOIP_FILE);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(
            &path,
            test_db::build(&[("192.0.2.0/24", "XX"), ("2001:db8::/32", "XX")]),
        )
        .unwrap();
        let access = Access::new(Some(path), DEFAULT_MAX_KEYS);
        let mut rule = block("*");
        rule.countries = strings(&["XX"]);
        let rules = AccessRules::compile(&[rule]);
        let method = Method::GET;
        let facts = |ip: &str| RequestFacts {
            path: "/",
            method: &method,
            ip: ip.parse().unwrap(),
            user_agent: None,
        };
        // Not loaded yet: no country, no block.
        assert_eq!(
            access.check(Uuid::nil(), &rules, &facts("192.0.2.1")),
            Verdict::Pass
        );
        assert_eq!(access.geoip().refresh(), Ok(true));
        assert_eq!(
            access.check(Uuid::nil(), &rules, &facts("192.0.2.1")),
            Verdict::Block { rule: 0 }
        );
        assert_eq!(
            access.check(Uuid::nil(), &rules, &facts("2001:db8::1")),
            Verdict::Block { rule: 0 }
        );
        assert_eq!(
            access.check(Uuid::nil(), &rules, &facts("203.0.113.1")),
            Verdict::Pass
        );
    }
}
