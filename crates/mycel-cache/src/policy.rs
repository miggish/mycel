//! What a shared cache may store, for how long, and what it may do with a
//! stored response once it is stale (RFC 9111 §3, §4.2; RFC 5861).
//!
//! Times are milliseconds since the Unix epoch, durations milliseconds.

use std::{fmt, time::SystemTime};

use http::{HeaderMap, Method, StatusCode, header};
use serde::{Deserialize, Serialize};

use crate::control::Directives;

/// How long a stored response is fresh and how long it may be served stale.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Freshness {
    /// Fresh while the age is below this.
    pub lifetime: u64,
    /// After `lifetime`: served stale while one revalidation runs in the
    /// background.
    pub stale_while_revalidate: u64,
    /// After `lifetime`: served stale when the origin fails.
    pub stale_if_error: u64,
}

/// Why a response is not stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotStored {
    Method,
    Status,
    NoStore,
    Private,
    SetCookie,
    Authorization,
    VaryStar,
    /// No freshness from the origin and no site rule.
    NoFreshness,
}

impl fmt::Display for NotStored {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Method => "method",
            Self::Status => "status",
            Self::NoStore => "no-store",
            Self::Private => "private",
            Self::SetCookie => "set-cookie",
            Self::Authorization => "authorization",
            Self::VaryStar => "vary-star",
            Self::NoFreshness => "no-freshness",
        })
    }
}

/// Statuses the cache stores. 206 is not among them (partial content is
/// never stored); 302 and 307 only with explicit freshness from the origin.
fn storable_status(status: StatusCode, explicit: bool) -> bool {
    match status.as_u16() {
        200 | 203 | 204 | 300 | 301 | 308 | 404 | 405 | 410 | 414 | 501 => true,
        302 | 307 => explicit,
        _ => false,
    }
}

/// Decides whether the response to a request may be stored, and its
/// freshness. `rule_ttl` is the site's fallback TTL for this path (ms): used
/// only when the origin sends no freshness of its own.
pub fn storable(
    method: &Method,
    request: &HeaderMap,
    status: StatusCode,
    response: &HeaderMap,
    rule_ttl: Option<u64>,
) -> Result<Freshness, NotStored> {
    if method != Method::GET {
        return Err(NotStored::Method);
    }
    let directives = Directives::of_response(response).unwrap_or_default();
    if directives.no_store {
        return Err(NotStored::NoStore);
    }
    if directives.private {
        return Err(NotStored::Private);
    }
    if response.contains_key(header::SET_COOKIE) {
        return Err(NotStored::SetCookie);
    }
    if request.contains_key(header::AUTHORIZATION)
        && !(directives.public || directives.s_maxage.is_some() || directives.must_revalidate)
    {
        return Err(NotStored::Authorization);
    }
    if crate::key::vary_names(response).is_none() {
        return Err(NotStored::VaryStar);
    }

    let explicit = directives
        .s_maxage
        .or(directives.max_age)
        .map(|s| s.saturating_mul(1000))
        .or_else(|| expires_lifetime(response));
    if !storable_status(status, explicit.is_some()) {
        return Err(NotStored::Status);
    }
    let lifetime = if directives.no_cache {
        // Stored, but every use needs a revalidation.
        0
    } else {
        match explicit.or(rule_ttl) {
            Some(lifetime) => lifetime,
            None => return Err(NotStored::NoFreshness),
        }
    };
    // s-maxage implies proxy-revalidate (RFC 9111 §5.2.2.10): no stale use.
    let strict = directives.must_revalidate
        || directives.proxy_revalidate
        || directives.s_maxage.is_some()
        || directives.no_cache;
    let stale = |seconds: Option<u64>| {
        if strict {
            0
        } else {
            seconds.unwrap_or(0).saturating_mul(1000)
        }
    };
    Ok(Freshness {
        lifetime,
        stale_while_revalidate: stale(directives.stale_while_revalidate),
        stale_if_error: stale(directives.stale_if_error),
    })
}

/// `Expires` minus `Date` (RFC 9111 §4.2.1). An invalid `Expires` means
/// already expired.
fn expires_lifetime(response: &HeaderMap) -> Option<u64> {
    let expires = response.get(header::EXPIRES)?;
    let Some(expires) = http_date(expires) else {
        return Some(0);
    };
    let date = response
        .get(header::DATE)
        .and_then(http_date)
        .unwrap_or_else(now);
    Some(expires.saturating_sub(date))
}

fn http_date(value: &http::HeaderValue) -> Option<u64> {
    let time = httpdate::parse_http_date(value.to_str().ok()?).ok()?;
    Some(unix_ms(time))
}

/// Now in milliseconds since the Unix epoch.
pub fn now() -> u64 {
    unix_ms(SystemTime::now())
}

fn unix_ms(time: SystemTime) -> u64 {
    time.duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// The age of a response when it arrived (RFC 9111 §4.2.3:
/// `corrected_initial_age`), from its `Age` and `Date` and the times the
/// request went out and the response came in.
pub fn initial_age(response: &HeaderMap, request_time: u64, response_time: u64) -> u64 {
    let age_value = response
        .get(header::AGE)
        .and_then(|v| v.to_str().ok()?.trim().parse::<u64>().ok())
        .map_or(0, |s| s.saturating_mul(1000));
    let apparent_age = response
        .get(header::DATE)
        .and_then(http_date)
        .map_or(0, |date| response_time.saturating_sub(date));
    let response_delay = response_time.saturating_sub(request_time);
    apparent_age.max(age_value.saturating_add(response_delay))
}

/// What a stored response is good for at a given age.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Serve it.
    Fresh,
    /// Serve it and revalidate in the background.
    StaleWhileRevalidate,
    /// Revalidate first; serve it only if the origin fails and
    /// `usable_on_error`.
    Stale { usable_on_error: bool },
}

impl Freshness {
    pub fn state(&self, age: u64) -> State {
        if age < self.lifetime {
            return State::Fresh;
        }
        let stale_for = age - self.lifetime;
        if stale_for < self.stale_while_revalidate {
            return State::StaleWhileRevalidate;
        }
        State::Stale {
            usable_on_error: stale_for < self.stale_if_error,
        }
    }
}

#[cfg(test)]
mod tests {
    use http::HeaderValue;

    use super::*;

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.append(*name, HeaderValue::from_str(value).unwrap());
        }
        map
    }

    fn decide(
        response: &[(&'static str, &str)],
        rule: Option<u64>,
    ) -> Result<Freshness, NotStored> {
        storable(
            &Method::GET,
            &HeaderMap::new(),
            StatusCode::OK,
            &headers(response),
            rule,
        )
    }

    #[test]
    fn max_age_and_s_maxage() {
        let f = decide(&[("cache-control", "max-age=60")], None).unwrap();
        assert_eq!(f.lifetime, 60_000);
        let f = decide(&[("cache-control", "max-age=60, s-maxage=10")], None).unwrap();
        assert_eq!(f.lifetime, 10_000);
    }

    #[test]
    fn origin_wins_over_rule_and_rule_fills_the_gap() {
        let f = decide(&[("cache-control", "max-age=5")], Some(3_600_000)).unwrap();
        assert_eq!(f.lifetime, 5_000);
        let f = decide(&[], Some(3_600_000)).unwrap();
        assert_eq!(f.lifetime, 3_600_000);
        let f = decide(&[("cache-control", "public")], Some(1_000)).unwrap();
        assert_eq!(f.lifetime, 1_000);
        assert_eq!(decide(&[], None), Err(NotStored::NoFreshness));
        // A rule never overrides a refusal.
        assert_eq!(
            decide(&[("cache-control", "no-store")], Some(1_000)),
            Err(NotStored::NoStore)
        );
        assert_eq!(
            decide(&[("set-cookie", "a=b")], Some(1_000)),
            Err(NotStored::SetCookie)
        );
    }

    #[test]
    fn refusals() {
        assert_eq!(
            decide(&[("cache-control", "private, max-age=60")], None),
            Err(NotStored::Private)
        );
        assert_eq!(
            decide(&[("cache-control", "max-age=60"), ("vary", "*")], None),
            Err(NotStored::VaryStar)
        );
        let post = storable(
            &Method::POST,
            &HeaderMap::new(),
            StatusCode::OK,
            &headers(&[("cache-control", "max-age=60")]),
            None,
        );
        assert_eq!(post, Err(NotStored::Method));
        let partial = storable(
            &Method::GET,
            &HeaderMap::new(),
            StatusCode::PARTIAL_CONTENT,
            &headers(&[("cache-control", "max-age=60")]),
            None,
        );
        assert_eq!(partial, Err(NotStored::Status));
        // 302 only with explicit freshness.
        let found = |response: &[(&'static str, &str)]| {
            storable(
                &Method::GET,
                &HeaderMap::new(),
                StatusCode::FOUND,
                &headers(response),
                Some(1_000),
            )
        };
        assert_eq!(found(&[]), Err(NotStored::Status));
        assert!(found(&[("cache-control", "max-age=1")]).is_ok());
    }

    #[test]
    fn authorization_needs_permission() {
        let auth = headers(&[("authorization", "Bearer x")]);
        let response = |cc: &str| headers(&[("cache-control", cc)]);
        let decide = |cc: &str| storable(&Method::GET, &auth, StatusCode::OK, &response(cc), None);
        assert_eq!(decide("max-age=60"), Err(NotStored::Authorization));
        assert!(decide("public, max-age=60").is_ok());
        assert!(decide("s-maxage=60").is_ok());
    }

    #[test]
    fn expires() {
        let f = decide(
            &[
                ("date", "Mon, 16 Nov 2026 10:00:00 GMT"),
                ("expires", "Mon, 16 Nov 2026 10:05:00 GMT"),
            ],
            None,
        )
        .unwrap();
        assert_eq!(f.lifetime, 300_000);
        let f = decide(&[("expires", "0")], Some(9_000)).unwrap();
        assert_eq!(f.lifetime, 0);
    }

    #[test]
    fn stale_use() {
        let f = decide(
            &[(
                "cache-control",
                "max-age=10, stale-while-revalidate=5, stale-if-error=60",
            )],
            None,
        )
        .unwrap();
        assert_eq!(f.state(9_999), State::Fresh);
        assert_eq!(f.state(12_000), State::StaleWhileRevalidate);
        assert_eq!(
            f.state(20_000),
            State::Stale {
                usable_on_error: true
            }
        );
        assert_eq!(
            f.state(80_000),
            State::Stale {
                usable_on_error: false
            }
        );

        let strict = decide(
            &[(
                "cache-control",
                "max-age=10, must-revalidate, stale-if-error=60",
            )],
            None,
        )
        .unwrap();
        assert_eq!(
            strict.state(12_000),
            State::Stale {
                usable_on_error: false
            }
        );

        let no_cache = decide(&[("cache-control", "no-cache, max-age=60")], None).unwrap();
        assert_eq!(no_cache.lifetime, 0);
        assert_eq!(
            no_cache.state(0),
            State::Stale {
                usable_on_error: false
            }
        );
    }

    #[test]
    fn age() {
        let response = headers(&[("age", "30")]);
        assert_eq!(initial_age(&response, 1_000, 1_500), 30_500);
        let response = headers(&[("date", "Mon, 16 Nov 2026 10:00:00 GMT")]);
        let date = http_date(&HeaderValue::from_static("Mon, 16 Nov 2026 10:00:00 GMT")).unwrap();
        assert_eq!(initial_age(&response, date, date + 2_000), 2_000);
    }
}
