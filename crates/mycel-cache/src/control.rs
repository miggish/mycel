//! The directives of `Cache-Control` (RFC 9111 §5.2) and
//! `CDN-Cache-Control` (RFC 9213) that a shared cache acts on.

use http::{HeaderMap, HeaderName, HeaderValue, header};

/// Cache-Control for CDNs only (RFC 9213). When a response has it, the edge
/// takes its caching directives from there and ignores `Cache-Control`.
pub const CDN_CACHE_CONTROL: HeaderName = HeaderName::from_static("cdn-cache-control");

/// Delta seconds above this count as this (RFC 9111 §1.2.2).
const MAX_DELTA_SECONDS: u64 = 1 << 31;

/// The directives of one response; unknown ones are ignored.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Directives {
    pub max_age: Option<u64>,
    pub s_maxage: Option<u64>,
    pub no_store: bool,
    pub no_cache: bool,
    pub private: bool,
    pub public: bool,
    pub must_revalidate: bool,
    pub proxy_revalidate: bool,
    pub stale_while_revalidate: Option<u64>,
    pub stale_if_error: Option<u64>,
}

impl Directives {
    /// The directives that apply to a shared cache: those of
    /// `CDN-Cache-Control` if the response has it, else those of
    /// `Cache-Control`. `None` if it has neither.
    pub fn of_response(headers: &HeaderMap) -> Option<Self> {
        if headers.contains_key(CDN_CACHE_CONTROL) {
            return Some(Self::parse(headers.get_all(CDN_CACHE_CONTROL)));
        }
        if headers.contains_key(header::CACHE_CONTROL) {
            return Some(Self::parse(headers.get_all(header::CACHE_CONTROL)));
        }
        None
    }

    /// Parses all values of one field. A directive that appears twice keeps
    /// the smaller value; a number that does not parse counts as 0 (stale
    /// rather than cached for too long, RFC 9111 §4.2.1).
    pub fn parse<'a>(values: impl IntoIterator<Item = &'a HeaderValue>) -> Self {
        let mut directives = Self::default();
        for value in values {
            let Ok(value) = value.to_str() else {
                // Not visible ASCII: treat the response as not storable.
                directives.no_store = true;
                continue;
            };
            for (name, argument) in split(value) {
                directives.apply(&name, argument.as_deref());
            }
        }
        directives
    }

    fn apply(&mut self, name: &str, argument: Option<&str>) {
        let seconds = || match argument {
            Some(a) if !a.is_empty() && a.bytes().all(|b| b.is_ascii_digit()) => {
                // All digits but too big for u64 still means "very long".
                a.parse::<u64>()
                    .map_or(MAX_DELTA_SECONDS, |s| s.min(MAX_DELTA_SECONDS))
            }
            _ => 0,
        };
        let keep_min = |slot: &mut Option<u64>, value: u64| {
            *slot = Some(slot.map_or(value, |old| old.min(value)));
        };
        match name {
            "max-age" => keep_min(&mut self.max_age, seconds()),
            "s-maxage" => keep_min(&mut self.s_maxage, seconds()),
            "stale-while-revalidate" => keep_min(&mut self.stale_while_revalidate, seconds()),
            "stale-if-error" => keep_min(&mut self.stale_if_error, seconds()),
            "no-store" => self.no_store = true,
            // With field names (`no-cache="Set-Cookie"`), a cache may store
            // the rest; treating it like plain no-cache is the safe side.
            "no-cache" => self.no_cache = true,
            "private" => self.private = true,
            "public" => self.public = true,
            "must-revalidate" => self.must_revalidate = true,
            "proxy-revalidate" => self.proxy_revalidate = true,
            _ => {}
        }
    }
}

/// Splits a field value into lowercase directive names and their arguments
/// (unquoted). Commas inside quoted strings do not split.
fn split(value: &str) -> Vec<(String, Option<String>)> {
    let mut out = Vec::new();
    let mut chars = value.chars().peekable();
    loop {
        let mut name = String::new();
        while let Some(&c) = chars.peek() {
            if c == ',' || c == '=' {
                break;
            }
            name.push(c);
            chars.next();
        }
        let name = name.trim().to_ascii_lowercase();
        let mut argument = None;
        if chars.peek() == Some(&'=') {
            chars.next();
            while chars.peek().is_some_and(|c| *c == ' ' || *c == '\t') {
                chars.next();
            }
            let mut arg = String::new();
            if chars.peek() == Some(&'"') {
                chars.next();
                while let Some(c) = chars.next() {
                    match c {
                        '"' => break,
                        '\\' => {
                            if let Some(escaped) = chars.next() {
                                arg.push(escaped);
                            }
                        }
                        c => arg.push(c),
                    }
                }
                while chars.peek().is_some_and(|c| *c != ',') {
                    chars.next();
                }
            } else {
                while let Some(&c) = chars.peek() {
                    if c == ',' {
                        break;
                    }
                    arg.push(c);
                    chars.next();
                }
                arg = arg.trim().to_owned();
            }
            argument = Some(arg);
        }
        if !name.is_empty() {
            out.push((name, argument));
        }
        if chars.next().is_none() {
            break;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(value: &str) -> Directives {
        Directives::parse([&HeaderValue::from_str(value).unwrap()])
    }

    #[test]
    fn common_values() {
        let d = parse("public, max-age=3600, s-maxage=600, stale-while-revalidate=30");
        assert!(d.public);
        assert_eq!(d.max_age, Some(3600));
        assert_eq!(d.s_maxage, Some(600));
        assert_eq!(d.stale_while_revalidate, Some(30));
        assert!(!d.no_store);

        let d = parse("no-store");
        assert!(d.no_store);
        let d = parse("Private, No-Cache");
        assert!(d.private && d.no_cache);
    }

    #[test]
    fn quoted_arguments_and_odd_spacing() {
        let d = parse(r#"no-cache="Set-Cookie, X-Foo", max-age = 60 ,must-revalidate"#);
        assert!(d.no_cache);
        assert!(d.must_revalidate);
        assert_eq!(d.max_age, Some(60));

        let d = parse(r#"max-age="120""#);
        assert_eq!(d.max_age, Some(120));
    }

    #[test]
    fn bad_and_duplicate_numbers() {
        assert_eq!(parse("max-age=abc").max_age, Some(0));
        assert_eq!(parse("max-age").max_age, Some(0));
        assert_eq!(parse("max-age=60, max-age=10").max_age, Some(10));
        assert_eq!(
            parse("max-age=99999999999999999999").max_age,
            Some(MAX_DELTA_SECONDS)
        );
    }

    #[test]
    fn several_field_lines() {
        let values = [
            HeaderValue::from_static("public"),
            HeaderValue::from_static("max-age=5"),
        ];
        let d = Directives::parse(&values);
        assert!(d.public);
        assert_eq!(d.max_age, Some(5));
    }

    #[test]
    fn cdn_cache_control_wins() {
        let mut headers = HeaderMap::new();
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        headers.insert(CDN_CACHE_CONTROL, HeaderValue::from_static("max-age=60"));
        let d = Directives::of_response(&headers).unwrap();
        assert!(!d.no_store);
        assert_eq!(d.max_age, Some(60));

        assert_eq!(Directives::of_response(&HeaderMap::new()), None);
    }
}
