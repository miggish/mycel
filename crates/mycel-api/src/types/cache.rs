//! A site's cache rules: an ordered list of path patterns, each with a TTL
//! for responses that bring no freshness of their own, or `bypass` (never
//! cached). The first rule whose pattern matches the path wins.

use std::fmt;

use serde::{Deserialize, Serialize};

/// Longest TTL a rule may set: one year.
pub const MAX_TTL: u64 = 365 * 86_400;
/// Rules per site.
pub const MAX_RULES: usize = 100;
/// Stars per path pattern (cache, header and route rules); checked when a
/// pattern is written.
pub(crate) const MAX_STARS: usize = 8;

/// One cache rule of a site.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    /// Path pattern: `*` matches any run of characters (`/` included),
    /// everything else matches itself; at most 8 stars. Edges match it
    /// against the percent-decoded path without the query.
    pub path: String,
    pub action: Action,
}

/// What a matching rule does: `{"ttl": 300}` or `"bypass"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    /// Fallback freshness in seconds.
    Ttl(u64),
    /// Not looked up, not stored.
    Bypass,
}

impl Rule {
    /// Whether the pattern matches `path` (without the query).
    pub fn matches(&self, path: &str) -> bool {
        glob(&self.path, path)
    }

    /// Why the rule cannot be stored, if it cannot.
    pub fn check(&self) -> Result<(), String> {
        check_pattern(&self.path)?;
        if let Action::Ttl(ttl) = self.action
            && ttl > MAX_TTL
        {
            return Err(format!("TTL {ttl} s is longer than a year"));
        }
        Ok(())
    }
}

/// Why a path pattern cannot be stored, if it cannot.
pub(crate) fn check_pattern(pattern: &str) -> Result<(), String> {
    if !pattern.starts_with('/') && !pattern.starts_with('*') {
        return Err(format!("pattern {pattern:?} must start with / or *"));
    }
    if pattern.contains('?') {
        return Err(format!(
            "pattern {pattern:?} has a query string; rules match the path only, without the query"
        ));
    }
    if pattern.len() > 1024 || pattern.chars().any(char::is_control) {
        return Err(format!(
            "pattern {pattern:?} is too long or has control characters"
        ));
    }
    if pattern.matches('*').count() > MAX_STARS {
        return Err(format!(
            "pattern {pattern:?} has more than {MAX_STARS} stars"
        ));
    }
    Ok(())
}

/// The first rule that matches `path`.
pub fn first_match<'a>(rules: &'a [Rule], path: &str) -> Option<&'a Rule> {
    rules.iter().find(|rule| rule.matches(path))
}

/// `*` = any run of characters, in time linear in the pattern and the text:
/// the text must start with the piece before the first star and end with
/// the one after the last (without the two overlapping); the pieces between
/// are found left to right, each at its first place (`str::find` is linear,
/// and the first place leaves the most room for the rest).
pub(crate) fn glob(pattern: &str, text: &str) -> bool {
    let Some((first, rest)) = pattern.split_once('*') else {
        return pattern == text;
    };
    let (middle, last) = rest.rsplit_once('*').unwrap_or(("", rest));
    if text.len() < first.len() + last.len() || !text.starts_with(first) || !text.ends_with(last) {
        return false;
    }
    let mut text = &text[first.len()..text.len() - last.len()];
    for piece in middle.split('*') {
        match text.find(piece) {
            Some(at) => text = &text[at + piece.len()..],
            None => return false,
        }
    }
    true
}

/// A matcher that backtracks to the last star, so it takes time in the
/// pattern times the text. The reference for [`glob`] in tests.
#[cfg(test)]
fn glob_backtracking(pattern: &[u8], text: &[u8]) -> bool {
    let (mut p, mut t) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while t < text.len() {
        if p < pattern.len() && pattern[p] == b'*' {
            star = Some((p, t));
            p += 1;
        } else if p < pattern.len() && pattern[p] == text[t] {
            p += 1;
            t += 1;
        } else if let Some((sp, st)) = star {
            p = sp + 1;
            t = st + 1;
            star = Some((sp, st + 1));
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|&c| c == b'*')
}

impl fmt::Display for Action {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bypass => f.write_str("bypass"),
            Self::Ttl(seconds) => f.write_str(&format_duration(*seconds)),
        }
    }
}

impl std::str::FromStr for Action {
    type Err = String;

    /// `bypass`, or a duration: `30s`, `5m`, `2h`, `7d`, `1y`, or plain
    /// seconds.
    fn from_str(s: &str) -> Result<Self, String> {
        if s.eq_ignore_ascii_case("bypass") {
            return Ok(Self::Bypass);
        }
        parse_duration(s).map(Self::Ttl)
    }
}

/// Seconds from `30s`, `5m`, `2h`, `7d`, `1y` or a plain number.
pub fn parse_duration(s: &str) -> Result<u64, String> {
    let s = s.trim();
    let bad = || format!("bad duration {s:?} (e.g. 30s, 5m, 2h, 7d, 1y)");
    let (digits, unit) = match s.char_indices().last() {
        Some((i, c)) if c.is_ascii_alphabetic() => (&s[..i], c.to_ascii_lowercase()),
        _ => (s, 's'),
    };
    let factor = match unit {
        's' => 1,
        'm' => 60,
        'h' => 3_600,
        'd' => 86_400,
        'y' => MAX_TTL,
        _ => return Err(bad()),
    };
    digits
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(factor))
        .ok_or_else(bad)
}

/// The largest whole unit: `1y`, `7d`, `90m`, `45s`.
pub fn format_duration(seconds: u64) -> String {
    for (unit, size) in [("y", MAX_TTL), ("d", 86_400), ("h", 3_600), ("m", 60)] {
        if seconds >= size && seconds.is_multiple_of(size) {
            return format!("{}{unit}", seconds / size);
        }
    }
    format!("{seconds}s")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(path: &str, action: &str) -> Rule {
        Rule {
            path: path.into(),
            action: action.parse().unwrap(),
        }
    }

    #[test]
    fn globs() {
        assert!(glob("*", "/anything/at/all"));
        assert!(glob("/_next/static/*", "/_next/static/chunks/a.js"));
        assert!(!glob("/_next/static/*", "/_next/data/a.json"));
        assert!(glob("*.css", "/css/site.css"));
        assert!(!glob("*.css", "/css/site.css.map"));
        assert!(glob("/a/*/c", "/a/b/x/c"));
        assert!(glob("/exact", "/exact"));
        assert!(!glob("/exact", "/exact/"));
        assert!(glob("/a**b", "/ab"));
        // Prefix and suffix may not overlap.
        assert!(!glob("/a*a", "/a"));
        assert!(glob("/a*a", "/aa"));
        assert!(glob("/é*x", "/éx"));
        assert!(!glob("/é*é", "/é"));
        // A pattern with many stars stays fast on a long path it misses.
        let long = "a".repeat(10_000);
        assert!(!glob("*a*a*a*a*a*b", &long));
    }

    /// Every pattern of up to 6 of `a`, `b`, `*` against every text of up
    /// to 7 of `a`, `b`: the same answer as the backtracking matcher.
    #[test]
    fn glob_matches_the_backtracking_one() {
        fn all(alphabet: &[char], max: usize) -> Vec<String> {
            let mut out = vec![String::new()];
            let mut last = vec![String::new()];
            for _ in 0..max {
                last = last
                    .iter()
                    .flat_map(|s| alphabet.iter().map(move |c| format!("{s}{c}")))
                    .collect();
                out.extend(last.iter().cloned());
            }
            out
        }
        let mut patterns = all(&['a', 'b', '*'], 6);
        let mut texts = all(&['a', 'b'], 7);
        patterns.extend(["/a*a", "/é*x", "/é*é", "*/*", "/a/*/c", "**", "*", ""].map(String::from));
        texts.extend(["/a", "/aa", "/éx", "/é", "/éé", "/a/b/c", "/"].map(String::from));
        for pattern in &patterns {
            for text in &texts {
                assert_eq!(
                    glob(pattern, text),
                    glob_backtracking(pattern.as_bytes(), text.as_bytes()),
                    "{pattern:?} {text:?}"
                );
            }
        }
    }

    #[test]
    fn long_patterns_against_a_long_path_stay_fast() {
        // 100 rules of 1024 bytes that almost match a 60 000-byte path, plus
        // a few with more stars and a long middle piece.
        let mut rules: Vec<Rule> = (0..100u8)
            .map(|i| {
                let letter = (b'a' + i % 26) as char;
                rule(&format!("*{}b{letter}", "a".repeat(1021)), "bypass")
            })
            .collect();
        rules.push(rule(&format!("/*{}b*", "a".repeat(500)), "bypass"));
        rules.push(rule(&format!("/*{}*b*a*", "a".repeat(1000)), "bypass"));
        rules.push(rule("*a*a*a*a*a*a*a*b", "bypass"));
        for rule in &rules {
            assert!(rule.path.len() <= 1024);
            rule.check().unwrap();
        }
        assert_eq!(rules[0].path.len(), 1024);
        let path = format!("/{}", "a".repeat(59_999));
        let started = std::time::Instant::now();
        assert_eq!(first_match(&rules, &path), None);
        let elapsed = started.elapsed();
        // A loose bound, so debug builds pass.
        assert!(elapsed.as_millis() < 100, "{elapsed:?}");
    }

    #[test]
    fn patterns_have_at_most_eight_stars() {
        assert!(rule("/*/*/*/*/*/*/*/*", "1h").check().is_ok());
        let err = rule("/*/*/*/*/*/*/*/*/*", "1h").check().unwrap_err();
        assert!(err.contains("8"), "{err}");
        assert!(rule("*********", "1h").check().is_err());
    }

    #[test]
    fn patterns_have_no_query() {
        assert!(rule("/a/*.css", "5m").check().is_ok());
        let err = rule("/search?q=1", "5m").check().unwrap_err();
        assert!(err.contains("query"), "{err}");
        assert!(rule("*?x", "bypass").check().is_err());
    }

    #[test]
    fn first_rule_wins() {
        let rules = vec![
            rule("/_next/static/*", "1y"),
            rule("/api/*", "bypass"),
            rule("*", "5m"),
        ];
        assert_eq!(
            first_match(&rules, "/_next/static/x.js").unwrap().action,
            Action::Ttl(MAX_TTL)
        );
        assert_eq!(
            first_match(&rules, "/api/me").unwrap().action,
            Action::Bypass
        );
        assert_eq!(
            first_match(&rules, "/pricing").unwrap().action,
            Action::Ttl(300)
        );
        assert_eq!(first_match(&rules[..2], "/pricing"), None);
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration("30s"), Ok(30));
        assert_eq!(parse_duration("5m"), Ok(300));
        assert_eq!(parse_duration("2H"), Ok(7_200));
        assert_eq!(parse_duration("7d"), Ok(604_800));
        assert_eq!(parse_duration("1y"), Ok(MAX_TTL));
        assert_eq!(parse_duration("90"), Ok(90));
        assert!(parse_duration("5w").is_err());
        assert!(parse_duration("m").is_err());
        assert_eq!(format_duration(MAX_TTL), "1y");
        assert_eq!(format_duration(604_800), "7d");
        assert_eq!(format_duration(5_400), "90m");
        assert_eq!(format_duration(45), "45s");
        assert_eq!("bypass".parse::<Action>(), Ok(Action::Bypass));
    }

    #[test]
    fn checks() {
        assert!(rule("/a/*", "1h").check().is_ok());
        assert!(rule("*.css", "1h").check().is_ok());
        assert!(rule("a/*", "1h").check().is_err());
        assert!(
            Rule {
                path: "/".into(),
                action: Action::Ttl(MAX_TTL + 1)
            }
            .check()
            .is_err()
        );
    }
}
