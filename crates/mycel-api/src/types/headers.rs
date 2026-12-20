//! A site's header rules: an ordered list of path patterns, each setting or
//! removing response headers. Unlike cache rules, every matching rule
//! applies, in order, so a later rule overrides an earlier one (e.g. a
//! `remove` for `/robots.txt` after a `set` for `/*.txt`). Edges apply them
//! when they answer, cached or not: a change needs no purge.

use std::collections::BTreeMap;

use http::{HeaderMap, HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};

use super::cache::{check_pattern, glob};

/// Header rules per site.
pub const MAX_HEADER_RULES: usize = 100;
/// Headers one rule may set or remove.
pub const MAX_HEADERS_PER_RULE: usize = 20;
/// Longest header value a rule may set.
pub const MAX_VALUE_LEN: usize = 4096;

/// One header rule of a site.
/// Not `deny_unknown_fields`: rules travel to edges inside the sync, and a
/// deploy reaches the nodes one after another.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeaderRule {
    /// Path pattern as in cache rules: `*` matches any run of characters
    /// (`/` included), everything else matches itself; at most 8 stars.
    /// Edges match it against the percent-decoded path without the query.
    pub path: String,
    /// Headers to set, lowercase name -> value; each replaces every value
    /// the origin sent under that name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub set: BTreeMap<String, String>,
    /// Headers to drop (lowercase names).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remove: Vec<String>,
}

/// Names a rule may not touch: framing and hop-by-hop headers, the ones the
/// edge itself manages, and Mycel's own.
const RESERVED: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "content-length",
    "content-encoding",
    "content-range",
    "age",
    "date",
    "vary",
];

/// Why a header name cannot be in a rule, if it cannot.
pub fn check_header_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(format!(
            "header name {name:?} must be lowercase and not empty"
        ));
    }
    HeaderName::from_bytes(name.as_bytes())
        .map_err(|_| format!("{name:?} is not a valid header name"))?;
    if RESERVED.contains(&name) || name.starts_with("x-mycel-") {
        return Err(format!("header {name:?} is managed by the edge"));
    }
    Ok(())
}

impl HeaderRule {
    /// Whether the pattern matches `path` (without the query).
    pub fn matches(&self, path: &str) -> bool {
        glob(&self.path, path)
    }

    /// Lowercases the names, so `X-Robots-Tag` is stored as
    /// `x-robots-tag`.
    pub fn normalize(mut self) -> Self {
        self.set = std::mem::take(&mut self.set)
            .into_iter()
            .map(|(name, value)| (name.to_ascii_lowercase(), value))
            .collect();
        for name in &mut self.remove {
            name.make_ascii_lowercase();
        }
        self
    }

    /// Why the rule cannot be stored, if it cannot (names lowercase, see
    /// [`HeaderRule::normalize`]).
    pub fn check(&self) -> Result<(), String> {
        check_pattern(&self.path)?;
        if self.set.is_empty() && self.remove.is_empty() {
            return Err(format!(
                "rule {:?} neither sets nor removes a header",
                self.path
            ));
        }
        if self.set.len() + self.remove.len() > MAX_HEADERS_PER_RULE {
            return Err(format!(
                "rule {:?}: at most {MAX_HEADERS_PER_RULE} headers per rule",
                self.path
            ));
        }
        for (name, value) in &self.set {
            check_header_name(name)?;
            if value.len() > MAX_VALUE_LEN {
                return Err(format!(
                    "value of {name:?} is longer than {MAX_VALUE_LEN} bytes"
                ));
            }
            HeaderValue::from_str(value)
                .map_err(|_| format!("value of {name:?} has characters a header cannot carry"))?;
        }
        for name in &self.remove {
            check_header_name(name)?;
            if self.set.contains_key(name) {
                return Err(format!(
                    "rule {:?} both sets and removes {name:?}",
                    self.path
                ));
            }
        }
        Ok(())
    }
}

/// Applies every rule that matches `path`, in order. Invalid names or values
/// (the API never stores them) are skipped.
pub fn apply(rules: &[HeaderRule], path: &str, headers: &mut HeaderMap) {
    for rule in rules.iter().filter(|rule| rule.matches(path)) {
        for (name, value) in &rule.set {
            if let (Ok(name), Ok(value)) = (
                HeaderName::from_bytes(name.as_bytes()),
                HeaderValue::from_str(value),
            ) {
                headers.insert(name, value);
            }
        }
        for name in &rule.remove {
            if let Ok(name) = HeaderName::from_bytes(name.as_bytes()) {
                headers.remove(name);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(path: &str, name: &str, value: &str) -> HeaderRule {
        HeaderRule {
            path: path.into(),
            set: BTreeMap::from([(name.into(), value.into())]),
            remove: Vec::new(),
        }
    }

    fn remove(path: &str, name: &str) -> HeaderRule {
        HeaderRule {
            path: path.into(),
            set: BTreeMap::new(),
            remove: vec![name.into()],
        }
    }

    #[test]
    fn every_match_applies_in_order() {
        let rules = vec![
            set("/*.txt", "x-robots-tag", "noindex"),
            remove("/robots.txt", "x-robots-tag"),
            set("*", "x-frame-options", "DENY"),
        ];
        let mut headers = HeaderMap::new();
        headers.insert("x-robots-tag", HeaderValue::from_static("all"));
        headers.append("x-robots-tag", HeaderValue::from_static("nofollow"));
        apply(&rules, "/docs/__next.docs.__PAGE__.txt", &mut headers);
        assert_eq!(
            headers.get_all("x-robots-tag").iter().collect::<Vec<_>>(),
            ["noindex"]
        );
        assert_eq!(headers["x-frame-options"], "DENY");

        let mut headers = HeaderMap::new();
        apply(&rules, "/robots.txt", &mut headers);
        assert!(!headers.contains_key("x-robots-tag"));
        assert_eq!(headers["x-frame-options"], "DENY");

        let mut headers = HeaderMap::new();
        apply(&rules[..2], "/pricing", &mut headers);
        assert!(headers.is_empty());
    }

    #[test]
    fn checks() {
        assert!(set("/*.txt", "x-robots-tag", "noindex").check().is_ok());
        assert!(remove("*", "server").check().is_ok());
        assert!(set("a/*", "x-robots-tag", "noindex").check().is_err());
        assert!(set("*********", "x-robots-tag", "noindex").check().is_err());
        assert!(set("********", "x-robots-tag", "noindex").check().is_ok());
        assert!(set("*", "X-Robots-Tag", "noindex").check().is_err());
        assert!(set("*", "x robots", "noindex").check().is_err());
        assert!(set("*", "x-robots-tag", "no\nindex").check().is_err());
        assert!(set("*", "content-length", "1").check().is_err());
        assert!(set("*", "transfer-encoding", "chunked").check().is_err());
        assert!(remove("*", "x-mycel-cache").check().is_err());
        let empty = HeaderRule {
            path: "*".into(),
            set: BTreeMap::new(),
            remove: Vec::new(),
        };
        assert!(empty.check().is_err());
        let mut both = set("*", "x-a", "1");
        both.remove.push("x-a".into());
        assert!(both.check().is_err());
    }

    #[test]
    fn normalizes_names() {
        let mut rule = set("*", "X-Robots-Tag", "noindex");
        rule.remove.push("Server".into());
        let rule = rule.normalize();
        assert!(rule.set.contains_key("x-robots-tag"));
        assert_eq!(rule.remove, ["server"]);
        assert!(rule.check().is_ok());
    }

    #[test]
    fn json_shape() {
        let rule: HeaderRule =
            serde_json::from_str(r#"{"path":"/*.txt","set":{"x-robots-tag":"noindex"}}"#).unwrap();
        assert_eq!(rule, set("/*.txt", "x-robots-tag", "noindex"));
        assert_eq!(
            serde_json::to_string(&remove("/robots.txt", "x-robots-tag")).unwrap(),
            r#"{"path":"/robots.txt","remove":["x-robots-tag"]}"#
        );
    }
}
