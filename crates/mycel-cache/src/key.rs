//! Cache keys.
//!
//! A URL key is `site ‖ host ‖ 0 ‖ path-and-query ‖ 0`: the site's ID first,
//! so everything of a site (and of a host, and of a path prefix) is one range
//! in the index. A response that varies (`Vary`) is stored once per variant:
//! the entry key is `url key ‖ variant`, where the variant is a hash over the
//! request's values of the headers named in `Vary`.

use http::{HeaderMap, HeaderValue, header};
use serde::{Deserialize, Serialize};

/// Byte that ends the host and the path in a key. Neither can contain it.
const SEP: u8 = 0;

/// The key of one URL of one site.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct UrlKey(Vec<u8>);

impl UrlKey {
    /// `host` is the bare lowercase host (no port); `path_and_query` as the
    /// visitor sent it.
    pub fn new(site: [u8; 16], host: &str, path_and_query: &str) -> Self {
        let mut key = scope(site, Some(host), Some(path_and_query));
        key.push(SEP);
        Self(key)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The key of one variant of this URL.
    pub fn entry(&self, variant: &Variant) -> Vec<u8> {
        let mut key = self.0.clone();
        key.extend_from_slice(&variant.0);
        key
    }
}

/// The start of every key in a scope: a site, a host of it, or a path prefix
/// on that host. A path prefix matches by bytes (`/img` also matches
/// `/images`).
pub(crate) fn scope(site: [u8; 16], host: Option<&str>, path_prefix: Option<&str>) -> Vec<u8> {
    let mut key =
        Vec::with_capacity(16 + host.map_or(0, str::len) + path_prefix.map_or(0, str::len) + 2);
    key.extend_from_slice(&site);
    if let Some(host) = host {
        key.extend_from_slice(host.as_bytes());
        key.push(SEP);
        if let Some(prefix) = path_prefix {
            key.extend_from_slice(prefix.as_bytes());
        }
    }
    key
}

/// One variant of a URL (BLAKE3 over the varying request headers).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Variant(pub [u8; 32]);

impl Variant {
    /// The variant `request` selects among the responses that vary by
    /// `names` (lowercase, sorted, from [`vary_names`]).
    pub fn of(names: &[String], request: &HeaderMap) -> Self {
        let mut hasher = blake3::Hasher::new();
        for name in names {
            hasher.update(name.as_bytes());
            hasher.update(&[SEP]);
            if name == header::ACCEPT_ENCODING.as_str() {
                hasher.update(Encoding::accepted(request).as_str().as_bytes());
            } else {
                let mut first = true;
                for value in request.get_all(name.as_str()) {
                    if !first {
                        hasher.update(b",");
                    }
                    first = false;
                    hasher.update(value.as_bytes().trim_ascii());
                }
            }
            hasher.update(&[SEP]);
        }
        Self(*hasher.finalize().as_bytes())
    }
}

/// The header names a response varies by: lowercase, sorted, deduplicated.
/// `None` for `Vary: *` (cannot be stored).
pub fn vary_names(response: &HeaderMap) -> Option<Vec<String>> {
    let mut names = Vec::new();
    for value in response.get_all(header::VARY) {
        let Ok(value) = value.to_str() else {
            return None;
        };
        for name in value.split(',') {
            let name = name.trim();
            if name == "*" {
                return None;
            }
            if !name.is_empty() {
                names.push(name.to_ascii_lowercase());
            }
        }
    }
    names.sort();
    names.dedup();
    Some(names)
}

/// The content codings the cache knows: the edge stores the identity body
/// and makes the compressed ones from it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Encoding {
    Br,
    Zstd,
    Gzip,
    Identity,
}

/// The compressed codings, in order of preference.
pub const COMPRESSED: [Encoding; 3] = [Encoding::Br, Encoding::Zstd, Encoding::Gzip];

impl Encoding {
    /// The best coding the visitor accepts.
    pub fn accepted(request: &HeaderMap) -> Self {
        let accepted = Accepted::of(request);
        COMPRESSED
            .into_iter()
            .find(|e| accepted.contains(*e))
            .unwrap_or(Self::Identity)
    }

    /// From a `Content-Encoding` or `Accept-Encoding` token.
    pub fn from_token(token: &str) -> Option<Self> {
        match token.trim().to_ascii_lowercase().as_str() {
            "br" => Some(Self::Br),
            "zstd" => Some(Self::Zstd),
            "gzip" | "x-gzip" => Some(Self::Gzip),
            "identity" | "" => Some(Self::Identity),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Br => "br",
            Self::Zstd => "zstd",
            Self::Gzip => "gzip",
            Self::Identity => "identity",
        }
    }

    pub fn header_value(self) -> HeaderValue {
        HeaderValue::from_static(self.as_str())
    }
}

/// The compressed codings a visitor accepts (`q=0` means not accepted).
/// Identity is always accepted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Accepted {
    pub br: bool,
    pub zstd: bool,
    pub gzip: bool,
}

impl Accepted {
    pub fn of(request: &HeaderMap) -> Self {
        let mut accepted = Self::default();
        for value in request.get_all(header::ACCEPT_ENCODING) {
            let Ok(value) = value.to_str() else { continue };
            for item in value.split(',') {
                let mut parts = item.split(';');
                let coding = parts.next().unwrap_or("");
                let refused = parts.any(|p| {
                    p.trim()
                        .strip_prefix("q=")
                        .and_then(|q| q.trim().parse::<f32>().ok())
                        .is_some_and(|q| q <= 0.0)
                });
                if refused {
                    continue;
                }
                match Encoding::from_token(coding) {
                    Some(Encoding::Br) => accepted.br = true,
                    Some(Encoding::Zstd) => accepted.zstd = true,
                    Some(Encoding::Gzip) => accepted.gzip = true,
                    _ => {}
                }
            }
        }
        accepted
    }

    pub fn contains(self, encoding: Encoding) -> bool {
        match encoding {
            Encoding::Br => self.br,
            Encoding::Zstd => self.zstd,
            Encoding::Gzip => self.gzip,
            Encoding::Identity => true,
        }
    }

    /// `Accept-Encoding` with these codings (`identity` for none).
    pub fn header_value(self) -> HeaderValue {
        let list: Vec<&str> = COMPRESSED
            .into_iter()
            .filter(|e| self.contains(*e))
            .map(Encoding::as_str)
            .collect();
        if list.is_empty() {
            return HeaderValue::from_static("identity");
        }
        HeaderValue::from_str(&list.join(", ")).expect("tokens")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.append(*name, HeaderValue::from_str(value).unwrap());
        }
        map
    }

    const SITE: [u8; 16] = [7; 16];

    #[test]
    fn scopes_are_prefixes() {
        let url = UrlKey::new(SITE, "example.org", "/img/a.png?x=1");
        assert!(url.as_bytes().starts_with(&scope(SITE, None, None)));
        assert!(
            url.as_bytes()
                .starts_with(&scope(SITE, Some("example.org"), None))
        );
        assert!(
            url.as_bytes()
                .starts_with(&scope(SITE, Some("example.org"), Some("/img/")))
        );
        assert!(
            !url.as_bytes()
                .starts_with(&scope(SITE, Some("example.or"), None))
        );
        assert!(!url.as_bytes().starts_with(&scope([8; 16], None, None)));
        // A URL key does not cover longer paths.
        let other = UrlKey::new(SITE, "example.org", "/img/a.png?x=10");
        assert!(!other.as_bytes().starts_with(url.as_bytes()));
    }

    #[test]
    fn vary() {
        assert_eq!(
            vary_names(&headers(&[
                ("vary", "Accept-Encoding, Origin"),
                ("vary", "origin")
            ])),
            Some(vec!["accept-encoding".to_owned(), "origin".to_owned()])
        );
        assert_eq!(vary_names(&headers(&[("vary", "Origin, *")])), None);
        assert_eq!(vary_names(&HeaderMap::new()), Some(vec![]));

        let names = vec!["accept-encoding".to_owned()];
        let chrome = headers(&[("accept-encoding", "gzip, deflate, br, zstd")]);
        let firefox = headers(&[("accept-encoding", "gzip, deflate, br")]);
        let curl = headers(&[]);
        assert_eq!(Variant::of(&names, &chrome), Variant::of(&names, &firefox));
        assert_ne!(Variant::of(&names, &chrome), Variant::of(&names, &curl));

        let names = vec!["origin".to_owned()];
        let a = headers(&[("origin", "https://a.example")]);
        let b = headers(&[("origin", "https://b.example")]);
        assert_ne!(Variant::of(&names, &a), Variant::of(&names, &b));
        assert_eq!(Variant::of(&[], &a), Variant::of(&[], &b));
    }

    #[test]
    fn accept_encoding() {
        let accepted = |v: &str| Encoding::accepted(&headers(&[("accept-encoding", v)]));
        assert_eq!(accepted("gzip, br"), Encoding::Br);
        assert_eq!(accepted("gzip, br;q=0"), Encoding::Gzip);
        assert_eq!(accepted("deflate"), Encoding::Identity);
        assert_eq!(accepted("GZIP;q=0.5"), Encoding::Gzip);
        assert_eq!(accepted("gzip, zstd"), Encoding::Zstd);
        assert_eq!(Encoding::accepted(&HeaderMap::new()), Encoding::Identity);
        let set = Accepted::of(&headers(&[(
            "accept-encoding",
            "gzip, deflate, br;q=0, zstd",
        )]));
        assert!(set.gzip && set.zstd && !set.br);
        assert!(set.contains(Encoding::Identity));
        assert_eq!(set.header_value(), "zstd, gzip");
        assert_eq!(Accepted::default().header_value(), "identity");
    }
}
