//! Which file a Pages version answers a URL path with: the edge and
//! `pages preview` both use this, so a preview resolves exactly like an
//! edge. Pure path logic over a map of URL paths (`/x.html`) to whatever
//! the caller keeps per file.

use std::collections::HashMap;

use http::StatusCode;

use crate::types::{HtmlHandling, NotFoundHandling};

/// What a path resolves to.
#[derive(Debug, PartialEq, Eq)]
pub enum Resolved<'a, T> {
    /// The file at `path` (its key in the map).
    File { path: &'a str, file: &'a T },
    /// The canonical (decoded) path of the file, per the version's
    /// [`HtmlHandling`]; answered with a 308.
    Redirect(String),
}

/// The file for a decoded path, as Cloudflare's `html_handling` does it.
/// Any other file than `.html` is served at its exact path only. A page
/// `/x` is `x.html` or `x/index.html`, asked for as `/x`, `/x/`, `/x.html`,
/// `/x/index` or `/x/index.html`; each mode serves it at one of those
/// (auto: `/x` for `x.html`, `/x/` for `x/index.html`; force: `/x/`; drop:
/// `/x`) and redirects the others there in one hop. With both files, the
/// slash forms prefer `x/index.html`, the others `x.html`. `none`: exact
/// paths only.
pub fn resolve<'a, T>(
    files: &'a HashMap<String, T>,
    mode: HtmlHandling,
    path: &str,
) -> Option<Resolved<'a, T>> {
    let found = |(path, file): (&'a String, &'a T)| Resolved::File {
        path: path.as_str(),
        file,
    };
    if !path.ends_with(".html")
        && let Some(entry) = files.get_key_value(path)
    {
        return Some(found(entry));
    }
    // An empty segment is never a file (`check_path`); no page either, so
    // a canonical path never starts with `//`.
    if mode == HtmlHandling::None || path.contains("//") {
        return files
            .get_key_value(path)
            .filter(|_| path.ends_with(".html"))
            .map(found);
    }
    // The page's base path ("" for the root) and whether the form asked for
    // names the folder (`/x/`, `/x/index`, `/x/index.html`).
    let (base, folder_form) = if let Some(base) = path.strip_suffix('/') {
        (base, true)
    } else if let Some(base) = path.strip_suffix("/index.html") {
        (base, true)
    } else if let Some(base) = path.strip_suffix("/index") {
        (base, true)
    } else if let Some(base) = path.strip_suffix(".html") {
        (base, false)
    } else {
        (path, false)
    };
    let html = (!base.is_empty())
        .then(|| files.get_key_value(&format!("{base}.html")))
        .flatten();
    let index = files.get_key_value(&format!("{base}/index.html"));
    let prefer_index = match mode {
        HtmlHandling::ForceTrailingSlash => true,
        HtmlHandling::DropTrailingSlash => false,
        _ => folder_form,
    };
    let (entry, is_index) = match (html, index) {
        (Some(h), Some(i)) => {
            if prefer_index {
                (i, true)
            } else {
                (h, false)
            }
        }
        (Some(h), None) => (h, false),
        (None, Some(i)) => (i, true),
        (None, None) => return None,
    };
    let slash = match mode {
        HtmlHandling::ForceTrailingSlash => true,
        HtmlHandling::DropTrailingSlash => base.is_empty(),
        _ => is_index,
    };
    let canonical = if slash {
        format!("{base}/")
    } else {
        base.to_owned()
    };
    if canonical == path {
        Some(found(entry))
    } else {
        Some(Resolved::Redirect(canonical))
    }
}

/// What a path without a file gets, per the version's handling: the file
/// (with its key) and the status to send it with. `None`: a plain 404.
pub fn not_found<'a, T>(
    files: &'a HashMap<String, T>,
    handling: NotFoundHandling,
    path: &str,
) -> Option<(&'a str, &'a T, StatusCode)> {
    match handling {
        NotFoundHandling::None => None,
        NotFoundHandling::SinglePageApplication => files
            .get_key_value("/index.html")
            .map(|(p, f)| (p.as_str(), f, StatusCode::OK)),
        NotFoundHandling::Page404 => {
            // The nearest 404.html up the path.
            let mut dir = path;
            loop {
                dir = &dir[..dir.rfind('/')?];
                if let Some((p, f)) = files.get_key_value(&format!("{dir}/404.html")) {
                    return Some((p.as_str(), f, StatusCode::NOT_FOUND));
                }
                if dir.is_empty() {
                    return None;
                }
            }
        }
    }
}

/// Longest path (as sent, without the query) an edge serves: longer ones
/// get 414 before any rule is matched.
pub const MAX_PATH_LEN: usize = 8 * 1024;

/// The path an edge matches routes, header and cache rules and the Pages
/// version against: percent-decoded once (`%2F` too), bytes that are not
/// UTF-8 replaced by U+FFFD. `None` if it has a `..` / `.` segment then (the
/// edge refuses the request). A path that does not start with `/` (`*` of
/// `OPTIONS *`) is returned as it is.
pub fn normalize_path(path: &str) -> Option<String> {
    if !path.starts_with('/') {
        return Some(path.to_owned());
    }
    let path = String::from_utf8_lossy(&percent_decode(path)).into_owned();
    (!has_dot_segment(&path)).then_some(path)
}

/// `%XX` replaced by its byte; a `%` without two hex digits stays.
fn percent_decode(path: &str) -> Vec<u8> {
    let bytes = path.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(h), Some(l)) = (hex(bytes[i + 1]), hex(bytes[i + 2]))
        {
            out.push(h << 4 | l);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    out
}

fn has_dot_segment(path: &str) -> bool {
    path.split('/').any(|s| s == ".." || s == ".")
}

fn hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// A decoded path as it may stand in a URL: everything but unreserved
/// characters, `/` and sub-delimiters percent-encoded.
pub fn encode_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for b in path.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~/!$&'()*+,;=:@".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalized_paths() {
        let normalized = |path: &str| normalize_path(path);
        assert_eq!(normalized("/s/s1.txt").as_deref(), Some("/s/s1.txt"));
        assert_eq!(normalized("/%73/s1.txt").as_deref(), Some("/s/s1.txt"));
        assert_eq!(normalized("/s%2Fs1.txt").as_deref(), Some("/s/s1.txt"));
        assert_eq!(normalized("/a%20b%").as_deref(), Some("/a b%"));
        assert_eq!(normalized("/%zz%4").as_deref(), Some("/%zz%4"));
        // Not UTF-8: replaced, never the raw path.
        assert_eq!(normalized("/%FF.txt").as_deref(), Some("/\u{FFFD}.txt"));
        assert_eq!(normalized("/%C3%A9").as_deref(), Some("/é"));
        // Dot segments, encoded or not, are refused.
        for path in [
            "/x/%2e%2e/s",
            "/x/%2E%2E",
            "/%2e/x",
            "/a/./b",
            "/a/../b",
            "/..",
            "/a%2F..%2Fb",
        ] {
            assert_eq!(normalized(path), None, "{path}");
        }
        // Decoded once only.
        assert_eq!(normalized("/%252e%252e/x").as_deref(), Some("/%2e%2e/x"));
        assert_eq!(normalized("/a..b/.x").as_deref(), Some("/a..b/.x"));
        // Not a path: unchanged.
        assert_eq!(normalized("*").as_deref(), Some("*"));
        assert_eq!(normalized("").as_deref(), Some(""));
    }

    fn files(paths: &[&str]) -> HashMap<String, ()> {
        paths.iter().map(|p| ((*p).to_owned(), ())).collect()
    }

    /// What `path` gets under `mode`: `"=<file>"` served, `"-> <path>"`
    /// redirected, `"miss"`.
    fn outcome(files: &HashMap<String, ()>, mode: HtmlHandling, path: &str) -> String {
        match normalize_path(path).and_then(|p| resolve(files, mode, &p)) {
            Some(Resolved::File { path, .. }) => format!("={path}"),
            Some(Resolved::Redirect(to)) => format!("-> {to}"),
            None => "miss".into(),
        }
    }

    fn check(files: &HashMap<String, ()>, mode: HtmlHandling, table: &[(&str, &str)]) {
        for (path, want) in table {
            assert_eq!(&outcome(files, mode, path), want, "{mode:?} {path}");
        }
    }

    /// Cloudflare's tables (html-handling docs) for `file.html` and
    /// `folder/index.html`, plus the root, non-HTML files and both files
    /// for one page. Folder forms under auto go to `/folder/` in one hop.
    #[test]
    fn html_handling_like_cloudflare() {
        let s = files(&[
            "/index.html",
            "/file.html",
            "/folder/index.html",
            "/both.html",
            "/both/index.html",
            "/robots.txt",
            "/opengraph-image",
            "/about.txt",
            "/a b.html",
        ]);
        use HtmlHandling::*;
        check(
            &s,
            AutoTrailingSlash,
            &[
                ("/file", "=/file.html"),
                ("/file.html", "-> /file"),
                ("/file/", "-> /file"),
                ("/file/index", "-> /file"),
                ("/file/index.html", "-> /file"),
                ("/folder", "-> /folder/"),
                ("/folder.html", "-> /folder/"),
                ("/folder/", "=/folder/index.html"),
                ("/folder/index", "-> /folder/"),
                ("/folder/index.html", "-> /folder/"),
                ("/", "=/index.html"),
                ("/index.html", "-> /"),
                ("/index", "-> /"),
                ("/both", "=/both.html"),
                ("/both/", "=/both/index.html"),
                ("/both.html", "-> /both"),
                ("/both/index.html", "-> /both/"),
                ("/a%20b", "=/a b.html"),
                ("/a%20b.html", "-> /a b"),
            ],
        );
        check(
            &s,
            ForceTrailingSlash,
            &[
                ("/file", "-> /file/"),
                ("/file.html", "-> /file/"),
                ("/file/", "=/file.html"),
                ("/file/index", "-> /file/"),
                ("/file/index.html", "-> /file/"),
                ("/folder", "-> /folder/"),
                ("/folder.html", "-> /folder/"),
                ("/folder/", "=/folder/index.html"),
                ("/folder/index", "-> /folder/"),
                ("/folder/index.html", "-> /folder/"),
                ("/", "=/index.html"),
                ("/index.html", "-> /"),
                ("/both", "-> /both/"),
                ("/both/", "=/both/index.html"),
            ],
        );
        check(
            &s,
            DropTrailingSlash,
            &[
                ("/file", "=/file.html"),
                ("/file.html", "-> /file"),
                ("/file/", "-> /file"),
                ("/file/index", "-> /file"),
                ("/file/index.html", "-> /file"),
                ("/folder", "=/folder/index.html"),
                ("/folder.html", "-> /folder"),
                ("/folder/", "-> /folder"),
                ("/folder/index", "-> /folder"),
                ("/folder/index.html", "-> /folder"),
                ("/", "=/index.html"),
                ("/index.html", "-> /"),
                ("/both", "=/both.html"),
                ("/both/", "-> /both"),
            ],
        );
        check(
            &s,
            None,
            &[
                ("/file", "miss"),
                ("/file.html", "=/file.html"),
                ("/file/", "miss"),
                ("/file/index", "miss"),
                ("/file/index.html", "miss"),
                ("/folder", "miss"),
                ("/folder.html", "miss"),
                ("/folder/", "miss"),
                ("/folder/index", "miss"),
                ("/folder/index.html", "=/folder/index.html"),
                ("/", "miss"),
                ("/index.html", "=/index.html"),
            ],
        );
        // Every mode: other files at their exact path only; no page, no
        // empty segment, no `..`, valid UTF-8.
        for mode in [
            AutoTrailingSlash,
            ForceTrailingSlash,
            DropTrailingSlash,
            None,
        ] {
            check(
                &s,
                mode,
                &[
                    ("/robots.txt", "=/robots.txt"),
                    ("/opengraph-image", "=/opengraph-image"),
                    ("/about.txt", "=/about.txt"),
                    ("/robots.txt/", "miss"),
                    ("/nope", "miss"),
                    ("/nope/", "miss"),
                    ("//file", "miss"),
                    ("//", "miss"),
                    ("/x/../file.html", "miss"),
                    ("/%ff", "miss"),
                ],
            );
        }
    }

    #[test]
    fn not_found_handling() {
        let s = files(&["/index.html", "/404.html", "/docs/404.html"]);
        let nf = |p: &str| {
            not_found(&s, NotFoundHandling::Page404, p).map(|(f, _, st)| (f, st.as_u16()))
        };
        assert_eq!(nf("/docs/x/y"), Some(("/docs/404.html", 404)));
        assert_eq!(nf("/nope"), Some(("/404.html", 404)));
        let spa = files(&["/index.html"]);
        assert_eq!(
            not_found(&spa, NotFoundHandling::SinglePageApplication, "/app/route")
                .map(|(f, _, s)| (f, s.as_u16())),
            Some(("/index.html", 200))
        );
        assert!(not_found(&spa, NotFoundHandling::None, "/x").is_none());
        assert!(not_found(&spa, NotFoundHandling::Page404, "/x/y").is_none());
    }

    #[test]
    fn paths_round_trip() {
        assert_eq!(encode_path("/a b/ä"), "/a%20b/%C3%A4");
        assert_eq!(normalize_path("/a%20b/%C3%A4").as_deref(), Some("/a b/ä"));
    }
}
