//! Content negotiation for Pages sites with `markdown_negotiation`: when a
//! `GET` for a page (`.html` file) prefers Markdown, the page's `.md`
//! sibling is served at the same URL. The edge and `pages preview` both use
//! this, so a preview answers like an edge.

/// Whether an `Accept` header value asks for Markdown over HTML.
///
/// Markdown has to be named (`text/markdown`): `*/*` and `text/*` never
/// select it, so `curl`, browsers and crawlers keep getting HTML. Then it
/// wins if its q is above 0 and at least HTML's, where HTML's q is that of
/// the most specific range matching `text/html` (`text/html`, `text/*`,
/// `*/*`; 0 if none). A missing header is HTML: pass `""`.
pub fn prefers_markdown(accept: &str) -> bool {
    let mut markdown = None;
    // (specificity, q) of the best match for text/html so far.
    let mut html: Option<(u8, f32)> = None;
    for range in accept.split(',') {
        let mut parts = range.split(';');
        let media = parts.next().unwrap_or("").trim().to_ascii_lowercase();
        let q = parts
            .find_map(|param| {
                let (name, value) = param.split_once('=')?;
                name.trim()
                    .eq_ignore_ascii_case("q")
                    .then(|| value.trim().parse::<f32>().ok())
            })
            .unwrap_or(Some(1.0))
            .filter(|q| q.is_finite())
            .map(|q| q.clamp(0.0, 1.0));
        // An unreadable q makes the range unusable.
        let Some(q) = q else { continue };
        let specificity = match media.as_str() {
            "text/markdown" => {
                markdown = Some(q);
                continue;
            }
            "text/html" => 3,
            "text/*" => 2,
            "*/*" => 1,
            _ => continue,
        };
        if html.is_none_or(|(best, _)| specificity > best) {
            html = Some((specificity, q));
        }
    }
    let markdown = markdown.unwrap_or(0.0);
    markdown > 0.0 && markdown >= html.map_or(0.0, |(_, q)| q)
}

/// [`prefers_markdown`] for a request: every `Accept` header, as one list.
pub fn request_prefers_markdown(headers: &http::HeaderMap) -> bool {
    let accept: Vec<&str> = headers
        .get_all(http::header::ACCEPT)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    prefers_markdown(&accept.join(","))
}

/// The Markdown sibling of a page's URL path: `/x.html` -> `/x.md`,
/// `/x/index.html` -> `/x/index.md`. `None` for any other file.
pub fn markdown_sibling(html_path: &str) -> Option<String> {
    let stem = html_path.strip_suffix(".html")?;
    Some(format!("{stem}.md"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accept_headers() {
        for (accept, markdown) in [
            ("", false),
            ("*/*", false),
            ("text/*", false),
            (
                "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                false,
            ),
            ("text/html", false),
            ("text/markdown", true),
            ("TEXT/Markdown", true),
            ("text/markdown, text/html;q=0.9", true),
            ("text/markdown, text/html", true),
            ("text/markdown, */*", true),
            ("text/html, text/markdown;q=0.1", false),
            ("text/markdown;q=0.5, text/html;q=0.5", true),
            ("text/markdown;q=0", false),
            ("text/markdown;q=0, */*", false),
            ("text/markdown; q=0.8, text/html; q=1", false),
            ("text/markdown;q=0.8, text/*;q=0.9", false),
            // The most specific range counts for HTML.
            ("text/markdown;q=0.5, text/html;q=0.1, */*", true),
            ("text/markdown;q=0.5, text/html;q=0.9, */*", false),
            ("text/markdown;q=bogus", false),
            ("application/json, text/markdown", true),
            ("application/json", false),
        ] {
            assert_eq!(prefers_markdown(accept), markdown, "{accept:?}");
        }
    }

    #[test]
    fn markdown_siblings() {
        assert_eq!(markdown_sibling("/x.html").as_deref(), Some("/x.md"));
        assert_eq!(
            markdown_sibling("/a/index.html").as_deref(),
            Some("/a/index.md")
        );
        assert_eq!(markdown_sibling("/x.md"), None);
        assert_eq!(markdown_sibling("/x"), None);
    }
}
