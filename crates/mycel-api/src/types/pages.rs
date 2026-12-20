//! Pages: static files deployed to a site and served by the edges
//! themselves. A client hashes every file (BLAKE3, lowercase hex), asks
//! which hashes the API lacks, uploads those, then commits a version (path
//! -> hash) and activates it.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Largest file a version may hold by default (the API's `[pages]
/// max_file_size`); clients refuse bigger files before uploading.
pub const MAX_FILE_SIZE: u64 = 25 << 20;

/// `POST /v1/owners/{owner}/sites/{site}/pages/missing`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PagesMissingRequest {
    /// BLAKE3 hashes, lowercase hex.
    pub hashes: Vec<String>,
}

/// The hashes the API needs uploaded, in the order asked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PagesMissing {
    pub missing: Vec<String>,
}

/// One file of a version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PagesFile {
    /// Absolute URL path, e.g. `/index.html` (no `..`, no query).
    pub path: String,
    /// BLAKE3 of the bytes, lowercase hex.
    pub hash: String,
    /// `Content-Type` to serve it with; the API's guess from the extension
    /// when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
}

/// What the edge answers for a path no file matches.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NotFoundHandling {
    /// The nearest `404.html` up the path, with status 404; a plain 404
    /// without one.
    #[default]
    #[serde(rename = "404-page")]
    Page404,
    /// `/index.html` with status 200 (client-side routing).
    SinglePageApplication,
    /// A plain 404.
    None,
}

impl NotFoundHandling {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Page404 => "404-page",
            Self::SinglePageApplication => "single-page-application",
            Self::None => "none",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "404-page" => Some(Self::Page404),
            "single-page-application" => Some(Self::SinglePageApplication),
            "none" => Some(Self::None),
            _ => None,
        }
    }
}

/// How the edge treats HTML paths (`.html` files): which URL is canonical
/// and which forms redirect there (308). Same names and meaning as
/// Cloudflare's `assets.html_handling`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HtmlHandling {
    /// `x.html` at `/x`, `x/index.html` at `/x/`.
    #[default]
    AutoTrailingSlash,
    /// Both at `/x/`.
    ForceTrailingSlash,
    /// Both at `/x`.
    DropTrailingSlash,
    /// Exact paths only (`/x.html`, `/x/index.html`), no redirects.
    None,
}

impl HtmlHandling {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AutoTrailingSlash => "auto-trailing-slash",
            Self::ForceTrailingSlash => "force-trailing-slash",
            Self::DropTrailingSlash => "drop-trailing-slash",
            Self::None => "none",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "auto-trailing-slash" => Some(Self::AutoTrailingSlash),
            "force-trailing-slash" => Some(Self::ForceTrailingSlash),
            "drop-trailing-slash" => Some(Self::DropTrailingSlash),
            "none" => Some(Self::None),
            _ => None,
        }
    }

    fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// `POST /v1/owners/{owner}/sites/{site}/pages/versions`: commit a version.
/// Every hash must have been uploaded by this owner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PagesCommit {
    pub files: Vec<PagesFile>,
    #[serde(default)]
    pub not_found_handling: NotFoundHandling,
    #[serde(default, skip_serializing_if = "HtmlHandling::is_default")]
    pub html_handling: HtmlHandling,
    /// Answer a `.html` page with its `.md` sibling when `Accept` prefers
    /// Markdown (`assets.markdown_negotiation`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub markdown_negotiation: bool,
    /// Make it the site's served version at once.
    #[serde(default)]
    pub activate: bool,
}

/// A committed version (without its files).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PagesVersion {
    pub id: Uuid,
    pub site_id: Uuid,
    pub created_at: i64,
    /// `local` or `token:<id>`.
    pub created_by: String,
    pub files: u64,
    pub bytes: u64,
    pub not_found_handling: NotFoundHandling,
    /// Absent = the default.
    #[serde(default)]
    pub html_handling: HtmlHandling,
    /// Absent = off.
    #[serde(default)]
    pub markdown_negotiation: bool,
    /// The site's served version.
    pub active: bool,
    /// From a commit only: it matched the active version (same files,
    /// content types and handling), so that one was kept and no version
    /// made.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unchanged: bool,
}

/// A version as edges fetch it: every file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PagesManifest {
    pub version: Uuid,
    pub site_id: Uuid,
    pub not_found_handling: NotFoundHandling,
    #[serde(default)]
    pub html_handling: HtmlHandling,
    /// Absent = off.
    #[serde(default)]
    pub markdown_negotiation: bool,
    pub files: Vec<PagesManifestFile>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PagesManifestFile {
    pub path: String,
    pub hash: String,
    pub size: u64,
    pub content_type: String,
}

/// Request header with which a caller trusted for every owner (the socket,
/// or an `owner:any` token of a client acting for its users) names the
/// principal it acts for, e.g. `app:user:0123456789abcdef`. A commit
/// records it as the version's `created_by` instead of the caller's own
/// token. A token bound to one owner may not send it (403). See
/// [`check_on_behalf_of`].
pub const ON_BEHALF_OF: &str = "x-mycel-on-behalf-of";

/// Longest [`ON_BEHALF_OF`] value.
pub const MAX_ON_BEHALF_OF: usize = 128;

/// An [`ON_BEHALF_OF`] value as the API takes it: 1 to 128 visible ASCII
/// characters (`!` to `~`, so no spaces or control characters).
pub fn check_on_behalf_of(value: &str) -> Result<(), String> {
    if !value.is_empty()
        && value.len() <= MAX_ON_BEHALF_OF
        && value.bytes().all(|b| b.is_ascii_graphic())
    {
        Ok(())
    } else {
        Err(format!(
            "bad {ON_BEHALF_OF} value: 1 to {MAX_ON_BEHALF_OF} visible ASCII characters, no spaces"
        ))
    }
}

/// A BLAKE3 hash as the API takes it: 64 lowercase hex digits.
pub fn check_hash(hash: &str) -> Result<(), String> {
    if hash.len() == 64 && hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        Ok(())
    } else {
        Err(format!(
            "bad hash {hash:?}: 64 lowercase hex digits (BLAKE3)"
        ))
    }
}

/// A file path as versions take it: starts with `/`, at most 1024 bytes,
/// no empty, `.` or `..` segment, no `?`, `#`, `\`, control characters or
/// trailing `/`.
pub fn check_path(path: &str) -> Result<(), String> {
    let bad = |why: &str| Err(format!("bad path {path:?}: {why}"));
    let Some(rest) = path.strip_prefix('/') else {
        return bad("must start with /");
    };
    if path.len() > 1024 {
        return bad("longer than 1024 bytes");
    }
    if rest.is_empty() || rest.ends_with('/') {
        return bad("names a directory, not a file");
    }
    if path
        .chars()
        .any(|c| c.is_control() || matches!(c, '?' | '#' | '\\'))
    {
        return bad("no ?, #, \\ or control characters");
    }
    if rest
        .split('/')
        .any(|segment| matches!(segment, "" | "." | ".."))
    {
        return bad("empty, . or .. segment");
    }
    Ok(())
}

/// The `Content-Type` of a file of unknown type.
const OCTET_STREAM: &str = "application/octet-stream";

/// The `Content-Type` for a file name by its extension;
/// `application/octet-stream` when unknown.
pub fn content_type_for(path: &str) -> &'static str {
    let name = path.rsplit('/').next().unwrap_or(path);
    let ext = match name.rsplit_once('.') {
        Some((_, ext)) => ext.to_ascii_lowercase(),
        None => return OCTET_STREAM,
    };
    match ext.as_str() {
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" | "cjs" => "text/javascript; charset=utf-8",
        "json" | "map" => "application/json",
        "webmanifest" => "application/manifest+json",
        "txt" => "text/plain; charset=utf-8",
        "md" => "text/markdown; charset=utf-8",
        "csv" => "text/csv; charset=utf-8",
        "xml" => "application/xml",
        "rss" => "application/rss+xml",
        "atom" => "application/atom+xml",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "avif" => "image/avif",
        "ico" => "image/x-icon",
        "bmp" => "image/bmp",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "ttf" => "font/ttf",
        "otf" => "font/otf",
        "wasm" => "application/wasm",
        "pdf" => "application/pdf",
        "zip" => "application/zip",
        "gz" => "application/gzip",
        "mp4" => "video/mp4",
        "webm" => "video/webm",
        "mp3" => "audio/mpeg",
        "ogg" => "audio/ogg",
        "wav" => "audio/wav",
        _ => OCTET_STREAM,
    }
}

/// The `Content-Type` for a file: by its extension ([`content_type_for`]),
/// else, for a name without a known extension, by its first bytes. Build
/// tools write such files: Next's static export has `opengraph-image`
/// (PNG), which link previews only show when it is served as an image.
pub fn content_type_of(path: &str, data: &[u8]) -> &'static str {
    match content_type_for(path) {
        OCTET_STREAM => sniff(data).unwrap_or(OCTET_STREAM),
        known => known,
    }
}

/// A binary format by its signature. Text formats (HTML, SVG) are not
/// guessed: a file only becomes a page by its name.
fn sniff(data: &[u8]) -> Option<&'static str> {
    const SIGNATURES: [(&[u8], &str); 10] = [
        (b"\x89PNG\r\n\x1a\n", "image/png"),
        (b"\xff\xd8\xff", "image/jpeg"),
        (b"GIF87a", "image/gif"),
        (b"GIF89a", "image/gif"),
        (b"\x00\x00\x01\x00", "image/x-icon"),
        (b"%PDF-", "application/pdf"),
        (b"wOF2", "font/woff2"),
        (b"wOFF", "font/woff"),
        (b"\x00asm", "application/wasm"),
        (b"\x1a\x45\xdf\xa3", "video/webm"),
    ];
    if let Some((_, kind)) = SIGNATURES.iter().find(|(sig, _)| data.starts_with(sig)) {
        return Some(kind);
    }
    match (data.get(..4), data.get(4..8), data.get(8..12)) {
        (Some(b"RIFF"), _, Some(b"WEBP")) => Some("image/webp"),
        (_, Some(b"ftyp"), Some(b"avif" | b"avis")) => Some("image/avif"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths() {
        for ok in [
            "/index.html",
            "/a/b.css",
            "/_next/static/x-1.js",
            "/404.html",
        ] {
            assert!(check_path(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "index.html",
            "/",
            "/a/",
            "//a",
            "/a/../b",
            "/./a",
            "/a?b",
            "/a#b",
            "/a\\b",
            "/a\nb",
        ] {
            assert!(check_path(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn hashes() {
        assert!(check_hash(&"ab".repeat(32)).is_ok());
        assert!(check_hash(&"AB".repeat(32)).is_err());
        assert!(check_hash("ab").is_err());
    }

    #[test]
    fn not_found_on_the_wire() {
        for handling in [
            NotFoundHandling::Page404,
            NotFoundHandling::SinglePageApplication,
            NotFoundHandling::None,
        ] {
            let json = serde_json::to_string(&handling).unwrap();
            assert_eq!(json, format!("\"{}\"", handling.as_str()));
            assert_eq!(NotFoundHandling::parse(handling.as_str()), Some(handling));
        }
    }

    #[test]
    fn html_handling_on_the_wire() {
        for handling in [
            HtmlHandling::AutoTrailingSlash,
            HtmlHandling::ForceTrailingSlash,
            HtmlHandling::DropTrailingSlash,
            HtmlHandling::None,
        ] {
            let json = serde_json::to_string(&handling).unwrap();
            assert_eq!(json, format!("\"{}\"", handling.as_str()));
            assert_eq!(HtmlHandling::parse(handling.as_str()), Some(handling));
        }
        assert_eq!(HtmlHandling::parse("auto"), None);

        // Left out of a default commit, sent otherwise; absent = default.
        let mut commit = PagesCommit {
            files: Vec::new(),
            not_found_handling: NotFoundHandling::Page404,
            html_handling: HtmlHandling::AutoTrailingSlash,
            markdown_negotiation: false,
            activate: true,
        };
        let json = serde_json::to_value(&commit).unwrap();
        assert!(json.get("html_handling").is_none(), "{json}");
        assert_eq!(serde_json::from_value::<PagesCommit>(json).unwrap(), commit);
        commit.html_handling = HtmlHandling::DropTrailingSlash;
        let json = serde_json::to_value(&commit).unwrap();
        assert_eq!(json["html_handling"], "drop-trailing-slash");
        assert_eq!(serde_json::from_value::<PagesCommit>(json).unwrap(), commit);

        // Off is left out too; on is sent.
        assert!(
            serde_json::to_value(&commit)
                .unwrap()
                .get("markdown_negotiation")
                .is_none()
        );
        commit.markdown_negotiation = true;
        let json = serde_json::to_value(&commit).unwrap();
        assert_eq!(json["markdown_negotiation"], true);
        assert_eq!(serde_json::from_value::<PagesCommit>(json).unwrap(), commit);

        // A manifest without `html_handling`.
        let manifest: PagesManifest = serde_json::from_value(serde_json::json!({
            "version": Uuid::nil(), "site_id": Uuid::nil(),
            "not_found_handling": "404-page", "files": []
        }))
        .unwrap();
        assert_eq!(manifest.html_handling, HtmlHandling::AutoTrailingSlash);
        assert!(!manifest.markdown_negotiation);
    }

    #[test]
    fn content_types() {
        assert_eq!(
            content_type_for("/a/index.HTML"),
            "text/html; charset=utf-8"
        );
        assert_eq!(content_type_for("/x.woff2"), "font/woff2");
        assert_eq!(content_type_for("/README"), "application/octet-stream");
    }

    #[test]
    fn content_types_by_signature() {
        let png = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR";
        assert_eq!(content_type_of("/opengraph-image", png), "image/png");
        assert_eq!(
            content_type_of("/a/icon", b"\xff\xd8\xff\xe0"),
            "image/jpeg"
        );
        assert_eq!(
            content_type_of("/x.bin", b"RIFF\0\0\0\0WEBPVP8 "),
            "image/webp"
        );
        assert_eq!(
            content_type_of("/pic", b"\0\0\0\x1cftypavif\0\0"),
            "image/avif"
        );
        // A known extension wins over the bytes.
        assert_eq!(content_type_of("/a.txt", png), "text/plain; charset=utf-8");
        // Text is never guessed, short or unknown bytes stay octet-stream.
        assert_eq!(content_type_of("/page", b"<!DOCTYPE html>"), OCTET_STREAM);
        assert_eq!(content_type_of("/README", b"hello"), OCTET_STREAM);
        assert_eq!(content_type_of("/empty", b""), OCTET_STREAM);
        assert_eq!(content_type_of("/short", b"RIFF"), OCTET_STREAM);
    }
}
