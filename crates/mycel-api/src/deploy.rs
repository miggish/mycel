//! Deploying a project's static files to a site's Pages, for `mycel deploy`
//! and other deploy clients.
//!
//! The project names its site and output directory in `mycel.json` or
//! `mycel.jsonc` (JSON with comments and trailing commas):
//!
//! ```jsonc
//! {
//!   "site": "web",
//!   "assets": {
//!     "directory": "./out",
//!     "not_found_handling": "404-page",
//!     "html_handling": "auto-trailing-slash",
//!     "markdown_negotiation": false
//!   },
//!   // optional
//!   "routes": [{ "path": "/api/*", "target": "origin" }]
//! }
//! ```
//!
//! A managed site may also set `redirects` and `rewrites` (see
//! [`crate::types::redirects`]) and give `tests` for them, which the deploy
//! client runs before anything is sent (never stored):
//!
//! ```jsonc
//! {
//!   "site": "web",
//!   "hostnames": ["example.com"],
//!   "redirects": [
//!     // each needs "permanent" (308 / 307) or "status"
//!     { "source": "/old/*", "destination": "/new/:splat", "permanent": true },
//!     { "source": "^/blog/\\d{4}/(?<slug>[^/]+)$", "destination": "/p/${slug}", "status": 301 }
//!   ],
//!   "rewrites": [{ "source": "/docs/*", "destination": "/handbook/:splat" }],
//!   "tests": [
//!     { "path": "/old/a?x=1", "redirect": "/new/a?x=1" },
//!     { "path": "/docs/intro", "rewrite": "/handbook/intro" },
//!     { "path": "/about" }
//!   ]
//! }
//! ```
//!
//! With `hostnames` the file describes the whole site (a managed site):
//! every other key of [`SiteSpec`](crate::types::SiteSpec) but `name` may
//! be given at the top level too (`origin`, `cache_rules`, `hsts`,
//! `fallback_origins`, `rules`, ...); absent ones are reset to their
//! defaults (no fallback origins, no access rules). A deploy applies them
//! with the routes first ([`Project::site_project`],
//! `PUT .../sites/{site}/project`), then uploads. Without `hostnames` the
//! site's settings stay as they are, and the other site keys are refused.
//!
//! The deploy hashes every file (BLAKE3), asks the API which bodies it
//! lacks, uploads those, then commits and activates the version. Edges
//! switch once they have all of it. [`deploy`] runs this over a
//! [`PagesBackend`], so a client brings its own transport.

use std::{
    fmt,
    future::Future,
    path::{Path, PathBuf},
};

use bytes::Bytes;
use futures_util::{StreamExt, TryStreamExt};
use serde::Deserialize;

use crate::{
    redirects::{self, PathRules},
    types::{
        AccessRule, HeaderRule, Hsts, HtmlHandling, NotFoundHandling, Origin, OriginTls,
        PagesCommit, PagesFile, PagesVersion, Redirect, Rewrite, Route, Rule, RuleTest,
        SiteProject, check_access_rules, check_fallback_origins,
        pages::{MAX_FILE_SIZE, check_path, content_type_of},
        routes,
    },
};

/// Project config file names; a project has exactly one of them, and a new
/// project gets the first.
pub const CONFIG_FILES: [&str; 2] = ["mycel.jsonc", "mycel.json"];
/// Top-level keys that are accepted and have no meaning; they are listed in
/// [`Project::ignored`] so that a client can tell the user to remove them.
pub const IGNORED_KEYS: [&str; 1] = ["zone"];
/// Uploads in flight at once.
const PARALLEL: usize = 8;

/// `mycel.json(c)`. Unknown keys are refused, so a key from a newer Mycel
/// is not silently ignored.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Project {
    /// For editors.
    #[serde(rename = "$schema", default)]
    pub schema: Option<String>,
    /// The site to deploy to (name or ID).
    pub site: Option<String>,
    /// Absent: nothing to upload (a site served by its origin only), a
    /// deploy applies the site keys and routes only.
    #[serde(default)]
    pub assets: Option<Assets>,
    /// Present (also `[]`): a deploy replaces the site's routes with these.
    /// Absent: the site's routes stay as they are. Unknown keys inside a
    /// route are refused, like everywhere in this file.
    #[serde(default, deserialize_with = "crate::types::routes::deserialize_specs")]
    pub routes: Option<Vec<Route>>,
    // The site keys (see the module docs): `hostnames` present = the file
    // describes the whole site. Kept as options so that a key given
    // without `hostnames` is noticed and refused.
    #[serde(default)]
    pub hostnames: Option<Vec<String>>,
    #[serde(default)]
    pub origin: Option<Origin>,
    #[serde(default)]
    pub origin_tls: Option<OriginTls>,
    #[serde(default)]
    pub owner_hints: Option<bool>,
    #[serde(default)]
    pub cache: Option<bool>,
    /// Unknown keys inside a rule are refused (see [`strict_cache_rules`]).
    #[serde(default, deserialize_with = "strict_cache_rules")]
    pub cache_rules: Option<Vec<Rule>>,
    #[serde(default)]
    pub https_redirect: Option<bool>,
    #[serde(default)]
    pub canonical_hostname: Option<String>,
    /// Unknown keys inside a rule are refused (see [`strict_header_rules`]).
    #[serde(default, deserialize_with = "strict_header_rules")]
    pub header_rules: Option<Vec<HeaderRule>>,
    /// Up to four, tried in order after `origin` (see
    /// [`check_fallback_origins`]).
    #[serde(default)]
    pub fallback_origins: Option<Vec<Origin>>,
    /// Access rules; unknown keys inside a rule or its rate are refused.
    #[serde(
        default,
        deserialize_with = "crate::types::rules::deserialize_optional_access_rules"
    )]
    pub rules: Option<Vec<AccessRule>>,
    #[serde(default)]
    pub http3: Option<bool>,
    #[serde(default)]
    pub hsts: Option<Hsts>,
    /// Strict, and each redirect needs `permanent` or `status` (see
    /// [`strict_redirects`]).
    #[serde(default, deserialize_with = "strict_redirects")]
    pub redirects: Option<Vec<Redirect>>,
    /// Unknown keys inside a rewrite are refused (see [`strict_rewrites`]).
    #[serde(default, deserialize_with = "strict_rewrites")]
    pub rewrites: Option<Vec<Rewrite>>,
    /// Checked against `redirects` and `rewrites` when the file is loaded
    /// ([`Project::check_rules`]); never sent to the API.
    #[serde(default)]
    pub tests: Option<Vec<RuleTest>>,
    /// The keys of [`IGNORED_KEYS`] the file has (accepted, then ignored).
    #[serde(skip)]
    pub ignored: Vec<String>,
}

/// A cache rule as the file writes it: [`Rule`] itself takes unknown keys
/// (rules travel to edges inside the sync), the file does not.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CacheRuleSpec {
    path: String,
    action: crate::types::Action,
}

/// A header rule as the file writes it (strict, see [`CacheRuleSpec`]).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HeaderRuleSpec {
    path: String,
    #[serde(default)]
    set: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    remove: Vec<String>,
}

/// A redirect as the file writes it (strict, see [`CacheRuleSpec`]).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RedirectSpec {
    source: String,
    destination: String,
    #[serde(default)]
    permanent: Option<bool>,
    #[serde(default)]
    status: Option<u16>,
}

/// A rewrite as the file writes it (strict, see [`CacheRuleSpec`]).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RewriteSpec {
    source: String,
    destination: String,
}

/// `cache_rules` of the file, unknown keys inside a rule refused.
fn strict_cache_rules<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Vec<Rule>>, D::Error> {
    let specs = Option::<Vec<CacheRuleSpec>>::deserialize(deserializer)?;
    Ok(specs.map(|list| {
        list.into_iter()
            .map(|spec| Rule {
                path: spec.path,
                action: spec.action,
            })
            .collect()
    }))
}

/// `header_rules` of the file, unknown keys inside a rule refused.
fn strict_header_rules<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Vec<HeaderRule>>, D::Error> {
    let specs = Option::<Vec<HeaderRuleSpec>>::deserialize(deserializer)?;
    Ok(specs.map(|list| {
        list.into_iter()
            .map(|spec| HeaderRule {
                path: spec.path,
                set: spec.set,
                remove: spec.remove,
            })
            .collect()
    }))
}

/// `redirects` of the file: unknown keys inside a redirect refused, and
/// each needs `permanent` or `status` (as in Next.js: whether a redirect is
/// permanent is not left to a default).
fn strict_redirects<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Vec<Redirect>>, D::Error> {
    let Some(specs) = Option::<Vec<RedirectSpec>>::deserialize(deserializer)? else {
        return Ok(None);
    };
    specs
        .into_iter()
        .map(|spec| {
            if spec.permanent.is_none() && spec.status.is_none() {
                return Err(serde::de::Error::custom(format!(
                    "redirect {:?}: needs \"permanent\" (true = 308, false = 307) or \"status\"",
                    spec.source
                )));
            }
            Ok(Redirect {
                source: spec.source,
                destination: spec.destination,
                permanent: spec.permanent.unwrap_or(false),
                status: spec.status,
            })
        })
        .collect::<Result<Vec<_>, _>>()
        .map(Some)
}

/// `rewrites` of the file, unknown keys inside a rewrite refused.
fn strict_rewrites<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Vec<Rewrite>>, D::Error> {
    let specs = Option::<Vec<RewriteSpec>>::deserialize(deserializer)?;
    Ok(specs.map(|list| {
        list.into_iter()
            .map(|spec| Rewrite {
                source: spec.source,
                destination: spec.destination,
            })
            .collect()
    }))
}

impl Project {
    /// The site keys given, by name (`hostnames` not counted).
    pub fn site_keys(&self) -> Vec<&'static str> {
        [
            ("origin", self.origin.is_some()),
            ("origin_tls", self.origin_tls.is_some()),
            ("owner_hints", self.owner_hints.is_some()),
            ("cache", self.cache.is_some()),
            ("cache_rules", self.cache_rules.is_some()),
            ("https_redirect", self.https_redirect.is_some()),
            ("canonical_hostname", self.canonical_hostname.is_some()),
            ("header_rules", self.header_rules.is_some()),
            ("fallback_origins", self.fallback_origins.is_some()),
            ("rules", self.rules.is_some()),
            ("http3", self.http3.is_some()),
            ("hsts", self.hsts.is_some()),
            ("redirects", self.redirects.is_some()),
            ("rewrites", self.rewrites.is_some()),
            ("tests", self.tests.is_some()),
        ]
        .into_iter()
        .filter_map(|(key, given)| given.then_some(key))
        .collect()
    }

    /// Whether the file describes the whole site (it has `hostnames`).
    pub fn manages_site(&self) -> bool {
        self.hostnames.is_some()
    }

    /// The site as the file describes it, with the routes, for
    /// `PUT .../sites/{site}/project`: `None` without `hostnames` (the
    /// loaders refuse other site keys then). Absent keys take the defaults
    /// of [`SiteSpec`](crate::types::SiteSpec).
    pub fn site_project(&self) -> Option<SiteProject> {
        let hostnames = self.hostnames.clone()?;
        Some(SiteProject {
            hostnames,
            origin: self.origin.clone(),
            origin_tls: self.origin_tls.clone().unwrap_or_default(),
            owner_hints: self.owner_hints,
            cache: self.cache.unwrap_or(true),
            cache_rules: self.cache_rules.clone().unwrap_or_default(),
            https_redirect: self.https_redirect.unwrap_or(false),
            canonical_hostname: self.canonical_hostname.clone(),
            header_rules: self.header_rules.clone().unwrap_or_default(),
            fallback_origins: self.fallback_origins.clone().unwrap_or_default(),
            rules: self.rules.clone().unwrap_or_default(),
            http3: self.http3.unwrap_or(true),
            hsts: self.hsts.clone(),
            redirects: self.redirects.clone().unwrap_or_default(),
            rewrites: self.rewrites.clone().unwrap_or_default(),
            routes: self.routes.clone(),
        })
    }

    /// For a file with `hostnames`: why its fallback origins
    /// ([`check_fallback_origins`]), access rules ([`check_access_rules`],
    /// methods and countries in any case), redirects or rewrites cannot be
    /// stored ([`redirects::check`] against its hostnames), or which of its
    /// `tests` fail ([`redirects::run_tests`]). Without `hostnames` there
    /// is nothing to check (the loaders refuse these keys then). Whether a
    /// `tunnel:` fallback names one of the owner's tunnels is the API's to
    /// check.
    pub fn check_rules(&self) -> Result<(), String> {
        let Some(hostnames) = &self.hostnames else {
            return Ok(());
        };
        if let Some(fallbacks) = &self.fallback_origins {
            check_fallback_origins(self.origin.as_ref(), fallbacks)
                .map_err(|err| format!("fallback_origins: {err}"))?;
        }
        if let Some(rules) = &self.rules {
            let rules: Vec<AccessRule> = rules.iter().cloned().map(AccessRule::normalize).collect();
            check_access_rules(&rules).map_err(|err| format!("rules: {err}"))?;
        }
        let redirects = self.redirects.as_deref().unwrap_or_default();
        let rewrites = self.rewrites.as_deref().unwrap_or_default();
        redirects::check(redirects, rewrites, hostnames)?;
        if let Some(tests) = &self.tests {
            let rules = PathRules::compile(redirects, rewrites)?;
            redirects::run_tests(&rules, tests)?;
        }
        Ok(())
    }

    /// Refuses site keys without `hostnames` (they would be ignored) and a
    /// file with neither `hostnames` nor `assets` (nothing to deploy).
    fn check_site_keys(&self) -> Result<(), String> {
        if self.hostnames.is_none() && self.assets.is_none() {
            return Err(
                "needs \"assets\" (files to upload) or \"hostnames\" (the site's settings)".into(),
            );
        }
        let keys = self.site_keys();
        if self.hostnames.is_none() && !keys.is_empty() {
            return Err(format!(
                "{} needs \"hostnames\": site keys describe the whole site, add its hostnames (or \
                 remove {})",
                keys.iter()
                    .map(|key| format!("\"{key}\""))
                    .collect::<Vec<_>>()
                    .join(", "),
                if keys.len() == 1 { "it" } else { "them" },
            ));
        }
        Ok(())
    }
}

/// The `assets` key of [`Project`].
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Assets {
    /// The build output, relative to the config file.
    pub directory: PathBuf,
    #[serde(default)]
    pub not_found_handling: NotFoundHandling,
    /// Trailing slashes and `.html` in URLs (default
    /// `auto-trailing-slash`).
    #[serde(default)]
    pub html_handling: HtmlHandling,
    /// Answer a page (`.html`) with its `.md` sibling when `Accept` prefers
    /// Markdown (default false). Pages only.
    #[serde(default)]
    pub markdown_negotiation: bool,
}

/// A file to deploy.
#[derive(Debug, Clone)]
pub struct LocalFile {
    /// URL path, `/index.html`.
    pub path: String,
    pub file: PathBuf,
    pub hash: String,
    pub size: u64,
    /// By the extension, else by the first bytes ([`content_type_of`]).
    pub content_type: &'static str,
}

/// What a deploy did.
#[derive(Debug, Clone)]
pub struct Deployed {
    pub version: PagesVersion,
    pub uploaded: usize,
    pub uploaded_bytes: u64,
}

/// What [`deploy`] needs from an API client: the three Pages calls. The
/// futures are `Send`, so `deploy` can run in a spawned task.
pub trait PagesBackend {
    /// The client's error.
    type Error;

    /// Which of `hashes` the API has no body for.
    fn missing(
        &self,
        hashes: &[String],
    ) -> impl Future<Output = Result<Vec<String>, Self::Error>> + Send;

    /// Uploads one body.
    fn put_blob(
        &self,
        hash: &str,
        data: Bytes,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;

    /// Creates the version.
    fn commit(
        &self,
        commit: PagesCommit,
    ) -> impl Future<Output = Result<PagesVersion, Self::Error>> + Send;
}

/// Why a [`deploy`] failed.
#[derive(Debug)]
pub enum DeployError<E> {
    /// A local file could not be read (the message names it).
    Read(String),
    /// Uploading the file at `path` failed.
    Upload { path: String, source: E },
    /// Another call failed.
    Backend(E),
}

impl<E: fmt::Display> fmt::Display for DeployError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read(message) => f.write_str(message),
            Self::Upload { path, source } => write!(f, "{path}: {source}"),
            Self::Backend(err) => err.fmt(f),
        }
    }
}

impl<E: std::error::Error + 'static> std::error::Error for DeployError<E> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Read(_) => None,
            Self::Upload { source, .. } => Some(source),
            Self::Backend(err) => Some(err),
        }
    }
}

/// Reads the project config in `dir`: `mycel.jsonc` or `mycel.json`. Checks
/// the routes, the redirects and rewrites, and runs the `tests`
/// ([`Project::check_rules`]). The keys of [`IGNORED_KEYS`] are accepted and
/// listed in [`Project::ignored`].
pub fn load_project(dir: &Path) -> Result<(PathBuf, Project), String> {
    let (path, project) = read_project(dir)?;
    if let Some(list) = &project.routes {
        routes::check(list).map_err(|err| format!("{}: routes: {err}", path.display()))?;
    }
    project
        .check_rules()
        .map_err(|err| format!("{}: {err}", path.display()))?;
    Ok((path, project))
}

/// Parses the file text. The keys of [`IGNORED_KEYS`] are taken out before
/// [`Project`] (which refuses unknown keys) reads it. Without them the text
/// is parsed as it is, so that errors keep their line and column.
fn parse_project(text: &str) -> Result<Project, serde_json::Error> {
    let json = strip_jsonc(text);
    let mut value: serde_json::Value = serde_json::from_str(&json)?;
    let mut ignored = Vec::new();
    if let Some(object) = value.as_object_mut() {
        for key in IGNORED_KEYS {
            if object.remove(key).is_some() {
                ignored.push(key.to_owned());
            }
        }
    }
    let mut project: Project = if ignored.is_empty() {
        serde_json::from_str(&json)?
    } else {
        serde_json::from_value(value)?
    };
    project.ignored = ignored;
    Ok(project)
}

fn read_project(dir: &Path) -> Result<(PathBuf, Project), String> {
    let found: Vec<PathBuf> = CONFIG_FILES
        .iter()
        .map(|name| dir.join(name))
        .filter(|path| path.is_file())
        .collect();
    let path = match found.as_slice() {
        [one] => one.clone(),
        [] => {
            return Err(format!("no mycel.json or mycel.jsonc in {}", dir.display()));
        }
        _ => {
            return Err(format!(
                "both mycel.json and mycel.jsonc in {}: keep one",
                dir.display()
            ));
        }
    };
    let text =
        std::fs::read_to_string(&path).map_err(|err| format!("{}: {err}", path.display()))?;
    let project = parse_project(&text).map_err(|err| format!("{}: {err}", path.display()))?;
    project
        .check_site_keys()
        .map_err(|err| format!("{}: {err}", path.display()))?;
    Ok((path, project))
}

/// JSONC as JSON: `//` and `/* */` comments and trailing commas removed
/// (outside strings). Line breaks stay, so error positions still match.
pub fn strip_jsonc(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    let mut in_string = false;
    while i < chars.len() {
        let c = chars[i];
        if in_string {
            out.push(c);
            if c == '\\' && i + 1 < chars.len() {
                out.push(chars[i + 1]);
                i += 2;
                continue;
            }
            if c == '"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        match (c, chars.get(i + 1)) {
            ('"', _) => {
                in_string = true;
                out.push(c);
                i += 1;
            }
            ('/', Some('/')) => {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
            }
            ('/', Some('*')) => {
                i += 2;
                while i < chars.len() && !(chars[i] == '*' && chars.get(i + 1) == Some(&'/')) {
                    if chars[i] == '\n' {
                        out.push('\n');
                    }
                    i += 1;
                }
                i += 2;
            }
            (',', _) => {
                // Trailing: only whitespace or comments before `]` or `}`.
                if !matches!(next_significant(&chars, i + 1), Some(']' | '}')) {
                    out.push(',');
                }
                i += 1;
            }
            _ => {
                out.push(c);
                i += 1;
            }
        }
    }
    out
}

/// The first character from `i` on that is not whitespace or a comment.
fn next_significant(chars: &[char], mut i: usize) -> Option<char> {
    loop {
        match (chars.get(i)?, chars.get(i + 1)) {
            (c, _) if c.is_whitespace() => i += 1,
            ('/', Some('/')) => {
                while chars.get(i).is_some_and(|c| *c != '\n') {
                    i += 1;
                }
            }
            ('/', Some('*')) => {
                i += 2;
                while i < chars.len() && !(chars[i] == '*' && chars.get(i + 1) == Some(&'/')) {
                    i += 1;
                }
                i += 2;
            }
            (c, _) => return Some(*c),
        }
    }
}

/// Every file under `root`, hashed. Names starting with `.` are left out
/// (`.git`, `.DS_Store`), except `.well-known`.
pub fn collect_files(root: &Path) -> Result<Vec<LocalFile>, String> {
    list_files(root)?
        .into_iter()
        .map(|(url, path)| {
            let data = std::fs::read(&path).map_err(|err| format!("{}: {err}", path.display()))?;
            Ok(LocalFile {
                content_type: content_type_of(&url, &data),
                path: url,
                file: path,
                hash: blake3::hash(&data).to_hex().to_string(),
                size: data.len() as u64,
            })
        })
        .collect()
}

/// The files a deploy of `root` uploads, by URL path (`/x.html`), sorted,
/// not read: names and sizes checked as for [`collect_files`].
pub fn list_files(root: &Path) -> Result<Vec<(String, PathBuf)>, String> {
    let mut files = Vec::new();
    let mut dirs = vec![(root.to_owned(), String::new())];
    while let Some((dir, prefix)) = dirs.pop() {
        let entries = std::fs::read_dir(&dir).map_err(|err| format!("{}: {err}", dir.display()))?;
        for entry in entries {
            let entry = entry.map_err(|err| format!("{}: {err}", dir.display()))?;
            let name = entry.file_name();
            let name = name
                .to_str()
                .ok_or_else(|| format!("{}: name is not UTF-8", entry.path().display()))?;
            if name.starts_with('.') && name != ".well-known" {
                continue;
            }
            let path = entry.path();
            let meta =
                std::fs::metadata(&path).map_err(|err| format!("{}: {err}", path.display()))?;
            let url = format!("{prefix}/{name}");
            if meta.is_dir() {
                dirs.push((path, url));
            } else if meta.is_file() {
                check_path(&url)?;
                if meta.len() > MAX_FILE_SIZE {
                    return Err(format!(
                        "{url} ({}): {:.1} MiB, over the {} MiB limit per file",
                        path.display(),
                        meta.len() as f64 / (1 << 20) as f64,
                        MAX_FILE_SIZE >> 20,
                    ));
                }
                files.push((url, path));
            }
        }
    }
    files.sort();
    Ok(files)
}

/// Uploads what the API lacks (8 at a time), then commits and activates the
/// version, served as `assets` says (its directory is not read here).
pub async fn deploy<B: PagesBackend>(
    backend: &B,
    files: &[LocalFile],
    assets: &Assets,
) -> Result<Deployed, DeployError<B::Error>> {
    let hashes: Vec<String> = files.iter().map(|f| f.hash.clone()).collect();
    let missing = backend
        .missing(&hashes)
        .await
        .map_err(DeployError::Backend)?;
    let uploads: Vec<&LocalFile> = missing
        .iter()
        .filter_map(|hash| files.iter().find(|f| &f.hash == hash))
        .collect();
    let uploaded = uploads.len();
    let uploaded_bytes = uploads.iter().map(|f| f.size).sum();
    futures_util::stream::iter(uploads)
        .map(|file: &LocalFile| async move {
            let data = std::fs::read(&file.file)
                .map_err(|err| DeployError::Read(format!("{}: {err}", file.file.display())))?;
            backend
                .put_blob(&file.hash, Bytes::from(data))
                .await
                .map_err(|source| DeployError::Upload {
                    path: file.path.clone(),
                    source,
                })
        })
        .buffer_unordered(PARALLEL)
        .try_collect::<Vec<()>>()
        .await?;
    let commit = PagesCommit {
        files: files
            .iter()
            .map(|f| PagesFile {
                path: f.path.clone(),
                hash: f.hash.clone(),
                content_type: Some(f.content_type.to_owned()),
            })
            .collect(),
        not_found_handling: assets.not_found_handling,
        html_handling: assets.html_handling,
        markdown_negotiation: assets.markdown_negotiation,
        activate: true,
    };
    let version = backend.commit(commit).await.map_err(DeployError::Backend)?;
    Ok(Deployed {
        version,
        uploaded,
        uploaded_bytes,
    })
}

/// The build output of a project: `dir` if given, else `assets.directory`
/// relative to the config file. Must be a directory.
pub fn output_dir(
    config_path: &Path,
    project: &Project,
    dir: Option<&Path>,
) -> Result<PathBuf, String> {
    let out = match (dir, &project.assets) {
        (Some(dir), _) => dir.to_owned(),
        (None, Some(assets)) => config_path
            .parent()
            .unwrap_or(Path::new("."))
            .join(&assets.directory),
        (None, None) => {
            return Err(format!(
                "{}: no \"assets\" (nothing to upload)",
                config_path.display()
            ));
        }
    };
    if !out.is_dir() {
        return Err(format!("{}: not a directory (build first?)", out.display()));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    #[test]
    fn jsonc() {
        let text = r#"{
  // the site
  "site": "web", /* inline */
  "assets": {
    "directory": "./out", // trailing
    "not_found_handling": "single-page-application",
  },
  "$schema": "https://x/y.json//not a comment",
}"#;
        let project: Project = serde_json::from_str(&strip_jsonc(text)).unwrap();
        assert_eq!(project.site.as_deref(), Some("web"));
        assert_eq!(
            project.assets.as_ref().unwrap().directory,
            PathBuf::from("./out")
        );
        assert_eq!(
            project.assets.as_ref().unwrap().not_found_handling,
            NotFoundHandling::SinglePageApplication
        );
        assert_eq!(
            project.assets.as_ref().unwrap().html_handling,
            HtmlHandling::AutoTrailingSlash
        );
        assert_eq!(
            project.schema.as_deref(),
            Some("https://x/y.json//not a comment")
        );
        assert_eq!(
            strip_jsonc(r#"["a,", "b\"//", 1,]"#),
            r#"["a,", "b\"//", 1]"#
        );
        let project: Project = serde_json::from_str(
            r#"{"assets":{"directory":"x"},"routes":[{"path":"/api/*","target":"origin"}]}"#,
        )
        .unwrap();
        assert_eq!(project.routes.unwrap().len(), 1);
        let project: Project = serde_json::from_str(r#"{"assets":{"directory":"x"}}"#).unwrap();
        assert_eq!(project.routes, None);
        let err = serde_json::from_str::<Project>(
            r#"{"assets":{"directory":"x"},"routes":[{"path":"/api/*","target":"origin","cache":false}]}"#,
        )
        .unwrap_err();
        assert!(err.to_string().contains("unknown field `cache`"), "{err}");
        let project: Project = serde_json::from_str(
            r#"{"assets":{"directory":"x","html_handling":"force-trailing-slash"}}"#,
        )
        .unwrap();
        assert_eq!(
            project.assets.as_ref().unwrap().html_handling,
            HtmlHandling::ForceTrailingSlash
        );
        let project: Project =
            serde_json::from_str(r#"{"assets":{"directory":"x","markdown_negotiation":true}}"#)
                .unwrap();
        assert!(project.assets.as_ref().unwrap().markdown_negotiation);
        let project: Project = serde_json::from_str(r#"{"assets":{"directory":"x"}}"#).unwrap();
        assert!(!project.assets.unwrap().markdown_negotiation);
        let err = serde_json::from_str::<Project>(
            r#"{"assets":{"directory":"x","html_handling":"auto"}}"#,
        )
        .unwrap_err();
        assert!(err.to_string().contains("auto-trailing-slash"), "{err}");
    }

    fn temp_dir() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("mycel-deploy-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn load_project_reads_routes() {
        let dir = temp_dir();
        let config = dir.join("mycel.jsonc");
        let routes = r#"{"site":"web","assets":{"directory":"out"},"routes":[{"path":"/api/*","target":"origin"}]}"#;
        std::fs::write(&config, routes).unwrap();
        let (_, project) = load_project(&dir).unwrap();
        assert_eq!(project.routes.unwrap()[0].path, "/api/*");

        // `[]` means "clear the routes".
        std::fs::write(&config, r#"{"assets":{"directory":"out"},"routes":[]}"#).unwrap();
        let (_, project) = load_project(&dir).unwrap();
        assert_eq!(project.routes, Some(Vec::new()));

        // Without routes the key stays absent.
        std::fs::write(&config, r#"{"assets":{"directory":"out"}}"#).unwrap();
        assert_eq!(load_project(&dir).unwrap().1.routes, None);

        // Bad routes name the file.
        std::fs::write(
            &config,
            r#"{"assets":{"directory":"out"},"routes":[{"path":"api","target":"origin"}]}"#,
        )
        .unwrap();
        let err = load_project(&dir).unwrap_err();
        assert!(err.contains("mycel.jsonc"), "{err}");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_file_over_the_limit_is_refused_before_reading() {
        let dir = temp_dir();
        std::fs::write(dir.join("index.html"), "x").unwrap();
        let big = std::fs::File::create(dir.join("big.bin")).unwrap();
        big.set_len(MAX_FILE_SIZE + 1).unwrap();
        let err = collect_files(&dir).unwrap_err();
        assert!(err.starts_with("/big.bin ("), "{err}");
        assert!(err.contains("big.bin"), "{err}");
        assert!(err.contains("25.0 MiB, over the 25 MiB limit"), "{err}");
        // Exactly the limit is fine (a sparse file, read once).
        big.set_len(MAX_FILE_SIZE).unwrap();
        let files = collect_files(&dir).unwrap();
        assert_eq!(
            files.iter().find(|f| f.path == "/big.bin").unwrap().size,
            MAX_FILE_SIZE
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn zone_is_accepted_and_listed_in_ignored() {
        let project =
            parse_project(r#"{"site":"web","zone":"example.com","assets":{"directory":"out"}}"#)
                .unwrap();
        assert_eq!(project.ignored, ["zone"]);
        assert_eq!(project.site.as_deref(), Some("web"));
        let project = parse_project(r#"{"assets":{"directory":"out"}}"#).unwrap();
        assert!(project.ignored.is_empty());
        // Other unknown keys stay refused, with or without an ignored one.
        for text in [
            r#"{"zone":"example.com","assets":{"directory":"out"},"zones":[]}"#,
            r#"{"assets":{"directory":"out"},"zones":[]}"#,
        ] {
            let err = parse_project(text).unwrap_err();
            assert!(err.to_string().contains("unknown field `zones`"), "{err}");
        }
        // Inside a comment or a string it is not a key.
        let project = parse_project(
            "{\"site\":\"web\", // \"zone\": 1\n \"assets\":{\"directory\":\"zone\"}}",
        )
        .unwrap();
        assert!(project.ignored.is_empty());
    }

    #[test]
    fn the_loader_lists_ignored_keys() {
        let dir = temp_dir();
        std::fs::write(
            dir.join("mycel.json"),
            r#"{"zone":"example.com","assets":{"directory":"out"}}"#,
        )
        .unwrap();
        assert_eq!(load_project(&dir).unwrap().1.ignored, ["zone"]);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn site_keys_at_the_top_level() {
        let dir = temp_dir();
        let config = dir.join("mycel.jsonc");
        let write = |text: &str| std::fs::write(&config, text).unwrap();

        // Only hostnames: every other setting takes the SiteSpec default.
        write(r#"{"site":"web","hostnames":["web.example.com"]}"#);
        let (_, project) = load_project(&dir).unwrap();
        assert!(project.manages_site());
        assert!(project.assets.is_none());
        let spec = project.site_project().unwrap().spec("web");
        let defaults: crate::types::SiteSpec =
            serde_json::from_str(r#"{"name":"web","hostnames":["web.example.com"]}"#).unwrap();
        assert_eq!(spec, defaults);

        // Every key, with routes checked against the site.
        write(
            r#"{
  "site": "web",
  "assets": {"directory": "out"},
  "hostnames": ["web.example.com", "www.web.example.com"],
  "origin": "https://origin.example.com",
  "origin_tls": {"server_name": "origin.example.com"},
  "owner_hints": false,
  "cache": false,
  "cache_rules": [{"path": "/assets/*", "action": {"ttl": 3600}}],
  "https_redirect": true,
  "canonical_hostname": "web.example.com",
  "header_rules": [{"path": "/*", "set": {"x-frame-options": "DENY"}}],
  "fallback_origins": ["https://backup.example.com"],
  "rules": [{"path": "/admin/*", "action": "block"}],
  "http3": false,
  "hsts": {"max_age": 31536000, "include_subdomains": true, "preload": true},
  "routes": [{"path": "/api/*", "target": "origin"}],
}"#,
        );
        let (_, project) = load_project(&dir).unwrap();
        let site = project.site_project().unwrap();
        assert_eq!(site.hostnames.len(), 2);
        assert_eq!(
            site.origin.as_ref().unwrap().to_string(),
            "https://origin.example.com"
        );
        assert_eq!(site.owner_hints, Some(false));
        assert!(!site.cache && !site.http3 && site.https_redirect);
        assert_eq!(site.cache_rules.len(), 1);
        assert_eq!(site.header_rules.len(), 1);
        assert_eq!(site.fallback_origins.len(), 1);
        assert_eq!(site.rules.len(), 1);
        assert!(site.hsts.as_ref().unwrap().preload);
        assert_eq!(site.routes.as_ref().unwrap().len(), 1);
        // As the API body it reads back the same.
        let body = serde_json::to_string(&site).unwrap();
        assert_eq!(serde_json::from_str::<SiteProject>(&body).unwrap(), site);

        // A site key without hostnames would be ignored: refused.
        write(r#"{"site":"web","assets":{"directory":"out"},"cache":false,"hsts":{}}"#);
        let err = load_project(&dir).unwrap_err();
        assert!(err.contains("mycel.jsonc"), "{err}");
        assert!(
            err.contains(r#""cache", "hsts" needs "hostnames""#),
            "{err}"
        );

        // Nothing to deploy.
        write(r#"{"site":"web"}"#);
        let err = load_project(&dir).unwrap_err();
        assert!(err.contains("needs \"assets\""), "{err}");

        // Unknown keys stay refused, also inside the settings.
        write(r#"{"hostnames":["a.example.com"],"redirect":true}"#);
        let err = load_project(&dir).unwrap_err();
        assert!(err.contains("unknown field `redirect`"), "{err}");
        write(r#"{"hostnames":["a.example.com"],"hsts":{"maxAge":1}}"#);
        let err = load_project(&dir).unwrap_err();
        assert!(err.contains("unknown field `maxAge`"), "{err}");
        // Also inside the rules (the API types take unknown keys).
        write(r#"{"hostnames":["a.example.com"],"header_rules":[{"path":"/*","sett":{}}]}"#);
        let err = load_project(&dir).unwrap_err();
        assert!(err.contains("unknown field `sett`"), "{err}");
        write(
            r#"{"hostnames":["a.example.com"],"cache_rules":[{"path":"/*","action":"bypass","ttl":1}]}"#,
        );
        let err = load_project(&dir).unwrap_err();
        assert!(err.contains("unknown field `ttl`"), "{err}");
        // `name` belongs to `site`.
        write(r#"{"hostnames":["a.example.com"],"name":"web"}"#);
        let err = load_project(&dir).unwrap_err();
        assert!(err.contains("unknown field `name`"), "{err}");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn fallback_origins_and_access_rules_in_the_file() {
        let dir = temp_dir();
        let config = dir.join("mycel.jsonc");
        let write = |text: &str| std::fs::write(&config, text).unwrap();

        write(
            r#"{
  "site": "web",
  "hostnames": ["web.example.com"],
  "origin": "tunnel:app",
  // tried in order after the origin
  "fallback_origins": ["https://backup.example.com", "tunnel:spare"],
  "rules": [
    {"path": "/login", "methods": ["post"], "action": "rate_limit",
     "rate": {"requests": 10, "period": 60}},
    {"countries": ["xx"], "action": "block"},
  ],
}"#,
        );
        let (_, project) = load_project(&dir).unwrap();
        let site = project.site_project().unwrap();
        assert_eq!(site.fallback_origins[1].to_string(), "tunnel:spare");
        assert_eq!(site.rules.len(), 2);
        assert_eq!(site.rules[0].rate.as_ref().unwrap().to_string(), "10/min");
        assert_eq!(site.rules[1].path, "*");
        let spec = site.spec("web");
        assert_eq!(spec.fallback_origins, site.fallback_origins);
        assert_eq!(spec.rules, site.rules);
        // As the API body it reads back the same.
        let body = serde_json::to_string(&site).unwrap();
        assert_eq!(serde_json::from_str::<SiteProject>(&body).unwrap(), site);

        // Absent: none (a managed site's keys are the whole site).
        write(r#"{"hostnames":["web.example.com"],"origin":"tunnel:app"}"#);
        let (_, project) = load_project(&dir).unwrap();
        let site = project.site_project().unwrap();
        assert!(site.fallback_origins.is_empty() && site.rules.is_empty());

        // Site keys: refused without hostnames.
        write(r#"{"assets":{"directory":"out"},"rules":[]}"#);
        let err = load_project(&dir).unwrap_err();
        assert!(err.contains(r#""rules" needs "hostnames""#), "{err}");
        write(r#"{"assets":{"directory":"out"},"fallback_origins":[]}"#);
        let err = load_project(&dir).unwrap_err();
        assert!(
            err.contains(r#""fallback_origins" needs "hostnames""#),
            "{err}"
        );

        // Bad ones name the file and the key.
        let base = r#""hostnames":["web.example.com"],"origin":"tunnel:app""#;
        for (bad, why) in [
            (
                r#""rules":[{"action":"rate_limit"}]"#,
                "rules: access rule 1",
            ),
            (
                r#""rules":[{"asn":[1],"action":"block"}]"#,
                "unknown field `asn`",
            ),
            (
                r#""rules":[{"action":"rate_limit","rate":{"requests":1,"period":1,"burst":1}}]"#,
                "unknown field `burst`",
            ),
            (r#""rules":[{"action":"challenge"}]"#, "unknown action"),
            (
                r#""fallback_origins":["http://a.example","http://a.example"]"#,
                "fallback_origins: ",
            ),
            (r#""fallback_origins":["tunnel:app"]"#, "the site's origin"),
            (
                r#""fallback_origins":["ftp://a.example"]"#,
                "expected tunnel:",
            ),
        ] {
            write(&format!("{{{base},{bad}}}"));
            let err = load_project(&dir).unwrap_err();
            assert!(
                err.contains("mycel.jsonc") && err.contains(why),
                "{bad}: {err}"
            );
        }
        // Without an origin there is nothing to fall back from.
        write(r#"{"hostnames":["web.example.com"],"fallback_origins":["http://a.example"]}"#);
        let err = load_project(&dir).unwrap_err();
        assert!(err.contains("without an origin"), "{err}");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn redirects_rewrites_and_tests() {
        let dir = temp_dir();
        let config = dir.join("mycel.jsonc");
        let write = |text: &str| std::fs::write(&config, text).unwrap();

        // The example of the module docs.
        write(
            r#"{
  "site": "web",
  "hostnames": ["example.com"],
  "redirects": [
    // each needs "permanent" (308 / 307) or "status"
    { "source": "/old/*", "destination": "/new/:splat", "permanent": true },
    { "source": "^/blog/\\d{4}/(?<slug>[^/]+)$", "destination": "/p/${slug}", "status": 301 }
  ],
  "rewrites": [{ "source": "/docs/*", "destination": "/handbook/:splat" }],
  "tests": [
    { "path": "/old/a?x=1", "redirect": "/new/a?x=1" },
    { "path": "/blog/2026/hello", "redirect": "/p/hello" },
    { "path": "/docs/intro", "rewrite": "/handbook/intro" },
    { "path": "/about" }
  ]
}"#,
        );
        let (_, project) = load_project(&dir).unwrap();
        assert_eq!(project.tests.as_ref().unwrap().len(), 4);
        let site = project.site_project().unwrap();
        assert_eq!(site.redirects.len(), 2);
        assert!(site.redirects[0].permanent && site.redirects[0].status.is_none());
        assert_eq!(site.redirects[1].status, Some(301));
        assert!(!site.redirects[1].permanent);
        assert_eq!(site.rewrites[0].destination, "/handbook/:splat");
        // Tests stay in the file: not in the API body.
        let body = serde_json::to_string(&site).unwrap();
        assert!(
            !body.contains("tests") && !body.contains("/about"),
            "{body}"
        );
        assert_eq!(serde_json::from_str::<SiteProject>(&body).unwrap(), site);
        assert_eq!(site.spec("web").redirects, site.redirects);

        // Absent: none (the site's are cleared, as for other site keys).
        write(r#"{"hostnames":["example.com"]}"#);
        let site = load_project(&dir).unwrap().1.site_project().unwrap();
        assert!(site.redirects.is_empty() && site.rewrites.is_empty());

        // Without hostnames, refused like the other site keys.
        for key in [r#""redirects":[]"#, r#""rewrites":[]"#, r#""tests":[]"#] {
            write(&format!(r#"{{"assets":{{"directory":"out"}},{key}}}"#));
            let err = load_project(&dir).unwrap_err();
            assert!(err.contains("needs \"hostnames\""), "{err}");
        }

        // Strict inside the rules.
        for (text, want) in [
            (
                r#"{"hostnames":["example.com"],"redirects":[{"source":"/a","destination":"/b","permanent":true,"code":301}]}"#,
                "unknown field `code`",
            ),
            (
                r#"{"hostnames":["example.com"],"rewrites":[{"source":"/a","destination":"/b","permanent":true}]}"#,
                "unknown field `permanent`",
            ),
            (
                r#"{"hostnames":["example.com"],"tests":[{"path":"/a","redirects":"/b"}]}"#,
                "unknown field `redirects`",
            ),
            (
                r#"{"hostnames":["example.com"],"redirects":[{"source":"/old","destination":"/b"}]}"#,
                r#"redirect "/old": needs "permanent" (true = 308, false = 307) or "status""#,
            ),
        ] {
            write(text);
            let err = load_project(&dir).unwrap_err();
            assert!(err.contains("mycel.jsonc"), "{err}");
            assert!(err.contains(want), "{err}");
        }
        // `permanent: false` is enough on its own (307).
        write(
            r#"{"hostnames":["example.com"],"redirects":[{"source":"/a","destination":"/b","permanent":false}]}"#,
        );
        let site = load_project(&dir).unwrap().1.site_project().unwrap();
        assert_eq!(site.redirects[0].status_code(), 307);

        // Checked against the file's hostnames: a loop is refused.
        write(
            r#"{"hostnames":["example.com"],"redirects":[
              {"source":"/a","destination":"https://example.com/b","permanent":true},
              {"source":"/b","destination":"/a","permanent":true}
            ]}"#,
        );
        let err = load_project(&dir).unwrap_err();
        assert!(
            err.contains(
                "mycel.jsonc: redirect 1 (\"/a\"): redirect loop: /a -> https://example.com/b -> \
                 /a"
            ),
            "{err}"
        );
        // A failing test too, with what it got.
        write(
            r#"{"hostnames":["example.com"],
              "redirects":[{"source":"/a","destination":"/b","permanent":true}],
              "tests":[{"path":"/a","redirect":"/c"},{"path":"/a","redirect":"/b"}]
            }"#,
        );
        let err = load_project(&dir).unwrap_err();
        assert!(err.contains("mycel.jsonc: 1 of 2 tests failed"), "{err}");
        assert!(
            err.contains(r#""/a": expected a redirect to "/c", got a redirect to "/b""#),
            "{err}"
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Remembers what it is asked; `known` hashes are not missing.
    #[derive(Default)]
    struct Fake {
        known: Vec<String>,
        fail_upload: Option<String>,
        uploads: Mutex<Vec<(String, Bytes)>>,
        commits: Mutex<Vec<PagesCommit>>,
    }

    impl PagesBackend for Fake {
        type Error = String;

        async fn missing(&self, hashes: &[String]) -> Result<Vec<String>, String> {
            Ok(hashes
                .iter()
                .filter(|hash| !self.known.contains(hash))
                .cloned()
                .collect())
        }

        async fn put_blob(&self, hash: &str, data: Bytes) -> Result<(), String> {
            if self.fail_upload.as_deref() == Some(hash) {
                return Err("too large (413)".into());
            }
            self.uploads.lock().unwrap().push((hash.into(), data));
            Ok(())
        }

        async fn commit(&self, commit: PagesCommit) -> Result<PagesVersion, String> {
            self.commits.lock().unwrap().push(commit.clone());
            Ok(PagesVersion {
                id: uuid::Uuid::nil(),
                site_id: uuid::Uuid::nil(),
                created_at: 0,
                created_by: "test".into(),
                files: commit.files.len() as u64,
                bytes: 0,
                not_found_handling: commit.not_found_handling,
                html_handling: commit.html_handling,
                markdown_negotiation: commit.markdown_negotiation,
                active: commit.activate,
                unchanged: false,
            })
        }
    }

    fn assets(not_found_handling: NotFoundHandling, html_handling: HtmlHandling) -> Assets {
        Assets {
            directory: PathBuf::from("./out"),
            not_found_handling,
            html_handling,
            markdown_negotiation: false,
        }
    }

    fn temp_site() -> (PathBuf, Vec<LocalFile>) {
        let dir = std::env::temp_dir().join(format!("mycel-deploy-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("index.html"), "<h1>hi</h1>").unwrap();
        std::fs::write(dir.join("app.js"), "let a;").unwrap();
        std::fs::write(dir.join("old.css"), "a{}").unwrap();
        let files = collect_files(&dir).unwrap();
        (dir, files)
    }

    #[tokio::test]
    async fn deploy_uploads_only_what_is_missing() {
        let (dir, files) = temp_site();
        let old = files.iter().find(|f| f.path == "/old.css").unwrap();
        let backend = Fake {
            known: vec![old.hash.clone()],
            ..Fake::default()
        };
        let mut served = assets(NotFoundHandling::Page404, HtmlHandling::DropTrailingSlash);
        served.markdown_negotiation = true;
        let deployed = deploy(&backend, &files, &served).await.unwrap();
        assert_eq!(deployed.uploaded, 2);
        assert_eq!(deployed.uploaded_bytes, 11 + 6);
        assert!(deployed.version.active);
        let mut uploaded: Vec<String> = backend
            .uploads
            .lock()
            .unwrap()
            .iter()
            .map(|(hash, _)| hash.clone())
            .collect();
        uploaded.sort();
        let mut want: Vec<String> = files
            .iter()
            .filter(|f| f.path != "/old.css")
            .map(|f| f.hash.clone())
            .collect();
        want.sort();
        assert_eq!(uploaded, want);
        let commits = backend.commits.lock().unwrap();
        let [commit] = commits.as_slice() else {
            panic!("one commit");
        };
        let paths: Vec<&str> = commit.files.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(paths, ["/app.js", "/index.html", "/old.css"]);
        assert_eq!(commit.not_found_handling, NotFoundHandling::Page404);
        assert_eq!(commit.html_handling, HtmlHandling::DropTrailingSlash);
        assert!(commit.markdown_negotiation);
        assert!(commit.activate);
        assert_eq!(
            commit.files[1].content_type.as_deref(),
            Some("text/html; charset=utf-8")
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn an_upload_error_names_the_path() {
        let (dir, files) = temp_site();
        let js = files.iter().find(|f| f.path == "/app.js").unwrap();
        let backend = Fake {
            fail_upload: Some(js.hash.clone()),
            ..Fake::default()
        };
        let served = assets(NotFoundHandling::None, HtmlHandling::default());
        let err = deploy(&backend, &files, &served).await.unwrap_err();
        assert_eq!(err.to_string(), "/app.js: too large (413)");
        assert!(backend.commits.lock().unwrap().is_empty());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn collects_files() {
        let dir = std::env::temp_dir().join(format!("mycel-deploy-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(dir.join("docs")).unwrap();
        std::fs::create_dir_all(dir.join(".git")).unwrap();
        std::fs::create_dir_all(dir.join(".well-known")).unwrap();
        std::fs::write(dir.join("index.html"), "<h1>hi</h1>").unwrap();
        std::fs::write(dir.join("docs/a b.html"), "a").unwrap();
        std::fs::write(dir.join(".git/HEAD"), "x").unwrap();
        std::fs::write(dir.join(".DS_Store"), "x").unwrap();
        std::fs::write(dir.join(".well-known/security.txt"), "x").unwrap();
        std::fs::write(dir.join("opengraph-image"), b"\x89PNG\r\n\x1a\n\0").unwrap();
        let files = collect_files(&dir).unwrap();
        let paths: Vec<&str> = files.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(
            paths,
            [
                "/.well-known/security.txt",
                "/docs/a b.html",
                "/index.html",
                "/opengraph-image"
            ]
        );
        assert_eq!(files[2].size, 11);
        assert_eq!(
            files[2].hash,
            blake3::hash(b"<h1>hi</h1>").to_hex().to_string()
        );
        let types: Vec<&str> = files.iter().map(|f| f.content_type).collect();
        assert_eq!(
            types,
            [
                "text/plain; charset=utf-8",
                "text/html; charset=utf-8",
                "text/html; charset=utf-8",
                "image/png"
            ]
        );
        std::fs::remove_dir_all(dir).unwrap();
    }
}
