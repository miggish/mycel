//! A site's redirects and rewrites at work: compiled once
//! ([`PathRules::compile`], edges when they build their snapshot), matched
//! per request ([`PathRules::redirect`], [`PathRules::rewrite`]), and the
//! deploy-time checks ([`check`], [`run_tests`]) that Mycel runs on every
//! write and the deploy clients run on the project file. The edge, the
//! loop check and the tests all go through the same matcher here, so a
//! test that passes describes what an edge does.
//!
//! Semantics: see [`crate::types::redirects`]. In short:
//!
//! - A regex source (`^...`) must match from the start of the path (a match found further in, as
//!   `^/a|/b` or `(?m)^` allow, does not count); a `*` pattern matches as in routes and cache
//!   rules.
//! - Placeholders in a destination: `$1` (all digits that follow), `${1}`, `${name}`, `:splat`
//!   (what the single star of a `*` pattern matched); `$$` is a literal `$`. The text the
//!   placeholders take is percent-encoded (in the query also `&`, `=`, `+`); what the author wrote
//!   around them is kept as written, except non-ASCII characters (percent-encoded, so results are
//!   ASCII). At most 16 per destination, and only after the host of an absolute URL; a rule whose
//!   result would pass 8 KiB does not match.
//! - The visitor's query is appended unless the destination has its own (bytes not allowed in a URL
//!   are percent-encoded).
//! - A destination on the site never starts with more than one `/` (or a `\`) once filled in: such
//!   a run is cut to one `/`, so a capture cannot turn it into a URL on another host
//!   (`//evil.com`).

use http::{StatusCode, Uri, uri::PathAndQuery};
use regex_automata::{
    Anchored, Input, MatchKind,
    meta::{self, Regex},
    util::{captures::Captures, primitives::PatternID, syntax},
};

use crate::{
    resolve::{MAX_PATH_LEN, normalize_path},
    types::{
        cache::{check_pattern, glob},
        redirects::{
            MAX_DESTINATION_LEN, MAX_HOPS, MAX_REDIRECTS, MAX_REWRITES, MAX_SOURCE_LEN, MAX_TESTS,
            REDIRECT_STATUSES, Redirect, Rewrite, RuleTest,
        },
    },
};

/// Compiled size limit of one regex source (the NFA size limit, as
/// `regex::RegexBuilder::size_limit`). Each Unicode class such as `\w`
/// costs about 50 KiB, so a source has room for about five of them
/// (`[a-z0-9_]` or `(?-u:\w)` cost 1-2 KiB); `(a{100}){100}` (about 320
/// KiB) is refused. All regex sources of a site together are held to
/// [`REGEX_SITE_BUDGET`].
pub const REGEX_SIZE_LIMIT: usize = 256 * 1024;
/// Lazy DFA cache limit of one regex source (as
/// `regex::RegexBuilder::dfa_size_limit`), taken per regex and per thread
/// that searches with it. A regex whose cache would not fit is still
/// matched, by a slower linear engine.
pub const REGEX_DFA_SIZE_LIMIT: usize = 128 * 1024;
/// Nesting limit of one regex source (as `regex::RegexBuilder::nest_limit`).
pub const REGEX_NEST_LIMIT: u32 = 50;
/// Heap memory all regex sources of a site may take once compiled (the sum
/// of `memory_usage`, caches not counted). [`check`] refuses more; an edge
/// ([`PathRules::compile_lenient`]) skips the rules over it.
pub const REGEX_SITE_BUDGET: usize = 4 * 1024 * 1024;
/// Placeholders per destination.
pub const MAX_PLACEHOLDERS: usize = 16;

/// Sample text for every placeholder when a destination is checked
/// without a request (its form).
const SAMPLE: &str = "x";
/// Sample texts the loop check fills placeholders with, one after the
/// other (`1` for sources that take digits only).
const LOOP_SAMPLES: [&str; 2] = ["x", "1"];
/// Longest path or URL the loop check prints per hop.
const MAX_SHOWN: usize = 100;

/// A site's redirects and rewrites, compiled. Equal when the rules they
/// were compiled from are equal.
#[derive(Debug, Clone, Default)]
pub struct PathRules {
    redirects: Vec<Redirect>,
    rewrites: Vec<Rewrite>,
    /// The redirects that compiled, in order, with their status.
    compiled_redirects: Vec<(Compiled, StatusCode)>,
    /// The rewrites that compiled, in order.
    compiled_rewrites: Vec<Compiled>,
}

impl PartialEq for PathRules {
    fn eq(&self, other: &Self) -> bool {
        self.redirects == other.redirects && self.rewrites == other.rewrites
    }
}

impl Eq for PathRules {}

/// What a matching redirect answers with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedirectTo {
    pub status: StatusCode,
    /// The `Location` value: a path on the site (starts with a single `/`)
    /// or an absolute URL; captures percent-encoded, the visitor's query
    /// appended unless the destination has its own.
    pub location: String,
}

/// What a matching rewrite serves instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rewritten {
    /// For the request URI: encoded path (starts with a single `/`) and the
    /// query (the destination's own, else the visitor's).
    pub path_and_query: String,
    /// The rewritten path as rules and Pages match it
    /// ([`crate::resolve::normalize_path`] of the path part); `None` when
    /// it has a `.` or `..` segment (the edge refuses the request).
    pub path: Option<String>,
}

impl PathRules {
    /// Every rule compiled; the first one that does not compile is the
    /// error. For checks and tests.
    pub fn compile(redirects: &[Redirect], rewrites: &[Rewrite]) -> Result<Self, String> {
        let (rules, mut skipped) = build(redirects, rewrites, false);
        if skipped.is_empty() {
            Ok(rules)
        } else {
            Err(skipped.swap_remove(0))
        }
    }

    /// For edges: a rule that does not compile (a newer Mycel's syntax, a
    /// limit lower than the control plane's) is skipped, never the site;
    /// the messages say which and why (for a log line).
    pub fn compile_lenient(redirects: &[Redirect], rewrites: &[Rewrite]) -> (Self, Vec<String>) {
        build(redirects, rewrites, false)
    }

    /// No rules at all.
    pub fn is_empty(&self) -> bool {
        self.redirects.is_empty() && self.rewrites.is_empty()
    }

    /// The rules as given (also the ones [`PathRules::compile_lenient`]
    /// skipped).
    pub fn redirects(&self) -> &[Redirect] {
        &self.redirects
    }

    /// See [`PathRules::redirects`].
    pub fn rewrites(&self) -> &[Rewrite] {
        &self.rewrites
    }

    /// The first redirect whose source matches `path` (percent-decoded, as
    /// [`crate::resolve::normalize_path`] gives it); `query` = the raw
    /// query of the request, without `?`. A rule whose filled-in
    /// destination would be longer than
    /// [`MAX_PATH_LEN`](crate::resolve::MAX_PATH_LEN) (the visitor's query
    /// not counted) counts as not matching.
    pub fn redirect(&self, path: &str, query: Option<&str>) -> Option<RedirectTo> {
        self.find_redirect(path, query).map(|(_, to)| to)
    }

    /// The first rewrite whose source matches `path` (as for
    /// [`PathRules::redirect`], also the length limit). Callers ask only
    /// when no redirect matched.
    pub fn rewrite(&self, path: &str, query: Option<&str>) -> Option<Rewritten> {
        let filled = self.compiled_rewrites.iter().find_map(|rule| {
            let matched = rule.matcher.matches(path)?;
            rule.template.fill(|p| matched.value(p), query)
        })?;
        // A request URI has no fragment (a check refuses one anyway).
        Some(Rewritten {
            path: normalize_path(&filled.main),
            path_and_query: filled.main + &filled.query,
        })
    }

    /// The first redirect that matches `path` (see [`PathRules::redirect`])
    /// and its index in the rules as given.
    fn find_redirect(&self, path: &str, query: Option<&str>) -> Option<(usize, RedirectTo)> {
        self.compiled_redirects.iter().find_map(|(rule, status)| {
            let matched = rule.matcher.matches(path)?;
            let location = rule.template.fill(|p| matched.value(p), query)?.joined();
            Some((
                rule.index,
                RedirectTo {
                    status: *status,
                    location,
                },
            ))
        })
    }
}

/// Why a site's redirects and rewrites cannot be stored, if they cannot:
/// counts ([`MAX_REDIRECTS`](crate::types::redirects::MAX_REDIRECTS),
/// [`MAX_REWRITES`](crate::types::redirects::MAX_REWRITES)), sources
/// (pattern rules, regex size limits), destinations (form, length,
/// placeholders that the source has), statuses, and the loop check: every
/// redirect to the site itself (a path, or an absolute URL on one of
/// `hostnames`) is followed through the redirects with sample values;
/// a cycle or more than [`MAX_HOPS`](crate::types::redirects::MAX_HOPS)
/// hops is refused with the chain.
///
/// The loop check is best effort: it starts at each redirect's destination
/// filled with sample text (`x`, then `1`, for every placeholder) or, for a
/// `*` pattern, at the path made by filling the pattern's stars with the
/// sample. It does not try every path a visitor could send, so a loop that
/// only other values of a regex capture lead into can go unnoticed.
pub fn check(
    redirects: &[Redirect],
    rewrites: &[Rewrite],
    hostnames: &[String],
) -> Result<(), String> {
    if redirects.len() > MAX_REDIRECTS {
        return Err(format!(
            "{} redirects; at most {MAX_REDIRECTS} per site",
            redirects.len()
        ));
    }
    if rewrites.len() > MAX_REWRITES {
        return Err(format!(
            "{} rewrites; at most {MAX_REWRITES} per site",
            rewrites.len()
        ));
    }
    let (rules, errors) = build(redirects, rewrites, true);
    if let Some(err) = errors.into_iter().next() {
        return Err(err);
    }
    for (rule, _) in &rules.compiled_redirects {
        for sample in LOOP_SAMPLES {
            follow(&rules, rule, hostnames, sample).map_err(|err| {
                format!(
                    "{}: {err}",
                    redirect_name(rule.index, &redirects[rule.index])
                )
            })?;
        }
    }
    Ok(())
}

/// Every rule compiled (with `checked`, its destination checked too, see
/// [`check_destination`]), regex sources held to [`REGEX_SITE_BUDGET`] in
/// order. Returns the compiled rules and, for each rule left out, an error
/// naming it.
fn build(redirects: &[Redirect], rewrites: &[Rewrite], checked: bool) -> (PathRules, Vec<String>) {
    let mut rules = PathRules {
        redirects: redirects.to_vec(),
        rewrites: rewrites.to_vec(),
        ..PathRules::default()
    };
    let mut errors = Vec::new();
    let mut budget = 0;
    for (index, redirect) in redirects.iter().enumerate() {
        let compiled = compile_redirect(index, redirect).and_then(|compiled| {
            if checked {
                check_destination(&compiled.0, &redirect.destination, Kind::Redirect)?;
            }
            take_budget(&mut budget, &compiled.0.matcher)?;
            Ok(compiled)
        });
        match compiled {
            Ok(compiled) => rules.compiled_redirects.push(compiled),
            Err(err) => errors.push(format!("{}: {err}", redirect_name(index, redirect))),
        }
    }
    for (index, rewrite) in rewrites.iter().enumerate() {
        let compiled = compile_rewrite(index, rewrite).and_then(|compiled| {
            if checked {
                check_destination(&compiled, &rewrite.destination, Kind::Rewrite)?;
            }
            take_budget(&mut budget, &compiled.matcher)?;
            Ok(compiled)
        });
        match compiled {
            Ok(compiled) => rules.compiled_rewrites.push(compiled),
            Err(err) => errors.push(format!("{}: {err}", rewrite_name(index, rewrite))),
        }
    }
    (rules, errors)
}

/// Adds a regex source's memory to `used`, unless that would pass
/// [`REGEX_SITE_BUDGET`].
fn take_budget(used: &mut usize, matcher: &Matcher) -> Result<(), String> {
    let Matcher::Regex(regex) = matcher else {
        return Ok(());
    };
    let size = regex.memory_usage();
    if *used + size > REGEX_SITE_BUDGET {
        return Err(format!(
            "the regex sources of a site may take {} KiB once compiled, this one takes {} KiB and \
             only {} KiB are left; use * patterns or smaller regex sources (ASCII classes such as \
             [a-z0-9_] instead of Unicode ones such as \\w)",
            REGEX_SITE_BUDGET / 1024,
            size.div_ceil(1024),
            (REGEX_SITE_BUDGET - *used) / 1024
        ));
    }
    *used += size;
    Ok(())
}

/// Runs a project file's `tests` against compiled rules; the error lists
/// every test that failed (path, expected, got).
pub fn run_tests(rules: &PathRules, tests: &[RuleTest]) -> Result<(), String> {
    if tests.len() > MAX_TESTS {
        return Err(format!(
            "{} tests; at most {MAX_TESTS} per project file",
            tests.len()
        ));
    }
    let failed: Vec<String> = tests
        .iter()
        .filter_map(|test| {
            run_test(rules, test)
                .err()
                .map(|why| format!("{:?}: {why}", test.path))
        })
        .collect();
    if failed.is_empty() {
        return Ok(());
    }
    Err(format!(
        "{} of {} tests failed:\n  {}",
        failed.len(),
        tests.len(),
        failed.join("\n  ")
    ))
}

/// What a path gets from the rules, as a test states it.
#[derive(PartialEq, Eq)]
enum Outcome {
    Redirect(String),
    Rewrite(String),
    Neither,
}

impl std::fmt::Display for Outcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Redirect(location) => write!(f, "a redirect to {location:?}"),
            Self::Rewrite(path) => write!(f, "a rewrite to {path:?}"),
            Self::Neither => f.write_str("neither a redirect nor a rewrite"),
        }
    }
}

/// One test: why it failed, if it did.
fn run_test(rules: &PathRules, test: &RuleTest) -> Result<(), String> {
    let want = match (&test.redirect, &test.rewrite) {
        (Some(_), Some(_)) => {
            return Err("sets both \"redirect\" and \"rewrite\"; a path gets one of them".into());
        }
        (Some(location), None) => Outcome::Redirect(location.clone()),
        (None, Some(path)) => Outcome::Rewrite(path.clone()),
        (None, None) => Outcome::Neither,
    };
    let (raw, query) = match test.path.split_once('?') {
        Some((raw, query)) => (raw, Some(query)),
        None => (test.path.as_str(), None),
    };
    if !raw.starts_with('/') || raw.contains('#') {
        return Err("not a URL path (starts with /, may have a ?query, no #fragment)".into());
    }
    let path = normalize_path(raw)
        .ok_or("has a . or .. segment once decoded (edges refuse such a request)")?;
    let got = if let Some(to) = rules.redirect(&path, query) {
        Outcome::Redirect(to.location)
    } else if let Some(rewritten) = rules.rewrite(&path, query) {
        Outcome::Rewrite(rewritten.path_and_query)
    } else {
        Outcome::Neither
    };
    if got == want {
        Ok(())
    } else {
        Err(format!("expected {want}, got {got}"))
    }
}

/// `redirect 3 ("^/a(")`: how errors name a redirect.
fn redirect_name(index: usize, redirect: &Redirect) -> String {
    format!("redirect {} ({:?})", index + 1, redirect.source)
}

/// `rewrite 3 ("/a/*")`: how errors name a rewrite.
fn rewrite_name(index: usize, rewrite: &Rewrite) -> String {
    format!("rewrite {} ({:?})", index + 1, rewrite.source)
}

/// One rule, compiled.
#[derive(Debug, Clone)]
struct Compiled {
    /// Its place in the rules as given.
    index: usize,
    matcher: Matcher,
    template: Template,
}

/// A redirect compiled with its status: the source compiles, the status is
/// one of [`REDIRECT_STATUSES`], the destination is a path or an
/// `http(s)://` URL.
fn compile_redirect(index: usize, redirect: &Redirect) -> Result<(Compiled, StatusCode), String> {
    let code = redirect.status_code();
    let status = StatusCode::from_u16(code)
        .ok()
        .filter(|_| REDIRECT_STATUSES.contains(&code))
        .ok_or_else(|| format!("status {code} is not one of 301, 302, 303, 307, 308"))?;
    let matcher = Matcher::compile(&redirect.source)?;
    let destination = &redirect.destination;
    let absolute = is_absolute(destination);
    if !absolute && !destination.starts_with('/') {
        return Err(format!(
            "destination {destination:?} must be a path starting with / or an absolute http:// \
             or https:// URL"
        ));
    }
    let template = Template::parse(destination, absolute);
    if template
        .pieces
        .iter()
        .any(|(part, piece)| *part == Part::Authority && matches!(piece, Piece::Value(..)))
    {
        return Err(format!(
            "destination {destination:?} has a placeholder in the scheme or host; placeholders \
             can only be used after the host: write https://new.example.com/:splat"
        ));
    }
    let rule = Compiled {
        index,
        matcher,
        template,
    };
    Ok((rule, status))
}

/// A rewrite compiled: the source compiles, the destination is a path.
fn compile_rewrite(index: usize, rewrite: &Rewrite) -> Result<Compiled, String> {
    let matcher = Matcher::compile(&rewrite.source)?;
    let destination = &rewrite.destination;
    if !destination.starts_with('/') {
        return Err(format!(
            "destination {destination:?} must be a path on the site, starting with /"
        ));
    }
    Ok(Compiled {
        index,
        matcher,
        template: Template::parse(destination, false),
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Redirect,
    Rewrite,
}

/// Why a compiled rule's destination cannot be stored, if it cannot.
fn check_destination(rule: &Compiled, destination: &str, kind: Kind) -> Result<(), String> {
    if destination.len() > MAX_DESTINATION_LEN {
        return Err(format!(
            "destination is longer than {MAX_DESTINATION_LEN} bytes"
        ));
    }
    if destination
        .chars()
        .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(format!(
            "destination {destination:?} has spaces or control characters; percent-encode them (a \
             space is %20)"
        ));
    }
    if destination.starts_with("//") || destination.starts_with("/\\") {
        return Err(format!(
            "destination {destination:?} must start with a single / (// starts another host{})",
            match kind {
                Kind::Redirect => "; for one, write an absolute https:// URL",
                Kind::Rewrite => "",
            }
        ));
    }
    if kind == Kind::Rewrite && destination.contains('#') {
        return Err(format!(
            "destination {destination:?} has a #fragment; a rewrite serves a path (and query) only"
        ));
    }
    let template = &rule.template;
    if let Some(at) = template.stray_dollar {
        return Err(format!(
            "destination {destination:?} has a $ that is no placeholder (at byte {at}); \
             placeholders are $1, ${{1}}, ${{name}}, use $$ for a literal $"
        ));
    }
    let placeholders = template.placeholders().count();
    if placeholders > MAX_PLACEHOLDERS {
        return Err(format!(
            "destination {destination:?} has {placeholders} placeholders; at most \
             {MAX_PLACEHOLDERS}"
        ));
    }
    for (placeholder, raw) in template.placeholders() {
        rule.matcher
            .check_placeholder(placeholder)
            .map_err(|why| format!("destination uses {raw}, but {why}"))?;
    }
    let filled = template
        .fill(|_| SAMPLE, None)
        .ok_or_else(|| format!("destination {destination:?} is too long once filled in"))?;
    if template.absolute {
        let uri = filled
            .joined()
            .parse::<Uri>()
            .map_err(|err| format!("destination {destination:?} is no valid URL ({err})"))?;
        if uri.host().is_none_or(str::is_empty) {
            return Err(format!("destination {destination:?} has no host"));
        }
    } else {
        format!("{}{}", filled.main, filled.query)
            .parse::<PathAndQuery>()
            .map_err(|err| format!("destination {destination:?} is no valid path ({err})"))?;
        if normalize_path(&filled.main).is_none() {
            return Err(format!("destination {destination:?} has a . or .. segment"));
        }
    }
    Ok(())
}

/// Follows one redirect to the site itself through the redirects, its
/// placeholders filled with `sample` (see [`check`]).
fn follow(
    rules: &PathRules,
    rule: &Compiled,
    hostnames: &[String],
    sample: &str,
) -> Result<(), String> {
    // For a `*` pattern: a visitor's path the rule itself answers, so the
    // chain starts where a visitor would.
    let start = match &rule.matcher {
        Matcher::Glob { pattern, .. } => {
            let path = pattern.replace('*', sample);
            let path = if path.starts_with('/') {
                path
            } else {
                format!("/{path}")
            };
            rules
                .find_redirect(&path, None)
                .filter(|(index, _)| *index == rule.index)
                .map(|(_, to)| (path, to.location))
        }
        Matcher::Regex(_) => None,
    };
    let (start, mut location) = match start {
        Some((path, location)) => (Some(path), location),
        None => match rule.template.fill(|_| sample, None) {
            Some(filled) => (None, filled.joined()),
            None => return Ok(()),
        },
    };
    let mut chain: Vec<String> = start.iter().cloned().collect();
    let mut seen: Vec<String> = start.into_iter().collect();
    let mut hops = 1;
    loop {
        let Some(path) = path_on_site(&location, hostnames) else {
            return Ok(());
        };
        let has_query = location.contains('?');
        chain.push(location);
        if seen.contains(&path) {
            return Err(format!(
                "redirect loop: {}{}",
                show_chain(&chain),
                if has_query {
                    " (rules match the path only, a new query does not end the loop)"
                } else {
                    ""
                }
            ));
        }
        seen.push(path.clone());
        let Some(next) = rules.redirect(&path, None) else {
            return Ok(());
        };
        hops += 1;
        if hops > MAX_HOPS {
            chain.push(next.location);
            return Err(format!(
                "more than {MAX_HOPS} redirects in a row: {} -> ...",
                show_chain(&chain)
            ));
        }
        location = next.location;
    }
}

/// `/a -> /b -> /a`, each hop cut to [`MAX_SHOWN`] characters.
fn show_chain(chain: &[String]) -> String {
    chain
        .iter()
        .map(|hop| match hop.char_indices().nth(MAX_SHOWN) {
            Some((at, _)) => format!("{}...", &hop[..at]),
            None => hop.clone(),
        })
        .collect::<Vec<_>>()
        .join(" -> ")
}

/// The decoded path a redirect's `Location` leads to on the site itself:
/// a path, or an absolute URL on one of `hostnames`. `None` when it leaves
/// the site (or has a dot segment, which the edge refuses).
fn path_on_site(location: &str, hostnames: &[String]) -> Option<String> {
    if location.starts_with('/') {
        let end = location.find(['?', '#']).unwrap_or(location.len());
        return normalize_path(&location[..end]);
    }
    let uri = location.parse::<Uri>().ok()?;
    let host = uri.host()?.to_ascii_lowercase();
    if !hostnames.iter().any(|name| host_matches(name, &host)) {
        return None;
    }
    match uri.path() {
        "" => Some("/".into()),
        path => normalize_path(path),
    }
}

/// Whether `host` (lowercase) is `name`, or one label under a
/// `*.example.com` name.
fn host_matches(name: &str, host: &str) -> bool {
    let name = name.to_ascii_lowercase();
    match name.strip_prefix("*.") {
        Some(base) => host
            .strip_suffix(base)
            .and_then(|label| label.strip_suffix('.'))
            .is_some_and(|label| !label.is_empty() && !label.contains('.')),
        None => host == name,
    }
}

/// A compiled source.
#[derive(Debug, Clone)]
enum Matcher {
    /// `^...`, searched anchored: a match counts only from the start of
    /// the path.
    Regex(Regex),
    /// A `*` pattern and how many stars it has.
    Glob { pattern: String, stars: usize },
}

/// What a source matched: the text its placeholders take.
enum Matched<'p> {
    /// The groups, and the path they point into.
    Regex(Captures, &'p str),
    /// What the star matched, for a pattern with exactly one.
    Glob(Option<&'p str>),
}

impl Matcher {
    /// A source compiled, or why it cannot be.
    fn compile(source: &str) -> Result<Self, String> {
        if source.len() > MAX_SOURCE_LEN {
            return Err(format!("source is longer than {MAX_SOURCE_LEN} bytes"));
        }
        if !source.starts_with('^') {
            check_pattern(source)?;
            return Ok(Self::Glob {
                stars: source.matches('*').count(),
                pattern: source.to_owned(),
            });
        }
        if source.chars().any(char::is_control) {
            return Err("source has control characters".into());
        }
        // As `regex::Regex` builds it (the same engine and syntax).
        let config = meta::Config::new()
            .match_kind(MatchKind::LeftmostFirst)
            .utf8_empty(true)
            .nfa_size_limit(Some(REGEX_SIZE_LIMIT))
            .hybrid_cache_capacity(REGEX_DFA_SIZE_LIMIT);
        let syntax = syntax::Config::new()
            .utf8(true)
            .nest_limit(REGEX_NEST_LIMIT);
        Regex::builder()
            .configure(config)
            .syntax(syntax)
            .build(source)
            .map(Self::Regex)
            .map_err(|err| match err.syntax_error() {
                _ if err.size_limit().is_some() => format!(
                    "regex is too big once compiled (over {} KiB); use fewer or smaller \
                     repetitions, and ASCII classes ([a-z0-9_] or (?-u:\\w)) instead of Unicode \
                     ones (\\w, \\p{{L}}), which cost about 50 KiB each",
                    REGEX_SIZE_LIMIT / 1024
                ),
                Some(syntax) => syntax.to_string(),
                None => err.to_string(),
            })
    }

    /// What the source matched in `path`, if it matches. Linear in the
    /// path: the regex engine, or [`glob`] (one star: prefix and suffix).
    fn matches<'p>(&self, path: &'p str) -> Option<Matched<'p>> {
        match self {
            Self::Regex(regex) => {
                let input = Input::new(path).anchored(Anchored::Yes);
                // Groups only for a match (they allocate).
                if !regex.is_match(input.clone()) {
                    return None;
                }
                let mut captures = regex.create_captures();
                regex.search_captures(&input, &mut captures);
                captures
                    .is_match()
                    .then_some(Matched::Regex(captures, path))
            }
            Self::Glob { pattern, stars: 1 } => {
                let (first, last) = pattern.split_once('*')?;
                let fits = path.len() >= first.len() + last.len()
                    && path.starts_with(first)
                    && path.ends_with(last);
                fits.then(|| Matched::Glob(Some(&path[first.len()..path.len() - last.len()])))
            }
            Self::Glob { pattern, .. } => glob(pattern, path).then_some(Matched::Glob(None)),
        }
    }

    /// Why the source cannot fill `placeholder`, if it cannot.
    fn check_placeholder(&self, placeholder: &Placeholder) -> Result<(), String> {
        match (self, placeholder) {
            (Self::Regex(regex), Placeholder::Group(group)) if *group >= regex.captures_len() => {
                Err(format!(
                    "the source has {} group(s)",
                    regex.captures_len() - 1
                ))
            }
            (Self::Regex(regex), Placeholder::Name(name))
                if !regex
                    .group_info()
                    .pattern_names(PatternID::ZERO)
                    .flatten()
                    .any(|n| n == name) =>
            {
                Err(format!("the source has no group named {name:?}"))
            }
            (Self::Regex(_), Placeholder::Group(_) | Placeholder::Name(_)) => Ok(()),
            (Self::Regex(_), Placeholder::Splat) => {
                Err("the source is a regex; use its groups ($1, ${name})".into())
            }
            (Self::Glob { stars: 1, .. }, Placeholder::Splat) => Ok(()),
            (Self::Glob { stars, .. }, Placeholder::Splat) => Err(format!(
                "the source has {stars} stars; :splat needs exactly one"
            )),
            (Self::Glob { .. }, _) => Err("the source is a * pattern without groups; use :splat \
                                           for its star, or a regex source (starting with ^)"
                .into()),
        }
    }
}

impl Matched<'_> {
    /// The text `placeholder` takes ("" for an optional group that did not
    /// match, or a placeholder the source does not have).
    fn value(&self, placeholder: &Placeholder) -> &str {
        match (self, placeholder) {
            (Self::Regex(captures, path), Placeholder::Group(group)) => {
                captures.get_group(*group).map_or("", |span| &path[span])
            }
            (Self::Regex(captures, path), Placeholder::Name(name)) => captures
                .get_group_by_name(name)
                .map_or("", |span| &path[span]),
            (Self::Glob(Some(splat)), Placeholder::Splat) => splat,
            _ => "",
        }
    }
}

/// A placeholder in a destination.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Placeholder {
    /// `$1`, `${1}`.
    Group(usize),
    /// `${name}`.
    Name(String),
    /// `:splat`.
    Splat,
}

/// Where in a destination a piece stands; decides how a value is encoded
/// there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Part {
    /// Scheme and host of an absolute URL.
    Authority,
    Path,
    /// From the `?` on.
    Query,
    /// From the `#` on.
    Fragment,
}

#[derive(Debug, Clone)]
enum Piece {
    /// Text as the author wrote it (`$$` already one `$`).
    Text(String),
    /// A placeholder and how it was written (for messages).
    Value(Placeholder, String),
}

/// A destination, parsed into text and placeholders. The same parser
/// serves the checks and the edges, so what a check accepts is what an
/// edge fills in.
#[derive(Debug, Clone)]
struct Template {
    pieces: Vec<(Part, Piece)>,
    /// An `http(s)://` URL (else a path on the site).
    absolute: bool,
    /// Has a `?` of its own: the visitor's query is not appended.
    has_query: bool,
    /// The byte offset of the first `$` that is no placeholder (kept as
    /// text; a check refuses it).
    stray_dollar: Option<usize>,
}

/// A filled-in destination, in three parts.
struct Filled {
    /// Up to the query: a path (one leading `/`), or scheme, host and path.
    main: String,
    /// `?...` or empty.
    query: String,
    /// `#...` or empty.
    fragment: String,
}

impl Filled {
    fn joined(self) -> String {
        self.main + &self.query + &self.fragment
    }
}

/// Whether a destination is an absolute `http://` / `https://` URL (the
/// scheme in any case).
fn is_absolute(destination: &str) -> bool {
    ["http://", "https://"].iter().any(|scheme| {
        destination
            .get(..scheme.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(scheme))
    })
}

impl Template {
    fn parse(destination: &str, absolute: bool) -> Self {
        let mut template = Self {
            pieces: Vec::new(),
            absolute,
            has_query: false,
            stray_dollar: None,
        };
        let mut part = Part::Path;
        let mut rest = destination;
        if absolute && let Some(at) = destination.find("://") {
            part = Part::Authority;
            template.text(part, &destination[..at + 3]);
            rest = &destination[at + 3..];
        }
        while let Some(c) = rest.chars().next() {
            if c == '$' {
                match dollar(rest) {
                    Some((len, Some(placeholder))) => {
                        template
                            .pieces
                            .push((part, Piece::Value(placeholder, rest[..len].to_owned())));
                        rest = &rest[len..];
                    }
                    Some((len, None)) => {
                        template.text(part, "$");
                        rest = &rest[len..];
                    }
                    None => {
                        template
                            .stray_dollar
                            .get_or_insert(destination.len() - rest.len());
                        template.text(part, "$");
                        rest = &rest[1..];
                    }
                }
                continue;
            }
            if let Some(after) = rest.strip_prefix(":splat") {
                template
                    .pieces
                    .push((part, Piece::Value(Placeholder::Splat, ":splat".into())));
                rest = after;
                continue;
            }
            part = match (part, c) {
                (Part::Authority, '/') => Part::Path,
                (Part::Authority | Part::Path, '?') => {
                    template.has_query = true;
                    Part::Query
                }
                (Part::Authority | Part::Path | Part::Query, '#') => Part::Fragment,
                (part, _) => part,
            };
            let len = c.len_utf8();
            if c.is_ascii() {
                template.text(part, &rest[..len]);
            } else {
                // Percent-encoded, so results are always ASCII (`Location`,
                // the request URI).
                let mut encoded = String::with_capacity(3 * len);
                encode_into(&mut encoded, &rest[..len], part);
                template.text(part, &encoded);
            }
            rest = &rest[len..];
        }
        template
    }

    /// Appends text to the last piece if it is text of the same part.
    fn text(&mut self, part: Part, text: &str) {
        if let Some((last, Piece::Text(last_text))) = self.pieces.last_mut()
            && *last == part
        {
            last_text.push_str(text);
        } else {
            self.pieces.push((part, Piece::Text(text.to_owned())));
        }
    }

    /// The placeholders, with how they were written.
    fn placeholders(&self) -> impl Iterator<Item = (&Placeholder, &str)> {
        self.pieces.iter().filter_map(|(_, piece)| match piece {
            Piece::Value(placeholder, raw) => Some((placeholder, raw.as_str())),
            Piece::Text(_) => None,
        })
    }

    /// The destination with every placeholder filled by `value`
    /// (percent-encoded for its part), the visitor's `query` appended if
    /// the destination has none of its own (with bytes not allowed in a URL
    /// percent-encoded), and a path's leading run of `/` and `\` cut to one
    /// `/`. `None` once it gets longer than [`MAX_PATH_LEN`] (the visitor's
    /// query not counted).
    fn fill<'v>(
        &self,
        value: impl Fn(&Placeholder) -> &'v str,
        query: Option<&str>,
    ) -> Option<Filled> {
        let mut filled = Filled {
            main: String::new(),
            query: String::new(),
            fragment: String::new(),
        };
        for (part, piece) in &self.pieces {
            if filled.main.len() + filled.query.len() + filled.fragment.len() > MAX_PATH_LEN {
                return None;
            }
            let out = match part {
                Part::Authority | Part::Path => &mut filled.main,
                Part::Query => &mut filled.query,
                Part::Fragment => &mut filled.fragment,
            };
            match piece {
                Piece::Text(text) => out.push_str(text),
                Piece::Value(placeholder, _) => encode_into(out, value(placeholder), *part),
            }
        }
        if filled.main.len() + filled.query.len() + filled.fragment.len() > MAX_PATH_LEN {
            return None;
        }
        if !self.absolute {
            let rest = filled.main.trim_start_matches(['/', '\\']);
            if !filled.main.starts_with('/') || rest.len() + 1 != filled.main.len() {
                filled.main = format!("/{rest}");
            }
        }
        if !self.has_query
            && let Some(query) = query.filter(|query| !query.is_empty())
        {
            filled.query = String::with_capacity(query.len() + 1);
            filled.query.push('?');
            for b in query.bytes() {
                if b.is_ascii_graphic() {
                    filled.query.push(b as char);
                } else {
                    filled.query.push_str(&format!("%{b:02X}"));
                }
            }
        }
        Some(filled)
    }
}

/// The placeholder at the start of `rest` (which starts with `$`) and its
/// length: `$$` (a literal `$`: `None`), `$` and digits (all of them),
/// `${digits}` or `${name}`. `None` when the `$` starts none of these.
fn dollar(rest: &str) -> Option<(usize, Option<Placeholder>)> {
    let after = &rest[1..];
    if after.starts_with('$') {
        return Some((2, None));
    }
    let group = |digits: &str| Placeholder::Group(digits.parse().unwrap_or(usize::MAX));
    let digits = after.len() - after.trim_start_matches(|c: char| c.is_ascii_digit()).len();
    if digits > 0 {
        return Some((1 + digits, Some(group(&after[..digits]))));
    }
    let inner = after.strip_prefix('{')?;
    let (inner, _) = inner.split_once('}')?;
    if inner.is_empty() {
        return None;
    }
    let placeholder = if inner.bytes().all(|b| b.is_ascii_digit()) {
        group(inner)
    } else {
        Placeholder::Name(inner.to_owned())
    };
    Some((inner.len() + 3, Some(placeholder)))
}

/// Appends `value` percent-encoded for `part`: as
/// [`crate::resolve::encode_path`] does in a path and a fragment (`/` and
/// sub-delimiters stay), also `&`, `=` and `+` in a query, and everything
/// but letters, digits and `-._~` in a host, so a value cannot end the
/// host or add one.
fn encode_into(out: &mut String, value: &str, part: Part) {
    for b in value.bytes() {
        let keep = b.is_ascii_alphanumeric()
            || b"-._~".contains(&b)
            || match part {
                Part::Authority => false,
                Part::Path | Part::Fragment => b"/!$&'()*+,;=:@".contains(&b),
                Part::Query => b"/!$'()*,;:@".contains(&b),
            };
        if keep {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn redirect(source: &str, destination: &str) -> Redirect {
        Redirect {
            source: source.into(),
            destination: destination.into(),
            permanent: false,
            status: None,
        }
    }

    fn rewrite(source: &str, destination: &str) -> Rewrite {
        Rewrite {
            source: source.into(),
            destination: destination.into(),
        }
    }

    fn rules(redirects: &[Redirect], rewrites: &[Rewrite]) -> PathRules {
        check(redirects, rewrites, &[]).unwrap();
        PathRules::compile(redirects, rewrites).unwrap()
    }

    /// The `Location` for `path` (with an optional `?query`).
    fn location(rules: &PathRules, path: &str) -> Option<String> {
        let (path, query) = match path.split_once('?') {
            Some((path, query)) => (path, Some(query)),
            None => (path, None),
        };
        rules.redirect(path, query).map(|to| to.location)
    }

    fn check_err(redirects: &[Redirect], rewrites: &[Rewrite]) -> String {
        check(redirects, rewrites, &["example.com".into()]).unwrap_err()
    }

    #[test]
    fn first_match_wins() {
        let rules = rules_unchecked(&[
            redirect("/a", "/first"),
            redirect("/*", "/second"),
            redirect("/a", "/third"),
        ]);
        assert_eq!(location(&rules, "/a").as_deref(), Some("/first"));
        assert_eq!(location(&rules, "/b").as_deref(), Some("/second"));
        assert!(!rules.is_empty());
        assert_eq!(rules.redirects().len(), 3);
        assert!(PathRules::default().redirect("/a", None).is_none());
    }

    #[test]
    fn regex_captures() {
        let rules = rules(
            &[
                redirect("^/price/(.*)$", "/cost/$1$$"),
                redirect(r"^/(?<slug>\w+)/(\d+)$", "/posts/${slug}?id=$2&page=${2}"),
                redirect(
                    r"^/blog/(?<year>\d{4})/(?<month>\d{2})/(?<slug>[^/]+)/?$",
                    "/$1/$2/${slug}",
                ),
                redirect("^/opt(/x)?/(y)$", "/o$1-$2"),
                redirect("^/zero/.*$", "/z$0"),
            ],
            &[],
        );
        assert_eq!(
            location(&rules, "/hello/42").as_deref(),
            Some("/posts/hello?id=42&page=42")
        );
        assert_eq!(
            location(&rules, "/blog/2026/12/post/").as_deref(),
            Some("/2026/12/post")
        );
        // `$$` = `$`; `$1a` would be group 1 and then `a`.
        assert_eq!(location(&rules, "/price/5").as_deref(), Some("/cost/5$"));
        // An optional group that did not match is empty.
        assert_eq!(location(&rules, "/opt/y").as_deref(), Some("/o-y"));
        assert_eq!(location(&rules, "/opt/x/y").as_deref(), Some("/o/x-y"));
        assert_eq!(location(&rules, "/zero/a").as_deref(), Some("/z/zero/a"));
        // Unicode classes.
        assert_eq!(
            location(&rules, "/héllo/٤٢").as_deref(),
            Some("/posts/h%C3%A9llo?id=%D9%A4%D9%A2&page=%D9%A4%D9%A2")
        );
        let rules = rules_unchecked(&[redirect("^/a/(.)(.*)$", "/b/$1a$2")]);
        assert_eq!(location(&rules, "/a/xyz").as_deref(), Some("/b/xayz"));
        let rules = rules_unchecked(&[redirect("^/a/(.*)$", "/b/$10")]);
        // Greedy digits: group 10, which this source does not have.
        assert_eq!(location(&rules, "/a/x").as_deref(), Some("/b/"));
    }

    fn rules_unchecked(redirects: &[Redirect]) -> PathRules {
        PathRules::compile(redirects, &[]).unwrap()
    }

    /// A leading `^` does not anchor every alternative, nor in multi-line
    /// mode; a match counts only from the start of the path.
    #[test]
    fn regex_matches_from_the_start_only() {
        let rules = rules(
            &[
                redirect("^/a$|/b$", "/ab"),
                redirect("^/never|(?m)^/c$", "/c2"),
            ],
            &[],
        );
        assert_eq!(location(&rules, "/a").as_deref(), Some("/ab"));
        assert_eq!(location(&rules, "/b").as_deref(), Some("/ab"));
        assert_eq!(location(&rules, "/x/b"), None);
        assert_eq!(location(&rules, "/x\n/c"), None);
        assert_eq!(location(&rules, "/c").as_deref(), Some("/c2"));
        // Without a leading `^` a source is a * pattern, never a regex.
        assert!(check_err(&[redirect("(?m)^/c", "/c2")], &[]).contains("must start with / or *"));
    }

    #[test]
    fn globs_and_splat() {
        let rules = rules(
            &[
                redirect("/docs/*", "/handbook/:splat"),
                redirect("*.php", "/legacy:splat"),
                redirect("/a/*/b/*", "/ab"),
                redirect("/exact", "/other"),
                redirect("/both/*", "https://example.org/:splat/:splat"),
            ],
            &[],
        );
        assert_eq!(
            location(&rules, "/docs/a/b.html").as_deref(),
            Some("/handbook/a/b.html")
        );
        assert_eq!(location(&rules, "/docs/").as_deref(), Some("/handbook/"));
        assert_eq!(location(&rules, "/x/y.php").as_deref(), Some("/legacy/x/y"));
        assert_eq!(location(&rules, "/a/1/b/2").as_deref(), Some("/ab"));
        assert_eq!(location(&rules, "/exact").as_deref(), Some("/other"));
        assert_eq!(location(&rules, "/exact/"), None);
        assert_eq!(location(&rules, "/docs"), None);
        assert_eq!(
            location(&rules, "/both/x").as_deref(),
            Some("https://example.org/x/x")
        );
    }

    #[test]
    fn queries() {
        let rules = rules(
            &[
                redirect("/keep", "/kept"),
                redirect("/own", "/owned?a=1"),
                redirect("/empty-own", "/e?"),
                redirect("/frag", "/f#top"),
                redirect("/abs", "https://example.org/x#top"),
                redirect("/abs-own", "https://example.org/x?b=2#top"),
            ],
            &[rewrite("/r", "/served"), rewrite("/r-own", "/served?c=3")],
        );
        assert_eq!(
            location(&rules, "/keep?x=1&y").as_deref(),
            Some("/kept?x=1&y")
        );
        assert_eq!(location(&rules, "/keep?").as_deref(), Some("/kept"));
        assert_eq!(location(&rules, "/keep").as_deref(), Some("/kept"));
        assert_eq!(location(&rules, "/own?x=1").as_deref(), Some("/owned?a=1"));
        assert_eq!(location(&rules, "/empty-own?x=1").as_deref(), Some("/e?"));
        assert_eq!(location(&rules, "/frag?x=1").as_deref(), Some("/f?x=1#top"));
        assert_eq!(
            location(&rules, "/abs?x=1").as_deref(),
            Some("https://example.org/x?x=1#top")
        );
        assert_eq!(
            location(&rules, "/abs-own?x=1").as_deref(),
            Some("https://example.org/x?b=2#top")
        );
        let rewritten = rules.rewrite("/r", Some("q=1")).unwrap();
        assert_eq!(rewritten.path_and_query, "/served?q=1");
        assert_eq!(rewritten.path.as_deref(), Some("/served"));
        let rewritten = rules.rewrite("/r-own", Some("q=1")).unwrap();
        assert_eq!(rewritten.path_and_query, "/served?c=3");
    }

    #[test]
    fn captures_are_encoded() {
        let rules = rules(
            &[
                redirect("^/p/(.*)$", "/new/$1?from=$1#$1"),
                redirect("/g/*", "/x/:splat"),
            ],
            &[rewrite("^/r/(.*)$", "/s/$1?q=$1")],
        );
        // What the path decoded to (`normalize_path`): `?`, `#`, space,
        // `%`, non-ASCII; `/` and sub-delimiters stay in the path, `&`, `=`,
        // `+` not in the query.
        let to = rules.redirect("/p/a?b#c d%é/&=+", None).unwrap();
        assert_eq!(
            to.location,
            "/new/a%3Fb%23c%20d%25%C3%A9/&=+?from=a%3Fb%23c%20d%25%C3%A9/%26%3D%2B#a%3Fb%23c%20d%\
             25%C3%A9/&=+"
        );
        assert_eq!(rules.redirect("/g/a b", None).unwrap().location, "/x/a%20b");
        // Literal `%xx` the author wrote stays as written; non-ASCII the
        // author wrote is encoded, so results are always ASCII.
        let redirects = [
            redirect("/l", "/a%20b/%C3%A9?x=%2F"),
            redirect("/u", "/über?q=ä#ö"),
        ];
        let rewrites = [rewrite("/r", "/über?q=ä")];
        check(&redirects, &rewrites, &[]).unwrap();
        let literal = PathRules::compile(&redirects, &rewrites).unwrap();
        assert_eq!(
            location(&literal, "/l").as_deref(),
            Some("/a%20b/%C3%A9?x=%2F")
        );
        assert_eq!(
            location(&literal, "/u").as_deref(),
            Some("/%C3%BCber?q=%C3%A4#%C3%B6")
        );
        let rewritten = literal.rewrite("/r", None).unwrap();
        assert_eq!(rewritten.path_and_query, "/%C3%BCber?q=%C3%A4");
        assert_eq!(rewritten.path.as_deref(), Some("/über"));
        let rewritten = rules.rewrite("/r/a b&c", None).unwrap();
        assert_eq!(rewritten.path_and_query, "/s/a%20b&c?q=a%20b%26c");
        assert_eq!(rewritten.path.as_deref(), Some("/s/a b&c"));
    }

    /// A placeholder in the scheme or host could make a URL on another host
    /// (`https://example.com$1` with `.evil.com`): refused, and skipped by
    /// an edge.
    #[test]
    fn placeholders_only_after_the_host() {
        for (source, destination) in [
            ("^/go(.*)$", "https://example.com$1"),
            ("^/h/([^/]*)$", "https://${1}.example.org/"),
            ("/*", "https://new.example.com:splat"),
            ("^/(.*)$", "http://$1/"),
            ("^/(.*)$", "https://u$1@example.com/"),
        ] {
            let bad = redirect(source, destination);
            let err = check_err(std::slice::from_ref(&bad), &[]);
            assert!(
                err.contains("placeholders can only be used after the host"),
                "{destination}: {err}"
            );
            let (rules, skipped) = PathRules::compile_lenient(std::slice::from_ref(&bad), &[]);
            assert_eq!(skipped.len(), 1, "{destination}");
            assert!(rules.redirect("/go.evil.com", None).is_none());
        }
        // After the host is fine: path, query, fragment.
        let rules = rules(
            &[
                redirect("^/go(.*)$", "https://example.com/$1"),
                redirect("^/q(.*)$", "https://example.com?x=$1"),
                redirect("^/f(.*)$", "https://example.com#$1"),
            ],
            &[],
        );
        assert_eq!(
            location(&rules, "/go.evil.com").as_deref(),
            Some("https://example.com/.evil.com")
        );
        assert_eq!(
            location(&rules, "/q.evil.com/&").as_deref(),
            Some("https://example.com?x=.evil.com/%26")
        );
        assert_eq!(
            location(&rules, "/f.evil.com").as_deref(),
            Some("https://example.com#.evil.com")
        );
    }

    #[test]
    fn filled_destinations_are_bounded() {
        let many = |n: usize| format!("/{}", "$1/".repeat(n));
        check(&[redirect("^/big/(.*)$", &many(16))], &[], &[]).unwrap();
        let err = check_err(&[redirect("^/big/(.*)$", &many(17))], &[]);
        assert!(err.contains("17 placeholders; at most 16"), "{err}");
        let err = check_err(&[], &[rewrite("/big/*", &many(17).replace("$1", ":splat"))]);
        assert!(err.contains("17 placeholders; at most 16"), "{err}");
        // Longer than MAX_PATH_LEN once filled: that rule does not match,
        // the next one may.
        let rules = rules(
            &[
                redirect("^/big/(.*)$", &many(16)),
                redirect("/big/*", "/fallback"),
            ],
            &[
                rewrite("^/big/(.*)$", &many(16)),
                rewrite("/big/*", "/fallback"),
            ],
        );
        let short = format!("/big/{}", "a".repeat(100));
        let long = format!("/big/{}", "a".repeat(600));
        assert_eq!(location(&rules, &short).unwrap().len(), 1 + 16 * 101);
        assert_eq!(location(&rules, &long).as_deref(), Some("/fallback"));
        assert_eq!(
            rules.rewrite(&short, None).unwrap().path_and_query.len(),
            1 + 16 * 101
        );
        assert_eq!(
            rules.rewrite(&long, None).unwrap().path_and_query,
            "/fallback"
        );
        // The visitor's query does not count.
        let query = "q".repeat(MAX_PATH_LEN);
        let to = rules.redirect(&short, Some(&query)).unwrap();
        assert_eq!(to.location.len(), 1 + 16 * 101 + 1 + MAX_PATH_LEN);
    }

    /// The visitor's query as sent may hold raw bytes that may not stand in
    /// a `Location` or request URI; they are encoded, the rest stays.
    #[test]
    fn visitor_query_is_encoded() {
        let rules = rules(&[redirect("/old", "/new")], &[rewrite("/r", "/s")]);
        assert_eq!(
            rules
                .redirect("/old", Some("q=é x\u{1}&a=%20+"))
                .unwrap()
                .location,
            "/new?q=%C3%A9%20x%01&a=%20+"
        );
        assert_eq!(
            rules.rewrite("/r", Some("q=é")).unwrap().path_and_query,
            "/s?q=%C3%A9"
        );
        assert!(
            http::HeaderValue::from_str(&rules.redirect("/old", Some("ü")).unwrap().location)
                .is_ok()
        );
    }

    /// Each regex source's compiled memory counts against
    /// [`REGEX_SITE_BUDGET`].
    #[test]
    fn regex_budget_per_site() {
        let source = r"^/(?<slug>\w+)/(\d+)$";
        let Ok(Matcher::Regex(one)) = Matcher::compile(source) else {
            panic!("compiles");
        };
        let fit = REGEX_SITE_BUDGET / one.memory_usage();
        assert!((2..=50).contains(&fit), "{fit}");
        let regexes =
            |n: usize| -> Vec<Redirect> { (0..n).map(|_| redirect(source, "/x")).collect() };
        check(&regexes(fit), &[], &[]).unwrap();
        let mut over = regexes(fit + 1);
        let err = check_err(&over, &[]);
        assert!(err.starts_with(&format!("redirect {} (", fit + 1)), "{err}");
        assert!(
            err.contains("the regex sources of a site may take 4096 KiB"),
            "{err}"
        );
        // * patterns do not count; an edge skips only what is over.
        over.push(redirect("/a/*", "/b/:splat"));
        let (rules, skipped) = PathRules::compile_lenient(&over, &[]);
        assert_eq!(skipped.len(), 1, "{skipped:?}");
        assert_eq!(location(&rules, "/a/c").as_deref(), Some("/b/c"));
        // Rewrites share the budget.
        let rewrites: Vec<Rewrite> = (0..=fit).map(|_| rewrite(source, "/x")).collect();
        let err = check_err(&[], &rewrites);
        assert!(err.starts_with(&format!("rewrite {} (", fit + 1)), "{err}");
    }

    #[test]
    fn statuses() {
        let status = |permanent: bool, status: Option<u16>| {
            let redirect = Redirect {
                permanent,
                status,
                ..redirect("/a", "/b")
            };
            rules(&[redirect], &[])
                .redirect("/a", None)
                .unwrap()
                .status
                .as_u16()
        };
        assert_eq!(status(false, None), 307);
        assert_eq!(status(true, None), 308);
        for code in [301, 302, 303, 307, 308] {
            assert_eq!(status(true, Some(code)), code);
        }
        for code in [200, 304, 404, 999] {
            let bad = Redirect {
                status: Some(code),
                ..redirect("/a", "/b")
            };
            let err = check_err(std::slice::from_ref(&bad), &[]);
            assert!(
                err.contains(&format!("status {code} is not one of")),
                "{err}"
            );
            assert!(err.starts_with("redirect 1 (\"/a\"): "), "{err}");
            // An edge skips it.
            let (rules, skipped) = PathRules::compile_lenient(&[bad], &[]);
            assert_eq!(skipped.len(), 1);
            assert!(rules.redirect("/a", None).is_none());
        }
    }

    /// A capture cannot turn a path on the site into a URL on another
    /// host (`//evil.com`, `/\evil.com`).
    #[test]
    fn open_redirect_guard() {
        let rules = rules(
            &[redirect("^/(.*)/$", "/$1"), redirect("/s/*", "/:splat")],
            &[rewrite("^/r/(.*)$", "/$1")],
        );
        assert_eq!(
            location(&rules, "//evil.com/").as_deref(),
            Some("/evil.com")
        );
        assert_eq!(
            location(&rules, "////evil.com/").as_deref(),
            Some("/evil.com")
        );
        assert_eq!(
            location(&rules, "/s//evil.com").as_deref(),
            Some("/evil.com")
        );
        // A backslash from a capture is encoded, and never starts a path.
        assert_eq!(
            location(&rules, "/\\evil.com/").as_deref(),
            Some("/%5Cevil.com")
        );
        assert_eq!(location(&rules, "/a/b/").as_deref(), Some("/a/b"));
        let rewritten = rules.rewrite("/r//evil.com", Some("x")).unwrap();
        assert_eq!(rewritten.path_and_query, "/evil.com?x");
        // The same for destinations the API check refuses, which an edge may still hold.
        let unchecked =
            rules_unchecked(&[redirect("/x", "//evil.com"), redirect("/y", "/\\evil.com")]);
        assert_eq!(location(&unchecked, "/x").as_deref(), Some("/evil.com"));
        assert_eq!(location(&unchecked, "/y").as_deref(), Some("/evil.com"));
    }

    #[test]
    fn rewrites() {
        let rules = rules(
            &[redirect("/old", "/new")],
            &[
                rewrite("/a", "/b"),
                rewrite("/b", "/c"),
                rewrite("/old", "/never"),
            ],
        );
        // Applied once: `/a` serves `/b`, not `/c`.
        let rewritten = rules.rewrite("/a", None).unwrap();
        assert_eq!(rewritten.path_and_query, "/b");
        assert_eq!(rewritten.path.as_deref(), Some("/b"));
        assert_eq!(rules.rewrite("/b", None).unwrap().path_and_query, "/c");
        assert!(rules.rewrite("/c", None).is_none());
        // A dot segment once decoded: the edge refuses it.
        let rules_dot = rules_unchecked_rw(&[rewrite("^/dot/(.*)$", "/x/$1")]);
        let rewritten = rules_dot.rewrite("/dot/..", None).unwrap();
        assert_eq!(rewritten.path_and_query, "/x/..");
        assert_eq!(rewritten.path, None);
        // What the edge decoded once is encoded again, never decoded twice.
        let rewritten = rules_dot.rewrite("/dot/%2e%2e", None).unwrap();
        assert_eq!(rewritten.path_and_query, "/x/%252e%252e");
        assert_eq!(rewritten.path.as_deref(), Some("/x/%2e%2e"));
    }

    fn rules_unchecked_rw(rewrites: &[Rewrite]) -> PathRules {
        PathRules::compile(&[], rewrites).unwrap()
    }

    #[test]
    fn lenient_compile_skips_bad_rules() {
        let redirects = [
            redirect("^/a(", "/x"),
            redirect("/b", "/y"),
            redirect("nope", "/z"),
            redirect("/c", "ftp://x"),
        ];
        let rewrites = [rewrite("/d", "https://x/"), rewrite("/e", "/f")];
        let (rules, skipped) = PathRules::compile_lenient(&redirects, &rewrites);
        assert_eq!(skipped.len(), 4, "{skipped:?}");
        assert!(
            skipped[0].starts_with("redirect 1 (\"^/a(\"): "),
            "{}",
            skipped[0]
        );
        assert!(
            skipped[1].starts_with("redirect 3 (\"nope\"): "),
            "{}",
            skipped[1]
        );
        assert!(
            skipped[2].starts_with("redirect 4 (\"/c\"): "),
            "{}",
            skipped[2]
        );
        assert!(
            skipped[3].starts_with("rewrite 1 (\"/d\"): "),
            "{}",
            skipped[3]
        );
        assert_eq!(location(&rules, "/b").as_deref(), Some("/y"));
        assert_eq!(rules.rewrite("/e", None).unwrap().path_and_query, "/f");
        // All rules as given, skipped ones too; equality compares them.
        assert_eq!(rules.redirects(), &redirects);
        assert_eq!(rules.rewrites(), &rewrites);
        assert_eq!(rules, PathRules::compile_lenient(&redirects, &rewrites).0);
        assert_ne!(rules, PathRules::default());
        // Strict: the first bad rule is the error.
        let err = PathRules::compile(&redirects, &rewrites).unwrap_err();
        assert!(err.starts_with("redirect 1 (\"^/a(\"): "), "{err}");
        // Placeholders the source lacks or a bad `$` do not keep a rule
        // from an edge: a stray `$` stays text, a missing value is empty.
        let rules = rules_unchecked(&[
            redirect("/a", "/b/$x/${"),
            redirect("/c/*", "/d/$1/${n}/:splat"),
        ]);
        assert_eq!(location(&rules, "/a").as_deref(), Some("/b/$x/${"));
        assert_eq!(location(&rules, "/c/z").as_deref(), Some("/d///z"));
    }

    #[test]
    fn source_checks() {
        let err = check_err(&[redirect("^/a(", "/x")], &[]);
        assert!(err.starts_with("redirect 1 (\"^/a(\"): "), "{err}");
        assert!(err.contains("unclosed group"), "{err}");
        // Refused by the size limit, quickly.
        for source in [r"^(a{100}){100}", r"^\w{1000}{1000}"] {
            let err = check_err(&[redirect(source, "/x")], &[]);
            assert!(err.contains("too big once compiled"), "{err}");
        }
        // Realistic Unicode sources fit.
        for source in [
            r"^/(?<slug>\w+)/(\d+)$",
            r"^/blog/(?<year>\d{4})/(?<month>\d{2})/(?<slug>[^/]+)/?$",
            r"^/(?<a>\w+)/(?<b>\w+)/(?<c>\w+)/(?<d>\w+)$",
            r"^/\p{L}+/\p{N}+$",
        ] {
            check(&[redirect(source, "/x")], &[], &[]).unwrap();
        }
        let nested = format!("^{}a{}", "(".repeat(60), ")".repeat(60));
        assert!(check_err(&[redirect(&nested, "/x")], &[]).contains("nest"));
        let long = format!("^/{}", "a".repeat(MAX_SOURCE_LEN));
        assert!(check_err(&[redirect(&long, "/x")], &[]).contains("longer than 1024"));
        assert!(check_err(&[redirect("^/a\tb", "/x")], &[]).contains("control"));
        // * patterns: as for routes and cache rules.
        assert!(check_err(&[redirect("a/*", "/x")], &[]).contains("must start with / or *"));
        assert!(check_err(&[redirect("/a?b=1", "/x")], &[]).contains("query"));
        assert!(check_err(&[], &[rewrite("/*/*/*/*/*/*/*/*/*", "/x")]).contains("stars"));
    }

    #[test]
    fn counts() {
        let many: Vec<Redirect> = (0..=MAX_REDIRECTS)
            .map(|i| redirect(&format!("/{i}"), "/x"))
            .collect();
        check(&many[..MAX_REDIRECTS], &[], &[]).unwrap();
        assert!(check_err(&many, &[]).contains("at most 100"));
        let many: Vec<Rewrite> = (0..=MAX_REWRITES)
            .map(|i| rewrite(&format!("/{i}"), "/x"))
            .collect();
        check(&[], &many[..MAX_REWRITES], &[]).unwrap();
        assert!(check_err(&[], &many).contains("at most 100"));
    }

    #[test]
    fn placeholder_checks() {
        let cases = [
            (
                redirect("^/(a)$", "/$2"),
                "uses $2, but the source has 1 group(s)",
            ),
            (
                redirect("^/(a)$", "/${2}"),
                "uses ${2}, but the source has 1 group(s)",
            ),
            (
                redirect("^/(?<x>a)$", "/${slug}"),
                "no group named \"slug\"",
            ),
            (redirect("^/(a)$", "/:splat"), "the source is a regex"),
            (
                redirect("/a/*/*", "/:splat"),
                "has 2 stars; :splat needs exactly one",
            ),
            (redirect("/a", "/:splat"), "has 0 stars"),
            (redirect("/a/*", "/$1"), "a * pattern without groups"),
            (redirect("/a/*", "/${name}"), "a * pattern without groups"),
            (redirect("/a", "/$x"), "use $$ for a literal $"),
            (redirect("/a", "/b$"), "use $$ for a literal $"),
            (redirect("/a", "/b${1"), "use $$ for a literal $"),
            (redirect("/a", "/b${}"), "use $$ for a literal $"),
        ];
        for (rule, want) in cases {
            let err = check_err(std::slice::from_ref(&rule), &[]);
            assert!(err.contains(want), "{rule:?}: {err}");
            let err = check_err(&[], &[rewrite(&rule.source, &rule.destination)]);
            assert!(err.contains(want), "rewrite {rule:?}: {err}");
        }
        let err = check_err(&[redirect("/a", "/b$x")], &[]);
        assert!(err.contains("at byte 2"), "{err}");
        // Good ones.
        check(
            &[
                redirect("^/(a)(?<n>b)?$", "/$0/$1/${2}/${n}/$$1"),
                redirect("/a/*", "/:splat?p=$$"),
            ],
            &[],
            &[],
        )
        .unwrap();
    }

    #[test]
    fn destination_checks() {
        let redirect_cases = [
            ("//x.example.org/a", "single /"),
            ("/\\x.example.org", "single /"),
            (
                "ftp://x.example.org/",
                "must be a path starting with / or an absolute",
            ),
            ("x/y", "must be a path starting with /"),
            ("https:///x", "no valid URL"),
            ("/a b", "spaces or control characters"),
            ("/a\nb", "spaces or control characters"),
            ("/a<b", "no valid path"),
            ("/a/../b", ". or .. segment"),
        ];
        for (destination, want) in redirect_cases {
            let err = check(&[redirect("/s", destination)], &[], &[])
                .err()
                .unwrap_or_else(|| panic!("{destination} passes"));
            assert!(err.contains(want), "{destination}: {err}");
        }
        let long = format!("/{}", "a".repeat(MAX_DESTINATION_LEN));
        assert!(check_err(&[redirect("/s", &long)], &[]).contains("longer than 2048"));
        let rewrite_cases = [
            ("https://x.example.org/a", "must be a path on the site"),
            ("//x.example.org/a", "single /"),
            ("/a#top", "#fragment"),
            ("a", "must be a path on the site"),
        ];
        for (destination, want) in rewrite_cases {
            let err = check_err(&[], &[rewrite("/s", destination)]);
            assert!(err.starts_with("rewrite 1 (\"/s\"): "), "{err}");
            assert!(err.contains(want), "{destination}: {err}");
        }
        // Good ones.
        check(
            &[
                redirect("/a", "https://example.org"),
                redirect("/b", "HTTP://Example.ORG:8080/x?y=1#z"),
                redirect("/c/*", "https://example.org/:splat"),
                redirect("/d", "/e?x=%20#f"),
            ],
            &[rewrite("/f", "/g?h=1"), rewrite("/i", "/j/é")],
            &["example.com".into()],
        )
        .unwrap();
    }

    #[test]
    fn loops_are_refused_with_the_chain() {
        let err = check_err(&[redirect("/a", "/b"), redirect("/b", "/a")], &[]);
        assert_eq!(err, "redirect 1 (\"/a\"): redirect loop: /a -> /b -> /a");
        let err = check_err(&[redirect("/*", "/en/:splat")], &[]);
        assert!(
            err.starts_with(
                "redirect 1 (\"/*\"): more than 10 redirects in a row: /x -> /en/x -> /en/en/x"
            ),
            "{err}"
        );
        assert!(err.ends_with(" -> ..."), "{err}");
        // Rules match the path only: a new query does not end it.
        let err = check_err(&[redirect("/a", "/a?x=1")], &[]);
        assert!(
            err.contains("redirect loop: /a -> /a?x=1 (rules match the path only"),
            "{err}"
        );
        // Digits only: the sample `1` finds it where `x` does not.
        let err = check_err(
            &[
                redirect(r"^/(\d+)$", "/items/$1"),
                redirect("^/items/(.*)$", "/$1"),
            ],
            &[],
        );
        assert!(err.starts_with("redirect 1 (\"^/(\\\\d+)$\"): "), "{err}");
        assert!(
            err.ends_with("redirect loop: /items/1 -> /1 -> /items/1"),
            "{err}"
        );
        // A regex starts at its destination.
        let err = check_err(
            &[
                redirect("^/a/(.*)$", "/b/$1"),
                redirect("/b/*", "/a/:splat"),
            ],
            &[],
        );
        assert!(err.contains("redirect loop: /b/x -> /a/x -> /b/x"), "{err}");
        // The way an edge would go: `/en/*` comes first and leaves the
        // site, so this is fine.
        check(
            &[
                redirect("/en/*", "https://example.org/en/:splat"),
                redirect("/*", "/en/:splat"),
            ],
            &[],
            &[],
        )
        .unwrap();
        // A trailing-slash rule that ends: `/a/` -> `/a`.
        check(&[redirect("^/(.+)/$", "/$1")], &[], &[]).unwrap();
    }

    #[test]
    fn ten_hops_are_fine_eleven_are_not() {
        let chain = |hops: usize| -> Vec<Redirect> {
            (1..=hops)
                .map(|i| redirect(&format!("/{i}"), &format!("/{}", i + 1)))
                .collect()
        };
        check(&chain(10), &[], &[]).unwrap();
        let err = check_err(&chain(11), &[]);
        assert_eq!(
            err,
            "redirect 1 (\"/1\"): more than 10 redirects in a row: /1 -> /2 -> /3 -> /4 -> /5 -> \
             /6 -> /7 -> /8 -> /9 -> /10 -> /11 -> /12 -> ..."
        );
        // The same with absolute URLs on the site.
        let absolute = |hops: usize| -> Vec<Redirect> {
            (1..=hops)
                .map(|i| {
                    redirect(
                        &format!("/{i}"),
                        &format!("https://www.example.com/{}", i + 1),
                    )
                })
                .collect()
        };
        let hostnames = ["*.example.com".to_owned()];
        check(&absolute(10), &[], &hostnames).unwrap();
        assert!(check(&absolute(11), &[], &hostnames).is_err());
    }

    #[test]
    fn absolute_destinations_and_hostnames() {
        let to_other = [redirect("/*", "https://other.example.org/:splat")];
        check(&to_other, &[], &["example.com".into()]).unwrap();
        let to_self = [redirect("/*", "https://Example.COM:8443/:splat")];
        check(&to_self, &[], &["other.example.org".into()]).unwrap();
        let err = check(&to_self, &[], &["example.com".into()]).unwrap_err();
        assert!(
            err.contains("redirect loop: /x -> https://Example.COM:8443/x"),
            "{err}"
        );
        // A wildcard name covers exactly one label.
        let www = [redirect("/a", "https://www.example.com/a")];
        assert!(check(&www, &[], &["*.example.com".into()]).is_err());
        check(&www, &[], &["*.www.example.com".into()]).unwrap();
        check(&www, &[], &["example.com".into()]).unwrap();
        let deep = [redirect("/a", "https://a.b.example.com/a")];
        check(&deep, &[], &["*.example.com".into()]).unwrap();
        // A hop off the site ends the chain.
        check(
            &[
                redirect("/a", "/b"),
                redirect("/b", "https://example.net/a"),
            ],
            &[],
            &["example.com".into()],
        )
        .unwrap();
    }

    fn test(path: &str, redirect: Option<&str>, rewrite: Option<&str>) -> RuleTest {
        RuleTest {
            path: path.into(),
            redirect: redirect.map(Into::into),
            rewrite: rewrite.map(Into::into),
        }
    }

    #[test]
    fn tests_pass_and_fail() {
        let rules = rules(
            &[redirect("/old/*", "/new/:splat")],
            &[
                rewrite("/docs/*", "/handbook/:splat"),
                rewrite("/old/x", "/never"),
            ],
        );
        run_tests(
            &rules,
            &[
                test("/old/a?x=1", Some("/new/a?x=1"), None),
                test("/old/a%20b", Some("/new/a%20b"), None),
                test("/docs/intro", None, Some("/handbook/intro")),
                test("/docs/intro?q", None, Some("/handbook/intro?q")),
                test("/about", None, None),
            ],
        )
        .unwrap();
        let err = run_tests(
            &rules,
            &[
                test("/old/a", Some("/new/b"), None),
                test("/old/x", None, Some("/never")),
                test("/docs/a", None, None),
                test("/about", Some("/x"), None),
                test("/a", Some("/x"), Some("/y")),
                test("/a/../b", None, None),
                test("about", None, None),
                test("/fine", None, None),
            ],
        )
        .unwrap_err();
        let want = [
            "7 of 8 tests failed:",
            "  \"/old/a\": expected a redirect to \"/new/b\", got a redirect to \"/new/a\"",
            "  \"/old/x\": expected a rewrite to \"/never\", got a redirect to \"/new/x\"",
            "  \"/docs/a\": expected neither a redirect nor a rewrite, got a rewrite to \
             \"/handbook/a\"",
            "  \"/about\": expected a redirect to \"/x\", got neither a redirect nor a rewrite",
            "  \"/a\": sets both \"redirect\" and \"rewrite\"; a path gets one of them",
            "  \"/a/../b\": has a . or .. segment once decoded (edges refuse such a request)",
            "  \"about\": not a URL path (starts with /, may have a ?query, no #fragment)",
        ];
        assert_eq!(err, want.join("\n"));
        let many: Vec<RuleTest> = (0..=MAX_TESTS).map(|_| test("/", None, None)).collect();
        run_tests(&rules, &many[..MAX_TESTS]).unwrap();
        assert!(
            run_tests(&rules, &many)
                .unwrap_err()
                .contains("at most 100")
        );
    }

    #[test]
    fn redirect_json() {
        let json = serde_json::to_string(&redirect("/a", "/b")).unwrap();
        assert_eq!(
            json,
            r#"{"source":"/a","destination":"/b","permanent":false}"#
        );
        let with_status = Redirect {
            status: Some(301),
            ..redirect("/a", "/b")
        };
        let json = serde_json::to_string(&with_status).unwrap();
        assert_eq!(
            json,
            r#"{"source":"/a","destination":"/b","permanent":false,"status":301}"#
        );
        assert_eq!(
            serde_json::from_str::<Redirect>(&json).unwrap(),
            with_status
        );
        // Lenient for the sync: defaults and unknown keys.
        let parsed: Redirect =
            serde_json::from_str(r#"{"source":"/a","destination":"/b","later":1}"#).unwrap();
        assert_eq!(parsed, redirect("/a", "/b"));
    }
}
