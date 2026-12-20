//! Pages the edge answers itself when it cannot serve a request: unknown
//! host, origin not connected, origin down, slow, not allowed or with
//! broken TLS; and when the site's access rules refuse a request.
//!
//! Browsers (`Accept: text/html`) get a small self-contained HTML page with a
//! visitor -> edge -> origin diagram that shows which hop failed; everything
//! else gets plain text. Both carry the PoP and the request ID, so a visitor
//! can quote them.

use std::{borrow::Cow, fmt::Write as _};

use http::{HeaderMap, HeaderValue, Response, StatusCode, header};
use mycel_tunnel::body::{TunnelBody, full_body};

/// What went wrong.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Problem {
    /// A request the edge cannot forward as sent: no usable Host, a body that
    /// broke off, a WebSocket handshake with a body, or no valid origin URI.
    BadRequest,
    /// A `.` or `..` segment in the (decoded) path.
    BadPath,
    /// A path longer than the edge takes.
    UriTooLong,
    /// No site has this hostname.
    UnknownHost,
    /// The site's tunnel has no agent connected (or tunnels are off).
    NotConnected,
    /// The origin refused or broke the connection.
    Unreachable,
    /// The origin did not answer in time.
    Timeout,
    /// The agent has no ingress rule for the request.
    NoRoute,
    /// The origin's address is refused by `[origins]` (private, or denied).
    AddressNotAllowed,
    /// The TLS handshake with an `https://` origin failed (525).
    TlsHandshake,
    /// The `https://` origin's certificate did not pass the check (526).
    TlsCertificate,
    /// The site's owner is paused: the origin is not asked.
    Paused,
    /// A site without an origin and without an active Pages version.
    NothingDeployed,
    /// A site without an origin whose active Pages version this edge has
    /// not fetched yet (and no earlier one ready): temporary.
    Deploying,
    /// A WebSocket handshake for a tunnel whose agent is connected to
    /// other edges only: upgrades do not go through the relay.
    WebSocketsNotRelayed,
    /// The site's access rules block the request (403).
    Blocked,
    /// The client is over a rate limit of the site's access rules (429);
    /// `retry_after` in seconds, for `Retry-After` and the page.
    RateLimited { retry_after: u64 },
    /// The site has as many upgraded (WebSocket) connections on this edge
    /// as `[websockets] max_per_site` lets it (503).
    TooManyWebSockets,
    /// Every agent session of the tunnel on this edge carries as many
    /// upgraded connections as it may (503); the tunnel itself is fine.
    TunnelWebSocketsFull,
    /// The visitor's request body did not arrive in time: the edge (or the
    /// origin) waited for it when the response timeout ran out (408).
    RequestTimeout,
}

/// State of one hop in the diagram.
#[derive(Clone, Copy)]
enum Hop {
    Ok,
    Down,
    Unknown,
}

/// What the page says about a problem.
struct Info {
    status: StatusCode,
    title: &'static str,
    explanation: &'static str,
    /// For visitors and for the site's owner (`<site>` in the owner's text
    /// stays a placeholder: visitors see it too).
    advice: (&'static str, &'static str),
    /// Visitor, edge, origin.
    hops: [Hop; 3],
    /// The origin hop's state when it is down.
    origin_label: &'static str,
    /// `warn` (the request or the setup) or `down`.
    tone: &'static str,
}

/// The visitor's request is at fault.
const REQUEST_HOPS: [Hop; 3] = [Hop::Down, Hop::Ok, Hop::Unknown];
/// The origin is at fault.
const ORIGIN_HOPS: [Hop; 3] = [Hop::Ok, Hop::Ok, Hop::Down];

impl Problem {
    pub(crate) fn status(self) -> StatusCode {
        self.info().status
    }

    /// Seconds for `Retry-After`, if the page has one.
    fn retry_after(self) -> Option<u64> {
        match self {
            Self::Deploying => Some(5),
            Self::RateLimited { retry_after } => Some(retry_after),
            Self::TooManyWebSockets | Self::TunnelWebSocketsFull => Some(10),
            _ => None,
        }
    }

    /// The page's explanation; for a rate limit it names the wait.
    fn explanation(self) -> Cow<'static, str> {
        match self {
            Self::RateLimited { retry_after } => {
                let unit = if retry_after == 1 {
                    "second"
                } else {
                    "seconds"
                };
                format!(
                    "You sent too many requests to this site. Try again in {retry_after} {unit}."
                )
                .into()
            }
            _ => self.info().explanation.into(),
        }
    }

    /// The visitor hop's state when it is down.
    fn visitor_label(self) -> &'static str {
        match self {
            Self::Blocked => "Blocked",
            Self::RateLimited { .. } => "Rate limited",
            Self::RequestTimeout => "Too slow",
            _ => "Bad request",
        }
    }

    /// Reason phrase on the page; 525 and 526 have no canonical one.
    fn reason(self) -> &'static str {
        match self {
            Self::TlsHandshake => "TLS Handshake Failed",
            Self::TlsCertificate => "Invalid Origin Certificate",
            _ => self.status().canonical_reason().unwrap_or("Error"),
        }
    }

    fn info(self) -> Info {
        match self {
            Self::BadRequest => Info {
                status: StatusCode::BAD_REQUEST,
                title: "Bad request",
                explanation: "The request did not name a valid host, so the edge cannot tell \
                              which site it is for.",
                advice: (
                    "Check the address and try again.",
                    "Clients must send a Host header.",
                ),
                hops: REQUEST_HOPS,
                origin_label: "Unknown",
                tone: "warn",
            },
            Self::BadPath => Info {
                status: StatusCode::BAD_REQUEST,
                title: "Bad request path",
                explanation: "The request's path has a `.` or `..` segment (maybe \
                              percent-encoded), which the edge does not serve.",
                advice: (
                    "Check the address and try again.",
                    "Link to paths without `.` or `..` segments.",
                ),
                hops: REQUEST_HOPS,
                origin_label: "Unknown",
                tone: "warn",
            },
            Self::UriTooLong => Info {
                status: StatusCode::URI_TOO_LONG,
                title: "Address too long",
                explanation: "The request's path is longer than the edge accepts.",
                advice: (
                    "Check the address and try again.",
                    "Keep paths under 8 KiB; long data belongs in the query or the body.",
                ),
                hops: REQUEST_HOPS,
                origin_label: "Unknown",
                tone: "warn",
            },
            Self::UnknownHost => Info {
                status: StatusCode::MISDIRECTED_REQUEST,
                title: "Site not found on this edge",
                explanation: "This edge does not serve this hostname. The DNS record may point \
                              here by mistake, or the site was removed.",
                advice: (
                    "Check the address. If it is right, the site is not set up here (yet).",
                    "Add the hostname to a site (`mycel site create`) or fix the DNS record.",
                ),
                hops: [Hop::Ok, Hop::Down, Hop::Unknown],
                origin_label: "Unknown",
                tone: "warn",
            },
            Self::NotConnected => Info {
                status: StatusCode::BAD_GATEWAY,
                title: "Origin not connected",
                explanation: "The edge works, but the server behind this site has no tunnel \
                              connection right now. It may be restarting or offline.",
                advice: (
                    "Try again in a few minutes.",
                    "Check that hypha runs next to the origin and can reach the edge.",
                ),
                hops: ORIGIN_HOPS,
                origin_label: "Not connected",
                tone: "down",
            },
            Self::Unreachable => Info {
                status: StatusCode::BAD_GATEWAY,
                title: "Origin unreachable",
                explanation: "The edge works, but it could not reach the server behind this site, \
                              or the connection broke off.",
                advice: (
                    "Try again in a few minutes.",
                    "Check that the origin service is up and listens where the site's origin \
                     points.",
                ),
                hops: ORIGIN_HOPS,
                origin_label: "Unreachable",
                tone: "down",
            },
            Self::Timeout => Info {
                status: StatusCode::GATEWAY_TIMEOUT,
                title: "Origin timed out",
                explanation: "The edge works, but the server behind this site did not answer in \
                              time.",
                advice: (
                    "Try again in a few minutes.",
                    "Check the origin's load and logs; slow responses hit the edge's response \
                     timeout.",
                ),
                hops: ORIGIN_HOPS,
                origin_label: "Timed out",
                tone: "down",
            },
            Self::NoRoute => Info {
                status: StatusCode::NOT_FOUND,
                title: "No route at the origin",
                explanation: "The server behind this site is connected, but has no service \
                              configured for this address.",
                advice: (
                    "Check the address.",
                    "Add an ingress rule for this hostname and path to hypha.toml.",
                ),
                hops: ORIGIN_HOPS,
                origin_label: "No route",
                tone: "warn",
            },
            Self::AddressNotAllowed => Info {
                status: StatusCode::BAD_GATEWAY,
                title: "Origin address not allowed",
                explanation: "The edge works, but the server behind this site is on an address \
                              this edge does not connect to.",
                advice: (
                    "Try again later.",
                    "Point the origin at a public address, or use a tunnel for services on a \
                     private network.",
                ),
                hops: ORIGIN_HOPS,
                origin_label: "Not allowed",
                tone: "down",
            },
            // 525 and 526 as Cloudflare's: not registered, but known to site
            // owners.
            Self::TlsHandshake => Info {
                status: StatusCode::from_u16(525).unwrap(),
                title: "Origin TLS handshake failed",
                explanation: "The edge works, but it could not set up a secure connection to the \
                              server behind this site.",
                advice: (
                    "Try again in a few minutes.",
                    "Check that the origin port speaks TLS and supports TLS 1.2 or 1.3.",
                ),
                hops: ORIGIN_HOPS,
                origin_label: "TLS failed",
                tone: "down",
            },
            Self::TlsCertificate => Info {
                status: StatusCode::from_u16(526).unwrap(),
                title: "Origin certificate invalid",
                explanation: "The edge works, but the server behind this site presented a \
                              certificate the edge does not trust.",
                advice: (
                    "Try again later.",
                    "Give the origin a certificate from a public CA (e.g. Let's Encrypt) for the \
                     name checked, or use a tunnel; behind hypha, set the origin's CA as `ca` on \
                     its ingress rule.",
                ),
                hops: ORIGIN_HOPS,
                origin_label: "Bad certificate",
                tone: "down",
            },
            Self::Paused => Info {
                status: StatusCode::SERVICE_UNAVAILABLE,
                title: "Site paused",
                explanation: "This site is paused, so the edge does not serve it.",
                advice: (
                    "Try again later.",
                    "The site's owner is paused; whoever runs this service can lift the pause.",
                ),
                hops: [Hop::Ok, Hop::Ok, Hop::Unknown],
                origin_label: "Paused",
                tone: "down",
            },
            Self::NothingDeployed => Info {
                status: StatusCode::NOT_FOUND,
                title: "Nothing deployed yet",
                explanation: "This site serves files deployed to the edge, and none are deployed \
                              yet.",
                advice: (
                    "Check back later.",
                    "Deploy the site's files (`mycel deploy`), or give the site an origin.",
                ),
                hops: [Hop::Ok, Hop::Ok, Hop::Unknown],
                origin_label: "Nothing deployed",
                tone: "warn",
            },
            Self::Deploying => Info {
                status: StatusCode::SERVICE_UNAVAILABLE,
                title: "Deploying",
                explanation: "This site's files are on their way to this edge.",
                advice: (
                    "Try again in a few seconds.",
                    "The edge serves the new version once it has all of its files; if this stays, \
                     check the deploy (`mycel pages versions <site>`).",
                ),
                hops: [Hop::Ok, Hop::Ok, Hop::Unknown],
                origin_label: "Deploying",
                tone: "warn",
            },
            Self::WebSocketsNotRelayed => Info {
                status: StatusCode::BAD_GATEWAY,
                title: "WebSockets need the agent on this edge",
                explanation: "The edge works, but the tunnel agent (hypha) behind this site is \
                              connected to other edges only, and WebSockets pass only through an \
                              edge the agent is connected to.",
                advice: (
                    "Try again in a few minutes.",
                    "Let hypha connect to every edge: leave out `[[edge]]` in hypha.toml so it \
                     learns them (edge discovery), or list this edge too.",
                ),
                hops: ORIGIN_HOPS,
                origin_label: "Not on this edge",
                tone: "down",
            },
            Self::Blocked => Info {
                status: StatusCode::FORBIDDEN,
                title: "Access denied",
                explanation: "This site does not allow this request from your network or location.",
                advice: (
                    "If you think this is a mistake, contact the site and quote the request ID.",
                    "The site's access rules block this request (`mycel site rule list`); the \
                     edge's log names the rule.",
                ),
                hops: REQUEST_HOPS,
                origin_label: "Unknown",
                tone: "warn",
            },
            Self::RateLimited { .. } => Info {
                status: StatusCode::TOO_MANY_REQUESTS,
                title: "Too many requests",
                explanation: "You sent too many requests to this site.",
                advice: (
                    "Wait a moment, then try again.",
                    "A rate limit of the site's access rules applies (`mycel site rule list`); \
                     each edge counts per client address.",
                ),
                hops: REQUEST_HOPS,
                origin_label: "Unknown",
                tone: "warn",
            },
            Self::TooManyWebSockets => Info {
                status: StatusCode::SERVICE_UNAVAILABLE,
                title: "Too many WebSocket connections",
                explanation: "This site has as many WebSocket connections open on this edge as it \
                              may.",
                advice: (
                    "Try again in a few seconds.",
                    "Each edge takes up to `[websockets] max_per_site` upgraded connections per \
                     site; close idle ones or raise the limit.",
                ),
                hops: [Hop::Ok, Hop::Down, Hop::Unknown],
                origin_label: "Unknown",
                tone: "warn",
            },
            Self::TunnelWebSocketsFull => Info {
                status: StatusCode::SERVICE_UNAVAILABLE,
                title: "Too many WebSockets through this tunnel",
                explanation: "The edge works, but the tunnel behind this site carries as many \
                              WebSocket connections on this edge as its agent connections take.",
                advice: (
                    "Try again in a few seconds.",
                    "Each hypha connection to an edge takes up to 3072 WebSocket connections; \
                     raise `connections` in hypha.toml, add an agent, or close idle ones.",
                ),
                hops: ORIGIN_HOPS,
                origin_label: "Tunnel full",
                tone: "warn",
            },
            Self::RequestTimeout => Info {
                status: StatusCode::REQUEST_TIMEOUT,
                title: "Request timed out",
                explanation: "The edge did not get the whole request in time, so it could not \
                              pass it on to the site.",
                advice: (
                    "Check your connection and try again.",
                    "The request body arrived too slowly: the edge waits for it no longer than \
                     its response timeout.",
                ),
                hops: REQUEST_HOPS,
                origin_label: "Unknown",
                tone: "warn",
            },
        }
    }
}

/// Facts shown on the page.
pub(crate) struct PageInfo<'a> {
    pub pop: &'a str,
    pub request_id: &'a str,
    /// The requested host, if there was one.
    pub host: Option<&'a str>,
    pub method: &'a str,
    /// Path without the query.
    pub path: &'a str,
    /// Show the "if you run this site" advice.
    pub owner_hints: bool,
    /// Who runs this Mycel: the label in the page header.
    pub operator: &'a str,
    /// Linked from the page when set (an `http://` or `https://` URL).
    pub help_url: Option<&'a str>,
}

/// A response with `status` and no body (a 304, a redirect, ...).
pub(crate) fn empty(status: StatusCode) -> Response<TunnelBody> {
    let mut response = Response::new(full_body(""));
    *response.status_mut() = status;
    response
}

/// Whether the request's (first) Accept field names `text/html`.
pub(crate) fn wants_html(request: &HeaderMap) -> bool {
    request
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("text/html"))
}

/// The response for `problem`, as HTML or plain text.
pub(crate) fn render(problem: Problem, info: &PageInfo, wants_html: bool) -> Response<TunnelBody> {
    let time = utc_now();
    let (body, content_type) = if wants_html {
        (html(problem, info, &time), "text/html; charset=utf-8")
    } else {
        (text(problem, info, &time), "text/plain; charset=utf-8")
    };
    let mut response = Response::new(full_body(body));
    *response.status_mut() = problem.status();
    if problem.status().canonical_reason().is_none() {
        // Else hyper's status line says `<none>`.
        response
            .extensions_mut()
            .insert(hyper::ext::ReasonPhrase::from_static(
                problem.reason().as_bytes(),
            ));
    }
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Some(seconds) = problem.retry_after() {
        headers.insert(header::RETRY_AFTER, HeaderValue::from(seconds));
    }
    headers.insert(
        header::HeaderName::from_static("x-robots-tag"),
        HeaderValue::from_static("noindex"),
    );
    response
}

/// Longest path shown on the page.
const MAX_PATH: usize = 120;

fn text(problem: Problem, info: &PageInfo, time: &str) -> String {
    let about = problem.info();
    let mut out = format!(
        "{} {}\n\n{}\n\n",
        about.status.as_u16(),
        about.title,
        problem.explanation()
    );
    let _ = writeln!(out, "request id: {}", info.request_id);
    if let Some(host) = info.host {
        let _ = writeln!(out, "host:       {host}");
    }
    let _ = writeln!(
        out,
        "request:    {} {}",
        info.method,
        shorten(info.path, MAX_PATH)
    );
    let _ = writeln!(out, "edge:       {}", info.pop);
    let _ = writeln!(out, "time:       {time}");
    if let Some(url) = info.help_url {
        let _ = writeln!(out, "help:       {url}");
    }
    out
}

fn html(problem: Problem, info: &PageInfo, time: &str) -> String {
    let about = problem.info();
    let code = about.status.as_u16();
    let reason = problem.reason();
    let host = info.host.map(escape);
    let pop = escape(info.pop);
    let request_id = escape(info.request_id);
    let request = format!(
        "{} {}",
        escape(info.method),
        escape(&shorten(info.path, MAX_PATH))
    );
    let (visitor_advice, owner_advice) = about.advice;
    let tone = about.tone;

    let [visitor, edge, origin] = about.hops;
    let mut hops = String::new();
    hop(
        &mut hops,
        visitor,
        Some(edge),
        "You",
        "Browser",
        problem.visitor_label(),
    );
    hop(&mut hops, edge, Some(origin), "Edge", &pop, "Unknown site");
    hop(
        &mut hops,
        origin,
        None,
        "Origin",
        host.as_deref().unwrap_or("Unknown"),
        about.origin_label,
    );

    let host_row = host
        .as_deref()
        .map(|h| format!("<div><dt>Host</dt><dd>{h}</dd></div>"))
        .unwrap_or_default();
    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>{code} · {title}</title>
<style>{STYLE}</style>
</head>
<body data-tone="{tone}">
<main>
<article class="box">
<header class="head">
<span class="tag"><span class="dot"></span>{code} {reason}</span>
<span class="label">{operator}</span>
</header>
<div class="body">
<h1>{title}</h1>
<p class="lead">{explanation}</p>
<ol class="hops" aria-label="Where the request stopped">{hops}</ol>
<div class="advice">
<div><p class="label">If you are visiting</p><p>{visitor_advice}</p></div>{owner_advice}
</div>
</div>
<footer class="meta">
<div class="rid"><p class="label">Request ID</p><code>{request_id}</code></div>
<dl>{host_row}<div><dt>Request</dt><dd>{request}</dd></div><div><dt>Edge</dt><dd>{pop}</dd></div><div><dt>Time</dt><dd>{time}</dd></div></dl>
</footer>
</article>
<p class="foot label">Quote the request ID when you report this{help}</p>
</main>
</body>
</html>
"#,
        title = about.title,
        operator = escape(info.operator),
        help = info
            .help_url
            .map(|url| format!(
                r#" · <a href="{}" rel="noopener">Get help</a>"#,
                escape(url)
            ))
            .unwrap_or_default(),
        explanation = problem.explanation(),
        visitor_advice = inline_code(visitor_advice),
        owner_advice = if info.owner_hints {
            format!(
                r#"
<div><p class="label">If you run this site</p><p>{}</p></div>"#,
                inline_code(owner_advice)
            )
        } else {
            String::new()
        },
    )
}

/// One hop of the strip; the line after it is dashed in the tone when the
/// next hop is down.
fn hop(out: &mut String, state: Hop, next: Option<Hop>, role: &str, name: &str, down: &str) {
    let (tone, status) = match state {
        Hop::Ok => ("ok", "Working"),
        Hop::Down => ("down", down),
        Hop::Unknown => ("muted", "Unknown"),
    };
    let link = match next {
        Some(Hop::Down) => r#" data-link="broken""#,
        Some(_) => r#" data-link="ok""#,
        None => "",
    };
    let _ = write!(
        out,
        r#"<li data-tone="{tone}"{link}><span class="node"><span class="dot"></span></span><span class="label">{role}</span><span class="name">{name}</span><span class="state">{status}</span></li>"#
    );
}

/// Escapes `text` and turns `code` spans into `<code>`.
fn inline_code(text: &str) -> String {
    text.split('`')
        .enumerate()
        .map(|(i, part)| {
            if i % 2 == 1 {
                format!("<code>{}</code>", escape(part))
            } else {
                escape(part)
            }
        })
        .collect()
}

/// The first `max` characters of `text`, with an ellipsis if cut.
fn shorten(text: &str, max: usize) -> std::borrow::Cow<'_, str> {
    match text.char_indices().nth(max) {
        Some((cut, _)) => format!("{}…", &text[..cut]).into(),
        None => text.into(),
    }
}

/// The page style: square, 1px lines, small squares on box corners, mono caps
/// labels, tones only for status.
const STYLE: &str = r#"
:root{color-scheme:light dark;
--bg:light-dark(oklch(.985 .002 286),oklch(.155 .004 286));
--surface:light-dark(oklch(1 0 0),oklch(.19 .005 286));
--surface-2:light-dark(oklch(.967 .003 286),oklch(.235 .006 286));
--line:light-dark(oklch(.915 .005 286),oklch(.29 .007 286));
--fg:light-dark(oklch(.21 .006 286),oklch(.96 .003 286));
--muted:light-dark(oklch(.52 .014 286),oklch(.7 .012 286));
--subtle:light-dark(oklch(.72 .01 286),oklch(.5 .012 286));
--ok:light-dark(oklch(.62 .15 155),oklch(.76 .16 155));
--warn:light-dark(oklch(.7 .16 70),oklch(.83 .15 80));
--down:light-dark(oklch(.58 .21 25),oklch(.7 .19 22));
--sans:"Geist",ui-sans-serif,system-ui,sans-serif;
--mono:"Geist Mono",ui-monospace,"SFMono-Regular",monospace}
[data-tone=ok]{--tone:var(--ok)}[data-tone=warn]{--tone:var(--warn)}
[data-tone=down]{--tone:var(--down)}[data-tone=muted]{--tone:var(--subtle)}
*{box-sizing:border-box}
html{background:var(--bg)}
body{margin:0;color:var(--fg);font:15px/1.6 var(--sans);-webkit-font-smoothing:antialiased;background:var(--bg)}
main{min-height:100vh;min-height:100dvh;display:grid;place-content:center;justify-items:center;gap:1.25rem;padding:2rem 1rem}
p{margin:0}
.label{color:var(--subtle);font:10px/1.4 var(--mono);letter-spacing:.05em;text-transform:uppercase}
code{font:.9em var(--mono)}
.box{position:relative;width:min(36rem,100%);border:1px solid var(--line);background:var(--surface)}
.box::before{--c:7px;--i:5px;content:"";position:absolute;inset:-4px;pointer-events:none;z-index:1;background:
linear-gradient(var(--bg) 0 0) left 1px top 1px/var(--i) var(--i) no-repeat,linear-gradient(var(--bg) 0 0) right 1px top 1px/var(--i) var(--i) no-repeat,
linear-gradient(var(--bg) 0 0) left 1px bottom 1px/var(--i) var(--i) no-repeat,linear-gradient(var(--bg) 0 0) right 1px bottom 1px/var(--i) var(--i) no-repeat,
linear-gradient(var(--subtle) 0 0) left top/var(--c) var(--c) no-repeat,linear-gradient(var(--subtle) 0 0) right top/var(--c) var(--c) no-repeat,
linear-gradient(var(--subtle) 0 0) left bottom/var(--c) var(--c) no-repeat,linear-gradient(var(--subtle) 0 0) right bottom/var(--c) var(--c) no-repeat}
.head{display:flex;align-items:center;justify-content:space-between;gap:1rem;padding:.875rem 1.5rem;border-bottom:1px solid var(--line)}
.tag{display:inline-flex;align-items:center;gap:.5rem;padding:.25rem .5rem;border:1px solid color-mix(in oklch,var(--tone) 25%,transparent);
background:color-mix(in oklch,var(--tone) 10%,transparent);color:var(--tone);font:500 10px/1 var(--mono);letter-spacing:.08em;text-transform:uppercase;white-space:nowrap}
.dot{display:inline-block;width:8px;height:8px;border-radius:50%;background:var(--tone);flex:none}
.body{padding:1.75rem 1.5rem 1.5rem}
h1{margin:0 0 .5rem;font-size:1.625rem;line-height:1.2;font-weight:600;letter-spacing:-.015em;text-wrap:balance}
.lead{color:var(--muted);text-wrap:pretty}
.hops{list-style:none;margin:1.75rem 0;padding:0;display:grid;grid-template-columns:repeat(3,1fr)}
.hops li{display:flex;flex-direction:column;align-items:center;gap:.125rem;min-width:0;text-align:center}
.node{display:flex;align-items:center;align-self:stretch;height:12px;margin-bottom:.5rem}
.node .dot{box-shadow:0 0 0 3px color-mix(in oklch,var(--tone) 18%,transparent)}
.node::before,.node::after{content:"";flex:1;border-top:1px solid transparent}
.hops li+li .node::before{margin-right:.5rem;border-top-color:var(--line)}
[data-link] .node::after{margin-left:.5rem;border-top-color:var(--line)}
[data-link=broken] .node::after,.hops li+li[data-tone=down] .node::before{border-top:1px dashed var(--down)}
.hops .name{font-weight:500;font-size:14px;overflow-wrap:anywhere;padding-inline:.5rem}
.hops .state{color:var(--tone);font:11px/1.4 var(--mono)}
.advice{display:grid;grid-template-columns:1fr 1fr;gap:1rem 1.5rem;padding-top:1.25rem;border-top:1px dashed var(--line)}
.advice:has(>div:only-child){grid-template-columns:1fr}
.advice p:not(.label){color:var(--muted);font-size:14px;margin-top:.25rem}
.advice code{white-space:nowrap;padding:0 .25em;background:var(--surface-2);border:1px solid var(--line)}
.meta{padding:1.25rem 1.5rem;border-top:1px solid var(--line);background:var(--surface-2)}
.rid{margin-bottom:1rem}
.rid code{display:block;margin-top:.25rem;font:500 1rem/1.4 var(--mono);letter-spacing:.02em;user-select:all;cursor:text;overflow-wrap:anywhere}
.meta dl{display:grid;grid-template-columns:1fr 1fr;gap:.75rem 1.5rem;margin:0}
.meta dl div{min-width:0}
.meta dt{color:var(--subtle);font:10px/1.4 var(--mono);letter-spacing:.05em;text-transform:uppercase}
.meta dd{margin:.125rem 0 0;color:var(--muted);font:12px/1.5 var(--mono);overflow-wrap:anywhere}
.foot{text-align:center}
.foot a{color:var(--muted)}
@media(max-width:520px){
main{padding:1.25rem .75rem}
.head,.body,.meta{padding-inline:1.125rem}
.body{padding-block:1.25rem}
.hops{margin:1.25rem 0}
.hops .label{display:none}
.hops .name{font-size:13px;padding-inline:.25rem}
.advice,.meta dl{grid-template-columns:1fr}}
"#;

fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// `2026-11-13 14:02:11 UTC`
fn utc_now() -> String {
    let now = time::OffsetDateTime::now_utc();
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn body(response: Response<TunnelBody>) -> String {
        use http_body_util::BodyExt;
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    /// A [`PageInfo`] with the default branding (operator `Mycel`, no help
    /// link); each test fills in the rest.
    const BRANDING: PageInfo<'static> = PageInfo {
        pop: "",
        request_id: "",
        host: None,
        method: "",
        path: "",
        owner_hints: false,
        operator: "Mycel",
        help_url: None,
    };

    #[tokio::test]
    async fn sites_without_an_origin() {
        let info = PageInfo {
            pop: "pop-c",
            request_id: "abc",
            host: Some("docs.test"),
            method: "GET",
            path: "/",
            owner_hints: true,
            ..BRANDING
        };
        let response = render(Problem::NothingDeployed, &info, false);
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert!(response.headers().get(header::RETRY_AFTER).is_none());
        assert!(body(response).await.contains("Nothing deployed yet"));
        let page = body(render(Problem::NothingDeployed, &info, true)).await;
        assert!(
            page.contains("<code>mycel deploy</code>"),
            "owner hint: {page}"
        );

        let response = render(Problem::Deploying, &info, true);
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(response.headers()[header::RETRY_AFTER], "5");
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let page = body(response).await;
        assert!(page.contains("Deploying"));
        // A placeholder, never the site's name: visitors see the hint too.
        assert!(
            page.contains("<code>mycel pages versions &lt;site&gt;</code>"),
            "{page}"
        );
    }

    /// The header label is the operator and `help_url` adds a link; both
    /// are escaped.
    #[tokio::test]
    async fn operator_and_help_link() {
        let info = PageInfo {
            pop: "pop-c",
            request_id: "abc",
            host: Some("site.test"),
            method: "GET",
            path: "/",
            owner_hints: false,
            ..BRANDING
        };
        let page = body(render(Problem::UnknownHost, &info, true)).await;
        assert!(
            page.contains(r#"<span class="label">Mycel</span>"#),
            "{page}"
        );
        assert!(!page.contains("<a href"), "no help link without help_url");

        let branded = PageInfo {
            operator: "Example <CDN> & Co",
            help_url: Some("https://help.example.com/a?b=1&c=\"2\""),
            ..info
        };
        let page = body(render(Problem::UnknownHost, &branded, true)).await;
        assert!(
            page.contains(r#"<span class="label">Example &lt;CDN&gt; &amp; Co</span>"#),
            "{page}"
        );
        assert!(
            page.contains(
                r#"<a href="https://help.example.com/a?b=1&amp;c=&quot;2&quot;" rel="noopener">"#
            ),
            "{page}"
        );
        assert!(!page.contains("<CDN>"));
        // Every error page has it, owner hints on or off.
        let hinted = PageInfo {
            owner_hints: true,
            ..branded
        };
        let page = body(render(Problem::Timeout, &hinted, true)).await;
        assert!(page.contains(r#"rel="noopener""#));
        let text = body(render(Problem::Timeout, &hinted, false)).await;
        assert!(text.contains("help:       https://help.example.com/"));
    }

    #[tokio::test]
    async fn html_for_browsers_text_for_the_rest() {
        let info = PageInfo {
            pop: "pop-c",
            request_id: "abc",
            host: Some("<x>.test"),
            method: "GET",
            path: "/a?b",
            owner_hints: true,
            ..BRANDING
        };
        let mut browser = HeaderMap::new();
        browser.insert(header::ACCEPT, "text/html,*/*".parse().unwrap());
        assert!(wants_html(&browser));
        assert!(!wants_html(&HeaderMap::new()));
        let response = render(Problem::NotConnected, &info, true);
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let page = body(response).await;
        assert!(page.starts_with("<!doctype html>"));
        assert!(page.contains("Origin not connected"));
        assert!(page.contains("&lt;x&gt;.test"), "host is escaped");
        assert!(!page.contains("<x>"));
        assert!(page.contains("abc</code>"), "request id is on the page");
        assert!(page.contains("If you run this site"));

        let quiet = PageInfo {
            owner_hints: false,
            ..info
        };
        let page = body(render(Problem::UnknownHost, &quiet, true)).await;
        assert!(!page.contains("If you run this site"));
        assert!(!page.contains("mycel site create"));

        let response = render(Problem::Timeout, &info, false);
        assert_eq!(response.status(), StatusCode::GATEWAY_TIMEOUT);
        let text = body(response).await;
        assert!(text.starts_with("504 Origin timed out"));
        assert!(text.contains("request id: abc"));
        assert!(text.contains("request:    GET /a?b"));
    }

    #[tokio::test]
    async fn path_pages() {
        let info = PageInfo {
            pop: "pop-c",
            request_id: "abc",
            host: Some("site.test"),
            method: "GET",
            path: "/a/%2e%2e/b",
            owner_hints: true,
            ..BRANDING
        };
        let response = render(Problem::BadPath, &info, false);
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let text = body(response).await;
        assert!(text.starts_with("400 Bad request path"), "{text}");
        assert!(text.contains("request:    GET /a/%2e%2e/b"), "{text}");
        let response = render(Problem::UriTooLong, &info, false);
        assert_eq!(response.status(), StatusCode::URI_TOO_LONG);
        assert!(body(response).await.starts_with("414 Address too long"));
    }

    #[tokio::test]
    async fn origin_address_and_tls_pages() {
        let info = PageInfo {
            pop: "pop-c",
            request_id: "abc",
            host: Some("site.test"),
            method: "GET",
            path: "/",
            owner_hints: true,
            ..BRANDING
        };
        for (problem, code, title, hint) in [
            (
                Problem::AddressNotAllowed,
                502,
                "Origin address not allowed",
                "use a tunnel for services on a private network",
            ),
            (
                Problem::TlsHandshake,
                525,
                "Origin TLS handshake failed",
                "supports TLS 1.2 or 1.3",
            ),
            (
                Problem::TlsCertificate,
                526,
                "Origin certificate invalid",
                "certificate from a public CA",
            ),
        ] {
            let response = render(problem, &info, true);
            assert_eq!(response.status().as_u16(), code);
            let phrase = response.extensions().get::<hyper::ext::ReasonPhrase>();
            assert_eq!(phrase.is_some(), code != 502);
            let page = body(response).await;
            assert!(page.contains(title), "{page}");
            assert!(page.contains(hint), "{page}");
            assert!(page.contains(r#"<li data-tone="down"><span class="node">"#));
            assert!(!page.contains(&format!("{code} Error")), "a reason phrase");
            assert!(!page.contains("verify"), "verify = none is not offered");

            let text = body(render(problem, &info, false)).await;
            assert!(text.starts_with(&format!("{code} {title}")), "{text}");
        }
    }

    #[tokio::test]
    async fn access_pages() {
        let info = PageInfo {
            pop: "pop-c",
            request_id: "abc",
            host: Some("site.test"),
            method: "POST",
            path: "/login",
            owner_hints: false,
            ..BRANDING
        };
        for (problem, code, title, said, retry) in [
            (
                Problem::Blocked,
                403,
                "Access denied",
                "does not allow this request from your network or location",
                None,
            ),
            (
                Problem::RateLimited { retry_after: 7 },
                429,
                "Too many requests",
                "Try again in 7 seconds.",
                Some("7"),
            ),
            (
                Problem::RateLimited { retry_after: 1 },
                429,
                "Too many requests",
                "Try again in 1 second.",
                Some("1"),
            ),
        ] {
            let response = render(problem, &info, true);
            assert_eq!(response.status().as_u16(), code);
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            assert_eq!(
                response
                    .headers()
                    .get(header::RETRY_AFTER)
                    .map(|v| v.to_str().unwrap()),
                retry
            );
            let page = body(response).await;
            assert!(page.starts_with("<!doctype html>"));
            assert!(page.contains(title) && page.contains(said), "{page}");
            assert!(!page.contains("rule list"), "no owner hints");

            let response = render(problem, &info, false);
            assert_eq!(
                response.headers().contains_key(header::RETRY_AFTER),
                retry.is_some()
            );
            let text = body(response).await;
            assert!(text.starts_with(&format!("{code} {title}\n\n")), "{text}");
            assert!(text.contains(said), "{text}");
        }
        let page = body(render(Problem::Blocked, &info, true)).await;
        assert!(page.contains(r#"<span class="state">Blocked</span>"#));
        let page = body(render(Problem::RateLimited { retry_after: 2 }, &info, true)).await;
        assert!(page.contains(r#"<span class="state">Rate limited</span>"#));
    }

    #[tokio::test]
    async fn websocket_pages() {
        let info = PageInfo {
            pop: "pop-c",
            request_id: "abc",
            host: Some("site.test"),
            method: "GET",
            path: "/ws",
            owner_hints: true,
            ..BRANDING
        };
        let title = "WebSockets need the agent on this edge";
        let response = render(Problem::WebSocketsNotRelayed, &info, true);
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        let page = body(response).await;
        assert!(page.contains(title), "{page}");
        assert!(page.contains("Let hypha connect to every edge"), "{page}");
        let text = body(render(Problem::WebSocketsNotRelayed, &info, false)).await;
        assert!(text.starts_with(&format!("502 {title}")), "{text}");
        let response = render(Problem::TooManyWebSockets, &info, false);
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(response.headers()[header::RETRY_AFTER], "10");
        let text = body(response).await;
        assert!(
            text.starts_with("503 Too many WebSocket connections"),
            "{text}"
        );
        let response = render(Problem::TunnelWebSocketsFull, &info, true);
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(response.headers()[header::RETRY_AFTER], "10");
        let page = body(response).await;
        assert!(
            page.contains("Too many WebSockets through this tunnel"),
            "{page}"
        );
        assert!(page.contains("in hypha.toml, add an agent"), "{page}");
    }

    #[tokio::test]
    async fn request_timeout_page() {
        let info = PageInfo {
            pop: "pop-c",
            request_id: "abc",
            host: Some("site.test"),
            method: "POST",
            path: "/upload",
            owner_hints: true,
            ..BRANDING
        };
        let response = render(Problem::RequestTimeout, &info, true);
        assert_eq!(response.status(), StatusCode::REQUEST_TIMEOUT);
        let page = body(response).await;
        assert!(page.contains(r#"<span class="state">Too slow</span>"#));
        let text = body(render(Problem::RequestTimeout, &info, false)).await;
        assert!(text.starts_with("408 Request timed out"), "{text}");
    }
}
