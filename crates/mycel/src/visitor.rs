//! The listeners for visitors (HTTP and HTTPS; HTTP/3 in `crate::http3`):
//! pick the site by Host and serve the request, in this order: ACME HTTP-01
//! challenges (before any site lookup), the pause page, the site's access
//! rules ([`refusal`]; before the cache, so a refused visitor gets no cached
//! copy), the canonical and HTTPS redirects, the site's redirects and
//! rewrites ([`path_rules`]), then [`route`]: the Pages version, or the
//! origin (through `crate::cache` when the site has it on), with fallback
//! origins when it fails ([`origin::fetch_site`]). Anything the edge cannot
//! serve gets an error page (`crate::pages`); HTTPS answers carry Mycel's
//! `Alt-Svc` and HSTS ([`edge_headers`]).
//!
//! Access rules, redirects and rewrites match the request's path,
//! percent-decoded once. After a rewrite, routes, cache rules, the cache
//! key, the Pages version and the origin use the new path, while header
//! rules, the stats and the log keep the visitor's. The origin gets the
//! request's URI as it came, or as rewritten.
//!
//! WebSocket handshakes (HTTP/1.1 `GET` with `Connection: upgrade` and
//! `Upgrade: websocket`) go to the origin like requests its routes send
//! there (with Pages only paths its routes send to the origin can be
//! upgraded, never a Pages-only path), never through the cache; after the
//! origin's 101 the bytes pass both ways until a close or the idle timeout
//! (`[websockets]`, at most `max_per_site` per site on this edge); one that
//! announces a body gets a 400 ([`has_body`]). HTTP/2 and HTTP/3 requests are
//! never upgrades: browsers open WebSockets over HTTP/1.1.
//!
//! HTTP/1.1 request heads have a time limit ([`HeadClock`],
//! [`serve_with_head_timeout`]).

use std::{
    collections::HashMap,
    convert::Infallible,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};

use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::BodyExt;
use hyper::{service::service_fn, upgrade::OnUpgrade};
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto,
};
use mycel_api::{
    resolve::{MAX_PATH_LEN, normalize_path},
    types::{RouteTarget, addresses::bare_host, headers, routes},
};
use mycel_tunnel::{
    body::{TunnelBody, full_body},
    upgrade::{self, Way},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::TcpListener,
};
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::{
    access::{RequestFacts, Verdict},
    cache::{self, Decision, Visit},
    config::WebSocketsConfig,
    edge::Ctx,
    origin::{self, FetchError, OriginRequest, OriginUpgrade, X_MYCEL_ID},
    pages::{self, PageInfo, Problem},
    relay::RelayedVia,
    stats::{Meter, Outcome, TopKeys, UpgradeCounters},
    store::{EdgeSite, Target},
};

const X_MYCEL_POP: header::HeaderName = header::HeaderName::from_static("x-mycel-pop");
/// The relay peer that held the agent session, on relayed responses.
const X_MYCEL_VIA: header::HeaderName = header::HeaderName::from_static("x-mycel-via");
/// Where ACME HTTP-01 validators look (RFC 8555 §8.3).
const ACME_CHALLENGE_PATH: &str = "/.well-known/acme-challenge/";
/// Time for a visitor to finish the TLS handshake (TCP and QUIC).
pub(crate) const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Time for an HTTP/1.1 request head ([`HeadClock`]).
const HEAD_TIMEOUT: Duration = Duration::from_secs(30);
/// Time to hand a visitor the 408 for a head that did not arrive.
const LAST_WORD_TIMEOUT: Duration = Duration::from_secs(5);
/// Tells browsers to forget an `Alt-Svc` they had for the name.
const ALT_SVC_CLEAR: HeaderValue = HeaderValue::from_static("clear");

/// How a visitor reached the edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Via {
    Http,
    /// HTTPS over TCP (HTTP/1.1 or h2); `h3` if an HTTP/3 endpoint takes
    /// UDP on the address the visitor connected to (`Alt-Svc` may offer
    /// it).
    Https {
        h3: bool,
    },
    Http3,
}

impl Via {
    /// For X-Forwarded-Proto, redirects and the cache: HTTP/3 is `https`.
    fn scheme(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https { .. } | Self::Http3 => "https",
        }
    }

    /// For the log.
    fn protocol(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https { .. } => "https",
            Self::Http3 => "h3",
        }
    }

    /// Whether `Alt-Svc` may offer HTTP/3 on this connection.
    fn offers_h3(self) -> bool {
        matches!(self, Self::Https { h3: true } | Self::Http3)
    }
}

/// Serves visitors on `listener`: plain HTTP, or HTTPS with `tls`.
pub(crate) async fn serve(listener: TcpListener, ctx: Arc<Ctx>, tls: Option<TlsAcceptor>) {
    loop {
        let (tcp, remote) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(err) => {
                debug!("accept failed: {err}");
                continue;
            }
        };
        let ctx = ctx.clone();
        let tls = tls.clone();
        tokio::spawn(async move {
            match tls {
                None => serve_connection(tcp, remote, Via::Http, ctx).await,
                Some(acceptor) => {
                    let h3 = tcp
                        .local_addr()
                        .is_ok_and(|local| ctx.h3_covers(local.ip()));
                    match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await {
                        Ok(Ok(stream)) => {
                            serve_connection(stream, remote, Via::Https { h3 }, ctx).await
                        }
                        // Mostly names without a certificate, and scanners.
                        Ok(Err(err)) => debug!(%remote, "TLS handshake: {err}"),
                        Err(_) => debug!(%remote, "TLS handshake timed out"),
                    }
                }
            }
        });
    }
}

/// Serves one visitor connection: HTTP/1.1 (with upgrades) or h2.
async fn serve_connection(
    io: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    remote: SocketAddr,
    via: Via,
    ctx: Arc<Ctx>,
) {
    serve_with_head_timeout(io, remote, via, ctx, HEAD_TIMEOUT).await;
}

/// [`serve_connection`] with `head_timeout` for each HTTP/1.1 request head
/// and for the connection's first bytes, on a [`HeadClock`]. When it runs
/// out with bytes of a new request head in, the visitor gets a 408; else
/// the connection just closes. HTTP/2 connections have no head timeout.
async fn serve_with_head_timeout(
    io: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    remote: SocketAddr,
    via: Via,
    ctx: Arc<Ctx>,
    head_timeout: Duration,
) {
    let io = Shared::new(io);
    let pop = ctx.pop_header.clone();
    let clock = io.clock.clone();
    let service = service_fn(move |request: Request<hyper::body::Incoming>| {
        let ctx = ctx.clone();
        let answering =
            HeadClock::answering(&clock, hyper::body::Body::is_end_stream(request.body()));
        let clock = clock.clone();
        let request = request.map(|body| {
            RequestBody { body, clock }
                .map_err(io::Error::other)
                .boxed_unsync()
        });
        async move {
            let response = handle(request, remote, via, &ctx).await;
            // hyper drops the body once it has all of it.
            Ok::<_, Infallible>(response.map(|body| AnswerBody {
                body,
                _answering: answering,
            }))
        }
    });
    let builder = auto::Builder::new(TokioExecutor::new());
    let served = builder.serve_connection_with_upgrades(TokioIo::new(io.clone()), service);
    let result = tokio::select! {
        result = served => result,
        () = HeadClock::run_out(&io.clock, head_timeout) => {
            let head_cut = io.clock.lock().unwrap().head_cut();
            if !head_cut {
                return debug!(%remote, "visitor connection: idle, closed");
            }
            debug!(%remote, "visitor connection: request head not complete in time (408)");
            let mut io = io;
            let answer = async {
                io.write_all(&request_timeout(pop.as_ref())).await?;
                io.shutdown().await
            };
            let _ = tokio::time::timeout(LAST_WORD_TIMEOUT, answer).await;
            return;
        }
    };
    if let Err(err) = result {
        debug!(%remote, "visitor connection: {err}");
    }
}

/// The 408 for a request head that did not arrive in time, whole.
fn request_timeout(pop: Option<&HeaderValue>) -> Vec<u8> {
    let body = "408 Request Timeout\n\nThe request's head did not arrive in time.\n";
    let mut head = format!(
        "HTTP/1.1 408 Request Timeout\r\nconnection: close\r\ncontent-type: text/plain; \
         charset=utf-8\r\ncache-control: no-store\r\ncontent-length: {}\r\n",
        body.len()
    )
    .into_bytes();
    if let Some(pop) = pop {
        head.extend_from_slice(b"x-mycel-pop: ");
        head.extend_from_slice(pop.as_bytes());
        head.extend_from_slice(b"\r\n");
    }
    head.extend_from_slice(b"\r\n");
    head.extend_from_slice(body.as_bytes());
    head
}

/// A visitor's connection, shared between hyper and
/// [`serve_with_head_timeout`] (which answers on it once the head timeout
/// ran out), with the [`HeadClock`] its reads and writes move.
struct Shared<T> {
    io: Arc<Mutex<T>>,
    clock: Arc<Mutex<HeadClock>>,
}

impl<T> Clone for Shared<T> {
    fn clone(&self) -> Self {
        Self {
            io: self.io.clone(),
            clock: self.clock.clone(),
        }
    }
}

impl<T> Shared<T> {
    fn new(io: T) -> Self {
        Self {
            io: Arc::new(Mutex::new(io)),
            clock: Arc::new(Mutex::new(HeadClock::new())),
        }
    }

    /// After a write: anything but a write of nothing leaves something to
    /// flush (a pending write included).
    fn wrote(&self, polled: &Poll<io::Result<usize>>) {
        if !matches!(polled, Poll::Ready(Ok(0))) {
            self.clock
                .lock()
                .unwrap()
                .change(|clock| clock.flushed = false);
        }
    }
}

/// The client preface of an HTTP/2 connection (RFC 9113 §3.4).
const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// The time a visitor has for the next request head on an HTTP/1.1
/// connection. It runs while nothing is owed to the visitor: no request
/// being answered, and the last answer flushed (hyper flushes the
/// connection only once its own buffer is empty); it starts over whenever
/// that becomes true. Bytes that come while it runs are a new request's
/// head, unless the request before had a body the edge did not read to
/// its end (hyper may still drain the rest then).
struct HeadClock {
    /// Requests whose answer hyper has not taken whole yet.
    answering: usize,
    /// Everything written so far went out.
    flushed: bool,
    /// When the clock last started.
    since: tokio::time::Instant,
    /// Bytes came since the clock started.
    head_bytes: bool,
    /// The last request's body was read to its end (or it had none).
    body_done: bool,
    /// The connection's first bytes, up to the length of [`H2_PREFACE`].
    first: Vec<u8>,
}

impl HeadClock {
    fn new() -> Self {
        Self {
            answering: 0,
            flushed: true,
            since: tokio::time::Instant::now(),
            head_bytes: false,
            body_done: true,
            first: Vec::new(),
        }
    }

    fn running(&self) -> bool {
        self.answering == 0 && self.flushed
    }

    /// Applies `change`; the clock starts over if it starts running.
    fn change(&mut self, change: impl FnOnce(&mut Self)) {
        let was = self.running();
        change(self);
        if !was && self.running() {
            self.since = tokio::time::Instant::now();
            self.head_bytes = false;
        }
    }

    fn h2(&self) -> bool {
        self.first == H2_PREFACE
    }

    /// Whether bytes of a request head came since the clock started, the
    /// head not whole: worth a 408. Not if they may be an HTTP/2 preface.
    fn head_cut(&self) -> bool {
        self.head_bytes && !H2_PREFACE.starts_with(&self.first)
    }

    /// A request head came whole (`body_done`: the request has no body):
    /// the clock stops until hyper took the answer and flushed it.
    fn answering(clock: &Arc<Mutex<Self>>, body_done: bool) -> Answering {
        clock.lock().unwrap().change(|clock| {
            clock.answering += 1;
            clock.head_bytes = false;
            clock.body_done = body_done;
        });
        Answering(clock.clone())
    }

    fn read(&mut self, bytes: &[u8]) {
        if self.first.len() < H2_PREFACE.len() {
            let take = bytes.len().min(H2_PREFACE.len() - self.first.len());
            self.first.extend_from_slice(&bytes[..take]);
        }
        if self.running() && self.body_done && !bytes.is_empty() {
            self.head_bytes = true;
        }
    }

    /// Done once the clock ran for `limit` without starting over; never
    /// on an HTTP/2 connection.
    async fn run_out(clock: &Arc<Mutex<Self>>, limit: Duration) {
        loop {
            let (h2, deadline) = {
                let clock = clock.lock().unwrap();
                (clock.h2(), clock.running().then_some(clock.since + limit))
            };
            match deadline {
                _ if h2 => return std::future::pending().await,
                Some(deadline) if tokio::time::Instant::now() >= deadline => return,
                Some(deadline) => tokio::time::sleep_until(deadline).await,
                // Looks again later: the clock may run by then.
                None => tokio::time::sleep(limit).await,
            }
        }
    }
}

/// A request being answered, until hyper drops the answer's body (it has
/// all of it, or the connection is gone).
struct Answering(Arc<Mutex<HeadClock>>);

impl Drop for Answering {
    fn drop(&mut self) {
        self.0.lock().unwrap().change(|clock| clock.answering -= 1);
    }
}

/// An answer's body, [`Answering`] until hyper drops it.
struct AnswerBody {
    body: TunnelBody,
    _answering: Answering,
}

impl hyper::body::Body for AnswerBody {
    type Data = bytes::Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        Pin::new(&mut self.body).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.body.size_hint()
    }
}

/// A visitor's request body: tells the [`HeadClock`] once it was read to
/// its end.
struct RequestBody {
    body: hyper::body::Incoming,
    clock: Arc<Mutex<HeadClock>>,
}

impl hyper::body::Body for RequestBody {
    type Data = bytes::Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        let polled = Pin::new(&mut self.body).poll_frame(cx);
        if matches!(polled, Poll::Ready(None)) || self.body.is_end_stream() {
            self.clock.lock().unwrap().body_done = true;
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.body.size_hint()
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for Shared<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let polled = Pin::new(&mut *self.io.lock().unwrap()).poll_read(cx, buf);
        if matches!(polled, Poll::Ready(Ok(()))) {
            self.clock.lock().unwrap().read(&buf.filled()[before..]);
        }
        polled
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Shared<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let polled = Pin::new(&mut *self.io.lock().unwrap()).poll_write(cx, buf);
        self.wrote(&polled);
        polled
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let polled = Pin::new(&mut *self.io.lock().unwrap()).poll_write_vectored(cx, bufs);
        self.wrote(&polled);
        polled
    }

    fn is_write_vectored(&self) -> bool {
        self.io.lock().unwrap().is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let polled = Pin::new(&mut *self.io.lock().unwrap()).poll_flush(cx);
        if matches!(polled, Poll::Ready(Ok(()))) {
            self.clock
                .lock()
                .unwrap()
                .change(|clock| clock.flushed = true);
        }
        polled
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.io.lock().unwrap()).poll_shutdown(cx)
    }
}

/// The answer to an ACME HTTP-01 challenge request, if it is one.
fn acme_challenge<B>(request: &Request<B>, ctx: &Ctx) -> Option<Response<TunnelBody>> {
    if !matches!(*request.method(), Method::GET | Method::HEAD) {
        return None;
    }
    let token = request.uri().path().strip_prefix(ACME_CHALLENGE_PATH)?;
    let snapshot = ctx.live.current();
    let response = match snapshot.challenge(token) {
        Some(key_authorization) => Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .header(header::CACHE_CONTROL, "no-store")
            .body(full_body(key_authorization.to_owned())),
        None => Response::builder()
            .status(StatusCode::NOT_FOUND)
            .header(header::CACHE_CONTROL, "no-store")
            .body(full_body("")),
    };
    response.ok()
}

/// Answers one visitor request, from any listener.
pub(crate) async fn handle(
    mut request: Request<TunnelBody>,
    remote: SocketAddr,
    via: Via,
    ctx: &Arc<Ctx>,
) -> Response<TunnelBody> {
    let scheme = via.scheme();
    if let Some(mut response) = acme_challenge(&request, ctx) {
        if let Some(pop) = &ctx.pop_header {
            response.headers_mut().insert(X_MYCEL_POP, pop.clone());
        }
        let snapshot = ctx.live.current();
        let site = host_of(&request)
            .and_then(|(_, host)| snapshot.site_entry(&host).map(|(site, _)| site));
        edge_headers(response.headers_mut(), via, site, ctx);
        return response;
    }
    // A WebSocket handshake (HTTP/1.1 only): the visitor's side of the
    // switch is taken before the request goes on. One with a body is
    // refused: hyper switches only once the request was read, and a body
    // announced but never sent would hold the connection (and its slot).
    let handshake = upgrade::requested(request.method(), request.version(), request.headers());
    let handshake_body = handshake.is_some() && has_body(request.headers());
    let upgrade = handshake
        .filter(|_| !handshake_body)
        .map(|protocol| VisitorUpgrade {
            protocol,
            on: hyper::upgrade::on(&mut request),
        });
    let request_id = new_request_id();
    let host = host_of(&request);
    let method = request.method().clone();
    // Without the query: it can carry tokens, and this goes to the log.
    let path = request.uri().path().to_owned();
    let matched = matched_path(&path);
    // The error page picks HTML or text by Accept; the request itself is
    // gone by then.
    let wants_html = pages::wants_html(request.headers());
    let snapshot = ctx.live.current();
    let site = host
        .as_ref()
        .and_then(|(_, host)| snapshot.site_entry(host));
    // A paused owner's site answers the "paused" page before anything
    // else: no redirect, route, cache or origin, and not metered.
    let paused = site.is_some_and(|(site, _)| site.paused);
    // Requests to a site count; unknown hosts and paused sites do not.
    let meter = site.filter(|_| !paused).map(|(site, entry)| {
        Meter::new(
            &ctx.stats,
            site.id,
            entry.clone(),
            site.cache && ctx.cache.is_some(),
            TopKeys::of(
                &path,
                request.headers(),
                // HTTP/3 requests may not carry their version.
                if via == Via::Http3 {
                    http::Version::HTTP_3
                } else {
                    request.version()
                },
            ),
        )
    });
    // An exact hostname of the site other than its canonical one: wildcard
    // matches have no single name to send to and always serve.
    let canonical = match (&host, site) {
        (Some((_, host)), Some((site, entry))) if **entry == **host => site
            .canonical_hostname
            .as_deref()
            .filter(|canonical| canonical != host),
        _ => None,
    };
    // Access rules run before the redirects and the cache, so a refused
    // visitor gets no cached copy.
    let refused = match (&matched, site, &meter) {
        (Ok(matched), Some((site, _)), Some(_)) => refusal(ctx, site, matched, &request, remote),
        _ => None,
    };
    let routed = match (&matched, &host, site, &meter, canonical) {
        _ if paused => Err(FetchError::new(
            Problem::Paused,
            "the site's owner is paused",
        )),
        _ if refused.is_some() => Err(refused.expect("checked in the guard")),
        _ if handshake_body => Err(FetchError::new(
            Problem::BadRequest,
            "a WebSocket handshake with a body",
        )),
        (Err((problem, detail)), ..) => Err(FetchError::new(*problem, *detail)),
        (_, None, _, _, _) => Err(FetchError::new(Problem::BadRequest, "missing or bad Host")),
        (_, Some((authority, _)), Some((site, _)), Some(_), Some(canonical)) => {
            // The request's scheme, or straight to HTTPS when the site
            // redirects plain HTTP anyway (one hop instead of two).
            let https =
                scheme == "https" || (site.https_redirect && snapshot.cert(canonical).is_some());
            let port = if https && scheme == "http" {
                ctx.https_port
            } else {
                authority
                    .parse::<http::uri::Authority>()
                    .ok()
                    .and_then(|a| a.port_u16())
                    .unwrap_or(if https { 443 } else { 80 })
            };
            Ok(redirect(&method, https, canonical, port, request.uri()))
        }
        (_, Some((_, host)), Some((site, _)), Some(_), _)
            if scheme == "http" && site.https_redirect && snapshot.cert(host).is_some() =>
        {
            Ok(redirect(&method, true, host, ctx.https_port, request.uri()))
        }
        (Ok(matched), Some((authority, host)), Some((site, _)), Some(meter), _) => {
            match path_rules(&mut request, matched, site) {
                Err(err) => Err(err),
                Ok(Ruled::Redirect(response)) => Ok(response),
                Ok(Ruled::Serve { rewritten }) => {
                    let to = Route {
                        authority: authority.clone(),
                        host: host.clone(),
                        path: rewritten.as_deref().unwrap_or(matched),
                        rewritten: rewritten.is_some(),
                        site,
                        meter,
                        upgrade,
                    };
                    route(request, remote, scheme, to, &request_id, ctx).await
                }
            }
        }
        _ => Err(FetchError::new(
            Problem::UnknownHost,
            "no site has this hostname",
        )),
    };
    let mut response = match routed {
        Ok(mut response) => {
            if let Some(meter) = &meter {
                let cache_status = cache::Status::of(&response);
                meter.answered(Outcome::Answered(response.status().as_u16(), cache_status));
            }
            // After the cache stored its copy: rules apply to every answer
            // from the origin or the cache, and a change needs no purge.
            if let (Some((site, _)), Ok(matched)) = (site, &matched) {
                headers::apply(&site.header_rules, matched, response.headers_mut());
            }
            response
        }
        Err(err) => {
            macro_rules! log {
                ($level:ident) => {
                    $level!(
                        id = %request_id,
                        host = host.as_ref().map_or("", |(_, h)| h.as_str()),
                        // The site the host matched; left out when none did.
                        site = site.map(|(site, _)| tracing::field::display(site.id)),
                        %method,
                        path,
                        proto = via.protocol(),
                        status = err.problem.status().as_u16(),
                        "{}",
                        err.detail
                    )
                };
            }
            // A flood of blocked or limited requests must not flood the log.
            if matches!(err.problem, Problem::Blocked | Problem::RateLimited { .. }) {
                log!(debug);
            } else {
                log!(info);
            }
            if let Some(meter) = &meter {
                meter.answered(match err.problem {
                    Problem::Blocked => Outcome::Blocked,
                    Problem::RateLimited { .. } => Outcome::RateLimited,
                    _ => Outcome::EdgeError,
                });
            }
            let owner_hints = site
                .and_then(|(site, _)| site.owner_hints)
                .unwrap_or(ctx.owner_hints);
            // The API node's branding once synced, else this node's own.
            let branding = snapshot.branding().unwrap_or(&ctx.branding);
            let info = PageInfo {
                pop: &ctx.pop,
                request_id: &request_id,
                host: host.as_ref().map(|(_, h)| h.as_str()),
                method: method.as_str(),
                path: &path,
                owner_hints,
                operator: &branding.operator,
                help_url: branding.help_url.as_deref(),
            };
            pages::render(err.problem, &info, wants_html)
        }
    };
    if let Some(meter) = &meter {
        response = response.map(|body| meter.count_out(body));
    }
    set_via(&mut response);
    let headers = response.headers_mut();
    if let Some(pop) = &ctx.pop_header {
        headers.insert(X_MYCEL_POP, pop.clone());
    }
    if let Ok(id) = HeaderValue::from_str(&request_id) {
        headers.insert(X_MYCEL_ID, id);
    }
    edge_headers(headers, via, site.map(|(site, _)| site), ctx);
    response
}

/// `x-mycel-via`: the PoP of the relay peer whose agent answered (from the
/// response's [`RelayedVia`] extension), next to `x-mycel-pop`. An
/// origin's own `x-mycel-via` never passes.
fn set_via<B>(response: &mut Response<B>) {
    let via = response
        .extensions()
        .get::<RelayedVia>()
        .map(|via| via.0.clone());
    let headers = response.headers_mut();
    headers.remove(X_MYCEL_VIA);
    if let Some(via) = via {
        headers.insert(X_MYCEL_VIA, via);
    }
}

/// Mycel's own `Alt-Svc` and `Strict-Transport-Security`, set on the way
/// out (after the cache and the site's header rules, so never stored and
/// always current). The origin's `Alt-Svc` never passes: it would name the
/// origin's ports. Over HTTPS and HTTP/3, for a known site: `Alt-Svc`
/// offers HTTP/3 when the edge and the site have it on and an HTTP/3
/// endpoint takes the address the visitor reached (see [`Via::Https`]),
/// and an HTTP/3 request to a site with it off gets `clear`; the site's
/// HSTS value replaces the origin's (without one the origin's passes).
/// Over plain HTTP the edge adds neither, and an origin's HSTS passes as
/// it is (browsers ignore HSTS over HTTP).
fn edge_headers(headers: &mut HeaderMap, via: Via, site: Option<&EdgeSite>, ctx: &Ctx) {
    headers.remove(header::ALT_SVC);
    let Some(site) = site.filter(|_| via != Via::Http) else {
        return;
    };
    if let Some(hsts) = &site.hsts {
        headers.insert(header::STRICT_TRANSPORT_SECURITY, hsts.clone());
    }
    match (&ctx.alt_svc, site.http3) {
        (Some(alt_svc), true) if via.offers_h3() => {
            headers.insert(header::ALT_SVC, alt_svc.clone());
        }
        (_, false) if via == Via::Http3 => {
            headers.insert(header::ALT_SVC, ALT_SVC_CLEAR);
        }
        _ => {}
    }
}

/// Why the site's access rules refuse the request, if they do. The log
/// line names the rule by its position in `mycel site rule list` (from 1);
/// the page does not. `path` is the normalized path, before any rewrite.
fn refusal(
    ctx: &Ctx,
    site: &EdgeSite,
    path: &str,
    request: &Request<TunnelBody>,
    remote: SocketAddr,
) -> Option<FetchError> {
    if site.access.is_empty() {
        return None;
    }
    let facts = RequestFacts {
        path,
        method: request.method(),
        ip: remote.ip().to_canonical(),
        user_agent: request
            .headers()
            .get(header::USER_AGENT)
            .map(HeaderValue::as_bytes),
    };
    match ctx.access.check(site.id, &site.access, &facts) {
        Verdict::Pass => None,
        Verdict::Block { rule } => Some(FetchError::new(
            Problem::Blocked,
            format!("blocked by access rule {}", rule + 1),
        )),
        Verdict::Limited { rule, retry_after } => Some(FetchError::new(
            Problem::RateLimited { retry_after },
            format!(
                "rate limited by access rule {} (retry after {retry_after} s)",
                rule + 1
            ),
        )),
    }
}

/// The path rules and Pages are matched against (see [`normalize_path`]),
/// or why the request is refused.
fn matched_path(path: &str) -> Result<String, (Problem, &'static str)> {
    if path.len() > MAX_PATH_LEN {
        return Err((Problem::UriTooLong, "path longer than 8 KiB"));
    }
    normalize_path(path).ok_or((Problem::BadPath, "a . or .. segment in the path"))
}

/// A permanent redirect to the same path and query on `host`: 301 for GET
/// and HEAD, 308 (method kept) for the rest. The port only when it is not
/// the scheme's default.
fn redirect(
    method: &Method,
    https: bool,
    host: &str,
    port: u16,
    uri: &http::Uri,
) -> Response<TunnelBody> {
    let status = if matches!(*method, Method::GET | Method::HEAD) {
        StatusCode::MOVED_PERMANENTLY
    } else {
        StatusCode::PERMANENT_REDIRECT
    };
    let (scheme, default_port) = if https { ("https", 443) } else { ("http", 80) };
    let port = if port == default_port {
        String::new()
    } else {
        format!(":{port}")
    };
    let path = uri.path_and_query().map_or("/", |p| p.as_str());
    let location = format!("{scheme}://{host}{port}{path}");
    let mut response = pages::empty(status);
    if let Ok(location) = HeaderValue::from_str(&location) {
        response.headers_mut().insert(header::LOCATION, location);
    }
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// What a site's redirects and rewrites made of a request.
enum Ruled {
    /// A redirect matched: its answer.
    Redirect(Response<TunnelBody>),
    /// Serve the request; `rewritten` = the decoded path a rewrite put in
    /// its URI (`None`: no rewrite matched, the visitor's path).
    Serve { rewritten: Option<String> },
}

/// The site's redirects, then its rewrites, on `path` (the visitor's,
/// decoded) and the request's raw query; the first match of each counts,
/// and a rewrite is applied once (never matched again). A redirect answers
/// with its status and `Location` and nothing else (no `Cache-Control`: a
/// permanent one may be cached by the browser as HTTP says), for any
/// method. A rewrite replaces the path and query in the request's URI (the
/// scheme and authority of an absolute-form URI stay), so everything after
/// it sees the new path. A rewritten path with a `.` or `..` segment is
/// refused like such a request. A `Location` or URI that cannot be sent is
/// logged and that rule skipped: no redirect, or no rewrite. The rules
/// encode what they fill in, so this only guards against a bug.
fn path_rules(
    request: &mut Request<TunnelBody>,
    path: &str,
    site: &EdgeSite,
) -> Result<Ruled, FetchError> {
    let rules = &site.path_rules;
    if rules.is_empty() {
        return Ok(Ruled::Serve { rewritten: None });
    }
    let query = request.uri().query();
    if let Some(to) = rules.redirect(path, query) {
        match HeaderValue::from_str(&to.location) {
            Ok(location) => {
                let mut response = pages::empty(to.status);
                response.headers_mut().insert(header::LOCATION, location);
                return Ok(Ruled::Redirect(response));
            }
            Err(_) => warn!(
                site = %site.name,
                location = to.location,
                "a redirect's Location is not a valid header value; skipped"
            ),
        }
    }
    let Some(rewritten) = rules.rewrite(path, query) else {
        return Ok(Ruled::Serve { rewritten: None });
    };
    let Some(decoded) = rewritten.path else {
        return Err(FetchError::new(
            Problem::BadPath,
            "a . or .. segment in the rewritten path",
        ));
    };
    let mut parts = request.uri().clone().into_parts();
    match rewritten.path_and_query.parse() {
        Ok(path_and_query) => parts.path_and_query = Some(path_and_query),
        Err(_) => {
            warn!(
                site = %site.name,
                path = rewritten.path_and_query,
                "a rewritten path is not a valid URI; skipped"
            );
            return Ok(Ruled::Serve { rewritten: None });
        }
    }
    match http::Uri::from_parts(parts) {
        Ok(uri) => *request.uri_mut() = uri,
        Err(err) => {
            warn!(
                site = %site.name,
                path = rewritten.path_and_query,
                "a rewritten URI cannot be built ({err}); skipped"
            );
            return Ok(Ruled::Serve { rewritten: None });
        }
    }
    Ok(Ruled::Serve {
        rewritten: Some(decoded),
    })
}

/// Where a request goes: its site, found by Host.
struct Route<'a> {
    /// As sent, for the origin.
    authority: String,
    /// Bare lowercase host.
    host: String,
    /// What routes, cache rules and the Pages version match: the path
    /// percent-decoded (after a rewrite: the rewritten one).
    path: &'a str,
    /// A rewrite set the path: Pages serves the file there and never
    /// redirects to its canonical URL (the visitor never asked for it).
    rewritten: bool,
    site: &'a EdgeSite,
    meter: &'a Meter,
    /// A WebSocket handshake's protocol and the visitor's side.
    upgrade: Option<VisitorUpgrade>,
}

/// What a WebSocket handshake asks for, and the visitor's connection once
/// the 101 is out.
struct VisitorUpgrade {
    protocol: String,
    on: OnUpgrade,
}

/// Upgraded connections on this edge: the limits, and how many each site
/// has open.
pub(crate) struct Upgrades {
    idle_timeout: Duration,
    max_per_site: usize,
    open: Mutex<HashMap<Uuid, usize>>,
}

impl Upgrades {
    pub(crate) fn new(config: &WebSocketsConfig) -> Arc<Self> {
        Arc::new(Self {
            idle_timeout: Duration::from_secs(config.idle_timeout.0),
            max_per_site: config.max_per_site,
            open: Mutex::default(),
        })
    }

    /// A slot for one more upgraded connection of `site`, if it has fewer
    /// than `max_per_site`.
    fn acquire(self: &Arc<Self>, site: Uuid) -> Option<UpgradeSlot> {
        let mut open = self.open.lock().unwrap();
        let count = open.entry(site).or_default();
        if *count >= self.max_per_site {
            if *count == 0 {
                open.remove(&site);
            }
            return None;
        }
        *count += 1;
        Some(UpgradeSlot {
            upgrades: self.clone(),
            site,
        })
    }
}

/// One of a site's upgraded connections (or a handshake on its way),
/// counted until dropped.
struct UpgradeSlot {
    upgrades: Arc<Upgrades>,
    site: Uuid,
}

impl Drop for UpgradeSlot {
    fn drop(&mut self) {
        let mut open = self.upgrades.open.lock().unwrap();
        if let Some(count) = open.get_mut(&self.site) {
            *count -= 1;
            if *count == 0 {
                open.remove(&self.site);
            }
        }
    }
}

/// Site -> its Pages version, or its origin (through the cache if the site
/// has it on). A path the site's routes send to the origin skips both the
/// Pages version and the cache: the answer is never looked up, stored or
/// served from the cache. A WebSocket handshake skips the cache too; after
/// the origin's 101 the connection is spliced ([`switch`]).
async fn route(
    request: Request<TunnelBody>,
    remote: SocketAddr,
    scheme: &'static str,
    to: Route<'_>,
    request_id: &str,
    ctx: &Arc<Ctx>,
) -> Result<Response<TunnelBody>, FetchError> {
    let Route {
        authority,
        host,
        path,
        rewritten,
        site,
        meter,
        upgrade,
    } = to;
    let to_origin = matches!(
        routes::target_for(&site.routes, path),
        Some(RouteTarget::Origin)
    );
    // A deployed version serves the whole site (but for what routes send to
    // the origin); the origin is not asked.
    if !to_origin
        && site.pages.is_some()
        && let Some(assets) = &ctx.assets
        && let Some(served) = assets.served(site.id)
    {
        let (parts, _) = request.into_parts();
        return Ok(assets
            .serve(
                &served,
                &parts.method,
                &parts.uri,
                path,
                rewritten,
                &parts.headers,
            )
            .await);
    }
    // No origin to fall back to: nothing deployed, or this edge does not
    // have the active version's files yet (an earlier ready version is
    // served above until the new one is).
    if site.target == Target::PagesOnly {
        return Err(if site.pages.is_some() {
            FetchError::new(
                Problem::Deploying,
                "the Pages version is not on this edge yet",
            )
        } else {
            FetchError::new(
                Problem::NothingDeployed,
                "the site has no origin and no Pages version",
            )
        });
    }
    // A site's only origin, a tunnel that cannot be used: nothing to
    // serve, not even from the cache. With fallbacks, `origin::fetch_site`
    // checks each tunnel and moves on.
    if site.fallbacks.is_empty()
        && let Target::Tunnel(id) = &site.target
    {
        origin::usable_tunnel(ctx, *id)?;
    }
    // The origin, then the fallbacks.
    let targets: Arc<[Target]> = std::iter::once(&site.target)
        .chain(&site.fallbacks)
        .cloned()
        .collect();

    let site_id = site.id;
    let decision = ctx
        .cache
        .as_ref()
        .filter(|_| !to_origin && upgrade.is_none())
        .map(|_| cache::decide(request.method(), request.headers(), path, site));
    let (parts, body) = request.into_parts();
    let client_ip = remote.ip().to_canonical();
    if let (Some(cache), Some(Decision::Use { rule_ttl })) = (&ctx.cache, &decision) {
        let visit = Visit {
            method: parts.method,
            uri: parts.uri,
            headers: parts.headers,
            host,
            authority,
            client_ip,
            request_id: request_id.to_owned(),
            scheme,
            meter: meter.clone(),
        };
        return cache.serve(ctx, visit, site_id, *rule_ttl, targets).await;
    }
    let request = OriginRequest {
        parts,
        body,
        authority,
        client_ip,
        request_id: request_id.to_owned(),
        scheme,
    };
    let slot = match &upgrade {
        Some(_) => match ctx.upgrades.acquire(site_id) {
            Some(slot) => Some(slot),
            None => {
                return Err(FetchError::new(
                    Problem::TooManyWebSockets,
                    format!(
                        "site {} has {} WebSocket connections on this edge",
                        site.name, ctx.upgrades.max_per_site
                    ),
                ));
            }
        },
        None => None,
    };
    let protocol = upgrade.as_ref().map(|upgrade| upgrade.protocol.as_str());
    let mut response = origin::fetch_site(ctx, &targets, request, protocol, meter).await?;
    if ctx.cache.is_some() {
        cache::Status::Bypass.set(&mut response);
    }
    // The origin switched: the bytes pass both ways in a task that holds
    // the slot until the connection ends.
    if let (Some(visitor), Some(slot), Some(origin)) = (
        upgrade,
        slot,
        response.extensions_mut().remove::<OriginUpgrade>(),
    ) {
        let counters = UpgradeCounters::new(meter, origin::answered_tunnel(&response));
        let times = (ctx.response_timeout, ctx.upgrades.idle_timeout);
        tokio::spawn(switch(visitor.on, origin, times, counters, slot));
    }
    Ok(response)
}

/// The bytes of a switched connection, visitor <-> origin, until both
/// closed, either failed or it was idle for `idle` (see
/// [`upgrade::splice`]); counted as they pass. The visitor's side must
/// switch within `switching`, then the origin's within another
/// `switching`, else the slot goes.
async fn switch(
    visitor: OnUpgrade,
    origin: OriginUpgrade,
    (switching, idle): (Duration, Duration),
    mut counters: UpgradeCounters,
    _slot: UpgradeSlot,
) {
    let visitor = match tokio::time::timeout(switching, visitor).await {
        Ok(Ok(upgraded)) => TokioIo::new(upgraded),
        Ok(Err(err)) => return debug!("visitor upgrade: {err}"),
        Err(_) => return debug!("visitor upgrade: timed out"),
    };
    let origin = match tokio::time::timeout(switching, origin.take()).await {
        Ok(Ok(origin)) => origin,
        Ok(Err(err)) => return debug!("origin upgrade: {err}"),
        Err(_) => return debug!("origin upgrade: timed out"),
    };
    let spliced = upgrade::splice(visitor, origin, Some(idle), |way, bytes| match way {
        Way::AToB => counters.towards_origin(bytes),
        Way::BToA => counters.towards_visitor(bytes),
    })
    .await;
    if let Err(err) = spliced {
        debug!("upgraded connection: {err}");
    }
}

/// Whether a request announces a body: `Transfer-Encoding`, or a
/// `Content-Length` other than 0.
fn has_body(headers: &HeaderMap) -> bool {
    headers.contains_key(header::TRANSFER_ENCODING)
        || headers.get(header::CONTENT_LENGTH).is_some_and(|length| {
            length
                .to_str()
                .ok()
                .and_then(|length| length.trim().parse::<u64>().ok())
                != Some(0)
        })
}

/// The authority as sent (for the origin) and the bare lowercase host (for
/// routing). The request target's authority wins over `Host` (RFC 9112
/// §3.2.2; for h2 and h3 it is `:authority`).
fn host_of<B>(request: &Request<B>) -> Option<(String, String)> {
    let authority = match request.uri().authority() {
        Some(authority) => authority.clone(),
        None => request
            .headers()
            .get(header::HOST)?
            .to_str()
            .ok()?
            .parse()
            .ok()?,
    };
    let host = bare(&authority)?;
    // Userinfo (`user@`) never goes on: Host has none.
    let sent = match authority.port() {
        Some(port) => format!("{}:{port}", authority.host()),
        None => authority.host().to_owned(),
    };
    Some((sent, host))
}

/// The bare lowercase host requests with `authority` (as [`host_of`] gave
/// it) are routed by.
pub(crate) fn routing_host(authority: &str) -> Option<String> {
    bare(&authority.parse().ok()?)
}

fn bare(authority: &http::uri::Authority) -> Option<String> {
    let host = bare_host(authority.host())
        .trim_end_matches('.')
        .to_ascii_lowercase();
    (!host.is_empty()).then_some(host)
}

/// 16 hex digits; shown on error pages and sent to the origin.
fn new_request_id() -> String {
    format!("{:016x}", rand::random::<u64>())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The authority handed on has no userinfo; the port and IPv6
    /// brackets stay.
    #[test]
    fn authority_without_userinfo() {
        let of = |uri: &str| {
            let request = Request::builder().uri(uri).body(()).unwrap();
            host_of(&request).unwrap()
        };
        assert_eq!(
            of("http://x@A.test:8080/"),
            ("A.test:8080".into(), "a.test".into())
        );
        assert_eq!(of("http://user:pw@a.test/").0, "a.test");
        assert_eq!(of("http://[2001:db8::1]:81/").0, "[2001:db8::1]:81");
    }

    /// `x-mycel-via` comes only from the relay: an origin's header is
    /// removed and the holder's PoP from the extension is set.
    #[test]
    fn via_header_from_the_relay_only() {
        let mut from_origin = Response::new(());
        from_origin
            .headers_mut()
            .insert(X_MYCEL_VIA, HeaderValue::from_static("fake"));
        set_via(&mut from_origin);
        assert!(from_origin.headers().get(X_MYCEL_VIA).is_none());

        let mut relayed = Response::new(());
        relayed
            .headers_mut()
            .insert(X_MYCEL_VIA, HeaderValue::from_static("fake"));
        relayed
            .extensions_mut()
            .insert(RelayedVia(HeaderValue::from_static("pop-2")));
        set_via(&mut relayed);
        let values: Vec<_> = relayed.headers().get_all(X_MYCEL_VIA).iter().collect();
        assert_eq!(values, ["pop-2"]);

        let mut plain = Response::new(());
        set_via(&mut plain);
        assert!(plain.headers().is_empty());
    }

    /// A request head cut short gets a 408 once the head timeout is over,
    /// and the connection closes; a connection that sends nothing, or
    /// nothing after an answer, just closes.
    #[tokio::test(flavor = "multi_thread")]
    async fn slow_request_heads() {
        use tokio::{
            io::AsyncReadExt,
            net::{TcpListener, TcpStream},
        };

        let dir = crate::access::test_db::TempDir::new();
        let config: crate::Config = toml::from_str(&format!(
            r#"
            pop = "test"
            state_dir = "{}"
            tunnel_listen = "127.0.0.1:0"
            http_listen = "127.0.0.1:0"
            https_listen = "127.0.0.1:0"
            "#,
            dir.0.display()
        ))
        .unwrap();
        let store = config.open_store().await.unwrap();
        let edge = crate::Edge::start(&config, store).await.unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ctx = edge.ctx().clone();
        let limit = Duration::from_millis(300);
        tokio::spawn(async move {
            while let Ok((tcp, remote)) = listener.accept().await {
                let ctx = ctx.clone();
                tokio::spawn(serve_with_head_timeout(tcp, remote, Via::Http, ctx, limit));
            }
        });
        // What the edge sends after `sent`, until it closes.
        let answer = |sent: &'static [u8]| async move {
            let mut tcp = TcpStream::connect(addr).await.unwrap();
            tcp.write_all(sent).await.unwrap();
            let mut answer = Vec::new();
            tokio::time::timeout(Duration::from_secs(5), tcp.read_to_end(&mut answer))
                .await
                .expect("closed in time")
                .unwrap();
            String::from_utf8(answer).unwrap()
        };

        let cut = answer(b"GET / HTTP/1.1\r\nHost: x.test\r\nAccept: text/").await;
        assert!(cut.starts_with("HTTP/1.1 408 Request Timeout\r\n"), "{cut}");
        assert!(cut.contains("\r\nx-mycel-pop: test\r\n"), "{cut}");
        assert!(cut.contains("connection: close"), "{cut}");

        assert_eq!(answer(b"").await, "", "nothing sent: closed");
        // The start of an HTTP/2 preface is not an HTTP/1.1 head.
        assert_eq!(answer(b"PRI * HTTP/2").await, "", "cut preface: closed");

        let idle = answer(b"GET / HTTP/1.1\r\nHost: x.test\r\n\r\n").await;
        assert!(idle.starts_with("HTTP/1.1 421 "), "{idle}");
        assert!(!idle.contains("408 Request Timeout"), "{idle}");
        edge.shutdown().await;
    }

    /// The head timeout counts from the moment an answer is out, not from
    /// when the edge has it ready: a visitor that reads a big answer slowly
    /// gets all of it, and the next request on the connection is answered.
    /// A request body the edge did not read is not a request head: no 408
    /// after it.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_slow_reader_gets_the_whole_answer() {
        use tokio::{
            io::{AsyncBufReadExt, AsyncReadExt, BufReader},
            net::{TcpListener, TcpSocket, TcpStream},
        };

        use crate::store::{DEFAULT_OWNER, SiteSpec};

        const BIG: usize = 1 << 20;
        // `/big`: a MiB; anything else: "ok". Keep-alive. The answer goes
        // out before the request's body is read; the bodies it got go to
        // `uploads`.
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin.local_addr().unwrap();
        let (uploads, mut uploaded) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = origin.accept().await {
                let uploads = uploads.clone();
                tokio::spawn(async move {
                    let mut tcp = BufReader::new(tcp);
                    loop {
                        let mut first = String::new();
                        if tcp.read_line(&mut first).await.unwrap_or(0) == 0 {
                            return;
                        }
                        let mut length = 0;
                        loop {
                            let mut line = String::new();
                            if tcp.read_line(&mut line).await.unwrap_or(0) == 0 {
                                return;
                            }
                            if line == "\r\n" {
                                break;
                            }
                            if let Some((name, value)) = line.split_once(':')
                                && name.eq_ignore_ascii_case("content-length")
                            {
                                length = value.trim().parse().unwrap();
                            }
                        }
                        let body = if first.contains(" /big ") {
                            vec![b'x'; BIG]
                        } else {
                            b"ok".to_vec()
                        };
                        let head =
                            format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n", body.len());
                        let out = tcp.get_mut();
                        if out.write_all(head.as_bytes()).await.is_err()
                            || out.write_all(&body).await.is_err()
                        {
                            return;
                        }
                        let mut upload = vec![0; length];
                        if tcp.read_exact(&mut upload).await.is_err() {
                            return;
                        }
                        if length > 0 {
                            let _ = uploads.send(upload);
                        }
                    }
                });
            }
        });

        let dir = crate::access::test_db::TempDir::new();
        let config: crate::Config = toml::from_str(&format!(
            r#"
            pop = "test"
            state_dir = "{}"
            tunnel_listen = "127.0.0.1:0"
            http_listen = "127.0.0.1:0"
            https_listen = "127.0.0.1:0"
            "#,
            dir.0.display()
        ))
        .unwrap();
        let store = config.open_store().await.unwrap();
        store
            .create_site(
                DEFAULT_OWNER,
                SiteSpec {
                    name: "big".into(),
                    hostnames: vec!["big.test".into()],
                    origin: Some(format!("http://{origin_addr}").parse().unwrap()),
                    origin_tls: Default::default(),
                    owner_hints: None,
                    cache: false,
                    cache_rules: Vec::new(),
                    https_redirect: false,
                    canonical_hostname: None,
                    header_rules: Vec::new(),
                    fallback_origins: Vec::new(),
                    rules: Vec::new(),
                    http3: true,
                    hsts: None,
                    redirects: Vec::new(),
                    rewrites: Vec::new(),
                },
            )
            .await
            .unwrap();
        let edge = crate::Edge::start(&config, store).await.unwrap();
        // Small socket buffers (connections take the listener's) on both
        // sides: the answer waits in hyper's buffer, not in the kernel's.
        let listener = TcpSocket::new_v4().unwrap();
        listener.set_send_buffer_size(4096).unwrap();
        listener.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let listener = listener.listen(16).unwrap();
        let addr = listener.local_addr().unwrap();
        let ctx = edge.ctx().clone();
        let limit = Duration::from_millis(200);
        tokio::spawn(async move {
            while let Ok((tcp, remote)) = listener.accept().await {
                let ctx = ctx.clone();
                tokio::spawn(serve_with_head_timeout(tcp, remote, Via::Http, ctx, limit));
            }
        });

        // `/big` with `head`, the answer read slowly (about 400 KB/s:
        // several head timeouts); `late`, a body sent once all but the last
        // 128 KiB of the answer came, the rest read at 200 KB/s (hyper has
        // it all by then: the request ends after the answer). Then one more
        // request on the connection.
        let slowly = |head: &'static [u8], late: &'static [u8]| async move {
            let socket = TcpSocket::new_v4().unwrap();
            socket.set_recv_buffer_size(4096).unwrap();
            let mut tcp = socket.connect(addr).await.unwrap();
            tcp.write_all(head).await.unwrap();
            let mut got = Vec::new();
            let mut sent_late = late.is_empty();
            let started = std::time::Instant::now();
            let whole = loop {
                let mut chunk = [0; 8192];
                let take = if sent_late && !late.is_empty() {
                    4096
                } else {
                    8192
                };
                let n = tokio::time::timeout(Duration::from_secs(10), tcp.read(&mut chunk[..take]))
                    .await
                    .expect("the answer goes on")
                    .unwrap();
                got.extend_from_slice(&chunk[..n]);
                if let Some(end) = got.windows(4).position(|w| w == b"\r\n\r\n") {
                    if got.len() >= end + 4 + BIG {
                        break true;
                    }
                    if !sent_late && got.len() >= end + 4 + BIG - (128 << 10) {
                        tcp.write_all(late).await.unwrap();
                        sent_late = true;
                    }
                }
                if n == 0 {
                    break false;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            };
            let head = String::from_utf8_lossy(&got[..got.len().min(200)]).into_owned();
            assert!(whole, "cut after {} bytes: {head}", got.len());
            assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
            assert!(started.elapsed() > limit * 3, "{:?}", started.elapsed());

            tcp.write_all(b"GET /small HTTP/1.1\r\nHost: big.test\r\n\r\n")
                .await
                .unwrap();
            let mut rest = Vec::new();
            tokio::time::timeout(Duration::from_secs(5), tcp.read_to_end(&mut rest))
                .await
                .expect("closed when idle")
                .unwrap();
            let rest = String::from_utf8(rest).unwrap();
            assert!(rest.starts_with("HTTP/1.1 200 "), "{rest}");
            assert!(rest.ends_with("\r\n\r\nok"), "{rest}");
        };
        slowly(b"GET /big HTTP/1.1\r\nHost: big.test\r\n\r\n", b"").await;
        slowly(
            b"POST /big HTTP/1.1\r\nHost: big.test\r\ncontent-length: 4\r\n\r\n",
            b"late",
        )
        .await;
        let upload = tokio::time::timeout(Duration::from_secs(1), uploaded.recv()).await;
        assert_eq!(upload.unwrap().unwrap(), b"late");

        // A body the edge does not read (no site): a 421, then the
        // connection is idle or closed, never a 408.
        let mut tcp = TcpStream::connect(addr).await.unwrap();
        tcp.write_all(b"POST / HTTP/1.1\r\nHost: none.test\r\ncontent-length: 5\r\n\r\n")
            .await
            .unwrap();
        tcp.write_all(b"hello").await.unwrap();
        let mut answer = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), tcp.read_to_end(&mut answer))
            .await
            .expect("closed in time")
            .unwrap();
        let answer = String::from_utf8(answer).unwrap();
        assert!(answer.starts_with("HTTP/1.1 421 "), "{answer}");
        assert!(!answer.contains("408 Request Timeout"), "{answer}");
        edge.shutdown().await;
    }

    /// Countries from the GeoIP file in the state directory, loaded when
    /// the edge starts: the test client (loopback) is in `XX`. Without a
    /// file no country matches.
    #[tokio::test(flavor = "multi_thread")]
    async fn country_rules_with_the_geoip_file() {
        use bytes::Bytes;
        use http_body_util::Full;
        use hyper_util::client::legacy::Client;
        use mycel_api::types::{AccessAction, AccessRule};

        use crate::{
            access::{GEOIP_FILE, test_db},
            store::{DEFAULT_OWNER, SiteSpec},
        };

        for with_file in [true, false] {
            let dir = test_db::TempDir::new();
            if with_file {
                let geoip = dir.0.join(GEOIP_FILE);
                std::fs::create_dir_all(geoip.parent().unwrap()).unwrap();
                std::fs::write(
                    &geoip,
                    test_db::build(&[("127.0.0.0/8", "XX"), ("::1/128", "XX")]),
                )
                .unwrap();
            }
            let config: crate::Config = toml::from_str(&format!(
                r#"
                pop = "test"
                state_dir = "{}"
                tunnel_listen = "127.0.0.1:0"
                http_listen = "127.0.0.1:0"
                https_listen = "127.0.0.1:0"
                "#,
                dir.0.display()
            ))
            .unwrap();
            let store = config.open_store().await.unwrap();
            for (name, country) in [("xx", "XX"), ("yy", "YY")] {
                let mut rule = AccessRule::new("*", AccessAction::Block);
                rule.countries = vec![country.into()];
                store
                    .create_site(
                        DEFAULT_OWNER,
                        SiteSpec {
                            name: name.into(),
                            hostnames: vec![format!("{name}.test")],
                            // Nothing listens on port 1.
                            origin: Some("http://127.0.0.1:1".parse().unwrap()),
                            origin_tls: Default::default(),
                            owner_hints: None,
                            cache: false,
                            cache_rules: Vec::new(),
                            https_redirect: false,
                            canonical_hostname: None,
                            header_rules: Vec::new(),
                            fallback_origins: Vec::new(),
                            rules: vec![rule],
                            http3: true,
                            hsts: None,
                            redirects: Vec::new(),
                            rewrites: Vec::new(),
                        },
                    )
                    .await
                    .unwrap();
            }
            let edge = crate::Edge::start(&config, store).await.unwrap();
            let client = Client::builder(hyper_util::rt::TokioExecutor::new()).build_http();
            let status = |host: &'static str| {
                let client = client.clone();
                let uri = format!("http://{}/", edge.http_addr);
                async move {
                    let request = Request::builder()
                        .uri(uri)
                        .header(header::HOST, host)
                        .body(Full::new(Bytes::new()))
                        .unwrap();
                    client.request(request).await.unwrap().status()
                }
            };
            let xx = if with_file {
                StatusCode::FORBIDDEN
            } else {
                StatusCode::BAD_GATEWAY
            };
            assert_eq!(status("xx.test").await, xx);
            // Another country: through to the (unreachable) origin.
            assert_eq!(status("yy.test").await, StatusCode::BAD_GATEWAY);
            edge.shutdown().await;
        }
    }
}
