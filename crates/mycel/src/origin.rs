//! Fetching a visitor's request from a site's origin: through a tunnel or
//! straight over HTTP or HTTPS, behind the `[origins]` guard; with
//! fallback origins, from the first that answers ([`fetch_site`]). The
//! cache sits in front of this. A WebSocket handshake that the origin
//! accepts (over HTTP/1.1, or through a tunnel with [`upgrade_tunnel`])
//! comes back as a 101 with the origin's side in its extensions
//! ([`OriginUpgrade`]).

mod failover;
mod guard;
mod tls;
mod upload;

use std::{
    collections::{HashMap, HashSet},
    error::Error as StdError,
    io,
    net::IpAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use http::{
    HeaderMap, HeaderValue, Request, Response, StatusCode, Uri,
    header::{self, HeaderName},
    request::Parts,
    uri::Authority,
};
use http_body_util::BodyExt;
use hyper::body::Body;
use hyper_util::{
    client::legacy::{Client, connect::Connect},
    rt::{TokioExecutor, TokioIo},
};
use mycel_api::types::{OriginTls, OriginVerify, addresses::bare_host};
use mycel_tunnel::{
    body::{
        TunnelBody, full_body, headers_from_wire, headers_to_wire, recv_body, send_body,
        without_hop_by_hop,
    },
    conn::{FrameReader, FrameWriter},
    error_chain,
    frame::{ErrorCode, Frame, RequestHead, ResponseHead, StreamError, UpgradeHead},
    tls::MAX_UPGRADED_STREAMS,
    upgrade,
};
use rustls::RootCertStore;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    time::timeout,
};
use tracing::debug;

pub(crate) use self::{
    failover::{answered_tunnel, fetch_site, usable_tunnel},
    upload::Upload,
};
use self::{
    guard::{GuardedConnector, Policy, Refused},
    tls::{HandshakeTimeout, TlsConnector},
    upload::UploadFailed,
};
use crate::{
    config::OriginsConfig,
    pages::Problem,
    registry::{Backoffs, InflightGuard, Registry, Session, Want},
    relay::Relay,
    store::{Snapshot, Target},
};

pub(crate) const X_MYCEL_ID: HeaderName = HeaderName::from_static("x-mycel-id");
const X_FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");
const X_FORWARDED_PROTO: HeaderName = HeaderName::from_static("x-forwarded-proto");

/// Time to set up a TCP connection to an HTTP(S) origin.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Time for the TLS handshake with an HTTPS origin, after TCP.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

type HttpsClient = Client<TlsConnector, TunnelBody>;
/// What an https client is made for: the check and the name.
type TlsKey = (OriginVerify, Option<String>);
/// The default setting; its client stays.
const DEFAULT_TLS: TlsKey = (OriginVerify::Public, None);

/// Pooled clients for HTTP and HTTPS origins, all behind the `[origins]`
/// guard.
pub(crate) struct OriginClients {
    connector: GuardedConnector,
    http: Client<GuardedConnector, TunnelBody>,
    roots: Arc<RootCertStore>,
    /// One client per TLS setting, made on first use: the pool keys on
    /// scheme and authority only, so a connection checked one way must not
    /// serve a site that wants another name or check. Settings no site
    /// uses any more go with each config update ([`Self::retain_for`]), so
    /// the sites bound the map.
    https: Mutex<HashMap<TlsKey, HttpsClient>>,
    handshake_timeout: Duration,
    /// Origins (by [`failover::key`]) whose requests failed lately: a
    /// site's other origins go first.
    pub(crate) backoff: Backoffs<String>,
}

impl OriginClients {
    /// Certificates checked against the webpki roots.
    pub(crate) fn new(config: &OriginsConfig) -> Self {
        Self::with_roots(tls::webpki_roots(), config)
    }

    /// With other roots (tests with a CA of their own).
    pub(crate) fn with_roots(roots: RootCertStore, config: &OriginsConfig) -> Self {
        let connector = GuardedConnector::new(Policy::new(config), CONNECT_TIMEOUT);
        Self {
            http: Client::builder(TokioExecutor::new()).build(connector.clone()),
            connector,
            roots: Arc::new(roots),
            https: Mutex::default(),
            handshake_timeout: HANDSHAKE_TIMEOUT,
            backoff: Backoffs::default(),
        }
    }

    /// Drops the https clients of settings no site in `snapshot` has (the
    /// default stays). Requests under way keep their clone of the client,
    /// and with it their connection.
    pub(crate) fn retain_for(&self, snapshot: &Snapshot) {
        if self
            .https
            .lock()
            .unwrap()
            .keys()
            .all(|key| *key == DEFAULT_TLS)
        {
            return;
        }
        // Outside the lock: a client made meanwhile is either still in use
        // (kept) or stale (dropped, made again on demand). Fallback origins
        // count like the site's origin.
        let used = snapshot
            .sites()
            .flat_map(|site| std::iter::once(&site.target).chain(&site.fallbacks))
            .filter_map(|target| match target {
                Target::Https { tls, .. } => Some((tls.verify, tls.server_name.clone())),
                _ => None,
            });
        self.retain(used);
    }

    /// Keeps the https clients of `used` settings and the default.
    fn retain(&self, used: impl IntoIterator<Item = TlsKey>) {
        let used: HashSet<TlsKey> = used.into_iter().collect();
        let mut clients = self.https.lock().unwrap();
        let before = clients.len();
        clients.retain(|key, _| *key == DEFAULT_TLS || used.contains(key));
        if clients.len() < before {
            debug!(
                dropped = before - clients.len(),
                kept = clients.len(),
                "unused origin TLS clients dropped"
            );
        }
    }

    fn https(&self, tls: &OriginTls) -> Result<HttpsClient, String> {
        let key = (tls.verify, tls.server_name.clone());
        let mut clients = self.https.lock().unwrap();
        if let Some(client) = clients.get(&key) {
            return Ok(client.clone());
        }
        let name = tls
            .server_name
            .as_deref()
            .map(tls::server_name)
            .transpose()?;
        let connector = TlsConnector::new(
            self.connector.clone(),
            tls::client_config(tls.verify, &self.roots),
            name,
            self.handshake_timeout,
        );
        let client = Client::builder(TokioExecutor::new()).build(connector);
        clients.insert(key, client.clone());
        Ok(client)
    }
}

/// A visitor request on its way to an origin.
pub(crate) struct OriginRequest {
    pub parts: Parts,
    /// The visitor's body, or an empty one (cache fills).
    pub body: TunnelBody,
    /// Authority as the visitor sent it.
    pub authority: String,
    pub client_ip: IpAddr,
    pub request_id: String,
    /// `http` or `https`: how the visitor reached the edge.
    pub scheme: &'static str,
}

/// Why a fetch failed; becomes an error page.
#[derive(Debug)]
pub(crate) struct FetchError {
    pub problem: Problem,
    pub detail: String,
    /// Nothing of the request reached an origin (no agent session, no
    /// stream, the agent's origin unreachable): safe to send elsewhere,
    /// whatever the method.
    pub unsent: bool,
}

impl FetchError {
    pub(crate) fn new(problem: Problem, detail: impl Into<String>) -> Self {
        Self {
            problem,
            detail: detail.into(),
            unsent: false,
        }
    }

    /// The origin saw nothing of the request.
    pub(crate) fn unsent(mut self) -> Self {
        self.unsent = true;
        self
    }
}

/// End-to-end request headers plus the edge's own: request ID, forwarded
/// client address and scheme. Host is the authority the request was
/// routed by (an absolute request target's or `:authority`, not a `Host`
/// that says otherwise). X-Forwarded-Proto is always the edge's: a visitor
/// must not claim https over http. An upgrade gets its `Connection` and
/// `Upgrade` back (hop-by-hop, dropped with the rest).
fn origin_headers(request: &OriginRequest, upgrade: Option<&str>) -> HeaderMap {
    let mut headers = without_hop_by_hop(&request.parts.headers);
    if let Ok(host) = HeaderValue::from_str(&request.authority) {
        headers.insert(header::HOST, host);
    }
    let ip = request.client_ip;
    let forwarded = match headers.get(&X_FORWARDED_FOR).and_then(|v| v.to_str().ok()) {
        Some(previous) => format!("{previous}, {ip}"),
        None => ip.to_string(),
    };
    if let Ok(value) = HeaderValue::from_str(&forwarded) {
        headers.insert(X_FORWARDED_FOR, value);
    }
    headers.insert(X_FORWARDED_PROTO, HeaderValue::from_static(request.scheme));
    if let Ok(id) = HeaderValue::from_str(&request.request_id) {
        headers.insert(X_MYCEL_ID, id);
    }
    if let Some(protocol) = upgrade {
        upgrade::add_fields(&mut headers, protocol);
    }
    headers
}

/// Fetches from a plain HTTP origin; with `upgrade`, a WebSocket
/// handshake asking for that protocol ([`upgrade::requested`]).
pub(crate) async fn fetch_http(
    request: OriginRequest,
    upgrade: Option<&str>,
    origin: &Authority,
    clients: &OriginClients,
    response_timeout: Duration,
) -> Result<Response<TunnelBody>, FetchError> {
    let to = Destination {
        scheme: "http",
        origin,
        checked_name: "",
    };
    send(request, upgrade, to, &clients.http, response_timeout).await
}

/// Fetches from an HTTPS origin, its certificate checked as `tls` says;
/// `upgrade` as in [`fetch_http`].
pub(crate) async fn fetch_https(
    request: OriginRequest,
    upgrade: Option<&str>,
    origin: &Authority,
    tls: &OriginTls,
    clients: &OriginClients,
    response_timeout: Duration,
) -> Result<Response<TunnelBody>, FetchError> {
    let client = clients
        .https(tls)
        .map_err(|err| FetchError::new(Problem::TlsHandshake, err).unsent())?;
    let checked_name = tls
        .server_name
        .as_deref()
        .unwrap_or_else(|| bare_host(origin.host()));
    let to = Destination {
        scheme: "https",
        origin,
        checked_name,
    };
    send(request, upgrade, to, &client, response_timeout).await
}

/// Where [`send`] sends to.
struct Destination<'a> {
    scheme: &'static str,
    origin: &'a Authority,
    /// The name the TLS certificate must have (for error details).
    checked_name: &'a str,
}

/// Sends `request` to `scheme://origin`. A connection that never came up
/// (refused address, connect or TLS failure) carried nothing: such errors
/// are [`FetchError::unsent`]. The response timeout ends with the head:
/// after a 101 to `upgrade` the connection is the origin's side of the
/// switch ([`OriginUpgrade`]), and the idle timeout takes over.
async fn send<C>(
    request: OriginRequest,
    upgrade: Option<&str>,
    to: Destination<'_>,
    client: &Client<C, TunnelBody>,
    response_timeout: Duration,
) -> Result<Response<TunnelBody>, FetchError>
where
    C: Connect + Clone + Send + Sync + 'static,
{
    let Destination {
        scheme,
        origin,
        checked_name,
    } = to;
    let headers = origin_headers(&request, upgrade);
    let path = request
        .parts
        .uri
        .path_and_query()
        .map_or("/", |p| p.as_str());
    let uri = Uri::builder()
        .scheme(scheme)
        .authority(origin.clone())
        .path_and_query(path)
        .build()
        .map_err(|err| FetchError::new(Problem::BadRequest, err.to_string()))?;

    let mut outgoing = Request::new(request.body);
    *outgoing.method_mut() = request.parts.method;
    *outgoing.uri_mut() = uri;
    *outgoing.headers_mut() = headers;

    let mut response = match timeout(response_timeout, client.request(outgoing)).await {
        Err(_) => {
            return Err(FetchError::new(
                Problem::Timeout,
                "no response head in time",
            ));
        }
        Ok(Err(err)) => {
            let failed = request_error(&err, err.is_connect(), checked_name);
            return Err(if err.is_connect() {
                failed.unsent()
            } else {
                failed
            });
        }
        Ok(Ok(response)) => response,
    };
    let switched = (response.status() == StatusCode::SWITCHING_PROTOCOLS)
        .then(|| hyper::upgrade::on(&mut response));
    let (mut parts, body) = response.into_parts();
    parts.headers = without_hop_by_hop(&parts.headers);
    let mut response = Response::from_parts(parts, body.map_err(io::Error::other).boxed_unsync());
    match (upgrade, switched) {
        (Some(protocol), Some(on_upgrade)) => {
            upgrade::add_fields(response.headers_mut(), protocol);
            let switched = OriginUpgrade::new(Switched::Http(on_upgrade));
            response.extensions_mut().insert(switched);
            Ok(response)
        }
        // Nothing to switch to.
        (None, Some(_)) => Err(FetchError::new(
            Problem::Unreachable,
            "the origin switched protocols unasked (101)",
        )),
        _ => Ok(response),
    }
}

/// The error page for a failed request: the visitor's upload broke off
/// (only that: [`UploadFailed`] in the causes, no origin is blamed), a
/// refused address, a bad certificate, a failed or stalled TLS handshake,
/// or else unreachable. TLS errors count only while `connecting`: one
/// later (an alert in the response) is a broken connection.
fn request_error(
    err: &(dyn StdError + 'static),
    connecting: bool,
    checked_name: &str,
) -> FetchError {
    for cause in causes(err) {
        if let Some(failed) = cause.downcast_ref::<UploadFailed>() {
            return FetchError::new(Problem::BadRequest, failed.to_string());
        }
        if let Some(refused) = cause.downcast_ref::<Refused>() {
            return FetchError::new(Problem::AddressNotAllowed, refused.to_string());
        }
        if !connecting {
            continue;
        }
        if let Some(timeout) = cause.downcast_ref::<HandshakeTimeout>() {
            return FetchError::new(
                Problem::TlsHandshake,
                format!("{timeout} (does this port speak TLS?)"),
            );
        }
        if let Some(err) = cause.downcast_ref::<rustls::Error>() {
            return match err {
                rustls::Error::InvalidCertificate(cert) => FetchError::new(
                    Problem::TlsCertificate,
                    tls::certificate_detail(cert, checked_name),
                ),
                other => FetchError::new(
                    Problem::TlsHandshake,
                    format!(
                        "TLS handshake with the origin failed: {other} (does this port speak TLS?)"
                    ),
                ),
            };
        }
    }
    FetchError::new(Problem::Unreachable, error_chain(err))
}

/// `err` and its sources, including what an `io::Error` wraps (its
/// `source()` skips that).
fn causes<'a>(
    err: &'a (dyn StdError + 'static),
) -> impl Iterator<Item = &'a (dyn StdError + 'static)> {
    std::iter::successors(Some(err), |&err| {
        match err.downcast_ref::<io::Error>().and_then(io::Error::get_ref) {
            Some(inner) => Some(inner as &(dyn StdError + 'static)),
            None => err.source(),
        }
    })
}

/// The largest request body the edge keeps in memory to send again to
/// another agent or origin; larger or unknown-length bodies go once.
pub(crate) const MAX_REPLAY_BODY: u64 = 64 * 1024;

/// Fetches through one of the tunnel's agent sessions on this edge,
/// preferring healthy connectors ([`Registry::pick_for`]); with no session
/// here, through a relay peer that holds one (`relay`). A request that
/// fails on this edge's session is tried once more on another one of this
/// edge, as [`Tries`] says; a relayed one follows the relay's
/// rules ([`Relay::fetch`]).
pub(crate) async fn fetch_tunnel(
    request: OriginRequest,
    tunnel_id: uuid::Uuid,
    registry: &Registry,
    relay: Option<&Relay>,
    response_timeout: Duration,
) -> Result<Response<TunnelBody>, FetchError> {
    let host = host_of(&request.authority);
    let path = request.parts.uri.path().to_owned();
    let want = Want::new(&host, &path);
    let Some(first) = registry.pick_for(tunnel_id, &want) else {
        return match relay {
            Some(relay) => relay.fetch(request, tunnel_id, response_timeout).await,
            None => Err(
                FetchError::new(Problem::NotConnected, "no agent session for this tunnel").unsent(),
            ),
        };
    };
    let tries = Tries {
        tunnel_id,
        registry,
        want,
        upgrade: None,
        response_timeout,
    };
    tries.run(request, first).await
}

/// Sends a WebSocket handshake through a session of the tunnel on this
/// edge: `request` is a `GET` that asked to switch to `protocol`
/// ([`mycel_tunnel::upgrade::requested`]); its body is not sent. Retried
/// on another session as [`Tries`] says.
///
/// The agent's 101 comes back as a 101 with `Connection: upgrade` and
/// `Upgrade: protocol`, the tunnel stream in its extensions
/// ([`OriginUpgrade`]): once the 101 went to the visitor, splice the two
/// with [`mycel_tunnel::upgrade::splice`] and the idle timeout. Any other
/// answer is a response as usual. Upgrades never go through the relay
/// (relay peers speak `mycel-relay/1`, request frames only): with no
/// session of the tunnel on this edge, the visitor learns that WebSockets
/// need the agent here.
pub(crate) async fn upgrade_tunnel(
    mut request: OriginRequest,
    protocol: &str,
    tunnel_id: uuid::Uuid,
    registry: &Registry,
    relay: Option<&Relay>,
    response_timeout: Duration,
) -> Result<Response<TunnelBody>, FetchError> {
    let host = host_of(&request.authority);
    let path = request.parts.uri.path().to_owned();
    let mut want = Want::new(&host, &path);
    want.upgrade = true;
    let Some(first) = registry.pick_for(tunnel_id, &want) else {
        let refused = match registry.count(tunnel_id) {
            0 if relay.is_some_and(|relay| relay.holds_elsewhere(tunnel_id)) => FetchError::new(
                Problem::WebSocketsNotRelayed,
                "WebSockets need the tunnel's agent connected to this edge; only relay peers hold \
                 a session",
            ),
            0 => FetchError::new(Problem::NotConnected, "no agent session for this tunnel"),
            _ => FetchError::new(
                Problem::TunnelWebSocketsFull,
                format!(
                    "every agent session of this tunnel holds {MAX_UPGRADED_STREAMS} upgraded \
                     connections"
                ),
            ),
        };
        return Err(refused.unsent());
    };
    let tries = Tries {
        tunnel_id,
        registry,
        want,
        upgrade: Some(protocol),
        response_timeout,
    };
    request.body = full_body(Bytes::new());
    tries.run(request, first).await
}

/// The tries of one request through the tunnel's sessions on this edge:
/// on the session picked first, and once more on another session:
///
/// - when nothing reached the agent (no stream, the head did not go out), or the agent could not
///   reach its origin (on another connector then): any method, nothing reached an origin;
/// - when the session broke before the response head: GET, HEAD and OPTIONS only, so a POST the
///   origin may have seen never runs twice.
///
/// A body that went out is only sent again from a copy: empty, or a known
/// length up to [`MAX_REPLAY_BODY`], kept only while a retry could use it
/// (another connector's session here; for the safe methods, any other
/// session); else the body streams to the agent at once. A connector whose
/// origin was unreachable or did not answer in time is backed off
/// ([`Registry::failed`]), one that answered is cleared. No answer in time
/// while the visitor's upload stalls ([`Upload::stalled`]) is the
/// visitor's: a 408, nothing backed off.
struct Tries<'a> {
    tunnel_id: uuid::Uuid,
    registry: &'a Registry,
    want: Want<'a>,
    /// The protocol of an upgrade.
    upgrade: Option<&'a str>,
    response_timeout: Duration,
}

impl Tries<'_> {
    async fn run(
        mut self,
        request: OriginRequest,
        first: (Arc<Session>, InflightGuard),
    ) -> Result<Response<TunnelBody>, FetchError> {
        let idempotent = matches!(
            request.parts.method,
            http::Method::GET | http::Method::HEAD | http::Method::OPTIONS
        );
        let upload = Upload::of(&request.parts).cloned();
        let head = request_head(&request);
        // Copy the body only where a retry could send it (see `Tries`); an
        // empty one always.
        let (other_session, other_connector) = self.registry.others(self.tunnel_id, &first.0);
        let keep = request.body.is_end_stream() || other_connector || (idempotent && other_session);
        let (mut body, copy) = if keep {
            replayable(request.body, self.response_timeout).await?
        } else {
            (request.body, None)
        };
        let mut next = Some(first);
        let mut first_error = None;
        loop {
            let picked = next
                .take()
                .or_else(|| self.registry.pick_for(self.tunnel_id, &self.want));
            let Some((session, guard)) = picked else {
                return Err(first_error.expect("the first try has its session"));
            };
            let tried = self.try_session(&session, guard, head.clone(), body).await;
            let failed = match tried {
                Ok(response) => {
                    self.registry.succeeded(session.connector_id);
                    return Ok(response);
                }
                Err(failed) => failed,
            };
            let copied = || copy.clone().map(full_body);
            let (err, again) = match failed {
                Failed::NotSent(body, err) => {
                    self.want.not_session = Some((session.id, session.connector_id));
                    (err.unsent(), Some(body))
                }
                Failed::Unreachable(err) => {
                    self.registry.failed(session.connector_id);
                    self.want.not_connector = Some(session.connector_id);
                    (err.unsent(), copied())
                }
                Failed::Broken(err) => {
                    self.want.not_session = Some((session.id, session.connector_id));
                    (err, copied().filter(|_| idempotent))
                }
                Failed::Slow(err) if upload.as_ref().is_some_and(Upload::stalled) => {
                    (visitor_too_slow(&err), None)
                }
                Failed::Slow(err) => {
                    self.registry.failed(session.connector_id);
                    (err, None)
                }
                Failed::Final(err) => (err, None),
            };
            match again {
                Some(again) if first_error.is_none() => {
                    debug!(session = %session.id, "trying another agent session: {}", err.detail);
                    body = again;
                    first_error = Some(err);
                }
                _ => return Err(err),
            }
        }
    }

    async fn try_session(
        &self,
        session: &Session,
        guard: InflightGuard,
        head: RequestHead,
        body: TunnelBody,
    ) -> Result<Response<TunnelBody>, Failed> {
        // Bounded: a connection with every stream taken would wait forever.
        let opened = timeout(self.response_timeout, session.conn.open()).await;
        let (mut writer, reader) = match opened {
            Ok(Ok(stream)) => stream,
            Ok(Err(err)) => {
                let detail = format!("session {}: cannot open a stream: {err}", session.id);
                let err = FetchError::new(Problem::NotConnected, detail);
                return Err(Failed::NotSent(body, err));
            }
            Err(_) => {
                let detail = format!("session {}: no stream free in time", session.id);
                let err = FetchError::new(Problem::Timeout, detail);
                return Err(Failed::NotSent(body, err));
            }
        };
        let frame = match self.upgrade {
            Some(protocol) => Frame::UpgradeHead(UpgradeHead {
                request: head,
                upgrade: protocol.to_owned(),
            }),
            None => Frame::RequestHead(head),
        };
        if let Err(err) = writer.send(frame).await {
            let detail = format!("session {}: {err}", session.id);
            let err = FetchError::new(Problem::NotConnected, detail);
            return Err(Failed::NotSent(body, err));
        }
        let switch = match self.upgrade {
            // An upgrade sends nothing more until the 101.
            Some(protocol) => Some((writer, protocol)),
            None => {
                tokio::spawn(upload(body, writer));
                None
            }
        };
        agent_response(reader, guard, session, self.response_timeout, switch).await
    }
}

/// Sends `body` on `writer` and ends the stream (`Cancelled` when the
/// body broke off).
async fn upload(body: TunnelBody, mut writer: FrameWriter) {
    if let Err(err) = send_body(body, &mut writer).await {
        debug!("request body: {err}");
        let _ = writer
            .send(Frame::Error(StreamError {
                code: ErrorCode::Cancelled,
                message: err.to_string(),
            }))
            .await;
    }
    let _ = writer.close().await;
}

/// How one try through a session failed, and so whether another may
/// follow.
enum Failed {
    /// Nothing reached the agent; the body is still whole.
    NotSent(TunnelBody, FetchError),
    /// The agent could not reach its origin: the origin saw nothing.
    Unreachable(FetchError),
    /// No response head in time (edge or agent): the origin may have seen
    /// the request.
    Slow(FetchError),
    /// The session broke after the request went out, before the head.
    Broken(FetchError),
    /// Anything else.
    Final(FetchError),
}

/// The agent's answer on `reader`. With `switch` (an upgrade: the stream's
/// writer and the protocol), a 101 hands the stream over.
async fn agent_response(
    mut reader: FrameReader,
    guard: InflightGuard,
    session: &Session,
    response_timeout: Duration,
    switch: Option<(FrameWriter, &str)>,
) -> Result<Response<TunnelBody>, Failed> {
    let what = format!("session {}", session.id);
    match timeout(response_timeout, reader.next()).await {
        Err(_) => Err(Failed::Slow(FetchError::new(
            Problem::Timeout,
            "no response head in time",
        ))),
        Ok(Some(Ok(Frame::ResponseHead(head)))) if head.status == 101 => match switch {
            Some((writer, protocol)) => {
                let mut response = Response::new(full_body(Bytes::new()));
                *response.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
                *response.headers_mut() = headers_from_wire(head.headers);
                upgrade::add_fields(response.headers_mut(), protocol);
                let switched = OriginUpgrade::new(Switched::Tunnel {
                    writer,
                    reader,
                    guard,
                });
                response.extensions_mut().insert(switched);
                Ok(response)
            }
            None => Err(Failed::Final(FetchError::new(
                Problem::Unreachable,
                format!("{what}: the origin switched protocols unasked (101)"),
            ))),
        },
        Ok(Some(Ok(Frame::ResponseHead(head)))) => {
            // An upgrade the origin did not take: the stream ends here.
            drop(switch);
            // Its place for an upgraded connection goes back now, not when
            // the body is done.
            let mut guard = guard;
            guard.no_upgrade();
            Ok(streamed(head, reader, guard))
        }
        Ok(Some(Ok(Frame::Error(err)))) => {
            let fetch_error =
                FetchError::new(problem_of(err.code), format!("agent: {}", err.message));
            Err(match err.code {
                ErrorCode::OriginUnreachable => Failed::Unreachable(fetch_error),
                ErrorCode::OriginTimeout => Failed::Slow(fetch_error),
                _ => Failed::Final(fetch_error),
            })
        }
        // The session went away (agent stopped, connection lost).
        Ok(None | Some(Err(_))) => Err(Failed::Broken(FetchError::new(
            Problem::Unreachable,
            format!("{what}: closed before the response head"),
        ))),
        Ok(Some(Ok(other))) => Err(Failed::Final(FetchError::new(
            Problem::Unreachable,
            format!("{what}: expected a response head, got {}", other.name()),
        ))),
    }
}

/// The response of `head`, its body streaming from `reader`; `guard`
/// lives until that body is done (e.g. the session's request count).
fn streamed<G: Send + 'static>(
    head: ResponseHead,
    reader: FrameReader,
    guard: G,
) -> Response<TunnelBody> {
    let mut response = Response::new(
        recv_body(reader)
            .map_frame(move |frame| {
                let _ = &guard;
                frame
            })
            .boxed_unsync(),
    );
    *response.status_mut() = StatusCode::from_u16(head.status).unwrap_or(StatusCode::BAD_GATEWAY);
    *response.headers_mut() = headers_from_wire(head.headers);
    response
}

/// The error page for an agent's `Error` before the response head.
fn problem_of(code: ErrorCode) -> Problem {
    match code {
        ErrorCode::OriginTimeout => Problem::Timeout,
        ErrorCode::NoIngressMatch => Problem::NoRoute,
        ErrorCode::OriginTlsHandshake => Problem::TlsHandshake,
        ErrorCode::OriginTlsCertificate => Problem::TlsCertificate,
        // The visitor's upload broke off: no one's origin failed.
        ErrorCode::Cancelled => Problem::BadRequest,
        _ => Problem::Unreachable,
    }
}

/// `body`, and a copy to send again if it is small enough: an ended body
/// as it is, one with a known length up to [`MAX_REPLAY_BODY`] read whole
/// first, within `limit` (no origin is blamed: a visitor trickling it gets
/// a 408, one whose upload breaks off a 400).
pub(crate) async fn replayable(
    body: TunnelBody,
    limit: Duration,
) -> Result<(TunnelBody, Option<Bytes>), FetchError> {
    if body.is_end_stream() {
        return Ok((full_body(Bytes::new()), Some(Bytes::new())));
    }
    match body.size_hint().upper() {
        Some(len) if len <= MAX_REPLAY_BODY => {
            let bytes = match timeout(limit, body.collect()).await {
                Ok(Ok(collected)) => collected.to_bytes(),
                Ok(Err(err)) => {
                    let detail = format!("request body: {err}");
                    return Err(FetchError::new(Problem::BadRequest, detail));
                }
                Err(_) => {
                    let detail = format!("request body not complete within {limit:?}");
                    return Err(FetchError::new(Problem::RequestTimeout, detail));
                }
            };
            Ok((full_body(bytes.clone()), Some(bytes)))
        }
        _ => Ok((body, None)),
    }
}

/// The 408 for a fetch that ran out of time (`err`) while the visitor's
/// upload stalled.
pub(crate) fn visitor_too_slow(err: &FetchError) -> FetchError {
    FetchError::new(
        Problem::RequestTimeout,
        format!("the visitor's request body stalled ({})", err.detail),
    )
}

/// Lowercase host without port (as the agent matches its ingress rules).
pub(crate) fn host_of(authority: &str) -> String {
    let host = match authority.parse::<Authority>() {
        Ok(authority) => authority.host().to_owned(),
        Err(_) => authority.to_owned(),
    };
    host.trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase()
}

/// The origin's side of a connection it switched (a 101), in the
/// response's extensions until [`OriginUpgrade::take`].
#[derive(Clone)]
pub(crate) struct OriginUpgrade(Arc<Mutex<Option<Switched>>>);

/// What a switched connection is on.
enum Switched {
    /// An `http://` or `https://` origin's connection, once hyper hands it
    /// over.
    Http(hyper::upgrade::OnUpgrade),
    /// A tunnel stream after the agent's 101; the guard keeps it counted
    /// on its session (an upgraded connection).
    Tunnel {
        writer: FrameWriter,
        reader: FrameReader,
        guard: InflightGuard,
    },
}

/// An upgraded connection.
pub(crate) trait Upgraded: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin> Upgraded for T {}

impl OriginUpgrade {
    fn new(switched: Switched) -> Self {
        Self(Arc::new(Mutex::new(Some(switched))))
    }

    /// The connection, once switched, as bytes both ways. Only the first
    /// call gets it.
    pub(crate) async fn take(&self) -> io::Result<Box<dyn Upgraded>> {
        let switched = self.0.lock().unwrap().take();
        match switched {
            None => Err(io::Error::other("upgrade taken already")),
            Some(Switched::Http(on_upgrade)) => {
                let upgraded = on_upgrade.await.map_err(io::Error::other)?;
                Ok(Box::new(TokioIo::new(upgraded)))
            }
            Some(Switched::Tunnel {
                writer,
                reader,
                guard,
            }) => {
                let stream = upgrade::into_io(writer, reader).await?;
                Ok(Box::new(Guarded(stream, guard)))
            }
        }
    }
}

/// `T` with something that lives as long as it.
struct Guarded<T, G>(T, G);

impl<T: AsyncRead + Unpin, G: Unpin> AsyncRead for Guarded<T, G> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin, G: Unpin> AsyncWrite for Guarded<T, G> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

/// The head of a tunnel request, as the agent gets it (also through a
/// relay peer): the request ID in `x-mycel-id` and the visitor's address.
pub(crate) fn request_head(request: &OriginRequest) -> RequestHead {
    RequestHead {
        method: request.parts.method.to_string(),
        scheme: "http".into(),
        authority: request.authority.clone(),
        path: request
            .parts
            .uri
            .path_and_query()
            .map_or("/", |p| p.as_str())
            .to_owned(),
        headers: {
            let mut headers = headers_to_wire(&request.parts.headers);
            headers.retain(|(name, _)| name != X_MYCEL_ID.as_str());
            headers.push((
                X_MYCEL_ID.as_str().to_owned(),
                request.request_id.clone().into_bytes(),
            ));
            headers
        },
        client_ip: Some(request.client_ip),
    }
}

/// The rest of a tunnel request on a stream that has its `RequestHead` (to a relay peer that
/// took it): uploads `body` while the response comes back, waits up to `response_timeout` for
/// its head and gives the response with its body streaming from the stream. `guard` lives until
/// that body is done (e.g. the session's request count). `what` names the other side in errors.
pub(crate) async fn exchange<G: Send + 'static>(
    (writer, mut reader): (FrameWriter, FrameReader),
    body: TunnelBody,
    guard: G,
    response_timeout: Duration,
    what: &str,
) -> Result<Response<TunnelBody>, FetchError> {
    tokio::spawn(upload(body, writer));

    match timeout(response_timeout, reader.next()).await {
        Err(_) => Err(FetchError::new(
            Problem::Timeout,
            "no response head in time",
        )),
        Ok(Some(Ok(Frame::ResponseHead(head)))) => Ok(streamed(head, reader, guard)),
        Ok(Some(Ok(Frame::Error(err)))) => Err(FetchError::new(
            problem_of(err.code),
            format!("agent: {}", err.message),
        )),
        Ok(other) => Err(FetchError::new(
            Problem::Unreachable,
            format!("{what}: expected a response head, got {other:?}"),
        )),
    }
}

#[cfg(test)]
mod tests {
    use std::{
        net::SocketAddr,
        sync::atomic::{AtomicUsize, Ordering},
    };

    use bytes::Bytes;
    use http_body_util::Full;
    use hyper::{server::conn::http1, service::service_fn};
    use hyper_util::rt::TokioIo;
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    };
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };
    use tokio_rustls::TlsAcceptor;

    use super::*;
    use crate::sync::SyncOrigin;

    const TIMEOUT: Duration = Duration::from_secs(5);

    fn request() -> OriginRequest {
        let (parts, ()) = Request::builder()
            .uri("/hello?x=1")
            .header(header::HOST, "site.test")
            .body(())
            .unwrap()
            .into_parts();
        OriginRequest {
            parts,
            body: mycel_tunnel::body::full_body(Bytes::new()),
            authority: "site.test".into(),
            client_ip: "192.0.2.1".parse().unwrap(),
            request_id: "t".into(),
            scheme: "https",
        }
    }

    fn policy(allow_private: bool, deny: &[&str]) -> OriginsConfig {
        OriginsConfig {
            allow_private,
            deny: deny.iter().map(|d| d.parse().unwrap()).collect(),
        }
    }

    fn tls(verify: OriginVerify, server_name: Option<&str>) -> OriginTls {
        OriginTls {
            verify,
            server_name: server_name.map(Into::into),
        }
    }

    fn authority(text: &str) -> Authority {
        text.parse().unwrap()
    }

    async fn text(response: Response<TunnelBody>) -> String {
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    /// Answers with the Host and path it got.
    async fn answer(
        request: Request<hyper::body::Incoming>,
    ) -> Result<Response<Full<Bytes>>, std::convert::Infallible> {
        let host = request
            .headers()
            .get(header::HOST)
            .and_then(|h| h.to_str().ok())
            .unwrap_or_default()
            .to_owned();
        let body = format!("{host} {}", request.uri());
        Ok(Response::new(Full::new(Bytes::from(body))))
    }

    /// A certificate chain and its key.
    struct Leaf {
        chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    }

    struct TestCa {
        issuer: Issuer<'static, KeyPair>,
        cert: CertificateDer<'static>,
    }

    impl TestCa {
        fn new() -> Self {
            let key = KeyPair::generate().unwrap();
            let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            params
                .distinguished_name
                .push(DnType::CommonName, "Mycel test CA");
            let cert = params.self_signed(&key).unwrap().der().clone();
            Self {
                issuer: Issuer::new(params, key),
                cert,
            }
        }

        fn roots(&self) -> RootCertStore {
            let mut roots = RootCertStore::empty();
            roots.add(self.cert.clone()).unwrap();
            roots
        }

        fn leaf(&self, names: &[&str]) -> Leaf {
            leaf(names, Some(&self.issuer))
        }
    }

    /// A certificate for `names` and its key; `issuer` signed it (`None`:
    /// self-signed).
    fn leaf(names: &[&str], issuer: Option<&Issuer<'static, KeyPair>>) -> Leaf {
        let key = KeyPair::generate().unwrap();
        let names: Vec<String> = names.iter().map(|n| (*n).to_owned()).collect();
        let mut params = CertificateParams::new(names).unwrap();
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let cert = match issuer {
            Some(issuer) => params.signed_by(&key, issuer).unwrap(),
            None => params.self_signed(&key).unwrap(),
        };
        Leaf {
            chain: vec![cert.der().clone()],
            key: PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        }
    }

    /// What a TLS origin saw per connection: SNI and ALPN.
    type Seen = Arc<Mutex<Vec<(Option<String>, Option<Vec<u8>>)>>>;

    /// A TLS acceptor with `leaf` that offers `alpn`.
    fn acceptor(leaf: Leaf, alpn: &[&[u8]]) -> TlsAcceptor {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(leaf.chain, leaf.key)
            .unwrap();
        config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        TlsAcceptor::from(Arc::new(config))
    }

    /// An HTTPS origin on loopback with `leaf`; it offers h2 and HTTP/1.1
    /// but speaks only HTTP/1.1.
    async fn tls_origin(leaf: Leaf) -> (SocketAddr, Seen) {
        let acceptor = acceptor(leaf, &[b"h2", b"http/1.1"]);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Seen::default();
        let log = seen.clone();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let (acceptor, log) = (acceptor.clone(), log.clone());
                tokio::spawn(async move {
                    let Ok(stream) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let conn = stream.get_ref().1;
                    log.lock().unwrap().push((
                        conn.server_name().map(str::to_owned),
                        conn.alpn_protocol().map(<[u8]>::to_vec),
                    ));
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service_fn(answer))
                        .await;
                });
            }
        });
        (addr, seen)
    }

    /// A plain HTTP origin on loopback; counts connections.
    async fn http_origin() -> (u16, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let count = Arc::new(AtomicUsize::new(0));
        let accepted = count.clone();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                accepted.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(
                    http1::Builder::new().serve_connection(TokioIo::new(tcp), service_fn(answer)),
                );
            }
        });
        (port, count)
    }

    async fn https(
        clients: &OriginClients,
        origin: &str,
        tls: &OriginTls,
    ) -> Result<Response<TunnelBody>, FetchError> {
        fetch_https(request(), None, &authority(origin), tls, clients, TIMEOUT).await
    }

    async fn http(
        clients: &OriginClients,
        origin: &str,
    ) -> Result<Response<TunnelBody>, FetchError> {
        fetch_http(request(), None, &authority(origin), clients, TIMEOUT).await
    }

    #[tokio::test]
    async fn public_ca_certificate() {
        let ca = TestCa::new();
        let (addr, seen) = tls_origin(ca.leaf(&["origin.test", "127.0.0.1"])).await;
        let clients = OriginClients::with_roots(ca.roots(), &policy(true, &[]));

        let response = https(&clients, &addr.to_string(), &OriginTls::default())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        // The visitor's Host, the path with the query.
        assert_eq!(text(response).await, "site.test /hello?x=1");
        // No SNI for an address; HTTP/1.1 only, though the origin offers h2.
        assert_eq!(seen.lock().unwrap()[0], (None, Some(b"http/1.1".to_vec())));

        let named = tls(OriginVerify::Public, Some("origin.test"));
        let response = https(&clients, &addr.to_string(), &named).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(seen.lock().unwrap()[1].0.as_deref(), Some("origin.test"));

        // The webpki roots do not know the test CA.
        let public = OriginClients::new(&policy(true, &[]));
        let err = https(&public, &addr.to_string(), &named).await.unwrap_err();
        assert_eq!(err.problem, Problem::TlsCertificate, "{err:?}");
    }

    #[tokio::test]
    async fn invalid_certificates() {
        let ca = TestCa::new();
        let clients = OriginClients::with_roots(ca.roots(), &policy(true, &[]));

        // Self-signed.
        let (addr, _) = tls_origin(leaf(&["127.0.0.1"], None)).await;
        let err = https(&clients, &addr.to_string(), &OriginTls::default())
            .await
            .unwrap_err();
        assert_eq!(err.problem, Problem::TlsCertificate, "{err:?}");
        assert!(err.detail.contains("self-signed"), "{}", err.detail);

        // Not for the address.
        let (addr, _) = tls_origin(ca.leaf(&["origin.test"])).await;
        let err = https(&clients, &addr.to_string(), &OriginTls::default())
            .await
            .unwrap_err();
        assert_eq!(err.problem, Problem::TlsCertificate, "{err:?}");
        assert!(
            err.detail
                .contains("not valid for 127.0.0.1 (it names origin.test)"),
            "{}",
            err.detail
        );

        // Not for the server_name.
        let other = tls(OriginVerify::Public, Some("other.test"));
        let err = https(&clients, &addr.to_string(), &other)
            .await
            .unwrap_err();
        assert_eq!(err.problem, Problem::TlsCertificate, "{err:?}");
        assert!(
            err.detail.contains("not valid for other.test"),
            "{}",
            err.detail
        );
    }

    #[tokio::test]
    async fn verify_none() {
        let (addr, _) = tls_origin(leaf(&["self.test"], None)).await;
        let clients = OriginClients::new(&policy(true, &[]));
        for server_name in [None, Some("self.test"), Some("other.test")] {
            let any = tls(OriginVerify::None, server_name);
            let response = https(&clients, &addr.to_string(), &any).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{server_name:?}");
            assert_eq!(text(response).await, "site.test /hello?x=1");
        }
        // The strict client is not affected.
        let err = https(&clients, &addr.to_string(), &OriginTls::default())
            .await
            .unwrap_err();
        assert_eq!(err.problem, Problem::TlsCertificate, "{err:?}");
    }

    #[tokio::test]
    async fn plain_http_on_an_https_origin() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut tcp, _)) = listener.accept().await {
                let mut buf = [0; 1024];
                let _ = tcp.read(&mut buf).await;
                let _ = tcp
                    .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                    .await;
            }
        });
        let clients = OriginClients::new(&policy(true, &[]));
        let err = https(&clients, &addr.to_string(), &OriginTls::default())
            .await
            .unwrap_err();
        assert_eq!(err.problem, Problem::TlsHandshake, "{err:?}");
        assert!(
            err.detail.contains("does this port speak TLS"),
            "{}",
            err.detail
        );
    }

    #[tokio::test]
    async fn stalled_handshake() {
        // Accepts TCP, never answers.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let mut open = Vec::new();
            while let Ok((tcp, _)) = listener.accept().await {
                open.push(tcp);
            }
        });
        let mut clients = OriginClients::new(&policy(true, &[]));
        clients.handshake_timeout = Duration::from_millis(200);
        let started = std::time::Instant::now();
        let err = https(&clients, &addr.to_string(), &OriginTls::default())
            .await
            .unwrap_err();
        assert_eq!(err.problem, Problem::TlsHandshake, "{err:?}");
        assert!(
            err.detail.contains("no TLS handshake within"),
            "{}",
            err.detail
        );
        assert!(
            started.elapsed() < TIMEOUT,
            "the handshake timeout, not the response one"
        );
    }

    #[tokio::test]
    async fn tls_error_after_the_handshake() {
        let ca = TestCa::new();
        let leaf = ca.leaf(&["127.0.0.1"]);
        let acceptor = acceptor(leaf, &[]);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let Ok(mut stream) = acceptor.accept(tcp).await else {
                    continue;
                };
                // Reads the request, then answers with no TLS record.
                let mut buf = [0; 1024];
                let _ = stream.read(&mut buf).await;
                let _ = stream
                    .get_mut()
                    .0
                    .write_all(b"HTTP/1.1 200 OK\r\n\r\n")
                    .await;
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        });
        let clients = OriginClients::with_roots(ca.roots(), &policy(true, &[]));
        let err = https(&clients, &addr.to_string(), &OriginTls::default())
            .await
            .unwrap_err();
        assert_eq!(err.problem, Problem::Unreachable, "{err:?}");
        assert!(names_tls_error(&err.detail), "{}", err.detail);
    }

    /// The detail still names the TLS error.
    fn names_tls_error(detail: &str) -> bool {
        detail.contains("corrupt message") || detail.contains("InvalidContentType")
    }

    #[tokio::test]
    async fn one_client_per_tls_setting() {
        let ca = TestCa::new();
        let (addr, seen) = tls_origin(ca.leaf(&["a.test", "b.test"])).await;
        let clients = OriginClients::with_roots(ca.roots(), &policy(true, &[]));
        let origin = addr.to_string();
        let a = tls(OriginVerify::Public, Some("a.test"));
        let b = tls(OriginVerify::Public, Some("b.test"));
        let a_any = tls(OriginVerify::None, Some("a.test"));
        for setting in [&a, &a, &b, &a_any, &b] {
            let response = https(&clients, &origin, setting).await.unwrap();
            text(response).await;
            // The connection goes back to its pool.
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let names: Vec<_> = seen
            .lock()
            .unwrap()
            .iter()
            .map(|(sni, _)| sni.clone().unwrap())
            .collect();
        // Same authority: a and b each reuse their own connection only.
        assert_eq!(names, ["a.test", "b.test", "a.test"]);
        assert_eq!(clients.https.lock().unwrap().len(), 3);
    }

    fn site(origin: SyncOrigin, tls: OriginTls) -> crate::sync::SyncSite {
        crate::sync::SyncSite {
            id: uuid::Uuid::new_v4(),
            owner: "o".into(),
            name: "x".into(),
            hostnames: vec![format!("{}.test", uuid::Uuid::new_v4())],
            origin: Some(origin),
            origin_tls: tls,
            owner_hints: None,
            cache: true,
            cache_rules: Vec::new(),
            https_redirect: false,
            canonical_hostname: None,
            header_rules: Vec::new(),
            fallback_origins: Vec::new(),
            rules: Vec::new(),
            http3: true,
            hsts: None,
            routes: Vec::new(),
            pages: None,
            paused: false,
            redirects: Vec::new(),
            rewrites: Vec::new(),
        }
    }

    /// A config with https sites checked as `settings` say.
    fn snapshot(settings: &[&OriginTls]) -> Snapshot {
        let https = || SyncOrigin::Https("origin.test:443".into());
        config(
            settings
                .iter()
                .map(|tls| site(https(), (*tls).clone()))
                .collect(),
        )
    }

    fn config(sites: Vec<crate::sync::SyncSite>) -> Snapshot {
        Snapshot::default().apply(crate::sync::SyncUpdate {
            store_id: "s".into(),
            version: 1,
            full: true,
            sites,
            ..crate::sync::SyncUpdate::default()
        })
    }

    fn cached(clients: &OriginClients) -> HashSet<TlsKey> {
        clients.https.lock().unwrap().keys().cloned().collect()
    }

    fn keys(settings: &[&OriginTls]) -> HashSet<TlsKey> {
        settings
            .iter()
            .map(|tls| (tls.verify, tls.server_name.clone()))
            .collect()
    }

    #[test]
    fn unused_clients_go_with_the_config() {
        let clients = OriginClients::new(&policy(true, &[]));
        let default = OriginTls::default();
        let a = tls(OriginVerify::Public, Some("a.test"));
        let b = tls(OriginVerify::None, Some("b.test"));
        clients.retain_for(&snapshot(&[]));
        for setting in [&a, &b, &default] {
            clients.https(setting).unwrap();
        }
        assert_eq!(cached(&clients), keys(&[&default, &a, &b]));

        clients.retain_for(&snapshot(&[&a, &b, &b]));
        assert_eq!(cached(&clients), keys(&[&default, &a, &b]));

        // b's site now checks another way; a's site is gone. The default
        // stays without a site.
        let b_strict = tls(OriginVerify::Public, Some("b.test"));
        clients.retain_for(&snapshot(&[&b_strict]));
        assert_eq!(cached(&clients), keys(&[&default]));
        clients.https(&b_strict).unwrap();
        assert_eq!(cached(&clients), keys(&[&default, &b_strict]));

        // Only https sites count.
        let plain = site(SyncOrigin::Http("origin.test".into()), b_strict.clone());
        clients.retain_for(&config(vec![plain]));
        assert_eq!(cached(&clients), keys(&[&default]));
    }

    #[tokio::test]
    async fn dropped_client_finishes_its_request() {
        // An origin that takes its time.
        let addr = slow_tls_origin(leaf(&["slow.test"], None)).await;
        let clients = Arc::new(OriginClients::new(&policy(true, &[])));
        let setting = tls(OriginVerify::None, Some("slow.test"));
        let fetch = {
            let (clients, setting) = (clients.clone(), setting.clone());
            tokio::spawn(async move {
                let response = https(&clients, &addr.to_string(), &setting).await.unwrap();
                text(response).await
            })
        };
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            cached(&clients),
            keys(&[&setting]),
            "the request has its client"
        );
        clients.retain_for(&snapshot(&[]));
        assert!(cached(&clients).is_empty());
        assert_eq!(fetch.await.unwrap(), "site.test /hello?x=1");
    }

    /// Like [`tls_origin`], but answers after 400 ms, in two parts.
    async fn slow_tls_origin(leaf: Leaf) -> SocketAddr {
        let acceptor = acceptor(leaf, &[]);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut stream) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let mut buf = [0; 1024];
                    let _ = stream.read(&mut buf).await;
                    tokio::time::sleep(Duration::from_millis(400)).await;
                    let body = "site.test /hello?x=1";
                    let head = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n", body.len());
                    let _ = stream.write_all(head.as_bytes()).await;
                    let _ = stream.flush().await;
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    let _ = stream.write_all(body.as_bytes()).await;
                    let _ = stream.flush().await;
                });
            }
        });
        addr
    }

    #[tokio::test]
    async fn bad_server_name() {
        let clients = OriginClients::new(&policy(true, &[]));
        let bad = tls(OriginVerify::Public, Some("not a name"));
        let err = https(&clients, "127.0.0.1:1", &bad).await.unwrap_err();
        assert_eq!(err.problem, Problem::TlsHandshake, "{err:?}");
        assert!(clients.https.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn private_origins() {
        let (port, count) = http_origin().await;
        let strict = OriginClients::new(&policy(false, &[]));
        for origin in [
            format!("127.0.0.1:{port}"),
            format!("[::ffff:127.0.0.1]:{port}"),
            format!("127.1:{port}"),
            format!("2130706433:{port}"),
            format!("0x7f.0.0.1:{port}"),
        ] {
            let err = http(&strict, &origin).await.unwrap_err();
            assert_eq!(err.problem, Problem::AddressNotAllowed, "{origin}: {err:?}");
            assert!(err.detail.contains("127.0.0.1"), "{}", err.detail);
        }
        // A name with only private addresses.
        let err = http(&strict, &format!("localhost:{port}"))
            .await
            .unwrap_err();
        assert_eq!(err.problem, Problem::AddressNotAllowed, "{err:?}");
        assert!(err.detail.contains("localhost"), "{}", err.detail);
        // https too, before any TLS.
        let err = https(&strict, &format!("127.0.0.1:{port}"), &OriginTls::default())
            .await
            .unwrap_err();
        assert_eq!(err.problem, Problem::AddressNotAllowed, "{err:?}");
        let err = https(&strict, &format!("localhost:{port}"), &OriginTls::default())
            .await
            .unwrap_err();
        assert_eq!(err.problem, Problem::AddressNotAllowed, "{err:?}");
        assert_eq!(count.load(Ordering::SeqCst), 0, "nothing connected");

        // allow_private (the default) lets loopback through.
        let open = OriginClients::new(&policy(true, &[]));
        let response = http(&open, &format!("127.0.0.1:{port}")).await.unwrap();
        assert_eq!(text(response).await, "site.test /hello?x=1");
        assert_eq!(count.load(Ordering::SeqCst), 1);

        // deny applies with allow_private too, to mapped addresses as well.
        let deny = OriginClients::new(&policy(true, &["127.0.0.0/8"]));
        for origin in [
            format!("127.0.0.1:{port}"),
            format!("[::ffff:127.0.0.1]:{port}"),
            format!("localhost:{port}"),
        ] {
            let err = http(&deny, &origin).await.unwrap_err();
            if origin.starts_with("localhost") {
                // ::1 is not denied, but nothing listens there (if the
                // host has it at all).
                assert!(
                    matches!(
                        err.problem,
                        Problem::Unreachable | Problem::AddressNotAllowed
                    ),
                    "{origin}: {err:?}"
                );
            } else {
                assert_eq!(err.problem, Problem::AddressNotAllowed, "{origin}: {err:?}");
                assert!(err.detail.contains("127.0.0.0/8"), "{}", err.detail);
            }
        }
        assert_eq!(count.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn errors_found_through_io_errors() {
        let refused = Refused::from_test("origin address 10.0.0.1 is not allowed");
        let wrapped = io::Error::other(io::Error::other(refused));
        let err = request_error(&wrapped, true, "x");
        assert_eq!(err.problem, Problem::AddressNotAllowed);

        let alert = || rustls::Error::AlertReceived(rustls::AlertDescription::HandshakeFailure);
        let wrapped = io::Error::other(io::Error::new(io::ErrorKind::InvalidData, alert()));
        assert_eq!(
            request_error(&wrapped, true, "x").problem,
            Problem::TlsHandshake
        );
        // After the handshake: a broken connection.
        assert_eq!(
            request_error(&wrapped, false, "x").problem,
            Problem::Unreachable
        );
        let invalid = rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer);
        let wrapped = io::Error::new(io::ErrorKind::InvalidData, invalid);
        assert_eq!(
            request_error(&wrapped, true, "x").problem,
            Problem::TlsCertificate
        );
        assert_eq!(
            request_error(&wrapped, false, "x").problem,
            Problem::Unreachable
        );

        let refused = io::Error::from(io::ErrorKind::ConnectionRefused);
        let err = request_error(&refused, true, "x");
        assert_eq!(err.problem, Problem::Unreachable);
    }

    /// Both ends of a QUIC connection over loopback, and the endpoints
    /// that keep it up: the edge's side and the agent's.
    async fn quic_pair() -> (
        mycel_tunnel::conn::Connection,
        mycel_tunnel::conn::Connection,
        [quinn::Endpoint; 2],
    ) {
        use mycel_tunnel::{
            pki::{self, Ca},
            tls,
        };
        let ca = Ca::generate("test edge CA").unwrap();
        let (cert, key) = ca.issue_server(&["edge.test".into()]).unwrap();
        let server = tls::relay_server(
            pki::certs_from_pem(&cert).unwrap(),
            pki::key_from_pem(&key).unwrap(),
            vec![ca.cert_der().clone()],
        )
        .unwrap();
        let server = quinn::Endpoint::server(server, "127.0.0.1:0".parse().unwrap()).unwrap();
        let (key, csr) = pki::new_key("t").unwrap();
        let cert = ca.issue_local_relay_client(&csr).unwrap();
        let identity = (
            pki::certs_from_pem(&cert).unwrap(),
            pki::key_from_pem(&key).unwrap(),
        );
        let client_config = tls::relay_client(vec![ca.cert_der().clone()], identity).unwrap();
        let client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = server.local_addr().unwrap();
        let connecting = client
            .connect_with(client_config, addr, "edge.test")
            .unwrap();
        let accepting = async { server.accept().await.unwrap().await.unwrap() };
        let (edge, agent) = tokio::join!(connecting, accepting);
        (edge.unwrap().into(), agent.into(), [client, server])
    }

    /// What a fake agent does with a request stream.
    #[derive(Clone, Copy)]
    enum Agent {
        /// `name METHOD body` with a 200; a 101 to an upgrade, then echoes.
        Answer(&'static str),
        /// Its origin is unreachable.
        Unreachable,
        /// Reads the request whole, then drops the stream without an
        /// answer (an agent that goes away).
        Vanish,
        /// A 404 to an upgrade (the service does not take it).
        NoUpgrade,
        /// Reads the request whole and never answers (a slow origin).
        Silent,
    }

    /// An agent session of `tunnel` on `registry`, doing what `agent` says;
    /// counts the streams it got.
    async fn fake_agent(
        registry: &Registry,
        tunnel: uuid::Uuid,
        agent: Agent,
    ) -> (Arc<Session>, Arc<AtomicUsize>, [quinn::Endpoint; 2]) {
        let (edge, agent_side, endpoints) = quic_pair().await;
        let session = Arc::new(Session::new(
            tunnel,
            uuid::Uuid::new_v4(),
            0,
            Default::default(),
            edge,
        ));
        registry.add(session.clone());
        let streams = Arc::new(AtomicUsize::new(0));
        let counted = streams.clone();
        tokio::spawn(async move {
            while let Some((writer, reader)) = agent_side.accept().await {
                counted.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(serve_fake(agent, writer, reader));
            }
        });
        (session, streams, endpoints)
    }

    async fn serve_fake(agent: Agent, mut writer: FrameWriter, mut reader: FrameReader) {
        let (head, upgrade) = match reader.next().await {
            Some(Ok(Frame::RequestHead(head))) => (head, false),
            Some(Ok(Frame::UpgradeHead(head))) => (head.request, true),
            _ => return,
        };
        let mut body = Vec::new();
        if !upgrade {
            loop {
                match reader.next().await {
                    Some(Ok(Frame::Data(data))) => body.extend_from_slice(&data),
                    Some(Ok(Frame::End)) => break,
                    _ => return,
                }
            }
        }
        let response_head = |status| {
            Frame::ResponseHead(ResponseHead {
                status,
                headers: vec![("x-agent".into(), b"fake".to_vec())],
            })
        };
        match agent {
            Agent::Answer(_) if upgrade => {
                writer.send(response_head(101)).await.unwrap();
                let mut io = upgrade::into_io(writer, reader).await.unwrap();
                let mut buf = [0; 64];
                loop {
                    match io.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => io.write_all(&buf[..n]).await.unwrap(),
                    }
                }
                let _ = io.shutdown().await;
            }
            Agent::Answer(name) => {
                writer.send(response_head(200)).await.unwrap();
                let text = format!("{name} {} {}", head.method, String::from_utf8_lossy(&body));
                writer.send(Frame::Data(text.into())).await.unwrap();
                writer.send(Frame::End).await.unwrap();
                let _ = writer.close().await;
            }
            Agent::Unreachable => {
                let error = StreamError {
                    code: ErrorCode::OriginUnreachable,
                    message: "connection refused".into(),
                };
                writer.send(Frame::Error(error)).await.unwrap();
                let _ = writer.close().await;
            }
            Agent::Vanish => {}
            Agent::Silent => {
                let _open = (writer, reader);
                std::future::pending::<()>().await;
            }
            Agent::NoUpgrade => {
                writer.send(response_head(404)).await.unwrap();
                writer.send(Frame::Data("no".into())).await.unwrap();
                writer.send(Frame::End).await.unwrap();
                let _ = writer.close().await;
            }
        }
    }

    fn tunnel_request(method: &str, body: &'static str) -> OriginRequest {
        let (parts, ()) = Request::builder()
            .method(method)
            .uri("/x")
            .header(header::HOST, "site.test")
            .body(())
            .unwrap()
            .into_parts();
        OriginRequest {
            parts,
            body: full_body(body),
            authority: "site.test".into(),
            client_ip: "192.0.2.1".parse().unwrap(),
            request_id: "t".into(),
            scheme: "https",
        }
    }

    async fn through(
        registry: &Registry,
        tunnel: uuid::Uuid,
        method: &str,
        body: &'static str,
    ) -> Result<(StatusCode, String), FetchError> {
        let request = tunnel_request(method, body);
        let response = fetch_tunnel(request, tunnel, registry, None, TIMEOUT).await?;
        let status = response.status();
        Ok((status, text(response).await))
    }

    /// The agent's origin is unreachable: the request (a POST too: nothing
    /// reached an origin) goes to another connector, which is then the
    /// only one asked while the first is in back-off.
    #[tokio::test]
    async fn unreachable_origins_move_on_and_back_off() {
        let registry = Registry::new("test");
        let tunnel = uuid::Uuid::new_v4();
        let (down, down_streams, _a) = fake_agent(&registry, tunnel, Agent::Unreachable).await;
        let (_good, good_streams, _b) = fake_agent(&registry, tunnel, Agent::Answer("good")).await;
        let answer = through(&registry, tunnel, "POST", "data").await.unwrap();
        assert_eq!(answer, (StatusCode::OK, "good POST data".into()));
        assert_eq!(down_streams.load(Ordering::SeqCst), 1);
        assert!(registry.health()[&down.id].backoff_until.is_some());
        for _ in 0..4 {
            let answer = through(&registry, tunnel, "GET", "").await.unwrap();
            assert_eq!(answer, (StatusCode::OK, "good GET ".into()));
        }
        assert_eq!(
            down_streams.load(Ordering::SeqCst),
            1,
            "skipped in back-off"
        );
        assert_eq!(good_streams.load(Ordering::SeqCst), 5);

        // With nowhere else to go, the 502 stands; it says nothing reached
        // an origin.
        let lone = Registry::new("test");
        let (_down, _, _c) = fake_agent(&lone, tunnel, Agent::Unreachable).await;
        let err = through(&lone, tunnel, "POST", "data").await.unwrap_err();
        assert_eq!(err.problem, Problem::Unreachable);
        assert!(err.unsent, "{}", err.detail);
    }

    /// A session that dies before the response head: a GET goes to the
    /// next agent, a POST the origin may have seen does not.
    #[tokio::test]
    async fn a_vanished_agent_retries_safe_methods_only() {
        let registry = Registry::new("test");
        let tunnel = uuid::Uuid::new_v4();
        let (_gone, _, _a) = fake_agent(&registry, tunnel, Agent::Vanish).await;
        let (_good, good_streams, _b) = fake_agent(&registry, tunnel, Agent::Answer("good")).await;
        let answer = through(&registry, tunnel, "GET", "").await.unwrap();
        assert_eq!(answer, (StatusCode::OK, "good GET ".into()));
        assert_eq!(good_streams.load(Ordering::SeqCst), 1);
        // The vanished one has no back-off: its origin did not fail. The
        // POST goes to it again (fewest in flight, first) and stays there.
        let err = through(&registry, tunnel, "POST", "data")
            .await
            .unwrap_err();
        assert_eq!(err.problem, Problem::Unreachable);
        assert!(!err.unsent);
        assert!(
            err.detail.contains("closed before the response head"),
            "{}",
            err.detail
        );
        assert_eq!(good_streams.load(Ordering::SeqCst), 1, "the POST ran once");
    }

    /// A session whose connection is gone takes nothing: any method goes
    /// to the next one, its body whole.
    #[tokio::test]
    async fn a_dead_connection_moves_on_with_the_body() {
        let registry = Registry::new("test");
        let tunnel = uuid::Uuid::new_v4();
        let (dead, _, _a) = fake_agent(&registry, tunnel, Agent::Answer("dead")).await;
        let (_good, _, _b) = fake_agent(&registry, tunnel, Agent::Answer("good")).await;
        dead.conn.close("gone");
        let large: &'static str = Box::leak("x".repeat(100_000).into_boxed_str());
        let (status, body) = through(&registry, tunnel, "POST", large).await.unwrap();
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, format!("good POST {large}"));
    }

    /// A WebSocket handshake through a session: the agent's 101 with the
    /// switching fields back, the stream as bytes both ways, counted on the
    /// session while it lives.
    #[tokio::test]
    async fn upgrades_through_a_session() {
        let registry = Registry::new("test");
        let tunnel = uuid::Uuid::new_v4();
        let (new, _, _a) = fake_agent(&registry, tunnel, Agent::Answer("new")).await;
        let request = tunnel_request("GET", "");
        let response = upgrade_tunnel(request, "websocket", tunnel, &registry, None, TIMEOUT)
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SWITCHING_PROTOCOLS);
        assert_eq!(response.headers()[header::UPGRADE], "websocket");
        assert_eq!(response.headers()[header::CONNECTION], "upgrade");
        assert_eq!(response.headers()["x-agent"], "fake");
        let switched = response
            .extensions()
            .get::<OriginUpgrade>()
            .unwrap()
            .clone();
        let mut io = switched.take().await.unwrap();
        assert!(switched.take().await.is_err(), "taken once");
        io.write_all(b"ping").await.unwrap();
        let mut buf = [0; 4];
        io.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        assert_eq!(new.upgrades(), 1);
        io.shutdown().await.unwrap();
        let mut rest = Vec::new();
        io.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty());
        drop(io);
        assert_eq!(new.upgrades(), 0);
    }

    /// An upgrade the service does not take is a response as usual.
    #[tokio::test]
    async fn an_upgrade_answered_without_101() {
        let registry = Registry::new("test");
        let tunnel = uuid::Uuid::new_v4();
        let (session, _, _a) = fake_agent(&registry, tunnel, Agent::NoUpgrade).await;
        let request = tunnel_request("GET", "");
        let response = upgrade_tunnel(request, "websocket", tunnel, &registry, None, TIMEOUT)
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert!(response.extensions().get::<OriginUpgrade>().is_none());
        // The place for an upgrade is back before the body is read; the
        // request is in flight until then.
        assert_eq!(session.upgrades(), 0);
        assert_eq!(session.inflight(), 1);
        assert_eq!(text(response).await, "no");
        assert_eq!(session.upgrades(), 0);
        assert_eq!(session.inflight(), 0);
    }

    /// Without a session here with room: the agent is not connected, or
    /// its sessions are full.
    #[tokio::test]
    async fn upgrades_need_a_session_here() {
        let registry = Registry::new("test");
        let tunnel = uuid::Uuid::new_v4();
        let upgrade = |registry| {
            let request = tunnel_request("GET", "");
            upgrade_tunnel(request, "websocket", tunnel, registry, None, TIMEOUT)
        };
        let err = upgrade(&registry).await.unwrap_err();
        assert_eq!(err.problem, Problem::NotConnected);
        assert!(err.unsent);

        // A session with every place for an upgrade taken: 503, and
        // nothing down (no back-off).
        let (new, new_streams, _a) = fake_agent(&registry, tunnel, Agent::Answer("new")).await;
        let mut want = Want::new("site.test", "/x");
        want.upgrade = true;
        let held: Vec<_> = (0..MAX_UPGRADED_STREAMS)
            .map(|_| registry.pick_for(tunnel, &want).unwrap())
            .collect();
        assert_eq!(new.upgrades(), MAX_UPGRADED_STREAMS);
        let err = upgrade(&registry).await.unwrap_err();
        assert_eq!(err.problem, Problem::TunnelWebSocketsFull);
        assert_eq!(err.problem.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(err.unsent);
        assert_eq!(new_streams.load(Ordering::SeqCst), 0);
        assert!(
            registry
                .health()
                .values()
                .all(|h| h.backoff_until.is_none())
        );
        drop(held);
        let response = upgrade(&registry).await.unwrap();
        assert_eq!(response.status(), StatusCode::SWITCHING_PROTOCOLS);
    }

    /// A body `left` bytes long, in the parts sent on `rx`.
    struct Parts {
        rx: tokio::sync::mpsc::UnboundedReceiver<Bytes>,
        left: u64,
    }

    impl Body for Parts {
        type Data = Bytes;
        type Error = io::Error;

        fn poll_frame(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Result<hyper::body::Frame<Bytes>, io::Error>>> {
            let this = self.get_mut();
            this.rx.poll_recv(cx).map(|part| {
                part.map(|data| {
                    this.left -= data.len() as u64;
                    Ok(hyper::body::Frame::data(data))
                })
            })
        }

        fn size_hint(&self) -> hyper::body::SizeHint {
            hyper::body::SizeHint::with_exact(self.left)
        }
    }

    /// With no other connector to retry on, a POST body streams to the
    /// agent at once; with one, the edge reads a short body whole first,
    /// to send it again if the origin is unreachable.
    #[tokio::test]
    async fn a_body_is_kept_only_for_a_retry() {
        let tunnel = uuid::Uuid::new_v4();
        for connectors in [1, 2] {
            let registry = Registry::new("test");
            let mut agents = Vec::new();
            for _ in 0..connectors {
                agents.push(fake_agent(&registry, tunnel, Agent::Answer("a")).await);
            }
            let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
            tx.send(Bytes::from("part 1 ")).unwrap();
            let mut request = tunnel_request("POST", "");
            request.body = Parts { rx, left: 13 }.boxed_unsync();
            let rest = async {
                tokio::time::sleep(Duration::from_millis(300)).await;
                let opened: usize = agents
                    .iter()
                    .map(|(_, streams, _)| streams.load(Ordering::SeqCst))
                    .sum();
                tx.send(Bytes::from("part 2")).unwrap();
                drop(tx);
                opened
            };
            let (response, opened) = tokio::join!(
                fetch_tunnel(request, tunnel, &registry, None, TIMEOUT),
                rest
            );
            assert_eq!(text(response.unwrap()).await, "a POST part 1 part 2");
            let expected = if connectors == 1 { 1 } else { 0 };
            assert_eq!(opened, expected, "{connectors} connectors");
        }
    }

    /// A POST of `left` bytes whose upload stalls after the first part, as
    /// the visitor's ([`Upload`]); `tx` sends the rest.
    fn stalled_post(left: u64) -> (OriginRequest, tokio::sync::mpsc::UnboundedSender<Bytes>) {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        tx.send(Bytes::from("part 1 ")).unwrap();
        let mut request = tunnel_request("POST", "");
        let (body, upload) = Upload::watch(Parts { rx, left }.boxed_unsync());
        request.body = body;
        request.parts.extensions.insert(upload);
        (request, tx)
    }

    /// No answer in time through a tunnel: while the visitor's upload
    /// stalls that is the visitor's (408, the connector is not backed off);
    /// with the whole body there it is the origin's (504, back-off).
    #[tokio::test]
    async fn a_stalled_upload_is_the_visitors_timeout() {
        let registry = Registry::new("test");
        let tunnel = uuid::Uuid::new_v4();
        let (session, _, _a) = fake_agent(&registry, tunnel, Agent::Answer("a")).await;
        let short = Duration::from_millis(300);
        let (request, _tx) = stalled_post(100);
        let err = fetch_tunnel(request, tunnel, &registry, None, short)
            .await
            .unwrap_err();
        assert_eq!(err.problem, Problem::RequestTimeout, "{err:?}");
        assert_eq!(err.problem.status(), StatusCode::REQUEST_TIMEOUT);
        assert!(registry.health()[&session.id].backoff_until.is_none());

        let lone = Registry::new("test");
        let (session, _, _b) = fake_agent(&lone, tunnel, Agent::Silent).await;
        let (request, tx) = stalled_post(13);
        tx.send(Bytes::from("part 2")).unwrap();
        drop(tx);
        let err = fetch_tunnel(request, tunnel, &lone, None, short)
            .await
            .unwrap_err();
        assert_eq!(err.problem, Problem::Timeout, "{err:?}");
        assert!(lone.health()[&session.id].backoff_until.is_some());
    }

    /// Takes the request body whole, then answers with its length.
    async fn reading_origin() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let service = service_fn(|request: Request<hyper::body::Incoming>| async {
                    let len = match request.into_body().collect().await {
                        Ok(body) => body.to_bytes().len(),
                        Err(_) => 0,
                    };
                    let body = Full::new(Bytes::from(len.to_string()));
                    Ok::<_, std::convert::Infallible>(Response::new(body))
                });
                tokio::spawn(http1::Builder::new().serve_connection(TokioIo::new(tcp), service));
            }
        });
        port
    }

    /// A body that sends a part, then fails.
    fn broken_body() -> TunnelBody {
        let parts: Vec<Result<hyper::body::Frame<Bytes>, io::Error>> = vec![
            Ok(hyper::body::Frame::data(Bytes::from("part"))),
            Err(io::Error::other("reset")),
        ];
        http_body_util::StreamBody::new(futures_util::stream::iter(parts)).boxed_unsync()
    }

    /// An upload that breaks off is the visitor's (400) only when the body
    /// is the visitor's ([`Upload`]): hyper reports any body error as a user
    /// error, so the edge only excuses errors of a watched visitor body.
    #[tokio::test]
    async fn only_the_visitors_upload_errors_are_excused() {
        let port = reading_origin().await;
        let clients = OriginClients::new(&policy(true, &[]));
        let origin = authority(&format!("127.0.0.1:{port}"));
        let post = |body| {
            let mut request = tunnel_request("POST", "");
            request.body = body;
            request
        };

        let (visitors, _) = Upload::watch(broken_body());
        let err = fetch_http(post(visitors), None, &origin, &clients, TIMEOUT)
            .await
            .unwrap_err();
        assert_eq!(err.problem, Problem::BadRequest, "{err:?}");
        assert!(err.detail.contains("the visitor's request body"), "{err:?}");

        let err = fetch_http(post(broken_body()), None, &origin, &clients, TIMEOUT)
            .await
            .unwrap_err();
        assert_eq!(err.problem, Problem::Unreachable, "{err:?}");

        // The origin itself still answers.
        let response = fetch_http(post(full_body("12345")), None, &origin, &clients, TIMEOUT)
            .await
            .unwrap();
        assert_eq!(text(response).await, "5");
    }
}
