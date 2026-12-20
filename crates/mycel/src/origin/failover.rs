//! A site's origins in order: its `origin`, then its `fallback_origins`.
//! The next one gets the request when one fails before its response head
//! (no connection, refused address, TLS failure, no agent, timeout) or
//! answers 502, 503 or 504:
//!
//! - nothing reached the origin ([`FetchError::unsent`]): any method;
//! - it may have (a timeout, a broken connection, a 5xx): GET, HEAD and OPTIONS only, so a POST is
//!   never sent twice;
//! - the body must be there to send again: empty, or a known length up to
//!   [`super::MAX_REPLAY_BODY`] (kept in memory).
//!
//! An origin that failed goes to the end of the order for a while (10 s,
//! doubling to 60 s; per site and edge, so one site's failures, or its TLS
//! settings, never move another site's requests): the others get the
//! request first. A certificate the site's settings refuse moves on
//! without a back-off. A tunnel is one step: its agents get their
//! own tries first ([`super::fetch_tunnel`]), the next origin comes after
//! those gave up. A tunnel whose agents cannot take a WebSocket here (too
//! old, or connected to other edges only) moves on too, without a
//! back-off. The visitor's own failures (an upload that broke off or
//! stalled: 400, 408) end the request and put no origin in back-off. When
//! every origin fails, the last failure stands (its error page or its
//! 5xx).

use std::time::Instant;

use bytes::Bytes;
use http::{HeaderValue, Method, Response, StatusCode, header};
use mycel_tunnel::body::{TunnelBody, full_body};
use tracing::debug;
use uuid::Uuid;

use super::{
    FetchError, OriginRequest, Upload, fetch_http, fetch_https, fetch_tunnel, replayable,
    upgrade_tunnel, visitor_too_slow,
};
use crate::{
    edge::Ctx,
    pages::Problem,
    relay::RelayedVia,
    stats::{Flow, Meter, Stats},
    store::Target,
    visitor::routing_host,
};

/// Which of the site's origins answered, in the response's extensions.
#[derive(Debug, Clone)]
pub(crate) struct AnsweredBy(pub Target);

/// `target` for the log, and in back-off keys.
pub(crate) fn key(target: &Target) -> String {
    match target {
        Target::Http(authority) => format!("http://{authority}"),
        Target::Https { authority, .. } => format!("https://{authority}"),
        Target::Tunnel(id) => format!("tunnel:{id}"),
        Target::PagesOnly => "pages".into(),
    }
}

fn backoff_key(site: Uuid, target: &Target) -> String {
    format!("{site} {}", key(target))
}

/// Fetches from the first of `targets` (the site's origin, then its
/// fallbacks) that answers; `upgrade` is the protocol of a WebSocket
/// handshake. The origin gets the authority the request was routed by as
/// `Host` (the request target's, which wins over the visitor's `Host`).
/// Counts the round trip and the bytes from the origin that answered and,
/// through a tunnel, the tunnel's requests.
pub(crate) async fn fetch_site(
    ctx: &Ctx,
    targets: &[Target],
    request: OriginRequest,
    upgrade: Option<&str>,
    meter: &Meter,
) -> Result<Response<TunnelBody>, FetchError> {
    let OriginRequest {
        mut parts,
        body,
        authority,
        client_ip,
        request_id,
        scheme,
    } = request;
    let (body, upload) = Upload::watch(body);
    parts.extensions.insert(upload);
    if let Ok(host) = HeaderValue::from_str(&authority) {
        parts.headers.insert(header::HOST, host);
    }
    let request = OriginRequest {
        parts,
        body,
        authority,
        client_ip,
        request_id,
        scheme,
    };
    // One origin: nothing to move on to, no back-off to keep.
    let [target] = targets else {
        return fetch_in_order(ctx, targets, request, upgrade, meter).await;
    };
    let mut response = fetch_one(ctx, target, request, upgrade, meter).await?;
    response.extensions_mut().insert(AnsweredBy(target.clone()));
    Ok(response)
}

/// [`fetch_site`] for a site with no origin or several.
async fn fetch_in_order(
    ctx: &Ctx,
    targets: &[Target],
    request: OriginRequest,
    upgrade: Option<&str>,
    meter: &Meter,
) -> Result<Response<TunnelBody>, FetchError> {
    let backoff = &ctx.origins.backoff;
    // The site the request was routed to; none if a config change removed it
    // (then no back-off).
    let site =
        routing_host(&request.authority).and_then(|host| Some(ctx.live.current().site(&host)?.id));
    let backing_off =
        |target: &&Target| site.is_some_and(|site| backoff.active(&backoff_key(site, target)));
    // Origins in back-off last.
    let (later, mut order): (Vec<&Target>, Vec<&Target>) = targets.iter().partition(backing_off);
    order.extend(later);
    let idempotent = matches!(
        request.parts.method,
        Method::GET | Method::HEAD | Method::OPTIONS
    );
    let OriginRequest {
        parts,
        body,
        authority,
        client_ip,
        request_id,
        scheme,
    } = request;
    // A copy only when there is somewhere else to send it.
    let (mut body, copy): (TunnelBody, Option<Bytes>) = if targets.len() > 1 {
        replayable(body, ctx.response_timeout).await?
    } else {
        (body, None)
    };
    let mut outcome = Err(FetchError::new(
        Problem::NotConnected,
        "the site has no origin",
    ));
    for (i, target) in order.iter().enumerate() {
        let last = i + 1 == order.len();
        let request = OriginRequest {
            parts: parts.clone(),
            body,
            authority: authority.clone(),
            client_ip,
            request_id: request_id.clone(),
            scheme,
        };
        let result = fetch_one(ctx, target, request, upgrade, meter).await;
        let again = |may_have_seen: bool| !last && copy.is_some() && (!may_have_seen || idempotent);
        let next = match &result {
            Ok(response) => {
                // A 502, 503 or 504 to a GET, HEAD or OPTIONS is a failure (a
                // POST's is returned and says nothing about the origin's
                // health either way); any other answer clears the back-off.
                let unavailable = matches!(
                    response.status(),
                    StatusCode::BAD_GATEWAY
                        | StatusCode::SERVICE_UNAVAILABLE
                        | StatusCode::GATEWAY_TIMEOUT
                );
                if let Some(site) = site {
                    if !unavailable {
                        backoff.clear(&backoff_key(site, target));
                    } else if idempotent {
                        backoff.fail(&backoff_key(site, target));
                    }
                }
                unavailable && again(true)
            }
            Err(err) => {
                let (moves_on, backs_off) = moves_on(err.problem);
                // A certificate the site's TLS settings refuse is not a down origin: no back-off.
                let backs_off = backs_off && err.problem != Problem::TlsCertificate;
                if backs_off && let Some(site) = site {
                    backoff.fail(&backoff_key(site, target));
                }
                moves_on && again(!err.unsent)
            }
        };
        if next {
            match &result {
                Ok(response) => debug!(
                    origin = key(target),
                    status = response.status().as_u16(),
                    "trying the next origin"
                ),
                Err(err) => debug!(
                    origin = key(target),
                    "trying the next origin: {}", err.detail
                ),
            }
            body = full_body(copy.clone().unwrap_or_default());
            outcome = result;
            continue;
        }
        outcome = result.map(|mut response| {
            if *target != &targets[0] {
                debug!(origin = key(target), "a fallback origin answered");
            }
            response
                .extensions_mut()
                .insert(AnsweredBy((*target).clone()));
            response
        });
        break;
    }
    outcome
}

/// Whether a failure with `problem` lets the request go on to the next
/// origin, and whether it puts this one in back-off. The origin (or its
/// agents) failed: both. Agents that cannot take a WebSocket here: the
/// next one may, but nothing is down. The rest (the visitor's failures,
/// an agent without a route for the request) ends the request.
fn moves_on(problem: Problem) -> (bool, bool) {
    match problem {
        Problem::Unreachable
        | Problem::Timeout
        | Problem::TlsHandshake
        | Problem::TlsCertificate
        | Problem::AddressNotAllowed
        | Problem::NotConnected => (true, true),
        Problem::WebSocketsNotRelayed | Problem::TunnelWebSocketsFull => (true, false),
        _ => (false, false),
    }
}

/// One origin: a tunnel must be on and enabled. No response head in time
/// while the visitor's upload stalls is the visitor's (408).
async fn fetch_one(
    ctx: &Ctx,
    target: &Target,
    mut request: OriginRequest,
    upgrade: Option<&str>,
    meter: &Meter,
) -> Result<Response<TunnelBody>, FetchError> {
    let started = Instant::now();
    let upload = Upload::of(&request.parts).cloned();
    let timeout = ctx.response_timeout;
    let (result, tunnel) = match target {
        Target::Http(authority) => (
            fetch_http(request, upgrade, authority, &ctx.origins, timeout).await,
            None,
        ),
        Target::Https { authority, tls } => (
            fetch_https(request, upgrade, authority, tls, &ctx.origins, timeout).await,
            None,
        ),
        Target::Tunnel(id) => {
            usable_tunnel(ctx, *id)?;
            request.body = Stats::count_body(request.body, Flow::ToAgent(ctx.stats.clone(), *id));
            let (registry, relay) = (&ctx.registry, ctx.relay.as_deref());
            let result = match upgrade {
                Some(protocol) => {
                    upgrade_tunnel(request, protocol, *id, registry, relay, timeout).await
                }
                None => fetch_tunnel(request, *id, registry, relay, timeout).await,
            };
            let relayed = result
                .as_ref()
                .is_ok_and(|r| r.extensions().get::<RelayedVia>().is_some());
            ctx.stats.tunnel_request(*id, result.is_err(), relayed);
            (result, Some(*id))
        }
        // `serve` answers before it gets here (the cache, too, never
        // fetches for such a site).
        Target::PagesOnly => {
            return Err(FetchError::new(
                Problem::NothingDeployed,
                "the site has no origin",
            ));
        }
    };
    let response = match result {
        Err(err)
            if err.problem == Problem::Timeout && upload.as_ref().is_some_and(Upload::stalled) =>
        {
            return Err(visitor_too_slow(&err));
        }
        result => result?,
    };
    meter.origin_time(started.elapsed());
    Ok(response.map(|body| meter.count_in(body, tunnel)))
}

/// Whether requests may go through tunnel `id` (tunnels on, the tunnel
/// known and enabled).
pub(crate) fn usable_tunnel(ctx: &Ctx, id: uuid::Uuid) -> Result<(), FetchError> {
    if !ctx.tunnels_on {
        return Err(FetchError::new(
            Problem::NotConnected,
            "tunnels are off (no CAs or server certificate when the edge started)",
        )
        .unsent());
    }
    match ctx.live.current().tunnel(id) {
        Some(tunnel) if tunnel.enabled => Ok(()),
        Some(tunnel) => Err(FetchError::new(
            Problem::NotConnected,
            format!("tunnel {} is disabled", tunnel.name),
        )
        .unsent()),
        None => {
            Err(FetchError::new(Problem::NotConnected, format!("unknown tunnel {id}")).unsent())
        }
    }
}

/// The tunnel `response` came through, if any.
pub(crate) fn answered_tunnel<B>(response: &Response<B>) -> Option<uuid::Uuid> {
    match response.extensions().get::<AnsweredBy>() {
        Some(AnsweredBy(Target::Tunnel(id))) => Some(*id),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys() {
        let id = uuid::Uuid::nil();
        assert_eq!(key(&Target::Tunnel(id)), format!("tunnel:{id}"));
        assert_eq!(
            key(&Target::Http("a.test:8080".parse().unwrap())),
            "http://a.test:8080"
        );
    }

    /// The visitor's failures neither move on nor back off; agents that
    /// cannot take a WebSocket move on without a back-off.
    #[test]
    fn what_moves_on() {
        for problem in [
            Problem::Unreachable,
            Problem::Timeout,
            Problem::NotConnected,
        ] {
            assert_eq!(moves_on(problem), (true, true), "{problem:?}");
        }
        for problem in [Problem::WebSocketsNotRelayed, Problem::TunnelWebSocketsFull] {
            assert_eq!(moves_on(problem), (true, false), "{problem:?}");
        }
        for problem in [
            Problem::BadRequest,
            Problem::RequestTimeout,
            Problem::NoRoute,
        ] {
            assert_eq!(moves_on(problem), (false, false), "{problem:?}");
        }
    }
}
