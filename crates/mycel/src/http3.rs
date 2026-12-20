//! HTTP/3 for visitors (`[http3]`): one QUIC endpoint per address, TLS as for HTTPS
//! (`crate::https`, ALPN `h3`). Every request goes through [`visitor::handle`], as over TCP.

use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use bytes::{Buf, Bytes};
use h3::{
    error::Code,
    server::{RequestResolver, RequestStream},
};
use http::{Method, Response};
use http_body_util::{BodyExt, StreamBody};
use hyper::body::Frame;
use mycel_tunnel::{body::TunnelBody, tls::TlsError};
use quinn::crypto::rustls::QuicServerConfig;
use tokio::{sync::watch, task::JoinSet, time::timeout};
use tracing::debug;

use crate::{
    edge::{Ctx, EdgeError},
    https,
    visitor::{self, HANDSHAKE_TIMEOUT, Via},
};

/// Application error code for closing without an error (RFC 9114 §8.1).
pub(crate) const H3_NO_ERROR: u32 = 0x100;
/// Requests in flight on one connection (RFC 9114 §6.1: at least 100).
const MAX_REQUESTS: u32 = 100;
/// Unidirectional streams a client may open: control and the two QPACK
/// streams, the rest for grease and extensions.
const MAX_UNI_STREAMS: u32 = 16;
/// A connection without any packet for this long is gone. The edge sends no
/// keep-alives: a browser comes back over a new connection.
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// Flow control: what a visitor may send before the edge reads it, per
/// request body and per connection. hyper's h2 server on TCP allows 1 MiB
/// for each; QUIC gets the same per stream and a few times that per
/// connection (several uploads at once, longer round trips), so 100 slow
/// uploads hold at most 4 MiB, not quinn's default of no limit.
const STREAM_WINDOW: u32 = 1 << 20;
const CONNECTION_WINDOW: u32 = 4 << 20;
/// Largest request header section (as for h2 over TCP).
const MAX_FIELD_SECTION: u64 = 16 * 1024;
/// With this many handshakes in progress on an endpoint, a client whose
/// address is not validated gets a Retry first (a round trip, but no state
/// for spoofed sources).
const RETRY_ABOVE: usize = 64;
/// Fields that belong to one HTTP/1.1 connection; malformed in HTTP/3
/// (RFC 9114 §4.2).
const CONNECTION_FIELDS: [&str; 5] = [
    "connection",
    "keep-alive",
    "proxy-connection",
    "transfer-encoding",
    "upgrade",
];

type SendStream = RequestStream<h3_quinn::SendStream<Bytes>, Bytes>;
type RecvStream = RequestStream<h3_quinn::RecvStream, Bytes>;

/// The QUIC server configuration for visitors.
pub(crate) fn server_config(ctx: Arc<Ctx>) -> Result<quinn::ServerConfig, EdgeError> {
    let tls = https::h3_server_config(ctx)?;
    let quic = QuicServerConfig::try_from(tls).map_err(TlsError::from)?;
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(quic));
    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_bidi_streams(MAX_REQUESTS.into());
    transport.max_concurrent_uni_streams(MAX_UNI_STREAMS.into());
    transport.max_idle_timeout(Some(
        IDLE_TIMEOUT
            .try_into()
            .expect("idle timeout fits a QUIC varint"),
    ));
    transport.keep_alive_interval(None);
    transport.stream_receive_window(STREAM_WINDOW.into());
    transport.receive_window(CONNECTION_WINDOW.into());
    // h3 reads no QUIC datagrams: do not offer them.
    transport.datagram_receive_buffer_size(None);
    config.transport_config(Arc::new(transport));
    Ok(config)
}

/// An endpoint on a socket bound before (its port goes into `Alt-Svc`).
pub(crate) fn endpoint(
    socket: std::net::UdpSocket,
    config: quinn::ServerConfig,
) -> io::Result<quinn::Endpoint> {
    let runtime = quinn::default_runtime().ok_or_else(|| io::Error::other("no async runtime"))?;
    quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(config),
        socket,
        runtime,
    )
}

/// Serves visitors on `endpoint` until it closes. `stop` turning `true`
/// sends every connection a GOAWAY: requests in flight finish, new ones go
/// elsewhere.
pub(crate) async fn serve(endpoint: quinn::Endpoint, ctx: Arc<Ctx>, stop: watch::Receiver<bool>) {
    let handshakes = Arc::new(AtomicUsize::new(0));
    while let Some(incoming) = endpoint.accept().await {
        if must_retry(
            incoming.remote_address_validated(),
            handshakes.load(Ordering::Relaxed),
        ) {
            if let Err(err) = incoming.retry() {
                err.into_incoming().ignore();
            }
            continue;
        }
        let handshake = Handshake::start(&handshakes);
        let (ctx, stop) = (ctx.clone(), stop.clone());
        tokio::spawn(async move {
            let remote = incoming.remote_address();
            let connecting = match incoming.accept() {
                Ok(connecting) => connecting,
                Err(err) => {
                    debug!(%remote, "QUIC handshake: {err}");
                    return;
                }
            };
            let conn = match timeout(HANDSHAKE_TIMEOUT, connecting).await {
                Ok(Ok(conn)) => conn,
                // Mostly names without a certificate, and scanners.
                Ok(Err(err)) => {
                    debug!(%remote, "QUIC handshake: {err}");
                    return;
                }
                Err(_) => {
                    debug!(%remote, "QUIC handshake timed out");
                    return;
                }
            };
            drop(handshake);
            serve_connection(conn, remote, ctx, stop).await;
        });
    }
}

/// Whether HTTP/3 `endpoints` take UDP for `local` (a TCP connection's
/// address): one on the same address (IPv4-mapped is IPv4), `[::]`, or
/// `0.0.0.0` for IPv4.
pub(crate) fn covers(endpoints: &[SocketAddr], local: IpAddr) -> bool {
    let local = local.to_canonical();
    endpoints.iter().any(|endpoint| {
        let ip = endpoint.ip().to_canonical();
        ip == local || (ip.is_unspecified() && (ip.is_ipv6() || local.is_ipv4()))
    })
}

/// Whether a new connection gets a Retry before any state is kept for it.
fn must_retry(validated: bool, in_progress: usize) -> bool {
    !validated && in_progress >= RETRY_ABOVE
}

/// One handshake in progress, counted while it lives.
struct Handshake(Arc<AtomicUsize>);

impl Handshake {
    fn start(count: &Arc<AtomicUsize>) -> Self {
        count.fetch_add(1, Ordering::Relaxed);
        Self(count.clone())
    }
}

impl Drop for Handshake {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Serves one connection until it closes. The edge never closes it right
/// after the last answer: h3-quinn's `finish()` only queues the FIN, and
/// dropping the `h3` connection sends CONNECTION_CLOSE at once, which
/// discards whatever the visitor has not acknowledged yet. So after a
/// GOAWAY (either way) it waits for the visitor to close, at most the idle
/// timeout; on shutdown [`crate::Edge::shutdown`] closes the endpoint at
/// its deadline.
async fn serve_connection(
    conn: quinn::Connection,
    remote: SocketAddr,
    ctx: Arc<Ctx>,
    mut stop: watch::Receiver<bool>,
) {
    let quic = conn.clone();
    let mut h3 = match h3::server::builder()
        .max_field_section_size(MAX_FIELD_SECTION)
        .build::<_, Bytes>(h3_quinn::Connection::new(conn))
        .await
    {
        Ok(h3) => h3,
        Err(err) => {
            debug!(%remote, "HTTP/3 connection: {err}");
            return;
        }
    };
    let mut requests = JoinSet::new();
    let mut goaway = false;
    // Ends when the visitor sent a GOAWAY and its requests are done, or the
    // connection closed (by the visitor, the idle timeout or the endpoint).
    loop {
        tokio::select! {
            accepted = h3.accept() => match accepted {
                Ok(Some(resolver)) => {
                    requests.spawn(request(resolver, remote, ctx.clone()));
                }
                Ok(None) => break,
                Err(err) => {
                    if !err.is_h3_no_error() {
                        debug!(%remote, "HTTP/3 connection: {err}");
                    }
                    break;
                }
            },
            () = stopped(&mut stop), if !goaway => {
                // GOAWAY after the last request taken: those finish, later
                // streams are refused while the loop goes on.
                goaway = true;
                if let Err(err) = h3.shutdown(1).await {
                    debug!(%remote, "HTTP/3 GOAWAY: {err}");
                    break;
                }
            }
            Some(_) = requests.join_next() => {}
        }
    }
    while requests.join_next().await.is_some() {}
    let _ = timeout(IDLE_TIMEOUT, quic.closed()).await;
}

/// Once `stop` is `true` (or the edge is gone).
async fn stopped(stop: &mut watch::Receiver<bool>) {
    let _ = stop.wait_for(|stop| *stop).await;
}

async fn request(
    resolver: RequestResolver<h3_quinn::Connection, Bytes>,
    remote: SocketAddr,
    ctx: Arc<Ctx>,
) {
    let (request, stream) = match resolver.resolve_request().await {
        Ok(resolved) => resolved,
        Err(err) => {
            debug!(%remote, "HTTP/3 request: {err}");
            return;
        }
    };
    let (mut send, recv) = stream.split();
    let head = request.method() == Method::HEAD;
    let request = request.map(|()| request_body(recv));
    let response = visitor::handle(request, remote, Via::Http3, &ctx).await;
    if let Err(err) = respond(&mut send, response, head).await {
        debug!(%remote, "HTTP/3 response: {err}");
    }
}

/// The request body as it arrives, then its trailers.
fn request_body(recv: RecvStream) -> TunnelBody {
    let frames = futures_util::stream::unfold(Some(recv), |recv| async move {
        let mut recv = recv?;
        let frame = match recv.recv_data().await {
            Ok(Some(mut data)) => Ok(Frame::data(data.copy_to_bytes(data.remaining()))),
            Ok(None) => match recv.recv_trailers().await {
                Ok(Some(trailers)) => Ok(Frame::trailers(trailers)),
                Ok(None) => return None,
                Err(err) => Err(io::Error::other(err)),
            },
            Err(err) => Err(io::Error::other(err)),
        };
        let more = matches!(&frame, Ok(frame) if frame.is_data()).then_some(recv);
        Some((frame, more))
    });
    StreamBody::new(frames).boxed_unsync()
}

/// Sends the head, the body (none for HEAD) and its trailers. A body that
/// fails midway resets the stream, so the visitor sees it cut.
async fn respond(
    send: &mut SendStream,
    response: Response<TunnelBody>,
    head: bool,
) -> Result<(), h3::error::StreamError> {
    let (mut parts, mut body) = response.into_parts();
    for name in CONNECTION_FIELDS {
        parts.headers.remove(name);
    }
    send.send_response(Response::from_parts(parts, ())).await?;
    if !head {
        while let Some(frame) = body.frame().await {
            let frame = match frame {
                Ok(frame) => frame,
                Err(err) => {
                    debug!("HTTP/3 response body: {err}");
                    send.stop_stream(Code::H3_INTERNAL_ERROR);
                    return Ok(());
                }
            };
            match frame.into_data() {
                Ok(data) if data.is_empty() => {}
                Ok(data) => send.send_data(data).await?,
                Err(frame) => {
                    if let Ok(trailers) = frame.into_trailers() {
                        send.send_trailers(trailers).await?;
                    }
                }
            }
        }
    }
    send.finish().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoints_cover_addresses() {
        let addrs = |list: &[&str]| -> Vec<SocketAddr> {
            list.iter().map(|a| a.parse().unwrap()).collect()
        };
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let one = addrs(&["192.0.2.1:443", "[2001:db8::1]:443"]);
        assert!(covers(&one, ip("192.0.2.1")));
        assert!(covers(&one, ip("::ffff:192.0.2.1")));
        assert!(covers(&one, ip("2001:db8::1")));
        assert!(!covers(&one, ip("192.0.2.2")));
        assert!(!covers(&one, ip("2001:db8::2")));
        let any6 = addrs(&["[::]:443"]);
        assert!(covers(&any6, ip("192.0.2.9")));
        assert!(covers(&any6, ip("2001:db8::9")));
        let any4 = addrs(&["0.0.0.0:443"]);
        assert!(covers(&any4, ip("192.0.2.9")));
        assert!(covers(&any4, ip("::ffff:192.0.2.9")));
        assert!(!covers(&any4, ip("2001:db8::9")));
        assert!(!covers(&[], ip("192.0.2.1")));
    }

    #[test]
    fn retry_only_unvalidated_addresses_under_load() {
        assert!(!must_retry(false, 0));
        assert!(!must_retry(false, RETRY_ABOVE - 1));
        assert!(must_retry(false, RETRY_ABOVE));
        assert!(!must_retry(true, RETRY_ABOVE * 10));
        let count = Arc::new(AtomicUsize::new(0));
        let (a, b) = (Handshake::start(&count), Handshake::start(&count));
        assert_eq!(count.load(Ordering::Relaxed), 2);
        drop((a, b));
        assert_eq!(count.load(Ordering::Relaxed), 0);
    }
}
