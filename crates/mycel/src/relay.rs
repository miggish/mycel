//! The relay between edges (`mycel-relay/1`): a visitor request for a
//! tunnel whose agent has no session on this edge goes to a peer edge that
//! holds one, and that edge pipes it to its agent.
//!
//! Every edge with `[relay]` has one QUIC endpoint on its own mesh address
//! (`[<fe80 address>%<ifindex>]:<port>` on the WireGuard interface anasto
//! manages) and both serves and dials on it, so a connection's source
//! address is the dialing edge's relay address. That is how the serving
//! edge knows who dialed: WireGuard binds the fe80 source to the peer's key
//! (its AllowedIPs), and an address that is not in the current edge list
//! (a deleted edge whose node certificate still chains to the edge CA) is
//! refused. Both sides present a certificate from the edge CA.
//!
//! Each edge dials every peer once and keeps the connection: a control
//! stream (`RelayHello` → `Holders`, again after every change of the
//! peer's agent sessions) tells it which tunnels the peer holds. A relayed
//! request is a stream of its own (`Relay`, `RequestHead` → `RelayAccepted`
//! or `RelayRefused`, then the frames of the request both ways); the body
//! goes out only after `RelayAccepted`, so a refusal moves on to the next
//! holder without losing it. When no holder is known, `WhoHas` asks the
//! peers directly. A relayed request is never relayed again (hop limit 1).
//!
//! The ingress counts the tunnel's request and bytes as for a local
//! session; the relay keeps its own counters per peer
//! ([`Relay::counts`]), logged once a minute.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    io,
    net::{Ipv6Addr, SocketAddr, SocketAddrV6},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use futures_util::{SinkExt, StreamExt, stream::FuturesUnordered};
use http::{HeaderValue, Response};
use http_body_util::BodyExt;
use mycel_tunnel::{
    ALPN_RELAY, RELAY_FEATURE, RELAY_VERSION,
    body::TunnelBody,
    conn::{Connection, FrameReader, FrameWriter},
    frame::{
        ErrorCode, Frame, Held, Holders, RelayHello, RelayRefuseCode, RelayRefused, RelayRequest,
        RequestHead, StreamError, WhoHas,
    },
    pki, tls,
};
use tokio::{sync::watch, task::JoinSet, time::timeout};
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::{
    config::RelayConfig,
    edge::{Control, Ctx, backoff},
    http3,
    origin::{self, FetchError, OriginRequest},
    pages::Problem,
    registry::{Registry, Want},
    state::State,
    store::Snapshot,
    sync::{RelayMinute, RelayPeerState, SyncEdge},
};

/// Time a peer has to take or refuse a relayed request (from opening the
/// stream); after that it counts as unreachable and the next one gets it.
const ACCEPT_TIMEOUT: Duration = if cfg!(test) {
    // Tests with a stalled holder wait this long.
    Duration::from_millis(500)
} else {
    Duration::from_secs(3)
};
/// Time the holder has to open a stream to its agent (e.g. while the agent
/// connection is at its stream limit), well within [`ACCEPT_TIMEOUT`]:
/// after it the holder refuses with `Busy` (nothing reached the agent,
/// another holder may take it, and this one backs off).
const AGENT_OPEN_TIMEOUT: Duration = if cfg!(test) {
    Duration::from_millis(300)
} else {
    Duration::from_secs(2)
};
/// On the holder, the wait for the agent's response head is the relaying
/// edge's response timeout (at most [`MAX_RELAYED_RESPONSE_TIMEOUT`]) plus
/// this: by then a relaying edge within that cap has given up.
const RESPONSE_SLACK: Duration = if cfg!(test) {
    Duration::from_millis(100)
} else {
    Duration::from_secs(5)
};
/// The longest response timeout a relaying edge can ask the holder for: a
/// longer one is cut to this before [`RESPONSE_SLACK`] is added (see
/// [`head_wait`]).
pub(crate) const MAX_RELAYED_RESPONSE_TIMEOUT: Duration = Duration::from_secs(600);
/// Time the peers have to answer `WhoHas`.
const WHO_HAS_TIMEOUT: Duration = Duration::from_secs(1);
/// A `WhoHas` that found no holder is not asked again for the same tunnel
/// for this long: a tunnel nobody holds then costs no fan-out (up to
/// [`WHO_HAS_TIMEOUT`] with a silent peer) per request. Holder sets the
/// peers push still count at once.
const NOBODY_TTL: Duration = if cfg!(test) {
    Duration::from_millis(300)
} else {
    Duration::from_secs(5)
};
/// Time for the first frame of a stream (and the `RequestHead` after
/// `Relay`, and the first `Holders` after `RelayHello`).
const FIRST_FRAME_TIMEOUT: Duration = Duration::from_secs(10);
/// Time to set up a connection to a peer.
const DIAL_TIMEOUT: Duration = Duration::from_secs(10);
/// Session changes this close together go to the peers as one `Holders`
/// (several agents usually connect together).
const COALESCE: Duration = Duration::from_millis(50);
/// How often the edge checks its own mesh address, the interface and the
/// peers without being woken by a change.
const REBIND_CHECK: Duration = Duration::from_secs(30);
/// A connection to a peer that lived this long starts the redial [`backoff`]
/// over.
const STABLE: Duration = Duration::from_secs(30);
/// Peers a relayed request is offered to (`WhoHas` included); the body is
/// untouched until one takes it.
const ATTEMPTS: usize = 2;
/// How often the relay counters go to the log.
const LOG_INTERVAL: Duration = Duration::from_secs(60);

/// A relayed response: the PoP of the peer whose agent answered, for
/// `x-mycel-via`. An extension, not a header, so the cache never stores
/// it.
#[derive(Debug, Clone)]
pub(crate) struct RelayedVia(pub HeaderValue);

/// Relay totals with one peer since the edge started (both roles).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RelayCount {
    /// The peer's PoP.
    pub peer: String,
    /// Relayed requests the peer took (`RelayAccepted`).
    pub sent: u64,
    /// `RelayRefused` answers from the peer.
    pub refused: u64,
    /// Relayed requests the peer did not answer (unreachable, timeout,
    /// protocol).
    pub failed: u64,
    /// Requests from the peer this edge took as the holder.
    pub served: u64,
    /// Body bytes this edge sent to the peer on relayed requests.
    pub bytes_to: u64,
    /// Body bytes this edge got from the peer on relayed requests.
    pub bytes_from: u64,
}

impl RelayCount {
    /// What was added since `before` (the same peer's earlier totals; none:
    /// everything).
    pub(crate) fn since(&self, before: Option<&RelayCount>) -> RelayMinute {
        let zero = RelayCount::default();
        let before = before.unwrap_or(&zero);
        RelayMinute {
            peer: self.peer.clone(),
            sent: self.sent.saturating_sub(before.sent),
            refused: self.refused.saturating_sub(before.refused),
            failed: self.failed.saturating_sub(before.failed),
            served: self.served.saturating_sub(before.served),
            bytes_to: self.bytes_to.saturating_sub(before.bytes_to),
            bytes_from: self.bytes_from.saturating_sub(before.bytes_from),
        }
    }
}

/// The counters behind a [`RelayCount`], updated as requests go.
#[derive(Debug, Default)]
struct Counters {
    sent: AtomicU64,
    refused: AtomicU64,
    failed: AtomicU64,
    served: AtomicU64,
    bytes_to: AtomicU64,
    bytes_from: AtomicU64,
}

impl Counters {
    fn add(counter: &AtomicU64, n: u64) {
        counter.fetch_add(n, Ordering::Relaxed);
    }

    fn count(&self, peer: &str) -> RelayCount {
        let get = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        RelayCount {
            peer: peer.to_owned(),
            sent: get(&self.sent),
            refused: get(&self.refused),
            failed: get(&self.failed),
            served: get(&self.served),
            bytes_to: get(&self.bytes_to),
            bytes_from: get(&self.bytes_from),
        }
    }
}

/// Where a peer's relay listens and the name in its server certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Target {
    addr: SocketAddr,
    server_name: String,
}

/// A peer edge as the relay knows it.
#[derive(Debug)]
struct Peer {
    target: Target,
    /// This edge's connection to it, once its first `Holders` came.
    conn: Option<Connection>,
    /// The id [`Relay::connection_id`] gave `conn` (0 without one): what a
    /// dial task reports for an older connection of the peer is dropped.
    conn_id: u64,
    /// What it holds, from its last `Holders` (empty while not connected).
    holders: HashMap<Uuid, Held>,
    /// Relayed requests that failed on it in a row (not refusals for want
    /// of a session); it comes last until `backed_off_until`.
    failures: u32,
    backed_off_until: Option<Instant>,
}

/// The endpoint the relay serves and dials on.
#[derive(Debug)]
struct Bound {
    endpoint: quinn::Endpoint,
    /// The address asked for (with the scope id); a change means a rebind.
    wanted: SocketAddr,
    /// The address as bound.
    local: SocketAddr,
}

/// The relay of one edge: its endpoint, its peers and its counters. The
/// tasks ([`run`]) take the edge's [`Ctx`], which holds this.
#[derive(Debug)]
pub(crate) struct Relay {
    config: RelayConfig,
    bound: Mutex<Option<Bound>>,
    /// Set by [`Relay::close`]: no endpoint after it.
    closed: AtomicBool,
    peers: Mutex<HashMap<String, Peer>>,
    /// Bumped by [`Relay::set_peers`] when a peer came, went or moved: the
    /// served connections check their source again.
    peers_changed: watch::Sender<u64>,
    /// The last id [`Relay::connection_id`] gave out.
    last_conn_id: AtomicU64,
    /// Tunnels a `WhoHas` found no holder of, until when (see
    /// [`NOBODY_TTL`]).
    nobody: Mutex<HashMap<Uuid, Instant>>,
    /// Peers already warned about for dialing from another relay port.
    port_warned: Mutex<HashSet<String>>,
    /// Per peer, kept after it goes (totals since start).
    counters: Mutex<BTreeMap<String, Arc<Counters>>>,
}

impl Relay {
    pub(crate) fn new(config: RelayConfig) -> Self {
        Self {
            config,
            bound: Mutex::default(),
            closed: AtomicBool::new(false),
            peers: Mutex::default(),
            peers_changed: watch::Sender::new(0),
            last_conn_id: AtomicU64::new(0),
            nobody: Mutex::default(),
            port_warned: Mutex::default(),
            counters: Mutex::default(),
        }
    }

    /// A new id for a connection to a peer (never 0).
    fn connection_id(&self) -> u64 {
        self.last_conn_id.fetch_add(1, Ordering::Relaxed) + 1
    }

    /// Whether a `WhoHas` for `tunnel_id` found nobody a moment ago.
    fn nobody_holds(&self, tunnel_id: Uuid) -> bool {
        let now = Instant::now();
        self.nobody
            .lock()
            .unwrap()
            .get(&tunnel_id)
            .is_some_and(|until| *until > now)
    }

    /// A `WhoHas` for `tunnel_id` found nobody: not asked again for
    /// [`NOBODY_TTL`].
    fn found_nobody(&self, tunnel_id: Uuid) {
        let now = Instant::now();
        let mut nobody = self.nobody.lock().unwrap();
        nobody.retain(|_, until| *until > now);
        nobody.insert(tunnel_id, now + NOBODY_TTL);
    }

    /// Warns (once per peer) that `pop` dialed from another port than the
    /// relay port its address is known by: `[relay] port` must be the same
    /// on every edge.
    fn warn_port(&self, pop: &str, source: SocketAddr, expected: u16) {
        let new = self.port_warned.lock().unwrap().insert(pop.to_owned());
        if new {
            warn!(
                peer = pop,
                %source,
                expected,
                "relay: peer dials from another port; [relay] port must be the same on every edge"
            );
        } else {
            debug!(peer = pop, %source, "relay: connection from another port, refused");
        }
    }

    /// Whether the test seam is on: a fixed listen address and peer
    /// addresses instead of the mesh.
    fn seam(&self) -> bool {
        self.config.listen.is_some()
    }

    /// The address the relay is bound to; `None` while it is not.
    pub(crate) fn local_addr(&self) -> Option<SocketAddr> {
        self.bound.lock().unwrap().as_ref().map(|b| b.local)
    }

    /// The totals per peer, sorted by peer.
    pub(crate) fn counts(&self) -> Vec<RelayCount> {
        self.counters
            .lock()
            .unwrap()
            .iter()
            .map(|(peer, counters)| counters.count(peer))
            .collect()
    }

    fn counters(&self, peer: &str) -> Arc<Counters> {
        self.counters
            .lock()
            .unwrap()
            .entry(peer.to_owned())
            .or_default()
            .clone()
    }

    /// Takes the endpoint bound for `wanted`; the one before (if any) is
    /// closed. After [`Relay::close`] the new one is closed at once.
    pub(crate) fn install(&self, endpoint: quinn::Endpoint, wanted: SocketAddr) -> io::Result<()> {
        let local = endpoint.local_addr()?;
        let mut bound = self.bound.lock().unwrap();
        if self.closed.load(Ordering::Relaxed) {
            endpoint.close(0u32.into(), b"edge shutting down");
            return Ok(());
        }
        let old = bound.replace(Bound {
            endpoint,
            wanted,
            local,
        });
        drop(bound);
        if let Some(old) = old {
            old.endpoint.close(0u32.into(), b"relay rebinds");
        }
        Ok(())
    }

    /// Closes the endpoint (every relay connection ends) while the relay
    /// cannot listen.
    fn unbind(&self, reason: &[u8]) {
        if let Some(bound) = self.bound.lock().unwrap().take() {
            bound.endpoint.close(0u32.into(), reason);
        }
    }

    /// Closes the endpoint for good (the edge shuts down): a rebind under
    /// way does not open another one.
    pub(crate) fn close(&self) {
        self.closed.store(true, Ordering::Relaxed);
        self.unbind(b"edge shutting down");
    }

    /// The bound endpoint, if it is still the one for `wanted`.
    fn endpoint_for(&self, wanted: SocketAddr) -> Option<quinn::Endpoint> {
        let bound = self.bound.lock().unwrap();
        bound
            .as_ref()
            .filter(|b| b.wanted == wanted)
            .map(|b| b.endpoint.clone())
    }

    /// Updates the peers to `targets`: new ones come in, gone ones go, a
    /// moved one starts over (its connection is to the old address).
    fn set_peers(&self, targets: &BTreeMap<String, Target>) {
        let mut peers = self.peers.lock().unwrap();
        let before = peers.len();
        peers.retain(|pop, peer| {
            let keep = targets.get(pop) == Some(&peer.target);
            if !keep && let Some(conn) = &peer.conn {
                conn.close("peer moved or gone");
            }
            keep
        });
        let mut changed = peers.len() != before;
        for (pop, target) in targets {
            peers.entry(pop.clone()).or_insert_with(|| {
                changed = true;
                Peer {
                    target: target.clone(),
                    conn: None,
                    conn_id: 0,
                    holders: HashMap::new(),
                    failures: 0,
                    backed_off_until: None,
                }
            });
        }
        drop(peers);
        if changed {
            self.peers_changed
                .send_modify(|generation| *generation += 1);
        }
    }

    /// Wakes when [`Relay::set_peers`] changed the peers.
    fn watch_peers(&self) -> watch::Receiver<u64> {
        self.peers_changed.subscribe()
    }

    /// The peer whose relay address `source` is (scope id aside).
    fn identify(&self, source: SocketAddr) -> Option<String> {
        let peers = self.peers.lock().unwrap();
        identify(
            peers
                .iter()
                .map(|(pop, peer)| (pop.as_str(), peer.target.addr)),
            source,
        )
    }

    /// The peer whose mesh IP `source` comes from on another port than its
    /// relay port, and that port.
    fn port_mismatch(&self, source: SocketAddr) -> Option<(String, u16)> {
        let peers = self.peers.lock().unwrap();
        port_mismatch(
            peers
                .iter()
                .map(|(pop, peer)| (pop.as_str(), peer.target.addr)),
            source,
        )
    }

    /// A connection to `pop` (id `id`, dialed at `target`) is up, with its
    /// first holder set. A dial to an address the peer has left (it moved
    /// meanwhile; its task is being aborted) is not taken.
    fn connected(&self, pop: &str, target: &Target, id: u64, conn: Connection, holders: Holders) {
        if let Some(peer) = self.peers.lock().unwrap().get_mut(pop)
            && peer.target == *target
        {
            peer.conn = Some(conn);
            peer.conn_id = id;
            peer.holders = table(holders);
        }
    }

    /// `pop` sent a new holder set on connection `id`: it replaces the one
    /// before (unless `id` is no longer the peer's connection).
    fn set_holders(&self, pop: &str, id: u64, holders: Holders) {
        if let Some(peer) = self.peers.lock().unwrap().get_mut(pop)
            && peer.conn_id == id
        {
            peer.holders = table(holders);
        }
    }

    /// `pop` holds `held` (a `WhoHas` answer), until its next set.
    fn merge_holder(&self, pop: &str, held: Held) {
        if let Some(peer) = self.peers.lock().unwrap().get_mut(pop) {
            peer.holders.insert(held.tunnel_id, held);
        }
    }

    /// The connection `id` to `pop` ended: nothing is known of it until the
    /// next one. A newer connection of the peer (a dial task that started
    /// over after it moved) stays.
    fn disconnected(&self, pop: &str, id: u64) {
        if let Some(peer) = self.peers.lock().unwrap().get_mut(pop)
            && peer.conn_id == id
        {
            peer.conn = None;
            peer.conn_id = 0;
            peer.holders.clear();
        }
    }

    /// A relayed request failed on `pop`: it comes last for a while ([`backoff`]).
    fn back_off(&self, pop: &str) {
        if let Some(peer) = self.peers.lock().unwrap().get_mut(pop) {
            peer.failures = peer.failures.saturating_add(1);
            peer.backed_off_until = Some(Instant::now() + backoff(peer.failures));
        }
    }

    /// `pop` took a relayed request: its back-off is over.
    fn forgive(&self, pop: &str) {
        if let Some(peer) = self.peers.lock().unwrap().get_mut(pop) {
            peer.failures = 0;
            peer.backed_off_until = None;
        }
    }

    /// The peers as they are now, sorted by PoP: connected, backed off and
    /// how many tunnels they hold sessions of.
    pub(crate) fn peer_states(&self) -> Vec<RelayPeerState> {
        let now = Instant::now();
        let peers = self.peers.lock().unwrap();
        let mut states: Vec<_> = peers
            .iter()
            .map(|(pop, peer)| RelayPeerState {
                peer: pop.clone(),
                connected: peer.conn.as_ref().is_some_and(|c| !c.is_closed()),
                backed_off: peer.backed_off_until.is_some_and(|until| until > now),
                holders: peer.holders.values().filter(|h| h.sessions > 0).count() as u64,
            })
            .collect();
        states.sort_by(|a, b| a.peer.cmp(&b.peer));
        states
    }

    /// The connected peers that hold a session of `tunnel_id`, best first
    /// (see [`ordered`]).
    fn candidates(&self, tunnel_id: Uuid) -> Vec<(String, Connection)> {
        let now = Instant::now();
        let peers = self.peers.lock().unwrap();
        let mut conns = HashMap::new();
        let mut list = Vec::new();
        for (pop, peer) in peers.iter() {
            let Some(conn) = peer.conn.as_ref().filter(|c| !c.is_closed()) else {
                continue;
            };
            if peer.holders.get(&tunnel_id).is_none_or(|h| h.sessions == 0) {
                continue;
            }
            list.push(Candidate {
                pop: pop.clone(),
                backed_off: peer.backed_off_until.is_some_and(|until| until > now),
                rtt: conn.rtt(),
            });
            conns.insert(pop.clone(), conn.clone());
        }
        drop(peers);
        ordered(list)
            .into_iter()
            .filter_map(|pop| conns.remove(&pop).map(|conn| (pop, conn)))
            .collect()
    }

    /// Whether a connected peer holds a session of `tunnel_id`, as far as
    /// this edge knows (no `WhoHas`).
    pub(crate) fn holds_elsewhere(&self, tunnel_id: Uuid) -> bool {
        !self.candidates(tunnel_id).is_empty()
    }

    /// The connected peers but `tried`.
    fn connected_peers(&self, tried: &HashSet<String>) -> Vec<(String, Connection)> {
        self.peers
            .lock()
            .unwrap()
            .iter()
            .filter(|(pop, _)| !tried.contains(*pop))
            .filter_map(|(pop, peer)| {
                let conn = peer.conn.as_ref().filter(|c| !c.is_closed())?;
                Some((pop.clone(), conn.clone()))
            })
            .collect()
    }

    /// Fetches through a relay peer that holds a session of `tunnel_id`:
    /// the known holders best first, then (budget left) whoever answers
    /// `WhoHas` first. At most [`ATTEMPTS`] peers get the request.
    ///
    /// The next peer gets it freely only after a `RelayRefused` with
    /// `NoSession`, `Protocol` or `Busy` (the holder sends those before
    /// anything reached its agent), or when no stream to the peer opened
    /// (nothing went out). Any other outcome (`Internal`, no answer in
    /// time, a broken stream or connection, an unexpected frame) leaves
    /// open whether the agent already started the request, so only a safe
    /// method (GET, HEAD, OPTIONS, TRACE) goes to the next peer; any other
    /// gets a 502 instead of running twice. The peer learns how long this
    /// edge waits for the response head (`response_timeout`).
    pub(crate) async fn fetch(
        &self,
        request: OriginRequest,
        tunnel_id: Uuid,
        response_timeout: Duration,
    ) -> Result<Response<TunnelBody>, FetchError> {
        let head = origin::request_head(&request);
        let ask = RelayRequest {
            tunnel_id,
            request_id: request.request_id.clone(),
            // The holder waits for its agent's response head about as long (see `head_wait`).
            response_timeout_ms: u64::try_from(response_timeout.as_millis()).unwrap_or(u64::MAX),
        };
        let method = &request.parts.method;
        let not_retried = |pop: &str| {
            FetchError::new(
                Problem::Unreachable,
                format!(
                    "relay peer {pop} did not answer; not retried ({method} is not safe to repeat)"
                ),
            )
        };
        let mut tried = HashSet::new();
        let mut taken = None;
        // Some peer may have started the request (a safe method went on).
        let mut unclear = false;
        for (pop, conn) in self.candidates(tunnel_id) {
            if tried.len() == ATTEMPTS {
                break;
            }
            tried.insert(pop.clone());
            match self.attempt(&pop, &conn, &ask, &head).await {
                Attempt::Taken(stream) => {
                    taken = Some((pop, stream));
                    break;
                }
                Attempt::NotTaken => {}
                Attempt::Unclear if method.is_safe() => unclear = true,
                Attempt::Unclear => return Err(not_retried(&pop)),
            }
        }
        // Nobody answered yes a moment ago: no fan-out for every request
        // of a tunnel no one holds.
        let ask_around = taken.is_none() && tried.len() < ATTEMPTS && !self.nobody_holds(tunnel_id);
        let found = match ask_around {
            true => {
                let found = self.who_has(tunnel_id, &tried).await;
                if found.is_none() {
                    self.found_nobody(tunnel_id);
                }
                found
            }
            false => None,
        };
        if let Some((pop, conn, held)) = found {
            self.merge_holder(&pop, held);
            match self.attempt(&pop, &conn, &ask, &head).await {
                Attempt::Taken(stream) => taken = Some((pop, stream)),
                Attempt::NotTaken => {}
                Attempt::Unclear if method.is_safe() => unclear = true,
                Attempt::Unclear => return Err(not_retried(&pop)),
            }
        }
        let Some((pop, stream)) = taken else {
            let err = FetchError::new(
                Problem::NotConnected,
                "no agent session for this tunnel on this edge or its relay peers",
            );
            // Nothing reached an agent unless a peer left it open.
            return Err(if unclear { err } else { err.unsent() });
        };
        let counters = self.counters(&pop);
        let up = counters.clone();
        let body = request
            .body
            .map_frame(move |frame| {
                if let Some(data) = frame.data_ref() {
                    Counters::add(&up.bytes_to, data.len() as u64);
                }
                frame
            })
            .boxed_unsync();
        let what = format!("relay peer {pop}");
        let mut response = origin::exchange(stream, body, (), response_timeout, &what).await?;
        if let Ok(via) = HeaderValue::from_str(&pop) {
            response.extensions_mut().insert(RelayedVia(via));
        }
        Ok(response.map(|body| {
            body.map_frame(move |frame| {
                if let Some(data) = frame.data_ref() {
                    Counters::add(&counters.bytes_from, data.len() as u64);
                }
                frame
            })
            .boxed_unsync()
        }))
    }

    /// Offers the request to `pop`: `Relay` and the head, then its answer.
    /// The stream, once `pop` took it; anything else is counted (and backs
    /// the peer off unless it only lacked a session).
    async fn attempt(
        &self,
        pop: &str,
        conn: &Connection,
        ask: &RelayRequest,
        head: &RequestHead,
    ) -> Attempt {
        let counters = self.counters(pop);
        // Until the stream is open nothing went out: a failure (or the
        // timeout) before that leaves the request with no one.
        let opened = AtomicBool::new(false);
        let answer = timeout(ACCEPT_TIMEOUT, async {
            let (mut writer, mut reader) = conn
                .open()
                .await
                .map_err(|err| format!("cannot open a stream: {err}"))?;
            opened.store(true, Ordering::Relaxed);
            writer
                .feed(Frame::Relay(ask.clone()))
                .await
                .map_err(|err| err.to_string())?;
            writer
                .send(Frame::RequestHead(head.clone()))
                .await
                .map_err(|err| err.to_string())?;
            match reader.next().await {
                Some(Ok(frame)) => Ok((writer, reader, frame)),
                Some(Err(err)) => Err(err.to_string()),
                None => Err("stream ended without an answer".to_owned()),
            }
        })
        .await;
        let unclear = match opened.load(Ordering::Relaxed) {
            true => Attempt::Unclear,
            false => Attempt::NotTaken,
        };
        let id = &ask.request_id;
        let tunnel = ask.tunnel_id;
        let (problem, outcome) = match answer {
            Ok(Ok((writer, reader, Frame::RelayAccepted))) => {
                Counters::add(&counters.sent, 1);
                self.forgive(pop);
                debug!(peer = pop, %tunnel, id, "relay: request taken");
                return Attempt::Taken((writer, reader));
            }
            Ok(Ok((_, _, Frame::RelayRefused(refused)))) => {
                Counters::add(&counters.refused, 1);
                debug!(
                    peer = pop,
                    %tunnel,
                    id,
                    code = ?refused.code,
                    "relay: request refused: {}",
                    refused.message
                );
                match refused.code {
                    // No back-off: its next holder set corrects what this
                    // edge knows.
                    RelayRefuseCode::NoSession => return Attempt::NotTaken,
                    // Any other refusal backs it off (below) without counting as a
                    // failure. Protocol and Busy: nothing reached an agent.
                    RelayRefuseCode::Protocol | RelayRefuseCode::Busy => (None, Attempt::NotTaken),
                    RelayRefuseCode::Internal => (None, Attempt::Unclear),
                }
            }
            Ok(Ok((_, _, other))) => (
                Some(format!("answered with {}", other.name())),
                Attempt::Unclear,
            ),
            Ok(Err(err)) => (Some(err), unclear),
            Err(_) => (Some(format!("no answer in {ACCEPT_TIMEOUT:?}")), unclear),
        };
        if let Some(problem) = problem {
            Counters::add(&counters.failed, 1);
            debug!(peer = pop, %tunnel, id, "relay: request failed: {problem}");
        }
        self.back_off(pop);
        outcome
    }

    /// Asks the connected peers but `tried` whether they hold a session of
    /// `tunnel_id`; the first that does, within [`WHO_HAS_TIMEOUT`].
    async fn who_has(
        &self,
        tunnel_id: Uuid,
        tried: &HashSet<String>,
    ) -> Option<(String, Connection, Held)> {
        let mut asks: FuturesUnordered<_> = self
            .connected_peers(tried)
            .into_iter()
            .map(|(pop, conn)| async move {
                let held = ask_who_has(&conn, tunnel_id).await;
                (pop, conn, held)
            })
            .collect();
        let first = async {
            while let Some((pop, conn, held)) = asks.next().await {
                if let Some(held) = held {
                    return Some((pop, conn, held));
                }
            }
            None
        };
        timeout(WHO_HAS_TIMEOUT, first).await.ok().flatten()
    }
}

/// How offering a relayed request to one peer ended.
enum Attempt {
    /// It took it (`RelayAccepted`): the stream for the body and the
    /// response.
    Taken((FrameWriter, FrameReader)),
    /// It refused before anything reached its agent (`NoSession`,
    /// `Protocol`, `Busy`), or no stream to it opened: the next peer may
    /// have it.
    NotTaken,
    /// No clear answer: its agent may have started the request already.
    Unclear,
}

/// Asks one peer `WhoHas`: its entry for `tunnel_id`, if it has sessions.
async fn ask_who_has(conn: &Connection, tunnel_id: Uuid) -> Option<Held> {
    let (mut writer, mut reader) = conn.open().await.ok()?;
    writer
        .send(Frame::WhoHas(WhoHas { tunnel_id }))
        .await
        .ok()?;
    let _ = writer.close().await;
    match reader.next().await {
        Some(Ok(Frame::Holders(holders))) => holders
            .tunnels
            .into_iter()
            .find(|held| held.tunnel_id == tunnel_id && held.sessions > 0),
        _ => None,
    }
}

/// A holder set by tunnel.
fn table(holders: Holders) -> HashMap<Uuid, Held> {
    holders
        .tunnels
        .into_iter()
        .map(|held| (held.tunnel_id, held))
        .collect()
}

/// A peer that holds the tunnel, as [`ordered`] sees it.
#[derive(Debug, Clone)]
struct Candidate {
    pop: String,
    /// A relayed request failed on it a moment ago.
    backed_off: bool,
    /// The connection's round-trip time.
    rtt: Duration,
}

/// The order peers get a relayed request in: those not backed off first,
/// then the lowest round-trip time (then by PoP, for a stable order).
fn ordered(mut candidates: Vec<Candidate>) -> Vec<String> {
    candidates.sort_by(|a, b| (a.backed_off, a.rtt, &a.pop).cmp(&(b.backed_off, b.rtt, &b.pop)));
    candidates.into_iter().map(|c| c.pop).collect()
}

/// The PoP among `peers` whose relay address `source` is: same IP and
/// port; the scope id does not count (the interface may differ in how it
/// shows).
fn identify<'a>(
    peers: impl IntoIterator<Item = (&'a str, SocketAddr)>,
    source: SocketAddr,
) -> Option<String> {
    let ip = source.ip().to_canonical();
    peers
        .into_iter()
        .find(|(_, addr)| addr.ip().to_canonical() == ip && addr.port() == source.port())
        .map(|(pop, _)| pop.to_owned())
}

/// The PoP among `peers` whose relay IP `source` has, but not its port, and
/// that relay port: a peer with another `[relay] port` (it dials from its
/// own).
fn port_mismatch<'a>(
    peers: impl IntoIterator<Item = (&'a str, SocketAddr)>,
    source: SocketAddr,
) -> Option<(String, u16)> {
    let ip = source.ip().to_canonical();
    peers
        .into_iter()
        .find(|(_, addr)| addr.ip().to_canonical() == ip && addr.port() != source.port())
        .map(|(pop, addr)| (pop.to_owned(), addr.port()))
}

/// A mesh address from the edge list: an IPv6 address in fe80::/10, else
/// `None` (that edge is no relay peer).
fn link_local(address: &str) -> Option<Ipv6Addr> {
    let ip: Ipv6Addr = address.trim().parse().ok()?;
    ip.is_unicast_link_local().then_some(ip)
}

/// `[ip%ifindex]:port`: a link-local address is only usable with its
/// interface.
fn scoped(ip: Ipv6Addr, port: u16, ifindex: u32) -> SocketAddr {
    SocketAddr::V6(SocketAddrV6::new(ip, port, 0, ifindex))
}

/// Where Linux shows the index of `interface`.
fn ifindex_path(interface: &str) -> PathBuf {
    Path::new("/sys/class/net").join(interface).join("ifindex")
}

/// The interface index in `path` (see [`ifindex_path`]).
fn read_ifindex(path: &Path) -> Result<u32, String> {
    let text = std::fs::read_to_string(path).map_err(|err| format!("{}: {err}", path.display()))?;
    text.trim()
        .parse()
        .map_err(|_| format!("{}: not an interface index", path.display()))
}

/// How the relay finds addresses: the mesh, or the test seam.
enum Addressing<'a> {
    /// Mesh addresses on the interface with this index (`None` while it
    /// is missing: no peer is reachable).
    Mesh { ifindex: Option<u32>, port: u16 },
    /// Fixed peer addresses by PoP.
    Seam(&'a BTreeMap<String, SocketAddr>),
}

/// The relay peers in the edge list: every other edge with a mesh address
/// in fe80::/10 (in the test seam: with an address there), and the name in
/// its server certificate.
fn targets(own_pop: &str, edges: &[SyncEdge], addressing: &Addressing) -> BTreeMap<String, Target> {
    edges
        .iter()
        .filter(|edge| edge.pop != own_pop)
        .filter_map(|edge| {
            let addr = match addressing {
                Addressing::Mesh { ifindex, port } => {
                    let ip = link_local(&edge.mesh.as_ref()?.address)?;
                    scoped(ip, *port, (*ifindex)?)
                }
                Addressing::Seam(addrs) => *addrs.get(&edge.pop)?,
            };
            let target = Target {
                addr,
                server_name: edge.server_name.clone(),
            };
            Some((edge.pop.clone(), target))
        })
        .collect()
}

/// The relay's server side: the edge's server certificate, and client
/// certificates from the edge CA only. `identity` is the one the tunnel
/// listener presents (renewals reach both); without it (no server
/// certificate at start) the files in `state` are read now.
pub(crate) fn server_config(
    identity: Option<&Arc<tls::ServerIdentity>>,
    state: &State,
    snapshot: &Snapshot,
) -> Result<quinn::ServerConfig, String> {
    let cas = snapshot
        .cas()
        .ok_or("no CAs yet (`mycel ca init`, or the first sync)")?;
    let roots = pki::certs_from_pem(&cas.edge_ca_pem).map_err(|err| err.to_string())?;
    if let Some(identity) = identity {
        return tls::relay_server_with(identity.clone(), roots).map_err(|err| err.to_string());
    }
    if !state.has_server_identity() {
        return Err("no server certificate (`mycel ca init` or `mycel edge enroll`)".into());
    }
    let (chain, key) = state.server_identity().map_err(|err| err.to_string())?;
    tls::relay_server(chain, key, roots).map_err(|err| err.to_string())
}

/// Binds the relay's endpoint on `addr` (one for serving and dialing).
pub(crate) fn bind(addr: SocketAddr, server: quinn::ServerConfig) -> io::Result<quinn::Endpoint> {
    let socket = std::net::UdpSocket::bind(addr)?;
    http3::endpoint(socket, server)
}

/// This edge's client side for one dial, read anew each time: a remote
/// edge's node certificate (renewed while mycel runs); the API node's own
/// edge makes one from the edge CA in memory (it has no node certificate).
async fn client_config(ctx: &Ctx) -> Result<quinn::ClientConfig, String> {
    let snapshot = ctx.live.current();
    let cas = snapshot.cas().ok_or("no CAs")?;
    let roots = pki::certs_from_pem(&cas.edge_ca_pem).map_err(|err| err.to_string())?;
    let identity = match &ctx.control {
        Control::Remote(_) => ctx
            .state
            .node_identity()
            .map_err(|err| format!("node certificate: {err}"))?,
        Control::Store(store) => {
            let cas = store
                .cas()
                .await
                .map_err(|err| err.to_string())?
                .ok_or("no CAs in the store")?;
            let (key, csr) = pki::new_key("relay").map_err(|err| err.to_string())?;
            let cert = cas
                .edge
                .issue_local_relay_client(&csr)
                .map_err(|err| err.to_string())?;
            let chain = pki::certs_from_pem(&cert).map_err(|err| err.to_string())?;
            let key = pki::key_from_pem(&key).map_err(|err| err.to_string())?;
            (chain, key)
        }
    };
    tls::relay_client(roots, identity).map_err(|err| err.to_string())
}

/// Logs `problem` as a warning when it is new, else at debug level.
fn report(problem: Option<String>, last: &mut Option<String>) {
    match problem {
        Some(problem) if last.as_ref() != Some(&problem) => {
            warn!("relay: {problem}");
            *last = Some(problem);
        }
        Some(problem) => debug!("relay: {problem}"),
        None => *last = None,
    }
}

/// The address the relay should listen on: the test seam's, else the own
/// mesh address (fe80::/10, from the mesh state) on the interface.
fn own_addr(
    relay: &Relay,
    mesh: &watch::Receiver<Option<crate::mesh::Desired>>,
    ifindex: Option<&Result<u32, String>>,
) -> Result<SocketAddr, String> {
    if let Some(listen) = relay.config.listen {
        return Ok(listen);
    }
    let index = match ifindex {
        Some(Ok(index)) => *index,
        Some(Err(err)) => return Err(format!("interface {}: {err}", relay.config.interface)),
        None => return Err(format!("interface {}: unknown", relay.config.interface)),
    };
    let own = mesh
        .borrow()
        .as_ref()
        .map(|desired| desired.address.clone());
    match own.as_deref().and_then(link_local) {
        Some(ip) => Ok(scoped(ip, relay.config.port, index)),
        None => Err("this edge has no mesh address in fe80::/10 in the edge list yet".into()),
    }
}

/// The endpoint for `wanted`: the bound one if it is for that address,
/// else a new one bound with `server` (`true`: new). When that fails, the
/// old endpoint goes too: it is on an address the relay no longer wants,
/// and its connections would live on without anyone following them.
fn endpoint_at(
    relay: &Relay,
    wanted: SocketAddr,
    server: impl FnOnce() -> Result<quinn::ServerConfig, String>,
) -> Result<(quinn::Endpoint, bool), String> {
    if let Some(endpoint) = relay.endpoint_for(wanted) {
        return Ok((endpoint, false));
    }
    let bound = server().and_then(|server| {
        let endpoint =
            bind(wanted, server).map_err(|err| format!("cannot listen on {wanted}: {err}"))?;
        relay
            .install(endpoint.clone(), wanted)
            .map_err(|err| format!("cannot listen on {wanted}: {err}"))?;
        Ok(endpoint)
    });
    match bound {
        Ok(endpoint) => {
            info!(addr = %wanted, "relay: listening");
            Ok((endpoint, true))
        }
        Err(err) => {
            relay.unbind(b"relay cannot rebind");
            Err(err)
        }
    }
}

/// Runs the relay: keeps the endpoint bound to the own mesh address (or
/// the test seam's), one dial task per peer, the listener and the log of
/// the counters. Never fails: a problem is logged and tried again (every
/// [`REBIND_CHECK`], on a change of the mesh state or the edge list, and
/// sooner while binding fails). Aborting it stops every task it started.
pub(crate) async fn run(ctx: Arc<Ctx>, relay: Arc<Relay>) {
    let mut mesh = ctx.mesh.subscribe();
    let mut edges = ctx.edges.subscribe();
    let mut tasks = JoinSet::new();
    tasks.spawn(log_counts(relay.clone()));
    // The listener of the current endpoint, and a dial task per peer on it.
    let mut serving: Option<tokio::task::AbortHandle> = None;
    let mut dials: HashMap<String, (Target, tokio::task::AbortHandle)> = HashMap::new();
    let mut failures: u32 = 0;
    let mut last_problem = None;
    loop {
        while tasks.try_join_next().is_some() {}
        let ifindex = (!relay.seam()).then(|| read_ifindex(&ifindex_path(&relay.config.interface)));
        let endpoint = match own_addr(&relay, &mesh, ifindex.as_ref()) {
            Ok(wanted) => endpoint_at(&relay, wanted, || {
                server_config(
                    ctx.server_identity.as_ref(),
                    &ctx.state,
                    &ctx.live.current(),
                )
            }),
            Err(problem) => {
                relay.unbind(b"relay address gone");
                Err(problem)
            }
        };
        let fresh = matches!(endpoint, Ok((_, true))) || endpoint.is_err();
        if fresh || serving.is_none() {
            // A new endpoint (or none): the old one's tasks are done.
            if let Some(task) = serving.take() {
                task.abort();
            }
            for (_, (_, task)) in dials.drain() {
                task.abort();
            }
        }
        let endpoint = match endpoint {
            Ok((endpoint, _)) => {
                failures = 0;
                if serving.is_none() {
                    let serve = serve(endpoint.clone(), ctx.clone(), relay.clone());
                    serving = Some(tasks.spawn(serve));
                }
                report(None, &mut last_problem);
                Some(endpoint)
            }
            Err(problem) => {
                failures = failures.saturating_add(1);
                report(Some(problem), &mut last_problem);
                None
            }
        };

        let addressing = match &relay.config.listen {
            Some(_) => Addressing::Seam(&relay.config.peer_addrs),
            None => Addressing::Mesh {
                ifindex: ifindex.and_then(Result::ok),
                port: relay.config.port,
            },
        };
        let wanted_peers = targets(&ctx.pop, &edges.borrow_and_update(), &addressing);
        relay.set_peers(&wanted_peers);
        dials.retain(|pop, (target, task)| {
            let keep = wanted_peers.get(pop) == Some(target) && !task.is_finished();
            if !keep {
                task.abort();
            }
            keep
        });
        if let Some(endpoint) = &endpoint {
            for (pop, target) in &wanted_peers {
                if dials.contains_key(pop) {
                    continue;
                }
                let dial = dial(
                    ctx.clone(),
                    relay.clone(),
                    endpoint.clone(),
                    pop.clone(),
                    target.clone(),
                );
                dials.insert(pop.clone(), (target.clone(), tasks.spawn(dial)));
            }
        }

        let wait = match failures {
            0 => REBIND_CHECK,
            n => backoff(n),
        };
        tokio::select! {
            // A peer's new mesh address may change only the mesh state: the
            // edge list changes only for what agents see.
            _ = mesh.changed() => {}
            _ = edges.changed() => {}
            _ = tokio::time::sleep(wait) => {}
        }
    }
}

/// Keeps a connection to one peer: dials, says hello, follows its holder
/// set, and dials again when it ends ([`backoff`], starting over after a
/// connection that lived [`STABLE`]). A failing dial is a warning once, then
/// debug while it keeps failing, so a peer that stays unreachable does not
/// fill the log.
async fn dial(
    ctx: Arc<Ctx>,
    relay: Arc<Relay>,
    endpoint: quinn::Endpoint,
    pop: String,
    target: Target,
) {
    let mut failures: u32 = 0;
    let mut warned = false;
    loop {
        match connect(&ctx, &endpoint, &target).await {
            Ok((conn, writer, reader, holders)) => {
                warned = false;
                let started = Instant::now();
                if holders.pop != pop {
                    debug!(peer = %pop, said = %holders.pop, "relay: peer names another PoP");
                }
                info!(peer = %pop, addr = %target.addr, "relay: connected");
                let id = relay.connection_id();
                relay.connected(&pop, &target, id, conn.clone(), holders);
                let reason = follow(&relay, &pop, id, &conn, writer, reader).await;
                relay.disconnected(&pop, id);
                conn.close("relay connection ended");
                info!(peer = %pop, "relay: disconnected: {reason}");
                failures = if started.elapsed() >= STABLE {
                    0
                } else {
                    failures.saturating_add(1)
                };
            }
            Err(err) => {
                failures = failures.saturating_add(1);
                if warned {
                    debug!(peer = %pop, addr = %target.addr, "relay: cannot connect: {err}");
                } else {
                    warn!(peer = %pop, addr = %target.addr, "relay: cannot connect: {err}");
                    warned = true;
                }
            }
        }
        tokio::time::sleep(backoff(failures)).await;
    }
}

/// One dial: the connection, its control stream and the peer's first
/// holder set.
async fn connect(
    ctx: &Ctx,
    endpoint: &quinn::Endpoint,
    target: &Target,
) -> Result<(Connection, FrameWriter, FrameReader, Holders), String> {
    let client = client_config(ctx).await?;
    let connecting = endpoint
        .connect_with(client, target.addr, &target.server_name)
        .map_err(|err| err.to_string())?;
    let conn = match timeout(DIAL_TIMEOUT, connecting).await {
        Err(_) => return Err(format!("no handshake in {DIAL_TIMEOUT:?}")),
        Ok(Err(err)) => return Err(err.to_string()),
        Ok(Ok(conn)) => Connection::from(conn),
    };
    let hello = Frame::RelayHello(RelayHello {
        version: RELAY_VERSION,
        pop: ctx.pop.clone(),
        features: vec![RELAY_FEATURE.into()],
    });
    let first = timeout(FIRST_FRAME_TIMEOUT, async {
        let (mut writer, mut reader) = conn.open().await.map_err(|err| err.to_string())?;
        writer.send(hello).await.map_err(|err| err.to_string())?;
        match reader.next().await {
            Some(Ok(Frame::Holders(holders))) => Ok((writer, reader, holders)),
            Some(Ok(other)) => Err(format!("answered RelayHello with {}", other.name())),
            Some(Err(err)) => Err(err.to_string()),
            None => Err("control stream ended before the holder set".to_owned()),
        }
    })
    .await;
    match first {
        Ok(Ok((writer, reader, holders))) => Ok((conn, writer, reader, holders)),
        Ok(Err(err)) => {
            conn.close("bad hello");
            Err(err)
        }
        Err(_) => {
            conn.close("no holders");
            Err(format!("no holder set in {FIRST_FRAME_TIMEOUT:?}"))
        }
    }
}

/// Follows a peer's holder sets on connection `id` until the connection or
/// the control stream ends; the reason.
async fn follow(
    relay: &Relay,
    pop: &str,
    id: u64,
    conn: &Connection,
    writer: FrameWriter,
    mut reader: FrameReader,
) -> String {
    // Kept open while the stream lives: closing it would end the hello side.
    let _writer = writer;
    let holders = async {
        loop {
            match reader.next().await {
                Some(Ok(Frame::Holders(holders))) => relay.set_holders(pop, id, holders),
                Some(Ok(other)) => {
                    return format!("unexpected {} on the control stream", other.name());
                }
                Some(Err(err)) => return err.to_string(),
                None => return "control stream ended".to_owned(),
            }
        }
    };
    tokio::select! {
        reason = conn.closed() => reason,
        reason = holders => reason,
    }
}

/// Serves the peers' connections on `endpoint` until it closes.
async fn serve(endpoint: quinn::Endpoint, ctx: Arc<Ctx>, relay: Arc<Relay>) {
    while let Some(incoming) = endpoint.accept().await {
        let (ctx, relay) = (ctx.clone(), relay.clone());
        tokio::spawn(async move {
            let remote = incoming.remote_address();
            let conn = match incoming.await {
                Ok(conn) => Connection::from(conn),
                Err(err) => {
                    debug!(%remote, "relay: handshake failed: {err}");
                    return;
                }
            };
            if conn.alpn().as_deref() != Some(ALPN_RELAY) {
                conn.close("unknown protocol");
                return;
            }
            // Before the first look, so no change of the peers is missed.
            let mut peers_changed = relay.watch_peers();
            peers_changed.borrow_and_update();
            // Who dialed is where it came from (see the module docs), never
            // what it says.
            let Some(peer) = relay.identify(remote) else {
                match relay.port_mismatch(remote) {
                    Some((pop, port)) => relay.warn_port(&pop, remote, port),
                    None => debug!(%remote, "relay: connection from an unknown peer"),
                }
                conn.close("unknown peer");
                return;
            };
            debug!(peer, %remote, "relay: peer connected");
            loop {
                let next = tokio::select! {
                    next = conn.accept() => next,
                    changed = peers_changed.changed() => {
                        if changed.is_err() {
                            break;
                        }
                        // A peer that left the edge list (deleted) or moved
                        // is done at once, its control stream with it.
                        if relay.identify(remote).as_ref() != Some(&peer) {
                            debug!(peer, %remote, "relay: peer no longer in the edge list");
                            conn.close("unknown peer");
                            break;
                        }
                        continue;
                    }
                };
                let Some((writer, reader)) = next else { break };
                // The same check per stream, should a change and the stream
                // come together.
                if relay.identify(remote).as_ref() != Some(&peer) {
                    debug!(peer, %remote, "relay: peer no longer in the edge list");
                    conn.close("unknown peer");
                    break;
                }
                let stream = serve_stream(
                    ctx.clone(),
                    relay.clone(),
                    conn.clone(),
                    peer.clone(),
                    writer,
                    reader,
                );
                tokio::spawn(stream);
            }
            debug!(peer, "relay: peer disconnected: {}", conn.closed().await);
        });
    }
}

/// One stream from a peer, by its first frame: the control stream, a
/// relayed request or a `WhoHas`.
async fn serve_stream(
    ctx: Arc<Ctx>,
    relay: Arc<Relay>,
    conn: Connection,
    peer: String,
    mut writer: FrameWriter,
    mut reader: FrameReader,
) {
    let first = match timeout(FIRST_FRAME_TIMEOUT, reader.next()).await {
        Ok(Some(Ok(frame))) => frame,
        Ok(Some(Err(err))) => {
            debug!(peer, "relay: bad first frame: {err}");
            return;
        }
        Ok(None) | Err(_) => return,
    };
    match first {
        Frame::RelayHello(hello) => push_holders(&ctx, &conn, &peer, hello, writer).await,
        Frame::Relay(request) => {
            let here = Here {
                registry: &ctx.registry,
                pop: &ctx.pop,
                response_timeout: ctx.response_timeout,
            };
            hold(here, &relay, &peer, request, (writer, reader)).await;
        }
        Frame::WhoHas(who) => {
            let tunnels = ctx
                .registry
                .holders()
                .into_iter()
                .filter(|held| held.tunnel_id == who.tunnel_id)
                .collect();
            let holders = Holders {
                pop: ctx.pop.clone(),
                tunnels,
            };
            let _ = writer.send(Frame::Holders(holders)).await;
            let _ = writer.close().await;
        }
        other => {
            let message = format!("unexpected {} first on a relay stream", other.name());
            debug!(peer, "relay: {message}");
            refuse(&mut writer, RelayRefuseCode::Protocol, message).await;
        }
    }
}

/// Answers with a refusal and ends the stream.
async fn refuse(writer: &mut FrameWriter, code: RelayRefuseCode, message: String) {
    let _ = writer
        .send(Frame::RelayRefused(RelayRefused { code, message }))
        .await;
    let _ = writer.close().await;
}

/// The control stream of a peer's connection: this edge's holder set at
/// once and after every change of its sessions (coalesced over
/// [`COALESCE`]), until the stream or the connection ends.
async fn push_holders(
    ctx: &Ctx,
    conn: &Connection,
    peer: &str,
    hello: RelayHello,
    mut writer: FrameWriter,
) {
    if hello.pop != peer {
        debug!(peer, said = %hello.pop, "relay: peer names another PoP");
    }
    if hello.version != RELAY_VERSION {
        debug!(
            peer,
            version = hello.version,
            "relay: peer speaks another version"
        );
        conn.close(&format!(
            "relay version {} not spoken here (this edge: {RELAY_VERSION})",
            hello.version
        ));
        return;
    }
    let mut generation: watch::Receiver<u64> = ctx.registry.subscribe();
    loop {
        generation.borrow_and_update();
        let holders = Holders {
            pop: ctx.pop.clone(),
            tunnels: ctx.registry.holders(),
        };
        if writer.send(Frame::Holders(holders)).await.is_err() {
            return;
        }
        tokio::select! {
            changed = generation.changed() => if changed.is_err() { return },
            _ = conn.closed() => return,
        }
        tokio::time::sleep(COALESCE).await;
    }
}

/// What [`hold`] needs of this edge.
struct Here<'a> {
    registry: &'a Registry,
    pop: &'a str,
    /// The edge's own `response_timeout`.
    response_timeout: Duration,
}

/// How long the holder waits for its agent's response head: as long as
/// the relaying edge does (`asked_ms`, see [`RelayRequest`]) plus
/// [`RESPONSE_SLACK`]. 0 (not said) means the holder's own `response_timeout`;
/// more than [`MAX_RELAYED_RESPONSE_TIMEOUT`] is cut to it, so a peer
/// cannot keep a request in flight here for good.
fn head_wait(asked_ms: u64, own: Duration) -> Duration {
    let asked = match asked_ms {
        0 => own,
        ms => Duration::from_millis(ms).min(MAX_RELAYED_RESPONSE_TIMEOUT),
    };
    asked + RESPONSE_SLACK
}

/// A relayed request from `peer`: to an agent session of this edge, then
/// a frame pump both ways. The holder adds no headers and counts no
/// tunnel stats (the ingress did). It waits for the agent's response head
/// only a little longer than the ingress does (see [`head_wait`] and
/// [`pump`]).
async fn hold(
    here: Here<'_>,
    relay: &Relay,
    peer: &str,
    request: RelayRequest,
    (mut writer, mut reader): (FrameWriter, FrameReader),
) {
    let (tunnel, id) = (request.tunnel_id, request.request_id.as_str());
    let head = match timeout(FIRST_FRAME_TIMEOUT, reader.next()).await {
        Ok(Some(Ok(Frame::RequestHead(head)))) => head,
        Ok(Some(Ok(other))) => {
            let message = format!("expected RequestHead after Relay, got {}", other.name());
            refuse(&mut writer, RelayRefuseCode::Protocol, message).await;
            return;
        }
        _ => {
            let message = "no RequestHead after Relay".to_owned();
            refuse(&mut writer, RelayRefuseCode::Protocol, message).await;
            return;
        }
    };
    // Hop limit 1: only this edge's own sessions. A relayed request is
    // never relayed again. Healthy connectors first, as for a request
    // from a visitor here.
    let host = origin::host_of(&head.authority);
    let path = head.path.split('?').next().unwrap_or("/").to_owned();
    let mut want = Want::new(&host, &path);
    let Some(mut chosen) = here.registry.pick_for(tunnel, &want) else {
        debug!(peer, %tunnel, id, "relay: refused, no agent session here");
        let message = format!("no agent session of tunnel {tunnel} on {}", here.pop);
        refuse(&mut writer, RelayRefuseCode::NoSession, message).await;
        return;
    };
    // Up to the head, nothing reached the agent: `NoSession` (the stream
    // failed) or `Busy` (no stream in time, e.g. the agent connection is
    // at its stream limit) let the relaying edge try another holder. Once
    // the head may have (partly) gone out, only `Internal`: the agent may
    // run the request. A stream that failed at once goes to another
    // session here first (once; a slow one does not: the relaying edge
    // waits [`ACCEPT_TIMEOUT`] for the answer).
    let mut retried = false;
    let (session, guard, (mut agent_writer, agent_reader)) = loop {
        let (session, guard) = chosen;
        let (code, err) = match timeout(AGENT_OPEN_TIMEOUT, session.conn.open()).await {
            Ok(Ok(stream)) => break (session, guard, stream),
            Ok(Err(err)) => (RelayRefuseCode::NoSession, err.to_string()),
            Err(_) => (
                RelayRefuseCode::Busy,
                format!("no stream to the agent in {AGENT_OPEN_TIMEOUT:?}"),
            ),
        };
        if code == RelayRefuseCode::NoSession && !retried {
            want.not_session = Some((session.id, session.connector_id));
            drop(guard);
            if let Some(next) = here.registry.pick_for(tunnel, &want) {
                debug!(peer, %tunnel, id, session = %session.id, "relay: agent stream failed, trying another session: {err}");
                retried = true;
                chosen = next;
                continue;
            }
        }
        debug!(peer, %tunnel, id, session = %session.id, ?code, "relay: refused, agent stream failed: {err}");
        let message = format!("session {} on {}: {err}", session.id, here.pop);
        refuse(&mut writer, code, message).await;
        return;
    };
    if let Err(err) = agent_writer.send(Frame::RequestHead(head)).await {
        debug!(peer, %tunnel, id, session = %session.id, "relay: refused, head to the agent failed: {err}");
        let message = format!("session {} on {}: {err}", session.id, here.pop);
        refuse(&mut writer, RelayRefuseCode::Internal, message).await;
        return;
    }
    if writer.send(Frame::RelayAccepted).await.is_err() {
        cancel(&mut agent_writer, "the relaying edge went away").await;
        return;
    }
    let counters = relay.counters(peer);
    Counters::add(&counters.served, 1);
    debug!(peer, %tunnel, id, session = %session.id, "relay: request taken");
    let wait = head_wait(request.response_timeout_ms, here.response_timeout);
    pump(
        (writer, reader),
        (agent_writer, agent_reader),
        &counters,
        wait,
    )
    .await;
    // The request counts as in flight on the session until both ways are
    // done.
    drop(guard);
}

/// Ends a stream to the agent with `Cancelled`.
async fn cancel(writer: &mut FrameWriter, message: &str) {
    let _ = writer
        .send(Frame::Error(StreamError {
            code: ErrorCode::Cancelled,
            message: message.to_owned(),
        }))
        .await;
    let _ = writer.close().await;
}

/// How one way of a pumped request ended.
#[derive(Debug, PartialEq, Eq)]
enum Ended {
    /// `End` or `Error` went through.
    Done,
    /// The side it reads from broke off (or sent what does not belong).
    InputBroken(String),
    /// The side it writes to is gone.
    OutputBroken,
    /// No first frame within its time.
    Silent,
}

/// Forwards frames from `reader` to `writer` as they are, up to and with
/// `End` or `Error`, then closes `writer`. `allowed` are the frames of this
/// way; `Data` bytes are added to `bytes`. `first_within` bounds the wait
/// for the first frame.
async fn forward(
    reader: &mut FrameReader,
    writer: &mut FrameWriter,
    allowed: fn(&Frame) -> bool,
    bytes: &AtomicU64,
    first_within: Option<Duration>,
) -> Ended {
    let mut first = first_within;
    loop {
        let next = match first.take() {
            Some(wait) => match timeout(wait, reader.next()).await {
                Ok(next) => next,
                Err(_) => return Ended::Silent,
            },
            None => reader.next().await,
        };
        let frame = match next {
            Some(Ok(frame)) if allowed(&frame) => frame,
            Some(Ok(other)) => return Ended::InputBroken(format!("unexpected {}", other.name())),
            Some(Err(err)) => return Ended::InputBroken(err.to_string()),
            None => return Ended::InputBroken("stream ended before End".into()),
        };
        let last = matches!(frame, Frame::End | Frame::Error(_));
        if let Frame::Data(data) = &frame {
            Counters::add(bytes, data.len() as u64);
        }
        if writer.send(frame).await.is_err() {
            return Ended::OutputBroken;
        }
        if last {
            let _ = writer.close().await;
            return Ended::Done;
        }
    }
}

/// Frames from the relaying edge to the agent: the request body.
fn request_frame(frame: &Frame) -> bool {
    matches!(
        frame,
        Frame::Data(_) | Frame::Trailers(_) | Frame::End | Frame::Error(_)
    )
}

/// Frames from the agent to the relaying edge: the response.
fn response_frame(frame: &Frame) -> bool {
    matches!(
        frame,
        Frame::ResponseHead(_) | Frame::Data(_) | Frame::Trailers(_) | Frame::End | Frame::Error(_)
    )
}

/// Pumps a taken request both ways: the relaying edge's frames to the
/// agent and the agent's back, each way until `End` or `Error`. A side
/// that breaks off gets the other an `Error` (`Cancelled` to the agent,
/// `Internal` to the relaying edge), and the other way stops (its streams
/// are dropped). An agent without a response head within `head_within`
/// (the relaying edge gave up by then) gets `Cancelled` and the relaying
/// edge an `Error`; the request then no longer counts as in flight. Done
/// when both ways are.
async fn pump(
    (mut to_ingress, mut from_ingress): (FrameWriter, FrameReader),
    (mut to_agent, mut from_agent): (FrameWriter, FrameReader),
    counters: &Counters,
    head_within: Duration,
) {
    let silent = {
        let up = async {
            let ended = forward(
                &mut from_ingress,
                &mut to_agent,
                request_frame,
                &counters.bytes_from,
                None,
            )
            .await;
            match ended {
                Ended::InputBroken(reason) => {
                    cancel(&mut to_agent, &format!("relaying edge: {reason}")).await;
                    false
                }
                Ended::Done | Ended::OutputBroken | Ended::Silent => true,
            }
        };
        let down = async {
            let ended = forward(
                &mut from_agent,
                &mut to_ingress,
                response_frame,
                &counters.bytes_to,
                Some(head_within),
            )
            .await;
            let (code, message) = match &ended {
                Ended::Done | Ended::OutputBroken => return Ended::Done,
                Ended::InputBroken(reason) => (
                    ErrorCode::Internal,
                    format!("agent behind the relay: {reason}"),
                ),
                Ended::Silent => (
                    ErrorCode::OriginTimeout,
                    format!("agent behind the relay: no response head in {head_within:?}"),
                ),
            };
            let error = Frame::Error(StreamError { code, message });
            let _ = to_ingress.send(error).await;
            let _ = to_ingress.close().await;
            ended
        };
        let (mut up, mut down) = (std::pin::pin!(up), std::pin::pin!(down));
        tokio::select! {
            go_on = &mut up => go_on && down.await == Ended::Silent,
            ended = &mut down => match ended {
                Ended::Done => {
                    up.await;
                    false
                }
                ended => ended == Ended::Silent,
            },
        }
    };
    // No one waits for the agent's answer. An upload still going stopped
    // with the rest, and the agent gets `Cancelled` here. After a finished
    // upload (`End` went out, the stream is closed) the `Cancelled` cannot
    // go out: the agent learns it when this returns and its streams are
    // dropped (the receive side stops, its response writes fail).
    if silent {
        cancel(&mut to_agent, "the relaying edge gave up waiting").await;
    }
}

/// Logs the relay counters once a minute: per peer what changed in that
/// minute, nothing when nothing did.
async fn log_counts(relay: Arc<Relay>) {
    let mut last: HashMap<String, RelayCount> = HashMap::new();
    let mut tick = crate::ticker(LOG_INTERVAL);
    tick.tick().await;
    loop {
        tick.tick().await;
        for now in relay.counts() {
            let before = last.get(&now.peer).cloned().unwrap_or_default();
            let delta = RelayCount {
                peer: now.peer.clone(),
                sent: now.sent - before.sent,
                refused: now.refused - before.refused,
                failed: now.failed - before.failed,
                served: now.served - before.served,
                bytes_to: now.bytes_to - before.bytes_to,
                bytes_from: now.bytes_from - before.bytes_from,
            };
            if delta
                != (RelayCount {
                    peer: now.peer.clone(),
                    ..RelayCount::default()
                })
            {
                info!(
                    peer = %delta.peer,
                    sent = delta.sent,
                    refused = delta.refused,
                    failed = delta.failed,
                    served = delta.served,
                    bytes_to = delta.bytes_to,
                    bytes_from = delta.bytes_from,
                    "relay: last minute"
                );
            }
            last.insert(now.peer.clone(), now);
        }
    }
}

#[cfg(test)]
mod tests {
    use mycel_tunnel::{frame::FrameCodec, pki::Ca};
    use tokio::io::{AsyncRead, AsyncWrite, DuplexStream};
    use tokio_util::codec::{FramedRead, FramedWrite};

    use super::*;
    use crate::sync::SyncMesh;

    fn edge(pop: &str, mesh: Option<&str>) -> SyncEdge {
        SyncEdge {
            pop: pop.into(),
            address: format!("{pop}.edge.test:443"),
            server_name: format!("{pop}.edge.test"),
            mesh: mesh.map(|address| SyncMesh {
                address: address.into(),
                public_key: None,
                endpoint_v6: None,
                endpoint_v4: None,
            }),
        }
    }

    #[test]
    fn mesh_addresses() {
        assert_eq!(link_local("fe80::7"), Some("fe80::7".parse().unwrap()));
        assert_eq!(
            link_local(" fe80::1:2 "),
            Some("fe80::1:2".parse().unwrap())
        );
        assert_eq!(link_local("2001:db8::7"), None);
        assert_eq!(link_local("::1"), None);
        assert_eq!(
            link_local("fe80::7%3"),
            None,
            "the scope comes from the interface"
        );
        assert_eq!(link_local("10.0.0.1"), None);
        let addr = scoped("fe80::7".parse().unwrap(), 9536, 12);
        let SocketAddr::V6(v6) = addr else {
            panic!("not IPv6");
        };
        assert_eq!((v6.port(), v6.scope_id()), (9536, 12));
        assert_eq!(addr.to_string(), "[fe80::7%12]:9536");
    }

    #[test]
    fn interface_index() {
        assert_eq!(
            ifindex_path("mycel-mesh"),
            Path::new("/sys/class/net/mycel-mesh/ifindex")
        );
        let dir = std::env::temp_dir().join(format!("mycel-relay-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("ifindex");
        std::fs::write(&path, "17\n").unwrap();
        assert_eq!(read_ifindex(&path), Ok(17));
        std::fs::write(&path, "x\n").unwrap();
        assert!(read_ifindex(&path).is_err());
        assert!(read_ifindex(&dir.join("missing")).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn peers_from_the_edge_list() {
        let edges = [
            edge("pop-1", Some("fe80::1")),
            edge("pop-3", Some("fe80::2")),
            edge("pop-2", Some("2001:db8::3")),
            edge("pop-4", None),
            edge("pop-5", Some("not an address")),
        ];
        let mesh = Addressing::Mesh {
            ifindex: Some(5),
            port: 9536,
        };
        let peers = targets("pop-1", &edges, &mesh);
        assert_eq!(
            peers.keys().collect::<Vec<_>>(),
            ["pop-3"],
            "self and non-fe80 skipped"
        );
        assert_eq!(peers["pop-3"].addr.to_string(), "[fe80::2%5]:9536");
        assert_eq!(peers["pop-3"].server_name, "pop-3.edge.test");

        let no_interface = Addressing::Mesh {
            ifindex: None,
            port: 9536,
        };
        assert!(targets("pop-1", &edges, &no_interface).is_empty());

        let addrs = BTreeMap::from([
            ("pop-3".to_owned(), "127.0.0.1:7001".parse().unwrap()),
            ("pop-2".to_owned(), "127.0.0.1:7002".parse().unwrap()),
            ("gone".to_owned(), "127.0.0.1:7003".parse().unwrap()),
        ]);
        let peers = targets("pop-1", &edges, &Addressing::Seam(&addrs));
        assert_eq!(peers.keys().collect::<Vec<_>>(), ["pop-2", "pop-3"]);
        assert_eq!(peers["pop-2"].addr.to_string(), "127.0.0.1:7002");
    }

    #[test]
    fn peers_by_source_address() {
        let pop_3: SocketAddr = scoped("fe80::2".parse().unwrap(), 9536, 5);
        let pop_2: SocketAddr = "127.0.0.1:7002".parse().unwrap();
        let peers = [("pop-3", pop_3), ("pop-2", pop_2)];
        let from = |addr: &str| identify(peers, addr.parse().unwrap());
        assert_eq!(from("[fe80::2%5]:9536").as_deref(), Some("pop-3"));
        assert_eq!(
            from("[fe80::2%9]:9536").as_deref(),
            Some("pop-3"),
            "scope id aside"
        );
        assert_eq!(from("[fe80::2]:9536").as_deref(), Some("pop-3"));
        assert_eq!(from("[fe80::2%5]:9537"), None, "another port");
        assert_eq!(from("[fe80::3%5]:9536"), None);
        assert_eq!(from("127.0.0.1:7002").as_deref(), Some("pop-2"));
        assert_eq!(from("[::ffff:127.0.0.1]:7002").as_deref(), Some("pop-2"));
        assert_eq!(from("127.0.0.1:7003"), None);
    }

    #[test]
    fn peers_on_another_port() {
        let pop_3: SocketAddr = scoped("fe80::2".parse().unwrap(), 9536, 5);
        let pop_2: SocketAddr = "127.0.0.1:7002".parse().unwrap();
        let peers = [("pop-3", pop_3), ("pop-2", pop_2)];
        let from = |addr: &str| port_mismatch(peers, addr.parse().unwrap());
        assert_eq!(from("[fe80::2%5]:9537"), Some(("pop-3".to_owned(), 9536)));
        assert_eq!(from("[fe80::2]:9000"), Some(("pop-3".to_owned(), 9536)));
        assert_eq!(from("[fe80::2%5]:9536"), None, "the right port");
        assert_eq!(from("[fe80::3%5]:9537"), None, "no peer's address");
        assert_eq!(
            from("[::ffff:127.0.0.1]:7009"),
            Some(("pop-2".to_owned(), 7002))
        );
    }

    /// What a dial task reports for an older connection of a peer leaves
    /// the newer one alone.
    #[test]
    fn a_stale_connection_leaves_the_new_one() {
        let relay = Relay::new(RelayConfig {
            interface: "mycel-mesh".into(),
            port: 9536,
            listen: None,
            peer_addrs: BTreeMap::new(),
        });
        let target = Target {
            addr: "127.0.0.1:7001".parse().unwrap(),
            server_name: "pop-3.edge.test".into(),
        };
        relay.set_peers(&BTreeMap::from([("pop-3".to_owned(), target)]));
        let tunnel = Uuid::new_v4();
        let holds = |sessions| Holders {
            pop: "pop-3".into(),
            tunnels: vec![Held {
                tunnel_id: tunnel,
                connectors: 1,
                sessions,
            }],
        };
        let (old, new) = (relay.connection_id(), relay.connection_id());
        assert!(old != 0 && new != old);
        let held = |relay: &Relay| {
            let peers = relay.peers.lock().unwrap();
            let peer = &peers["pop-3"];
            (peer.conn_id, peer.holders.get(&tunnel).map(|h| h.sessions))
        };
        // No QUIC connection here: `conn` stays None, the ids are what
        // counts.
        relay
            .peers
            .lock()
            .unwrap()
            .get_mut("pop-3")
            .unwrap()
            .conn_id = new;
        relay.set_holders("pop-3", new, holds(2));
        relay.set_holders("pop-3", old, holds(9));
        assert_eq!(held(&relay), (new, Some(2)), "old holder set dropped");
        relay.disconnected("pop-3", old);
        assert_eq!(held(&relay), (new, Some(2)), "old disconnect dropped");
        relay.disconnected("pop-3", new);
        assert_eq!(held(&relay), (0, None));
    }

    #[test]
    fn peer_changes_wake_the_served_connections() {
        let relay = Relay::new(RelayConfig {
            interface: "mycel-mesh".into(),
            port: 9536,
            listen: None,
            peer_addrs: BTreeMap::new(),
        });
        let mut changes = relay.watch_peers();
        let target = |port| Target {
            addr: SocketAddr::from(([127, 0, 0, 1], port)),
            server_name: "pop-3.edge.test".into(),
        };
        let peers = |port| BTreeMap::from([("pop-3".to_owned(), target(port))]);
        relay.set_peers(&peers(7001));
        assert!(changes.has_changed().unwrap(), "a peer came");
        changes.borrow_and_update();
        relay.set_peers(&peers(7001));
        assert!(!changes.has_changed().unwrap(), "nothing changed");
        relay.set_peers(&peers(7002));
        assert!(changes.has_changed().unwrap(), "the peer moved");
        changes.borrow_and_update();
        relay.set_peers(&BTreeMap::new());
        assert!(changes.has_changed().unwrap(), "the peer went");
    }

    #[test]
    fn candidates_in_order() {
        let candidate = |pop: &str, backed_off, rtt_ms| Candidate {
            pop: pop.into(),
            backed_off,
            rtt: Duration::from_millis(rtt_ms),
        };
        let order = ordered(vec![
            candidate("slow", false, 30),
            candidate("failing", true, 1),
            candidate("fast", false, 5),
            candidate("failing-slow", true, 40),
            candidate("fast-too", false, 5),
        ]);
        assert_eq!(
            order,
            ["fast", "fast-too", "slow", "failing", "failing-slow"]
        );
        assert!(ordered(Vec::new()).is_empty());
    }

    #[test]
    fn counters_add_up() {
        let relay = Relay::new(RelayConfig {
            interface: "mycel-mesh".into(),
            port: 9536,
            listen: None,
            peer_addrs: BTreeMap::new(),
        });
        assert!(relay.counts().is_empty());
        Counters::add(&relay.counters("pop-3").sent, 2);
        Counters::add(&relay.counters("pop-2").served, 1);
        Counters::add(&relay.counters("pop-3").bytes_to, 10);
        let counts = relay.counts();
        assert_eq!(counts.len(), 2);
        assert_eq!(
            counts[0],
            RelayCount {
                peer: "pop-2".into(),
                served: 1,
                ..RelayCount::default()
            }
        );
        assert_eq!((counts[1].sent, counts[1].bytes_to), (2, 10));

        // What a minute adds: the totals since the last look.
        let before = counts[1].clone();
        Counters::add(&relay.counters("pop-3").sent, 3);
        Counters::add(&relay.counters("pop-3").failed, 1);
        let now = relay.counts()[1].clone();
        assert_eq!(
            now.since(Some(&before)),
            RelayMinute {
                peer: "pop-3".into(),
                sent: 3,
                failed: 1,
                ..RelayMinute::default()
            }
        );
        assert_eq!((now.since(None).sent, now.since(None).bytes_to), (5, 10));
        // No peers yet: no states.
        assert!(relay.peer_states().is_empty());
    }

    /// The pump tests' wait for a response head (none runs into it).
    const HEAD_WITHIN: Duration = Duration::from_secs(5);

    /// Both ends of an in-memory stream, as frames.
    fn pipe() -> ((FrameWriter, FrameReader), (FrameWriter, FrameReader)) {
        let (a, b) = tokio::io::duplex(1 << 20);
        let side = |stream: DuplexStream| {
            let (read, write) = tokio::io::split(stream);
            let read: Box<dyn AsyncRead + Send + Unpin> = Box::new(read);
            let write: Box<dyn AsyncWrite + Send + Unpin> = Box::new(write);
            (
                FramedWrite::new(write, FrameCodec),
                FramedRead::new(read, FrameCodec),
            )
        };
        (side(a), side(b))
    }

    async fn next(reader: &mut FrameReader) -> Option<Frame> {
        timeout(Duration::from_secs(5), reader.next())
            .await
            .expect("a frame in time")
            .map(Result::unwrap)
    }

    fn head(status: u16) -> Frame {
        Frame::ResponseHead(mycel_tunnel::frame::ResponseHead {
            status,
            headers: Vec::new(),
        })
    }

    #[tokio::test]
    async fn pump_both_ways() {
        let (ingress, (mut ingress_w, mut ingress_r)) = pipe();
        let (agent, (mut agent_w, mut agent_r)) = pipe();
        let counters = Counters::default();
        let pumping = pump(ingress, agent, &counters, HEAD_WITHIN);
        let test = async {
            ingress_w.send(Frame::Data("abc".into())).await.unwrap();
            ingress_w.send(Frame::End).await.unwrap();
            assert_eq!(next(&mut agent_r).await, Some(Frame::Data("abc".into())));
            assert_eq!(next(&mut agent_r).await, Some(Frame::End));
            assert_eq!(next(&mut agent_r).await, None, "closed after End");
            agent_w.send(head(200)).await.unwrap();
            agent_w.send(Frame::Data("xy".into())).await.unwrap();
            agent_w.send(Frame::End).await.unwrap();
            assert_eq!(next(&mut ingress_r).await, Some(head(200)));
            assert_eq!(next(&mut ingress_r).await, Some(Frame::Data("xy".into())));
            assert_eq!(next(&mut ingress_r).await, Some(Frame::End));
            assert_eq!(next(&mut ingress_r).await, None);
        };
        let ((), ()) = tokio::join!(
            async { timeout(Duration::from_secs(5), pumping).await.unwrap() },
            test
        );
        assert_eq!(counters.bytes_from.load(Ordering::Relaxed), 3);
        assert_eq!(counters.bytes_to.load(Ordering::Relaxed), 2);
    }

    /// An agent's early answer (before the whole body) and its `Error`
    /// pass as they are.
    #[tokio::test]
    async fn pump_passes_errors_through() {
        let (ingress, (mut ingress_w, mut ingress_r)) = pipe();
        let (agent, (mut agent_w, mut agent_r)) = pipe();
        let counters = Counters::default();
        let pumping = pump(ingress, agent, &counters, HEAD_WITHIN);
        let test = async {
            agent_w
                .send(Frame::Error(StreamError {
                    code: ErrorCode::OriginUnreachable,
                    message: "refused".into(),
                }))
                .await
                .unwrap();
            let Some(Frame::Error(err)) = next(&mut ingress_r).await else {
                panic!("no Error");
            };
            assert_eq!(err.code, ErrorCode::OriginUnreachable);
            ingress_w.send(Frame::End).await.unwrap();
            assert_eq!(next(&mut agent_r).await, Some(Frame::End));
        };
        let ((), ()) = tokio::join!(
            async { timeout(Duration::from_secs(5), pumping).await.unwrap() },
            test
        );
    }

    /// The relaying edge breaks off: the agent gets `Cancelled` and the
    /// pump ends without waiting for the agent's answer.
    #[tokio::test]
    async fn pump_ingress_breaks_off() {
        let (ingress, (mut ingress_w, _ingress_r)) = pipe();
        let (agent, (_agent_w, mut agent_r)) = pipe();
        let counters = Counters::default();
        let pumping = pump(ingress, agent, &counters, HEAD_WITHIN);
        let test = async {
            ingress_w.send(Frame::Data("a".into())).await.unwrap();
            ingress_w.close().await.unwrap();
            assert_eq!(next(&mut agent_r).await, Some(Frame::Data("a".into())));
            let Some(Frame::Error(err)) = next(&mut agent_r).await else {
                panic!("no Error");
            };
            assert_eq!(err.code, ErrorCode::Cancelled);
            assert_eq!(next(&mut agent_r).await, None);
        };
        let ((), ()) = tokio::join!(
            async { timeout(Duration::from_secs(5), pumping).await.unwrap() },
            test
        );
    }

    /// The agent breaks off: the relaying edge gets `Internal` and the
    /// pump ends without waiting for the rest of the body.
    #[tokio::test]
    async fn pump_agent_breaks_off() {
        let (ingress, (_ingress_w, mut ingress_r)) = pipe();
        let (agent, (mut agent_w, _agent_r)) = pipe();
        let counters = Counters::default();
        let pumping = pump(ingress, agent, &counters, HEAD_WITHIN);
        let test = async {
            agent_w.send(head(200)).await.unwrap();
            agent_w
                .send(Frame::RequestHead(RequestHead {
                    method: "GET".into(),
                    scheme: "http".into(),
                    authority: "x".into(),
                    path: "/".into(),
                    headers: Vec::new(),
                    client_ip: None,
                }))
                .await
                .unwrap();
            assert_eq!(next(&mut ingress_r).await, Some(head(200)));
            let Some(Frame::Error(err)) = next(&mut ingress_r).await else {
                panic!("no Error");
            };
            assert_eq!(err.code, ErrorCode::Internal);
            assert!(
                err.message.contains("unexpected RequestHead"),
                "{}",
                err.message
            );
        };
        let ((), ()) = tokio::join!(
            async { timeout(Duration::from_secs(5), pumping).await.unwrap() },
            test
        );
    }

    /// An agent without a response head in time: it gets `Cancelled`, the
    /// relaying edge an `Error`, and the pump ends (and with it the
    /// request's place in flight), with the upload still going or done.
    #[tokio::test]
    async fn pump_gives_up_on_a_silent_agent() {
        let wait = Duration::from_millis(200);
        let (ingress, (mut ingress_w, mut ingress_r)) = pipe();
        let (agent, (_agent_w, mut agent_r)) = pipe();
        let counters = Counters::default();
        let pumping = pump(ingress, agent, &counters, wait);
        let uploading = async {
            ingress_w.send(Frame::Data("a".into())).await.unwrap();
            assert_eq!(next(&mut agent_r).await, Some(Frame::Data("a".into())));
            let Some(Frame::Error(err)) = next(&mut ingress_r).await else {
                panic!("no Error to the relaying edge");
            };
            assert_eq!(err.code, ErrorCode::OriginTimeout);
            assert_eq!(next(&mut ingress_r).await, None);
            let Some(Frame::Error(err)) = next(&mut agent_r).await else {
                panic!("no Error to the agent");
            };
            assert_eq!(err.code, ErrorCode::Cancelled);
            assert_eq!(next(&mut agent_r).await, None);
        };
        let ((), ()) = tokio::join!(
            async { timeout(Duration::from_secs(5), pumping).await.unwrap() },
            uploading
        );

        let (ingress, (mut ingress_w, mut ingress_r)) = pipe();
        let (agent, (_agent_w, mut agent_r)) = pipe();
        let pumping = pump(ingress, agent, &counters, wait);
        let uploaded = async {
            ingress_w.send(Frame::End).await.unwrap();
            assert_eq!(next(&mut agent_r).await, Some(Frame::End));
            assert_eq!(next(&mut agent_r).await, None);
            let Some(Frame::Error(err)) = next(&mut ingress_r).await else {
                panic!("no Error to the relaying edge");
            };
            assert_eq!(err.code, ErrorCode::OriginTimeout);
        };
        let ((), ()) = tokio::join!(
            async { timeout(Duration::from_secs(5), pumping).await.unwrap() },
            uploaded
        );
    }

    /// The name in the fake holders' server certificates.
    const NAME: &str = "edge.test";

    /// What a fake holder does with a relayed request.
    #[derive(Debug, Clone, Copy)]
    enum Behaviour {
        /// `RelayRefused(NoSession)`.
        Refuse,
        /// `RelayRefused(Busy)`.
        Busy,
        /// No answer at all.
        Stall,
        /// `RelayAccepted`, then echoes the body with its PoP.
        Accept,
    }

    /// The edge CA and this edge's client side for the fake holders.
    struct TestPki {
        ca: Ca,
        client: quinn::Endpoint,
        client_config: quinn::ClientConfig,
    }

    fn test_pki() -> TestPki {
        let ca = Ca::generate("test edge CA").unwrap();
        let (key, csr) = pki::new_key("t").unwrap();
        let cert = ca.issue_local_relay_client(&csr).unwrap();
        let identity = (
            pki::certs_from_pem(&cert).unwrap(),
            pki::key_from_pem(&key).unwrap(),
        );
        let client_config = tls::relay_client(vec![ca.cert_der().clone()], identity).unwrap();
        let client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        TestPki {
            ca,
            client,
            client_config,
        }
    }

    /// A relay listener's config with a server certificate for [`NAME`].
    fn test_server(test: &TestPki) -> quinn::ServerConfig {
        let (cert, key) = test.ca.issue_server(&[NAME.into()]).unwrap();
        tls::relay_server(
            pki::certs_from_pem(&cert).unwrap(),
            pki::key_from_pem(&key).unwrap(),
            vec![test.ca.cert_der().clone()],
        )
        .unwrap()
    }

    /// A relay peer on loopback that holds no agent: it answers relayed
    /// requests as `behaviour` says, and `WhoHas` for `has`.
    struct FakeHolder {
        pop: String,
        addr: SocketAddr,
        /// This edge's connection to it.
        conn: Connection,
        /// Relayed requests it got.
        requests: Arc<AtomicU64>,
        /// `WhoHas` questions it got.
        asked: Arc<AtomicU64>,
        /// A body frame came before it accepted.
        early_body: Arc<AtomicBool>,
        _server: quinn::Endpoint,
    }

    async fn fake_holder(
        test: &TestPki,
        pop: &str,
        behaviour: Behaviour,
        has: Option<Uuid>,
    ) -> FakeHolder {
        let server = test_server(test);
        let server = quinn::Endpoint::server(server, "127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = server.local_addr().unwrap();
        let (requests, asked) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
        let early_body = Arc::new(AtomicBool::new(false));
        let serving = {
            let (server, pop) = (server.clone(), pop.to_owned());
            let (requests, asked) = (requests.clone(), asked.clone());
            let early_body = early_body.clone();
            async move {
                let conn = Connection::from(server.accept().await.unwrap().await.unwrap());
                while let Some((writer, reader)) = conn.accept().await {
                    let fake = FakeStream {
                        pop: pop.clone(),
                        behaviour,
                        has,
                        requests: requests.clone(),
                        asked: asked.clone(),
                        early_body: early_body.clone(),
                    };
                    tokio::spawn(fake.serve(writer, reader));
                }
            }
        };
        tokio::spawn(serving);
        let conn = test
            .client
            .connect_with(test.client_config.clone(), addr, NAME)
            .unwrap()
            .await
            .unwrap();
        FakeHolder {
            pop: pop.into(),
            addr,
            conn: Connection::from(conn),
            requests,
            asked,
            early_body,
            _server: server,
        }
    }

    /// One stream to a fake holder.
    struct FakeStream {
        pop: String,
        behaviour: Behaviour,
        has: Option<Uuid>,
        requests: Arc<AtomicU64>,
        asked: Arc<AtomicU64>,
        early_body: Arc<AtomicBool>,
    }

    impl FakeStream {
        async fn serve(self, mut writer: FrameWriter, mut reader: FrameReader) {
            match reader.next().await {
                Some(Ok(Frame::Relay(_))) => {}
                Some(Ok(Frame::WhoHas(who))) => {
                    Counters::add(&self.asked, 1);
                    let tunnels = (self.has == Some(who.tunnel_id))
                        .then_some(Held {
                            tunnel_id: who.tunnel_id,
                            connectors: 1,
                            sessions: 1,
                        })
                        .into_iter()
                        .collect();
                    let holders = Holders {
                        pop: self.pop,
                        tunnels,
                    };
                    let _ = writer.send(Frame::Holders(holders)).await;
                    let _ = writer.close().await;
                    return;
                }
                _ => return,
            }
            Counters::add(&self.requests, 1);
            let Some(Ok(Frame::RequestHead(_))) = reader.next().await else {
                return;
            };
            match self.behaviour {
                Behaviour::Refuse => {
                    let message = "no session here".to_owned();
                    refuse(&mut writer, RelayRefuseCode::NoSession, message).await;
                }
                Behaviour::Busy => {
                    let message = "every session is busy".to_owned();
                    refuse(&mut writer, RelayRefuseCode::Busy, message).await;
                }
                Behaviour::Stall => {
                    // Until the relaying edge gives up on the stream.
                    let _ = reader.next().await;
                }
                Behaviour::Accept => {
                    let wait = Duration::from_millis(200);
                    if timeout(wait, reader.next()).await.is_ok() {
                        self.early_body.store(true, Ordering::Relaxed);
                    }
                    writer.send(Frame::RelayAccepted).await.unwrap();
                    let mut body = Vec::new();
                    loop {
                        match reader.next().await {
                            Some(Ok(Frame::Data(data))) => body.extend_from_slice(&data),
                            Some(Ok(Frame::End)) => break,
                            _ => return,
                        }
                    }
                    let text = format!("{}: {}", self.pop, String::from_utf8_lossy(&body));
                    writer.send(head(200)).await.unwrap();
                    writer.send(Frame::Data(text.into())).await.unwrap();
                    writer.send(Frame::End).await.unwrap();
                    let _ = writer.close().await;
                }
            }
        }
    }

    /// A relay that knows `holders` as connected peers; those in `known`
    /// hold `tunnel` as far as it knows.
    fn relay_with(holders: &[&FakeHolder], tunnel: Uuid, known: &[&str]) -> Relay {
        let relay = Relay::new(RelayConfig {
            interface: "mycel-mesh".into(),
            port: 9536,
            listen: None,
            peer_addrs: BTreeMap::new(),
        });
        let targets = holders
            .iter()
            .map(|h| {
                let target = Target {
                    addr: h.addr,
                    server_name: NAME.into(),
                };
                (h.pop.clone(), target)
            })
            .collect();
        relay.set_peers(&targets);
        for holder in holders {
            let tunnels = known
                .contains(&holder.pop.as_str())
                .then_some(Held {
                    tunnel_id: tunnel,
                    connectors: 1,
                    sessions: 1,
                })
                .into_iter()
                .collect();
            let holders = Holders {
                pop: holder.pop.clone(),
                tunnels,
            };
            let id = relay.connection_id();
            let target = Target {
                addr: holder.addr,
                server_name: NAME.into(),
            };
            relay.connected(&holder.pop, &target, id, holder.conn.clone(), holders);
        }
        relay
    }

    fn visitor_request(method: &str, body: &'static str) -> OriginRequest {
        let (parts, ()) = http::Request::builder()
            .method(method)
            .uri("/x")
            .header(http::header::HOST, "site.test")
            .body(())
            .unwrap()
            .into_parts();
        OriginRequest {
            parts,
            body: mycel_tunnel::body::full_body(body),
            authority: "site.test".into(),
            client_ip: "192.0.2.1".parse().unwrap(),
            request_id: "r".into(),
            scheme: "https",
        }
    }

    /// The holder that answered and the body.
    async fn answered(result: Result<Response<TunnelBody>, FetchError>) -> (String, String) {
        let response = result.map_err(|err| err.detail).unwrap();
        assert_eq!(response.status(), http::StatusCode::OK);
        let via = response.extensions().get::<RelayedVia>().unwrap().0.clone();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (
            via.to_str().unwrap().to_owned(),
            String::from_utf8_lossy(&body).into_owned(),
        )
    }

    fn count(relay: &Relay, peer: &str) -> RelayCount {
        relay
            .counts()
            .into_iter()
            .find(|c| c.peer == peer)
            .unwrap_or_default()
    }

    const WAIT: Duration = Duration::from_secs(5);

    /// A `NoSession` refusal comes before anything reached an agent: even
    /// a POST goes to the next holder. The body leaves only after
    /// `RelayAccepted`.
    #[tokio::test]
    async fn a_refusal_moves_on_to_the_next_holder() {
        let test = test_pki();
        let tunnel = Uuid::new_v4();
        let a = fake_holder(&test, "a", Behaviour::Refuse, None).await;
        let b = fake_holder(&test, "b", Behaviour::Accept, None).await;
        let relay = relay_with(&[&a, &b], tunnel, &["a", "b"]);
        // `b` is backed off, so it is tried second.
        relay.back_off("b");
        let result = relay
            .fetch(visitor_request("POST", "payload"), tunnel, WAIT)
            .await;
        assert_eq!(answered(result).await, ("b".into(), "b: payload".into()));
        assert_eq!(a.requests.load(Ordering::Relaxed), 1);
        assert_eq!(b.requests.load(Ordering::Relaxed), 1);
        assert!(
            !b.early_body.load(Ordering::Relaxed),
            "body before RelayAccepted"
        );
        assert_eq!(
            (count(&relay, "a").refused, count(&relay, "a").failed),
            (1, 0)
        );
        let b_count = count(&relay, "b");
        assert_eq!(
            (b_count.sent, b_count.bytes_to, b_count.bytes_from),
            (1, 7, 10)
        );
        assert_eq!(
            a.asked.load(Ordering::Relaxed) + b.asked.load(Ordering::Relaxed),
            0
        );
    }

    /// The body waits for `RelayAccepted` and arrives whole.
    #[tokio::test]
    async fn the_body_waits_for_the_holder() {
        let test = test_pki();
        let tunnel = Uuid::new_v4();
        let a = fake_holder(&test, "a", Behaviour::Accept, None).await;
        let relay = relay_with(&[&a], tunnel, &["a"]);
        let body = "x".repeat(200_000).leak();
        let result = relay
            .fetch(visitor_request("PUT", body), tunnel, WAIT)
            .await;
        let (via, echoed) = answered(result).await;
        assert_eq!((via.as_str(), echoed.len()), ("a", 200_003));
        assert!(
            !a.early_body.load(Ordering::Relaxed),
            "body before RelayAccepted"
        );
        assert_eq!(count(&relay, "a").bytes_to, 200_000);
    }

    /// The only known holder refused: whoever answers `WhoHas` gets it.
    #[tokio::test]
    async fn who_has_after_the_known_holder_refused() {
        let test = test_pki();
        let tunnel = Uuid::new_v4();
        let a = fake_holder(&test, "a", Behaviour::Refuse, None).await;
        let b = fake_holder(&test, "b", Behaviour::Accept, Some(tunnel)).await;
        let relay = relay_with(&[&a, &b], tunnel, &["a"]);
        let result = relay.fetch(visitor_request("GET", ""), tunnel, WAIT).await;
        assert_eq!(answered(result).await, ("b".into(), "b: ".into()));
        assert_eq!(a.requests.load(Ordering::Relaxed), 1);
        assert_eq!(a.asked.load(Ordering::Relaxed), 0, "a was tried already");
        assert_eq!(b.asked.load(Ordering::Relaxed), 1);
        assert_eq!(b.requests.load(Ordering::Relaxed), 1);
    }

    /// A tunnel nobody holds: one `WhoHas` round, then none for
    /// [`NOBODY_TTL`]; after it, asked again.
    #[tokio::test]
    async fn nobody_holds_is_remembered_for_a_while() {
        let test = test_pki();
        let tunnel = Uuid::new_v4();
        let a = fake_holder(&test, "a", Behaviour::Accept, None).await;
        let relay = relay_with(&[&a], tunnel, &[]);
        for _ in 0..3 {
            let result = relay.fetch(visitor_request("GET", ""), tunnel, WAIT).await;
            assert!(result.is_err(), "nobody holds it");
        }
        assert_eq!(a.asked.load(Ordering::Relaxed), 1, "one fan-out");
        tokio::time::sleep(NOBODY_TTL + Duration::from_millis(50)).await;
        let result = relay.fetch(visitor_request("GET", ""), tunnel, WAIT).await;
        assert!(result.is_err());
        assert_eq!(a.asked.load(Ordering::Relaxed), 2, "asked again after it");
        assert_eq!(a.requests.load(Ordering::Relaxed), 0);
    }

    /// A pushed holder set counts at once, even while the tunnel is
    /// remembered as held by nobody.
    #[tokio::test]
    async fn a_pushed_holder_set_beats_nobody_holds() {
        let test = test_pki();
        let tunnel = Uuid::new_v4();
        let a = fake_holder(&test, "a", Behaviour::Accept, Some(tunnel)).await;
        let relay = relay_with(&[&a], tunnel, &[]);
        relay.found_nobody(tunnel);
        let result = relay.fetch(visitor_request("GET", ""), tunnel, WAIT).await;
        assert!(result.is_err(), "not asked, not known");
        assert_eq!(a.asked.load(Ordering::Relaxed), 0);
        let id = relay.peers.lock().unwrap()["a"].conn_id;
        let holders = Holders {
            pop: "a".into(),
            tunnels: vec![Held {
                tunnel_id: tunnel,
                connectors: 1,
                sessions: 1,
            }],
        };
        relay.set_holders("a", id, holders);
        let result = relay.fetch(visitor_request("GET", ""), tunnel, WAIT).await;
        assert_eq!(answered(result).await, ("a".into(), "a: ".into()));
        assert_eq!(a.asked.load(Ordering::Relaxed), 0);
        assert_eq!(a.requests.load(Ordering::Relaxed), 1);
    }

    /// Two peers get the request at most, `WhoHas` included.
    #[tokio::test]
    async fn two_attempts_at_most() {
        let test = test_pki();
        let tunnel = Uuid::new_v4();
        let mut holders = Vec::new();
        for pop in ["a", "b", "c"] {
            holders.push(fake_holder(&test, pop, Behaviour::Refuse, Some(tunnel)).await);
        }
        let refs: Vec<&FakeHolder> = holders.iter().collect();
        let relay = relay_with(&refs, tunnel, &["a", "b", "c"]);
        let err = relay
            .fetch(visitor_request("GET", ""), tunnel, WAIT)
            .await
            .unwrap_err();
        assert_eq!(err.problem, Problem::NotConnected);
        let asked = |f: fn(&FakeHolder) -> &AtomicU64| -> u64 {
            holders.iter().map(|h| f(h).load(Ordering::Relaxed)).sum()
        };
        assert_eq!(asked(|h| &h.requests), 2);
        assert_eq!(asked(|h| &h.asked), 0);
    }

    /// A holder in back-off comes after the others.
    #[tokio::test]
    async fn backed_off_holders_come_last() {
        let test = test_pki();
        let tunnel = Uuid::new_v4();
        let a = fake_holder(&test, "a", Behaviour::Accept, None).await;
        let b = fake_holder(&test, "b", Behaviour::Accept, None).await;
        let relay = relay_with(&[&a, &b], tunnel, &["a", "b"]);
        relay.back_off("a");
        let result = relay.fetch(visitor_request("GET", ""), tunnel, WAIT).await;
        assert_eq!(answered(result).await.0, "b");
        assert_eq!(a.requests.load(Ordering::Relaxed), 0);
        // The other way round.
        relay.forgive("a");
        relay.back_off("b");
        let result = relay.fetch(visitor_request("GET", ""), tunnel, WAIT).await;
        assert_eq!(answered(result).await.0, "a");
    }

    /// A holder that does not answer may have started the request: a POST
    /// stops there (502, no second holder sees it), a GET goes on.
    #[tokio::test]
    async fn a_stalled_holder_is_retried_for_safe_methods_only() {
        let test = test_pki();
        let tunnel = Uuid::new_v4();
        let a = fake_holder(&test, "a", Behaviour::Stall, None).await;
        let b = fake_holder(&test, "b", Behaviour::Accept, Some(tunnel)).await;
        let relay = relay_with(&[&a, &b], tunnel, &["a", "b"]);
        relay.back_off("b");
        let err = relay
            .fetch(visitor_request("POST", "once"), tunnel, WAIT)
            .await
            .unwrap_err();
        assert_eq!(err.problem, Problem::Unreachable);
        assert!(err.detail.contains("not retried"), "{}", err.detail);
        assert!(err.detail.contains("POST"), "{}", err.detail);
        assert_eq!(a.requests.load(Ordering::Relaxed), 1);
        assert_eq!(b.requests.load(Ordering::Relaxed), 0);
        assert_eq!(b.asked.load(Ordering::Relaxed), 0);
        assert_eq!(count(&relay, "a").failed, 1);

        let a = fake_holder(&test, "a", Behaviour::Stall, None).await;
        let b = fake_holder(&test, "b", Behaviour::Accept, None).await;
        let relay = relay_with(&[&a, &b], tunnel, &["a", "b"]);
        relay.back_off("b");
        let result = relay.fetch(visitor_request("GET", ""), tunnel, WAIT).await;
        assert_eq!(answered(result).await.0, "b");
        assert_eq!(a.requests.load(Ordering::Relaxed), 1);
        assert_eq!(b.requests.load(Ordering::Relaxed), 1);
        assert_eq!(count(&relay, "a").failed, 1);
    }

    fn pops(relay: &Relay, tunnel: Uuid) -> Vec<String> {
        relay
            .candidates(tunnel)
            .into_iter()
            .map(|(pop, _)| pop)
            .collect()
    }

    /// `Busy` comes before anything reached an agent: a POST goes to the
    /// next holder, and the busy one rests (comes last).
    #[tokio::test]
    async fn busy_moves_on_and_backs_off() {
        let test = test_pki();
        let tunnel = Uuid::new_v4();
        let a = fake_holder(&test, "a", Behaviour::Busy, None).await;
        let b = fake_holder(&test, "b", Behaviour::Accept, None).await;
        let relay = relay_with(&[&a, &b], tunnel, &["a", "b"]);
        relay.back_off("b");
        assert_eq!(pops(&relay, tunnel), ["a", "b"]);
        let result = relay
            .fetch(visitor_request("POST", "once"), tunnel, WAIT)
            .await;
        assert_eq!(answered(result).await, ("b".into(), "b: once".into()));
        assert_eq!(pops(&relay, tunnel), ["b", "a"], "a backed off, b forgiven");
        let a_count = count(&relay, "a");
        assert_eq!((a_count.refused, a_count.failed), (1, 0));
    }

    /// No stream to a peer opened: nothing went out, so even a POST may go
    /// elsewhere; the peer is backed off and the failure counted.
    #[tokio::test]
    async fn a_failed_open_is_not_taken() {
        let test = test_pki();
        let tunnel = Uuid::new_v4();
        let a = fake_holder(&test, "a", Behaviour::Accept, None).await;
        let b = fake_holder(&test, "b", Behaviour::Accept, None).await;
        let relay = relay_with(&[&a, &b], tunnel, &["a", "b"]);
        let request = visitor_request("POST", "once");
        let head = origin::request_head(&request);
        let ask = RelayRequest {
            tunnel_id: tunnel,
            request_id: "r".into(),
            response_timeout_ms: 5_000,
        };
        a.conn.close("gone");
        let outcome = relay.attempt("a", &a.conn, &ask, &head).await;
        assert!(matches!(outcome, Attempt::NotTaken));
        assert_eq!(count(&relay, "a").failed, 1);
        assert_eq!(a.requests.load(Ordering::Relaxed), 0);
        // The closed connection is no candidate any more; b takes the POST.
        assert_eq!(pops(&relay, tunnel), ["b"]);
        let result = relay.fetch(request, tunnel, WAIT).await;
        assert_eq!(answered(result).await.0, "b");
    }

    #[test]
    fn head_wait_follows_the_relaying_edge() {
        let own = Duration::from_secs(30);
        assert_eq!(head_wait(0, own), own + RESPONSE_SLACK, "not said: own");
        assert_eq!(
            head_wait(1_500, own),
            Duration::from_millis(1_500) + RESPONSE_SLACK
        );
        assert_eq!(
            head_wait(u64::MAX, own),
            MAX_RELAYED_RESPONSE_TIMEOUT + RESPONSE_SLACK
        );
    }

    /// An agent on loopback that reads requests and never answers.
    async fn silent_agent(test: &TestPki) -> (Connection, quinn::Endpoint) {
        let server =
            quinn::Endpoint::server(test_server(test), "127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = server.local_addr().unwrap();
        let accepting = server.clone();
        tokio::spawn(async move {
            let conn = Connection::from(accepting.accept().await.unwrap().await.unwrap());
            while let Some((writer, mut reader)) = conn.accept().await {
                let conn = conn.clone();
                tokio::spawn(async move {
                    // Never a frame back, and the stream stays open.
                    let _writer = writer;
                    while let Some(Ok(_)) = reader.next().await {}
                    conn.closed().await;
                });
            }
        });
        let conn = test
            .client
            .connect_with(test.client_config.clone(), addr, NAME)
            .unwrap()
            .await
            .unwrap();
        (Connection::from(conn), server)
    }

    /// The holder waits for its agent as long as the relaying edge said
    /// (plus the slack), or its own response timeout when it said
    /// nothing; then the relaying edge gets `OriginTimeout`.
    #[tokio::test]
    async fn the_holder_waits_as_long_as_the_relaying_edge() {
        let test = test_pki();
        let (conn, _agent) = silent_agent(&test).await;
        let tunnel = Uuid::new_v4();
        let registry = Registry::new("holder");
        let agent = crate::sync::AgentInfo::default();
        let session = crate::registry::Session::new(tunnel, Uuid::new_v4(), 0, agent, conn);
        registry.add(Arc::new(session));
        let relay = relay_with(&[], tunnel, &[]);
        let head = origin::request_head(&visitor_request("GET", ""));

        for (asked_ms, own, at_least, below) in [
            // The relaying edge's 200 ms, not the holder's minute.
            (200, Duration::from_secs(60), 200, 2_000),
            // Not said: the holder's own 400 ms.
            (0, Duration::from_millis(400), 400, 3_000),
        ] {
            let ((mut ingress_w, mut ingress_r), holder_side) = pipe();
            let here = Here {
                registry: &registry,
                pop: "holder",
                response_timeout: own,
            };
            let ask = RelayRequest {
                tunnel_id: tunnel,
                request_id: "r".into(),
                response_timeout_ms: asked_ms,
            };
            let started = Instant::now();
            let holding = hold(here, &relay, "ingress", ask, holder_side);
            let ingress = async {
                ingress_w
                    .send(Frame::RequestHead(head.clone()))
                    .await
                    .unwrap();
                assert_eq!(next(&mut ingress_r).await, Some(Frame::RelayAccepted));
                ingress_w.send(Frame::End).await.unwrap();
                let Some(Frame::Error(err)) = next(&mut ingress_r).await else {
                    panic!("no Error");
                };
                assert_eq!(err.code, ErrorCode::OriginTimeout);
            };
            let ((), ()) = tokio::join!(
                async { timeout(Duration::from_secs(5), holding).await.unwrap() },
                ingress
            );
            let took = started.elapsed();
            assert!(
                took >= Duration::from_millis(at_least) && took < Duration::from_millis(below),
                "asked {asked_ms} ms, own {own:?}: took {took:?}"
            );
        }
        assert_eq!(count(&relay, "ingress").served, 2);
    }

    /// A failed bind for a new address takes the old endpoint down too.
    #[tokio::test]
    async fn a_failed_rebind_unbinds() {
        let test = test_pki();
        let relay = relay_with(&[], Uuid::new_v4(), &[]);
        let first: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let (_, new) = endpoint_at(&relay, first, || Ok(test_server(&test))).unwrap();
        assert!(new);
        assert!(relay.local_addr().is_some());
        let (_, new) = endpoint_at(&relay, first, || unreachable!("bound already")).unwrap();
        assert!(!new);

        let taken = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let busy = taken.local_addr().unwrap();
        assert!(endpoint_at(&relay, busy, || Ok(test_server(&test))).is_err());
        assert_eq!(relay.local_addr(), None);

        endpoint_at(&relay, first, || Ok(test_server(&test))).unwrap();
        assert!(relay.local_addr().is_some());
        let no_server = endpoint_at(&relay, busy, || Err("no CAs".into()));
        assert!(no_server.is_err());
        assert_eq!(relay.local_addr(), None);
    }

    /// A WebSocket handshake for a tunnel only relay peers hold is refused
    /// on this edge: no peer gets it (upgrades are not relayed).
    #[tokio::test]
    async fn upgrades_are_not_relayed() {
        let test = test_pki();
        let tunnel = Uuid::new_v4();
        let a = fake_holder(&test, "a", Behaviour::Accept, Some(tunnel)).await;
        let relay = relay_with(&[&a], tunnel, &["a"]);
        let registry = Registry::new("here");
        let request = visitor_request("GET", "");
        let err =
            origin::upgrade_tunnel(request, "websocket", tunnel, &registry, Some(&relay), WAIT)
                .await
                .unwrap_err();
        assert_eq!(err.problem, Problem::WebSocketsNotRelayed);
        assert_eq!(err.problem.status(), http::StatusCode::BAD_GATEWAY);
        // Nobody holds it: not connected, and still nobody is asked.
        let other = Uuid::new_v4();
        let request = visitor_request("GET", "");
        let err =
            origin::upgrade_tunnel(request, "websocket", other, &registry, Some(&relay), WAIT)
                .await
                .unwrap_err();
        assert_eq!(err.problem, Problem::NotConnected);
        assert_eq!(a.requests.load(Ordering::Relaxed), 0);
        assert_eq!(a.asked.load(Ordering::Relaxed), 0);
        let a_count = count(&relay, "a");
        assert_eq!((a_count.sent, a_count.refused, a_count.failed), (0, 0, 0));
    }

    /// The holder takes request heads only: an `UpgradeHead` after `Relay`
    /// is refused before anything reaches an agent.
    #[tokio::test]
    async fn the_holder_refuses_an_upgrade_head() {
        let test = test_pki();
        let (conn, _agent) = silent_agent(&test).await;
        let tunnel = Uuid::new_v4();
        let registry = Registry::new("holder");
        let agent = crate::sync::AgentInfo::default();
        let session = crate::registry::Session::new(tunnel, Uuid::new_v4(), 0, agent, conn);
        registry.add(Arc::new(session));
        let relay = relay_with(&[], tunnel, &[]);
        let ((mut ingress_w, mut ingress_r), holder_side) = pipe();
        let here = Here {
            registry: &registry,
            pop: "holder",
            response_timeout: WAIT,
        };
        let ask = RelayRequest {
            tunnel_id: tunnel,
            request_id: "r".into(),
            response_timeout_ms: 1_000,
        };
        let upgrade = mycel_tunnel::frame::UpgradeHead {
            request: origin::request_head(&visitor_request("GET", "")),
            upgrade: "websocket".into(),
        };
        let holding = hold(here, &relay, "ingress", ask, holder_side);
        let ingress = async {
            ingress_w.send(Frame::UpgradeHead(upgrade)).await.unwrap();
            let Some(Frame::RelayRefused(refused)) = next(&mut ingress_r).await else {
                panic!("no RelayRefused");
            };
            assert_eq!(refused.code, RelayRefuseCode::Protocol);
            assert!(
                refused.message.contains("UpgradeHead"),
                "{}",
                refused.message
            );
        };
        tokio::join!(holding, ingress);
        assert_eq!(count(&relay, "ingress").served, 0);
    }

    /// A stream to the agent that fails at once goes to another session on
    /// the holder before it refuses (nothing reached an agent).
    #[tokio::test]
    async fn the_holder_tries_another_session() {
        let test = test_pki();
        let (dead, _dead_agent) = silent_agent(&test).await;
        let (alive, _alive_agent) = silent_agent(&test).await;
        let tunnel = Uuid::new_v4();
        let registry = Registry::new("holder");
        for conn in [dead.clone(), alive] {
            let agent = crate::sync::AgentInfo::default();
            let session = crate::registry::Session::new(tunnel, Uuid::new_v4(), 0, agent, conn);
            registry.add(Arc::new(session));
        }
        dead.close("gone");
        let relay = relay_with(&[], tunnel, &[]);
        let ((mut ingress_w, mut ingress_r), holder_side) = pipe();
        let here = Here {
            registry: &registry,
            pop: "holder",
            response_timeout: WAIT,
        };
        let ask = RelayRequest {
            tunnel_id: tunnel,
            request_id: "r".into(),
            response_timeout_ms: 200,
        };
        let head = origin::request_head(&visitor_request("POST", "x"));
        let holding = hold(here, &relay, "ingress", ask, holder_side);
        let ingress = async {
            ingress_w.send(Frame::RequestHead(head)).await.unwrap();
            assert_eq!(next(&mut ingress_r).await, Some(Frame::RelayAccepted));
            ingress_w.send(Frame::End).await.unwrap();
            // The silent agent: the holder gives up for the relaying edge.
            assert!(matches!(next(&mut ingress_r).await, Some(Frame::Error(_))));
        };
        tokio::join!(
            async { timeout(Duration::from_secs(5), holding).await.unwrap() },
            ingress
        );
        assert_eq!(count(&relay, "ingress").served, 1);
    }

    /// Nobody took the request: unsent (a POST may go on to a fallback
    /// origin) unless a peer may have started it.
    #[tokio::test]
    async fn nobody_took_it_is_unsent_unless_unclear() {
        let test = test_pki();
        let tunnel = Uuid::new_v4();
        let a = fake_holder(&test, "a", Behaviour::Refuse, None).await;
        let relay = relay_with(&[&a], tunnel, &["a"]);
        let err = relay
            .fetch(visitor_request("POST", "x"), tunnel, WAIT)
            .await
            .unwrap_err();
        assert_eq!(err.problem, Problem::NotConnected);
        assert!(err.unsent, "{}", err.detail);
        // Nobody known at all.
        let relay = relay_with(&[], tunnel, &[]);
        let err = relay
            .fetch(visitor_request("POST", "x"), tunnel, WAIT)
            .await
            .unwrap_err();
        assert!(err.unsent, "{}", err.detail);

        let a = fake_holder(&test, "a", Behaviour::Stall, None).await;
        let relay = relay_with(&[&a], tunnel, &["a"]);
        let err = relay
            .fetch(visitor_request("GET", ""), tunnel, WAIT)
            .await
            .unwrap_err();
        assert_eq!(err.problem, Problem::NotConnected);
        assert!(!err.unsent, "a stalled peer may have started it");
    }
}
