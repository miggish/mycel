//! The agent: keeps its connections to the edges up and serves the request
//! streams on them.
//!
//! With `[[edge]]` entries in hypha.toml it connects to exactly those,
//! `connections` each. Without, it finds the edges itself: it dials the
//! endpoint (`endpoint` in hypha.toml, else the one from the tunnel token),
//! learns the edge list from the edge it reaches, keeps it in `edges.json`,
//! and holds `connections` connections to every listed edge: an edge serves a
//! tunnel's sites itself only through the agents connected to it, and needs a
//! relay to reach an agent connected to another edge. The endpoint comes back
//! into use while no listed edge can be reached.
//!
//! One more task keeps the client certificate renewed (`crate::renewal`):
//! it renews over one session, then has every other session replaced by a
//! connection with the new certificate, one at a time.

use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use futures_util::{SinkExt, StreamExt, future::BoxFuture};
use mycel_tunnel::{
    ALPN_TUNNEL, PROTOCOL_VERSION,
    conn::{Connection, FrameReader, FrameWriter},
    frame::{AgentInfo, EdgeInfo, Frame, Hello, RejectCode, Renew, Welcome},
    pki,
    tls::{self, ClientIdentity, EdgeTrust, TlsError},
    token::split_endpoint,
};
use tokio::{
    sync::{Notify, mpsc, oneshot, watch},
    task::JoinSet,
};
use tracing::{info, warn};
use uuid::Uuid;

use crate::{
    config::Config,
    credentials::{self, Credentials, CredentialsError},
    dial,
    discovery::KnownEdges,
    health,
    ingress::{Ingress, IngressError},
    proxy::{self, OriginClient},
    renewal::{self, Answer, ControlRequest, LiveSession},
};

const MIN_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(60);
/// A connection that stayed up this long resets the backoff.
const STABLE: Duration = Duration::from_secs(60);
/// How long the QUIC handshake to an edge's last address may take; the
/// addresses before it get [`dial::ATTEMPT_TIMEOUT`] each.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
/// How often the connections are looked at, besides on every change.
const TICK: Duration = Duration::from_secs(5);

#[derive(Debug, thiserror::Error)]
pub enum AgentError {
    #[error(transparent)]
    Credentials(#[from] CredentialsError),
    #[error(transparent)]
    Ingress(#[from] IngressError),
    #[error(transparent)]
    Tls(#[from] TlsError),
    #[error(
        "no [[edge]] and no endpoint: enroll with a tunnel token (`hypha enroll <token>`) or set \
         endpoint in hypha.toml"
    )]
    NoEndpoint,
}

/// Why one connection attempt ended.
#[derive(Debug, thiserror::Error)]
enum ConnectError {
    #[error(transparent)]
    Resolve(#[from] CredentialsError),
    #[error("{0}")]
    Connect(String),
    #[error("edge refused ({code:?}): {reason}")]
    Rejected { code: RejectCode, reason: String },
    #[error("edge did not welcome: {0}")]
    Protocol(String),
}

/// Where a connection goes.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct Target {
    /// `host:port`.
    address: String,
    /// The name the edge's certificate must have; `None` for the endpoint,
    /// which may lead to any edge of the deployment.
    server_name: Option<String>,
}

/// Connections of one target, as their tasks report them.
#[derive(Debug, Default)]
struct Health {
    connected: usize,
    /// Failed attempts since the last connection came up.
    failures: u32,
}

enum Event {
    /// A connection came up or went down.
    Changed,
    /// An edge sent the edge list.
    Edges(Vec<EdgeInfo>),
}

pub(crate) struct Shared {
    pub(crate) tunnel_id: Uuid,
    connector_id: Uuid,
    /// What it tells edges about itself.
    agent: AgentInfo,
    /// The client certificate and key every new connection presents.
    pub(crate) identity: Arc<ClientIdentity>,
    /// Checks the edge's name.
    client: quinn::ClientConfig,
    /// Takes any name under the edge CA (the endpoint).
    any_name: quinn::ClientConfig,
    ingress: Arc<Ingress>,
    origin: OriginClient,
    health: Mutex<HashMap<Target, Health>>,
    /// The local services' health checks, for the edges.
    services: health::Reports,
    events: mpsc::UnboundedSender<Event>,
    /// The sessions past `Welcome`, for the certificate renewal.
    pub(crate) sessions: Mutex<HashMap<u64, LiveSession>>,
    next_session: AtomicU64,
    /// A session came up.
    pub(crate) session_up: Notify,
}

impl Shared {
    fn report(&self, target: &Target, update: impl FnOnce(&mut Health)) {
        update(
            self.health
                .lock()
                .unwrap()
                .entry(target.clone())
                .or_default(),
        );
        let _ = self.events.send(Event::Changed);
    }
}

/// A running agent.
pub struct Agent {
    pub tunnel_id: Uuid,
    pub connector_id: Uuid,
    tasks: JoinSet<()>,
}

impl Agent {
    /// Loads the credentials and starts the connections on the current
    /// runtime.
    pub fn start(config: &Config) -> Result<Self, AgentError> {
        let credentials = Credentials::load(&config.credentials_dir)?;
        let ingress = Arc::new(Ingress::new(&config.ingress)?);
        let identity = Arc::new(ClientIdentity::new(
            credentials.chain.clone(),
            credentials.key.clone_key(),
        )?);
        let client = |check_name| {
            tls::quic_client_renewable(
                EdgeTrust::Roots(credentials.edge_ca.clone()),
                check_name,
                identity.clone(),
                &[ALPN_TUNNEL],
            )
        };
        let (events, receiver) = mpsc::unbounded_channel();
        let mut tasks = JoinSet::new();
        let origin = proxy::origin_client();
        let services = health::start(&config.ingress, &ingress, &origin, &mut tasks);
        let shared = Arc::new(Shared {
            tunnel_id: credentials.tunnel_id,
            connector_id: Uuid::new_v4(),
            agent: agent_info(),
            client: client(true)?,
            any_name: client(false)?,
            identity,
            ingress,
            origin,
            health: Mutex::default(),
            services,
            events,
            sessions: Mutex::default(),
            next_session: AtomicU64::new(0),
            session_up: Notify::new(),
        });
        tasks.spawn(renewal::run(
            shared.clone(),
            credentials.key.clone_key(),
            config.credentials_dir.join(credentials::CERT_FILE),
        ));
        if config.discovers_edges() {
            let endpoint = config.endpoint.clone().or(credentials.endpoint);
            let known = KnownEdges::load(&config.credentials_dir);
            if endpoint.is_none() && known.edges.is_empty() {
                return Err(AgentError::NoEndpoint);
            }
            let supervisor = Supervisor {
                shared: shared.clone(),
                connections: config.connections,
                endpoint,
                dir: config.credentials_dir.clone(),
                known,
                running: HashMap::new(),
                tasks: JoinSet::new(),
                save_failed: false,
            };
            tasks.spawn(supervisor.run(receiver));
        } else {
            // Exactly the configured edges; lists the edges send are not
            // used.
            drop(receiver);
            for edge in &config.edges {
                let target = Target {
                    address: edge.address.clone(),
                    server_name: Some(edge.server_name.clone()),
                };
                for index in 0..config.connections {
                    tasks.spawn(maintain(target.clone(), index, shared.clone(), None));
                }
            }
        }
        Ok(Self {
            tunnel_id: shared.tunnel_id,
            connector_id: shared.connector_id,
            tasks,
        })
    }

    /// Drops all connections. Requests in flight are cut off.
    pub async fn shutdown(mut self) {
        self.tasks.shutdown().await;
    }
}

/// Edge discovery: starts and stops the connections as the edge list and
/// their health change.
struct Supervisor {
    shared: Arc<Shared>,
    connections: u8,
    endpoint: Option<String>,
    dir: PathBuf,
    known: KnownEdges,
    /// Targets with connections, and how to stop them.
    running: HashMap<Target, watch::Sender<bool>>,
    tasks: JoinSet<()>,
    /// Warned already that `edges.json` cannot be written.
    save_failed: bool,
}

impl Supervisor {
    async fn run(mut self, mut events: mpsc::UnboundedReceiver<Event>) {
        if !self.known.edges.is_empty() {
            info!(edges = %describe(&self.known.edges), "starting with the saved edge list");
        }
        let mut tick = tokio::time::interval(TICK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            self.reconcile();
            tokio::select! {
                event = events.recv() => match event {
                    Some(Event::Edges(edges)) => self.learn(&edges),
                    Some(Event::Changed) => {}
                    None => return,
                },
                _ = tick.tick() => {}
                Some(_) = self.tasks.join_next() => {}
            }
        }
    }

    fn learn(&mut self, edges: &[EdgeInfo]) {
        if edges == self.known.edges {
            return;
        }
        info!(edges = %describe(edges), "edge list changed");
        self.known = KnownEdges {
            updated_at: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs()),
            edges: edges.to_vec(),
        };
        match self.known.save(&self.dir) {
            Ok(()) => self.save_failed = false,
            Err(err) if !self.save_failed => {
                warn!("cannot save the edge list, keeping it in memory: {err}");
                self.save_failed = true;
            }
            Err(_) => {}
        }
    }

    /// The targets to hold connections to: every listed edge, and the
    /// endpoint while the list is empty or none of it can be reached (kept
    /// until a listed edge is up, so there is no gap).
    fn wanted(&self) -> Vec<Target> {
        let mut seen = HashSet::new();
        let mut wanted: Vec<Target> = self
            .known
            .edges
            .iter()
            .filter(|edge| seen.insert(edge.address.clone()))
            .map(|edge| Target {
                address: edge.address.clone(),
                server_name: Some(edge.server_name.clone()),
            })
            .collect();
        if let Some(address) = &self.endpoint {
            let endpoint = Target {
                address: address.clone(),
                server_name: None,
            };
            let health = self.shared.health.lock().unwrap();
            let up = |t: &Target| health.get(t).is_some_and(|h| h.connected > 0);
            let failing = |t: &Target| health.get(t).is_some_and(|h| h.failures > 0);
            let any_up = wanted.iter().any(up);
            let all_failing = wanted.iter().all(|t| !up(t) && failing(t));
            let needed = wanted.is_empty()
                || all_failing
                || (self.running.contains_key(&endpoint) && !any_up);
            drop(health);
            if needed {
                wanted.push(endpoint);
            }
        }
        wanted
    }

    fn reconcile(&mut self) {
        let wanted = self.wanted();
        let gone: Vec<Target> = self
            .running
            .keys()
            .filter(|target| !wanted.contains(target))
            .cloned()
            .collect();
        for target in gone {
            match target.server_name {
                None => {
                    info!(endpoint = %target.address, "listed edges are up, leaving the endpoint")
                }
                Some(_) => info!(edge = %target.address, "edge left the list"),
            }
            if let Some(stop) = self.running.remove(&target) {
                let _ = stop.send(true);
            }
            self.shared.health.lock().unwrap().remove(&target);
        }
        for target in wanted {
            if self.running.contains_key(&target) {
                continue;
            }
            let (stop, stopped) = watch::channel(false);
            for index in 0..self.connections {
                self.tasks.spawn(maintain(
                    target.clone(),
                    index,
                    self.shared.clone(),
                    Some(stopped.clone()),
                ));
            }
            self.running.insert(target, stop);
        }
    }
}

/// This agent's version, host, OS and architecture.
fn agent_info() -> AgentInfo {
    AgentInfo {
        version: env!("CARGO_PKG_VERSION").into(),
        hostname: hostname(),
        os: std::env::consts::OS.into(),
        arch: std::env::consts::ARCH.into(),
    }
}

/// The host's name (Linux); empty where it cannot be read.
fn hostname() -> String {
    ["/proc/sys/kernel/hostname", "/etc/hostname"]
        .iter()
        .filter_map(|path| std::fs::read_to_string(path).ok())
        .map(|name| name.trim().to_owned())
        .find(|name| !name.is_empty())
        .unwrap_or_default()
}

fn describe(edges: &[EdgeInfo]) -> String {
    if edges.is_empty() {
        return "none".into();
    }
    edges
        .iter()
        .map(|e| format!("{} {}", e.pop, e.address))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Resolves once `stop` says so; never without one.
async fn stopped(stop: &mut Option<watch::Receiver<bool>>) {
    match stop {
        Some(stop) => {
            let _ = stop.wait_for(|stop| *stop).await;
        }
        None => std::future::pending().await,
    }
}

/// Keeps one connection to `target` up, with exponential backoff and
/// jitter, until `stop`. A reconnect tries the address that worked last
/// first.
async fn maintain(
    target: Target,
    index: u8,
    shared: Arc<Shared>,
    mut stop: Option<watch::Receiver<bool>>,
) {
    let mut backoff = MIN_BACKOFF;
    let mut last_good = None;
    loop {
        let started = Instant::now();
        match connect_and_serve(&target, index, &shared, &mut stop, &mut last_good).await {
            Ok(reason) => info!(edge = %target.address, conn = index, "connection ended: {reason}"),
            Err(err) => {
                warn!(edge = %target.address, conn = index, "{err}");
                shared.report(&target, |h| h.failures += 1);
            }
        }
        if stop.as_ref().is_some_and(|stop| *stop.borrow()) {
            return;
        }
        if started.elapsed() >= STABLE {
            backoff = MIN_BACKOFF;
        }
        // 50 to 100 % of the backoff, so agents do not reconnect in lockstep.
        let delay = backoff.mul_f64(0.5 + rand::random::<f64>() / 2.0);
        tokio::select! {
            _ = tokio::time::sleep(delay) => {}
            _ = stopped(&mut stop) => return,
        }
        backoff = (backoff * 2).min(MAX_BACKOFF);
    }
}

/// Connects to `target` (every address of its name in turn, `last_good`
/// first) and serves the connection until it ends. The connection that
/// replaces it to present a renewed certificate counts as the same one.
async fn connect_and_serve(
    target: &Target,
    index: u8,
    shared: &Arc<Shared>,
    stop: &mut Option<watch::Receiver<bool>>,
    last_good: &mut Option<SocketAddr>,
) -> Result<String, ConnectError> {
    let mut established = tokio::select! {
        established = establish(target, index, shared, *last_good) => established?,
        _ = stopped(stop) => return Ok("stopped".into()),
    };
    shared.report(target, |h| {
        h.connected += 1;
        h.failures = 0;
    });
    let reason = loop {
        *last_good = Some(established.addr);
        info!(
            edge = %target.address,
            conn = index,
            addr = %established.addr,
            pop = %established.welcome.pop,
            session = %established.welcome.session_id,
            tunnel = %shared.tunnel_id,
            "connected"
        );
        match serve(established, target, index, shared, stop).await {
            Ended::Replaced(next) => established = *next,
            Ended::Closed(reason) => break reason,
        }
    };
    shared.report(target, |h| h.connected = h.connected.saturating_sub(1));
    Ok(reason)
}

/// A connection the edge welcomed.
struct Established {
    addr: SocketAddr,
    /// The QUIC endpoint must outlive the connection.
    _endpoint: quinn::Endpoint,
    conn: Connection,
    control_writer: FrameWriter,
    control: FrameReader,
    welcome: Welcome,
    /// Expiry of the client certificate the connection presented.
    cert_not_after: i64,
}

/// Dials `target` (`preferred` first) and goes through `Hello` to the
/// edge's `Welcome`.
async fn establish(
    target: &Target,
    index: u8,
    shared: &Shared,
    preferred: Option<SocketAddr>,
) -> Result<Established, ConnectError> {
    let (start, server_name, client) = match &target.server_name {
        Some(name) => (0, name.as_str(), &shared.client),
        // The endpoint: its connections start at different addresses, so
        // they spread over them.
        None => (
            usize::from(index),
            split_endpoint(&target.address).map_or("", |(host, _)| host),
            &shared.any_name,
        ),
    };
    let (addr, endpoint, conn, cert_not_after) = loop {
        let presented = shared.identity.cert();
        let addrs = match credentials::resolve_all(&target.address).await {
            Ok(addrs) => dial::order(addrs, start, preferred),
            // The name does not resolve: the address that worked last may still
            // answer.
            Err(err) => match preferred {
                Some(addr) => {
                    warn!(edge = %target.address, conn = index, "{err}, trying {addr}");
                    vec![addr]
                }
                None => return Err(ConnectError::from(err)),
            },
        };
        let (addr, endpoint, conn) = dial::quic(client, &addrs, server_name, CONNECT_TIMEOUT)
            .await
            .map_err(ConnectError::Connect)?;
        // The handshake took the identity's certificate of that moment: the
        // one from before the dial, unless a renewal came in between. Then
        // which one is not known, and the connection is dialed again.
        if shared.identity.cert() == presented {
            break (
                addr,
                endpoint,
                conn,
                pki::not_after(&presented).unwrap_or(0),
            );
        }
        conn.close(0u32.into(), b"certificate renewed");
    };
    let conn = Connection::from(conn);

    let (mut control_writer, mut control) = conn
        .open()
        .await
        .map_err(|err| ConnectError::Connect(err.to_string()))?;
    let hello = Frame::Hello(Hello {
        version: PROTOCOL_VERSION,
        connector_id: shared.connector_id,
        conn_index: index,
        agent: concat!("hypha ", env!("CARGO_PKG_VERSION")).into(),
    });
    // Hello and the agent details, flushed together.
    let sent = async {
        control_writer.feed(hello).await?;
        control_writer
            .feed(Frame::Agent(shared.agent.clone()))
            .await?;
        control_writer.flush().await
    };
    sent.await
        .map_err(|err| ConnectError::Connect(err.to_string()))?;
    let welcome = match tokio::time::timeout(HELLO_TIMEOUT, control.next()).await {
        Ok(Some(Ok(Frame::Welcome(welcome)))) => welcome,
        Ok(Some(Ok(Frame::Reject(reject)))) => {
            return Err(ConnectError::Rejected {
                code: reject.code,
                reason: reject.reason,
            });
        }
        Ok(Some(Ok(other))) => return Err(ConnectError::Protocol(other.name().into())),
        Ok(Some(Err(err))) => return Err(ConnectError::Protocol(err.to_string())),
        Ok(None) => return Err(ConnectError::Protocol(conn.closed().await)),
        Err(_) => return Err(ConnectError::Protocol("no answer in time".into())),
    };
    Ok(Established {
        addr,
        _endpoint: endpoint,
        conn,
        control_writer,
        control,
        welcome,
        cert_not_after,
    })
}

/// How serving a connection ended.
enum Ended {
    /// Closed; why.
    Closed(String),
    /// Closed after this connection to the same target came up in its
    /// place.
    Replaced(Box<Established>),
}

/// Serves the edge's request streams until the connection or its control
/// stream ends, or `stop`. The edge gets the services' health now and on
/// every change. Meanwhile the certificate renewal can send a `Renew` over
/// the session, or have the connection replaced by one with the renewed
/// certificate: that one is opened first, and this one closed once the
/// edge welcomed it, cutting the requests still in flight on it. Control
/// frames are written by [`write_control`], next to the rest: a slow
/// control stream holds up none of it.
async fn serve(
    established: Established,
    target: &Target,
    index: u8,
    shared: &Arc<Shared>,
    stop: &mut Option<watch::Receiver<bool>>,
) -> Ended {
    let Established {
        addr,
        conn,
        control_writer,
        mut control,
        cert_not_after,
        ..
    } = established;
    let (requests, mut renewal) = mpsc::channel(1);
    let _registered = LiveGuard::add(
        shared,
        LiveSession {
            requests,
            cert_not_after,
            slot: (target.clone(), index),
        },
    );
    // The last `Renew` sent and where its answer goes; answers to earlier
    // ones are dropped.
    let mut pending: Option<(u64, Answer)> = None;
    let mut replacement: Option<BoxFuture<'_, Result<Established, ConnectError>>> = None;
    // The deadline of the replacement and who waits for it.
    let mut moved: Option<(tokio::time::Instant, oneshot::Sender<Result<(), String>>)> = None;
    let (renews, to_write) = watch::channel(None);
    let writing = write_control(control_writer, shared.services.clone(), to_write);
    tokio::pin!(writing);
    loop {
        tokio::select! {
            // A failed write: the control stream ended.
            () = &mut writing => {
                conn.close("control stream ended");
                return Ended::Closed("control stream ended".into());
            }
            stream = conn.accept() => match stream {
                Some((writer, reader)) => {
                    tokio::spawn(proxy::handle(
                        writer,
                        reader,
                        shared.ingress.clone(),
                        shared.origin.clone(),
                    ));
                }
                None => return Ended::Closed(conn.closed().await),
            },
            request = renewal.recv() => match request {
                // Not when the renewal gave up waiting already.
                Some(ControlRequest::Renew { id, csr_der, answer }) if !answer.is_closed() => {
                    renews.send_replace(Some(Renew { id, csr_der }));
                    pending = Some((id, answer));
                }
                Some(ControlRequest::Move { done, .. }) if replacement.is_some() => {
                    let _ = done.send(Err("a replacement is under way already".into()));
                }
                Some(ControlRequest::Move { deadline, done }) => {
                    info!(
                        edge = %target.address,
                        conn = index,
                        "opening a connection with the renewed certificate to replace this one"
                    );
                    replacement = Some(Box::pin(async move {
                        let next = establish(target, index, shared, Some(addr));
                        tokio::time::timeout_at(deadline, next)
                            .await
                            .unwrap_or_else(|_| {
                                Err(ConnectError::Connect("not welcomed before the deadline".into()))
                            })
                    }));
                    moved = Some((deadline, done));
                }
                _ => {}
            },
            dialed = in_flight(&mut replacement) => {
                replacement = None;
                let waiting = moved.take();
                // The renewal moves on to the next session at the deadline:
                // a connection welcomed later does not take over.
                let late = waiting.as_ref().is_none_or(|(deadline, done)| {
                    tokio::time::Instant::now() > *deadline || done.is_closed()
                });
                let err = match dialed {
                    Ok(next) if next.conn.is_closed() => "the new connection closed".to_owned(),
                    Ok(next) if late => {
                        next.conn.close("welcomed after the deadline");
                        "welcomed after the deadline".to_owned()
                    }
                    Ok(next) => {
                        conn.close("replaced by a connection with the renewed certificate");
                        if let Some((_, done)) = waiting {
                            let _ = done.send(Ok(()));
                        }
                        return Ended::Replaced(Box::new(next));
                    }
                    Err(err) => err.to_string(),
                };
                warn!(
                    edge = %target.address,
                    conn = index,
                    "cannot open a connection to replace this one: {err}"
                );
                if let Some((_, done)) = waiting {
                    let _ = done.send(Err(err));
                }
            }
            frame = control.next() => match frame {
                Some(Ok(Frame::Edges(list))) => {
                    let _ = shared.events.send(Event::Edges(list.edges));
                }
                Some(Ok(Frame::Renewed(renewed))) => {
                    if let Some((_, answer)) = pending.take_if(|(id, _)| *id == renewed.id) {
                        let _ = answer.send(Ok(renewed.cert_der));
                    }
                }
                Some(Ok(Frame::RenewRefused(refused))) => {
                    if let Some((_, answer)) = pending.take_if(|(id, _)| *id == refused.id) {
                        let _ = answer.send(Err(refused));
                    }
                }
                Some(Ok(_)) => {}
                // The end of the control stream ends the session.
                _ => {
                    conn.close("control stream ended");
                    return Ended::Closed("control stream ended".into());
                }
            },
            _ = stopped(stop) => {
                // Closed, not just dropped: the edge must not send more
                // requests here.
                conn.close("no longer needed");
                return Ended::Closed("no longer needed".into());
            }
        }
    }
}

/// Writes the control frames of a session: the services' health report
/// now and on every change, and the `Renew`s from `renews`. While a write
/// waits, newer reports and `Renew`s replace the ones not written yet.
/// Ends when a write fails, or when `renews` is dropped.
async fn write_control(
    mut writer: FrameWriter,
    mut services: health::Reports,
    mut renews: watch::Receiver<Option<Renew>>,
) {
    let mut reporting = true;
    let mut report = services.borrow_and_update().clone();
    loop {
        if let Some(due) = report.take()
            && writer.send(Frame::Health((*due).clone())).await.is_err()
        {
            return;
        }
        tokio::select! {
            changed = renews.changed() => {
                if changed.is_err() {
                    return;
                }
                let renew = renews.borrow_and_update().clone();
                if let Some(renew) = renew
                    && writer.send(Frame::Renew(renew)).await.is_err()
                {
                    return;
                }
            }
            changed = services.changed(), if reporting => match changed {
                Ok(()) => report = services.borrow_and_update().clone(),
                // Sender gone: no rule has a health check.
                Err(_) => reporting = false,
            },
        }
    }
}

/// The output of the future in `slot`; pending while there is none.
async fn in_flight<F: Future + Unpin>(slot: &mut Option<F>) -> F::Output {
    match slot {
        Some(future) => future.await,
        None => std::future::pending().await,
    }
}

/// A session in [`Shared::sessions`] while it lives.
struct LiveGuard<'a> {
    shared: &'a Shared,
    id: u64,
}

impl<'a> LiveGuard<'a> {
    fn add(shared: &'a Shared, live: LiveSession) -> Self {
        let id = shared.next_session.fetch_add(1, Ordering::Relaxed);
        shared.sessions.lock().unwrap().insert(id, live);
        shared.session_up.notify_one();
        Self { shared, id }
    }
}

impl Drop for LiveGuard<'_> {
    fn drop(&mut self) {
        self.shared.sessions.lock().unwrap().remove(&self.id);
    }
}
