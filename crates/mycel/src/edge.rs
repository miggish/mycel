//! Starting and stopping the edge. It serves from a [`Snapshot`] and
//! follows its source: the store in this process (`role = "all"`), or the
//! Mycel API (`role = "edge"`, see [`crate::remote`]).

use std::{
    collections::{HashMap, VecDeque},
    net::SocketAddr,
    sync::{Arc, Mutex, RwLock},
    time::Duration,
};

use http::HeaderValue;
use mycel_tunnel::{frame::RejectCode, pki, tls};
use rustls::pki_types::CertificateDer;
use tokio::{net::TcpListener, sync::watch, task::JoinHandle};
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::{
    access::Access,
    cache::EdgeCache,
    client::ClientError,
    config::{Config, MeshConfig, join_addrs},
    http3, https, mesh,
    origin::OriginClients,
    registry::Registry,
    relay::{self, Relay, RelayCount},
    remote::{RemoteApi, RemoteError, SYNC_WAIT},
    state::{State, StateError},
    stats::{Stats, this_minute},
    store::{Snapshot, Store, StoreError, local_listener_key},
    sync::{MeshReport, StatsReport, SyncEdge, SyncUpdate},
    tunnel, visitor,
};

/// How often the edge checks the store for changes made by other
/// processes (changes of this process wake it at once).
const POLL: Duration = Duration::from_secs(1);
/// Longest pause between sync attempts while the API is unreachable.
const MAX_BACKOFF: Duration = Duration::from_secs(30);
/// Session reports to the API at least this often.
const REPORT_INTERVAL: Duration = Duration::from_secs(30);
/// How often an edge checks whether its certificates are due: a remote
/// edge's client certificate and the server certificate.
const RENEW_CHECK: Duration = Duration::from_secs(12 * 3600);
/// Stats of a minute go out this long after it ended.
const STATS_GRACE: Duration = Duration::from_secs(5);
/// Minutes of stats kept while they cannot be delivered (API down); the
/// oldest go first.
const STATS_KEPT: usize = 60;

/// Where the edge's config comes from.
pub(crate) enum Control {
    /// The store, in this process.
    Store(Store),
    /// The Mycel API.
    Remote(Arc<RemoteApi>),
}

/// What the listeners share.
pub(crate) struct Ctx {
    pub pop: String,
    /// `pop` as the `x-mycel-pop` header (`None` if it is not a valid
    /// header value).
    pub pop_header: Option<HeaderValue>,
    pub control: Control,
    pub state: State,
    pub live: Live,
    pub registry: Arc<Registry>,
    /// Off without CAs at start or without a server certificate.
    pub tunnels_on: bool,
    /// The server certificate of the tunnel listener and the relay (with
    /// the edge CA), replaced on renewal; `None` when there was none at
    /// start.
    pub server_identity: Option<Arc<tls::ServerIdentity>>,
    /// Clients for `http://` and `https://` origins, behind `[origins]`.
    pub origins: OriginClients,
    pub response_timeout: Duration,
    /// WebSocket limits and the open ones per site.
    pub upgrades: Arc<visitor::Upgrades>,
    /// Sites' access rules: the rate limits and the GeoIP database.
    pub access: Arc<Access>,
    /// Default for error pages; a site can override it.
    pub owner_hints: bool,
    /// `operator` and `help_url` from this node's mycel.toml: what error
    /// pages show until the API node's branding arrives with the sync.
    pub branding: crate::store::Branding,
    /// The port of the first HTTPS listener, for redirects from plain HTTP.
    pub https_port: u16,
    /// `Alt-Svc` for sites with HTTP/3 (`h3=":port"; ma=…`, the first
    /// HTTP/3 endpoint's port); `None` while `[http3]` is off.
    pub alt_svc: Option<HeaderValue>,
    /// The HTTP/3 endpoints on that port: HTTPS connections to an address
    /// they do not take get no `Alt-Svc`.
    pub alt_svc_addrs: Vec<SocketAddr>,
    /// `None` with `[cache] enabled = false` or when it cannot open.
    pub cache: Option<Arc<EdgeCache>>,
    /// Pages files; `None` when the directory cannot open.
    pub assets: Option<Arc<crate::assets::EdgeAssets>>,
    /// Where agents reach this edge; `None` while tunnels are off or the
    /// address is unknown.
    pub listener: Option<SyncEdge>,
    /// The edges' tunnel listeners, for agents.
    pub edges: watch::Sender<Arc<Vec<SyncEdge>>>,
    /// The mesh state this node wants from anasto (`None` while the API has
    /// no mesh entry for it). Apart from `edges`: agents do not wake for it.
    pub mesh: watch::Sender<Option<mesh::Desired>>,
    /// The relay to and from the other edges; `None` without `[relay]`.
    pub relay: Option<Arc<Relay>>,
    /// Traffic counts of the minutes not taken yet.
    pub stats: Arc<Stats>,
    /// Taken minutes not delivered yet, oldest first.
    stats_pending: tokio::sync::Mutex<VecDeque<StatsReport>>,
    /// The relay totals per peer at the last close of the stats: what is
    /// new since goes into the next minute.
    relay_last: Mutex<HashMap<String, RelayCount>>,
}

/// The snapshot the edge serves from, swapped whole per update.
pub(crate) struct Live {
    current: RwLock<Arc<Snapshot>>,
    /// One update at a time (the follow task and on-demand refreshes).
    apply: Mutex<()>,
}

impl Live {
    fn new(snapshot: Snapshot) -> Self {
        Self {
            current: RwLock::new(Arc::new(snapshot)),
            apply: Mutex::new(()),
        }
    }

    pub fn current(&self) -> Arc<Snapshot> {
        self.current.read().unwrap().clone()
    }

    /// Applies an update asked for with `since`. A delta for another base
    /// (another update came first) is dropped; the next one covers it.
    /// `before_swap` runs with the new snapshot before visitors see it
    /// (cache purges: once a version is live, its purges are done).
    fn apply(
        &self,
        since: i64,
        update: SyncUpdate,
        before_swap: impl FnOnce(&Snapshot),
    ) -> Option<Arc<Snapshot>> {
        let _one = self.apply.lock().unwrap();
        let current = self.current();
        if !update.full && (current.version != since || current.store_id != update.store_id) {
            return None;
        }
        // Built outside the read lock: handshakes keep the old one meanwhile.
        let next = Arc::new(current.apply(update));
        before_swap(&next);
        *self.current.write().unwrap() = next.clone();
        Some(next)
    }
}

/// Why an agent's enrollment or renewal failed, for its `Reject` or
/// `RenewRefused`.
pub(crate) struct EnrollRefusal {
    pub code: RejectCode,
    pub reason: String,
}

impl Ctx {
    /// Whether an HTTPS connection to `local` may be offered HTTP/3.
    pub fn h3_covers(&self, local: std::net::IpAddr) -> bool {
        self.alt_svc.is_some() && http3::covers(&self.alt_svc_addrs, local)
    }

    /// Fetches what changed and applies it now.
    pub async fn refresh(&self) -> Result<(), String> {
        // A delta is dropped when the follow task installed another one
        // first; then ask again from the newer base.
        for _ in 0..5 {
            let current = self.live.current();
            let store_id = Some(current.store_id.as_str()).filter(|id| !id.is_empty());
            let update = match &self.control {
                Control::Store(store) => store
                    .sync_since(store_id, current.version)
                    .await
                    .map_err(|err| err.to_string())?,
                Control::Remote(api) => api
                    .sync(store_id, current.version, Duration::ZERO)
                    .await
                    .map_err(|err| err.to_string())?,
            };
            let Some(update) = update else { break };
            if self.install(current.version, update) {
                break;
            }
        }
        Ok(())
    }

    /// Installs an update; `false` if it was dropped (another base).
    fn install(&self, since: i64, mut update: SyncUpdate) -> bool {
        let full = update.full;
        let purges = std::mem::take(&mut update.purges);
        let purge_all = update.purge_all;
        let gone_sites = update.gone_sites.clone();
        // Before the swap and the disk copy: after a crash in between, the
        // purges come again with the next update (they are idempotent).
        let purge = |next: &Snapshot| {
            if let Some(cache) = &self.cache {
                cache.apply_purges(
                    &purges,
                    purge_all,
                    &gone_sites,
                    &next.store_id,
                    next.version,
                );
            }
        };
        let Some(snapshot) = self.live.apply(since, update, purge) else {
            return false;
        };
        self.origins.retain_for(&snapshot);
        self.edges.send_if_modified(|edges| {
            // Agents see no mesh data: a mesh-only change stores the list
            // but does not wake them.
            let info =
                |list: &Vec<SyncEdge>| list.iter().map(SyncEdge::to_info).collect::<Vec<_>>();
            let changed = info(edges) != info(snapshot.edges());
            *edges = snapshot.edges().clone();
            changed
        });
        self.mesh.send_if_modified(|current| {
            let wanted = mesh::desired(&self.pop, snapshot.edges());
            let changed = *current != wanted;
            *current = wanted;
            changed
        });
        info!(
            version = snapshot.version,
            full,
            sites = snapshot.site_count(),
            tunnels = snapshot.tunnel_count(),
            certs = snapshot.cert_count(),
            "config updated"
        );
        if matches!(self.control, Control::Remote(_))
            && let Err(err) = self.state.save_edge_config(&snapshot.to_update())
        {
            warn!("cannot save the config to disk: {err}");
        }
        true
    }

    /// Enrolls an agent: the store signs, here or behind the API.
    pub async fn enroll_agent(
        &self,
        token: &str,
        csr_der: &[u8],
    ) -> Result<(Uuid, Vec<u8>), EnrollRefusal> {
        let refuse = |code, reason: String| EnrollRefusal { code, reason };
        match &self.control {
            Control::Store(store) => match store.enroll_agent(token, csr_der).await {
                Ok((id, cert)) => Ok((id, cert.to_vec())),
                Err(StoreError::NotFound(reason)) => Err(refuse(RejectCode::BadToken, reason)),
                Err(StoreError::Invalid(reason)) => Err(refuse(RejectCode::Protocol, reason)),
                Err(err) => {
                    warn!("cannot enroll an agent: {err}");
                    Err(refuse(
                        RejectCode::Internal,
                        "edge cannot enroll now".into(),
                    ))
                }
            },
            Control::Remote(api) => match api.enroll_agent(token, csr_der).await {
                Ok(enrolled) => Ok(enrolled),
                Err(RemoteError::Client(ClientError::Api {
                    status, message, ..
                })) if status == http::StatusCode::NOT_FOUND => {
                    Err(refuse(RejectCode::BadToken, message))
                }
                Err(RemoteError::Client(ClientError::Api {
                    status, message, ..
                })) if status == http::StatusCode::BAD_REQUEST => {
                    Err(refuse(RejectCode::Protocol, message))
                }
                Err(err) => {
                    warn!("cannot relay an agent's enrollment to the API: {err}");
                    Err(refuse(
                        RejectCode::Internal,
                        "edge cannot reach the API now".into(),
                    ))
                }
            },
        }
    }

    /// Renews an agent's client certificate on the key of `csr_der`, for
    /// the tunnel of `presented` (its certificate on the session): the
    /// store signs, here or behind the API, which checks `presented`
    /// itself. The tunnel and the new certificate, DER.
    pub async fn renew_agent(
        &self,
        presented: &CertificateDer<'_>,
        csr_der: &[u8],
    ) -> Result<(Uuid, Vec<u8>), EnrollRefusal> {
        let refuse = |code, reason: String| EnrollRefusal { code, reason };
        match &self.control {
            Control::Store(store) => match store.renew_agent(presented, csr_der).await {
                Ok((id, cert)) => Ok((id, cert.to_vec())),
                Err(StoreError::NotFound(reason)) => Err(refuse(RejectCode::UnknownTunnel, reason)),
                Err(StoreError::Invalid(reason)) => Err(refuse(RejectCode::Protocol, reason)),
                Err(err) => {
                    warn!("cannot renew an agent's certificate: {err}");
                    Err(refuse(RejectCode::Internal, "edge cannot renew now".into()))
                }
            },
            Control::Remote(api) => match api.renew_agent(presented, csr_der).await {
                Ok(renewed) => Ok(renewed),
                Err(RemoteError::Client(ClientError::Api {
                    status, message, ..
                })) if status == http::StatusCode::NOT_FOUND => {
                    Err(refuse(RejectCode::UnknownTunnel, message))
                }
                Err(RemoteError::Client(ClientError::Api {
                    status, message, ..
                })) if status == http::StatusCode::BAD_REQUEST => {
                    Err(refuse(RejectCode::Protocol, message))
                }
                Err(err) => {
                    warn!("cannot relay an agent's renewal to the API: {err}");
                    Err(refuse(
                        RejectCode::Internal,
                        "edge cannot reach the API now".into(),
                    ))
                }
            },
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum EdgeError {
    #[error(transparent)]
    State(#[from] StateError),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Remote(#[from] RemoteError),
    #[error(transparent)]
    Tls(#[from] tls::TlsError),
    #[error("tunnel CA: {0}")]
    TunnelCa(#[from] pki::PkiError),
    #[error("visitor TLS: {0}")]
    VisitorTls(#[from] rustls::Error),
    #[error("cannot listen on {addr}: {source}")]
    Listen {
        addr: SocketAddr,
        source: std::io::Error,
    },
}

/// A running edge. The single addresses are the first of their list.
pub struct Edge {
    /// Where agents connect (UDP); `None` while tunnels are off.
    pub tunnel_addr: Option<SocketAddr>,
    /// Where visitors connect over HTTP (TCP).
    pub http_addr: SocketAddr,
    /// Where visitors connect over HTTPS (TCP).
    pub https_addr: SocketAddr,
    /// Every bound tunnel address; empty while tunnels are off.
    pub tunnel_addrs: Vec<SocketAddr>,
    pub http_addrs: Vec<SocketAddr>,
    pub https_addrs: Vec<SocketAddr>,
    /// Where visitors connect over HTTP/3 (UDP); empty while `[http3]` is
    /// off.
    pub http3_addrs: Vec<SocketAddr>,
    endpoints: Vec<quinn::Endpoint>,
    h3_endpoints: Vec<quinn::Endpoint>,
    /// `true` sends HTTP/3 connections a GOAWAY.
    h3_stop: watch::Sender<bool>,
    ctx: Arc<Ctx>,
    tasks: Vec<JoinHandle<()>>,
}

impl Edge {
    /// What the edge's listeners serve with (tests that serve a connection
    /// of their own).
    #[cfg(test)]
    pub(crate) fn ctx(&self) -> &Arc<Ctx> {
        &self.ctx
    }

    /// Binds the listeners and starts serving what `store` holds. Without
    /// CAs in the store and a server certificate in the state directory
    /// (`mycel ca init`) only the visitor listeners run.
    pub async fn start(config: &Config, store: Store) -> Result<Self, EdgeError> {
        let snapshot = store.snapshot().await?;
        Self::start_with(config, Control::Store(store), snapshot).await
    }

    /// A remote edge (`role = "edge"`): starts from the config saved on
    /// disk, or (first start, or a file it cannot read) waits until the API
    /// answers, then follows the API.
    pub async fn start_remote(config: &Config) -> Result<Self, EdgeError> {
        let state = config.state();
        let sync = config
            .sync
            .as_ref()
            .ok_or_else(|| RemoteError::Other("role = \"edge\" needs a [sync] section".into()))?;
        if let Err(err) = state.settle_node_key() {
            warn!("cannot tidy up an interrupted client certificate renewal: {err}");
        }
        let api = Arc::new(RemoteApi::new(sync, state.clone())?);
        let snapshot = match saved_config(&state) {
            Some(saved) if saved.full => {
                info!(
                    version = saved.version,
                    "starting from the config saved on disk"
                );
                Snapshot::default().apply(saved)
            }
            _ => first_sync(&api, &state).await,
        };
        Self::start_with(config, Control::Remote(api), snapshot).await
    }

    async fn start_with(
        config: &Config,
        control: Control,
        snapshot: Snapshot,
    ) -> Result<Self, EdgeError> {
        let state = config.state();
        let listen_err = |addr| move |source| EdgeError::Listen { addr, source };

        let (server_identity, tunnel_server) = match snapshot.cas() {
            Some(cas) if state.has_server_identity() => {
                let (chain, key) = state.server_identity()?;
                let chain = with_edge_ca(chain, &cas.edge_ca_pem)?;
                let identity = Arc::new(tls::ServerIdentity::new(chain, key)?);
                let roots = pki::certs_from_pem(&cas.tunnel_ca_pem)?;
                let server = tls::quic_server_with(identity.clone(), roots)?;
                (Some(identity), Some(server))
            }
            _ => {
                warn!(
                    state_dir = %state.dir().display(),
                    "no CAs or no server certificate: tunnels are off until `mycel ca init` \
                     (or `mycel edge enroll`) and a restart"
                );
                (None, None)
            }
        };
        let mut endpoints = Vec::new();
        let mut tunnel_addrs = Vec::new();
        if let Some(server) = &tunnel_server {
            for &addr in config.tunnel_listen.addrs() {
                let endpoint =
                    quinn::Endpoint::server(server.clone(), addr).map_err(listen_err(addr))?;
                tunnel_addrs.push(endpoint.local_addr().map_err(listen_err(addr))?);
                endpoints.push(endpoint);
            }
        }
        let (mut http_listeners, mut http_addrs) = (Vec::new(), Vec::new());
        for &addr in config.http_listen.addrs() {
            let listener = TcpListener::bind(addr).await.map_err(listen_err(addr))?;
            http_addrs.push(listener.local_addr().map_err(listen_err(addr))?);
            http_listeners.push(listener);
        }
        let (mut https_listeners, mut https_addrs) = (Vec::new(), Vec::new());
        for &addr in config.https_listen.addrs() {
            let listener = TcpListener::bind(addr).await.map_err(listen_err(addr))?;
            https_addrs.push(listener.local_addr().map_err(listen_err(addr))?);
            https_listeners.push(listener);
        }
        // Bound before the rest: `Alt-Svc` names the port as bound.
        let (mut h3_sockets, mut http3_addrs) = (Vec::new(), Vec::new());
        if config.http3.enabled {
            for &addr in config.http3_listen().addrs() {
                let socket = std::net::UdpSocket::bind(addr).map_err(listen_err(addr))?;
                http3_addrs.push(socket.local_addr().map_err(listen_err(addr))?);
                h3_sockets.push((addr, socket));
            }
        }
        for warning in config.warnings() {
            warn!("{warning}");
        }
        let relay = config
            .relay
            .clone()
            .filter(|_| config.role.runs_edge())
            .map(|relay_config| Arc::new(Relay::new(relay_config)));
        // The relay binds its mesh address in its own task (never fatal); a fixed
        // `listen` address (tests only) binds here, like the listeners.
        if let Some(relay) = &relay
            && let Some(listen) = config.relay.as_ref().and_then(|r| r.listen)
        {
            match relay::server_config(server_identity.as_ref(), &state, &snapshot) {
                Ok(server) => {
                    let endpoint = relay::bind(listen, server).map_err(listen_err(listen))?;
                    relay
                        .install(endpoint, listen)
                        .map_err(listen_err(listen))?;
                }
                Err(err) => warn!("relay off for now: {err}"),
            }
        }
        let (tunnel_addr, http_addr, https_addr) =
            (tunnel_addrs.first().copied(), http_addrs[0], https_addrs[0]);
        let alt_svc = http3_addrs.first().and_then(|addr| {
            let value = format!("h3=\":{}\"; ma={}", addr.port(), config.http3.max_age.0);
            HeaderValue::try_from(value).ok()
        });
        let alt_svc_addrs = http3_addrs
            .iter()
            .filter(|addr| addr.port() == http3_addrs[0].port())
            .copied()
            .collect();

        info!(
            version = snapshot.version,
            sites = snapshot.site_count(),
            tunnels = snapshot.tunnel_count(),
            certs = snapshot.cert_count(),
            "config loaded"
        );
        let remote = match &control {
            Control::Remote(api) => Some(api.clone()),
            Control::Store(_) => None,
        };
        let cache = open_cache(config, &control, &snapshot).await;
        let edge_dir = config.pages.edge_dir(state.dir());
        let assets = match crate::assets::EdgeAssets::open(&edge_dir) {
            Ok(assets) => Some(Arc::new(assets)),
            Err(err) => {
                warn!(dir = %edge_dir.display(), "Pages are off on this edge: {err}");
                None
            }
        };
        let advertised = advertised(config, &state, &tunnel_addrs);
        if let Control::Store(store) = &control {
            let key = local_listener_key(&config.pop);
            if let Err(err) = store.set_edge_listener(&key, advertised.as_ref()).await {
                warn!("cannot store where agents reach this edge: {err}");
            }
        }
        let (edges, _) = watch::channel(snapshot.edges().clone());
        let (mesh_state, _) = watch::channel(mesh::desired(&config.pop, snapshot.edges()));
        let access = Arc::new(Access::new(
            Some(config.access.geoip(&config.state_dir)),
            config.access.limiter_max_keys,
        ));
        let geoip = refresh_geoip(access.clone(), None).await;
        let ctx = Arc::new(Ctx {
            pop: config.pop.clone(),
            pop_header: HeaderValue::from_str(&config.pop).ok(),
            control,
            state,
            live: Live::new(snapshot),
            registry: Arc::new(Registry::new(&config.pop)),
            tunnels_on: !endpoints.is_empty(),
            server_identity,
            origins: OriginClients::new(&config.origins),
            response_timeout: config.response_timeout(),
            upgrades: visitor::Upgrades::new(&config.websockets),
            access: access.clone(),
            owner_hints: config.owner_hints,
            branding: crate::store::Branding {
                operator: config.operator.clone(),
                help_url: config.help_url.clone(),
            },
            https_port: https_addr.port(),
            alt_svc,
            alt_svc_addrs,
            cache,
            assets,
            listener: advertised,
            edges,
            mesh: mesh_state,
            relay,
            stats: Arc::default(),
            stats_pending: tokio::sync::Mutex::default(),
            relay_last: Mutex::default(),
        });
        let acceptor = TlsAcceptor::from(https::server_config(ctx.clone())?);
        // All that can fail comes before the first task.
        let mut h3_endpoints = Vec::new();
        if !h3_sockets.is_empty() {
            let server = http3::server_config(ctx.clone())?;
            for (addr, socket) in h3_sockets {
                let endpoint = http3::endpoint(socket, server.clone()).map_err(listen_err(addr))?;
                h3_endpoints.push(endpoint);
            }
        }
        let mut tasks = Vec::new();
        for listener in http_listeners {
            tasks.push(tokio::spawn(visitor::serve(listener, ctx.clone(), None)));
        }
        for listener in https_listeners {
            let serve = visitor::serve(listener, ctx.clone(), Some(acceptor.clone()));
            tasks.push(tokio::spawn(serve));
        }
        let (h3_stop, _) = watch::channel(false);
        for endpoint in &h3_endpoints {
            let serve = http3::serve(endpoint.clone(), ctx.clone(), h3_stop.subscribe());
            tasks.push(tokio::spawn(serve));
        }
        tasks.push(tokio::spawn(crate::assets::follow(ctx.clone())));
        tasks.push(tokio::spawn(follow_geoip(access, geoip)));
        match remote {
            None => {
                tasks.push(tokio::spawn(follow_store(ctx.clone())));
                if ctx.server_identity.is_some() {
                    tasks.push(tokio::spawn(renew(ctx.clone())));
                }
            }
            Some(api) => {
                tasks.push(tokio::spawn(follow_api(ctx.clone(), api.clone())));
                tasks.push(tokio::spawn(report_sessions(ctx.clone(), api)));
                tasks.push(tokio::spawn(renew(ctx.clone())));
            }
        }
        for endpoint in &endpoints {
            tasks.push(tokio::spawn(tunnel::serve(endpoint.clone(), ctx.clone())));
        }
        if let Some(cache) = &ctx.cache {
            tasks.push(tokio::spawn(maintain_cache(cache.clone())));
        }
        tasks.push(tokio::spawn(report_stats(ctx.clone())));
        if let Some(mesh) = config.mesh.clone() {
            tasks.push(tokio::spawn(run_mesh(ctx.clone(), mesh)));
        }
        if let Some(relay) = &ctx.relay {
            tasks.push(tokio::spawn(relay::run(ctx.clone(), relay.clone())));
        }
        Ok(Self {
            tunnel_addr,
            http_addr,
            https_addr,
            tunnel_addrs,
            http_addrs,
            https_addrs,
            http3_addrs,
            endpoints,
            h3_endpoints,
            h3_stop,
            ctx,
            tasks,
        })
    }

    /// The change version the edge serves.
    pub fn version(&self) -> i64 {
        self.ctx.live.current().version
    }

    /// Number of agent sessions of a tunnel.
    pub fn sessions(&self, tunnel_id: Uuid) -> usize {
        self.ctx.registry.count(tunnel_id)
    }

    /// The agent sessions, for the API's tunnel views.
    pub fn registry(&self) -> Arc<Registry> {
        self.ctx.registry.clone()
    }

    /// Where the relay listens now; `None` while it is not bound (or off).
    pub fn relay_addr(&self) -> Option<SocketAddr> {
        self.ctx.relay.as_ref()?.local_addr()
    }

    /// The relay totals per peer since start, sorted by peer (empty without
    /// `[relay]`).
    pub fn relay_counts(&self) -> Vec<RelayCount> {
        self.ctx
            .relay
            .as_ref()
            .map(|relay| relay.counts())
            .unwrap_or_default()
    }

    /// Fetches changes now (they are picked up on their own within a
    /// moment; tests want them at once).
    pub async fn reload(&self) -> Result<(), String> {
        self.ctx.refresh().await
    }

    /// Takes every minute of stats so far, the current one too, and
    /// delivers them now (tests; they go out every minute on their own).
    /// Later counts of this minute go to the next one.
    pub async fn flush_stats(&self) {
        self.ctx.close_stats(this_minute() + 60).await;
        self.ctx.deliver_stats().await;
    }

    /// Sends HTTP/3 visitors a GOAWAY and gives their requests in flight a
    /// moment, then closes all agent, relay and HTTP/3 connections and
    /// stops the listeners.
    pub async fn shutdown(self) {
        let deadline = tokio::time::Instant::now() + SHUTDOWN_WAIT;
        if !self.h3_endpoints.is_empty() {
            self.h3_stop.send_replace(true);
            let drained = async {
                for endpoint in &self.h3_endpoints {
                    endpoint.wait_idle().await;
                }
            };
            let _ = tokio::time::timeout_at(deadline - H3_CLOSE_WAIT, drained).await;
        }
        for endpoint in &self.endpoints {
            endpoint.close(0u32.into(), b"edge shutting down");
        }
        for endpoint in &self.h3_endpoints {
            endpoint.close(http3::H3_NO_ERROR.into(), b"edge shutting down");
        }
        if let Some(relay) = &self.ctx.relay {
            relay.close();
        }
        // Aborting the relay's task also stops the tasks it spawned.
        for task in &self.tasks {
            task.abort();
        }
        let idle = async {
            for endpoint in self.endpoints.iter().chain(&self.h3_endpoints) {
                endpoint.wait_idle().await;
            }
        };
        if !self.endpoints.is_empty() || !self.h3_endpoints.is_empty() {
            let _ = tokio::time::timeout_at(deadline, idle).await;
        }
    }
}

/// Longest [`Edge::shutdown`].
const SHUTDOWN_WAIT: Duration = Duration::from_secs(3);
/// The part of [`SHUTDOWN_WAIT`] kept for closing the connections once the HTTP/3 requests
/// are done.
const H3_CLOSE_WAIT: Duration = Duration::from_secs(1);

/// Where agents reach this edge: `[tunnel] advertise`, else the first bound
/// tunnel address that is not a wildcard.
fn advertised(config: &Config, state: &State, bound: &[SocketAddr]) -> Option<SyncEdge> {
    if bound.is_empty() {
        return None;
    }
    let address = match &config.tunnel.advertise {
        Some(address) => address.clone(),
        None => match bound.iter().find(|addr| !addr.ip().is_unspecified()) {
            None => {
                info!(
                    "agents do not learn this edge: set [tunnel] advertise (tunnel_listen = {})",
                    join_addrs(bound)
                );
                return None;
            }
            Some(first) if bound.len() > 1 => {
                info!(
                    "agents learn this edge as {first}, the first of tunnel_listen = {}; set \
                     [tunnel] advertise to pick another",
                    join_addrs(bound)
                );
                first.to_string()
            }
            Some(only) => only.to_string(),
        },
    };
    match state.server_name() {
        Ok(server_name) => Some(SyncEdge {
            pop: config.pop.clone(),
            address,
            server_name,
            mesh: None,
        }),
        Err(err) => {
            warn!("agents do not learn this edge: {err}");
            None
        }
    }
}

/// Opens the cache and catches it up with the purges it missed. A cache
/// that cannot open is a warning: the edge serves without.
async fn open_cache(
    config: &Config,
    control: &Control,
    snapshot: &Snapshot,
) -> Option<Arc<EdgeCache>> {
    if !config.cache.enabled {
        return None;
    }
    let (cache_config, state_dir) = (config.cache.clone(), config.state_dir.clone());
    let opened =
        tokio::task::spawn_blocking(move || EdgeCache::open(&cache_config, &state_dir)).await;
    let cache = match crate::cache::joined(opened) {
        Ok(cache) => Arc::new(cache),
        Err(err) => {
            warn!("cache off: {err}");
            return None;
        }
    };
    let applied = cache.applied();
    let replay = match (control, &applied) {
        // The store has the purges; replay from where the cache stopped.
        (Control::Store(store), Some((store_id, version))) => {
            match store.purges_since(Some(store_id), *version).await {
                Ok(replay) => replay,
                Err(err) => {
                    warn!("cache: cannot read purges, dropping it: {err}");
                    crate::store::PurgeReplay::all(true)
                }
            }
        }
        // Nothing applied yet: whatever is there is of unknown state.
        (_, None) => crate::store::PurgeReplay::all(true),
        // A remote edge applies purges before it saves the config, so the
        // config's version is never ahead of the cache: the next sync
        // brings the rest. Another store means nothing carries over.
        (Control::Remote(_), Some((store_id, _))) => {
            crate::store::PurgeReplay::all(*store_id != snapshot.store_id)
        }
    };
    cache.apply_purges(
        &replay.purges,
        replay.purge_all,
        &[],
        &snapshot.store_id,
        snapshot.version,
    );
    Some(cache)
}

async fn maintain_cache(cache: Arc<EdgeCache>) {
    let mut tick = crate::ticker(Duration::from_secs(10));
    loop {
        tick.tick().await;
        cache.maintain().await;
    }
}

/// How often the GeoIP file is checked for a change.
const GEOIP_CHECK: Duration = Duration::from_secs(60);

/// What the last GeoIP check found, so that only changes are logged.
#[derive(Clone, PartialEq, Eq)]
enum GeoIpState {
    Loaded,
    Missing,
    Failed(String),
}

/// Loads the GeoIP file if it changed (off the runtime threads) and logs
/// what is new since `before`.
async fn refresh_geoip(access: Arc<Access>, before: Option<GeoIpState>) -> GeoIpState {
    let checked = access.clone();
    let refreshed = tokio::task::spawn_blocking(move || checked.geoip().refresh())
        .await
        .unwrap_or_else(|err| Err(err.to_string()));
    let geoip = access.geoip();
    let path = geoip.path().map(|p| p.display().to_string());
    let path = path.as_deref().unwrap_or("");
    let changed = refreshed == Ok(true);
    let now = match refreshed {
        Err(err) => GeoIpState::Failed(err),
        Ok(_) if geoip.is_loaded() => GeoIpState::Loaded,
        Ok(_) => GeoIpState::Missing,
    };
    match &now {
        GeoIpState::Loaded if changed => info!(path, "GeoIP database loaded"),
        _ if before.as_ref() == Some(&now) => {}
        GeoIpState::Loaded => {}
        GeoIpState::Missing => info!(
            path,
            "no GeoIP database: rules with countries do not match until it is there"
        ),
        GeoIpState::Failed(err) => {
            warn!("GeoIP database: {err} (the previous one, if any, stays in use)")
        }
    }
    now
}

/// Reloads the GeoIP database when its file changes.
async fn follow_geoip(access: Arc<Access>, mut state: GeoIpState) {
    let mut tick = crate::ticker(GEOIP_CHECK);
    // The first tick is now; the edge loaded it at start.
    tick.tick().await;
    loop {
        tick.tick().await;
        state = refresh_geoip(access.clone(), Some(state)).await;
    }
}

/// Applies the store's changes whenever its version moves.
async fn follow_store(ctx: Arc<Ctx>) {
    let Control::Store(store) = &ctx.control else {
        return;
    };
    let mut changes = store.subscribe();
    let mut poll = crate::ticker(POLL);
    loop {
        tokio::select! {
            _ = changes.changed() => {}
            _ = poll.tick() => {}
        }
        if let Err(err) = ctx.refresh().await {
            warn!("keeping the previous config: {err}");
        }
    }
}

/// Long-polls the API for changes. While it is unreachable the edge serves
/// what it has.
async fn follow_api(ctx: Arc<Ctx>, api: Arc<RemoteApi>) {
    let mut failures: u32 = 0;
    loop {
        let current = ctx.live.current();
        let store_id = Some(current.store_id.as_str()).filter(|id| !id.is_empty());
        match api.sync(store_id, current.version, SYNC_WAIT).await {
            Ok(update) => {
                if failures > 0 {
                    info!(api = %api.url(), "API reachable again");
                    failures = 0;
                }
                if let Some(update) = update {
                    ctx.install(current.version, update);
                }
            }
            Err(err) => {
                failures += 1;
                if failures == 1 || (err.is_refused() && failures % 10 == 1) {
                    let hint = if err.is_refused() {
                        " (edge deleted or enrolled again elsewhere?)"
                    } else {
                        ""
                    };
                    warn!(
                        api = %api.url(),
                        version = current.version,
                        "cannot sync, serving the last synced config: {err}{hint}"
                    );
                }
                tokio::time::sleep(backoff(failures)).await;
            }
        }
    }
}

/// 1 s, 2 s, 4 s, … up to [`MAX_BACKOFF`] (also the relay's back-offs).
pub(crate) fn backoff(failures: u32) -> Duration {
    Duration::from_secs(1u64 << failures.saturating_sub(1).min(5)).min(MAX_BACKOFF)
}

/// The config saved on disk, if it can be read. A file that cannot (e.g.
/// written by another version) is left to [`first_sync`], which replaces
/// it, so the edge never fails to start over it.
fn saved_config(state: &State) -> Option<SyncUpdate> {
    state.load_edge_config().unwrap_or_else(|err| {
        warn!("saved config unreadable, fetching a new one: {err}");
        None
    })
}

/// The first config of a newly enrolled edge: retries until the API
/// answers (there is nothing to serve before).
async fn first_sync(api: &RemoteApi, state: &State) -> Snapshot {
    let mut failures = 0;
    loop {
        match api.sync(None, 0, Duration::ZERO).await {
            Ok(Some(update)) => {
                if let Err(err) = state.save_edge_config(&update) {
                    warn!("cannot save the config to disk: {err}");
                }
                return Snapshot::default().apply(update);
            }
            Ok(None) => warn!("API sent no config"),
            Err(err) => warn!(api = %api.url(), "no config yet, waiting for the API: {err}"),
        }
        failures += 1;
        tokio::time::sleep(backoff(failures)).await;
    }
}

/// Tells the API about agent sessions (soon after a change, and every
/// [`REPORT_INTERVAL`]) and where agents reach this edge.
async fn report_sessions(ctx: Arc<Ctx>, api: Arc<RemoteApi>) {
    loop {
        if let Err(err) = api.report_sessions(ctx.registry.sessions()).await {
            tracing::debug!("cannot report sessions: {err}");
        }
        // With every report: the API stores it only when it changed.
        if let Err(err) = api.report_listener(ctx.listener.clone()).await {
            tracing::debug!("cannot report where agents reach this edge: {err}");
        }
        tokio::select! {
            _ = ctx.registry.changed() => {
                // Several agents usually connect together.
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            _ = tokio::time::sleep(REPORT_INTERVAL) => {}
        }
    }
}

/// Talks to anasto (the mesh daemon) on every change of the wanted mesh
/// state and every [`REPORT_INTERVAL`]: hands it the state (only the key is
/// asked for while there is none), then reports its public key and the
/// endpoints, on its port, to the store in this process or to the API. The
/// receiver writes only on change. Without a key from anasto (not running,
/// or an unusable hello) nothing is reported: the API keeps what it has.
/// A problem is logged as a warning once, then at debug level until it
/// changes.
async fn run_mesh(ctx: Arc<Ctx>, config: MeshConfig) {
    let mut wanted = ctx.mesh.subscribe();
    let mut accepted: Option<MeshReport> = None;
    let mut last_problem: Option<String> = None;
    loop {
        let desired = wanted.borrow_and_update().clone();
        let problem = match mesh::exchange(&config.socket, desired.as_ref()).await {
            Err(err) => Some(format!("mesh: anasto: {err}")),
            Ok((hello, refused)) => {
                let report = mesh::report(&config, hello.public_key, hello.port);
                let sent = match &ctx.control {
                    Control::Store(store) => store
                        .report_mesh(&local_listener_key(&ctx.pop), &report)
                        .await
                        .map_err(|err| err.to_string()),
                    Control::Remote(api) => api
                        .report_mesh(&report)
                        .await
                        .map(|()| accepted.as_ref() != Some(&report))
                        .map_err(|err| match err.status() {
                            Some(http::StatusCode::NOT_FOUND) => {
                                "the API does not know the mesh yet (too old)".to_owned()
                            }
                            _ => err.to_string(),
                        }),
                };
                match sent {
                    Ok(new) => {
                        if new {
                            info!(
                                endpoint_v6 = report.endpoint_v6.as_deref(),
                                endpoint_v4 = report.endpoint_v4.as_deref(),
                                "mesh: public key reported"
                            );
                        }
                        accepted = Some(report);
                        refused.map(|err| format!("mesh: anasto refused the state: {err}"))
                    }
                    Err(err) => Some(format!("cannot report the mesh key: {err}")),
                }
            }
        };
        match problem {
            Some(problem) if last_problem.as_ref() != Some(&problem) => {
                warn!("{problem}");
                last_problem = Some(problem);
            }
            Some(problem) => debug!("{problem}"),
            None => last_problem = None,
        }
        tokio::select! {
            // A state change reaches anasto without waiting for the interval.
            _ = wanted.changed() => {}
            _ = tokio::time::sleep(REPORT_INTERVAL) => {}
        }
    }
}

impl Ctx {
    /// Takes the minutes before `before` (sessions and what went over the
    /// relay since the last time go to the last one, the relay's peers to
    /// the newest report) and queues them for delivery.
    async fn close_stats(&self, before: i64) {
        for (tunnel, sessions) in self.registry.take_peaks() {
            self.stats.tunnel_sessions(before - 60, tunnel, sessions);
        }
        if let Some(relay) = &self.relay {
            let mut last = self.relay_last.lock().unwrap();
            for now in relay.counts() {
                let delta = now.since(last.get(&now.peer));
                self.stats.relay_at(before - 60, &delta);
                last.insert(now.peer.clone(), now);
            }
        }
        let mut reports = self.stats.take(&self.pop, before);
        if let Some(relay) = &self.relay {
            let peers = relay.peer_states();
            if !peers.is_empty() {
                if reports.is_empty() {
                    // Upserts per key: a report without counts clears none.
                    reports.push(StatsReport {
                        pop: self.pop.clone(),
                        minute: before - 60,
                        ..StatsReport::default()
                    });
                }
                if let Some(newest) = reports.last_mut() {
                    newest.relay_peers = peers;
                }
            }
        }
        let mut pending = self.stats_pending.lock().await;
        keep_stats(&mut pending, reports);
    }

    /// Delivers the queued minutes, oldest first, up to the first failure:
    /// to the store in this process, or to the API.
    async fn deliver_stats(&self) {
        let mut pending = self.stats_pending.lock().await;
        while let Some(report) = pending.front() {
            let result = match &self.control {
                Control::Store(store) => match store.record_stats(report).await {
                    Ok(()) => Ok(()),
                    Err(StoreError::Invalid(reason)) => Err(Undelivered::Refused(reason)),
                    Err(err) => Err(Undelivered::Later(err.to_string())),
                },
                Control::Remote(api) => api.report_stats(report).await.map_err(undelivered),
            };
            if !settle_stats(&mut pending, result) {
                break;
            }
        }
    }
}

/// Why a minute of stats was not delivered.
#[derive(Debug)]
enum Undelivered {
    /// Refused as invalid: drop it, it never goes through.
    Refused(String),
    /// Anything else: keep it for the next round.
    Later(String),
}

fn undelivered(err: RemoteError) -> Undelivered {
    match err.status() {
        Some(http::StatusCode::BAD_REQUEST) => Undelivered::Refused(err.to_string()),
        _ => Undelivered::Later(err.to_string()),
    }
}

/// Adds `reports` to the queue, dropping the oldest beyond [`STATS_KEPT`].
fn keep_stats(pending: &mut VecDeque<StatsReport>, reports: Vec<StatsReport>) {
    pending.extend(reports);
    if pending.len() > STATS_KEPT {
        let dropped = pending.len() - STATS_KEPT;
        pending.drain(..dropped);
        debug!(dropped, "stats: dropped the oldest undelivered minutes");
    }
}

/// After sending the oldest queued report: drops it when stored (or
/// refused); whether to send the next one now.
fn settle_stats(pending: &mut VecDeque<StatsReport>, result: Result<(), Undelivered>) -> bool {
    match result {
        Ok(()) => {}
        Err(Undelivered::Refused(reason)) => {
            let minute = pending.front().map_or(0, |r| r.minute);
            warn!(minute, "stats refused, dropping them: {reason}");
        }
        Err(Undelivered::Later(reason)) => {
            debug!(kept = pending.len(), "stats not delivered: {reason}");
            return false;
        }
    }
    pending.pop_front();
    true
}

/// Every minute (a few seconds after it ends): takes the closed minutes of
/// stats and delivers them. Never more than one attempt per minute.
async fn report_stats(ctx: Arc<Ctx>) {
    loop {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        let into_minute =
            Duration::from_millis(u64::try_from(now.as_millis() % 60_000).unwrap_or(0));
        tokio::time::sleep(Duration::from_secs(60) - into_minute + STATS_GRACE).await;
        ctx.close_stats(this_minute()).await;
        ctx.deliver_stats().await;
    }
}

/// Renews this edge's certificates before they expire: a remote edge's
/// client certificate for the API, then the server certificate (when there
/// is one). Checks at start, then every [`RENEW_CHECK`].
async fn renew(ctx: Arc<Ctx>) {
    loop {
        if let Control::Remote(api) = &ctx.control {
            match api.renew_if_due().await {
                Ok(true) => info!("client certificate for the API renewed"),
                Ok(false) => {}
                Err(err) => warn!("cannot renew the client certificate for the API: {err}"),
            }
        }
        if let Some(identity) = &ctx.server_identity {
            renew_server(&ctx, identity).await;
        }
        tokio::time::sleep(RENEW_CHECK).await;
    }
}

/// Below this much time left, every failed server certificate renewal is
/// a warning.
const SERVER_RENEW_URGENT_SECS: i64 = 30 * 86_400;

/// Why a server certificate renewal failed.
#[derive(Debug, thiserror::Error)]
enum ServerRenewError {
    /// The API has no route for it (404 or 405): it is older than this
    /// edge.
    #[error("the API cannot renew server certificates yet (older than this edge)")]
    Unsupported,
    #[error("{0}")]
    Failed(String),
}

impl From<String> for ServerRenewError {
    fn from(reason: String) -> Self {
        Self::Failed(reason)
    }
}

fn server_renew_error(err: RemoteError) -> ServerRenewError {
    match err.status() {
        Some(http::StatusCode::NOT_FOUND | http::StatusCode::METHOD_NOT_ALLOWED) => {
            ServerRenewError::Unsupported
        }
        _ => ServerRenewError::Failed(err.to_string()),
    }
}

/// [`renew_server_cert`] with its outcome logged.
async fn renew_server(ctx: &Ctx, identity: &tls::ServerIdentity) {
    let now = crate::store::now();
    match renew_server_cert(ctx, identity, now).await {
        Ok(Some(not_after)) => info!(
            not_after,
            days = (not_after - now) / 86_400,
            "server certificate renewed"
        ),
        Ok(None) => {}
        Err(err) => {
            let left = identity
                .chain()
                .first()
                .and_then(pki::not_after)
                .unwrap_or(0)
                - now;
            if renew_failure_is_quiet(&err, left) {
                debug!("cannot renew the server certificate: {err}");
            } else {
                warn!(
                    days_left = left / 86_400,
                    "cannot renew the server certificate: {err}"
                );
            }
        }
    }
}

/// Whether a failed server certificate renewal is only logged at debug
/// level: an API without the route, while there is time left.
fn renew_failure_is_quiet(err: &ServerRenewError, secs_left: i64) -> bool {
    matches!(err, ServerRenewError::Unsupported) && secs_left >= SERVER_RENEW_URGENT_SECS
}

/// Renews the server certificate on its key when it is due: the store
/// here signs for the names in the current certificate, the API for the
/// names this edge enrolled with. The new certificate is checked, written
/// over `edge.pem`, then presented by the next handshakes of the tunnel
/// listener and the relay; connections that are up keep theirs. Its expiry
/// (Unix seconds) when it was renewed.
async fn renew_server_cert(
    ctx: &Ctx,
    identity: &tls::ServerIdentity,
    now: i64,
) -> Result<Option<i64>, ServerRenewError> {
    let edge_ca_pem = ctx
        .live
        .current()
        .cas()
        .map(|cas| cas.edge_ca_pem.clone())
        .ok_or_else(|| "no edge CA".to_owned())?;
    let roots = pki::certs_from_pem(&edge_ca_pem).map_err(|err| format!("edge CA: {err}"))?;
    let (chain, key) = ctx.state.server_identity().map_err(|err| err.to_string())?;
    let current = chain
        .first()
        .ok_or_else(|| "no certificate in edge.pem".to_owned())?;
    if !server_renewal_due(current, &roots, now) {
        return Ok(None);
    }
    let csr = pki::csr_for_key(&key, "mycel edge server").map_err(|err| err.to_string())?;
    let pem = match &ctx.control {
        Control::Store(store) => {
            let cas = store
                .cas()
                .await
                .map_err(|err| err.to_string())?
                .ok_or_else(|| "no CAs in the store".to_owned())?;
            cas.edge
                .issue_server_for_csr(&csr, &pki::dns_names(current))
                .map_err(|err| err.to_string())?
        }
        Control::Remote(api) => api.renew_server(&csr).await.map_err(server_renew_error)?,
    };
    let renewed = check_renewed(current, &pem, roots)?;
    let not_after = pki::not_after(&renewed[0]).unwrap_or(0);
    ctx.state
        .replace_server_cert(&pem)
        .map_err(|err| err.to_string())?;
    let presented = with_edge_ca(renewed, &edge_ca_pem).map_err(|err| err.to_string())?;
    if let Err(err) = identity.set(presented, key) {
        tracing::error!(
            "the renewed server certificate is in edge.pem but cannot be used: {err}; the \
             listeners present the previous one until a restart"
        );
    }
    Ok(Some(not_after))
}

/// Whether the server certificate `cert` is due for renewal: less than
/// [`pki::SERVER_RENEW_DAYS`] left (or no expiry readable), unless it lasts
/// as long as the edge CA (`roots`) already, as a renewal cannot end later.
fn server_renewal_due(cert: &CertificateDer<'_>, roots: &[CertificateDer<'_>], now: i64) -> bool {
    let Some(not_after) = pki::not_after(cert) else {
        return true;
    };
    let ca_end = roots.iter().filter_map(pki::not_after).max();
    not_after - now < pki::SERVER_RENEW_DAYS * 86_400 && ca_end.is_none_or(|end| not_after < end)
}

/// The chain of a renewed server certificate `pem` when it may replace
/// `current`: it chains to the edge CA (`roots`), is made for server auth,
/// is valid now, is on the same key and ends later.
fn check_renewed(
    current: &CertificateDer<'_>,
    pem: &str,
    roots: Vec<CertificateDer<'static>>,
) -> Result<Vec<CertificateDer<'static>>, String> {
    let chain = pki::certs_from_pem(pem)
        .map_err(|err| format!("the renewed server certificate does not parse: {err}"))?;
    tls::verify_server(roots, &chain)
        .map_err(|err| format!("the renewed server certificate is not valid: {err}"))?;
    let Some(leaf) = chain.first() else {
        return Err("no renewed server certificate".into());
    };
    if !pki::same_key(current, leaf) {
        return Err("the renewed server certificate is for another key".into());
    }
    if pki::not_after(leaf) <= pki::not_after(current) {
        return Err("the renewed server certificate does not last longer".into());
    }
    Ok(chain)
}

/// `chain` with the edge CA appended: agents with a tunnel token find the
/// edge CA by its fingerprint in the chain.
fn with_edge_ca(
    mut chain: Vec<CertificateDer<'static>>,
    edge_ca_pem: &str,
) -> Result<Vec<CertificateDer<'static>>, pki::PkiError> {
    for ca in pki::certs_from_pem(edge_ca_pem)? {
        if !chain.contains(&ca) {
            chain.push(ca);
        }
    }
    Ok(chain)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minute(n: i64) -> StatsReport {
        StatsReport {
            pop: "pop-b".into(),
            minute: n * 60,
            ..StatsReport::default()
        }
    }

    fn api_error(status: http::StatusCode) -> RemoteError {
        RemoteError::Client(ClientError::Api {
            status,
            code: "x".into(),
            message: "x".into(),
        })
    }

    /// Minutes the API did not take stay queued (up to [`STATS_KEPT`], the
    /// oldest go) and end the round.
    #[test]
    fn undelivered_minutes_stay_queued() {
        let mut pending = VecDeque::new();
        keep_stats(&mut pending, (0..10).map(minute).collect());
        let not_found = undelivered(api_error(http::StatusCode::NOT_FOUND));
        assert!(matches!(not_found, Undelivered::Later(_)));
        assert!(!settle_stats(&mut pending, Err(not_found)));
        assert_eq!(pending.len(), 10);

        keep_stats(&mut pending, (10..100).map(minute).collect());
        assert_eq!(pending.len(), STATS_KEPT);
        assert_eq!(pending.front().unwrap().minute, 40 * 60, "oldest dropped");
        assert_eq!(pending.back().unwrap().minute, 99 * 60);

        // Unreachable: kept too.
        let down = undelivered(RemoteError::Other("connection refused".into()));
        assert!(!settle_stats(&mut pending, Err(down)));
        assert_eq!(pending.len(), STATS_KEPT);
        let busy = undelivered(api_error(http::StatusCode::SERVICE_UNAVAILABLE));
        assert!(matches!(busy, Undelivered::Later(_)));

        // Refused as invalid: dropped, the next one goes.
        let refused = undelivered(api_error(http::StatusCode::BAD_REQUEST));
        assert!(settle_stats(&mut pending, Err(refused)));
        assert_eq!(pending.front().unwrap().minute, 41 * 60);

        assert!(settle_stats(&mut pending, Ok(())));
        assert_eq!(pending.len(), STATS_KEPT - 2);
    }

    fn first_cert(pem: &str) -> CertificateDer<'static> {
        pki::certs_from_pem(pem).unwrap().remove(0)
    }

    /// A server certificate is due with less than `SERVER_RENEW_DAYS` left,
    /// also once expired, but not while it ends with the edge CA.
    #[test]
    fn server_certificate_due_for_renewal() {
        let ca = pki::Ca::generate("test edge CA").unwrap();
        let roots = vec![ca.cert_der().clone()];
        let names = ["edge.test".to_owned()];
        let now = crate::store::now();
        let fresh = first_cert(&ca.issue_server(&names).unwrap().0);
        assert!(!server_renewal_due(&fresh, &roots, now));
        let short = first_cert(&ca.issue_server_for_days(&names, 10).unwrap().0);
        assert!(server_renewal_due(&short, &roots, now));
        let expired = first_cert(&ca.issue_server_for_days(&names, -1).unwrap().0);
        assert!(server_renewal_due(&expired, &roots, now));
        // A day more and a day less than the threshold left.
        let left = |days| {
            let end = pki::not_after(&fresh).unwrap();
            end - (pki::SERVER_RENEW_DAYS + days) * 86_400
        };
        assert!(!server_renewal_due(&fresh, &roots, left(1)));
        assert!(server_renewal_due(&fresh, &roots, left(-1)));
        assert!(server_renewal_due(
            &CertificateDer::from(vec![1, 2, 3]),
            &roots,
            now
        ));
        // Ends with the CA: a renewal cannot do better.
        let clamped = first_cert(&ca.issue_server_for_days(&names, 10_000).unwrap().0);
        let ca_end = pki::not_after(ca.cert_der()).unwrap();
        assert!(!server_renewal_due(&clamped, &roots, ca_end - 86_400));
        assert!(server_renewal_due(&clamped, &[], ca_end - 86_400));
    }

    /// A renewed server certificate is taken only from the edge CA, for
    /// server auth, valid, on the same key and lasting longer.
    #[test]
    fn renewed_server_certificate_is_checked() {
        let ca = pki::Ca::generate("test edge CA").unwrap();
        let roots = vec![ca.cert_der().clone()];
        let names = ["edge.test".to_owned()];
        let (current, key) = ca.issue_server_for_days(&names, 10).unwrap();
        let current = first_cert(&current);
        let csr = pki::csr_for_key(&pki::key_from_pem(&key).unwrap(), "edge").unwrap();

        let good = ca.issue_server_for_csr(&csr, &names).unwrap();
        let chain = check_renewed(&current, &good, roots.clone()).unwrap();
        assert_eq!(chain, pki::certs_from_pem(&good).unwrap());

        let other_ca = pki::Ca::generate("another CA").unwrap();
        let foreign = other_ca.issue_server_for_csr(&csr, &names).unwrap();
        assert!(check_renewed(&current, &foreign, roots.clone()).is_err());
        let other_key = ca.issue_server(&names).unwrap().0;
        let err = check_renewed(&current, &other_key, roots.clone()).unwrap_err();
        assert!(err.contains("another key"), "{err}");
        let expired = ca.issue_server_for_csr_days(&csr, &names, -1).unwrap();
        assert!(check_renewed(&current, &expired, roots.clone()).is_err());
        let shorter = ca.issue_server_for_csr_days(&csr, &names, 5).unwrap();
        let err = check_renewed(&current, &shorter, roots.clone()).unwrap_err();
        assert!(err.contains("longer"), "{err}");
        let client = ca.issue_edge_client(&csr, Uuid::new_v4()).unwrap();
        assert!(check_renewed(&current, &client, roots.clone()).is_err());
        assert!(check_renewed(&current, "", roots).is_err());
    }

    /// The presented chain keeps the edge CA once, after the certificate.
    #[test]
    fn presented_chain_has_the_edge_ca() {
        let ca = pki::Ca::generate("test edge CA").unwrap();
        let leaf = pki::certs_from_pem(&ca.issue_server(&["edge.test".into()]).unwrap().0).unwrap();
        let chain = with_edge_ca(leaf.clone(), ca.cert_pem()).unwrap();
        assert_eq!(chain, vec![leaf[0].clone(), ca.cert_der().clone()]);
        assert_eq!(with_edge_ca(chain.clone(), ca.cert_pem()).unwrap(), chain);
    }

    /// An API without the route is quiet until 30 days are left; any other
    /// failure is a warning.
    #[test]
    fn server_renewal_failures_are_quiet_only_on_an_old_api() {
        let plenty = 100 * 86_400;
        let unsupported = ServerRenewError::Unsupported;
        assert!(renew_failure_is_quiet(&unsupported, plenty));
        assert!(!renew_failure_is_quiet(&unsupported, 29 * 86_400));
        assert!(!renew_failure_is_quiet(&unsupported, -86_400));
        let failed = ServerRenewError::Failed("down".into());
        assert!(!renew_failure_is_quiet(&failed, plenty));

        for status in [
            http::StatusCode::NOT_FOUND,
            http::StatusCode::METHOD_NOT_ALLOWED,
        ] {
            let err = server_renew_error(api_error(status));
            assert!(matches!(err, ServerRenewError::Unsupported), "{status}");
        }
        for err in [
            api_error(http::StatusCode::BAD_REQUEST),
            api_error(http::StatusCode::UNAUTHORIZED),
            api_error(http::StatusCode::SERVICE_UNAVAILABLE),
            RemoteError::Other("connection refused".into()),
        ] {
            let err = server_renew_error(err);
            assert!(matches!(err, ServerRenewError::Failed(_)), "{err}");
        }
    }

    /// An `edge-config.json` that does not parse (damaged, or from another
    /// version) means a fresh sync, never a failed start.
    #[test]
    fn unreadable_saved_config_means_a_fresh_sync() {
        let state = State::new(std::env::temp_dir().join(format!("mycel-edge-{}", Uuid::new_v4())));
        assert_eq!(saved_config(&state), None, "nothing saved yet");

        let update = SyncUpdate {
            store_id: "s".into(),
            version: 7,
            full: true,
            sites: vec![crate::sync::SyncSite {
                id: Uuid::nil(),
                owner: "o".into(),
                name: "n".into(),
                hostnames: vec!["n.example.com".into()],
                origin: Some(crate::sync::SyncOrigin::Http("127.0.0.1:1".into())),
                origin_tls: Default::default(),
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
            }],
            ..SyncUpdate::default()
        };
        state.save_edge_config(&update).unwrap();
        assert_eq!(saved_config(&state), Some(update));

        std::fs::write(
            state.dir().join(crate::state::EDGE_CONFIG),
            "{\"store_id\": 1",
        )
        .unwrap();
        assert_eq!(saved_config(&state), None);
        std::fs::remove_dir_all(state.dir()).unwrap();
    }
}
