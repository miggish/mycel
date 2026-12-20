//! The daemon: `mycel` without a command.

use std::io::IsTerminal;

use mycel::{
    Config, Edge,
    api::{Api, ApiServer, InfoEdges},
    config::{Role, join_addrs},
    store::{Branding, Store, ZoneCertsSwitch},
};
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

use crate::cli::{
    args::{Args, LogFormat},
    local::load_config,
};

/// The API over `store` with this node's settings. The DNS-01 challenge
/// zone comes from `[acme.dns01]`. The certificate status follows this
/// node's `[acme] zone_certs` when it has `[acme]` (it runs the issuer),
/// otherwise the issuer's as noted in the store. Owner defaults, the
/// public addresses and the branding come from `[owners]`, `[public]`,
/// `operator` and `help_url`.
pub(crate) fn api_for(config: &Config, store: Store) -> Api {
    let dns01_zone = config
        .acme
        .as_ref()
        .and_then(|acme| acme.dns01.as_ref())
        .map(|d| d.zone());
    let zone_certs = match &config.acme {
        Some(acme) => ZoneCertsSwitch::Local(acme.zone_certs),
        None => ZoneCertsSwitch::Issuer,
    };
    Api::new(store)
        .with_state(config.state())
        .with_public_endpoint(config.tunnel.public_endpoint.clone())
        .with_dns01_zone(dns01_zone)
        .with_zone_certs(zone_certs)
        .with_pages_limits(pages_limits(config))
        .with_owner_defaults(config.owners.clone())
        .with_public(InfoEdges {
            ipv4: config.public.ipv4.clone(),
            ipv6: config.public.ipv6.clone(),
            target_zone: config.public.target_zone(),
        })
        .with_branding(Branding {
            operator: config.operator.clone(),
            help_url: config.help_url.clone(),
        })
}

/// Exit status of a daemon whose store was migrated down under it: the
/// systemd unit does not restart on it (`RestartPreventExitStatus=`), since
/// a restarted mycel would migrate the store up again.
pub(crate) const STORE_LOST_STATUS: u8 = 3;

/// Why the daemon stopped with an error.
pub(crate) enum DaemonError {
    Failed(String),
    /// The store was migrated down under it.
    StoreLost(String),
}

impl From<String> for DaemonError {
    fn from(err: String) -> Self {
        Self::Failed(err)
    }
}

pub(crate) fn run_daemon(args: &Args) -> Result<(), DaemonError> {
    init_logging(args.log_format);
    let config = load_config(args)?;
    let runtime =
        tokio::runtime::Runtime::new().map_err(|err| format!("cannot start the runtime: {err}"))?;
    runtime.block_on(async {
        match config.role {
            Role::Edge => Ok(run_remote_edge(&config).await?),
            Role::All | Role::Api => run_with_store(&config).await,
        }
    })
}

/// The bound addresses, or `off` without any.
fn addrs_or_off(addrs: &[std::net::SocketAddr]) -> String {
    match addrs.is_empty() {
        true => "off".into(),
        false => join_addrs(addrs),
    }
}

fn fail(err: impl ToString) -> String {
    let err = err.to_string();
    error!("{err}");
    err
}

/// A remote edge: serves, follows the API, no store and no API of its own.
async fn run_remote_edge(config: &Config) -> Result<(), String> {
    let edge = Edge::start_remote(config).await.map_err(fail)?;
    info!(
        pop = %config.pop,
        http = join_addrs(&edge.http_addrs),
        https = join_addrs(&edge.https_addrs),
        http3 = addrs_or_off(&edge.http3_addrs),
        tunnel = addrs_or_off(&edge.tunnel_addrs),
        api = config.sync.as_ref().map_or("", |s| s.api.as_str()),
        version = edge.version(),
        "edge running (remote)"
    );
    shutdown_signal().await;
    info!("shutting down");
    edge.shutdown().await;
    Ok(())
}

/// `role = "all"` (edge + API) or `"api"` (API only).
async fn run_with_store(config: &Config) -> Result<(), DaemonError> {
    let store = config.open_store().await.map_err(fail)?;
    // Edges show the branding the store holds; if this write fails, the
    // stored one stays.
    if let Err(err) = store
        .set_branding(&config.operator, config.help_url.as_deref())
        .await
    {
        error!("cannot store the branding (operator, help_url): {err}");
    }
    let backend = store.backend();
    let lost = store.subscribe_lost();
    let pruning = tokio::spawn(prune_stats(store.clone()));
    let pages_gc = tokio::spawn(collect_pages(store.clone(), pages_limits(config)));
    let usage = tokio::spawn(rollup_usage(store.clone()));
    let edge = match config.role.runs_edge() {
        true => Some(Edge::start(config, store.clone()).await.map_err(fail)?),
        false => None,
    };
    let stop_edge = |edge: Option<Edge>| async move {
        if let Some(edge) = edge {
            edge.shutdown().await;
        }
    };
    let issuer = match &config.acme {
        Some(acme) => {
            let issuer = mycel::acme::check_files(acme)
                .and_then(|()| mycel::acme::Issuer::new(store.clone(), acme));
            match issuer {
                Ok(issuer) => Some(tokio::spawn(issuer.run())),
                Err(err) => {
                    stop_edge(edge).await;
                    return Err(fail(err).into());
                }
            }
        }
        None => None,
    };
    let mut api = api_for(config, store);
    if let Some(edge) = &edge {
        api = api.with_registry(edge.registry());
    }
    let health = tokio::spawn(api.clone().watch_tunnel_health());
    let server = match ApiServer::start(api, &config.api, &config.socket_path()).await {
        Ok(server) => server,
        Err(err) => {
            health.abort();
            if let Some(issuer) = &issuer {
                issuer.abort();
            }
            stop_edge(edge).await;
            return Err(fail(err).into());
        }
    };
    let off = || "off".to_owned();
    info!(
        pop = %config.pop,
        role = config.role.as_str(),
        http = edge.as_ref().map_or_else(off, |e| join_addrs(&e.http_addrs)),
        https = edge.as_ref().map_or_else(off, |e| join_addrs(&e.https_addrs)),
        http3 = edge.as_ref().map_or_else(off, |e| addrs_or_off(&e.http3_addrs)),
        acme = config.acme.as_ref().map_or("off", |a| a.directory_url()),
        tunnel = edge.as_ref().map_or_else(off, |e| addrs_or_off(&e.tunnel_addrs)),
        api_socket = %server.socket().display(),
        api = addrs_or_off(&server.tcp_addrs),
        store = ?backend,
        "mycel running"
    );
    // A store migrated down under it stops the daemon with an error.
    let lost = tokio::select! {
        () = shutdown_signal() => None,
        why = store_lost(lost) => Some(why),
    };
    info!("shutting down");
    pruning.abort();
    pages_gc.abort();
    usage.abort();
    health.abort();
    if let Some(issuer) = &issuer {
        issuer.abort();
    }
    server.shutdown();
    stop_edge(edge).await;
    lost.map_or(Ok(()), |why| Err(DaemonError::StoreLost(why)))
}

/// Drops old traffic counts and events, at the start and every hour.
async fn prune_stats(store: Store) {
    let mut tick = mycel::ticker(std::time::Duration::from_secs(3600));
    loop {
        tick.tick().await;
        match store.prune_stats(mycel::store::now()).await {
            Ok(0) => {}
            Ok(pruned) => tracing::debug!(pruned, "old stats pruned"),
            Err(err) => warn!("cannot prune old stats: {err}"),
        }
        match store.prune_events(mycel::store::now()).await {
            Ok(0) => {}
            Ok(pruned) => tracing::debug!(pruned, "old events pruned"),
            Err(err) => warn!("cannot prune old events: {err}"),
        }
    }
}

/// Drops old Pages versions, unused uploads and unused bodies, at the start
/// and every hour.
async fn collect_pages(store: Store, limits: mycel::api::PagesLimits) {
    let mut tick = mycel::ticker(std::time::Duration::from_secs(3600));
    loop {
        tick.tick().await;
        match store.pages_gc(mycel::store::now(), &limits).await {
            Ok(gc) if gc == Default::default() => {}
            Ok(gc) => info!(
                versions = gc.versions,
                uploads = gc.blobs,
                bodies = gc.bodies,
                "old Pages data removed"
            ),
            Err(err) => warn!("cannot clean up Pages: {err}"),
        }
    }
}

/// Sums the delivered bytes per site and day (usage). The first run covers
/// every day the hourly rows hold and is retried every 15 minutes until it
/// succeeds; after that, every 15 minutes it sums today and the
/// [`ROLLUP_DAYS`](mycel::store::ROLLUP_DAYS) days before.
async fn rollup_usage(store: Store) {
    let mut tick = mycel::ticker(std::time::Duration::from_secs(900));
    let mut backfilled = false;
    loop {
        tick.tick().await;
        let now = mycel::store::now();
        let result = match backfilled {
            true => store.rollup_usage(now).await,
            false => store.backfill_usage(now).await,
        };
        match result {
            Ok(rows) => {
                tracing::debug!(rows, backfill = !backfilled, "usage summed");
                backfilled = true;
            }
            Err(err) => warn!("cannot sum the usage: {err}"),
        }
    }
}

/// Why the store was lost to this process (migrated down under it, see
/// [`Store::subscribe_lost`]); never resolves if that cannot happen.
async fn store_lost(mut lost: tokio::sync::watch::Receiver<Option<String>>) -> String {
    match lost.wait_for(Option::is_some).await {
        Ok(why) => why.clone().unwrap_or_default(),
        Err(_) => std::future::pending().await,
    }
}

async fn shutdown_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    let mut term = signal(SignalKind::terminate()).expect("SIGTERM handler");
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
    }
}

fn init_logging(format: LogFormat) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let builder = tracing_subscriber::fmt().with_env_filter(filter);
    match format {
        LogFormat::Text => builder
            .with_ansi(std::io::stderr().is_terminal())
            .with_writer(std::io::stderr)
            .init(),
        LogFormat::Json => builder.json().with_writer(std::io::stderr).init(),
    }
}

fn pages_limits(config: &Config) -> mycel::api::PagesLimits {
    let pages = &config.pages;
    mycel::api::PagesLimits {
        max_file_size: pages.max_file_size.0,
        max_files: pages.max_files,
        keep_versions: pages.keep_versions,
        uncommitted_ttl: i64::try_from(pages.uncommitted_ttl.0).unwrap_or(i64::MAX),
        max_stored_per_owner: pages.max_stored_per_owner.0,
    }
}
