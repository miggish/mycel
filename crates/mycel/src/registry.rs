//! Agent sessions connected to this edge, per tunnel, and how healthy each
//! connector looks from here: what the agent reports about its local
//! services and a back-off after failed requests.
//! Picking a session prefers healthy connectors but never refuses to pick
//! when none is (fail open).

use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use mycel_api::types::tunnels::SessionHealth;
use mycel_tunnel::{
    conn::Connection,
    frame::{HealthReport, Held},
    pki,
    tls::MAX_UPGRADED_STREAMS,
};
use rustls::pki_types::CertificateDer;
use tokio::sync::watch;
use uuid::Uuid;

use crate::sync::{AgentInfo, SessionInfo};

/// First back-off of a connector whose origin failed; it doubles with each
/// failure in a row, up to [`MAX_BACKOFF`].
pub const MIN_BACKOFF: Duration = Duration::from_secs(10);
pub const MAX_BACKOFF: Duration = Duration::from_secs(60);
/// Most ingress rules of a health report the edge keeps.
const MAX_HEALTH_RULES: usize = 256;

/// One agent connection that passed `Hello`.
#[derive(Debug)]
pub struct Session {
    pub id: Uuid,
    pub tunnel_id: Uuid,
    pub connector_id: Uuid,
    pub conn: Connection,
    /// Index of the connection among the agent's connections to this edge.
    pub conn_index: u8,
    /// What the agent reported about itself.
    pub agent: AgentInfo,
    /// The agent's address, from the connection.
    pub remote_addr: SocketAddr,
    /// Unix seconds.
    pub connected_at: i64,
    inflight: AtomicUsize,
    /// Upgraded connections (WebSockets) on it, and handshakes under way.
    upgrades: AtomicUsize,
    /// The agent's last report, while some rule fails.
    health: Mutex<Option<Arc<HealthReport>>>,
    /// The agent's client certificate: the one it presented, or the one it
    /// renewed to on this session. `None` without one (tests).
    cert: Mutex<Option<CertificateDer<'static>>>,
}

impl Session {
    pub fn new(
        tunnel_id: Uuid,
        connector_id: Uuid,
        conn_index: u8,
        agent: AgentInfo,
        conn: Connection,
    ) -> Self {
        let remote = conn.remote_address();
        let cert = conn
            .peer_certificates()
            .and_then(|chain| chain.into_iter().next());
        Self {
            id: Uuid::new_v4(),
            tunnel_id,
            connector_id,
            conn_index,
            agent,
            // An IPv4 agent on a dual-stack socket shows as ::ffff:a.b.c.d.
            remote_addr: SocketAddr::new(remote.ip().to_canonical(), remote.port()),
            connected_at: crate::store::now(),
            conn,
            inflight: AtomicUsize::new(0),
            upgrades: AtomicUsize::new(0),
            health: Mutex::default(),
            cert: Mutex::new(cert),
        }
    }

    /// The agent's client certificate on this session, for its renewal.
    pub fn cert(&self) -> Option<CertificateDer<'static>> {
        self.cert.lock().unwrap().clone()
    }

    /// Expiry of [`Session::cert`], Unix seconds; `0` when unknown.
    pub fn cert_not_after(&self) -> i64 {
        self.cert
            .lock()
            .unwrap()
            .as_ref()
            .and_then(pki::not_after)
            .unwrap_or(0)
    }

    pub fn inflight(&self) -> usize {
        self.inflight.load(Ordering::Relaxed)
    }

    /// Upgraded connections on it, and upgrade handshakes under way.
    pub fn upgrades(&self) -> usize {
        self.upgrades.load(Ordering::Relaxed)
    }

    /// Whether the agent's service for `host` and `path` passes its check
    /// (as far as the agent reported).
    fn healthy_for(&self, host: &str, path: &str) -> bool {
        self.health
            .lock()
            .unwrap()
            .as_ref()
            .is_none_or(|report| report.healthy_for(host, path))
    }

    /// The failing rules, for people.
    fn failing(&self) -> Vec<String> {
        self.health
            .lock()
            .unwrap()
            .as_ref()
            .map_or_else(Vec::new, |report| {
                report
                    .rules
                    .iter()
                    .filter(|rule| !rule.healthy)
                    .map(|rule| rule.describe())
                    .collect()
            })
    }
}

/// Counts a request as in flight on its session until dropped; an upgrade
/// also as an upgraded connection, from the pick on (a handshake holds its
/// place, so racing handshakes stay within [`MAX_UPGRADED_STREAMS`]).
#[derive(Debug)]
pub struct InflightGuard {
    session: Arc<Session>,
    upgrade: bool,
}

impl InflightGuard {
    /// The upgrade did not happen (the origin answered without a 101):
    /// its place goes back, the request stays in flight.
    pub fn no_upgrade(&mut self) {
        if std::mem::take(&mut self.upgrade) {
            self.session.upgrades.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

impl Drop for InflightGuard {
    fn drop(&mut self) {
        self.session.inflight.fetch_sub(1, Ordering::Relaxed);
        if self.upgrade {
            self.session.upgrades.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

/// What a request needs from a session, and where it should rather not go.
#[derive(Debug, Clone, Copy)]
pub struct Want<'a> {
    /// An upgrade: needs a session with room for one more upgraded
    /// connection.
    pub upgrade: bool,
    /// Lowercase, without port, and the path without query: which of the
    /// agent's services it goes to (its health).
    pub host: &'a str,
    pub path: &'a str,
    /// Never this connector (its origin was unreachable).
    pub not_connector: Option<Uuid>,
    /// Never this session (it broke), and preferably a session of another
    /// connector than this session's: `(session, connector)`.
    pub not_session: Option<(Uuid, Uuid)>,
}

impl<'a> Want<'a> {
    pub fn new(host: &'a str, path: &'a str) -> Self {
        Self {
            upgrade: false,
            host,
            path,
            not_connector: None,
            not_session: None,
        }
    }
}

/// Skipped after failures, until `until`.
#[derive(Debug, Clone, Copy)]
struct Backoff {
    until: Instant,
    delay: Duration,
}

/// Passive health: what failed lately is skipped (see [`MIN_BACKOFF`]) until
/// it works again. The registry keys it by connector; origin failover keys
/// it by site and origin.
#[derive(Debug)]
pub struct Backoffs<K>(Mutex<HashMap<K, Backoff>>);

impl<K> Default for Backoffs<K> {
    fn default() -> Self {
        Self(Mutex::default())
    }
}

impl<K: Eq + std::hash::Hash + Clone> Backoffs<K> {
    /// `key` failed; `true` if it was not in back-off before. A back-off
    /// that ended more than [`MAX_BACKOFF`] ago is forgotten: the next
    /// one starts at [`MIN_BACKOFF`] again.
    pub fn fail(&self, key: &K) -> bool {
        let mut backoff = self.0.lock().unwrap();
        let now = Instant::now();
        let (delay, was_active) = match backoff.get(key) {
            Some(b) if now.saturating_duration_since(b.until) <= MAX_BACKOFF => {
                ((b.delay * 2).min(MAX_BACKOFF), b.until > now)
            }
            _ => (MIN_BACKOFF, false),
        };
        backoff.insert(
            key.clone(),
            Backoff {
                until: now + delay,
                delay,
            },
        );
        !was_active
    }

    /// `key` works: no more back-off. `true` if it had one.
    pub fn clear(&self, key: &K) -> bool {
        self.0.lock().unwrap().remove(key).is_some()
    }

    /// Whether `key` is skipped now.
    pub fn active(&self, key: &K) -> bool {
        self.0
            .lock()
            .unwrap()
            .get(key)
            .is_some_and(|b| b.until > Instant::now())
    }

    /// What is skipped now, and until when.
    pub fn all_active(&self) -> HashMap<K, Instant> {
        let now = Instant::now();
        self.0
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, b)| b.until > now)
            .map(|(key, b)| (key.clone(), b.until))
            .collect()
    }

    #[cfg(test)]
    fn delay(&self, key: &K) -> Option<Duration> {
        self.0.lock().unwrap().get(key).map(|b| b.delay)
    }

    /// Moves `key`'s back-off `by` into the past.
    #[cfg(test)]
    fn age(&self, key: &K, by: Duration) {
        if let Some(b) = self.0.lock().unwrap().get_mut(key) {
            b.until = b.until.checked_sub(by).unwrap();
        }
    }
}

#[derive(Debug)]
pub struct Registry {
    /// This edge's PoP.
    pop: String,
    sessions: Mutex<HashMap<Uuid, Vec<Arc<Session>>>>,
    /// Connectors whose origin failed lately (passive health).
    backoff: Backoffs<Uuid>,
    /// The most sessions per tunnel since [`Registry::take_peaks`] (stats).
    peaks: Mutex<HashMap<Uuid, usize>>,
    /// Fires when a session comes or goes, or its health or certificate
    /// changes (session reports to the API). Wakes one waiter only.
    changed: tokio::sync::Notify,
    /// Counts every session that comes or goes, for any number of waiters
    /// (relay peers learn the holders from it, see [`Registry::subscribe`]).
    generation: watch::Sender<u64>,
}

impl Registry {
    pub fn new(pop: &str) -> Self {
        Self {
            pop: pop.to_owned(),
            sessions: Mutex::default(),
            backoff: Backoffs::default(),
            peaks: Mutex::default(),
            changed: tokio::sync::Notify::new(),
            generation: watch::Sender::new(0),
        }
    }

    /// Sees every change of the sessions (a new generation), unlike
    /// [`Registry::changed`], which wakes one waiter.
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.generation.subscribe()
    }

    /// Wakes the waiters after a session came or went. `send_modify`: it
    /// stores the value also while no one subscribed.
    fn bump(&self) {
        self.changed.notify_one();
        self.generation.send_modify(|n| *n = n.wrapping_add(1));
    }

    pub fn pop(&self) -> &str {
        &self.pop
    }

    pub fn add(&self, session: Arc<Session>) {
        let tunnel_id = session.tunnel_id;
        let mut sessions = self.sessions.lock().unwrap();
        let list = sessions.entry(tunnel_id).or_default();
        list.push(session);
        let count = list.len();
        drop(sessions);
        let mut peaks = self.peaks.lock().unwrap();
        let peak = peaks.entry(tunnel_id).or_default();
        *peak = (*peak).max(count);
        drop(peaks);
        self.bump();
    }

    /// The most sessions per tunnel at once since the last call (at least
    /// the current ones); starts over from the current ones.
    pub fn take_peaks(&self) -> HashMap<Uuid, usize> {
        let current = self.counts();
        let mut peaks = self.peaks.lock().unwrap();
        let mut taken = std::mem::replace(&mut *peaks, current.clone());
        for (tunnel, count) in current {
            let peak = taken.entry(tunnel).or_default();
            *peak = (*peak).max(count);
        }
        taken.retain(|_, n| *n > 0);
        taken
    }

    /// Waits for the next session to come or go, or a change of health.
    pub async fn changed(&self) {
        self.changed.notified().await;
    }

    /// Sessions per tunnel.
    fn counts(&self) -> HashMap<Uuid, usize> {
        self.sessions
            .lock()
            .unwrap()
            .iter()
            .map(|(id, list)| (*id, list.len()))
            .collect()
    }

    /// Every session, in detail (session reports, connectors).
    pub fn sessions(&self) -> Vec<SessionInfo> {
        let mut health = self.health();
        self.sessions
            .lock()
            .unwrap()
            .values()
            .flatten()
            .map(|s| SessionInfo {
                id: s.id,
                tunnel_id: s.tunnel_id,
                connector_id: s.connector_id,
                pop: self.pop.clone(),
                remote_addr: s.remote_addr,
                connected_at: s.connected_at,
                conn_index: s.conn_index,
                agent: s.agent.clone(),
                health: health.remove(&s.id).unwrap_or_default(),
                cert_not_after: s.cert_not_after(),
            })
            .collect()
    }

    pub fn remove(&self, session: &Session) {
        let mut sessions = self.sessions.lock().unwrap();
        if let Some(list) = sessions.get_mut(&session.tunnel_id) {
            list.retain(|s| s.id != session.id);
            if list.is_empty() {
                sessions.remove(&session.tunnel_id);
            }
        }
        let connector_left = sessions
            .values()
            .flatten()
            .any(|s| s.connector_id == session.connector_id);
        if !connector_left {
            self.backoff.clear(&session.connector_id);
        }
        drop(sessions);
        self.bump();
    }

    /// The tunnels with sessions here, for relay peers: per tunnel the
    /// distinct agents (connector IDs) and the sessions.
    pub fn holders(&self) -> Vec<Held> {
        let sessions = self.sessions.lock().unwrap();
        let mut held: Vec<Held> = sessions
            .iter()
            .filter(|(_, list)| !list.is_empty())
            .map(|(tunnel_id, list)| {
                let connectors: HashSet<Uuid> = list.iter().map(|s| s.connector_id).collect();
                Held {
                    tunnel_id: *tunnel_id,
                    connectors: u32::try_from(connectors.len()).unwrap_or(u32::MAX),
                    sessions: u32::try_from(list.len()).unwrap_or(u32::MAX),
                }
            })
            .collect();
        // The same set in the same order: a peer's log and tests compare it.
        held.sort_by_key(|h| h.tunnel_id);
        held
    }

    /// The agent's report on its services.
    pub fn set_health(&self, session: &Session, mut report: HealthReport) {
        report.rules.truncate(MAX_HEALTH_RULES);
        let report = (!report.all_healthy()).then(|| Arc::new(report));
        let mut health = session.health.lock().unwrap();
        if *health != report {
            *health = report;
            drop(health);
            // Not a new generation: relay peers learn sessions, not health.
            self.changed.notify_one();
        }
    }

    /// The agent renewed its certificate on `session`: later renewals there
    /// go by the new one, and the session reports show its expiry.
    pub fn set_cert(&self, session: &Session, cert: CertificateDer<'static>) {
        *session.cert.lock().unwrap() = Some(cert);
        // Not a new generation: relay peers learn sessions, not certificates.
        self.changed.notify_one();
    }

    /// The origin behind `connector` failed (unreachable, or no answer in
    /// time): skip it for a while. Not for a connector without a session
    /// here any more: its back-off would outlive it, and the agent would
    /// come back backed off.
    pub fn failed(&self, connector: Uuid) {
        // Under the sessions' lock, as in `remove`: a removal in between
        // would leave the back-off behind.
        let sessions = self.sessions.lock().unwrap();
        if !sessions
            .values()
            .flatten()
            .any(|s| s.connector_id == connector)
        {
            return;
        }
        let new = self.backoff.fail(&connector);
        drop(sessions);
        if new {
            self.changed.notify_one();
        }
    }

    /// The origin behind `connector` answered: no more back-off.
    pub fn succeeded(&self, connector: Uuid) {
        if self.backoff.clear(&connector) {
            self.changed.notify_one();
        }
    }

    /// Each session's health as this edge sees it, by session ID.
    pub fn health(&self) -> HashMap<Uuid, SessionHealth> {
        let backoff = self.backoff.all_active();
        let (now, unix_now) = (Instant::now(), crate::store::now());
        self.sessions
            .lock()
            .unwrap()
            .values()
            .flatten()
            .map(|s| {
                let backoff_until = backoff.get(&s.connector_id).map(|until| {
                    let left = until.saturating_duration_since(now).as_secs_f64().ceil();
                    unix_now + left as i64
                });
                let health = SessionHealth {
                    failing: s.failing(),
                    backoff_until,
                };
                (s.id, health)
            })
            .collect()
    }

    /// The session of `tunnel_id` for a request to any service, as
    /// [`Registry::pick_for`] picks.
    pub fn pick(&self, tunnel_id: Uuid) -> Option<(Arc<Session>, InflightGuard)> {
        self.pick_for(tunnel_id, &Want::new("", "/"))
    }

    /// Picks a session of `tunnel_id` that can take the request `want`
    /// describes. It prefers a healthy connector (its origin not in back-off,
    /// the agent's check of the service passing), then a connector other than
    /// the one of `want.not_session`, then the fewest requests in flight. When
    /// only unhealthy sessions are left, one of them still gets it (fail open).
    pub fn pick_for(&self, tunnel_id: Uuid, want: &Want) -> Option<(Arc<Session>, InflightGuard)> {
        let backoff: HashSet<Uuid> = self.backoff.all_active().into_keys().collect();
        let sessions = self.sessions.lock().unwrap();
        let session = sessions
            .get(&tunnel_id)?
            .iter()
            .filter(|s| !want.upgrade || s.upgrades() < MAX_UPGRADED_STREAMS)
            .filter(|s| want.not_connector != Some(s.connector_id))
            .filter(|s| want.not_session.is_none_or(|(id, _)| id != s.id))
            .min_by_key(|s| {
                let unhealthy =
                    backoff.contains(&s.connector_id) || !s.healthy_for(want.host, want.path);
                let same_connector = want
                    .not_session
                    .is_some_and(|(_, connector)| connector == s.connector_id);
                (unhealthy, same_connector, s.inflight())
            })?
            .clone();
        // Under the lock: racing picks see each other's counts.
        session.inflight.fetch_add(1, Ordering::Relaxed);
        if want.upgrade {
            session.upgrades.fetch_add(1, Ordering::Relaxed);
        }
        Some((
            session.clone(),
            InflightGuard {
                session,
                upgrade: want.upgrade,
            },
        ))
    }

    /// Where a request through `session` could go on a retry: (another
    /// session of `tunnel_id`, a session of another connector).
    pub fn others(&self, tunnel_id: Uuid, session: &Session) -> (bool, bool) {
        let sessions = self.sessions.lock().unwrap();
        let others = sessions
            .get(&tunnel_id)
            .into_iter()
            .flatten()
            .filter(|s| s.id != session.id);
        others.fold((false, false), |(_, connector), s| {
            (true, connector || s.connector_id != session.connector_id)
        })
    }

    pub fn count(&self, tunnel_id: Uuid) -> usize {
        self.sessions
            .lock()
            .unwrap()
            .get(&tunnel_id)
            .map_or(0, Vec::len)
    }
}

#[cfg(test)]
mod tests {
    use mycel_tunnel::{
        pki::{self, Ca},
        tls,
    };

    use super::*;

    /// A QUIC connection over loopback (sessions need one; nothing goes
    /// over it here). The endpoints keep it up.
    async fn connection() -> (Connection, quinn::Endpoint, quinn::Endpoint) {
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
        let (conn, _accepted) = tokio::join!(connecting, accepting);
        (Connection::from(conn.unwrap()), client, server)
    }

    fn session(conn: &Connection, tunnel_id: Uuid, connector_id: Uuid) -> Arc<Session> {
        let agent = AgentInfo::default();
        Arc::new(Session::new(
            tunnel_id,
            connector_id,
            0,
            agent,
            conn.clone(),
        ))
    }

    /// Per tunnel the distinct agents and the sessions; every change is a
    /// new generation, for every subscriber.
    #[tokio::test]
    async fn holders_and_generations() {
        let (conn, _client, _server) = connection().await;
        let registry = Registry::new("pop-1");
        let (mut first, mut second) = (registry.subscribe(), registry.subscribe());
        assert!(registry.holders().is_empty());

        let (tunnel_a, tunnel_b) = (Uuid::new_v4(), Uuid::new_v4());
        let (agent_1, agent_2) = (Uuid::new_v4(), Uuid::new_v4());
        let sessions = [
            session(&conn, tunnel_a, agent_1),
            session(&conn, tunnel_a, agent_1),
            session(&conn, tunnel_a, agent_2),
            session(&conn, tunnel_b, agent_2),
        ];
        for s in &sessions {
            registry.add(s.clone());
        }
        assert!(first.has_changed().unwrap() && second.has_changed().unwrap());
        assert_eq!(*first.borrow_and_update(), 4);
        assert_eq!(*second.borrow_and_update(), 4);

        let mut expected = vec![
            Held {
                tunnel_id: tunnel_a,
                connectors: 2,
                sessions: 3,
            },
            Held {
                tunnel_id: tunnel_b,
                connectors: 1,
                sessions: 1,
            },
        ];
        expected.sort_by_key(|h| h.tunnel_id);
        assert_eq!(registry.holders(), expected);

        registry.remove(&sessions[3]);
        assert!(first.has_changed().unwrap() && second.has_changed().unwrap());
        assert_eq!(*first.borrow_and_update(), 5);
        assert_eq!(
            registry.holders(),
            [Held {
                tunnel_id: tunnel_a,
                connectors: 2,
                sessions: 3,
            }]
        );
        registry.remove(&sessions[2]);
        assert_eq!(registry.holders()[0].connectors, 1);
        assert!(second.has_changed().unwrap());
        assert_eq!(*second.borrow_and_update(), 6, "both changes seen at once");
    }

    /// A renewed certificate wakes the session reporter and shows in the
    /// reports.
    #[tokio::test]
    async fn renewed_certificate_is_reported() {
        use futures_util::FutureExt;

        let (conn, _client, _server) = connection().await;
        let registry = Registry::new("pop-1");
        let agent = session(&conn, Uuid::new_v4(), Uuid::new_v4());
        registry.add(agent.clone());
        registry.changed().await;
        let ca = Ca::generate("test tunnel CA").unwrap();
        let (_, csr) = pki::new_agent_key().unwrap();
        let cert = ca.issue_tunnel_client(&csr, agent.tunnel_id).unwrap();
        registry.set_cert(&agent, cert.clone());
        assert!(registry.changed().now_or_never().is_some());
        assert_eq!(
            registry.sessions()[0].cert_not_after,
            pki::not_after(&cert).unwrap()
        );
    }

    /// Each failure in a row doubles the back-off up to `MAX_BACKOFF`; one that
    /// ended longer than that ago starts again at `MIN_BACKOFF`. A connector
    /// without a session here gets none.
    #[tokio::test]
    async fn backoff_doubles_up_to_the_most() {
        let (conn, _client, _server) = connection().await;
        let registry = Registry::new("t");
        let connector = Uuid::new_v4();
        let agent = session(&conn, Uuid::new_v4(), connector);
        registry.add(agent.clone());
        let delay = |r: &Registry| r.backoff.delay(&connector).unwrap();
        registry.failed(connector);
        assert_eq!(delay(&registry), MIN_BACKOFF);
        registry.failed(connector);
        assert_eq!(delay(&registry), MIN_BACKOFF * 2);
        for _ in 0..5 {
            registry.failed(connector);
        }
        assert_eq!(delay(&registry), MAX_BACKOFF);
        assert!(registry.backoff.active(&connector));
        // Just ended: the next failure keeps doubling (capped).
        registry.backoff.age(&connector, MAX_BACKOFF);
        assert!(!registry.backoff.active(&connector));
        registry.failed(connector);
        assert_eq!(delay(&registry), MAX_BACKOFF);
        // Ended longer than `MAX_BACKOFF` ago: from `MIN_BACKOFF` again.
        registry.backoff.age(&connector, MAX_BACKOFF * 3);
        registry.failed(connector);
        assert_eq!(delay(&registry), MIN_BACKOFF);
        registry.succeeded(connector);
        assert!(registry.backoff.all_active().is_empty());

        registry.remove(&agent);
        registry.failed(connector);
        assert_eq!(
            registry.backoff.delay(&connector),
            None,
            "no session, no back-off"
        );
        registry.failed(Uuid::new_v4());
        assert!(registry.backoff.all_active().is_empty());
    }

    fn report(healthy: bool) -> HealthReport {
        let rule = |path: Option<&str>, healthy| mycel_tunnel::frame::RuleHealth {
            hostname: Some("app.test".into()),
            path: path.map(Into::into),
            healthy,
        };
        HealthReport {
            rules: vec![rule(Some("/api/*"), healthy), rule(None, true)],
        }
    }

    /// Picks prefer healthy connectors, but keep serving when all connectors
    /// are unhealthy (fail open).
    #[tokio::test]
    async fn picks_prefer_healthy_connectors() {
        let (conn, _client, _server) = connection().await;
        let registry = Registry::new("pop-1");
        let tunnel = Uuid::new_v4();
        let (sick, good) = (
            session(&conn, tunnel, Uuid::new_v4()),
            session(&conn, tunnel, Uuid::new_v4()),
        );
        registry.add(sick.clone());
        registry.add(good.clone());
        let mut generation = registry.subscribe();
        generation.borrow_and_update();

        registry.set_health(&sick, report(false));
        assert!(
            !generation.has_changed().unwrap(),
            "a health change is not a new generation"
        );
        let api = Want::new("app.test", "/api/x");
        // Several picks at once: the healthy one each time, however busy.
        let picks: Vec<_> = (0..3)
            .map(|_| registry.pick_for(tunnel, &api).unwrap())
            .collect();
        assert!(picks.iter().all(|(s, _)| s.id == good.id));
        drop(picks);
        // Its other service is fine.
        let (other, guard) = registry
            .pick_for(tunnel, &Want::new("app.test", "/"))
            .unwrap();
        assert_eq!(other.id, sick.id, "fewest in flight: the first");
        drop(guard);
        assert_eq!(registry.health()[&sick.id].failing, ["app.test /api/*"]);
        assert!(registry.health()[&good.id].failing.is_empty());

        registry.failed(good.connector_id);
        // In the session reports as well.
        let reported: HashMap<_, _> = registry
            .sessions()
            .into_iter()
            .map(|s| (s.id, s.health))
            .collect();
        assert_eq!(reported[&sick.id].failing, ["app.test /api/*"]);
        assert!(reported[&good.id].backoff_until.is_some());
        let (picked, guard) = registry.pick_for(tunnel, &api).unwrap();
        assert_eq!(
            picked.id, sick.id,
            "both marked: fail open, the fewest in flight"
        );
        drop(guard);
        assert!(registry.health()[&good.id].backoff_until.unwrap() > crate::store::now());
        registry.set_health(&sick, report(true));
        assert_eq!(registry.health()[&sick.id], SessionHealth::default());
        let (picked, _guard) = registry.pick_for(tunnel, &api).unwrap();
        assert_eq!(picked.id, sick.id, "the healthy one again");

        // A connector that leaves takes its back-off along.
        registry.remove(&good);
        assert!(!registry.backoff.active(&good.connector_id));
    }

    /// After a failure the request avoids that session and that connector
    /// (or only prefers another connector after a broken session).
    #[tokio::test]
    async fn picks_avoid_what_failed() {
        let (conn, _client, _server) = connection().await;
        let registry = Registry::new("pop-1");
        let tunnel = Uuid::new_v4();
        let (agent_1, agent_2) = (Uuid::new_v4(), Uuid::new_v4());
        let first = session(&conn, tunnel, agent_1);
        let second = session(&conn, tunnel, agent_1);
        let other = session(&conn, tunnel, agent_2);
        for s in [&first, &second, &other] {
            registry.add(s.clone());
        }
        let mut want = Want::new("", "/");
        want.not_session = Some((first.id, agent_1));
        let (picked, guard) = registry.pick_for(tunnel, &want).unwrap();
        assert_eq!(picked.id, other.id, "rather another connector");
        drop(guard);
        registry.remove(&other);
        let (picked, _guard) = registry.pick_for(tunnel, &want).unwrap();
        assert_eq!(picked.id, second.id, "else another session of it");
        want.not_connector = Some(agent_1);
        assert!(registry.pick_for(tunnel, &want).is_none());
        assert_eq!(registry.others(tunnel, &first), (true, false));
        registry.add(other.clone());
        assert_eq!(registry.others(tunnel, &first), (true, true));
        registry.remove(&second);
        registry.remove(&other);
        assert_eq!(registry.others(tunnel, &first), (false, false));
    }

    /// Upgrades go to sessions with room only; a handshake holds its place
    /// until its guard goes.
    #[tokio::test]
    async fn upgrades_need_room() {
        let (conn, _client, _server) = connection().await;
        let registry = Registry::new("pop-1");
        let tunnel = Uuid::new_v4();
        let one = session(&conn, tunnel, Uuid::new_v4());
        registry.add(one.clone());
        let mut want = Want::new("", "/");
        want.upgrade = true;
        let (picked, guard) = registry.pick_for(tunnel, &want).unwrap();
        assert_eq!(picked.id, one.id);
        assert_eq!(one.upgrades(), 1);
        one.upgrades.store(MAX_UPGRADED_STREAMS, Ordering::Relaxed);
        assert!(registry.pick_for(tunnel, &want).is_none(), "full");
        assert_eq!(
            registry.pick(tunnel).unwrap().0.id,
            one.id,
            "plain requests still go to a full session"
        );
        one.upgrades.store(1, Ordering::Relaxed);
        drop(guard);
        assert_eq!((one.upgrades(), one.inflight()), (0, 0));
    }
}
