//! Agent sessions: those of the edge in this process and those remote
//! edges report.
//!
//! The tunnel health events come from here too ([`Api::watch_tunnel_health`]):
//! the API node compares what it sees every few seconds with what it saw
//! before and writes `tunnel.agent_connected` / `tunnel.agent_disconnected`
//! (an agent's first session on an edge, its last one gone) and
//! `tunnel.down` / `tunnel.up` (no session of the tunnel on any edge any
//! more, one again). An edge whose reports stop counts as having no
//! sessions. State is kept in memory only: after a restart it waits
//! [`HEALTH_WARMUP`] for every edge to report and takes that as the
//! baseline, so a restart reports no tunnel as down but may miss a change in
//! between. Each API node sees the edges that report to it: with edges
//! reporting to several API nodes, each writes events for its share.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    time::{Duration, Instant},
};

use axum::{Extension, extract::State, http::StatusCode};
use mycel_api::types::events::{TunnelAgent, kinds};
use tracing::warn;
use uuid::Uuid;

use super::{Api, Body, Connector, ConnectorSession, EdgeCaller, EdgeCoverage, TunnelConnectors};
use crate::{
    store::{EdgeNode, Tunnel, TunnelEvent, local_listener_key},
    sync::{SessionInfo, SessionReport},
};

/// Session reports older than this do not count.
const REPORT_TTL: Duration = Duration::from_secs(90);
/// How long the health watch waits after a start before its first look:
/// every edge that is up reports within this.
const HEALTH_WARMUP: Duration = REPORT_TTL;
/// How often the health watch looks at the sessions.
const HEALTH_TICK: Duration = Duration::from_secs(5);

/// A remote edge's last session report.
pub(super) struct Report {
    at: Instant,
    /// Sessions per tunnel.
    tunnels: HashMap<Uuid, usize>,
    /// Each session; `None` when the edge sent the counts alone (too large).
    sessions: Option<Vec<SessionInfo>>,
}

/// Edge ID -> its last session report.
pub(super) type Reports = HashMap<Uuid, Report>;

/// Agent sessions per tunnel at one moment.
pub(super) struct SessionCounts {
    /// Sessions; `None` without an edge in this process and fresh reports.
    sessions: Option<HashMap<Uuid, usize>>,
    /// Distinct connectors; `None` without an edge in this process and
    /// fresh, detailed reports.
    connectors: Option<HashMap<Uuid, HashSet<Uuid>>>,
}

impl SessionCounts {
    /// `tunnel` with its `connections` and `connectors`.
    pub(super) fn apply(&self, mut tunnel: Tunnel) -> Tunnel {
        let id = tunnel.id;
        tunnel.connections = self
            .sessions
            .as_ref()
            .map(|s| s.get(&id).copied().unwrap_or(0));
        tunnel.connectors = self
            .connectors
            .as_ref()
            .map(|c| c.get(&id).map_or(0, HashSet::len));
        tunnel
    }
}

impl Api {
    /// The remote edges' reports, the stale ones dropped first.
    fn fresh_reports(&self) -> std::sync::MutexGuard<'_, Reports> {
        let mut reports = self.reports.lock().unwrap();
        reports.retain(|_, report| report.at.elapsed() < REPORT_TTL);
        reports
    }

    /// Agent sessions on remote edge `id`, from its fresh report.
    fn edge_sessions(&self, id: Uuid) -> Option<usize> {
        let reports = self.fresh_reports();
        reports.get(&id).map(|report| report.tunnels.values().sum())
    }

    /// The connectors of `tunnel_id`: the sessions of the edge in this
    /// process and those of fresh, detailed remote reports; and which of
    /// the known edges (`listeners`, by key) that covers.
    pub(super) fn connectors(
        &self,
        tunnel_id: Uuid,
        listeners: &[(String, crate::sync::SyncEdge)],
    ) -> TunnelConnectors {
        let mut sessions = Vec::new();
        let mut reporting = Vec::new();
        if let Some(registry) = &self.registry {
            reporting.push(local_listener_key(registry.pop()));
            sessions.extend(registry.sessions().into_iter().map(|s| (None, s)));
        }
        let reports = self.fresh_reports();
        for (edge, report) in reports.iter() {
            let Some(reported) = &report.sessions else {
                continue;
            };
            let key = edge.to_string();
            // The PoP of the edge's listener (as in `missing`), else the one in
            // the report (an edge with tunnels off has no listener).
            let pop = listeners
                .iter()
                .find(|(k, _)| *k == key)
                .map(|(_, listener)| &listener.pop);
            sessions.extend(reported.iter().map(|s| {
                let mut session = s.clone();
                if let Some(pop) = pop {
                    session.pop.clone_from(pop);
                }
                (Some(*edge), session)
            }));
            reporting.push(key);
        }
        drop(reports);
        sessions.retain(|(_, s)| s.tunnel_id == tunnel_id);
        let mut missing: Vec<String> = listeners
            .iter()
            .filter(|(key, _)| !reporting.contains(key))
            .map(|(_, edge)| edge.pop.clone())
            .collect();
        missing.sort();
        TunnelConnectors {
            connectors: group_connectors(sessions),
            edges: EdgeCoverage {
                known: listeners.len(),
                reporting: listeners.len() - missing.len(),
                missing,
            },
        }
    }

    pub(super) fn with_connections(&self, tunnel: Tunnel) -> Tunnel {
        self.session_counts().apply(tunnel)
    }

    /// Sessions and connectors per tunnel, now: the edge in this process
    /// and fresh remote reports.
    pub(super) fn session_counts(&self) -> SessionCounts {
        let mut sessions: Option<HashMap<Uuid, usize>> = None;
        let mut connectors: Option<HashMap<Uuid, HashSet<Uuid>>> = None;
        if let Some(registry) = &self.registry {
            let counts = sessions.insert(HashMap::new());
            let detailed = connectors.insert(HashMap::new());
            for session in registry.sessions() {
                *counts.entry(session.tunnel_id).or_default() += 1;
                detailed
                    .entry(session.tunnel_id)
                    .or_default()
                    .insert(session.connector_id);
            }
        }
        let reports = self.fresh_reports();
        for report in reports.values() {
            let counts = sessions.get_or_insert_default();
            for (tunnel, count) in &report.tunnels {
                *counts.entry(*tunnel).or_default() += count;
            }
            if let Some(reported) = &report.sessions {
                let detailed = connectors.get_or_insert_default();
                for session in reported {
                    detailed
                        .entry(session.tunnel_id)
                        .or_default()
                        .insert(session.connector_id);
                }
            }
        }
        SessionCounts {
            sessions,
            connectors,
        }
    }

    pub(super) fn with_sessions(&self, mut edge: EdgeNode) -> EdgeNode {
        edge.sessions = self.edge_sessions(edge.id);
        edge
    }

    /// Writes tunnel health events (see the module docs) until the task is
    /// dropped. Runs on API nodes.
    pub async fn watch_tunnel_health(self) {
        let mut watch = HealthWatch::new(Instant::now());
        let mut tick = crate::ticker(HEALTH_TICK);
        loop {
            tick.tick().await;
            if let Err(err) = self.health_step(&mut watch, Instant::now()).await {
                warn!("cannot write tunnel health events: {err}");
            }
        }
    }

    /// Writes the events since the last look. What was seen is kept only
    /// once they are written, so a failed write is retried.
    async fn health_step(
        &self,
        watch: &mut HealthWatch,
        now: Instant,
    ) -> Result<usize, crate::store::StoreError> {
        let Some((events, seen)) = watch.step(self.seen_sessions(), now) else {
            return Ok(0);
        };
        let written = self.store.add_tunnel_events(events).await?;
        watch.seen = Some(seen);
        Ok(written)
    }

    /// The agent sessions now: the edge in this process and fresh remote
    /// reports.
    fn seen_sessions(&self) -> Seen {
        let mut seen = Seen::default();
        let add = |seen: &mut Seen, edge: &str, session: &SessionInfo| {
            seen.up.insert(session.tunnel_id);
            let agent = Some(session.agent.hostname.clone()).filter(|h| !h.is_empty());
            seen.agents.insert(
                (session.tunnel_id, edge.to_owned(), session.connector_id),
                (session.pop.clone(), agent),
            );
        };
        if let Some(registry) = &self.registry {
            let key = local_listener_key(registry.pop());
            for session in registry.sessions() {
                add(&mut seen, &key, &session);
            }
        }
        let reports = self.fresh_reports();
        for (edge, report) in reports.iter() {
            let key = edge.to_string();
            seen.up.extend(report.tunnels.keys().copied());
            match &report.sessions {
                Some(sessions) => {
                    for session in sessions {
                        add(&mut seen, &key, session);
                    }
                }
                None => {
                    seen.counts_only.insert(key);
                }
            }
        }
        seen
    }
}

/// An agent on an edge: (tunnel, edge key, connector ID).
type AgentKey = (Uuid, String, Uuid);

/// Agent sessions at one moment, for the tunnel health events.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Seen {
    /// Tunnels with a session on some edge.
    up: BTreeSet<Uuid>,
    /// Each agent with a session on an edge (edge key: the local listener
    /// key of the edge in this process, a remote edge's ID), with that
    /// edge's PoP and the agent's name.
    agents: BTreeMap<AgentKey, (String, Option<String>)>,
    /// Edges that sent counts without sessions (too many to list): their
    /// agents stay as last seen.
    counts_only: BTreeSet<String>,
}

/// What the health watch saw last (`None` until its first look after
/// [`HEALTH_WARMUP`]).
pub(super) struct HealthWatch {
    started: Instant,
    seen: Option<Seen>,
}

impl HealthWatch {
    pub(super) fn new(started: Instant) -> Self {
        Self {
            started,
            seen: None,
        }
    }

    /// The events from the last look to `now_seen`, and what to keep as
    /// seen once they are written; `None` while warming up. The first look
    /// after the warm-up is kept at once and makes no events.
    fn step(&mut self, now_seen: Seen, now: Instant) -> Option<(Vec<TunnelEvent>, Seen)> {
        if now.saturating_duration_since(self.started) < HEALTH_WARMUP {
            return None;
        }
        match &self.seen {
            None => {
                self.seen = Some(now_seen);
                None
            }
            Some(before) => {
                let mut now_seen = now_seen;
                let events = transitions(before, &mut now_seen);
                Some((events, now_seen))
            }
        }
    }
}

/// The tunnel health events from `before` to `now` (the agents of edges
/// that sent counts alone carried over into `now`): agents gone, agents
/// new, tunnels down, tunnels up; each group ordered by tunnel.
pub(super) fn transitions(before: &Seen, now: &mut Seen) -> Vec<TunnelEvent> {
    for (key, value) in &before.agents {
        if now.counts_only.contains(&key.1) {
            now.agents
                .entry(key.clone())
                .or_insert_with(|| value.clone());
        }
    }
    let agent = |kind, (tunnel, _, _): &AgentKey, (pop, name): &(String, Option<String>)| {
        let data = TunnelAgent {
            edge: pop.clone(),
            agent: name.clone(),
        };
        let data = serde_json::to_value(data).expect("plain fields");
        (*tunnel, kind, data)
    };
    let mut events = Vec::new();
    for (key, value) in &before.agents {
        if !now.agents.contains_key(key) {
            events.push(agent(kinds::TUNNEL_AGENT_DISCONNECTED, key, value));
        }
    }
    for (key, value) in &now.agents {
        if !before.agents.contains_key(key) {
            events.push(agent(kinds::TUNNEL_AGENT_CONNECTED, key, value));
        }
    }
    for tunnel in before.up.difference(&now.up) {
        events.push((*tunnel, kinds::TUNNEL_DOWN, serde_json::Value::Null));
    }
    for tunnel in now.up.difference(&before.up) {
        events.push((*tunnel, kinds::TUNNEL_UP, serde_json::Value::Null));
    }
    events
}

/// Sessions (with the remote edge they are on) by connector: oldest
/// session first, oldest connector first. The agent's details come from
/// its first session (one process, the same everywhere).
pub(super) fn group_connectors(sessions: Vec<(Option<Uuid>, SessionInfo)>) -> Vec<Connector> {
    let mut by_connector: HashMap<Uuid, Connector> = HashMap::new();
    for (edge_id, session) in sessions {
        let connector = by_connector
            .entry(session.connector_id)
            .or_insert_with(|| Connector {
                connector_id: session.connector_id,
                agent: Some(session.agent),
                connected_at: session.connected_at,
                sessions: Vec::new(),
            });
        connector.connected_at = connector.connected_at.min(session.connected_at);
        connector.sessions.push(ConnectorSession {
            session_id: session.id,
            pop: session.pop,
            edge_id,
            remote_addr: session.remote_addr,
            connected_at: session.connected_at,
            conn_index: session.conn_index,
            health: session.health,
            cert_not_after: Some(session.cert_not_after).filter(|at| *at > 0),
        });
    }
    let mut connectors: Vec<Connector> = by_connector.into_values().collect();
    for connector in &mut connectors {
        connector.sessions.sort_by(|a, b| {
            (a.connected_at, &a.pop, a.conn_index, a.session_id).cmp(&(
                b.connected_at,
                &b.pop,
                b.conn_index,
                b.session_id,
            ))
        });
    }
    connectors.sort_by_key(|c| (c.connected_at, c.connector_id));
    connectors
}

pub(super) async fn edge_sessions(
    State(api): State<Api>,
    Extension(caller): Extension<EdgeCaller>,
    Body(report): Body<SessionReport>,
) -> StatusCode {
    let tunnels = report.tunnels.into_iter().filter(|(_, n)| *n > 0).collect();
    let report = Report {
        at: Instant::now(),
        tunnels,
        sessions: report.sessions,
    };
    api.reports.lock().unwrap().insert(caller.edge.id, report);
    StatusCode::NO_CONTENT
}

#[cfg(test)]
mod tests;
