use mycel_api::types::events::TunnelAgent;
use serde_json::Value;

use super::*;
use crate::store::{After, EventFilter, Store, testing};

fn session(tunnel_id: Uuid, connector_id: Uuid, pop: &str, conn_index: u8) -> SessionInfo {
    SessionInfo {
        id: Uuid::new_v4(),
        tunnel_id,
        connector_id,
        pop: pop.into(),
        remote_addr: "192.0.2.1:4000".parse().unwrap(),
        connected_at: 10,
        conn_index,
        agent: crate::sync::AgentInfo {
            version: "0.1.0".into(),
            hostname: "host-1".into(),
            ..Default::default()
        },
        health: Default::default(),
        cert_not_after: 0,
    }
}

/// As `edge_sessions` stores it, received `age` ago.
fn report(api: &Api, edge: Uuid, sessions: Option<Vec<SessionInfo>>, counts: &[Uuid], age: u64) {
    let mut tunnels: HashMap<Uuid, usize> = HashMap::new();
    for session in sessions.iter().flatten() {
        *tunnels.entry(session.tunnel_id).or_default() += 1;
    }
    for tunnel in counts {
        *tunnels.entry(*tunnel).or_default() += 1;
    }
    let report = Report {
        at: Instant::now()
            .checked_sub(Duration::from_secs(age))
            .unwrap(),
        tunnels,
        sessions,
    };
    api.reports.lock().unwrap().insert(edge, report);
}

/// (kind, subject, data) of every event, the oldest first, from `after`.
async fn events(store: &Store, after: &mut After) -> Vec<(String, String, Value)> {
    let page = store
        .events_page(&EventFilter::default(), *after, 1000)
        .await
        .unwrap();
    *after = store.parse_after(Some(&page.cursor)).unwrap();
    page.events
        .into_iter()
        .map(|e| (e.kind, e.subject.unwrap(), e.data))
        .collect()
}

/// By kind, then subject (tunnel IDs are random).
fn sorted(mut events: Vec<(String, String, Value)>) -> Vec<(String, String, Value)> {
    events.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
    events
}

fn agent(pop: &str) -> Value {
    serde_json::to_value(TunnelAgent {
        edge: pop.into(),
        agent: Some("host-1".into()),
    })
    .unwrap()
}

#[test]
fn transitions_between_two_looks() {
    let (tunnel, connector) = (Uuid::new_v4(), Uuid::new_v4());
    let key = |edge: &str| (tunnel, edge.to_owned(), connector);
    let value = |pop: &str| (pop.to_owned(), Some("host-1".to_owned()));
    let before = Seen {
        up: [tunnel].into(),
        agents: [(key("a"), value("pop-1"))].into(),
        counts_only: BTreeSet::new(),
    };
    // Edge "a" sends counts alone now: its agent stays as seen.
    let mut now = Seen {
        up: [tunnel].into(),
        agents: [(key("b"), value("pop-2"))].into(),
        counts_only: ["a".to_owned()].into(),
    };
    let events = transitions(&before, &mut now);
    assert_eq!(
        events,
        [(tunnel, kinds::TUNNEL_AGENT_CONNECTED, agent("pop-2"))]
    );
    assert!(now.agents.contains_key(&key("a")));
    // Both gone: two agents and the tunnel.
    let events = transitions(&now, &mut Seen::default());
    assert_eq!(
        events,
        [
            (tunnel, kinds::TUNNEL_AGENT_DISCONNECTED, agent("pop-1")),
            (tunnel, kinds::TUNNEL_AGENT_DISCONNECTED, agent("pop-2")),
            (tunnel, kinds::TUNNEL_DOWN, Value::Null),
        ]
    );
}

#[tokio::test]
async fn tunnel_health_from_session_reports() {
    for test in testing::all().await {
        let store = &test.store;
        let api = Api::new(store.clone());
        let (app, _) = store.create_tunnel("acme", "app").await.unwrap();
        let (db, _) = store.create_tunnel("acme", "db").await.unwrap();
        let mut after = After::Head;
        events(store, &mut after).await;
        let (edge_a, edge_b) = (Uuid::new_v4(), Uuid::new_v4());
        let connector = Uuid::new_v4();
        let started = Instant::now();
        let at = |s: u64| started + HEALTH_WARMUP + Duration::from_secs(s);
        let mut watch = HealthWatch::new(started);

        // While warming up and at the first look after it: nothing, though
        // `app` is up and `db` is not.
        report(
            &api,
            edge_a,
            Some(vec![
                session(app.id, connector, "pop-1", 0),
                session(app.id, connector, "pop-1", 1),
            ]),
            &[],
            0,
        );
        assert_eq!(api.health_step(&mut watch, started).await.unwrap(), 0);
        assert_eq!(api.health_step(&mut watch, at(0)).await.unwrap(), 0);
        assert!(events(store, &mut after).await.is_empty());

        // The agent on a second edge; `db` gets one there.
        report(
            &api,
            edge_b,
            Some(vec![
                session(app.id, connector, "pop-2", 0),
                session(db.id, connector, "pop-2", 0),
            ]),
            &[],
            0,
        );
        assert_eq!(api.health_step(&mut watch, at(5)).await.unwrap(), 3);
        let (app_id, db_id) = (app.id.to_string(), db.id.to_string());
        assert_eq!(
            sorted(events(store, &mut after).await),
            sorted(vec![
                (
                    kinds::TUNNEL_AGENT_CONNECTED.to_owned(),
                    app_id.clone(),
                    agent("pop-2")
                ),
                (
                    kinds::TUNNEL_AGENT_CONNECTED.into(),
                    db_id.clone(),
                    agent("pop-2")
                ),
                (kinds::TUNNEL_UP.into(), db_id.clone(), Value::Null),
            ])
        );

        // Edge b stops reporting: its report expires, `db` is down; `app`
        // still has edge a.
        report(
            &api,
            edge_b,
            Some(vec![session(app.id, connector, "pop-2", 0)]),
            &[],
            REPORT_TTL.as_secs() + 1,
        );
        api.health_step(&mut watch, at(10)).await.unwrap();
        assert_eq!(
            sorted(events(store, &mut after).await),
            sorted(vec![
                (
                    kinds::TUNNEL_AGENT_DISCONNECTED.to_owned(),
                    app_id.clone(),
                    agent("pop-2")
                ),
                (
                    kinds::TUNNEL_AGENT_DISCONNECTED.into(),
                    db_id.clone(),
                    agent("pop-2")
                ),
                (kinds::TUNNEL_DOWN.into(), db_id.clone(), Value::Null),
            ])
        );

        // Edge a sends counts alone: no agent changes, `db` up again.
        report(&api, edge_a, None, &[app.id, db.id], 0);
        api.health_step(&mut watch, at(15)).await.unwrap();
        assert_eq!(
            events(store, &mut after).await,
            [(kinds::TUNNEL_UP.to_owned(), db_id.clone(), Value::Null)]
        );

        // A deleted tunnel's events are skipped; the rest are written.
        store
            .delete_tunnel("acme", &crate::store::Key::Id(db.id))
            .await
            .unwrap();
        events(store, &mut after).await;
        api.reports.lock().unwrap().clear();
        api.health_step(&mut watch, at(20)).await.unwrap();
        assert_eq!(
            events(store, &mut after).await,
            [
                (
                    kinds::TUNNEL_AGENT_DISCONNECTED.to_owned(),
                    app_id.clone(),
                    agent("pop-1")
                ),
                (kinds::TUNNEL_DOWN.into(), app_id, Value::Null),
            ]
        );

        // A restart (a new watch) takes what it sees as given.
        let mut restarted = HealthWatch::new(started);
        assert_eq!(api.health_step(&mut restarted, at(0)).await.unwrap(), 0);
        report(&api, edge_a, None, &[app.id], 0);
        assert_eq!(api.health_step(&mut restarted, at(5)).await.unwrap(), 1);
    }
}
