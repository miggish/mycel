use mycel_api::types::{
    TunnelPatch, ZonePatch, ZoneSpec,
    events::{CertExpiring, CertFailed, CertIssued, UsageDayFinal},
};
use sea_orm::{ActiveModelTrait, Set};
use serde_json::json;

use super::*;
use crate::store::{
    ExpiringCert, Key, Retry, SiteChange, SitePatch,
    entity::edge_stats_hour,
    testing,
    usage::{FINAL_AFTER, day_of},
};

const ALL: EventFilter = EventFilter {
    owner: None,
    kinds: None,
};

fn owner(owner: &str) -> EventFilter {
    EventFilter {
        owner: Some(owner.into()),
        kinds: None,
    }
}

fn kinds(text: &str) -> EventFilter {
    EventFilter {
        owner: None,
        kinds: EventFilter::parse_kinds(text).unwrap(),
    }
}

/// Every event of the feed, oldest first.
async fn all(store: &Store) -> Vec<Event> {
    store
        .events_page(&ALL, After::Oldest, 10_000)
        .await
        .unwrap()
        .events
}

/// (kind, owner, subject) of every event.
async fn kinds_of(store: &Store) -> Vec<(String, Option<String>, Option<String>)> {
    all(store)
        .await
        .into_iter()
        .map(|e| (e.kind, e.owner, e.subject))
        .collect()
}

/// An event of `owner` written `age` seconds ago.
async fn old_event(store: &Store, owner: Option<&str>, age: i64) {
    event::ActiveModel {
        at: Set(super::super::now() - age),
        owner: Set(owner.map(str::to_owned)),
        kind: Set(kinds::TUNNEL_UP.into()),
        subject: Set(None),
        data: Set("null".into()),
        ..Default::default()
    }
    .insert(store.db())
    .await
    .unwrap();
}

async fn event_now(store: &Store, owner: Option<&str>, kind: &str) {
    let mut write = store.begin_write().await.unwrap();
    write.event(owner, kind, None, Value::Null).await.unwrap();
    write.commit().await.unwrap();
}

fn id_of(cursor: &str) -> i64 {
    cursor.rsplit_once('.').unwrap().1.parse().unwrap()
}

fn site(name: &str) -> crate::store::SiteSpec {
    testing::site_spec(
        name,
        &[&format!("{name}.example.com")],
        "http://192.0.2.1:80",
    )
}

#[tokio::test]
async fn cursors_page_through_the_feed() {
    for test in testing::all().await {
        let store = &test.store;
        let empty = store.events_page(&ALL, After::Oldest, 10).await.unwrap();
        assert!(empty.events.is_empty());
        assert_eq!(empty.cursor, format!("{}.0", store.store_id()));
        for name in ["a", "b", "c"] {
            store.create_site("acme", site(name)).await.unwrap();
        }

        let first = store.events_page(&ALL, After::Oldest, 2).await.unwrap();
        assert_eq!(first.events.len(), 2);
        assert_eq!(first.cursor, first.events[1].cursor);
        let after = store.parse_after(Some(&first.cursor)).unwrap();
        let rest = store.events_page(&ALL, after, 2).await.unwrap();
        assert_eq!(rest.events.len(), 1);
        assert_eq!(rest.events[0].data, json!({"name": "c"}));
        assert_eq!(rest.cursor, rest.events[0].cursor);
        let after = store.parse_after(Some(&rest.cursor)).unwrap();
        let none = store.events_page(&ALL, after, 2).await.unwrap();
        assert!(none.events.is_empty());
        assert_eq!(none.cursor, rest.cursor);

        // `head`: no events, the cursor of the newest.
        let head = store
            .events_page(&ALL, store.parse_after(Some("head")).unwrap(), 10)
            .await
            .unwrap();
        assert!(head.events.is_empty());
        assert_eq!(head.cursor, rest.cursor);
        store.create_site("acme", site("d")).await.unwrap();
        let after = store.parse_after(Some(&head.cursor)).unwrap();
        let next = store.events_page(&ALL, after, 10).await.unwrap();
        assert_eq!(next.events.len(), 1);
        assert_eq!(next.events[0].data, json!({"name": "d"}));
    }
}

#[tokio::test]
async fn bad_foreign_and_pruned_cursors() {
    for test in testing::all().await {
        let store = &test.store;
        let id = store.store_id().to_owned();
        for bad in ["", "x", "42", ".5", "abc.", "abc.x", &format!("{id}.-1")] {
            assert!(
                matches!(store.parse_after(Some(bad)), Err(StoreError::Invalid(_))),
                "{bad:?}"
            );
        }
        let foreign = store.parse_after(Some("other-store.5"));
        assert!(matches!(foreign, Err(StoreError::CursorExpired(_))));
        assert_eq!(
            store.parse_after(Some(&format!("{id}.7"))).unwrap(),
            After::Id(7)
        );
        assert_eq!(store.parse_after(None).unwrap(), After::Oldest);

        // Ahead of the store (as from a store put back from a backup).
        let ahead = store.events_page(&ALL, After::Id(5), 10).await;
        assert!(matches!(ahead, Err(StoreError::CursorExpired(_))));

        old_event(store, Some("acme"), 40 * DAY).await;
        old_event(store, None, 31 * DAY).await;
        event_now(store, Some("acme"), kinds::TUNNEL_UP).await;
        let start = store.events_page(&ALL, After::Oldest, 1).await.unwrap();
        let cursor = store.parse_after(Some(&start.cursor)).unwrap();
        assert_eq!(store.prune_events(super::super::now()).await.unwrap(), 2);
        assert_eq!(store.prune_events(super::super::now()).await.unwrap(), 0);
        let pruned = store.events_page(&ALL, cursor, 10).await;
        assert!(matches!(pruned, Err(StoreError::CursorExpired(_))));
        assert!(matches!(
            store.events_page(&ALL, After::Id(0), 10).await,
            Err(StoreError::CursorExpired(_))
        ));
        // From the oldest kept, and from right after the pruned ones.
        let kept = store.events_page(&ALL, After::Oldest, 10).await.unwrap();
        assert_eq!(kept.events.len(), 1);
        let from_pruned = store.events_page(&ALL, After::Id(2), 10).await.unwrap();
        assert_eq!(from_pruned.events, kept.events);
    }
}

/// IDs only grow, also once every event is pruned: a cursor never points
/// at an event written later.
#[tokio::test]
async fn ids_are_not_reused_after_a_prune() {
    for test in testing::all().await {
        let store = &test.store;
        for _ in 0..3 {
            old_event(store, None, 40 * DAY).await;
        }
        assert_eq!(store.prune_events(super::super::now()).await.unwrap(), 3);
        let head = store.events_page(&ALL, After::Head, 10).await.unwrap();
        assert_eq!(id_of(&head.cursor), 3);
        let empty = store.events_page(&ALL, After::Oldest, 10).await.unwrap();
        assert_eq!(empty.cursor, head.cursor);
        event_now(store, None, kinds::TUNNEL_DOWN).await;
        let page = store.events_page(&ALL, After::Id(3), 10).await.unwrap();
        assert_eq!(page.events.len(), 1);
        assert!(id_of(&page.events[0].cursor) > 3);
    }
}

#[tokio::test]
async fn kinds_filter_and_the_cursor_moves_past_what_it_skips() {
    assert_eq!(
        EventFilter::parse_kinds("cert.,tunnel.up").unwrap(),
        Some(vec![
            "cert.expiring".to_owned(),
            "cert.failed".into(),
            "cert.issued".into(),
            "tunnel.up".into(),
        ])
    );
    assert_eq!(EventFilter::parse_kinds(" , ").unwrap(), None);
    assert_eq!(EventFilter::parse_kinds("nope.").unwrap(), Some(vec![]));
    assert!(EventFilter::parse_kinds("Cert.").is_err());
    assert!(EventFilter::parse_kinds("cert.%").is_err());
    // Only an entry ending in `.` is a prefix.
    let exact = EventFilter::parse_kinds("tunnel.agent_").unwrap().unwrap();
    assert_eq!(exact, ["tunnel.agent_"]);
    let tunnels = EventFilter::parse_kinds("tunnel.").unwrap().unwrap();
    assert_eq!(tunnels.len(), 7);

    for test in testing::all().await {
        let store = &test.store;
        event_now(store, Some("acme"), kinds::CERT_ISSUED).await;
        event_now(store, Some("acme"), kinds::TUNNEL_DOWN).await;
        event_now(store, Some("acme"), kinds::TUNNEL_UP).await;
        event_now(store, Some("acme"), kinds::SITE_CREATED).await;

        let certs = store
            .events_page(&kinds("cert.,tunnel.up"), After::Oldest, 10)
            .await
            .unwrap();
        let got: Vec<&str> = certs.events.iter().map(|e| e.kind.as_str()).collect();
        assert_eq!(got, [kinds::CERT_ISSUED, kinds::TUNNEL_UP]);
        // Past the site event the filter skipped.
        assert_eq!(id_of(&certs.cursor), 4);
        let unknown = store
            .events_page(&kinds("nope."), After::Oldest, 10)
            .await
            .unwrap();
        assert!(unknown.events.is_empty());
        assert_eq!(id_of(&unknown.cursor), 4);
        // A full page stops at its last event.
        let full = store
            .events_page(&kinds("tunnel."), After::Oldest, 1)
            .await
            .unwrap();
        assert_eq!(full.events.len(), 1);
        assert_eq!(id_of(&full.cursor), 2);
    }
}

#[tokio::test]
async fn one_owners_events() {
    for test in testing::all().await {
        let store = &test.store;
        event_now(store, Some("acme"), kinds::TUNNEL_UP).await;
        event_now(store, Some("other"), kinds::TUNNEL_UP).await;
        event_now(store, None, kinds::TUNNEL_UP).await;
        let acme = store
            .events_page(&owner("acme"), After::Oldest, 10)
            .await
            .unwrap();
        assert_eq!(acme.events.len(), 1);
        assert_eq!(acme.events[0].owner.as_deref(), Some("acme"));
        assert_eq!(id_of(&acme.cursor), 3);
        assert_eq!(all(store).await.len(), 3);
    }
}

#[tokio::test]
async fn sites_tunnels_and_zones_make_config_events() {
    for test in testing::all().await {
        let store = &test.store;
        let web = store.create_site("acme", site("web")).await.unwrap();
        let patch = SitePatch {
            cache: Some(false),
            ..SitePatch::default()
        };
        store
            .update_site("acme", &Key::Id(web.id), SiteChange::Patch(patch))
            .await
            .unwrap();
        store.delete_site("acme", &Key::Id(web.id)).await.unwrap();
        let (tunnel, _) = store.create_tunnel("acme", "app").await.unwrap();
        let patch = TunnelPatch {
            enabled: Some(false),
            ..TunnelPatch::default()
        };
        store
            .update_tunnel("acme", &Key::Id(tunnel.id), patch)
            .await
            .unwrap();
        store
            .delete_tunnel("acme", &Key::Id(tunnel.id))
            .await
            .unwrap();
        let spec = ZoneSpec {
            owner: "acme".into(),
            enabled: None,
        };
        store.put_zone("example.com", &spec).await.unwrap();
        // Put again unchanged: no change, no event.
        store.put_zone("example.com", &spec).await.unwrap();
        let off = ZonePatch {
            enabled: Some(false),
        };
        store
            .update_zone("acme", "example.com", &off)
            .await
            .unwrap();
        store.delete_zone("example.com").await.unwrap();

        let site_id = Some(web.id.to_string());
        let tunnel_id = Some(tunnel.id.to_string());
        let zone = Some("example.com".to_owned());
        let acme = Some("acme".to_owned());
        assert_eq!(
            kinds_of(store).await,
            [
                (kinds::SITE_CREATED.into(), acme.clone(), site_id.clone()),
                (kinds::SITE_UPDATED.into(), acme.clone(), site_id.clone()),
                (kinds::SITE_DELETED.into(), acme.clone(), site_id),
                (
                    kinds::TUNNEL_CREATED.into(),
                    acme.clone(),
                    tunnel_id.clone()
                ),
                (
                    kinds::TUNNEL_UPDATED.into(),
                    acme.clone(),
                    tunnel_id.clone()
                ),
                (kinds::TUNNEL_DELETED.into(), acme.clone(), tunnel_id),
                (kinds::ZONE_CREATED.into(), acme.clone(), zone.clone()),
                (kinds::ZONE_UPDATED.into(), acme.clone(), zone.clone()),
                (kinds::ZONE_DELETED.into(), acme, zone),
            ]
        );
        let events = all(store).await;
        assert_eq!(events[0].data, json!({"name": "web"}));
        assert_eq!(events[3].data, json!({"name": "app"}));
        // Deletes name what went.
        assert_eq!(events[2].data, json!({"name": "web"}));
        assert_eq!(events[5].data, json!({"name": "app"}));
        assert_eq!(events[6].data, Value::Null);
    }
}

/// A move: deleted for the owner it leaves, created for the one it joins.
#[tokio::test]
async fn a_move_leaves_one_owner_and_joins_another() {
    use mycel_api::types::{MoveTunnels, OwnerMove};

    for test in testing::all().await {
        let store = &test.store;
        let spec = ZoneSpec {
            owner: "acme".into(),
            enabled: None,
        };
        store.put_zone("example.com", &spec).await.unwrap();
        let (tunnel, _) = store.create_tunnel("acme", "app").await.unwrap();
        let web = testing::site_spec("web", &["web.example.com"], "tunnel:app");
        let web = store.create_site("acme", web).await.unwrap();
        let mut after = store
            .events_page(&ALL, After::Head, 10)
            .await
            .unwrap()
            .cursor;
        let request = OwnerMove {
            to: "other".into(),
            zones: vec!["example.com".into()],
            sites: vec!["web".into()],
            tunnels: MoveTunnels::Move,
            dry_run: false,
        };
        store
            .move_owned("acme", &request, &crate::store::PagesLimits::default())
            .await
            .unwrap();
        let page = store
            .events_page(&ALL, store.parse_after(Some(&after)).unwrap(), 100)
            .await
            .unwrap();
        after = page.cursor;
        let got: Vec<(String, Option<String>, Option<String>, Value)> = page
            .events
            .into_iter()
            .map(|e| (e.kind, e.owner, e.subject, e.data))
            .collect();
        let row = |kind: &str, owner: &str, subject: &str, data: Value| {
            (
                kind.to_owned(),
                Some(owner.to_owned()),
                Some(subject.to_owned()),
                data,
            )
        };
        let (tunnel_id, site_id) = (tunnel.id.to_string(), web.id.to_string());
        assert_eq!(
            got,
            [
                row(kinds::ZONE_DELETED, "acme", "example.com", Value::Null),
                row(kinds::ZONE_CREATED, "other", "example.com", Value::Null),
                row(
                    kinds::TUNNEL_DELETED,
                    "acme",
                    &tunnel_id,
                    json!({"name": "app"})
                ),
                row(
                    kinds::TUNNEL_CREATED,
                    "other",
                    &tunnel_id,
                    json!({"name": "app"})
                ),
                row(
                    kinds::SITE_DELETED,
                    "acme",
                    &site_id,
                    json!({"name": "web"})
                ),
                row(
                    kinds::SITE_CREATED,
                    "other",
                    &site_id,
                    json!({"name": "web"})
                ),
            ]
        );
        // A dry run writes nothing.
        let back = OwnerMove {
            to: "acme".into(),
            sites: vec!["web".into()],
            zones: Vec::new(),
            dry_run: true,
            ..request
        };
        store
            .move_owned("other", &back, &crate::store::PagesLimits::default())
            .await
            .unwrap();
        let after = store.parse_after(Some(&after)).unwrap();
        let page = store.events_page(&ALL, after, 10).await.unwrap();
        assert!(page.events.is_empty());
    }
}

#[tokio::test]
async fn certificates_issued_failed_and_expiring() {
    for test in testing::all().await {
        let store = &test.store;
        let web = store.create_site("acme", site("web")).await.unwrap();
        let names = vec!["web.example.com".to_owned()];
        store
            .cert_order_failed(web.id, &names, "not yet", Retry::Later { at: 100 })
            .await
            .unwrap();
        store
            .cert_order_failed(web.id, &names, "refused", Retry::Failed { at: 200 })
            .await
            .unwrap();
        store
            .install_cert("acme", web.id, &names, "CERT", "KEY", 1000)
            .await
            .unwrap();
        store
            .install_cert("acme", web.id, &names, "CERT", "KEY", 2000)
            .await
            .unwrap();
        let spec = ZoneSpec {
            owner: "acme".into(),
            enabled: None,
        };
        let zone = store.put_zone("example.com", &spec).await.unwrap();
        let zone_id = store
            .zones()
            .await
            .unwrap()
            .into_iter()
            .find(|z| z.name == zone.name)
            .unwrap()
            .id;
        store
            .zone_cert_attempt_failed(zone_id, "no CNAME", Retry::Later { at: 1 })
            .await
            .unwrap();
        store
            .zone_cert_attempt_failed(zone_id, "refused", Retry::Failed { at: 300 })
            .await
            .unwrap();
        let zone_names = crate::store::zone_cert_names("example.com");
        store
            .install_zone_cert("acme", zone_id, &zone_names, "CERT", "KEY", 3000)
            .await
            .unwrap();

        let expiring = [
            ExpiringCert {
                owner: "acme".into(),
                subject: web.id.to_string(),
                not_after: 2000,
            },
            ExpiringCert {
                owner: "acme".into(),
                subject: "example.com".into(),
                not_after: 3000,
            },
        ];
        assert_eq!(store.note_expiring_certs(&expiring).await.unwrap(), 2);
        assert_eq!(store.note_expiring_certs(&expiring).await.unwrap(), 0);
        // Another certificate of the same site: once more.
        let renewed = [ExpiringCert {
            not_after: 4000,
            ..expiring[0].clone()
        }];
        assert_eq!(store.note_expiring_certs(&renewed).await.unwrap(), 1);

        let events: Vec<Event> = all(store)
            .await
            .into_iter()
            .filter(|e| e.kind.starts_with("cert."))
            .collect();
        let site_id = web.id.to_string();
        let subjects: Vec<(&str, &str)> = events
            .iter()
            .map(|e| (e.kind.as_str(), e.subject.as_deref().unwrap()))
            .collect();
        assert_eq!(
            subjects,
            [
                (kinds::CERT_FAILED, site_id.as_str()),
                (kinds::CERT_ISSUED, &site_id),
                (kinds::CERT_ISSUED, &site_id),
                (kinds::CERT_FAILED, "example.com"),
                (kinds::CERT_ISSUED, "example.com"),
                (kinds::CERT_EXPIRING, &site_id),
                (kinds::CERT_EXPIRING, "example.com"),
                (kinds::CERT_EXPIRING, &site_id),
            ]
        );
        assert!(events.iter().all(|e| e.owner.as_deref() == Some("acme")));
        assert_eq!(
            events[0].data_as::<CertFailed>().unwrap(),
            CertFailed {
                error: "refused".into(),
                next_attempt_at: Some(200),
                hostnames: names.clone(),
            }
        );
        let issued = |i: usize| events[i].data_as::<CertIssued>().unwrap();
        assert_eq!(
            issued(1),
            CertIssued {
                hostnames: names.clone(),
                not_after: 1000,
                renewal: false,
                zone: None,
            }
        );
        assert!(issued(2).renewal);
        assert_eq!(
            events[3].data_as::<CertFailed>().unwrap().hostnames,
            zone_names
        );
        assert_eq!(
            issued(4),
            CertIssued {
                hostnames: zone_names.clone(),
                not_after: 3000,
                renewal: false,
                zone: Some("example.com".into()),
            }
        );
        assert_eq!(
            events[6].data_as::<CertExpiring>().unwrap(),
            CertExpiring { not_after: 3000 }
        );
    }
}

async fn add_hour(store: &Store, site_id: Uuid, hour: i64, bytes_out: i64) {
    edge_stats_hour::ActiveModel {
        site_id: Set(site_id),
        hour: Set(hour),
        hostname: Set("web.example.com".into()),
        pop: Set("pop-1".into()),
        requests: Set(2),
        other: Set(0),
        s2xx: Set(2),
        s3xx: Set(0),
        s4xx: Set(0),
        s5xx: Set(0),
        edge_errors: Set(0),
        hit: Set(0),
        stale: Set(0),
        revalidated: Set(0),
        miss: Set(0),
        uncacheable: Set(0),
        bypass: Set(0),
        bytes_out: Set(bytes_out),
        bytes_in: Set(0),
        origin_time: Set(String::new()),
    }
    .insert(store.db())
    .await
    .unwrap();
}

async fn usage_events(store: &Store) -> Vec<UsageDayFinal> {
    all(store)
        .await
        .into_iter()
        .filter(|e| e.kind == kinds::USAGE_DAY_FINAL)
        .map(|e| {
            assert_eq!(e.owner.as_deref(), Some(e.data["owner"].as_str().unwrap()));
            e.data_as().unwrap()
        })
        .collect()
}

#[tokio::test]
async fn a_final_day_is_reported_once() {
    for test in testing::all().await {
        let store = &test.store;
        let web = store.create_site("acme", site("web")).await.unwrap();
        let api = store.create_site("other", site("api")).await.unwrap();
        let today = day_of(super::super::now());
        let day = |n: i64| today - n * DAY;
        for n in 1..=3 {
            add_hour(store, web.id, day(n) + 3600, 100 * n).await;
        }
        add_hour(store, api.id, day(1) + 7200, 7).await;
        add_hour(store, api.id, day(0) + 60, 9).await;

        // Just before the day before yesterday is final, the first run
        // reports only the newest final day (three days ago).
        let early = day(1) + FINAL_AFTER - 1;
        store.backfill_usage(early).await.unwrap();
        let first = usage_events(store).await;
        let days: Vec<(String, String, u64)> = first
            .iter()
            .map(|d| (d.day.clone(), d.owner.clone(), d.bytes_out))
            .collect();
        assert_eq!(
            days,
            [(crate::store::format_day(day(3)), "acme".to_owned(), 300)]
        );
        assert!(first[0].is_final);
        store.rollup_usage(early).await.unwrap();
        assert_eq!(usage_events(store).await.len(), 1);

        // Yesterday (and the day before) become final: one per owner.
        let later = day(0) + FINAL_AFTER;
        store.rollup_usage(later).await.unwrap();
        store.rollup_usage(later + 900).await.unwrap();
        let days: Vec<(String, String, u64)> = usage_events(store)
            .await
            .iter()
            .map(|d| (d.day.clone(), d.owner.clone(), d.bytes_out))
            .collect();
        let format = crate::store::format_day;
        assert_eq!(
            days,
            [
                (format(day(3)), "acme".to_owned(), 300),
                (format(day(2)), "acme".to_owned(), 200),
                (format(day(1)), "acme".to_owned(), 100),
                (format(day(1)), "other".to_owned(), 7),
            ]
        );
    }
}
