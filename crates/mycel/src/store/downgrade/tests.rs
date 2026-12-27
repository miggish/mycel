//! migrate-down on stores with data: the schema it leaves, the data it
//! keeps, the way back up, and what it refuses. SQLite always, Postgres
//! when `MYCEL_TEST_PG` is set.

use sea_orm::{ActiveModelTrait, EntityTrait, QueryOrder, Set};

use super::*;
use crate::store::{
    After, EventFilter, Store, StoreError,
    entity::{event, owner_limit, owner_state},
    testing::{self, TestDb},
};

/// What [`seed`] wrote that must survive, or expire.
struct Seeded {
    /// The paused owners: owner, reason, since.
    paused: Vec<(String, Option<String>, i64)>,
    /// Every event's cursor and the head cursor.
    cursors: Vec<String>,
    /// The highest event ID.
    top: i64,
}

/// Paused owners (one with a reason), a frozen one, an active one with
/// limits, an edge, and events.
async fn seed(store: &Store) -> Seeded {
    let db = store.db();
    let web = testing::site_spec("web", &["web.example.com"], "http://10.0.0.1:80");
    store.create_site("acme", web).await.unwrap();
    store
        .set_owner_paused("acme", true, Some("hold"))
        .await
        .unwrap();
    store.set_owner_paused("beta", true, None).await.unwrap();
    owner_state::ActiveModel {
        owner: Set("cold".into()),
        reason: Set(Some("abuse report".into())),
        since: Set(7),
        state: Set(owner_state::FROZEN.into()),
    }
    .insert(db)
    .await
    .unwrap();
    for (owner, max_sites) in [("busy", Some(3)), ("acme", None)] {
        owner_limit::ActiveModel {
            owner: Set(owner.into()),
            pages_storage: Set(Some(1 << 20)),
            max_sites: Set(max_sites),
            max_tunnels: Set(Some(1)),
            updated_at: Set(1),
        }
        .insert(db)
        .await
        .unwrap();
    }
    let mut write = store.begin_write().await.unwrap();
    write
        .event(Some("busy"), "tunnel.down", None, serde_json::Value::Null)
        .await
        .unwrap();
    write.commit().await.unwrap();

    let mut paused: Vec<(String, Option<String>, i64)> = owner_state::Entity::find()
        .all(db)
        .await
        .unwrap()
        .into_iter()
        .filter(|row| row.state == owner_state::PAUSED)
        .map(|row| (row.owner, row.reason, row.since))
        .collect();
    paused.sort();
    assert_eq!(paused.len(), 2);
    let filter = EventFilter::default();
    let page = store
        .events_page(&filter, After::Oldest, 100)
        .await
        .unwrap();
    assert!(page.events.len() >= 2);
    let mut cursors: Vec<String> = page.events.into_iter().map(|e| e.cursor).collect();
    cursors.push(
        store
            .events_page(&filter, After::Head, 100)
            .await
            .unwrap()
            .cursor,
    );
    store.create_edge("pop").await.unwrap();
    let top = event::Entity::find()
        .order_by_desc(event::Column::Id)
        .one(db)
        .await
        .unwrap()
        .unwrap()
        .id;
    Seeded {
        paused,
        cursors,
        top,
    }
}

/// The schema, normalised for comparing. SQLite: `sqlite_master` (type,
/// name, table, SQL with whitespace collapsed; `rootpage` differs between
/// files). `sqlite_sequence` is compared as a table like any other: both
/// sides have it (`changes` has used AUTOINCREMENT since the first
/// migration); its rows are counters, not schema. Postgres: the columns,
/// indexes, constraints and sequences of the current schema.
async fn schema(db: &DatabaseConnection) -> Vec<Vec<Option<String>>> {
    let queries: &[&str] = match db.get_database_backend() {
        DbBackend::Sqlite => &["SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY 1, 2"],
        _ => &[
            "SELECT table_name::text, column_name::text, ordinal_position::text, data_type::text, \
             is_nullable::text, column_default::text FROM information_schema.columns WHERE \
             table_schema = current_schema() ORDER BY 1, 2",
            "SELECT tablename::text, indexname::text, indexdef::text FROM pg_indexes WHERE \
             schemaname = current_schema() ORDER BY 1, 2",
            "SELECT rel.relname::text, c.conname::text, c.contype::text, \
             pg_get_constraintdef(c.oid) FROM pg_constraint c JOIN pg_class rel ON rel.oid = \
             c.conrelid WHERE rel.relnamespace = current_schema()::regnamespace ORDER BY 1, 2",
            "SELECT sequence_name::text, data_type::text, start_value::text, increment::text, \
             maximum_value::text FROM information_schema.sequences WHERE sequence_schema = \
             current_schema() ORDER BY 1",
        ],
    };
    let mut rows = Vec::new();
    for sql in queries {
        let found = db
            .query_all_raw(Statement::from_string(
                db.get_database_backend(),
                sql.to_string(),
            ))
            .await
            .unwrap();
        for row in found {
            let columns = row.column_names().len();
            rows.push(
                (0..columns)
                    .map(|i| {
                        row.try_get_by_index::<Option<String>>(i)
                            .unwrap()
                            .map(|text| text.split_whitespace().collect::<Vec<_>>().join(" "))
                    })
                    .collect(),
            );
        }
    }
    rows
}

/// `mycel_migrations`, oldest first.
async fn migrations(db: &DatabaseConnection) -> Vec<String> {
    applied(db).await.unwrap()
}

/// The schema of a store migrated only to migration number `last`, never
/// opened.
async fn schema_at(like: &TestDb, last: u32) -> Vec<Vec<Option<String>>> {
    let reference = match like.url.starts_with("sqlite:") {
        true => TestDb::sqlite(),
        false => TestDb::postgres().await.unwrap(),
    };
    reference.migrate_to(last).await;
    let db = reference.connect().await;
    let schema = schema(&db).await;
    db.close().await.unwrap();
    schema
}

/// The paused owners as `paused_owners` lists them.
async fn paused_owners(db: &DatabaseConnection) -> Vec<(String, Option<String>, i64)> {
    let mut rows: Vec<(String, Option<String>, i64)> = db
        .query_all_raw(Statement::from_string(
            db.get_database_backend(),
            "SELECT owner, reason, since FROM paused_owners",
        ))
        .await
        .unwrap()
        .into_iter()
        .map(|row| {
            (
                row.try_get("", "owner").unwrap(),
                row.try_get("", "reason").unwrap(),
                row.try_get("", "since").unwrap(),
            )
        })
        .collect();
    rows.sort();
    rows
}

/// Down to m0025 on a store with data: the schema of a store migrated
/// only to m0025, the paused owners kept as they were, m0025 the newest
/// migration.
#[tokio::test]
async fn reverts_m0026_to_the_m0025_schema() {
    for test in TestDb::all().await {
        let store = test.open().await;
        let seeded = seed(&store).await;
        drop(store);

        let report = migrate_down(&test.url, "25", true).await.unwrap();
        assert_eq!(
            (report.from.as_str(), report.to.as_str()),
            ("m0027_edge_server_cert", "m0025_fallbacks_access_rules")
        );
        assert_eq!(report.revert.len(), 2);
        assert_eq!(report.revert[0].migration, "m0027_edge_server_cert");
        assert_eq!(report.revert[1].migration, "m0026_owners_events");
        assert!(report.applied && !report.in_use);

        let db = test.connect().await;
        let reverted = schema(&db).await;
        let names = |table: &str| {
            reverted
                .iter()
                .filter(|row| row.iter().any(|value| value.as_deref() == Some(table)))
                .count()
        };
        // The schema query sees these tables (columns, keys, indexes), so the
        // comparison below has rows to compare.
        assert!(names("paused_owners") >= 2 && names("sites") >= 3);
        assert_eq!(names("owner_states") + names("events"), 0);
        assert_eq!(reverted, schema_at(&test, 25).await);
        assert_eq!(paused_owners(&db).await, seeded.paused);
        assert_eq!(
            migrations(&db).await.last().unwrap(),
            "m0025_fallbacks_access_rules"
        );
        db.close().await.unwrap();
    }
}

/// Down to m0026 on a store with an edge: the schema of a store
/// migrated only to m0026, the edge kept, m0026 the newest migration.
#[tokio::test]
async fn reverts_m0027_to_the_m0026_schema() {
    for test in TestDb::all().await {
        let store = test.open().await;
        seed(&store).await;
        drop(store);

        let report = migrate_down(&test.url, "26", true).await.unwrap();
        assert_eq!(
            (report.from.as_str(), report.to.as_str()),
            ("m0027_edge_server_cert", "m0026_owners_events")
        );
        assert_eq!(report.revert.len(), 1);
        assert_eq!(report.revert[0].migration, "m0027_edge_server_cert");
        assert!(report.applied && !report.in_use);

        let db = test.connect().await;
        let reverted = schema(&db).await;
        assert!(
            reverted
                .iter()
                .any(|row| row.iter().any(|value| value.as_deref() == Some("edges")))
        );
        assert_eq!(reverted, schema_at(&test, 26).await);
        let edges = db
            .query_all_raw(Statement::from_string(
                db.get_database_backend(),
                "SELECT name FROM edges",
            ))
            .await
            .unwrap();
        assert_eq!(edges.len(), 1);
        assert_eq!(migrations(&db).await.last().unwrap(), "m0026_owners_events");
        db.close().await.unwrap();
    }
}

/// Down and up again: the paused owners are paused, the frozen ones and
/// the limits gone, the events too; every cursor from before has expired,
/// and new event IDs are higher than every ID before.
#[tokio::test]
async fn round_trip_keeps_paused_owners_and_expires_cursors() {
    for test in TestDb::all().await {
        let store = test.open().await;
        let store_id = store.store_id().to_owned();
        let seeded = seed(&store).await;
        drop(store);
        migrate_down(&test.url, "m0025", true).await.unwrap();

        let store = test.open().await;
        assert_eq!(store.store_id(), store_id);
        let db = store.db();
        let states = owner_state::Entity::find().all(db).await.unwrap();
        let mut paused: Vec<(String, Option<String>, i64)> = states
            .iter()
            .map(|row| {
                assert_eq!(row.state, owner_state::PAUSED, "{}", row.owner);
                (row.owner.clone(), row.reason.clone(), row.since)
            })
            .collect();
        paused.sort();
        assert_eq!(paused, seeded.paused);
        assert!(
            owner_limit::Entity::find()
                .all(db)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(event::Entity::find().all(db).await.unwrap().is_empty());

        let filter = EventFilter::default();
        for cursor in &seeded.cursors {
            let after = store.parse_after(Some(cursor)).unwrap();
            let err = store.events_page(&filter, after, 100).await.unwrap_err();
            assert!(
                matches!(err, StoreError::CursorExpired(_)),
                "{cursor}: {err}"
            );
        }

        let head = store
            .events_page(&filter, After::Head, 100)
            .await
            .unwrap()
            .cursor;
        let mut write = store.begin_write().await.unwrap();
        write
            .event(Some("acme"), "tunnel.up", None, serde_json::Value::Null)
            .await
            .unwrap();
        write.commit().await.unwrap();
        let after = store.parse_after(Some(&head)).unwrap();
        let page = store.events_page(&filter, after, 100).await.unwrap();
        assert_eq!(page.events.len(), 1);
        assert_eq!(page.events[0].kind, "tunnel.up");
        let id = event::Entity::find().one(db).await.unwrap().unwrap().id;
        assert!(id > seeded.top, "{id} after {}", seeded.top);
    }
}

/// Targets that are not verified or unknown, a store a newer mycel
/// migrated, and nothing to do.
#[tokio::test]
async fn refuses_what_it_cannot_revert() {
    for test in TestDb::all().await {
        drop(test.open().await);

        for to in ["24", "m0020", "m0001_init"] {
            let err = migrate_down(&test.url, to, false).await.unwrap_err();
            let text = err.to_string();
            assert!(matches!(err, StoreError::Invalid(_)), "{to}: {text}");
            assert!(
                text.contains("m0025_fallbacks_access_rules has no verified down migration")
                    && text.contains("goes back to m0025_fallbacks_access_rules at the oldest")
                    && text.contains("restore the copy"),
                "{to}: {text}"
            );
        }
        for to in ["m0099", "99", "0", "foo", "m0025_fallbacks", ""] {
            let err = migrate_down(&test.url, to, true).await.unwrap_err();
            assert!(
                err.to_string().starts_with("unknown migration"),
                "{to}: {err}"
            );
        }

        let report = migrate_down(&test.url, "27", true).await.unwrap();
        assert!(report.revert.is_empty() && !report.applied);
        assert_eq!(report.from, "m0027_edge_server_cert");

        let db = test.connect().await;
        db.execute_unprepared(
            "INSERT INTO mycel_migrations (version, applied_at) VALUES ('m0028_later', 1)",
        )
        .await
        .unwrap();
        let err = migrate_down(&test.url, "25", true).await.unwrap_err();
        assert!(matches!(err, StoreError::Conflict(_)), "{err}");
        assert!(
            err.to_string()
                .contains("a newer mycel migrated this store (m0028_later)")
        );
        db.execute_unprepared("DELETE FROM mycel_migrations WHERE version = 'm0028_later'")
            .await
            .unwrap();
        db.close().await.unwrap();

        migrate_down(&test.url, "25", true).await.unwrap();
        let report = migrate_down(&test.url, "25", true).await.unwrap();
        assert!(report.revert.is_empty() && !report.applied);
        assert_eq!(report.from, "m0025_fallbacks_access_rules");
        let report = migrate_down(&test.url, "26", false).await.unwrap();
        assert!(report.revert.is_empty());
    }
}

/// A dry run lists what it would revert and changes nothing.
#[tokio::test]
async fn dry_run_changes_nothing() {
    for test in TestDb::all().await {
        let store = test.open().await;
        seed(&store).await;
        drop(store);
        let db = test.connect().await;
        let before = (migrations(&db).await, schema(&db).await);

        let report = migrate_down(&test.url, "m0025_fallbacks_access_rules", false)
            .await
            .unwrap();
        assert_eq!(report.revert.len(), 2);
        assert!(!report.applied && !report.in_use);
        assert!(
            report.revert[1]
                .gives_up
                .contains("paused owners stay paused")
        );
        assert_eq!((migrations(&db).await, schema(&db).await), before);
        db.close().await.unwrap();
    }
}

/// An open store keeps migrate-down off; a store being migrated down
/// does not open.
#[tokio::test]
async fn a_store_in_use_is_not_reverted() {
    for test in TestDb::all().await {
        let store = test.open().await;
        let report = migrate_down(&test.url, "25", false).await.unwrap();
        assert!(report.in_use && !report.applied);
        let err = migrate_down(&test.url, "25", true).await.unwrap_err();
        assert!(matches!(err, StoreError::Unavailable(_)), "{err}");
        assert!(err.to_string().contains("the store is in use"), "{err}");
        // Nothing to revert, or refused anyway: answered without waiting for the lock.
        let report = migrate_down(&test.url, "27", true).await.unwrap();
        assert!(report.revert.is_empty() && !report.applied);
        let err = migrate_down(&test.url, "24", true).await.unwrap_err();
        assert!(matches!(err, StoreError::Invalid(_)), "{err}");
        // A second store on the same database holds it too.
        let other = test.open().await;
        drop(store);
        let err = migrate_down(&test.url, "25", true).await.unwrap_err();
        assert!(matches!(err, StoreError::Unavailable(_)), "{err}");
        assert!(err.to_string().contains("the store is in use"), "{err}");
        drop(other);

        let session = Session::connect(&test.url).await.unwrap();
        let (lock, txn) = session.exclusive().await.unwrap();
        let err = Store::open(&test.url).await.unwrap_err();
        assert!(
            err.to_string().contains("the store is being migrated down"),
            "{err}"
        );
        txn.rollback().await.unwrap();
        drop(lock);
        session.db.close().await.unwrap();
        drop(test.open().await);

        let report = migrate_down(&test.url, "25", true).await.unwrap();
        assert!(report.applied);
    }
}

/// The lock file needs only reading: a store opens with one it cannot
/// write. One made anew gets the database file's mode.
#[tokio::test]
async fn the_lock_file_is_only_read() {
    use std::os::unix::fs::PermissionsExt;

    let test = TestDb::sqlite();
    drop(test.open().await);
    let db = sqlite_file(&test.url).unwrap();
    let lock = lock_path(&db);
    let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;

    std::fs::remove_file(&lock).unwrap();
    std::fs::set_permissions(&db, std::fs::Permissions::from_mode(0o640)).unwrap();
    drop(test.open().await);
    assert_eq!(mode(&lock), 0o640);

    std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o444)).unwrap();
    let store = test.open().await;
    let err = migrate_down(&test.url, "25", true).await.unwrap_err();
    assert!(err.to_string().contains("the store is in use"), "{err}");
    drop(store);
    assert!(migrate_down(&test.url, "25", true).await.unwrap().applied);
}

/// A store whose hold broke takes it again only if the store was not
/// migrated down meanwhile, and not while that runs (Postgres).
#[tokio::test]
async fn a_hold_taken_again_checks_the_store() {
    use sea_orm::sqlx::Connection;

    for test in TestDb::all().await {
        drop(test.open().await);
        let db = test.connect().await;
        assert!(migrations_intact(&db).await.unwrap());
        if db.get_database_backend() == DbBackend::Postgres {
            let pool = db.get_postgres_connection_pool().clone();
            match retake(&pool, &db).await {
                Retake::Held(conn) => conn.close().await.unwrap(),
                Retake::Lost(why) | Retake::Retry(why) => panic!("not held: {why}"),
            }
            let session = Session::connect(&test.url).await.unwrap();
            let (lock, txn) = session.exclusive().await.unwrap();
            match retake(&pool, &db).await {
                Retake::Lost(why) => assert!(why.contains("is being migrated down"), "{why}"),
                _ => panic!("held while being migrated down"),
            }
            txn.rollback().await.unwrap();
            drop(lock);
            session.db.close().await.unwrap();
        }

        migrate_down(&test.url, "25", true).await.unwrap();
        assert!(!migrations_intact(&db).await.unwrap());
        if db.get_database_backend() == DbBackend::Postgres {
            let pool = db.get_postgres_connection_pool().clone();
            match retake(&pool, &db).await {
                Retake::Lost(why) => assert!(why.contains("was migrated down"), "{why}"),
                _ => panic!("held after being migrated down"),
            }
        }
        db.close().await.unwrap();
    }
}

#[test]
fn targets_and_locations() {
    assert_eq!(target("25").unwrap(), "m0025_fallbacks_access_rules");
    assert_eq!(target("m0026").unwrap(), "m0026_owners_events");
    assert_eq!(target("27").unwrap(), "m0027_edge_server_cert");
    assert_eq!(target("m0001_init").unwrap(), "m0001_init");
    assert_eq!(
        postgres_location("postgres://mycel:secret@db.internal:5432/mycel?password=x"),
        "postgres://mycel@db.internal:5432/mycel"
    );
    assert_eq!(
        postgres_location("postgresql://db.internal/mycel"),
        "postgresql://db.internal/mycel"
    );
    assert_eq!(
        sqlite_file("sqlite:/var/lib/mycel/mycel.db?mode=rwc"),
        Some(PathBuf::from("/var/lib/mycel/mycel.db"))
    );
    assert_eq!(
        sqlite_file("sqlite:///var/lib/mycel/mycel.db"),
        Some(PathBuf::from("/var/lib/mycel/mycel.db"))
    );
    assert_eq!(sqlite_file("sqlite::memory:"), None);
    assert_eq!(sqlite_file("sqlite:x.db?mode=memory"), None);
    assert_eq!(
        lock_path(Path::new("/var/lib/mycel/mycel.db")),
        PathBuf::from("/var/lib/mycel/mycel.db.lock")
    );
}

/// A missing SQLite file is not created.
#[tokio::test]
async fn a_missing_store_is_not_created() {
    let test = TestDb::sqlite();
    let err = migrate_down(&test.url, "25", false).await.unwrap_err();
    assert!(err.to_string().starts_with("no store at"), "{err}");
    assert!(!sqlite_file(&test.url).unwrap().exists());
}
