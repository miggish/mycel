//! The store: sites, tunnels, enrollments, API tokens, the CAs, the zones
//! and the certificates for visitors (ACME, per site and per zone), in SQLite
//! (built in, the default) or Postgres. The API writes it; the edge serves
//! from a [`Snapshot`] of it and reloads when the change version moves.
//!
//! Every write that changes what edges serve appends to `changes` in the
//! same transaction. On Postgres, writers take an advisory lock first, so
//! versions become visible in order.

mod branding;
mod cas;
mod certs;
mod downgrade;
mod edges;
pub mod entity;
mod events;
mod limits;
mod listeners;
mod mesh;
mod migration;
mod moves;
mod owners;
mod pages;
mod purges;
mod relay;
mod sites;
mod snapshot;
mod stats;
mod sync;
mod tokens;
mod top;
mod tunnels;
mod usage;
mod zones;

use std::{fmt, path::Path, sync::Arc, time::Duration};

pub use branding::{Branding, DEFAULT_OPERATOR};
pub use cas::Cas;
pub use certs::{
    CertStatus, EXPIRING_WITHIN, ExpiringCert, IssuerZoneCerts, Retry, SiteCert, ZoneCertsSwitch,
    cert_validity,
};
pub use downgrade::{Downgrade, Revert, migrate_down};
pub use edges::{EDGE_TOKEN_PREFIX, EdgeNode, EnrolledEdge};
pub use events::{After, EventFilter, TunnelEvent};
pub use listeners::local_listener_key;
pub use mesh::MeshNode;
use mycel_tunnel::pki::PkiError;
pub use pages::{MAX_KEEP_VERSIONS, PagesGc, PagesLimits, quota_exceeded as pages_quota_exceeded};
pub use purges::{Purge, PurgeReplay, PurgeSpec};
pub use relay::{RelayCounts, RelayPair, RelayPeerInfo, RelayPoint, RelayStats};
use sea_orm::{
    ActiveModelTrait, ConnectOptions, ConnectionTrait, Database, DatabaseConnection,
    DatabaseTransaction, DbBackend, DbErr, EntityTrait, QueryOrder, Set, SqlErr, TransactionTrait,
    sqlx::sqlite::SqliteJournalMode,
};
use sea_orm_migration::MigratorTrait;
pub use sites::{Managed, Site, SiteChange, SitePatch, SiteProject, SiteSpec};
pub use snapshot::{EdgeCert, EdgeSite, EdgeTunnel, Snapshot, Target, certified_key, covers};
pub use stats::{HOUR_RETENTION, MAX_POINTS, MINUTE_RETENTION, StatsRange};
pub use tokens::{ApiToken, NewToken, Scope, TOKEN_PREFIX};
use tokio::sync::{Mutex, watch};
pub use tunnels::{Enrollment, Tunnel, TunnelPatch};
pub use usage::{
    DAY, FINAL_AFTER, MAX_USAGE_DAYS, ROLLUP_DAYS, USAGE_RETENTION, day_of, format_day, parse_day,
    usage_range,
};
use uuid::Uuid;
pub use zones::{
    RetiredZoneCert, Served, WeighedCert, Zone, ZoneCert, ZoneCertStatus, ZoneIndex, ZonePatch,
    ZoneRow, ZoneServed, ZoneSpec, normalize_zone, retired_serves, served_cert, serving_zone,
    zone_cert_live, zone_cert_names,
};

use self::entity::{change, event, meta};
use crate::{
    sites::check_name,
    state::{StateError, unix_now},
};

/// Owner of sites and tunnels made on a self-hosted node (CLI default).
pub const DEFAULT_OWNER: &str = "default";
/// File name of the SQLite store in the state directory.
pub const SQLITE_FILE: &str = "mycel.db";
/// Postgres advisory lock that orders writers (`changes.version`).
const WRITE_LOCK: i64 = 0x6d79_6365_6c00;
/// Postgres advisory lock an open store holds shared and
/// `mycel store migrate-down` exclusively (see `downgrade`).
const HOLD_LOCK: i64 = 0x6d79_6365_6c01;

/// Kinds of recorded changes (`changes.kind`; stored, never rename).
mod kind {
    /// The operator's name and help link the edges' own pages show
    /// (entity ID nil).
    pub const BRANDING: &str = "branding";
    /// The CAs (entity ID nil).
    pub const CA: &str = "ca";
    /// A site's certificate (entity ID = site ID).
    pub const CERT: &str = "cert";
    /// The open ACME challenges (entity ID = site ID).
    pub const CHALLENGE: &str = "challenge";
    /// The listener list (entity ID nil).
    pub const LISTENER: &str = "listener";
    /// A cache purge (entity ID = site ID).
    pub const PURGE: &str = "purge";
    /// A retired zone certificate (entity ID = the deleted zone's ID, or a
    /// new one for a zone moved to another owner).
    pub const RETIRED_ZONE_CERT: &str = "retired_zone_cert";
    pub const SITE: &str = "site";
    pub const TUNNEL: &str = "tunnel";
    /// A zone and its certificate (entity ID = zone ID).
    pub const ZONE: &str = "zone";
}

/// Rows per multi-row INSERT (SQLite allows 32766 variables; a stats row
/// has 20). Some `IN (...)` lists use the same size; the others use
/// [`IN_CHUNK`].
const CHUNK: usize = 500;
/// At most this many values in one `IN (...)` list, so a statement stays
/// well under the bind limits (SQLite 32766, Postgres 65535) with a few
/// other parameters beside it. Small in unit tests, so they cover several
/// chunks.
#[cfg(not(test))]
const IN_CHUNK: usize = 10_000;
#[cfg(test)]
const IN_CHUNK: usize = 2;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("database: {0}")]
    Db(DbErr),
    #[error("{0}")]
    Invalid(String),
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    Conflict(String),
    /// The owner is frozen: nothing new comes in.
    #[error("{0}")]
    OwnerFrozen(String),
    /// The owner is paused: nothing new comes in.
    #[error("{0}")]
    OwnerPaused(String),
    /// The owner has as many sites or tunnels as its limit allows.
    #[error("{0}")]
    LimitReached(String),
    /// An events cursor from another store, or older than the events kept.
    #[error("{0}")]
    CursorExpired(String),
    /// Over a size limit, such as the Pages storage quota.
    #[error("{0}")]
    TooLarge(String),
    /// Missing setup, such as the CAs.
    #[error("{0}")]
    Unavailable(String),
    #[error(transparent)]
    Pki(#[from] PkiError),
    #[error(transparent)]
    State(#[from] StateError),
}

impl From<DbErr> for StoreError {
    /// Constraint violations become conflicts: they mean another writer got
    /// there first (the checks before each write give the nicer message).
    fn from(err: DbErr) -> Self {
        match err.sql_err() {
            Some(SqlErr::UniqueConstraintViolation(_)) => {
                Self::Conflict("already exists (changed concurrently)".into())
            }
            Some(SqlErr::ForeignKeyConstraintViolation(_)) => {
                Self::Conflict("still in use, or refers to something gone".into())
            }
            _ => Self::Db(err),
        }
    }
}

/// A site or tunnel as named in a path: its ID or its name. Names that parse
/// as UUIDs are refused, so the two never mix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Key {
    Id(Uuid),
    Name(String),
}

impl Key {
    pub fn parse(text: &str) -> Self {
        match Uuid::parse_str(text) {
            Ok(id) => Self::Id(id),
            Err(_) => Self::Name(text.to_owned()),
        }
    }
}

impl fmt::Display for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Id(id) => write!(f, "{id}"),
            Self::Name(name) => f.write_str(name),
        }
    }
}

/// The store. Cheap to clone.
#[derive(Clone)]
pub struct Store {
    inner: Arc<Inner>,
}

struct Inner {
    db: DatabaseConnection,
    /// Serializes this process's writers: no SQLite busy errors, and checks
    /// before a write stay true until it commits.
    write: Mutex<()>,
    version: watch::Sender<i64>,
    /// Counts this process's commits that wrote events (long polls of
    /// the events feed); moves no change version.
    events: watch::Sender<u64>,
    /// Random, made on first open (see [`crate::sync::SyncUpdate::store_id`]).
    store_id: String,
    /// When a site's certificate backoff was last reset by a renew call, by
    /// site ID (see `certs::RENEW_RESET_INTERVAL`); kept in memory only.
    cert_resets: std::sync::Mutex<std::collections::HashMap<uuid::Uuid, i64>>,
    /// Where Pages bodies are (`[pages] dir`); set once after opening.
    blobs: std::sync::OnceLock<crate::blobs::Blobs>,
    /// `[pages] uncommitted_ttl`, for site deletes (see
    /// [`Store::set_pages_uncommitted_ttl`]).
    pages_ttl: std::sync::atomic::AtomicI64,
    /// Keeps `mycel store migrate-down` off while open.
    _hold: downgrade::Hold,
    /// Set when the store was migrated down under this process.
    lost: downgrade::Lost,
}

impl fmt::Debug for Store {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Store")
            .field("backend", &self.backend())
            .finish_non_exhaustive()
    }
}

impl Store {
    /// Opens `url` (`sqlite:<path>` or `postgres://…`) and migrates it.
    /// Holds the store while open, and fails while `mycel store
    /// migrate-down` runs (see `downgrade`).
    pub async fn open(url: &str) -> Result<Self, StoreError> {
        // Taken before migrating, so a store that is being migrated down is
        // never migrated up.
        let hold = downgrade::Hold::sqlite(url).await?;
        let mut options = ConnectOptions::new(url);
        options
            .sqlx_logging(false)
            .connect_timeout(Duration::from_secs(10));
        if url.starts_with("sqlite:") {
            options.max_connections(4).map_sqlx_sqlite_opts(|o| {
                o.create_if_missing(true)
                    .journal_mode(SqliteJournalMode::Wal)
                    .busy_timeout(Duration::from_secs(5))
            });
        }
        let db = Database::connect(options).await?;
        let (hold, lost) = match db.get_database_backend() {
            DbBackend::Postgres => downgrade::Hold::postgres(&db).await?,
            _ => (hold, downgrade::never_lost()),
        };
        migration::Migrator::up(&db, None).await?;
        let store_id = sync::ensure_store_id(&db).await?;
        let store = Self {
            inner: Arc::new(Inner {
                db,
                write: Mutex::new(()),
                version: watch::channel(0).0,
                events: watch::channel(0).0,
                store_id,
                cert_resets: Default::default(),
                blobs: std::sync::OnceLock::new(),
                pages_ttl: pages::DEFAULT_UNCOMMITTED_TTL.into(),
                _hold: hold,
                lost,
            }),
        };
        let version = store.version().await?;
        store.inner.version.send_replace(version);
        Ok(store)
    }

    /// Opens the SQLite store at `path`, creating its directory and the file if needed.
    pub async fn open_sqlite(path: &Path) -> Result<Self, StoreError> {
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(dir).map_err(|source| StateError::Io {
                path: dir.into(),
                source,
            })?;
        }
        Self::open(&format!("sqlite:{}", path.display())).await
    }

    /// Sets where Pages bodies are kept (once; later calls are ignored).
    pub fn set_blobs(&self, blobs: crate::blobs::Blobs) {
        let _ = self.inner.blobs.set(blobs);
    }

    /// Where Pages bodies are kept; unavailable before [`Store::set_blobs`].
    pub fn blobs(&self) -> Result<&crate::blobs::Blobs, StoreError> {
        self.inner.blobs.get().ok_or_else(|| {
            StoreError::Unavailable("Pages are off: no blob directory ([pages] dir)".into())
        })
    }

    pub fn backend(&self) -> DbBackend {
        self.inner.db.get_database_backend()
    }

    pub(crate) fn db(&self) -> &DatabaseConnection {
        &self.inner.db
    }

    /// This store's random ID.
    pub fn store_id(&self) -> &str {
        &self.inner.store_id
    }

    /// The newest change version (0 for none).
    pub async fn version(&self) -> Result<i64, StoreError> {
        Ok(change::Entity::find()
            .order_by_desc(change::Column::Version)
            .one(self.db())
            .await?
            .map_or(0, |c| c.version))
    }

    /// Fires when this process changed the store. Changes from other
    /// processes show up only through [`Store::version`].
    pub fn subscribe(&self) -> watch::Receiver<i64> {
        self.inner.version.subscribe()
    }

    /// Says why once the store was migrated down under this process
    /// (Postgres, see `downgrade`); from then on writes are refused.
    pub fn subscribe_lost(&self) -> watch::Receiver<Option<String>> {
        self.inner.lost.clone()
    }

    /// Fires when this process wrote events. Events of other processes
    /// show up only by reading the feed.
    pub fn subscribe_events(&self) -> watch::Receiver<u64> {
        self.inner.events.subscribe()
    }

    /// Starts a write: the process lock, a transaction and the database's
    /// write lock (on Postgres the advisory lock that keeps change versions
    /// in commit order; on SQLite a write as the first statement). A SQLite
    /// transaction that reads first cannot become a writer once another
    /// connection committed meanwhile (SQLITE_BUSY_SNAPSHOT, no waiting);
    /// one that starts with a write waits for the lock (busy timeout).
    async fn begin_write(&self) -> Result<Write<'_>, StoreError> {
        if let Some(why) = self.inner.lost.borrow().clone() {
            return Err(StoreError::Unavailable(why));
        }
        let guard = self.inner.write.lock().await;
        let txn = self.db().begin().await?;
        match self.backend() {
            DbBackend::Postgres => {
                txn.execute_unprepared(&format!("SELECT pg_advisory_xact_lock({WRITE_LOCK})"))
                    .await?;
            }
            DbBackend::Sqlite => {
                txn.execute_unprepared("UPDATE meta SET value = value WHERE key = ''")
                    .await?;
            }
            _ => {}
        }
        Ok(Write {
            store: self,
            txn,
            version: None,
            events: false,
            _guard: guard,
        })
    }

    async fn meta(&self, key: &str) -> Result<Option<String>, StoreError> {
        Ok(meta::Entity::find_by_id(key.to_owned())
            .one(self.db())
            .await?
            .map(|m| m.value))
    }
}

/// Sets meta `key` to `value`, replacing what was there.
async fn set_meta(db: &impl ConnectionTrait, key: &str, value: String) -> Result<(), StoreError> {
    meta::Entity::delete_by_id(key.to_owned()).exec(db).await?;
    meta::ActiveModel {
        key: Set(key.to_owned()),
        value: Set(value),
    }
    .insert(db)
    .await?;
    Ok(())
}

/// A certificate's hostname list as stored (JSON).
fn hostnames_json(hostnames: &[String]) -> String {
    serde_json::to_string(hostnames).expect("a list of strings")
}

/// A stored hostname list; empty if it does not read.
fn parse_hostnames(json: &str) -> Vec<String> {
    serde_json::from_str(json).unwrap_or_default()
}

/// A write transaction; [`Write::commit`] tells subscribers about recorded
/// changes and written events.
struct Write<'a> {
    store: &'a Store,
    txn: DatabaseTransaction,
    version: Option<i64>,
    /// An event was written.
    events: bool,
    _guard: tokio::sync::MutexGuard<'a, ()>,
}

impl Write<'_> {
    /// Appends to the change log, and to the events feed for sites,
    /// tunnels and zones created, changed or deleted
    /// ([`events::config_event`]).
    async fn record(
        &mut self,
        owner: &str,
        kind: &str,
        entity_id: Uuid,
        op: &str,
    ) -> Result<(), StoreError> {
        self.change(owner, kind, entity_id, op).await?;
        self.config_event(owner, kind, entity_id, op).await
    }

    /// Records a site, tunnel or zone that moved from `from` to `to` as a
    /// change of `to`'s; in the events feed it is deleted for `from` and
    /// created for `to`. After the row has its new owner.
    async fn record_move(
        &mut self,
        from: &str,
        to: &str,
        kind: &str,
        entity_id: Uuid,
    ) -> Result<(), StoreError> {
        self.change(to, kind, entity_id, "update").await?;
        self.config_event(from, kind, entity_id, "delete").await?;
        self.config_event(to, kind, entity_id, "create").await
    }

    /// Appends to the change log.
    async fn change(
        &mut self,
        owner: &str,
        kind: &str,
        entity_id: Uuid,
        op: &str,
    ) -> Result<(), StoreError> {
        let change = change::ActiveModel {
            owner: Set(owner.to_owned()),
            kind: Set(kind.to_owned()),
            entity_id: Set(entity_id),
            op: Set(op.to_owned()),
            at: Set(now()),
            ..Default::default()
        }
        .insert(&self.txn)
        .await?;
        self.version = Some(change.version);
        Ok(())
    }

    /// The event of `owner` a change `op` of `kind` makes, if any
    /// ([`events::config_event`]).
    async fn config_event(
        &mut self,
        owner: &str,
        kind: &str,
        entity_id: Uuid,
        op: &str,
    ) -> Result<(), StoreError> {
        if let Some((event, subject, data)) =
            events::config_event(&self.txn, kind, entity_id, op).await?
        {
            self.event(Some(owner), event, Some(&subject), data).await?;
        }
        Ok(())
    }

    /// Appends to the events feed (`kind`: one of
    /// [`mycel_api::types::events::kinds`]). The event becomes visible with
    /// the commit; it moves no change version (edges do not sync events).
    async fn event(
        &mut self,
        owner: Option<&str>,
        kind: &str,
        subject: Option<&str>,
        data: serde_json::Value,
    ) -> Result<(), StoreError> {
        event::ActiveModel {
            at: Set(now()),
            owner: Set(owner.map(str::to_owned)),
            kind: Set(kind.to_owned()),
            subject: Set(subject.map(str::to_owned)),
            data: Set(data.to_string()),
            ..Default::default()
        }
        .insert(&self.txn)
        .await?;
        self.events = true;
        Ok(())
    }

    async fn commit(self) -> Result<(), StoreError> {
        self.txn.commit().await?;
        if self.events {
            self.store
                .inner
                .events
                .send_modify(|n| *n = n.wrapping_add(1));
        }
        if let Some(version) = self.version {
            self.store.inner.version.send_if_modified(|current| {
                let newer = version > *current;
                if newer {
                    *current = version;
                }
                newer
            });
        }
        Ok(())
    }
}

impl std::ops::Deref for Write<'_> {
    type Target = DatabaseTransaction;

    fn deref(&self) -> &DatabaseTransaction {
        &self.txn
    }
}

/// Unix seconds, as the store keeps time.
pub fn now() -> i64 {
    i64::try_from(unix_now()).unwrap_or(i64::MAX)
}

/// Owners are opaque to Mycel: 1-128 letters, digits, `-`, `_`, `.`, `:`.
pub fn check_owner(owner: &str) -> Result<(), StoreError> {
    let ok = !owner.is_empty()
        && owner.len() <= 128
        && owner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'));
    if ok {
        Ok(())
    } else {
        Err(StoreError::Invalid(format!(
            "bad owner {owner:?}: use 1-128 letters, digits, '-', '_', '.' or ':'"
        )))
    }
}

/// Site and tunnel names: [`check_name`], and not a UUID (paths take both).
fn check_entity_name(name: &str) -> Result<(), StoreError> {
    check_name(name).map_err(StoreError::Invalid)?;
    if Uuid::parse_str(name).is_ok() {
        return Err(StoreError::Invalid(format!(
            "bad name {name:?}: a name must not look like an ID"
        )));
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod testing {
    //! Stores for tests: SQLite in a temporary file, and Postgres when
    //! `MYCEL_TEST_PG` names a server (`just test-pg`), in a fresh database.

    use sea_orm_migration::MigratorTrait;

    use super::*;

    /// An open store on a [`TestDb`] (dropped first).
    pub struct TestStore {
        pub store: Store,
        _db: TestDb,
    }

    /// A database for one test: a SQLite file in a temporary directory,
    /// or a fresh Postgres database; removed when dropped.
    pub struct TestDb {
        pub url: String,
        cleanup: Option<(String, String)>,
        dir: std::path::PathBuf,
    }

    impl TestDb {
        /// A SQLite file not created yet.
        pub fn sqlite() -> Self {
            let dir = std::env::temp_dir().join(format!("mycel-store-{}", Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            TestDb {
                url: format!("sqlite:{}", dir.join(SQLITE_FILE).display()),
                cleanup: None,
                dir,
            }
        }

        /// An empty Postgres database, when `MYCEL_TEST_PG` names a server.
        pub async fn postgres() -> Option<Self> {
            let admin_url = std::env::var("MYCEL_TEST_PG").ok()?;
            let name = format!("mycel_test_{}", Uuid::new_v4().simple());
            let admin = Database::connect(admin_url.as_str()).await.unwrap();
            admin
                .execute_unprepared(&format!("CREATE DATABASE \"{name}\""))
                .await
                .unwrap();
            let (base, query) = match admin_url.split_once('?') {
                Some((base, query)) => (base, format!("?{query}")),
                None => (admin_url.as_str(), String::new()),
            };
            let base = base.rsplit_once('/').map_or(base, |(server, _)| server);
            let dir = std::env::temp_dir().join(format!("mycel-store-{}", Uuid::new_v4()));
            Some(TestDb {
                url: format!("{base}/{name}{query}"),
                cleanup: Some((admin_url, name)),
                dir,
            })
        }

        /// SQLite always, Postgres when configured.
        pub async fn all() -> Vec<Self> {
            let mut dbs = vec![Self::sqlite()];
            dbs.extend(Self::postgres().await);
            dbs
        }

        /// Opens it as a store (migrated to the newest), with Pages blobs.
        pub async fn open(&self) -> Store {
            let store = Store::open(&self.url).await.unwrap();
            store.set_blobs(crate::blobs::Blobs::open(self.dir.join("pages")).unwrap());
            store
        }

        /// Opens it as a [`TestStore`].
        pub async fn into_store(self) -> TestStore {
            TestStore {
                store: self.open().await,
                _db: self,
            }
        }

        /// A raw connection that migrates nothing (and creates a SQLite
        /// file if needed).
        pub async fn connect(&self) -> DatabaseConnection {
            let mut options = ConnectOptions::new(self.url.as_str());
            options.sqlx_logging(false);
            if self.url.starts_with("sqlite:") {
                options.map_sqlx_sqlite_opts(|o| o.create_if_missing(true));
            }
            Database::connect(options).await.unwrap()
        }

        /// Migrates it up to migration number `last` (`25`: m0001 to m0025),
        /// without opening a store.
        pub async fn migrate_to(&self, last: u32) {
            let db = self.connect().await;
            migration::Migrator::up(&db, Some(last)).await.unwrap();
            db.close().await.unwrap();
        }
    }

    impl Drop for TestDb {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
            if let Some((admin_url, name)) = self.cleanup.take() {
                // Dropping needs a runtime of its own: tests end theirs first.
                std::thread::spawn(move || {
                    let runtime = tokio::runtime::Runtime::new().unwrap();
                    runtime.block_on(async {
                        if let Ok(db) = Database::connect(admin_url.as_str()).await {
                            let _ = db
                                .execute_unprepared(&format!(
                                    "DROP DATABASE IF EXISTS \"{name}\" WITH (FORCE)"
                                ))
                                .await;
                        }
                    });
                })
                .join()
                .unwrap();
            }
        }
    }

    pub async fn sqlite() -> TestStore {
        TestDb::sqlite().into_store().await
    }

    pub async fn postgres() -> Option<TestStore> {
        Some(TestDb::postgres().await?.into_store().await)
    }

    /// SQLite always, Postgres when configured.
    pub async fn all() -> Vec<TestStore> {
        let mut stores = vec![sqlite().await];
        stores.extend(postgres().await);
        stores
    }

    /// A site spec with `hostnames` and `origin` (parsed), the rest as a
    /// new site has it.
    pub fn site_spec(name: &str, hostnames: &[&str], origin: &str) -> SiteSpec {
        SiteSpec {
            name: name.into(),
            hostnames: hostnames.iter().map(|h| h.to_string()).collect(),
            origin: Some(origin.parse().unwrap()),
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
            redirects: Vec::new(),
            rewrites: Vec::new(),
        }
    }

    /// A self-signed certificate (PEM) and its key for `names`, valid from
    /// January 1 of one year until January 1 of another.
    pub fn cert(names: &[&str], from: i32, until: i32) -> (String, String) {
        let january_1 = |year| rcgen::date_time_ymd(year, 1, 1).unix_timestamp();
        cert_between(names, january_1(from), january_1(until))
    }

    /// A self-signed certificate (PEM) and its key for `names`, valid
    /// between two Unix times (for one relative to now).
    pub fn cert_between(names: &[&str], not_before: i64, not_after: i64) -> (String, String) {
        let at = |t| time::OffsetDateTime::from_unix_timestamp(t).unwrap();
        let key = rcgen::KeyPair::generate().unwrap();
        let names: Vec<String> = names.iter().map(|n| n.to_string()).collect();
        let mut params = rcgen::CertificateParams::new(names).unwrap();
        params.not_before = at(not_before);
        params.not_after = at(not_after);
        (params.self_signed(&key).unwrap().pem(), key.serialize_pem())
    }
}
