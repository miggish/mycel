//! Going back to an older schema (`mycel store migrate-down`): reverts the
//! newest migrations of a stopped store, so an older mycel can open it
//! again. Only migrations whose down migration is verified
//! ([`VERIFIED_DOWNS`]) are reverted, all in one transaction.
//!
//! Whether the store is in use: every open [`Store`](super::Store) holds
//! it shared, migrate-down takes it exclusively, so neither starts while
//! the other runs. On SQLite the hold is a `flock` on `<db file>.lock` next
//! to the database (not on the database file itself: closing another
//! descriptor of it would drop SQLite's own locks). On Postgres it is an
//! advisory lock of the database ([`HOLD_LOCK`]): shared on a connection of
//! the store's own while it is open, exclusive for the transaction
//! migrate-down runs in. If that connection breaks, the store takes the
//! lock again and checks its migrations; a store migrated down meanwhile is
//! lost to the process ([`Store::subscribe_lost`](super::Store::subscribe_lost)):
//! writes are refused and the daemon stops.

use std::{
    fs::{File, OpenOptions, TryLockError},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use sea_orm::{
    ConnectOptions, ConnectionTrait, Database, DatabaseConnection, DatabaseTransaction, DbBackend,
    Statement, TransactionTrait,
    sqlx::{self, Connection, postgres::PgConnection},
};
use sea_orm_migration::{IntoSchemaManagerConnection, MigratorTrait, SchemaManager};
use serde::Serialize;
use tokio::sync::watch;

use super::{
    HOLD_LOCK, StoreError,
    migration::{Migrator, VERIFIED_DOWNS},
};
use crate::state::StateError;

/// How long migrate-down waits for holders that are going away (a stopped
/// mycel's Postgres session ends a moment after it exits).
#[cfg(not(test))]
const HOLD_WAIT: Duration = Duration::from_secs(3);
#[cfg(test)]
const HOLD_WAIT: Duration = Duration::from_secs(1);
/// How often an open store checks the connection that holds it (Postgres).
const HOLD_CHECK: Duration = Duration::from_secs(30);
/// How long that check, or taking the hold again, may take.
const HOLD_TIMEOUT: Duration = Duration::from_secs(10);

/// What `mycel store migrate-down` found, and did with `--apply`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Downgrade {
    /// `sqlite` or `postgres`.
    pub backend: &'static str,
    /// The SQLite file, or the Postgres URL without password and parameters.
    pub location: String,
    /// The newest migration applied (before reverting).
    pub from: String,
    /// The migration to go back to.
    pub to: String,
    /// What is (or would be) reverted, newest first; empty when the store
    /// is not newer than `to`.
    pub revert: Vec<Revert>,
    /// Another mycel holds the store (dry run only; `--apply` refuses).
    pub in_use: bool,
    /// The migrations were reverted.
    pub applied: bool,
}

/// One migration to revert.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Revert {
    pub migration: String,
    /// What reverting it gives up.
    pub gives_up: String,
}

/// Reverts the migrations of the store at `url` newer than `to` (a number
/// such as `25`, `m0025` or the full name) with `apply`; without, only
/// finds out what it would revert. Never migrates the store up.
pub async fn migrate_down(url: &str, to: &str, apply: bool) -> Result<Downgrade, StoreError> {
    let to = target(to)?;
    let session = Session::connect(url).await?;
    let result = session.run(&to, apply).await;
    let _ = session.db.close().await;
    result
}

/// What reverting `name` gives up, if its down migration is verified.
fn verified(name: &str) -> Option<&'static str> {
    VERIFIED_DOWNS
        .iter()
        .find(|(verified, _)| *verified == name)
        .map(|(_, gives_up)| *gives_up)
}

/// The migration `text` names: its number (`25`, `m0025`) or name.
fn target(text: &str) -> Result<String, StoreError> {
    let text = text.trim();
    let digits = text.strip_prefix('m').unwrap_or(text);
    let prefix = match digits.parse::<u32>() {
        Ok(number) if digits.bytes().all(|b| b.is_ascii_digit()) => Some(format!("m{number:04}_")),
        _ => None,
    };
    let names: Vec<String> = Migrator::migrations()
        .iter()
        .map(|m| m.name().to_owned())
        .collect();
    let found = names.iter().find(|name| match &prefix {
        Some(prefix) => name.starts_with(prefix.as_str()),
        None => *name == text,
    });
    found.cloned().ok_or_else(|| {
        StoreError::Invalid(format!(
            "unknown migration {text:?}: use its number (25, m0025) or its name \
             (m0025_fallbacks_access_rules); this mycel knows {} to {}",
            names.first().map_or("", String::as_str),
            names.last().map_or("", String::as_str),
        ))
    })
}

/// The newest applied migration and what going back to `to` reverts.
struct Plan {
    from: String,
    steps: Vec<Revert>,
}

/// Checks that the store can go back to `to` and lists the migrations to
/// revert, newest first.
async fn plan(db: &DatabaseTransaction, to: &str) -> Result<Plan, StoreError> {
    let applied = applied(db).await?;
    let known: Vec<String> = Migrator::migrations()
        .iter()
        .map(|m| m.name().to_owned())
        .collect();
    let unknown: Vec<&str> = applied
        .iter()
        .filter(|name| !known.contains(name))
        .map(String::as_str)
        .collect();
    if !unknown.is_empty() {
        return Err(StoreError::Conflict(format!(
            "a newer mycel migrated this store ({}): this one cannot revert that; use the newer \
             one's migrate-down, or restore the copy of the store",
            unknown.join(", ")
        )));
    }
    // Applied, in the order they run (the table may list them otherwise).
    let applied: Vec<&String> = known.iter().filter(|name| applied.contains(name)).collect();
    let Some(from) = applied.last().map(|name| (*name).clone()) else {
        return Err(StoreError::NotFound(
            "no migrations applied: not a mycel store".into(),
        ));
    };
    let target = known
        .iter()
        .position(|name| name == to)
        .expect("a known name");
    let newer: Vec<&String> = applied
        .iter()
        .rev()
        .copied()
        .filter(|name| known.iter().position(|n| n == *name) > Some(target))
        .collect();
    if newer.is_empty() {
        return Ok(Plan {
            from,
            steps: Vec::new(),
        });
    }
    if !applied.iter().any(|name| *name == to) {
        return Err(StoreError::Conflict(format!(
            "{to} is not applied to this store, but newer ones are: restore the copy of the store \
             instead"
        )));
    }
    let mut steps = Vec::new();
    for name in newer {
        let Some(gives_up) = verified(name) else {
            let oldest = applied
                .iter()
                .rev()
                .find(|name| verified(name).is_none())
                .map_or(from.as_str(), |name| name.as_str());
            return Err(StoreError::Invalid(format!(
                "{name} has no verified down migration: this mycel goes back to {oldest} at the \
                 oldest; to go back further, restore the copy of the store taken before the \
                 upgrade"
            )));
        };
        steps.push(Revert {
            migration: name.clone(),
            gives_up: gives_up.to_owned(),
        });
    }
    Ok(Plan { from, steps })
}

/// The applied migrations as `mycel_migrations` lists them, read only.
async fn applied<'c, C>(db: &'c C) -> Result<Vec<String>, StoreError>
where
    C: ConnectionTrait,
    &'c C: IntoSchemaManagerConnection<'c>,
{
    let table = Migrator::migration_table_name().to_string();
    if !SchemaManager::new(db).has_table(&table).await? {
        return Err(StoreError::NotFound(format!(
            "no {table} table: not a mycel store"
        )));
    }
    let rows = db
        .query_all_raw(Statement::from_string(
            db.get_database_backend(),
            format!("SELECT version FROM {table} ORDER BY version"),
        ))
        .await?;
    rows.iter()
        .map(|row| row.try_get::<String>("", "version").map_err(Into::into))
        .collect()
}

/// A connection to the store for migrate-down; opens nothing new and
/// migrates nothing up.
struct Session {
    db: DatabaseConnection,
    location: String,
    /// SQLite: the database file (none in memory).
    file: Option<PathBuf>,
}

impl Session {
    async fn connect(url: &str) -> Result<Self, StoreError> {
        let mut options = ConnectOptions::new(url);
        options
            .sqlx_logging(false)
            .connect_timeout(Duration::from_secs(10))
            .max_connections(1);
        let (location, file) = if url.starts_with("sqlite:") {
            let file = sqlite_file(url);
            if let Some(path) = file.as_ref().filter(|path| !path.exists()) {
                return Err(StoreError::NotFound(format!(
                    "no store at {}",
                    path.display()
                )));
            }
            options.map_sqlx_sqlite_opts(|o| {
                o.create_if_missing(false)
                    .busy_timeout(Duration::from_secs(5))
            });
            let location = file
                .as_ref()
                .map_or("in memory".into(), |path| path.display().to_string());
            (location, file)
        } else {
            (postgres_location(url), None)
        };
        let db = Database::connect(options).await?;
        Ok(Self { db, location, file })
    }

    /// Lists what going back to `to` reverts, and reverts it with `apply`
    /// (all or nothing).
    async fn run(&self, to: &str, apply: bool) -> Result<Downgrade, StoreError> {
        // Read only first: what is refused, or has nothing to revert, does
        // not wait for the store to be free.
        let txn = self.db.begin().await?;
        let planned = self.revert(&txn, to, false, false).await;
        let _ = txn.rollback().await;
        let mut report = planned?;
        if !apply || report.revert.is_empty() {
            if !apply {
                report.in_use = self.in_use().await?;
            }
            return Ok(report);
        }
        // Planned again under the lock: the store may have changed.
        let (lock, txn) = self.exclusive().await?;
        let result = self.revert(&txn, to, true, false).await;
        match &result {
            Ok(report) if report.applied => txn.commit().await?,
            Ok(_) => txn.rollback().await?,
            Err(_) => {
                let _ = txn.rollback().await;
            }
        }
        drop(lock);
        result
    }

    async fn revert(
        &self,
        txn: &DatabaseTransaction,
        to: &str,
        apply: bool,
        in_use: bool,
    ) -> Result<Downgrade, StoreError> {
        let plan = plan(txn, to).await?;
        let mut report = Downgrade {
            backend: self.backend(),
            location: self.location.clone(),
            from: plan.from,
            to: to.to_owned(),
            revert: plan.steps,
            in_use,
            applied: false,
        };
        if !apply || report.revert.is_empty() {
            return Ok(report);
        }
        let steps = u32::try_from(report.revert.len()).unwrap_or(u32::MAX);
        Migrator::down(txn, Some(steps)).await?;
        let now = applied(txn).await?;
        if now.last().map(String::as_str) != Some(to) {
            return Err(StoreError::Conflict(format!(
                "reverting would leave the store at {} instead of {to}; nothing changed",
                now.last().map_or("nothing", String::as_str)
            )));
        }
        report.applied = true;
        Ok(report)
    }

    fn backend(&self) -> &'static str {
        match self.db.get_database_backend() {
            DbBackend::Postgres => "postgres",
            DbBackend::Sqlite => "sqlite",
            _ => "other",
        }
    }

    /// Whether an open store holds it; takes nothing that stays.
    async fn in_use(&self) -> Result<bool, StoreError> {
        match self.db.get_database_backend() {
            DbBackend::Postgres => {
                let (class, object) = (HOLD_LOCK >> 32, HOLD_LOCK & 0xffff_ffff);
                let row = self
                    .db
                    .query_one_raw(Statement::from_string(
                        DbBackend::Postgres,
                        format!(
                            "SELECT EXISTS (SELECT 1 FROM pg_locks WHERE locktype = 'advisory' \
                             AND database = (SELECT oid FROM pg_database WHERE datname = \
                             current_database()) AND classid::bigint = {class} AND objid::bigint \
                             = {object} AND objsubid = 1) AS held"
                        ),
                    ))
                    .await?;
                Ok(row.map_or(Ok(false), |row| row.try_get("", "held"))?)
            }
            _ => {
                let Some(path) = self.file.as_deref().map(lock_path) else {
                    return Ok(false);
                };
                let file = match File::open(&path) {
                    Ok(file) => file,
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
                    Err(source) => return Err(StateError::Io { path, source }.into()),
                };
                match file.try_lock() {
                    Ok(()) => Ok(false),
                    Err(TryLockError::WouldBlock) => Ok(true),
                    Err(TryLockError::Error(source)) => Err(StateError::Io { path, source }.into()),
                }
            }
        }
    }

    /// Takes the store exclusively and starts the transaction to revert
    /// in; the SQLite lock file stays locked until dropped, the Postgres
    /// lock until the transaction ends.
    async fn exclusive(&self) -> Result<(Option<File>, DatabaseTransaction), StoreError> {
        let deadline = Instant::now() + HOLD_WAIT;
        match self.db.get_database_backend() {
            DbBackend::Postgres => {
                let txn = self.db.begin().await?;
                loop {
                    let row = txn
                        .query_one_raw(Statement::from_string(
                            DbBackend::Postgres,
                            format!("SELECT pg_try_advisory_xact_lock({HOLD_LOCK}) AS locked"),
                        ))
                        .await?;
                    if row.map_or(Ok(false), |row| row.try_get("", "locked"))? {
                        return Ok((None, txn));
                    }
                    if Instant::now() >= deadline {
                        txn.rollback().await?;
                        return Err(in_use());
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
            _ => {
                let file = match self.file.as_deref() {
                    Some(db) => Some(lock_file(db, Lock::Exclusive).await?),
                    None => None,
                };
                Ok((file, self.db.begin().await?))
            }
        }
    }
}

fn in_use() -> StoreError {
    StoreError::Unavailable(
        "the store is in use (a running mycel holds it): stop every mycel using this store (API \
         nodes, role = \"all\" daemons) first"
            .into(),
    )
}

fn being_migrated_down() -> StoreError {
    StoreError::Unavailable(
        "the store is being migrated down (mycel store migrate-down); start mycel again when that \
         is done"
            .into(),
    )
}

/// The SQLite database file of `url` (`sqlite:<path>` or
/// `sqlite://<path>`, parameters after `?`); none in memory.
pub(super) fn sqlite_file(url: &str) -> Option<PathBuf> {
    let rest = url
        .strip_prefix("sqlite://")
        .or_else(|| url.strip_prefix("sqlite:"))?;
    let (path, query) = rest.split_once('?').unwrap_or((rest, ""));
    let memory = path.is_empty()
        || path == ":memory:"
        || query.split('&').any(|param| param == "mode=memory");
    (!memory).then(|| PathBuf::from(path))
}

/// `<db file>.lock`, the file SQLite stores are held by.
pub(super) fn lock_path(db: &Path) -> PathBuf {
    let mut path = db.as_os_str().to_owned();
    path.push(".lock");
    PathBuf::from(path)
}

/// How [`lock_file`] locks.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Lock {
    /// An open store.
    Shared,
    /// migrate-down.
    Exclusive,
}

/// Locks the lock file of the database `db`, waiting up to [`HOLD_WAIT`]
/// for the other side to let go: a holder that is stopping, or a dry run
/// that briefly checks whether the store is held.
async fn lock_file(db: &Path, lock: Lock) -> Result<File, StoreError> {
    let file = open_lock_file(db)?;
    let deadline = Instant::now() + HOLD_WAIT;
    loop {
        let tried = match lock {
            Lock::Shared => file.try_lock_shared(),
            Lock::Exclusive => file.try_lock(),
        };
        match tried {
            Ok(()) => return Ok(file),
            Err(TryLockError::WouldBlock) if Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(TryLockError::WouldBlock) => {
                return Err(match lock {
                    Lock::Shared => being_migrated_down(),
                    Lock::Exclusive => in_use(),
                });
            }
            Err(TryLockError::Error(source)) => {
                return Err(StateError::Io {
                    path: lock_path(db),
                    source,
                }
                .into());
            }
        }
    }
}

/// Opens the lock file of the database `db` read only (a `flock` needs no
/// more), so any user that can read it can hold it. A missing one is
/// created with the database file's owner, group and mode where it can be
/// (best effort): a lock file created by `root` (`sudo mycel check`) must
/// not keep the service's user out.
fn open_lock_file(db: &Path) -> Result<File, StoreError> {
    let path = lock_path(db);
    let io = |source| -> StoreError {
        StateError::Io {
            path: path.clone(),
            source,
        }
        .into()
    };
    match File::open(&path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        opened => return opened.map_err(io),
    }
    let file = match OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&path)
    {
        Ok(file) => file,
        // Another process made it meanwhile.
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            return File::open(&path).map_err(io);
        }
        Err(err) => return Err(io(err)),
    };
    // On the open file, never the path: a path swapped for a symlink
    // meanwhile must not hand another file over.
    if let Ok(meta) = std::fs::metadata(db) {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let _ = std::os::unix::fs::fchown(&file, Some(meta.uid()), Some(meta.gid()));
        let mode = meta.mode() & 0o666;
        let _ = file.set_permissions(std::fs::Permissions::from_mode(mode));
    }
    Ok(file)
}

/// A Postgres URL to show: no password, no parameters (which may hold one).
fn postgres_location(url: &str) -> String {
    let base = url.split(['?', '#']).next().unwrap_or(url);
    let Some((scheme, rest)) = base.split_once("://") else {
        return "postgres".into();
    };
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    let authority = match authority.rsplit_once('@') {
        Some((user, host)) => {
            let user = user.split(':').next().unwrap_or_default();
            format!("{user}@{host}")
        }
        None => authority.to_owned(),
    };
    format!("{scheme}://{authority}/{path}")
}

/// An open store's shared hold (see the module docs); released when
/// dropped.
pub(super) enum Hold {
    /// Nothing to hold (a SQLite store in memory, or a Postgres store until its
    /// hold is taken).
    None,
    /// The locked `<db file>.lock`.
    Sqlite(#[allow(dead_code)] File),
    /// The task that keeps the connection holding the advisory lock.
    Postgres(tokio::task::AbortHandle),
}

impl Drop for Hold {
    fn drop(&mut self) {
        if let Self::Postgres(task) = self {
            task.abort();
        }
    }
}

impl Hold {
    /// Holds the SQLite store of `url` (before opening it); nothing for
    /// other URLs and in memory.
    pub(super) async fn sqlite(url: &str) -> Result<Self, StoreError> {
        match sqlite_file(url) {
            Some(db) => Ok(Self::Sqlite(lock_file(&db, Lock::Shared).await?)),
            None => Ok(Self::None),
        }
    }

    /// Holds the Postgres store `db` on a connection of its own, checked
    /// every [`HOLD_CHECK`] and taken again if it broke. If the store was
    /// migrated down meanwhile, or is being migrated down, it is lost to
    /// this process: the returned [`Lost`] then says why.
    pub(super) async fn postgres(db: &DatabaseConnection) -> Result<(Self, Lost), StoreError> {
        let pool = db.get_postgres_connection_pool().clone();
        let mut held = hold_connection(&pool)
            .await
            .map_err(hold_failed)?
            .ok_or_else(being_migrated_down)?;
        let (lost, lost_rx) = watch::channel(None);
        let db = db.clone();
        let task = tokio::spawn(async move {
            loop {
                tokio::time::sleep(HOLD_CHECK).await;
                if let Ok(Ok(())) = tokio::time::timeout(HOLD_TIMEOUT, held.ping()).await {
                    continue;
                }
                tracing::warn!("lost the connection that holds the store; holding it again");
                let mut wait = Duration::from_secs(1);
                held = loop {
                    match retake(&pool, &db).await {
                        Retake::Held(conn) => {
                            tracing::info!("holding the store again");
                            break conn;
                        }
                        Retake::Lost(why) => {
                            tracing::error!("{why}");
                            lost.send_replace(Some(why));
                            return;
                        }
                        Retake::Retry(err) => {
                            tracing::warn!("cannot hold the store again: {err}");
                        }
                    }
                    tokio::time::sleep(wait).await;
                    wait = (wait * 2).min(HOLD_CHECK);
                };
            }
        });
        Ok((Self::Postgres(task.abort_handle()), lost_rx))
    }
}

/// Why this process lost its store (none while it holds it): the store
/// was migrated down under it. Writes are refused from then on.
pub(super) type Lost = watch::Receiver<Option<String>>;

/// A store that cannot be lost (SQLite keeps its lock with the open file).
pub(super) fn never_lost() -> Lost {
    watch::channel(None).1
}

/// What taking the hold again came to.
enum Retake {
    Held(PgConnection),
    /// The store is lost to this process, and why.
    Lost(String),
    /// Not now (the database is unreachable, ...): try again later.
    Retry(String),
}

/// Takes the hold again after its connection broke, and checks that the
/// store was not migrated down meanwhile.
async fn retake(pool: &sqlx::PgPool, db: &DatabaseConnection) -> Retake {
    let conn = match tokio::time::timeout(HOLD_TIMEOUT, hold_connection(pool)).await {
        Ok(Ok(Some(conn))) => conn,
        Ok(Ok(None)) => {
            return Retake::Lost(
                "the store is being migrated down (mycel store migrate-down) under this mycel: \
                 stopping; start the mycel that matches the store"
                    .into(),
            );
        }
        Ok(Err(err)) => return Retake::Retry(err.to_string()),
        Err(_) => return Retake::Retry("timed out".into()),
    };
    match tokio::time::timeout(HOLD_TIMEOUT, migrations_intact(db)).await {
        Ok(Ok(true)) => Retake::Held(conn),
        Ok(Ok(false)) => Retake::Lost(
            "the store was migrated down (mycel store migrate-down) under this mycel: stopping; \
             start the mycel that matches the store"
                .into(),
        ),
        Ok(Err(err)) => Retake::Retry(err.to_string()),
        Err(_) => Retake::Retry("timed out".into()),
    }
}

/// Whether every migration this binary knows is still applied (an open
/// store migrated them all).
async fn migrations_intact(db: &DatabaseConnection) -> Result<bool, StoreError> {
    let applied = applied(db).await?;
    Ok(Migrator::migrations()
        .iter()
        .all(|migration| applied.iter().any(|name| name == migration.name())))
}

/// A connection of its own holding the store shared; none while
/// migrate-down holds it.
async fn hold_connection(pool: &sqlx::PgPool) -> Result<Option<PgConnection>, sqlx::Error> {
    let mut conn = pool.acquire().await?.detach();
    let held: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock_shared($1)")
        .bind(HOLD_LOCK)
        .fetch_one(&mut conn)
        .await?;
    Ok(held.then_some(conn))
}

fn hold_failed(err: sqlx::Error) -> StoreError {
    StoreError::Unavailable(format!("cannot hold the store: {err}"))
}

#[cfg(test)]
mod tests;
