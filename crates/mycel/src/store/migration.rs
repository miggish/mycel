//! The store's schema, for SQLite and Postgres alike. Migrations are frozen
//! once released: change the schema with a new one, and keep
//! `crate::store::entity` in step.

use sea_orm::{DbBackend, Statement};
use sea_orm_migration::{async_trait::async_trait, prelude::*, schema::*};

pub struct Migrator;

#[async_trait]
impl MigratorTrait for Migrator {
    fn migrations() -> Vec<Box<dyn MigrationTrait>> {
        vec![
            Box::new(M0001Init),
            Box::new(M0002Acme),
            Box::new(M0003Edges),
            Box::new(M0004Cache),
            Box::new(M0005EdgeListeners),
            Box::new(M0006EdgeStats),
            Box::new(M0007EdgeTop),
            Box::new(M0008HttpsRedirect),
            Box::new(M0009HeaderRules),
            Box::new(M0010UsageDays),
            Box::new(M0011Zones),
            Box::new(M0012OriginHttps),
            Box::new(M0013Pages),
            Box::new(M0014Routes),
            Box::new(M0015HtmlHandling),
            Box::new(M0016CanonicalHostname),
            Box::new(M0017PagesSeq),
            Box::new(M0018PausedOwners),
            Box::new(M0019Http3Hsts),
            Box::new(M0020SiteManaged),
            Box::new(M0021SiteRedirects),
            Box::new(M0022EdgeMesh),
            Box::new(M0023RelayStats),
            Box::new(M0024MarkdownNegotiation),
            Box::new(M0025FallbacksAccessRules),
            Box::new(M0026OwnersEvents),
            Box::new(M0027EdgeServerCert),
        ]
    }

    /// Not the default `seaql_migrations`: the database may be shared.
    fn migration_table_name() -> DynIden {
        "mycel_migrations".into_iden()
    }
}

/// The migrations `mycel store migrate-down` reverts: those whose down
/// migration is verified on a store with data, each with what reverting it
/// gives up. Add one only with a test that reverts it on a store with data
/// and compares the schema with a store migrated only to the one before
/// (as in `store::downgrade`'s tests).
pub(super) const VERIFIED_DOWNS: &[(&str, &str)] = &[
    (
        "m0027_edge_server_cert",
        "forgets when the edges' server certificates expire",
    ),
    (
        "m0026_owners_events",
        "drops the owner limits and the events feed; frozen owners become active, paused owners \
         stay paused",
    ),
];

struct M0001Init;

/// Stored in `mycel_migrations`: never change a released name.
/// (`DeriveMigrationName` would use the file name, the same for all.)
impl MigrationName for M0001Init {
    fn name(&self) -> &str {
        "m0001_init"
    }
}

#[derive(DeriveIden)]
enum Tunnels {
    Table,
    Id,
    Owner,
    Name,
    Enabled,
    EnrolledAt,
    CreatedAt,
    UpdatedAt,
}

#[derive(DeriveIden)]
enum Sites {
    Table,
    Id,
    Owner,
    Name,
    OriginHttp,
    OriginTunnelId,
    OwnerHints,
    CreatedAt,
    UpdatedAt,
}

#[derive(DeriveIden)]
enum SiteHostnames {
    Table,
    Hostname,
    SiteId,
    Position,
}

#[derive(DeriveIden)]
enum Enrollments {
    Table,
    TokenSha256,
    TunnelId,
    ExpiresAt,
}

#[derive(DeriveIden)]
enum ApiTokens {
    Table,
    Id,
    SecretSha256,
    Name,
    Owner,
    Scopes,
    Constraints,
    CreatedBy,
    CreatedAt,
    ExpiresAt,
    LastUsedAt,
    RevokedAt,
}

#[derive(DeriveIden)]
enum Cas {
    Table,
    Name,
    CertPem,
    KeyPem,
    CreatedAt,
}

#[derive(DeriveIden)]
enum Meta {
    Table,
    Key,
    Value,
}

#[derive(DeriveIden)]
enum Changes {
    Table,
    Version,
    Owner,
    Kind,
    EntityId,
    Op,
    At,
}

#[async_trait]
impl MigrationTrait for M0001Init {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table(Tunnels::Table)
                    .col(uuid(Tunnels::Id).primary_key())
                    .col(string(Tunnels::Owner))
                    .col(string(Tunnels::Name))
                    .col(boolean(Tunnels::Enabled))
                    .col(big_integer_null(Tunnels::EnrolledAt))
                    .col(big_integer(Tunnels::CreatedAt))
                    .col(big_integer(Tunnels::UpdatedAt))
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("tunnels_owner_name")
                    .table(Tunnels::Table)
                    .col(Tunnels::Owner)
                    .col(Tunnels::Name)
                    .unique()
                    .to_owned(),
            )
            .await?;

        manager
            .create_table(
                Table::create()
                    .table(Sites::Table)
                    .col(uuid(Sites::Id).primary_key())
                    .col(string(Sites::Owner))
                    .col(string(Sites::Name))
                    .col(string_null(Sites::OriginHttp))
                    .col(uuid_null(Sites::OriginTunnelId))
                    .col(boolean_null(Sites::OwnerHints))
                    .col(big_integer(Sites::CreatedAt))
                    .col(big_integer(Sites::UpdatedAt))
                    // A tunnel in use by a site cannot be deleted.
                    .foreign_key(
                        ForeignKey::create()
                            .name("sites_origin_tunnel_fk")
                            .from(Sites::Table, Sites::OriginTunnelId)
                            .to(Tunnels::Table, Tunnels::Id)
                            .on_delete(ForeignKeyAction::Restrict),
                    )
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("sites_owner_name")
                    .table(Sites::Table)
                    .col(Sites::Owner)
                    .col(Sites::Name)
                    .unique()
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("sites_origin_tunnel")
                    .table(Sites::Table)
                    .col(Sites::OriginTunnelId)
                    .to_owned(),
            )
            .await?;

        manager
            .create_table(
                Table::create()
                    .table(SiteHostnames::Table)
                    .col(string(SiteHostnames::Hostname).primary_key())
                    .col(uuid(SiteHostnames::SiteId))
                    .col(integer(SiteHostnames::Position))
                    .foreign_key(
                        ForeignKey::create()
                            .name("site_hostnames_site_fk")
                            .from(SiteHostnames::Table, SiteHostnames::SiteId)
                            .to(Sites::Table, Sites::Id)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("site_hostnames_site")
                    .table(SiteHostnames::Table)
                    .col(SiteHostnames::SiteId)
                    .to_owned(),
            )
            .await?;

        manager
            .create_table(
                Table::create()
                    .table(Enrollments::Table)
                    .col(string(Enrollments::TokenSha256).primary_key())
                    .col(uuid(Enrollments::TunnelId))
                    .col(big_integer(Enrollments::ExpiresAt))
                    .foreign_key(
                        ForeignKey::create()
                            .name("enrollments_tunnel_fk")
                            .from(Enrollments::Table, Enrollments::TunnelId)
                            .to(Tunnels::Table, Tunnels::Id)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("enrollments_tunnel")
                    .table(Enrollments::Table)
                    .col(Enrollments::TunnelId)
                    .to_owned(),
            )
            .await?;

        manager
            .create_table(
                Table::create()
                    .table(ApiTokens::Table)
                    .col(string(ApiTokens::Id).primary_key())
                    .col(string(ApiTokens::SecretSha256))
                    .col(string(ApiTokens::Name))
                    .col(string_null(ApiTokens::Owner))
                    .col(string(ApiTokens::Scopes))
                    .col(text_null(ApiTokens::Constraints))
                    .col(string(ApiTokens::CreatedBy))
                    .col(big_integer(ApiTokens::CreatedAt))
                    .col(big_integer_null(ApiTokens::ExpiresAt))
                    .col(big_integer_null(ApiTokens::LastUsedAt))
                    .col(big_integer_null(ApiTokens::RevokedAt))
                    .to_owned(),
            )
            .await?;

        manager
            .create_table(
                Table::create()
                    .table(Cas::Table)
                    .col(string(Cas::Name).primary_key())
                    .col(text(Cas::CertPem))
                    .col(text(Cas::KeyPem))
                    .col(big_integer(Cas::CreatedAt))
                    .to_owned(),
            )
            .await?;

        manager
            .create_table(
                Table::create()
                    .table(Meta::Table)
                    .col(string(Meta::Key).primary_key())
                    .col(text(Meta::Value))
                    .to_owned(),
            )
            .await?;

        manager
            .create_table(
                Table::create()
                    .table(Changes::Table)
                    .col(big_pk_auto(Changes::Version))
                    .col(string(Changes::Owner))
                    .col(string(Changes::Kind))
                    .col(uuid(Changes::EntityId))
                    .col(string(Changes::Op))
                    .col(big_integer(Changes::At))
                    .to_owned(),
            )
            .await?;
        Ok(())
    }

    async fn down(&self, _manager: &SchemaManager) -> Result<(), DbErr> {
        Err(DbErr::Migration(
            "the first migration cannot be undone; drop the database instead".into(),
        ))
    }
}

struct M0002Acme;

impl MigrationName for M0002Acme {
    fn name(&self) -> &str {
        "m0002_acme"
    }
}

#[derive(DeriveIden)]
enum AcmeAccounts {
    Table,
    Directory,
    Credentials,
    CreatedAt,
}

#[derive(DeriveIden)]
enum SiteCerts {
    Table,
    SiteId,
    Hostnames,
    CertPem,
    KeyPem,
    NotAfter,
    Failures,
    LastError,
    NextAttemptAt,
    UpdatedAt,
}

#[derive(DeriveIden)]
enum AcmeChallenges {
    Table,
    Token,
    KeyAuthorization,
    ExpiresAt,
}

/// Certificates for visitors (ACME HTTP-01): the account per directory, one
/// certificate per site (with the issuer's backoff), and the open
/// challenges every edge answers.
#[async_trait]
impl MigrationTrait for M0002Acme {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table(AcmeAccounts::Table)
                    .col(string(AcmeAccounts::Directory).primary_key())
                    .col(text(AcmeAccounts::Credentials))
                    .col(big_integer(AcmeAccounts::CreatedAt))
                    .to_owned(),
            )
            .await?;

        manager
            .create_table(
                Table::create()
                    .table(SiteCerts::Table)
                    .col(uuid(SiteCerts::SiteId).primary_key())
                    // JSON list of the names the certificate covers.
                    .col(text(SiteCerts::Hostnames))
                    .col(text_null(SiteCerts::CertPem))
                    .col(text_null(SiteCerts::KeyPem))
                    .col(big_integer_null(SiteCerts::NotAfter))
                    .col(integer(SiteCerts::Failures))
                    .col(text_null(SiteCerts::LastError))
                    .col(big_integer(SiteCerts::NextAttemptAt))
                    .col(big_integer(SiteCerts::UpdatedAt))
                    .foreign_key(
                        ForeignKey::create()
                            .name("site_certs_site_fk")
                            .from(SiteCerts::Table, SiteCerts::SiteId)
                            .to(Sites::Table, Sites::Id)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .to_owned(),
            )
            .await?;

        manager
            .create_table(
                Table::create()
                    .table(AcmeChallenges::Table)
                    .col(string(AcmeChallenges::Token).primary_key())
                    .col(text(AcmeChallenges::KeyAuthorization))
                    .col(big_integer(AcmeChallenges::ExpiresAt))
                    .to_owned(),
            )
            .await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for table in [
            AcmeChallenges::Table.into_iden(),
            SiteCerts::Table.into_iden(),
            AcmeAccounts::Table.into_iden(),
        ] {
            manager
                .drop_table(Table::drop().table(table).to_owned())
                .await?;
        }
        Ok(())
    }
}

struct M0003Edges;

impl MigrationName for M0003Edges {
    fn name(&self) -> &str {
        "m0003_edges"
    }
}

#[derive(DeriveIden)]
enum Edges {
    Table,
    Id,
    Name,
    ServerNames,
    CreatedAt,
    EnrolledAt,
    LastSeenAt,
    VersionAcked,
    CertSha256,
    PrevCertSha256,
    CertNotAfter,
}

#[derive(DeriveIden)]
enum EdgeEnrollments {
    Table,
    TokenSha256,
    EdgeId,
    ExpiresAt,
}

/// Remote edges: their identity (the client certificate they sync with) and
/// one-time enrollment tokens.
#[async_trait]
impl MigrationTrait for M0003Edges {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table(Edges::Table)
                    .col(uuid(Edges::Id).primary_key())
                    .col(string_uniq(Edges::Name))
                    // JSON list, from the enrollment.
                    .col(text(Edges::ServerNames))
                    .col(big_integer(Edges::CreatedAt))
                    .col(big_integer_null(Edges::EnrolledAt))
                    .col(big_integer_null(Edges::LastSeenAt))
                    .col(big_integer_null(Edges::VersionAcked))
                    // Hex SHA-256 of the client certificate in use and of
                    // the one before a renewal; others are refused.
                    .col(string_null(Edges::CertSha256))
                    .col(string_null(Edges::PrevCertSha256))
                    .col(big_integer_null(Edges::CertNotAfter))
                    .to_owned(),
            )
            .await?;
        manager
            .create_table(
                Table::create()
                    .table(EdgeEnrollments::Table)
                    .col(string(EdgeEnrollments::TokenSha256).primary_key())
                    .col(uuid(EdgeEnrollments::EdgeId))
                    .col(big_integer(EdgeEnrollments::ExpiresAt))
                    .foreign_key(
                        ForeignKey::create()
                            .name("edge_enrollments_edge_fk")
                            .from(EdgeEnrollments::Table, EdgeEnrollments::EdgeId)
                            .to(Edges::Table, Edges::Id)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .to_owned(),
            )
            .await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for table in [EdgeEnrollments::Table.into_iden(), Edges::Table.into_iden()] {
            manager
                .drop_table(Table::drop().table(table).to_owned())
                .await?;
        }
        Ok(())
    }
}

struct M0004Cache;

impl MigrationName for M0004Cache {
    fn name(&self) -> &str {
        "m0004_cache"
    }
}

/// The columns `sites` gains here.
#[derive(DeriveIden)]
enum SitesCache {
    #[sea_orm(iden = "sites")]
    Table,
    Cache,
    CacheRules,
}

#[derive(DeriveIden)]
enum CachePurges {
    Table,
    Version,
    Owner,
    SiteId,
    Kind,
    Value,
    CreatedAt,
}

/// The cache switch and rules per site, and purges for edges to replay
/// (one row per purge, keyed by its change version).
#[async_trait]
impl MigrationTrait for M0004Cache {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        // One column per statement: SQLite cannot add several at once.
        manager
            .alter_table(
                Table::alter()
                    .table(SitesCache::Table)
                    .add_column(boolean(SitesCache::Cache).default(true))
                    .to_owned(),
            )
            .await?;
        manager
            .alter_table(
                Table::alter()
                    .table(SitesCache::Table)
                    // JSON list of rules; NULL = none.
                    .add_column(text_null(SitesCache::CacheRules))
                    .to_owned(),
            )
            .await?;
        manager
            .create_table(
                Table::create()
                    .table(CachePurges::Table)
                    .col(big_integer(CachePurges::Version).primary_key())
                    .col(string(CachePurges::Owner))
                    .col(uuid(CachePurges::SiteId))
                    // `site`, `url`, `prefix` or `tag`.
                    .col(string(CachePurges::Kind))
                    // `host/path?query` for `url` and `prefix`, the tag for `tag`, empty for
                    // `site`.
                    .col(text(CachePurges::Value))
                    .col(big_integer(CachePurges::CreatedAt))
                    .to_owned(),
            )
            .await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table(CachePurges::Table).to_owned())
            .await?;
        for column in [SitesCache::CacheRules, SitesCache::Cache] {
            manager
                .alter_table(
                    Table::alter()
                        .table(SitesCache::Table)
                        .drop_column(column)
                        .to_owned(),
                )
                .await?;
        }
        Ok(())
    }
}

struct M0005EdgeListeners;

impl MigrationName for M0005EdgeListeners {
    fn name(&self) -> &str {
        "m0005_edge_listeners"
    }
}

#[derive(DeriveIden)]
enum EdgeListeners {
    Table,
    Key,
    Pop,
    Address,
    ServerName,
    UpdatedAt,
}

/// Where agents reach each edge's tunnel listener (edge discovery).
#[async_trait]
impl MigrationTrait for M0005EdgeListeners {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table(EdgeListeners::Table)
                    // `local:<pop>` for an edge in an API node's process,
                    // else the remote edge's ID.
                    .col(string(EdgeListeners::Key).primary_key())
                    .col(string(EdgeListeners::Pop))
                    .col(string(EdgeListeners::Address))
                    .col(string(EdgeListeners::ServerName))
                    .col(big_integer(EdgeListeners::UpdatedAt))
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table(EdgeListeners::Table).to_owned())
            .await
    }
}

struct M0006EdgeStats;

impl MigrationName for M0006EdgeStats {
    fn name(&self) -> &str {
        "m0006_edge_stats"
    }
}

/// The columns of site stats; the tables differ in their time column.
#[derive(DeriveIden, Clone)]
enum SiteStats {
    SiteId,
    Hostname,
    Pop,
    Minute,
    Hour,
    Requests,
    Other,
    S2xx,
    S3xx,
    S4xx,
    S5xx,
    EdgeErrors,
    Hit,
    Stale,
    Revalidated,
    Miss,
    Uncacheable,
    Bypass,
    BytesOut,
    BytesIn,
    OriginTime,
}

#[derive(DeriveIden, Clone)]
enum TunnelStats {
    TunnelId,
    Pop,
    Minute,
    Hour,
    Requests,
    BytesOut,
    BytesIn,
    Errors,
    Sessions,
}

/// Traffic counts that edges report: per site, hostname entry, PoP and
/// minute (kept 48 hours) or hour (90 days), and per tunnel, PoP and minute
/// or hour. Times are bucket starts (Unix seconds). No foreign keys: counts
/// outlive their sites and are pruned by age.
#[async_trait]
impl MigrationTrait for M0006EdgeStats {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for (table, time) in [
            ("edge_stats_minutes", SiteStats::Minute),
            ("edge_stats_hours", SiteStats::Hour),
        ] {
            let mut create = Table::create();
            create
                .table(Alias::new(table))
                .col(uuid(SiteStats::SiteId))
                .col(big_integer(time.clone()))
                .col(string(SiteStats::Hostname))
                .col(string(SiteStats::Pop));
            for column in [
                SiteStats::Requests,
                SiteStats::Other,
                SiteStats::S2xx,
                SiteStats::S3xx,
                SiteStats::S4xx,
                SiteStats::S5xx,
                SiteStats::EdgeErrors,
                SiteStats::Hit,
                SiteStats::Stale,
                SiteStats::Revalidated,
                SiteStats::Miss,
                SiteStats::Uncacheable,
                SiteStats::Bypass,
                SiteStats::BytesOut,
                SiteStats::BytesIn,
            ] {
                create.col(big_integer(column).default(0));
            }
            // Histogram counts, comma-separated (`crate::stats::Times`).
            create.col(text(SiteStats::OriginTime).default(""));
            create.primary_key(
                Index::create()
                    .col(SiteStats::SiteId)
                    .col(time.clone())
                    .col(SiteStats::Hostname)
                    .col(SiteStats::Pop),
            );
            manager.create_table(create.to_owned()).await?;
            // For pruning.
            manager
                .create_index(
                    Index::create()
                        .name(format!("{table}_time"))
                        .table(Alias::new(table))
                        .col(time)
                        .to_owned(),
                )
                .await?;
        }
        for (table, time) in [
            ("tunnel_stats_minutes", TunnelStats::Minute),
            ("tunnel_stats_hours", TunnelStats::Hour),
        ] {
            manager
                .create_table(
                    Table::create()
                        .table(Alias::new(table))
                        .col(uuid(TunnelStats::TunnelId))
                        .col(big_integer(time.clone()))
                        .col(string(TunnelStats::Pop))
                        .col(big_integer(TunnelStats::Requests).default(0))
                        .col(big_integer(TunnelStats::BytesOut).default(0))
                        .col(big_integer(TunnelStats::BytesIn).default(0))
                        .col(big_integer(TunnelStats::Errors).default(0))
                        .col(big_integer(TunnelStats::Sessions).default(0))
                        .primary_key(
                            Index::create()
                                .col(TunnelStats::TunnelId)
                                .col(time.clone())
                                .col(TunnelStats::Pop),
                        )
                        .to_owned(),
                )
                .await?;
            manager
                .create_index(
                    Index::create()
                        .name(format!("{table}_time"))
                        .table(Alias::new(table))
                        .col(time)
                        .to_owned(),
                )
                .await?;
        }
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for table in [
            "edge_stats_minutes",
            "edge_stats_hours",
            "tunnel_stats_minutes",
            "tunnel_stats_hours",
        ] {
            manager
                .drop_table(Table::drop().table(Alias::new(table)).to_owned())
                .await?;
        }
        Ok(())
    }
}

struct M0007EdgeTop;

impl MigrationName for M0007EdgeTop {
    fn name(&self) -> &str {
        "m0007_edge_top"
    }
}

#[derive(DeriveIden)]
enum TopKey {
    Dim,
    Key,
}

/// Top lists of the edges (busiest paths, statuses, referrers, user
/// agents): the site stats' columns per (site, time, hostname entry, PoP,
/// dimension, key), minutes kept 48 hours and hours 90 days like the
/// stats.
#[async_trait]
impl MigrationTrait for M0007EdgeTop {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for (table, time) in [
            ("edge_top_minutes", SiteStats::Minute),
            ("edge_top_hours", SiteStats::Hour),
        ] {
            let mut create = Table::create();
            create
                .table(Alias::new(table))
                .col(uuid(SiteStats::SiteId))
                .col(big_integer(time.clone()))
                .col(string(SiteStats::Hostname))
                .col(string(SiteStats::Pop))
                .col(string(TopKey::Dim))
                .col(string(TopKey::Key));
            for column in [
                SiteStats::Requests,
                SiteStats::Other,
                SiteStats::S2xx,
                SiteStats::S3xx,
                SiteStats::S4xx,
                SiteStats::S5xx,
                SiteStats::EdgeErrors,
                SiteStats::Hit,
                SiteStats::Stale,
                SiteStats::Revalidated,
                SiteStats::Miss,
                SiteStats::Uncacheable,
                SiteStats::Bypass,
                SiteStats::BytesOut,
                SiteStats::BytesIn,
            ] {
                create.col(big_integer(column).default(0));
            }
            create.col(text(SiteStats::OriginTime).default(""));
            create.primary_key(
                Index::create()
                    .col(SiteStats::SiteId)
                    .col(time.clone())
                    .col(SiteStats::Hostname)
                    .col(SiteStats::Pop)
                    .col(TopKey::Dim)
                    .col(TopKey::Key),
            );
            manager.create_table(create.to_owned()).await?;
            // For pruning.
            manager
                .create_index(
                    Index::create()
                        .name(format!("{table}_time"))
                        .table(Alias::new(table))
                        .col(time)
                        .to_owned(),
                )
                .await?;
        }
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for table in ["edge_top_minutes", "edge_top_hours"] {
            manager
                .drop_table(Table::drop().table(Alias::new(table)).to_owned())
                .await?;
        }
        Ok(())
    }
}

struct M0008HttpsRedirect;

impl MigrationName for M0008HttpsRedirect {
    fn name(&self) -> &str {
        "m0008_https_redirect"
    }
}

#[derive(DeriveIden)]
enum SitesHttps {
    #[sea_orm(iden = "sites")]
    Table,
    HttpsRedirect,
}

/// The HTTPS redirect per site, off for existing sites.
#[async_trait]
impl MigrationTrait for M0008HttpsRedirect {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(SitesHttps::Table)
                    .add_column(boolean(SitesHttps::HttpsRedirect).default(false))
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(SitesHttps::Table)
                    .drop_column(SitesHttps::HttpsRedirect)
                    .to_owned(),
            )
            .await
    }
}

struct M0009HeaderRules;

impl MigrationName for M0009HeaderRules {
    fn name(&self) -> &str {
        "m0009_header_rules"
    }
}

#[derive(DeriveIden)]
enum SitesHeaders {
    #[sea_orm(iden = "sites")]
    Table,
    HeaderRules,
}

/// Header rules per site: a JSON list, NULL = none.
#[async_trait]
impl MigrationTrait for M0009HeaderRules {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(SitesHeaders::Table)
                    .add_column(text_null(SitesHeaders::HeaderRules))
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(SitesHeaders::Table)
                    .drop_column(SitesHeaders::HeaderRules)
                    .to_owned(),
            )
            .await
    }
}

struct M0010UsageDays;

impl MigrationName for M0010UsageDays {
    fn name(&self) -> &str {
        "m0010_usage_days"
    }
}

#[derive(DeriveIden)]
enum UsageDays {
    Table,
    Day,
    SiteId,
    Owner,
    SiteName,
    BytesOut,
    Requests,
    ComputedAt,
}

/// Delivered bytes per site and UTC day, summed from the hour stats, with
/// the owner and name the site had. Kept 400 days. No foreign keys: rows
/// outlive their sites.
#[async_trait]
impl MigrationTrait for M0010UsageDays {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table(UsageDays::Table)
                    // 00:00 UTC of the day, Unix seconds.
                    .col(big_integer(UsageDays::Day))
                    .col(uuid(UsageDays::SiteId))
                    .col(text(UsageDays::Owner))
                    .col(text(UsageDays::SiteName).default(""))
                    .col(big_integer(UsageDays::BytesOut))
                    .col(big_integer(UsageDays::Requests))
                    .col(big_integer(UsageDays::ComputedAt))
                    .primary_key(Index::create().col(UsageDays::Day).col(UsageDays::SiteId))
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("usage_days_owner_day")
                    .table(UsageDays::Table)
                    .col(UsageDays::Owner)
                    .col(UsageDays::Day)
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table(UsageDays::Table).to_owned())
            .await
    }
}

struct M0011Zones;

impl MigrationName for M0011Zones {
    fn name(&self) -> &str {
        "m0011_zones"
    }
}

#[derive(DeriveIden)]
enum Zones {
    Table,
    Id,
    Name,
    Owner,
    Enabled,
    CreatedAt,
    UpdatedAt,
}

#[derive(DeriveIden)]
enum ZoneCerts {
    Table,
    ZoneId,
    Hostnames,
    CertPem,
    KeyPem,
    NotAfter,
    Failures,
    LastError,
    NextAttemptAt,
    UpdatedAt,
}

#[derive(DeriveIden)]
enum RetiredZoneCerts {
    Table,
    ZoneId,
    Name,
    Owner,
    Hostnames,
    CertPem,
    KeyPem,
    NotAfter,
    RetiredAt,
}

/// Zones reported with `PUT /v1/zones/{zone}` (name, owner, the per-zone
/// switch) and one certificate per zone (its name and `*.<zone>`) with the
/// issuer's bookkeeping, as `site_certs`; the certificates of deleted zones
/// until they expire (no foreign key: the zone is gone).
#[async_trait]
impl MigrationTrait for M0011Zones {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table(Zones::Table)
                    .col(uuid(Zones::Id).primary_key())
                    // Lower case, without the trailing dot.
                    .col(string_uniq(Zones::Name))
                    .col(string(Zones::Owner))
                    .col(boolean(Zones::Enabled).default(true))
                    .col(big_integer(Zones::CreatedAt))
                    .col(big_integer(Zones::UpdatedAt))
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("zones_owner")
                    .table(Zones::Table)
                    .col(Zones::Owner)
                    .to_owned(),
            )
            .await?;
        manager
            .create_table(
                Table::create()
                    .table(ZoneCerts::Table)
                    .col(uuid(ZoneCerts::ZoneId).primary_key())
                    // JSON list of the names the certificate covers.
                    .col(text(ZoneCerts::Hostnames))
                    .col(text_null(ZoneCerts::CertPem))
                    .col(text_null(ZoneCerts::KeyPem))
                    .col(big_integer_null(ZoneCerts::NotAfter))
                    .col(integer(ZoneCerts::Failures))
                    .col(text_null(ZoneCerts::LastError))
                    .col(big_integer(ZoneCerts::NextAttemptAt))
                    .col(big_integer(ZoneCerts::UpdatedAt))
                    .foreign_key(
                        ForeignKey::create()
                            .name("zone_certs_zone_fk")
                            .from(ZoneCerts::Table, ZoneCerts::ZoneId)
                            .to(Zones::Table, Zones::Id)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .to_owned(),
            )
            .await?;
        manager
            .create_table(
                Table::create()
                    .table(RetiredZoneCerts::Table)
                    // The deleted zone's ID.
                    .col(uuid(RetiredZoneCerts::ZoneId).primary_key())
                    .col(string(RetiredZoneCerts::Name))
                    .col(string(RetiredZoneCerts::Owner))
                    // JSON list of the names the certificate covers.
                    .col(text(RetiredZoneCerts::Hostnames))
                    .col(text(RetiredZoneCerts::CertPem))
                    .col(text(RetiredZoneCerts::KeyPem))
                    .col(big_integer(RetiredZoneCerts::NotAfter))
                    .col(big_integer(RetiredZoneCerts::RetiredAt))
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for table in [
            RetiredZoneCerts::Table.into_iden(),
            ZoneCerts::Table.into_iden(),
            Zones::Table.into_iden(),
        ] {
            manager
                .drop_table(Table::drop().table(table).to_owned())
                .await?;
        }
        Ok(())
    }
}

struct M0012OriginHttps;

impl MigrationName for M0012OriginHttps {
    fn name(&self) -> &str {
        "m0012_origin_https"
    }
}

#[derive(DeriveIden)]
enum SitesOrigin {
    #[sea_orm(iden = "sites")]
    Table,
    OriginHttps,
    OriginTls,
}

/// `https://` origins: `origin_http` keeps the authority for both schemes,
/// `origin_https` says which one it is (false for existing sites);
/// `origin_tls` is the JSON of the certificate settings, NULL = default.
#[async_trait]
impl MigrationTrait for M0012OriginHttps {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(SitesOrigin::Table)
                    .add_column(boolean(SitesOrigin::OriginHttps).default(false))
                    .to_owned(),
            )
            .await?;
        manager
            .alter_table(
                Table::alter()
                    .table(SitesOrigin::Table)
                    .add_column(text_null(SitesOrigin::OriginTls))
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for column in [SitesOrigin::OriginTls, SitesOrigin::OriginHttps] {
            manager
                .alter_table(
                    Table::alter()
                        .table(SitesOrigin::Table)
                        .drop_column(column)
                        .to_owned(),
                )
                .await?;
        }
        Ok(())
    }
}

struct M0013Pages;

impl MigrationName for M0013Pages {
    fn name(&self) -> &str {
        "m0013_pages"
    }
}

#[derive(DeriveIden)]
enum PagesBlobs {
    Table,
    Owner,
    Hash,
    Size,
    CreatedAt,
}

#[derive(DeriveIden)]
enum PagesVersions {
    Table,
    Id,
    SiteId,
    Owner,
    CreatedAt,
    CreatedBy,
    Files,
    Bytes,
    NotFound,
}

#[derive(DeriveIden)]
enum PagesFiles {
    Table,
    VersionId,
    Path,
    Hash,
    Size,
    ContentType,
}

#[derive(DeriveIden)]
enum SitesPages {
    #[sea_orm(iden = "sites")]
    Table,
    PagesVersion,
}

/// Pages: `pages_blobs` = the file bodies an owner uploaded (the bytes are
/// on disk, once per hash); `pages_versions` + `pages_files` = committed
/// versions (path -> hash); `sites.pages_version` = the version edges
/// serve. Hashes are BLAKE3 in lowercase hex. No foreign keys: versions are
/// removed with their site by the store.
#[async_trait]
impl MigrationTrait for M0013Pages {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table(PagesBlobs::Table)
                    .col(text(PagesBlobs::Owner))
                    .col(text(PagesBlobs::Hash))
                    .col(big_integer(PagesBlobs::Size))
                    .col(big_integer(PagesBlobs::CreatedAt))
                    .primary_key(Index::create().col(PagesBlobs::Owner).col(PagesBlobs::Hash))
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("pages_blobs_hash")
                    .table(PagesBlobs::Table)
                    .col(PagesBlobs::Hash)
                    .to_owned(),
            )
            .await?;
        manager
            .create_table(
                Table::create()
                    .table(PagesVersions::Table)
                    .col(uuid(PagesVersions::Id).primary_key())
                    .col(uuid(PagesVersions::SiteId))
                    .col(text(PagesVersions::Owner))
                    .col(big_integer(PagesVersions::CreatedAt))
                    .col(text(PagesVersions::CreatedBy))
                    .col(big_integer(PagesVersions::Files))
                    .col(big_integer(PagesVersions::Bytes))
                    .col(text(PagesVersions::NotFound))
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("pages_versions_site")
                    .table(PagesVersions::Table)
                    .col(PagesVersions::SiteId)
                    .col(PagesVersions::CreatedAt)
                    .to_owned(),
            )
            .await?;
        manager
            .create_table(
                Table::create()
                    .table(PagesFiles::Table)
                    .col(uuid(PagesFiles::VersionId))
                    .col(text(PagesFiles::Path))
                    .col(text(PagesFiles::Hash))
                    .col(big_integer(PagesFiles::Size))
                    .col(text(PagesFiles::ContentType))
                    .primary_key(
                        Index::create()
                            .col(PagesFiles::VersionId)
                            .col(PagesFiles::Path),
                    )
                    .to_owned(),
            )
            .await?;
        manager
            .alter_table(
                Table::alter()
                    .table(SitesPages::Table)
                    .add_column(uuid_null(SitesPages::PagesVersion))
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(SitesPages::Table)
                    .drop_column(SitesPages::PagesVersion)
                    .to_owned(),
            )
            .await?;
        for table in [
            PagesFiles::Table.into_iden(),
            PagesVersions::Table.into_iden(),
            PagesBlobs::Table.into_iden(),
        ] {
            manager
                .drop_table(Table::drop().table(table).to_owned())
                .await?;
        }
        Ok(())
    }
}

struct M0014Routes;

impl MigrationName for M0014Routes {
    fn name(&self) -> &str {
        "m0014_routes"
    }
}

#[derive(DeriveIden)]
enum SitesRoutes {
    #[sea_orm(iden = "sites")]
    Table,
    Routes,
}

/// Routes per site: a JSON list, NULL = none.
#[async_trait]
impl MigrationTrait for M0014Routes {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(SitesRoutes::Table)
                    .add_column(text_null(SitesRoutes::Routes))
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(SitesRoutes::Table)
                    .drop_column(SitesRoutes::Routes)
                    .to_owned(),
            )
            .await
    }
}

struct M0015HtmlHandling;

impl MigrationName for M0015HtmlHandling {
    fn name(&self) -> &str {
        "m0015_html_handling"
    }
}

#[derive(DeriveIden)]
enum PagesVersionsHtml {
    #[sea_orm(iden = "pages_versions")]
    Table,
    HtmlHandling,
}

/// `html_handling` per Pages version; versions committed before it get the
/// default (`auto-trailing-slash`), like a commit without it.
#[async_trait]
impl MigrationTrait for M0015HtmlHandling {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(PagesVersionsHtml::Table)
                    .add_column(
                        text(PagesVersionsHtml::HtmlHandling).default("auto-trailing-slash"),
                    )
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(PagesVersionsHtml::Table)
                    .drop_column(PagesVersionsHtml::HtmlHandling)
                    .to_owned(),
            )
            .await
    }
}

struct M0016CanonicalHostname;

impl MigrationName for M0016CanonicalHostname {
    fn name(&self) -> &str {
        "m0016_canonical_hostname"
    }
}

#[derive(DeriveIden)]
enum SitesCanonical {
    #[sea_orm(iden = "sites")]
    Table,
    CanonicalHostname,
}

/// The canonical hostname per site, NULL = none (every name serves).
#[async_trait]
impl MigrationTrait for M0016CanonicalHostname {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(SitesCanonical::Table)
                    .add_column(text_null(SitesCanonical::CanonicalHostname))
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(SitesCanonical::Table)
                    .drop_column(SitesCanonical::CanonicalHostname)
                    .to_owned(),
            )
            .await
    }
}

struct M0017PagesSeq;

impl MigrationName for M0017PagesSeq {
    fn name(&self) -> &str {
        "m0017_pages_seq"
    }
}

#[derive(DeriveIden)]
enum PagesVersionsSeq {
    #[sea_orm(iden = "pages_versions")]
    Table,
    Id,
    SiteId,
    CreatedAt,
    Seq,
}

#[derive(DeriveIden)]
enum PagesFilesHash {
    #[sea_orm(iden = "pages_files")]
    Table,
    Hash,
}

/// `seq` per Pages version: 1, 2, … per site in commit order (the list's
/// order; `created_at` is in seconds). Existing versions are numbered by
/// `created_at, id`. Also an index on `pages_files.hash`, for the clean-up
/// of unused bodies.
#[async_trait]
impl MigrationTrait for M0017PagesSeq {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(PagesVersionsSeq::Table)
                    .add_column(big_integer(PagesVersionsSeq::Seq).default(0))
                    .to_owned(),
            )
            .await?;
        let db = manager.get_connection();
        let mut next: std::collections::HashMap<uuid::Uuid, i64> = std::collections::HashMap::new();
        let versions = Query::select()
            .columns([PagesVersionsSeq::Id, PagesVersionsSeq::SiteId])
            .from(PagesVersionsSeq::Table)
            .order_by(PagesVersionsSeq::SiteId, Order::Asc)
            .order_by(PagesVersionsSeq::CreatedAt, Order::Asc)
            .order_by(PagesVersionsSeq::Id, Order::Asc)
            .to_owned();
        for row in db.query_all(&versions).await? {
            let id: uuid::Uuid = row.try_get("", "id")?;
            let site: uuid::Uuid = row.try_get("", "site_id")?;
            let slot = next.entry(site).or_insert(1);
            let seq = *slot;
            *slot += 1;
            db.execute(
                &Query::update()
                    .table(PagesVersionsSeq::Table)
                    .value(PagesVersionsSeq::Seq, seq)
                    .and_where(Expr::col(PagesVersionsSeq::Id).eq(id))
                    .to_owned(),
            )
            .await?;
        }
        manager
            .create_index(
                Index::create()
                    .name("pages_versions_seq")
                    .table(PagesVersionsSeq::Table)
                    .col(PagesVersionsSeq::SiteId)
                    .col(PagesVersionsSeq::Seq)
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("pages_files_hash")
                    .table(PagesFilesHash::Table)
                    .col(PagesFilesHash::Hash)
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for (name, table) in [
            ("pages_files_hash", PagesFilesHash::Table.into_iden()),
            ("pages_versions_seq", PagesVersionsSeq::Table.into_iden()),
        ] {
            manager
                .drop_index(Index::drop().name(name).table(table).to_owned())
                .await?;
        }
        manager
            .alter_table(
                Table::alter()
                    .table(PagesVersionsSeq::Table)
                    .drop_column(PagesVersionsSeq::Seq)
                    .to_owned(),
            )
            .await
    }
}

struct M0018PausedOwners;

impl MigrationName for M0018PausedOwners {
    fn name(&self) -> &str {
        "m0018_paused_owners"
    }
}

#[derive(DeriveIden)]
enum PausedOwners {
    Table,
    Owner,
    Reason,
    Since,
}

/// The owners whose sites serve the "paused" page.
#[async_trait]
impl MigrationTrait for M0018PausedOwners {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table(PausedOwners::Table)
                    .col(text(PausedOwners::Owner).primary_key())
                    .col(text_null(PausedOwners::Reason))
                    .col(big_integer(PausedOwners::Since))
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table(PausedOwners::Table).to_owned())
            .await
    }
}

struct M0019Http3Hsts;

impl MigrationName for M0019Http3Hsts {
    fn name(&self) -> &str {
        "m0019_http3_hsts"
    }
}

#[derive(DeriveIden)]
enum SitesHttp3 {
    #[sea_orm(iden = "sites")]
    Table,
    Http3,
    Hsts,
}

/// HTTP/3 per site, on for existing sites; HSTS per site: the JSON of
/// the settings, NULL = off.
#[async_trait]
impl MigrationTrait for M0019Http3Hsts {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(SitesHttp3::Table)
                    .add_column(boolean(SitesHttp3::Http3).default(true))
                    .to_owned(),
            )
            .await?;
        manager
            .alter_table(
                Table::alter()
                    .table(SitesHttp3::Table)
                    .add_column(text_null(SitesHttp3::Hsts))
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for column in [SitesHttp3::Hsts, SitesHttp3::Http3] {
            manager
                .alter_table(
                    Table::alter()
                        .table(SitesHttp3::Table)
                        .drop_column(column)
                        .to_owned(),
                )
                .await?;
        }
        Ok(())
    }
}

struct M0020SiteManaged;

impl MigrationName for M0020SiteManaged {
    fn name(&self) -> &str {
        "m0020_site_managed"
    }
}

#[derive(DeriveIden)]
enum SitesManaged {
    #[sea_orm(iden = "sites")]
    Table,
    ManagedAt,
    ManagedBy,
}

/// Sites set from a project file (`mycel.jsonc`): when and by whom; NULL =
/// not managed.
#[async_trait]
impl MigrationTrait for M0020SiteManaged {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(SitesManaged::Table)
                    .add_column(big_integer_null(SitesManaged::ManagedAt))
                    .to_owned(),
            )
            .await?;
        manager
            .alter_table(
                Table::alter()
                    .table(SitesManaged::Table)
                    .add_column(text_null(SitesManaged::ManagedBy))
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for column in [SitesManaged::ManagedBy, SitesManaged::ManagedAt] {
            manager
                .alter_table(
                    Table::alter()
                        .table(SitesManaged::Table)
                        .drop_column(column)
                        .to_owned(),
                )
                .await?;
        }
        Ok(())
    }
}

struct M0021SiteRedirects;

impl MigrationName for M0021SiteRedirects {
    fn name(&self) -> &str {
        "m0021_site_redirects"
    }
}

#[derive(DeriveIden)]
enum SitesRedirects {
    #[sea_orm(iden = "sites")]
    Table,
    Redirects,
    Rewrites,
}

/// Redirects and rewrites per site: JSON lists of
/// `mycel_api::types::Redirect` and `Rewrite`; NULL = none.
#[async_trait]
impl MigrationTrait for M0021SiteRedirects {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(SitesRedirects::Table)
                    .add_column(text_null(SitesRedirects::Redirects))
                    .to_owned(),
            )
            .await?;
        manager
            .alter_table(
                Table::alter()
                    .table(SitesRedirects::Table)
                    .add_column(text_null(SitesRedirects::Rewrites))
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for column in [SitesRedirects::Rewrites, SitesRedirects::Redirects] {
            manager
                .alter_table(
                    Table::alter()
                        .table(SitesRedirects::Table)
                        .drop_column(column)
                        .to_owned(),
                )
                .await?;
        }
        Ok(())
    }
}

struct M0022EdgeMesh;

impl MigrationName for M0022EdgeMesh {
    fn name(&self) -> &str {
        "m0022_edge_mesh"
    }
}

#[derive(DeriveIden)]
enum EdgeMesh {
    #[sea_orm(iden = "edge_mesh")]
    Table,
    Key,
    Address,
    PublicKey,
    EndpointV6,
    EndpointV4,
    UpdatedAt,
}

/// Each node's place in the WireGuard mesh between the edges: its
/// link-local address, public key and unicast endpoints.
#[async_trait]
impl MigrationTrait for M0022EdgeMesh {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table(EdgeMesh::Table)
                    // As in `edge_listeners`: `local:<pop>` for an edge in
                    // an API node's process, else the remote edge's ID.
                    .col(string(EdgeMesh::Key).primary_key())
                    // fe80::/64, canonical form.
                    .col(string_uniq(EdgeMesh::Address))
                    // One key on two nodes breaks WireGuard silently.
                    .col(string_null(EdgeMesh::PublicKey).unique_key())
                    .col(string_null(EdgeMesh::EndpointV6))
                    .col(string_null(EdgeMesh::EndpointV4))
                    .col(big_integer(EdgeMesh::UpdatedAt))
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table(EdgeMesh::Table).to_owned())
            .await
    }
}

struct M0023RelayStats;

impl MigrationName for M0023RelayStats {
    fn name(&self) -> &str {
        "m0023_relay_stats"
    }
}

/// The columns of relay stats; the tables differ in their time column.
#[derive(DeriveIden, Clone)]
enum RelayStats {
    Pop,
    Peer,
    Minute,
    Hour,
    Sent,
    Refused,
    Failed,
    Served,
    BytesTo,
    BytesFrom,
}

#[derive(DeriveIden)]
enum RelayPeers {
    #[sea_orm(iden = "relay_peers")]
    Table,
    Pop,
    Peer,
    Connected,
    BackedOff,
    Holders,
    AsOf,
}

#[derive(DeriveIden)]
enum TunnelStatsRelayed {
    Relayed,
}

/// What went over the relay between two edges, per minute and hour (as
/// the site and tunnel stats); the state of each edge's relay peers from
/// its latest report; per tunnel the requests answered through the relay.
#[async_trait]
impl MigrationTrait for M0023RelayStats {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for (table, time) in [
            ("relay_stats_minutes", RelayStats::Minute),
            ("relay_stats_hours", RelayStats::Hour),
        ] {
            manager
                .create_table(
                    Table::create()
                        .table(Alias::new(table))
                        .col(string(RelayStats::Pop))
                        .col(string(RelayStats::Peer))
                        .col(big_integer(time.clone()))
                        .col(big_integer(RelayStats::Sent).default(0))
                        .col(big_integer(RelayStats::Refused).default(0))
                        .col(big_integer(RelayStats::Failed).default(0))
                        .col(big_integer(RelayStats::Served).default(0))
                        .col(big_integer(RelayStats::BytesTo).default(0))
                        .col(big_integer(RelayStats::BytesFrom).default(0))
                        .primary_key(
                            Index::create()
                                .col(RelayStats::Pop)
                                .col(RelayStats::Peer)
                                .col(time.clone()),
                        )
                        .to_owned(),
                )
                .await?;
            manager
                .create_index(
                    Index::create()
                        .name(format!("{table}_time"))
                        .table(Alias::new(table))
                        .col(time)
                        .to_owned(),
                )
                .await?;
        }
        manager
            .create_table(
                Table::create()
                    .table(RelayPeers::Table)
                    .col(string(RelayPeers::Pop))
                    .col(string(RelayPeers::Peer))
                    .col(boolean(RelayPeers::Connected))
                    .col(boolean(RelayPeers::BackedOff))
                    .col(big_integer(RelayPeers::Holders).default(0))
                    // The minute of the report this state comes from.
                    .col(big_integer(RelayPeers::AsOf))
                    .primary_key(Index::create().col(RelayPeers::Pop).col(RelayPeers::Peer))
                    .to_owned(),
            )
            .await?;
        for table in ["tunnel_stats_minutes", "tunnel_stats_hours"] {
            manager
                .alter_table(
                    Table::alter()
                        .table(Alias::new(table))
                        .add_column(big_integer(TunnelStatsRelayed::Relayed).default(0))
                        .to_owned(),
                )
                .await?;
        }
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for table in ["tunnel_stats_minutes", "tunnel_stats_hours"] {
            manager
                .alter_table(
                    Table::alter()
                        .table(Alias::new(table))
                        .drop_column(TunnelStatsRelayed::Relayed)
                        .to_owned(),
                )
                .await?;
        }
        for table in ["relay_peers", "relay_stats_minutes", "relay_stats_hours"] {
            manager
                .drop_table(Table::drop().table(Alias::new(table)).to_owned())
                .await?;
        }
        Ok(())
    }
}

struct M0024MarkdownNegotiation;

impl MigrationName for M0024MarkdownNegotiation {
    fn name(&self) -> &str {
        "m0024_markdown_negotiation"
    }
}

#[derive(DeriveIden)]
enum PagesVersionsMarkdown {
    #[sea_orm(iden = "pages_versions")]
    Table,
    MarkdownNegotiation,
}

/// `markdown_negotiation` per Pages version; versions committed before it
/// have it off, like a commit without it.
#[async_trait]
impl MigrationTrait for M0024MarkdownNegotiation {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(PagesVersionsMarkdown::Table)
                    .add_column(boolean(PagesVersionsMarkdown::MarkdownNegotiation).default(false))
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(PagesVersionsMarkdown::Table)
                    .drop_column(PagesVersionsMarkdown::MarkdownNegotiation)
                    .to_owned(),
            )
            .await
    }
}

struct M0025FallbacksAccessRules;

impl MigrationName for M0025FallbacksAccessRules {
    fn name(&self) -> &str {
        "m0025_fallbacks_access_rules"
    }
}

#[derive(DeriveIden, Clone, Copy)]
enum SitesFallbacks {
    #[sea_orm(iden = "sites")]
    Table,
    FallbackOrigins,
    AccessRules,
}

/// Fallback origins and access rules per site: JSON lists (of
/// `crate::sync::SyncOrigin`, tunnels by ID, and of
/// `mycel_api::types::AccessRule`); NULL = none. Each column is only added
/// when missing; one per `ALTER TABLE`, as SQLite wants.
#[async_trait]
impl MigrationTrait for M0025FallbacksAccessRules {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for (name, column) in [
            ("fallback_origins", SitesFallbacks::FallbackOrigins),
            ("access_rules", SitesFallbacks::AccessRules),
        ] {
            if manager.has_column("sites", name).await? {
                continue;
            }
            manager
                .alter_table(
                    Table::alter()
                        .table(SitesFallbacks::Table)
                        .add_column(text_null(column))
                        .to_owned(),
                )
                .await?;
        }
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for column in [SitesFallbacks::AccessRules, SitesFallbacks::FallbackOrigins] {
            manager
                .alter_table(
                    Table::alter()
                        .table(SitesFallbacks::Table)
                        .drop_column(column)
                        .to_owned(),
                )
                .await?;
        }
        Ok(())
    }
}

struct M0026OwnersEvents;

impl MigrationName for M0026OwnersEvents {
    fn name(&self) -> &str {
        "m0026_owners_events"
    }
}

#[derive(DeriveIden)]
enum OwnerLimits {
    Table,
    Owner,
    PagesStorage,
    MaxSites,
    MaxTunnels,
    UpdatedAt,
}

#[derive(DeriveIden)]
enum OwnerStates {
    Table,
    State,
}

#[derive(DeriveIden)]
enum Events {
    Table,
    Id,
    At,
    Owner,
    Kind,
    Subject,
    Data,
}

/// Owners' own limits; `paused_owners` becomes `owner_states` with a
/// `state` (`paused` for existing rows, or `frozen`); the events
/// feed, whose `id` only grows (as `changes.version`, so no ID comes back
/// after a prune). Down drops the frozen owners and gives the paused ones
/// back their `paused_owners`.
///
/// No event ID comes back after a down and an up either: the down notes
/// the next ID in meta `events_pruned_through` (one above every ID handed
/// out), so every cursor from before has expired, and the up starts the
/// IDs after it. One transaction each, also on SQLite.
#[async_trait]
impl MigrationTrait for M0026OwnersEvents {
    fn use_transaction(&self) -> Option<bool> {
        Some(true)
    }

    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table(OwnerLimits::Table)
                    .col(text(OwnerLimits::Owner).primary_key())
                    .col(big_integer_null(OwnerLimits::PagesStorage))
                    .col(big_integer_null(OwnerLimits::MaxSites))
                    .col(big_integer_null(OwnerLimits::MaxTunnels))
                    .col(big_integer(OwnerLimits::UpdatedAt))
                    .to_owned(),
            )
            .await?;
        manager
            .rename_table(
                Table::rename()
                    .table(PausedOwners::Table, OwnerStates::Table)
                    .to_owned(),
            )
            .await?;
        manager
            .alter_table(
                Table::alter()
                    .table(OwnerStates::Table)
                    .add_column(text(OwnerStates::State).default("paused"))
                    .to_owned(),
            )
            .await?;
        manager
            .create_table(
                Table::create()
                    .table(Events::Table)
                    .col(big_pk_auto(Events::Id))
                    .col(big_integer(Events::At))
                    .col(text_null(Events::Owner))
                    .col(text(Events::Kind))
                    .col(text_null(Events::Subject))
                    .col(text(Events::Data))
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("events_owner_id")
                    .table(Events::Table)
                    .col(Events::Owner)
                    .col(Events::Id)
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("events_at")
                    .table(Events::Table)
                    .col(Events::At)
                    .to_owned(),
            )
            .await?;
        // After a down migration, new event IDs start above the ID it
        // recorded in meta `events_pruned_through`.
        let Some(after) = events_pruned_through(manager).await? else {
            return Ok(());
        };
        let db = manager.get_connection();
        match manager.get_database_backend() {
            DbBackend::Sqlite => {
                db.execute_unprepared("DELETE FROM sqlite_sequence WHERE name = 'events'")
                    .await?;
                db.execute_unprepared(&format!(
                    "INSERT INTO sqlite_sequence (name, seq) VALUES ('events', {after})"
                ))
                .await?;
            }
            _ => {
                db.execute_unprepared(&format!(
                    "SELECT setval(pg_get_serial_sequence('events', 'id'), {after})"
                ))
                .await?;
            }
        }
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        // The highest event ID handed out: the newest event's, or one
        // deleted since (the sequence remembers it).
        let handed_out = match manager.get_database_backend() {
            DbBackend::Sqlite => {
                "SELECT MAX(COALESCE((SELECT MAX(id) FROM events), 0), COALESCE((SELECT seq FROM \
                 sqlite_sequence WHERE name = 'events'), 0)) AS top"
            }
            _ => {
                "SELECT GREATEST(COALESCE((SELECT MAX(id) FROM events), 0), \
                 COALESCE(pg_sequence_last_value(pg_get_serial_sequence('events', \
                 'id')::regclass), 0))::bigint AS top"
            }
        };
        let db = manager.get_connection();
        let top: i64 = db
            .query_one_raw(Statement::from_string(
                manager.get_database_backend(),
                handed_out,
            ))
            .await?
            .map_or(Ok(0), |row| row.try_get("", "top"))?;
        let next = std::cmp::max(top, events_pruned_through(manager).await?.unwrap_or(0)) + 1;
        db.execute(
            &Query::delete()
                .from_table(Meta::Table)
                .and_where(Expr::col(Meta::Key).eq(EVENTS_PRUNED_THROUGH))
                .to_owned(),
        )
        .await?;
        db.execute(
            &Query::insert()
                .into_table(Meta::Table)
                .columns([Meta::Key, Meta::Value])
                .values_panic([EVENTS_PRUNED_THROUGH.into(), next.to_string().into()])
                .to_owned(),
        )
        .await?;
        for table in [Events::Table.into_iden(), OwnerLimits::Table.into_iden()] {
            manager
                .drop_table(Table::drop().table(table).to_owned())
                .await?;
        }
        manager
            .get_connection()
            .execute(
                &Query::delete()
                    .from_table(OwnerStates::Table)
                    .and_where(Expr::col(OwnerStates::State).ne("paused"))
                    .to_owned(),
            )
            .await?;
        manager
            .alter_table(
                Table::alter()
                    .table(OwnerStates::Table)
                    .drop_column(OwnerStates::State)
                    .to_owned(),
            )
            .await?;
        manager
            .rename_table(
                Table::rename()
                    .table(OwnerStates::Table, PausedOwners::Table)
                    .to_owned(),
            )
            .await
    }
}

/// `meta` key: the highest event ID pruned (as the events feed reads it).
const EVENTS_PRUNED_THROUGH: &str = "events_pruned_through";

/// Meta `events_pruned_through`, if set.
async fn events_pruned_through(manager: &SchemaManager<'_>) -> Result<Option<i64>, DbErr> {
    let row = manager
        .get_connection()
        .query_one(
            &Query::select()
                .column(Meta::Value)
                .from(Meta::Table)
                .and_where(Expr::col(Meta::Key).eq(EVENTS_PRUNED_THROUGH))
                .to_owned(),
        )
        .await?;
    Ok(match row {
        Some(row) => row.try_get::<String>("", "value")?.parse().ok(),
        None => None,
    })
}

struct M0027EdgeServerCert;

impl MigrationName for M0027EdgeServerCert {
    fn name(&self) -> &str {
        "m0027_edge_server_cert"
    }
}

#[derive(DeriveIden)]
enum EdgesServerCert {
    #[sea_orm(iden = "edges")]
    Table,
    ServerCertNotAfter,
}

/// When each edge's tunnel server certificate expires, as the API last
/// signed it; NULL for edges enrolled before it was recorded.
#[async_trait]
impl MigrationTrait for M0027EdgeServerCert {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(EdgesServerCert::Table)
                    .add_column(big_integer_null(EdgesServerCert::ServerCertNotAfter))
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(EdgesServerCert::Table)
                    .drop_column(EdgesServerCert::ServerCertNotAfter)
                    .to_owned(),
            )
            .await
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn migration_names_are_unique() {
        let migrations = Migrator::migrations();
        let names: HashSet<&str> = migrations.iter().map(|m| m.name()).collect();
        assert_eq!(names.len(), migrations.len());
        assert!(
            names
                .iter()
                .all(|n| n.starts_with('m') && n != &"migration")
        );
    }

    /// m0024 adds `markdown_negotiation` (off for existing versions) and
    /// takes it away again.
    #[tokio::test]
    async fn pages_versions_get_markdown_negotiation_off() {
        for test in crate::store::testing::all().await {
            let db = test.store.db();
            // Down to before m0024.
            Migrator::down(db, Some(4)).await.unwrap();
            let manager = SchemaManager::new(db);
            assert!(
                !manager
                    .has_column("pages_versions", "markdown_negotiation")
                    .await
                    .unwrap()
            );
            Migrator::up(db, None).await.unwrap();
            assert!(
                manager
                    .has_column("pages_versions", "markdown_negotiation")
                    .await
                    .unwrap()
            );
        }
    }

    /// m0017 numbers the existing versions per site by `created_at, id`.
    #[tokio::test]
    async fn pages_versions_get_a_seq() {
        use sea_orm::{ConnectionTrait, sea_query::Alias};

        for test in crate::store::testing::all().await {
            let db = test.store.db();
            // Down to before m0017.
            Migrator::down(db, Some(11)).await.unwrap();
            assert!(
                !SchemaManager::new(db)
                    .has_column("pages_versions", "seq")
                    .await
                    .unwrap()
            );
            let (a, b) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
            let mut ids: Vec<uuid::Uuid> = (0..3).map(|_| uuid::Uuid::new_v4()).collect();
            ids.sort();
            // Site a: ids[2] first in time, then ids[0] and ids[1] in one second.
            // Site b: one version.
            let insert = |id: uuid::Uuid, site: uuid::Uuid, created_at: i64| {
                Query::insert()
                    .into_table(Alias::new("pages_versions"))
                    .columns(
                        [
                            "id",
                            "site_id",
                            "owner",
                            "created_at",
                            "created_by",
                            "files",
                            "bytes",
                            "not_found",
                        ]
                        .map(Alias::new),
                    )
                    .values_panic([
                        id.into(),
                        site.into(),
                        "o".into(),
                        created_at.into(),
                        "local".into(),
                        1.into(),
                        1.into(),
                        "404-page".into(),
                    ])
                    .to_owned()
            };
            let other = uuid::Uuid::new_v4();
            for (id, site, at) in [
                (ids[2], a, 100),
                (ids[1], a, 200),
                (ids[0], a, 200),
                (other, b, 50),
            ] {
                db.execute(&insert(id, site, at)).await.unwrap();
            }
            Migrator::up(db, None).await.unwrap();
            let seq = |id: uuid::Uuid| async move {
                let row = db
                    .query_one(
                        &Query::select()
                            .column(Alias::new("seq"))
                            .from(Alias::new("pages_versions"))
                            .and_where(Expr::col(Alias::new("id")).eq(id))
                            .to_owned(),
                    )
                    .await
                    .unwrap()
                    .unwrap();
                row.try_get::<i64>("", "seq").unwrap()
            };
            assert_eq!(
                (seq(ids[2]).await, seq(ids[0]).await, seq(ids[1]).await),
                (1, 2, 3)
            );
            assert_eq!(seq(other).await, 1);
        }
    }

    /// m0019 turns HTTP/3 on for existing sites and leaves HSTS off.
    #[tokio::test]
    async fn sites_get_http3_on_and_no_hsts() {
        use sea_orm::{ConnectionTrait, sea_query::Alias};

        for test in crate::store::testing::all().await {
            let db = test.store.db();
            // Down to before m0019.
            Migrator::down(db, Some(9)).await.unwrap();
            let manager = SchemaManager::new(db);
            assert!(!manager.has_column("sites", "http3").await.unwrap());
            assert!(!manager.has_column("sites", "hsts").await.unwrap());
            let id = uuid::Uuid::new_v4();
            db.execute(
                &Query::insert()
                    .into_table(Alias::new("sites"))
                    .columns(
                        [
                            "id",
                            "owner",
                            "name",
                            "origin_https",
                            "cache",
                            "https_redirect",
                            "created_at",
                            "updated_at",
                        ]
                        .map(Alias::new),
                    )
                    .values_panic([
                        id.into(),
                        "o".into(),
                        "s".into(),
                        false.into(),
                        true.into(),
                        false.into(),
                        1.into(),
                        1.into(),
                    ])
                    .to_owned(),
            )
            .await
            .unwrap();
            Migrator::up(db, None).await.unwrap();
            let row = db
                .query_one(
                    &Query::select()
                        .columns(["http3", "hsts"].map(Alias::new))
                        .from(Alias::new("sites"))
                        .and_where(Expr::col(Alias::new("id")).eq(id))
                        .to_owned(),
                )
                .await
                .unwrap()
                .unwrap();
            assert!(row.try_get::<bool>("", "http3").unwrap());
            assert_eq!(row.try_get::<Option<String>>("", "hsts").unwrap(), None);
        }
    }

    /// m0020 leaves existing sites unmanaged.
    #[tokio::test]
    async fn sites_are_not_managed_after_m0020() {
        use sea_orm::{ConnectionTrait, sea_query::Alias};

        for test in crate::store::testing::all().await {
            let db = test.store.db();
            // Down to before m0020.
            Migrator::down(db, Some(8)).await.unwrap();
            let manager = SchemaManager::new(db);
            assert!(!manager.has_column("sites", "managed_at").await.unwrap());
            assert!(!manager.has_column("sites", "managed_by").await.unwrap());
            let id = uuid::Uuid::new_v4();
            db.execute(
                &Query::insert()
                    .into_table(Alias::new("sites"))
                    .columns(
                        [
                            "id",
                            "owner",
                            "name",
                            "origin_https",
                            "cache",
                            "https_redirect",
                            "created_at",
                            "updated_at",
                        ]
                        .map(Alias::new),
                    )
                    .values_panic([
                        id.into(),
                        "o".into(),
                        "s".into(),
                        false.into(),
                        true.into(),
                        false.into(),
                        1.into(),
                        1.into(),
                    ])
                    .to_owned(),
            )
            .await
            .unwrap();
            Migrator::up(db, None).await.unwrap();
            let row = db
                .query_one(
                    &Query::select()
                        .columns(["managed_at", "managed_by"].map(Alias::new))
                        .from(Alias::new("sites"))
                        .and_where(Expr::col(Alias::new("id")).eq(id))
                        .to_owned(),
                )
                .await
                .unwrap()
                .unwrap();
            assert_eq!(row.try_get::<Option<i64>>("", "managed_at").unwrap(), None);
            assert_eq!(
                row.try_get::<Option<String>>("", "managed_by").unwrap(),
                None
            );
            let site = test
                .store
                .get_site("o", &crate::store::Key::Id(id))
                .await
                .unwrap();
            assert_eq!(site.managed, None);
        }
    }

    /// m0021 leaves existing sites without redirects and rewrites.
    #[tokio::test]
    async fn sites_have_no_redirects_after_m0021() {
        use sea_orm::{ConnectionTrait, sea_query::Alias};

        for test in crate::store::testing::all().await {
            let db = test.store.db();
            // Down to before m0021.
            Migrator::down(db, Some(7)).await.unwrap();
            let manager = SchemaManager::new(db);
            assert!(!manager.has_column("sites", "redirects").await.unwrap());
            assert!(!manager.has_column("sites", "rewrites").await.unwrap());
            let id = uuid::Uuid::new_v4();
            db.execute(
                &Query::insert()
                    .into_table(Alias::new("sites"))
                    .columns(
                        [
                            "id",
                            "owner",
                            "name",
                            "origin_https",
                            "cache",
                            "https_redirect",
                            "created_at",
                            "updated_at",
                        ]
                        .map(Alias::new),
                    )
                    .values_panic([
                        id.into(),
                        "o".into(),
                        "s".into(),
                        false.into(),
                        true.into(),
                        false.into(),
                        1.into(),
                        1.into(),
                    ])
                    .to_owned(),
            )
            .await
            .unwrap();
            Migrator::up(db, None).await.unwrap();
            let row = db
                .query_one(
                    &Query::select()
                        .columns(["redirects", "rewrites"].map(Alias::new))
                        .from(Alias::new("sites"))
                        .and_where(Expr::col(Alias::new("id")).eq(id))
                        .to_owned(),
                )
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                row.try_get::<Option<String>>("", "redirects").unwrap(),
                None
            );
            assert_eq!(row.try_get::<Option<String>>("", "rewrites").unwrap(), None);
            let site = test
                .store
                .get_site("o", &crate::store::Key::Id(id))
                .await
                .unwrap();
            assert!(site.redirects.is_empty());
            assert!(site.rewrites.is_empty());
        }
    }

    /// m0022 adds `edge_mesh` and drops it again; edges and their
    /// listeners stay.
    #[tokio::test]
    async fn edge_mesh_comes_and_goes() {
        use sea_orm::{ConnectionTrait, sea_query::Alias};

        for test in crate::store::testing::all().await {
            let store = &test.store;
            let db = store.db();
            let (edge, _) = store.create_edge("pop-c").await.unwrap();
            assert!(edge.mesh.is_some());
            let listener = crate::sync::SyncEdge {
                pop: "pop-c".into(),
                address: "192.0.2.10:443".into(),
                server_name: "pop-c.edge.test".into(),
                mesh: None,
            };
            store
                .set_edge_listener(&edge.id.to_string(), Some(&listener))
                .await
                .unwrap();

            // Down to before m0022.
            Migrator::down(db, Some(6)).await.unwrap();
            let manager = SchemaManager::new(db);
            assert!(!manager.has_table("edge_mesh").await.unwrap());
            // The store's edge queries read `edge_mesh`, which is gone here: count the rows with
            // raw SQL.
            let count = |table: &'static str| async move {
                db.query_one(
                    &Query::select()
                        .expr_as(Expr::cust("COUNT(*)"), Alias::new("n"))
                        .from(Alias::new(table))
                        .to_owned(),
                )
                .await
                .unwrap()
                .unwrap()
                .try_get::<i64>("", "n")
                .unwrap()
            };
            assert_eq!(count("edges").await, 1);
            assert_eq!(count("edge_listeners").await, 1);

            Migrator::up(db, None).await.unwrap();
            assert!(manager.has_table("edge_mesh").await.unwrap());
            let edges = store.list_edges().await.unwrap();
            assert_eq!(edges.len(), 1);
            assert_eq!(edges[0].mesh, None);
            assert_eq!(store.edge_listeners().await.unwrap(), vec![listener]);
            assert!(store.mesh_nodes().await.unwrap().is_empty());
        }
    }

    /// m0023 adds the relay tables and `relayed` to the tunnel stats, and
    /// takes them away again; the tunnel stats stay.
    #[tokio::test]
    async fn relay_stats_come_and_go() {
        use crate::sync::{RelayMinute, StatsReport, TunnelMinute};

        for test in crate::store::testing::all().await {
            let store = &test.store;
            let db = store.db();
            let minute = crate::store::now().div_euclid(60) * 60 - 60;
            let report = StatsReport {
                pop: "pop-a".into(),
                minute,
                tunnels: vec![TunnelMinute {
                    tunnel_id: uuid::Uuid::from_u128(1),
                    requests: 2,
                    relayed: 1,
                    ..TunnelMinute::default()
                }],
                relay: vec![RelayMinute {
                    peer: "pop-b".into(),
                    sent: 1,
                    ..RelayMinute::default()
                }],
                ..StatsReport::default()
            };
            store.record_stats(&report).await.unwrap();

            // Down to before m0023.
            Migrator::down(db, Some(5)).await.unwrap();
            let manager = SchemaManager::new(db);
            for table in ["relay_stats_minutes", "relay_stats_hours", "relay_peers"] {
                assert!(!manager.has_table(table).await.unwrap(), "{table}");
            }
            for table in ["tunnel_stats_minutes", "tunnel_stats_hours"] {
                assert!(
                    !manager.has_column(table, "relayed").await.unwrap(),
                    "{table}"
                );
            }

            Migrator::up(db, None).await.unwrap();
            for table in ["relay_stats_minutes", "relay_stats_hours", "relay_peers"] {
                assert!(manager.has_table(table).await.unwrap(), "{table}");
            }
            use sea_orm::EntityTrait;
            let rows = crate::store::entity::tunnel_stats_minute::Entity::find()
                .all(db)
                .await
                .unwrap();
            assert_eq!(rows.len(), 1);
            assert_eq!((rows[0].requests, rows[0].relayed), (2, 0));
        }
    }

    /// m0025 on a store with sites: they load unchanged, with no fallbacks
    /// or rules; fallbacks and rules set afterwards survive m0025 running
    /// again (its row deleted, the columns kept).
    #[tokio::test]
    async fn fallbacks_and_access_rules_columns() {
        use mycel_api::types::{AccessAction, AccessRule};
        use sea_orm::ConnectionTrait;

        use crate::store::{DEFAULT_OWNER, Key, SiteChange, SitePatch, testing};

        for test in testing::all().await {
            let store = &test.store;
            let db = store.db();
            let has = |column: &'static str| async move {
                SchemaManager::new(db)
                    .has_column("sites", column)
                    .await
                    .unwrap()
            };
            let web = testing::site_spec("web", &["web.example.com"], "http://10.0.0.1:80");
            let before = store.create_site(DEFAULT_OWNER, web).await.unwrap();
            // Down to before m0025.
            Migrator::down(db, Some(3)).await.unwrap();
            assert!(!has("fallback_origins").await && !has("access_rules").await);
            Migrator::up(db, None).await.unwrap();
            assert!(has("fallback_origins").await && has("access_rules").await);

            let key = Key::Name("web".into());
            let site = store.get_site(DEFAULT_OWNER, &key).await.unwrap();
            assert_eq!(site, before);
            assert!(site.fallback_origins.is_empty() && site.rules.is_empty());
            let patch = SitePatch {
                fallback_origins: Some(vec!["http://10.0.0.2:80".parse().unwrap()]),
                rules: Some(vec![AccessRule::new("/admin/*", AccessAction::Block)]),
                ..SitePatch::default()
            };
            let site = store
                .update_site(DEFAULT_OWNER, &key, SiteChange::Patch(patch))
                .await
                .unwrap();
            db.execute_unprepared(
                "DELETE FROM mycel_migrations WHERE version = 'm0025_fallbacks_access_rules'",
            )
            .await
            .unwrap();
            Migrator::up(db, None).await.unwrap();
            assert_eq!(store.get_site(DEFAULT_OWNER, &key).await.unwrap(), site);
        }
    }

    /// m0026 keeps the paused owners as paused; undone, it drops the
    /// frozen ones, the limits and the events, and the paused owners are
    /// back in `paused_owners`.
    #[tokio::test]
    async fn owner_states_come_and_go() {
        use sea_orm::{ActiveModelTrait, ConnectionTrait, EntityTrait, Set, sea_query::Alias};

        use crate::store::{
            entity::{event, owner_limit, owner_state},
            testing,
        };

        for test in testing::all().await {
            let store = &test.store;
            let db = store.db();
            let web = testing::site_spec("web", &["web.example.com"], "http://10.0.0.1:80");
            store.create_site("acme", web).await.unwrap();
            store
                .set_owner_paused("acme", true, Some("hold"))
                .await
                .unwrap();
            owner_state::ActiveModel {
                owner: Set("cold".into()),
                reason: Set(None),
                since: Set(1),
                state: Set(owner_state::FROZEN.into()),
            }
            .insert(db)
            .await
            .unwrap();
            owner_limit::ActiveModel {
                owner: Set("acme".into()),
                pages_storage: Set(None),
                max_sites: Set(Some(3)),
                max_tunnels: Set(None),
                updated_at: Set(1),
            }
            .insert(db)
            .await
            .unwrap();
            let mut write = store.begin_write().await.unwrap();
            write
                .event(
                    Some("acme"),
                    "site.created",
                    Some("web"),
                    serde_json::json!({}),
                )
                .await
                .unwrap();
            write.commit().await.unwrap();

            Migrator::down(db, Some(2)).await.unwrap();
            let manager = SchemaManager::new(db);
            for table in ["owner_states", "owner_limits", "events"] {
                assert!(!manager.has_table(table).await.unwrap(), "{table}");
            }
            assert!(!manager.has_column("paused_owners", "state").await.unwrap());
            let owners: Vec<(String, Option<String>)> = db
                .query_all(
                    &Query::select()
                        .columns(["owner", "reason"].map(Alias::new))
                        .from(Alias::new("paused_owners"))
                        .to_owned(),
                )
                .await
                .unwrap()
                .into_iter()
                .map(|row| {
                    (
                        row.try_get("", "owner").unwrap(),
                        row.try_get("", "reason").unwrap(),
                    )
                })
                .collect();
            assert_eq!(owners, [("acme".to_owned(), Some("hold".to_owned()))]);

            Migrator::up(db, None).await.unwrap();
            let rows = owner_state::Entity::find().all(db).await.unwrap();
            assert_eq!(rows.len(), 1);
            assert_eq!(
                (rows[0].owner.as_str(), rows[0].state.as_str()),
                ("acme", owner_state::PAUSED)
            );
            assert_eq!(store.paused_owners().await.unwrap().len(), 1);
            assert!(store.sync_full().await.unwrap().sites[0].paused);
            assert!(
                owner_limit::Entity::find()
                    .all(db)
                    .await
                    .unwrap()
                    .is_empty()
            );
            assert!(event::Entity::find().all(db).await.unwrap().is_empty());
        }
    }

    /// Event IDs never come back, also after every event was deleted.
    #[tokio::test]
    async fn event_ids_only_grow() {
        use sea_orm::{EntityTrait, QueryOrder};

        use crate::store::{entity::event, testing};

        for test in testing::all().await {
            let store = &test.store;
            let add = || async {
                let mut write = store.begin_write().await.unwrap();
                write
                    .event(None, "tunnel.down", None, serde_json::Value::Null)
                    .await
                    .unwrap();
                write.commit().await.unwrap();
                event::Entity::find()
                    .order_by_desc(event::Column::Id)
                    .one(store.db())
                    .await
                    .unwrap()
                    .unwrap()
            };
            add().await;
            let last = add().await;
            assert_eq!((last.owner, last.subject), (None, None));
            assert_eq!(
                (last.kind.as_str(), last.data.as_str()),
                ("tunnel.down", "null")
            );
            event::Entity::delete_many().exec(store.db()).await.unwrap();
            assert!(add().await.id > last.id);
        }
    }
}
