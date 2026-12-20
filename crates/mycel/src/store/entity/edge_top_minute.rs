use sea_orm::entity::prelude::*;

/// One entry of a site's top list (path, status, referrer, user agent or protocol)
/// for one hostname entry, PoP and minute, as the edge reported it (the
/// minute's rows are replaced when it reports again).
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "edge_top_minutes")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub site_id: Uuid,
    /// Start, Unix seconds.
    #[sea_orm(primary_key, auto_increment = false)]
    pub minute: i64,
    /// The configured entry (`*.example.com` for a wildcard).
    #[sea_orm(primary_key, auto_increment = false)]
    pub hostname: String,
    #[sea_orm(primary_key, auto_increment = false)]
    pub pop: String,
    /// `path`, `status`, `referrer`, `agent` or `protocol` (`mycel_api::types::TopDim`).
    #[sea_orm(primary_key, auto_increment = false)]
    pub dim: String,
    #[sea_orm(primary_key, auto_increment = false)]
    pub key: String,
    pub requests: i64,
    pub other: i64,
    pub s2xx: i64,
    pub s3xx: i64,
    pub s4xx: i64,
    pub s5xx: i64,
    pub edge_errors: i64,
    pub hit: i64,
    pub stale: i64,
    pub revalidated: i64,
    pub miss: i64,
    pub uncacheable: i64,
    pub bypass: i64,
    pub bytes_out: i64,
    pub bytes_in: i64,
    /// Histogram counts, comma-separated (`crate::stats::Times`).
    pub origin_time: String,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
