use sea_orm::entity::prelude::*;

/// A tunnel's counts for one PoP and minute, as the edge reported them.
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "tunnel_stats_minutes")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub tunnel_id: Uuid,
    /// Start, Unix seconds.
    #[sea_orm(primary_key, auto_increment = false)]
    pub minute: i64,
    #[sea_orm(primary_key, auto_increment = false)]
    pub pop: String,
    pub requests: i64,
    pub bytes_out: i64,
    pub bytes_in: i64,
    pub errors: i64,
    /// The most agent sessions at once.
    pub sessions: i64,
    /// Requests answered through the relay (in `requests` too).
    pub relayed: i64,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
