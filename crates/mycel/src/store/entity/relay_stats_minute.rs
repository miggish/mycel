use sea_orm::entity::prelude::*;

/// What went over the relay between an edge and one peer edge in one
/// minute, as the edge reported it.
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "relay_stats_minutes")]
pub struct Model {
    /// The reporting edge.
    #[sea_orm(primary_key, auto_increment = false)]
    pub pop: String,
    /// The peer edge.
    #[sea_orm(primary_key, auto_increment = false)]
    pub peer: String,
    /// Start, Unix seconds.
    #[sea_orm(primary_key, auto_increment = false)]
    pub minute: i64,
    pub sent: i64,
    pub refused: i64,
    pub failed: i64,
    pub served: i64,
    pub bytes_to: i64,
    pub bytes_from: i64,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
