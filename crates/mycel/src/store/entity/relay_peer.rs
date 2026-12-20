use sea_orm::entity::prelude::*;

/// A relay peer as an edge last reported it.
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "relay_peers")]
pub struct Model {
    /// The reporting edge.
    #[sea_orm(primary_key, auto_increment = false)]
    pub pop: String,
    /// The peer edge.
    #[sea_orm(primary_key, auto_increment = false)]
    pub peer: String,
    pub connected: bool,
    pub backed_off: bool,
    /// Tunnels the peer holds agent sessions of.
    pub holders: i64,
    /// The minute of that report, Unix seconds.
    pub as_of: i64,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
