use sea_orm::entity::prelude::*;

/// Where agents reach an edge's tunnel listener. Edges report it; agents
/// learn the list through the edges.
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "edge_listeners")]
pub struct Model {
    /// `local:<pop>` for an edge in an API node's process, else the remote
    /// edge's ID.
    #[sea_orm(primary_key, auto_increment = false)]
    pub key: String,
    pub pop: String,
    /// `host:port`.
    pub address: String,
    pub server_name: String,
    pub updated_at: i64,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
