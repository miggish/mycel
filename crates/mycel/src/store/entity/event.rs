use sea_orm::entity::prelude::*;

/// One entry of the events feed ([`Event`](mycel_api::types::Event)),
/// written in the transaction of what it reports. `id` only grows (commit
/// order, as `changes.version`); old rows are pruned.
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "events")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub id: i64,
    /// Unix seconds.
    pub at: i64,
    /// None for events of the whole node.
    pub owner: Option<String>,
    /// One of [`mycel_api::types::events::kinds`].
    pub kind: String,
    pub subject: Option<String>,
    /// The event's `data` as JSON (`null` for none).
    pub data: String,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
