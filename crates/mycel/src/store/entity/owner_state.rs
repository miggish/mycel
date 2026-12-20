use sea_orm::entity::prelude::*;

/// An owner that is not active: frozen, or paused (its sites serve the
/// "paused" page instead of their origin). Active owners have no row. Set
/// with a token valid for every owner, never with one of the owner's own
/// tokens.
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "owner_states")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub owner: String,
    /// Why, as the caller says; never shown to visitors.
    pub reason: Option<String>,
    /// Since when it has this state (Unix seconds).
    pub since: i64,
    /// `frozen` or `paused`
    /// ([`OwnerStateKind::as_str`](mycel_api::types::OwnerStateKind::as_str)).
    pub state: String,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}

/// `state` of a paused owner.
pub const PAUSED: &str = mycel_api::types::OwnerStateKind::Paused.as_str();
/// `state` of a frozen owner.
pub const FROZEN: &str = mycel_api::types::OwnerStateKind::Frozen.as_str();
