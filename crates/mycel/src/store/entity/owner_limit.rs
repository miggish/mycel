use sea_orm::entity::prelude::*;

/// An owner's own limits; NULL keeps the node's default
/// ([`OwnerLimits`](mycel_api::types::OwnerLimits)). Owners with only
/// defaults have no row.
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "owner_limits")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub owner: String,
    /// Bytes of Pages bodies.
    pub pages_storage: Option<i64>,
    pub max_sites: Option<i64>,
    pub max_tunnels: Option<i64>,
    /// Unix seconds.
    pub updated_at: i64,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
