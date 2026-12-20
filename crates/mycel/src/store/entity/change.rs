use sea_orm::entity::prelude::*;

/// One row per change to what edges serve. `version` only grows; edges
/// reload when it moves and sync the changes after the version they have.
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "changes")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub version: i64,
    pub owner: String,
    /// `site`, `tunnel`, `cert`, `challenge`, `ca`, `purge`, `listener`, `branding`, `zone` (a
    /// zone or its certificate) or `retired_zone_cert` (a deleted or moved zone's certificate,
    /// entity ID = its retired row's ID).
    pub kind: String,
    pub entity_id: Uuid,
    /// `create`, `update`, `delete`, or `pages` (a site's active Pages
    /// version set or cleared).
    pub op: String,
    pub at: i64,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
