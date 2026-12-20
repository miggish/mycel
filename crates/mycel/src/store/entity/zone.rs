use sea_orm::entity::prelude::*;

/// A DNS zone as the DNS operator reports it; one certificate (for the zone
/// and `*.<zone>`) may serve its sites.
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "zones")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    /// Lower case, without the trailing dot; unique.
    pub name: String,
    /// The owner its DNS belongs to.
    pub owner: String,
    /// The per-zone switch: off, the issuer orders and renews nothing.
    pub enabled: bool,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
