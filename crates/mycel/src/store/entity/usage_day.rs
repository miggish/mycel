use sea_orm::entity::prelude::*;

/// A site's delivered bytes on one UTC day, summed from the hour stats, with
/// the owner and name it had.
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "usage_days")]
pub struct Model {
    /// 00:00 UTC of the day, Unix seconds.
    #[sea_orm(primary_key, auto_increment = false)]
    pub day: i64,
    #[sea_orm(primary_key, auto_increment = false)]
    pub site_id: Uuid,
    /// Kept once set; `""` if it could not be found.
    pub owner: String,
    /// Kept once set; `""` if it could not be found.
    pub site_name: String,
    pub bytes_out: i64,
    pub requests: i64,
    /// When the row was last computed, Unix seconds.
    pub computed_at: i64,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
