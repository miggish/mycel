use sea_orm::entity::prelude::*;

/// One file of a Pages version.
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "pages_files")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub version_id: Uuid,
    /// URL path, `/index.html`.
    #[sea_orm(primary_key, auto_increment = false)]
    pub path: String,
    /// BLAKE3, lowercase hex.
    pub hash: String,
    pub size: i64,
    pub content_type: String,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
