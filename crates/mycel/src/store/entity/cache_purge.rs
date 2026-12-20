use sea_orm::entity::prelude::*;

/// One cache purge, for edges to replay. `version` is its row in the change
/// log. Rows older than the retention are pruned.
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "cache_purges")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub version: i64,
    pub owner: String,
    pub site_id: Uuid,
    /// `site`, `url`, `prefix` or `tag`.
    pub kind: String,
    /// `host/path?query` for `url` and `prefix`, the tag for `tag`, empty
    /// for `site`.
    pub value: String,
    pub created_at: i64,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
