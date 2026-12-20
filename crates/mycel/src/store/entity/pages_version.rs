use sea_orm::entity::prelude::*;

/// A committed Pages version of a site (its files in `pages_files`).
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "pages_versions")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub site_id: Uuid,
    pub owner: String,
    pub created_at: i64,
    /// 1, 2, … per site in commit order: the list's order.
    pub seq: i64,
    /// `local`, `token:<id>`, or what a caller trusted for every owner named
    /// in `x-mycel-on-behalf-of` (`mycel_api::types::pages::ON_BEHALF_OF`),
    /// e.g. `app:user:<id>`.
    pub created_by: String,
    pub files: i64,
    pub bytes: i64,
    /// `mycel_api::types::NotFoundHandling` as text.
    pub not_found: String,
    /// `mycel_api::types::HtmlHandling` as text.
    pub html_handling: String,
    /// `assets.markdown_negotiation`.
    pub markdown_negotiation: bool,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
