use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "sites")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub owner: String,
    pub name: String,
    /// Authority of an `http://` or `https://` origin (see `origin_https`);
    /// at most one of this and `origin_tunnel_id` is set (neither: the site
    /// serves its Pages version only).
    pub origin_http: Option<String>,
    /// `origin_http` is an `https://` origin.
    pub origin_https: bool,
    /// JSON of `mycel_api::types::OriginTls` (https origins only); `None` =
    /// the default.
    pub origin_tls: Option<String>,
    pub origin_tunnel_id: Option<Uuid>,
    /// `None` = the edge's default.
    pub owner_hints: Option<bool>,
    /// Edges cache the site's responses (what headers and rules allow).
    pub cache: bool,
    /// JSON list of `mycel_cache::Rule`; `None` = no rules.
    pub cache_rules: Option<String>,
    /// Plain HTTP is redirected to HTTPS (where a certificate covers the
    /// name).
    pub https_redirect: bool,
    /// One of the site's exact hostnames; requests for the others are
    /// redirected there. `None` = every name serves.
    pub canonical_hostname: Option<String>,
    /// JSON list of `mycel_api::types::HeaderRule`; `None` = no rules.
    pub header_rules: Option<String>,
    /// JSON list of `crate::sync::SyncOrigin` (tunnels by ID, so renames
    /// follow); `None` = none.
    pub fallback_origins: Option<String>,
    /// JSON list of `mycel_api::types::AccessRule`; `None` = no rules.
    pub access_rules: Option<String>,
    /// Edges offer HTTP/3 for the site's names.
    pub http3: bool,
    /// JSON of `mycel_api::types::Hsts`; `None` = no HSTS header.
    pub hsts: Option<String>,
    /// JSON list of `mycel_api::types::Route`; `None` = no routes.
    pub routes: Option<String>,
    /// JSON list of `mycel_api::types::Redirect`; `None` = no redirects.
    pub redirects: Option<String>,
    /// JSON list of `mycel_api::types::Rewrite`; `None` = no rewrites.
    pub rewrites: Option<String>,
    /// The Pages version edges serve instead of the origin; `None` = none.
    pub pages_version: Option<Uuid>,
    /// Unix seconds of the last apply of a project file (`mycel.jsonc`);
    /// `None` = not managed (both or neither are set).
    pub managed_at: Option<i64>,
    /// Who applied it (`local`, `token:<id>` or an on-behalf-of value).
    pub managed_by: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
