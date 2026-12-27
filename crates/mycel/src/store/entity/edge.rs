use sea_orm::entity::prelude::*;

/// A remote edge node. It syncs with the client certificate it got at
/// enrollment; only the certificate named here (or the one before a
/// renewal) is accepted.
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "edges")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub name: String,
    /// JSON list of the names in its tunnel server certificate.
    pub server_names: String,
    pub created_at: i64,
    pub enrolled_at: Option<i64>,
    pub last_seen_at: Option<i64>,
    /// The change version it has (the `since` of its last sync).
    pub version_acked: Option<i64>,
    pub cert_sha256: Option<String>,
    pub prev_cert_sha256: Option<String>,
    pub cert_not_after: Option<i64>,
    /// Expiry of its tunnel server certificate, as last signed by the API.
    pub server_cert_not_after: Option<i64>,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
