use sea_orm::entity::prelude::*;

/// The certificate of a deleted zone, kept until it expires: it still
/// serves the old owner's sites under the zone's name until they have
/// their own (no TLS gap). Keyed by the deleted zone's ID, or a new one
/// when the zone moved to another owner (the old owner's sites keep it).
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "retired_zone_certs")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub zone_id: Uuid,
    /// The zone's name (lower case, without the trailing dot).
    pub name: String,
    /// The zone's owner when it was deleted.
    pub owner: String,
    /// JSON list of the names `cert_pem` covers.
    pub hostnames: String,
    /// Certificate chain, leaf first.
    pub cert_pem: String,
    pub key_pem: String,
    /// Expiry of the leaf (Unix seconds); the row goes after it.
    pub not_after: i64,
    pub retired_at: i64,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
