use sea_orm::entity::prelude::*;

/// A zone's certificate and the issuer's bookkeeping, as `site_certs` for
/// sites. The row exists from the first attempt on; `cert_pem` stays empty
/// until one succeeds.
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "zone_certs")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub zone_id: Uuid,
    /// JSON list of the names `cert_pem` covers.
    pub hostnames: String,
    /// Certificate chain, leaf first.
    pub cert_pem: Option<String>,
    pub key_pem: Option<String>,
    pub not_after: Option<i64>,
    /// Failed attempts in a row.
    pub failures: i32,
    pub last_error: Option<String>,
    /// Unix seconds; the issuer waits until then.
    pub next_attempt_at: i64,
    pub updated_at: i64,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
