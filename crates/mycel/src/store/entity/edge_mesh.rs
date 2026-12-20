use sea_orm::entity::prelude::*;

/// A node's place in the WireGuard mesh between the edges: the address the
/// API hands out (or an admin sets), the key and endpoints the node reports.
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "edge_mesh")]
pub struct Model {
    /// `local:<pop>` for an edge in an API node's process, else the remote
    /// edge's ID (as in `edge_listeners`).
    #[sea_orm(primary_key, auto_increment = false)]
    pub key: String,
    /// Link-local address in fe80::/64, canonical form, no zone (unique).
    pub address: String,
    /// WireGuard public key (base64, unique); `None` until the node
    /// reported one.
    pub public_key: Option<String>,
    /// `[ip]:port`.
    pub endpoint_v6: Option<String>,
    /// `ip:port`.
    pub endpoint_v4: Option<String>,
    pub updated_at: i64,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
