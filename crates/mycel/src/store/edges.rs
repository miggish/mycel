//! Remote edges: enrollment with a one-time token, their client
//! certificates (the only way they authenticate), sync bookkeeping. And
//! the enrollment of agents, which local and remote edges both hand to the
//! store.

use mycel_tunnel::{
    pki::{self, Ca},
    token,
};
use rustls::pki_types::CertificateDer;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, EntityTrait, ExprTrait, PaginatorTrait,
    QueryFilter, QueryOrder, Set,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{
    Enrollment, Key, Store, StoreError, check_entity_name,
    entity::{edge, edge_enrollment, edge_listener, edge_mesh, tunnel},
    listeners::to_sync_mesh,
    mesh, now,
};
use crate::{
    state::{TOKEN_LIFETIME_SECS, hex, sha256_hex},
    sync::SyncMesh,
};

/// Prefix of edge enrollment tokens.
pub const EDGE_TOKEN_PREFIX: &str = "mycel_edge_";

/// A remote edge as the API shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeNode {
    pub id: Uuid,
    pub name: String,
    /// Names in its tunnel server certificate (agents use them).
    pub server_names: Vec<String>,
    pub created_at: i64,
    pub enrolled_at: Option<i64>,
    /// Its last sync request.
    pub last_seen_at: Option<i64>,
    /// The change version it has.
    pub version_acked: Option<i64>,
    /// Expiry of its client certificate.
    pub cert_not_after: Option<i64>,
    /// Expiry of its tunnel server certificate as the API last signed it;
    /// `None` for edges enrolled before the API recorded it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_cert_not_after: Option<i64>,
    /// Unused, unexpired enrollment tokens.
    pub pending_enrollments: u64,
    /// Agent sessions it reported (filled in by the API).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sessions: Option<usize>,
    /// Its place in the WireGuard mesh, if it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mesh: Option<SyncMesh>,
}

/// What an edge gets for its enrollment token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrolledEdge {
    pub edge: EdgeNode,
    /// Its client certificate for the API.
    pub node_cert_pem: String,
    /// Its server certificate for agents.
    pub server_cert_pem: String,
    /// The CA agents pin.
    pub edge_ca_pem: String,
}

impl Store {
    pub async fn list_edges(&self) -> Result<Vec<EdgeNode>, StoreError> {
        let models = edge::Entity::find()
            .order_by_asc(edge::Column::Name)
            .all(self.db())
            .await?;
        let mut edges = Vec::with_capacity(models.len());
        for model in models {
            edges.push(assemble(self.db(), model).await?);
        }
        Ok(edges)
    }

    pub async fn get_edge(&self, key: &Key) -> Result<EdgeNode, StoreError> {
        let model = require(self.db(), key).await?;
        assemble(self.db(), model).await
    }

    /// A new edge and its enrollment token; the first free mesh address.
    pub async fn create_edge(&self, name: &str) -> Result<(EdgeNode, Enrollment), StoreError> {
        self.create_edge_with_mesh(name, None).await
    }

    /// A new edge and its enrollment token, at mesh address `mesh_address`
    /// (fe80::/64) or the first free one. `Invalid` = a bad name or
    /// address, `Conflict` = the name or the address is taken.
    pub async fn create_edge_with_mesh(
        &self,
        name: &str,
        mesh_address: Option<&str>,
    ) -> Result<(EdgeNode, Enrollment), StoreError> {
        check_entity_name(name)?;
        let mesh_address = mesh_address
            .map(|address| crate::mesh::parse_address(address).map(|ip| ip.to_string()))
            .transpose()
            .map_err(StoreError::Invalid)?;
        let write = self.begin_write().await?;
        if find(&*write, &Key::Name(name.to_owned())).await?.is_some() {
            return Err(StoreError::Conflict(format!("an edge named {name} exists")));
        }
        let model = edge::ActiveModel {
            id: Set(Uuid::new_v4()),
            name: Set(name.to_owned()),
            server_names: Set("[]".into()),
            created_at: Set(now()),
            enrolled_at: Set(None),
            last_seen_at: Set(None),
            version_acked: Set(None),
            cert_sha256: Set(None),
            prev_cert_sha256: Set(None),
            cert_not_after: Set(None),
            server_cert_not_after: Set(None),
        }
        .insert(&*write)
        .await?;
        mesh::add_node(&*write, &model.id.to_string(), mesh_address).await?;
        let enrollment = add_enrollment(&*write, model.id).await?;
        let edge = assemble(&*write, model).await?;
        write.commit().await?;
        Ok((edge, enrollment))
    }

    /// A new token for an edge, e.g. to replace a lost machine. Enrolling
    /// with it replaces the edge's certificate: the old one stops working.
    pub async fn create_edge_enrollment(&self, key: &Key) -> Result<Enrollment, StoreError> {
        let write = self.begin_write().await?;
        let model = require(&*write, key).await?;
        let enrollment = add_enrollment(&*write, model.id).await?;
        write.commit().await?;
        Ok(enrollment)
    }

    /// Deletes an edge: its certificate stops working at once, agents stop
    /// learning its listener, the other edges drop it from the mesh.
    pub async fn delete_edge(&self, key: &Key) -> Result<(), StoreError> {
        let mut write = self.begin_write().await?;
        let model = require(&*write, key).await?;
        edge::Entity::delete_by_id(model.id).exec(&*write).await?;
        let listener = edge_listener::Entity::delete_by_id(model.id.to_string())
            .exec(&*write)
            .await?;
        let mesh = edge_mesh::Entity::delete_by_id(model.id.to_string())
            .exec(&*write)
            .await?;
        if listener.rows_affected > 0 || mesh.rows_affected > 0 {
            write
                .record("", super::kind::LISTENER, Uuid::nil(), "delete")
                .await?;
        }
        write.commit().await
    }

    /// Uses up an edge enrollment token: signs the edge's client
    /// certificate and its server certificate for `server_names` (on the
    /// keys of the CSRs; no key leaves the edge).
    pub async fn enroll_edge(
        &self,
        token: &str,
        node_csr_der: &[u8],
        server_csr_der: &[u8],
        server_names: &[String],
    ) -> Result<EnrolledEdge, StoreError> {
        check_server_names(server_names)?;
        let cas = self.cas().await?.ok_or_else(no_cas)?;
        let write = self.begin_write().await?;
        let pending = edge_enrollment::Entity::find_by_id(sha256_hex(token))
            .one(&*write)
            .await?
            .filter(|p| p.expires_at > now())
            .ok_or_else(bad_token)?;
        let model = edge::Entity::find_by_id(pending.edge_id)
            .one(&*write)
            .await?
            .ok_or_else(bad_token)?;
        let node_cert_pem = sign(&cas.edge, |ca| ca.issue_edge_client(node_csr_der, model.id))?;
        let server_cert_pem = sign(&cas.edge, |ca| {
            ca.issue_server_for_csr(server_csr_der, server_names)
        })?;
        let (sha256, not_after) = fingerprint(&node_cert_pem)?;
        let (_, server_not_after) = fingerprint(&server_cert_pem)?;
        edge_enrollment::Entity::delete_many()
            .filter(
                edge_enrollment::Column::TokenSha256
                    .eq(sha256_hex(token))
                    .or(edge_enrollment::Column::ExpiresAt.lte(now())),
            )
            .exec(&*write)
            .await?;
        let mut active: edge::ActiveModel = model.into();
        active.server_names = Set(serde_json::to_string(server_names).unwrap_or_default());
        active.enrolled_at = Set(Some(now()));
        active.cert_sha256 = Set(Some(sha256));
        // A new enrollment replaces the machine: no grace for the old one.
        active.prev_cert_sha256 = Set(None);
        active.cert_not_after = Set(Some(not_after));
        active.server_cert_not_after = Set(Some(server_not_after));
        let model = active.update(&*write).await?;
        let edge = assemble(&*write, model).await?;
        write.commit().await?;
        Ok(EnrolledEdge {
            edge,
            node_cert_pem,
            server_cert_pem,
            edge_ca_pem: cas.edge.cert_pem().to_owned(),
        })
    }

    /// The edge presenting a client certificate with this ID and SHA-256,
    /// if that certificate is (still) its own.
    pub async fn authenticate_edge(
        &self,
        id: Uuid,
        cert_sha256: &str,
    ) -> Result<Option<EdgeNode>, StoreError> {
        let Some(model) = edge::Entity::find_by_id(id).one(self.db()).await? else {
            return Ok(None);
        };
        let known = [&model.cert_sha256, &model.prev_cert_sha256]
            .into_iter()
            .any(|known| known.as_deref() == Some(cert_sha256));
        if !known {
            return Ok(None);
        }
        Ok(Some(assemble(self.db(), model).await?))
    }

    /// A new client certificate for an edge on the key of `csr_der`. The
    /// one it presented stays valid until the next renewal.
    pub async fn renew_edge_cert(
        &self,
        id: Uuid,
        presented_sha256: &str,
        csr_der: &[u8],
    ) -> Result<String, StoreError> {
        let cas = self.cas().await?.ok_or_else(no_cas)?;
        let write = self.begin_write().await?;
        let model = edge::Entity::find_by_id(id)
            .one(&*write)
            .await?
            .ok_or_else(|| StoreError::NotFound("no such edge".into()))?;
        let cert_pem = sign(&cas.edge, |ca| ca.issue_edge_client(csr_der, id))?;
        let (sha256, not_after) = fingerprint(&cert_pem)?;
        let mut active: edge::ActiveModel = model.into();
        active.prev_cert_sha256 = Set(Some(presented_sha256.to_owned()));
        active.cert_sha256 = Set(Some(sha256));
        active.cert_not_after = Set(Some(not_after));
        active.update(&*write).await?;
        write.commit().await?;
        Ok(cert_pem)
    }

    /// A new tunnel server certificate for an edge on the key of `csr_der`
    /// (an edge renews on the key it has; the API does not check that).
    /// The names are the ones stored at enrollment, never names from the
    /// caller.
    pub async fn renew_edge_server_cert(
        &self,
        id: Uuid,
        csr_der: &[u8],
    ) -> Result<String, StoreError> {
        let cas = self.cas().await?.ok_or_else(no_cas)?;
        let write = self.begin_write().await?;
        let model = edge::Entity::find_by_id(id)
            .one(&*write)
            .await?
            .ok_or_else(|| StoreError::NotFound("no such edge".into()))?;
        let names: Vec<String> = serde_json::from_str(&model.server_names).unwrap_or_default();
        if names.is_empty() {
            return Err(StoreError::Invalid(
                "edge has no server names: enroll it again".into(),
            ));
        }
        let cert_pem = sign(&cas.edge, |ca| ca.issue_server_for_csr(csr_der, &names))?;
        let (_, not_after) = fingerprint(&cert_pem)?;
        let mut active: edge::ActiveModel = model.into();
        active.server_cert_not_after = Set(Some(not_after));
        active.update(&*write).await?;
        write.commit().await?;
        Ok(cert_pem)
    }

    /// Notes a sync request: the edge has version `since`.
    pub async fn edge_synced(&self, id: Uuid, since: i64) -> Result<(), StoreError> {
        edge::Entity::update_many()
            .col_expr(edge::Column::LastSeenAt, now().into())
            .col_expr(edge::Column::VersionAcked, since.into())
            .filter(edge::Column::Id.eq(id))
            .exec(self.db())
            .await?;
        Ok(())
    }

    /// Edges seen in the last `within_secs` that do not have `version` yet.
    pub async fn edges_behind(&self, version: i64, within_secs: i64) -> Result<u64, StoreError> {
        Ok(edge::Entity::find()
            .filter(edge::Column::LastSeenAt.gte(now() - within_secs))
            .filter(
                edge::Column::VersionAcked
                    .is_null()
                    .or(edge::Column::VersionAcked.lt(version)),
            )
            .count(self.db())
            .await?)
    }

    /// Uses up an agent's enrollment token: the tunnel and the agent's new
    /// client certificate (signed on the CSR's key by the tunnel CA).
    /// `NotFound` = bad token, `Invalid` = bad CSR.
    pub async fn enroll_agent(
        &self,
        token: &str,
        csr_der: &[u8],
    ) -> Result<(Uuid, CertificateDer<'static>), StoreError> {
        let tunnel_id = self
            .enrollment_tunnel(token)
            .await?
            .ok_or_else(|| StoreError::NotFound("unknown, used or expired token".into()))?;
        let cas = self.cas().await?.ok_or_else(no_cas)?;
        // Sign first, use the token up after: a broken CSR does not burn it.
        let cert = cas
            .tunnel
            .issue_tunnel_client(csr_der, tunnel_id)
            .map_err(|err| StoreError::Invalid(format!("bad CSR: {err}")))?;
        match self.consume_enrollment(token).await? {
            Some(id) if id == tunnel_id => Ok((id, cert)),
            _ => Err(StoreError::NotFound("token was used meanwhile".into())),
        }
    }

    /// Renews an agent's client certificate: `presented` must be an
    /// unexpired certificate of the tunnel CA (the tunnel comes from it,
    /// never from the caller) and the CSR on its key. The tunnel must still
    /// exist (deleting it revokes its agents); the owner's state does not
    /// matter. The tunnel and the new certificate. `NotFound` = the tunnel
    /// is gone, `Invalid` = a bad certificate or CSR, or another key.
    pub async fn renew_agent(
        &self,
        presented: &CertificateDer<'_>,
        csr_der: &[u8],
    ) -> Result<(Uuid, CertificateDer<'static>), StoreError> {
        let cas = self.cas().await?.ok_or_else(no_cas)?;
        mycel_tunnel::tls::verify_client(vec![cas.tunnel.cert_der().clone()], presented)
            .map_err(|err| StoreError::Invalid(format!("certificate not accepted: {err}")))?;
        let tunnel_id = pki::tunnel_id(presented)
            .ok_or_else(|| StoreError::Invalid("certificate names no tunnel".into()))?;
        let same_key = pki::csr_matches_cert(csr_der, presented)
            .map_err(|err| StoreError::Invalid(format!("bad CSR: {err}")))?;
        if !same_key {
            return Err(StoreError::Invalid(
                "CSR is not on the certificate's key".into(),
            ));
        }
        if tunnel::Entity::find_by_id(tunnel_id)
            .one(self.db())
            .await?
            .is_none()
        {
            return Err(StoreError::NotFound("tunnel does not exist".into()));
        }
        let cert = cas
            .tunnel
            .issue_tunnel_client(csr_der, tunnel_id)
            .map_err(|err| StoreError::Invalid(format!("bad CSR: {err}")))?;
        Ok((tunnel_id, cert))
    }
}

fn no_cas() -> StoreError {
    StoreError::Unavailable("no CAs yet: run `mycel ca init` on the API node".into())
}

fn bad_token() -> StoreError {
    StoreError::NotFound("unknown, used or expired edge token".into())
}

fn sign(
    ca: &Ca,
    issue: impl FnOnce(&Ca) -> Result<String, pki::PkiError>,
) -> Result<String, StoreError> {
    issue(ca).map_err(|err| StoreError::Invalid(format!("bad CSR: {err}")))
}

/// SHA-256 and expiry of a freshly issued PEM certificate.
fn fingerprint(cert_pem: &str) -> Result<(String, i64), StoreError> {
    let cert = pki::certs_from_pem(cert_pem)?.remove(0);
    let not_after = pki::not_after(&cert)
        .ok_or_else(|| StoreError::Invalid("issued certificate has no expiry".into()))?;
    Ok((token::fingerprint(&cert), not_after))
}

fn check_server_names(names: &[String]) -> Result<(), StoreError> {
    if names.is_empty() {
        return Err(StoreError::Invalid(
            "at least one server name is needed".into(),
        ));
    }
    for name in names {
        let ok = !name.is_empty()
            && name.len() <= 253
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'));
        if !ok {
            return Err(StoreError::Invalid(format!("bad server name {name:?}")));
        }
    }
    Ok(())
}

async fn find(db: &impl ConnectionTrait, key: &Key) -> Result<Option<edge::Model>, StoreError> {
    let query = edge::Entity::find();
    let query = match key {
        Key::Id(id) => query.filter(edge::Column::Id.eq(*id)),
        Key::Name(name) => query.filter(edge::Column::Name.eq(name.as_str())),
    };
    Ok(query.one(db).await?)
}

/// The edge row of `key`, or `NotFound`.
pub(super) async fn require(
    db: &impl ConnectionTrait,
    key: &Key,
) -> Result<edge::Model, StoreError> {
    find(db, key)
        .await?
        .ok_or_else(|| StoreError::NotFound(format!("no edge {key}")))
}

async fn add_enrollment(
    db: &impl ConnectionTrait,
    edge_id: Uuid,
) -> Result<Enrollment, StoreError> {
    let bytes: [u8; 32] = rand::random();
    let token = format!("{EDGE_TOKEN_PREFIX}{}", hex(&bytes));
    let expires_at = now() + i64::try_from(TOKEN_LIFETIME_SECS).unwrap_or(i64::MAX);
    edge_enrollment::ActiveModel {
        token_sha256: Set(sha256_hex(&token)),
        edge_id: Set(edge_id),
        expires_at: Set(expires_at),
    }
    .insert(db)
    .await?;
    Ok(Enrollment { token, expires_at })
}

async fn assemble(db: &impl ConnectionTrait, m: edge::Model) -> Result<EdgeNode, StoreError> {
    let pending = edge_enrollment::Entity::find()
        .filter(edge_enrollment::Column::EdgeId.eq(m.id))
        .filter(edge_enrollment::Column::ExpiresAt.gt(now()))
        .count(db)
        .await?;
    let mesh = edge_mesh::Entity::find_by_id(m.id.to_string())
        .one(db)
        .await?;
    Ok(EdgeNode {
        id: m.id,
        name: m.name,
        server_names: serde_json::from_str(&m.server_names).unwrap_or_default(),
        created_at: m.created_at,
        enrolled_at: m.enrolled_at,
        last_seen_at: m.last_seen_at,
        version_acked: m.version_acked,
        cert_not_after: m.cert_not_after,
        server_cert_not_after: m.server_cert_not_after,
        pending_enrollments: pending,
        sessions: None,
        mesh: mesh.map(to_sync_mesh),
    })
}

#[cfg(test)]
mod tests {
    use mycel_tunnel::pki;

    use super::*;
    use crate::store::{DEFAULT_OWNER, testing};

    #[tokio::test]
    async fn enroll_authenticate_renew_delete() {
        for test in testing::all().await {
            let store = &test.store;
            let (edge, enrollment) = store.create_edge("pop-c").await.unwrap();
            assert!(enrollment.token.starts_with(EDGE_TOKEN_PREFIX));
            assert_eq!(edge.pending_enrollments, 1);
            assert!(matches!(
                store.create_edge("pop-c").await,
                Err(StoreError::Conflict(_))
            ));

            let (_, node_csr) = pki::new_key("edge").unwrap();
            let (_, server_csr) = pki::new_key("edge").unwrap();
            let names = vec!["pop-c.edge.test".to_owned()];
            // No CAs yet: the token survives.
            assert!(matches!(
                store
                    .enroll_edge(&enrollment.token, &node_csr, &server_csr, &names)
                    .await,
                Err(StoreError::Unavailable(_))
            ));
            store.init_cas().await.unwrap();
            let enrolled = store
                .enroll_edge(&enrollment.token, &node_csr, &server_csr, &names)
                .await
                .unwrap();
            assert_eq!(enrolled.edge.server_names, names);
            assert_eq!(enrolled.edge.pending_enrollments, 0);
            assert!(matches!(
                store
                    .enroll_edge(&enrollment.token, &node_csr, &server_csr, &names)
                    .await,
                Err(StoreError::NotFound(_))
            ));

            let cert = pki::certs_from_pem(&enrolled.node_cert_pem)
                .unwrap()
                .remove(0);
            assert_eq!(pki::edge_id(&cert), Some(edge.id));
            let sha = token::fingerprint(&cert);
            assert!(
                store
                    .authenticate_edge(edge.id, &sha)
                    .await
                    .unwrap()
                    .is_some()
            );
            assert!(
                store
                    .authenticate_edge(edge.id, "00")
                    .await
                    .unwrap()
                    .is_none()
            );

            // Renewal: old and new both work until the next one.
            let (_, csr) = pki::new_key("edge").unwrap();
            let renewed = store.renew_edge_cert(edge.id, &sha, &csr).await.unwrap();
            let renewed = token::fingerprint(&pki::certs_from_pem(&renewed).unwrap()[0]);
            assert!(
                store
                    .authenticate_edge(edge.id, &sha)
                    .await
                    .unwrap()
                    .is_some()
            );
            assert!(
                store
                    .authenticate_edge(edge.id, &renewed)
                    .await
                    .unwrap()
                    .is_some()
            );

            store.edge_synced(edge.id, 0).await.unwrap();
            assert_eq!(store.edges_behind(1, 60).await.unwrap(), 1);
            store.edge_synced(edge.id, 1).await.unwrap();
            assert_eq!(store.edges_behind(1, 60).await.unwrap(), 0);

            // Re-enrollment replaces both certificates.
            let token = store
                .create_edge_enrollment(&Key::Name("pop-c".into()))
                .await
                .unwrap();
            store
                .enroll_edge(&token.token, &node_csr, &server_csr, &names)
                .await
                .unwrap();
            assert!(
                store
                    .authenticate_edge(edge.id, &sha)
                    .await
                    .unwrap()
                    .is_none()
            );
            assert!(
                store
                    .authenticate_edge(edge.id, &renewed)
                    .await
                    .unwrap()
                    .is_none()
            );

            store.delete_edge(&Key::Id(edge.id)).await.unwrap();
            assert!(store.list_edges().await.unwrap().is_empty());
            assert!(matches!(
                store.get_edge(&Key::Id(edge.id)).await,
                Err(StoreError::NotFound(_))
            ));
        }
    }

    #[tokio::test]
    async fn renew_edge_server_cert() {
        for test in testing::all().await {
            let store = &test.store;
            let (edge, enrollment) = store.create_edge("pop-s").await.unwrap();
            assert_eq!(edge.server_cert_not_after, None);
            let (_, node_csr) = pki::new_key("edge").unwrap();
            let (_, server_csr) = pki::new_key("edge").unwrap();
            let names = vec!["pop-s.edge.test".to_owned(), "pop-s2.edge.test".to_owned()];
            store.init_cas().await.unwrap();
            // No server names before enrollment.
            assert!(matches!(
                store.renew_edge_server_cert(edge.id, &server_csr).await,
                Err(StoreError::Invalid(_))
            ));
            let enrolled = store
                .enroll_edge(&enrollment.token, &node_csr, &server_csr, &names)
                .await
                .unwrap();
            let first = pki::certs_from_pem(&enrolled.server_cert_pem)
                .unwrap()
                .remove(0);
            let first_expiry = pki::not_after(&first).unwrap();
            assert_eq!(enrolled.edge.server_cert_not_after, Some(first_expiry));
            let stored = store.get_edge(&Key::Id(edge.id)).await.unwrap();
            assert_eq!(stored.server_cert_not_after, Some(first_expiry));

            let renewed = store
                .renew_edge_server_cert(edge.id, &server_csr)
                .await
                .unwrap();
            let renewed = pki::certs_from_pem(&renewed).unwrap().remove(0);
            assert_eq!(pki::dns_names(&renewed), names);
            assert!(pki::same_key(&first, &renewed));
            let renewed_expiry = pki::not_after(&renewed).unwrap();
            assert!(renewed_expiry >= first_expiry);
            let stored = store.get_edge(&Key::Id(edge.id)).await.unwrap();
            assert_eq!(stored.server_cert_not_after, Some(renewed_expiry));

            assert!(matches!(
                store.renew_edge_server_cert(edge.id, b"junk").await,
                Err(StoreError::Invalid(_))
            ));
            assert!(matches!(
                store
                    .renew_edge_server_cert(Uuid::new_v4(), &server_csr)
                    .await,
                Err(StoreError::NotFound(_))
            ));

            store.delete_edge(&Key::Id(edge.id)).await.unwrap();
            assert!(matches!(
                store.renew_edge_server_cert(edge.id, &server_csr).await,
                Err(StoreError::NotFound(_))
            ));
        }
    }

    #[tokio::test]
    async fn enroll_agent() {
        for test in testing::all().await {
            let store = &test.store;
            let (tunnel, enrollment) = store.create_tunnel(DEFAULT_OWNER, "t").await.unwrap();
            let (_, csr) = pki::new_agent_key().unwrap();
            assert!(matches!(
                store.enroll_agent(&enrollment.token, &csr).await,
                Err(StoreError::Unavailable(_))
            ));
            store.init_cas().await.unwrap();
            assert!(matches!(
                store.enroll_agent(&enrollment.token, b"junk").await,
                Err(StoreError::Invalid(_))
            ));
            let (id, cert) = store.enroll_agent(&enrollment.token, &csr).await.unwrap();
            assert_eq!(id, tunnel.id);
            assert_eq!(pki::tunnel_id(&cert), Some(tunnel.id));
            assert!(matches!(
                store.enroll_agent(&enrollment.token, &csr).await,
                Err(StoreError::NotFound(_))
            ));
        }
    }

    #[tokio::test]
    async fn renew_agent() {
        use mycel_api::types::OwnerStateKind;

        for test in testing::all().await {
            let store = &test.store;
            let (tunnel, enrollment) = store.create_tunnel(DEFAULT_OWNER, "t").await.unwrap();
            let (key, csr) = pki::new_agent_key().unwrap();
            store.init_cas().await.unwrap();
            store.enroll_agent(&enrollment.token, &csr).await.unwrap();
            let key = pki::key_from_pem(&key).unwrap();
            let renewal = pki::csr_for_key(&key, "hypha").unwrap();
            // The agent's certificate has 10 days left.
            let cas = store.cas().await.unwrap().unwrap();
            let cert = cas
                .tunnel
                .issue_tunnel_client_for_days(&renewal, tunnel.id, 10)
                .unwrap();

            // A frozen owner's agent renews: the certificate is not new.
            store
                .set_owner_state(DEFAULT_OWNER, OwnerStateKind::Frozen, Some("review"))
                .await
                .unwrap();
            let (id, renewed) = store.renew_agent(&cert, &renewal).await.unwrap();
            assert_eq!(id, tunnel.id);
            assert_eq!(pki::tunnel_id(&renewed), Some(tunnel.id));
            assert!(pki::same_key(&cert, &renewed));
            assert_ne!(renewed, cert);
            assert!(
                pki::not_after(&renewed).unwrap() > pki::not_after(&cert).unwrap() + 70 * 86_400
            );
            store
                .set_owner_state(DEFAULT_OWNER, OwnerStateKind::Active, None)
                .await
                .unwrap();

            // Another key, a broken CSR.
            let (_, other) = pki::new_agent_key().unwrap();
            assert!(matches!(
                store.renew_agent(&cert, &other).await,
                Err(StoreError::Invalid(_))
            ));
            assert!(matches!(
                store.renew_agent(&cert, b"junk").await,
                Err(StoreError::Invalid(_))
            ));

            // A certificate of another CA, an expired one.
            let foreign = Ca::generate("another CA")
                .unwrap()
                .issue_tunnel_client(&renewal, tunnel.id)
                .unwrap();
            assert!(matches!(
                store.renew_agent(&foreign, &renewal).await,
                Err(StoreError::Invalid(_))
            ));
            let expired = cas
                .tunnel
                .issue_tunnel_client_for_days(&renewal, tunnel.id, -1)
                .unwrap();
            match store.renew_agent(&expired, &renewal).await {
                Err(StoreError::Invalid(reason)) => {
                    assert!(reason.contains("not valid after"), "{reason}");
                }
                other => panic!("{other:?}"),
            }

            // Deleting the tunnel revokes its agents.
            store
                .delete_tunnel(DEFAULT_OWNER, &Key::Id(tunnel.id))
                .await
                .unwrap();
            assert!(matches!(
                store.renew_agent(&cert, &renewal).await,
                Err(StoreError::NotFound(_))
            ));
        }
    }
}
