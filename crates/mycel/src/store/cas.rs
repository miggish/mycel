//! The certificate authorities: `edge` signs edge server certificates
//! (agents pin it), `tunnel` signs agent client certificates.

use mycel_tunnel::pki::Ca;
use sea_orm::{ActiveModelTrait, ConnectionTrait, EntityTrait, Set};

use super::{Store, StoreError, entity::ca, kind, now};

const EDGE: &str = "edge";
const TUNNEL: &str = "tunnel";

/// Both CAs.
#[derive(Debug)]
pub struct Cas {
    pub edge: Ca,
    pub tunnel: Ca,
}

impl Store {
    /// The CAs, or `None` before `mycel ca init`.
    pub async fn cas(&self) -> Result<Option<Cas>, StoreError> {
        let edge = load(self.db(), EDGE).await?;
        let tunnel = load(self.db(), TUNNEL).await?;
        Ok(match (edge, tunnel) {
            (Some(edge), Some(tunnel)) => Some(Cas { edge, tunnel }),
            _ => None,
        })
    }

    /// Creates both CAs; a conflict if they exist.
    pub async fn init_cas(&self) -> Result<Cas, StoreError> {
        let mut write = self.begin_write().await?;
        if ca::Entity::find().one(&*write).await?.is_some() {
            return Err(StoreError::Conflict("the CAs exist already".into()));
        }
        let cas = Cas {
            edge: Ca::generate("mycel edge CA")?,
            tunnel: Ca::generate("mycel tunnel CA")?,
        };
        insert(&*write, EDGE, &cas.edge).await?;
        insert(&*write, TUNNEL, &cas.tunnel).await?;
        // Edges get the CA certificates with the next sync.
        write
            .record("", kind::CA, uuid::Uuid::nil(), "create")
            .await?;
        write.commit().await?;
        Ok(cas)
    }
}

async fn insert(db: &impl ConnectionTrait, name: &str, authority: &Ca) -> Result<(), StoreError> {
    ca::ActiveModel {
        name: Set(name.to_owned()),
        cert_pem: Set(authority.cert_pem().to_owned()),
        key_pem: Set(authority.key_pem()),
        created_at: Set(now()),
    }
    .insert(db)
    .await?;
    Ok(())
}

async fn load(db: &impl ConnectionTrait, name: &str) -> Result<Option<Ca>, StoreError> {
    match ca::Entity::find_by_id(name.to_owned()).one(db).await? {
        Some(row) => Ok(Some(Ca::from_pem(&row.cert_pem, &row.key_pem)?)),
        None => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use crate::store::{StoreError, testing};

    #[tokio::test]
    async fn init_once() {
        for test in testing::all().await {
            let store = &test.store;
            assert!(store.cas().await.unwrap().is_none());
            let cas = store.init_cas().await.unwrap();
            assert!(matches!(
                store.init_cas().await,
                Err(StoreError::Conflict(_))
            ));
            let loaded = store.cas().await.unwrap().unwrap();
            assert_eq!(loaded.edge.cert_pem(), cas.edge.cert_pem());
            assert_eq!(loaded.tunnel.key_pem(), cas.tunnel.key_pem());
        }
    }
}
