//! API tokens: `mycel_<id>_<secret>`, shown once. The store keeps the ID and
//! the SHA-256 of the secret (a random 256-bit secret needs no slow hash).

pub use mycel_api::types::{ApiToken, Scope, TOKEN_PREFIX};
use sea_orm::{ActiveModelTrait, ColumnTrait, EntityTrait, QueryFilter, QueryOrder, Set};

use super::{Store, StoreError, check_owner, entity::api_token, now};
use crate::state::{hex, sha256_hex};

/// `last_used_at` is written at most this often per token.
const TOUCH_EVERY_SECS: i64 = 60;

/// A stored token as the API shows it.
fn from_model(model: api_token::Model) -> Result<ApiToken, StoreError> {
    let scopes = model
        .scopes
        .split_whitespace()
        .map(str::parse)
        .collect::<Result<_, _>>()
        .map_err(|err| StoreError::Invalid(format!("token {}: {err}", model.id)))?;
    Ok(ApiToken {
        id: model.id,
        name: model.name,
        owner: model.owner,
        scopes,
        created_by: model.created_by,
        created_at: model.created_at,
        expires_at: model.expires_at,
        last_used_at: model.last_used_at,
        revoked_at: model.revoked_at,
    })
}

/// A token to create.
#[derive(Debug, Clone)]
pub struct NewToken {
    pub name: String,
    pub owner: Option<String>,
    pub scopes: Vec<Scope>,
    pub expires_at: Option<i64>,
    /// Who asked: a token ID, or `local` for the socket.
    pub created_by: String,
}

impl Store {
    /// Creates a token; returns it with the full token string (only now).
    pub async fn create_token(&self, new: NewToken) -> Result<(ApiToken, String), StoreError> {
        if new.name.trim().is_empty() || new.name.len() > 100 {
            return Err(StoreError::Invalid(
                "a token needs a name of 1-100 characters".into(),
            ));
        }
        if let Some(owner) = &new.owner {
            check_owner(owner)?;
        }
        if new.scopes.is_empty() {
            return Err(StoreError::Invalid("a token needs a scope".into()));
        }
        if new.expires_at.is_some_and(|at| at <= now()) {
            return Err(StoreError::Invalid("expiry is in the past".into()));
        }
        let mut scopes = new.scopes;
        scopes.sort_by_key(|s| Scope::ALL.iter().position(|a| a == s));
        scopes.dedup();

        let id = hex(&rand::random::<[u8; 8]>());
        let secret = hex(&rand::random::<[u8; 32]>());
        let write = self.begin_write().await?;
        let model = api_token::ActiveModel {
            id: Set(id.clone()),
            secret_sha256: Set(sha256_hex(&secret)),
            name: Set(new.name),
            owner: Set(new.owner),
            scopes: Set(scopes
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join(" ")),
            constraints: Set(None),
            created_by: Set(new.created_by),
            created_at: Set(now()),
            expires_at: Set(new.expires_at),
            last_used_at: Set(None),
            revoked_at: Set(None),
        }
        .insert(&*write)
        .await?;
        write.commit().await?;
        Ok((from_model(model)?, format!("{TOKEN_PREFIX}{id}_{secret}")))
    }

    /// Tokens bound to `owner`, or all tokens for `None`; newest first.
    pub async fn list_tokens(&self, owner: Option<&str>) -> Result<Vec<ApiToken>, StoreError> {
        let mut query = api_token::Entity::find().order_by_desc(api_token::Column::CreatedAt);
        if let Some(owner) = owner {
            query = query.filter(api_token::Column::Owner.eq(owner));
        }
        query
            .all(self.db())
            .await?
            .into_iter()
            .map(from_model)
            .collect()
    }

    /// Revokes token `id`; with `owner`, only a token bound to it.
    pub async fn revoke_token(
        &self,
        id: &str,
        owner: Option<&str>,
    ) -> Result<ApiToken, StoreError> {
        let write = self.begin_write().await?;
        let mut query = api_token::Entity::find_by_id(id.to_owned());
        if let Some(owner) = owner {
            query = query.filter(api_token::Column::Owner.eq(owner));
        }
        let model = query
            .one(&*write)
            .await?
            .ok_or_else(|| StoreError::NotFound(format!("no token {id}")))?;
        let model = if model.revoked_at.is_some() {
            model
        } else {
            let mut active: api_token::ActiveModel = model.into();
            active.revoked_at = Set(Some(now()));
            active.update(&*write).await?
        };
        write.commit().await?;
        from_model(model)
    }

    /// The valid token behind an `Authorization: Bearer` value: known,
    /// matching secret, not revoked or expired.
    pub async fn authenticate(&self, presented: &str) -> Result<Option<ApiToken>, StoreError> {
        let Some((id, secret)) = presented
            .strip_prefix(TOKEN_PREFIX)
            .and_then(|rest| rest.split_once('_'))
        else {
            return Ok(None);
        };
        if id.len() != 16 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Ok(None);
        }
        let Some(model) = api_token::Entity::find_by_id(id.to_owned())
            .one(self.db())
            .await?
        else {
            return Ok(None);
        };
        let now = now();
        let valid = constant_time_eq(
            model.secret_sha256.as_bytes(),
            sha256_hex(secret).as_bytes(),
        ) && model.revoked_at.is_none()
            && model.expires_at.is_none_or(|at| now < at);
        if !valid {
            return Ok(None);
        }
        if model
            .last_used_at
            .is_none_or(|at| now - at >= TOUCH_EVERY_SECS)
        {
            // Bookkeeping only: not under the write lock, no change record.
            api_token::Entity::update_many()
                .col_expr(api_token::Column::LastUsedAt, now.into())
                .filter(api_token::Column::Id.eq(id))
                .exec(self.db())
                .await?;
        }
        from_model(model).map(Some)
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::testing;

    #[test]
    fn scopes() {
        assert!(Scope::Admin.grants(Scope::TokensManage));
        assert!(Scope::SitesWrite.grants(Scope::SitesRead));
        assert!(!Scope::SitesRead.grants(Scope::SitesWrite));
        assert!(!Scope::SitesWrite.grants(Scope::TunnelsRead));
        for scope in Scope::ALL {
            assert_eq!(scope.as_str().parse::<Scope>().unwrap(), scope);
        }
        assert!("sites:*".parse::<Scope>().is_err());
    }

    #[tokio::test]
    async fn tokens() {
        for test in testing::all().await {
            let store = &test.store;
            let (token, secret) = store
                .create_token(NewToken {
                    name: "ci".into(),
                    owner: Some("acme".into()),
                    scopes: vec![Scope::SitesWrite, Scope::SitesRead, Scope::SitesWrite],
                    expires_at: None,
                    created_by: "local".into(),
                })
                .await
                .unwrap();
            assert_eq!(token.scopes, [Scope::SitesRead, Scope::SitesWrite]);
            assert!(secret.starts_with(&format!("mycel_{}_", token.id)));

            let found = store.authenticate(&secret).await.unwrap().unwrap();
            assert_eq!(found.id, token.id);
            assert!(found.last_used_at.is_none(), "as it was before this use");
            assert!(
                store
                    .authenticate(&secret)
                    .await
                    .unwrap()
                    .unwrap()
                    .last_used_at
                    .is_some()
            );
            for bad in [
                "",
                "mycel_",
                &secret[..secret.len() - 1],
                &format!("{secret}0"),
                "mycel_enroll_00",
            ] {
                assert!(store.authenticate(bad).await.unwrap().is_none(), "{bad}");
            }

            assert_eq!(store.list_tokens(Some("acme")).await.unwrap().len(), 1);
            assert!(store.list_tokens(Some("other")).await.unwrap().is_empty());
            assert!(matches!(
                store.revoke_token(&token.id, Some("other")).await,
                Err(StoreError::NotFound(_))
            ));
            let revoked = store.revoke_token(&token.id, Some("acme")).await.unwrap();
            assert!(revoked.revoked_at.is_some());
            assert!(store.authenticate(&secret).await.unwrap().is_none());

            for bad in [
                NewToken {
                    name: "".into(),
                    owner: None,
                    scopes: vec![Scope::Admin],
                    expires_at: None,
                    created_by: "local".into(),
                },
                NewToken {
                    name: "x".into(),
                    owner: None,
                    scopes: vec![],
                    expires_at: None,
                    created_by: "local".into(),
                },
                NewToken {
                    name: "x".into(),
                    owner: None,
                    scopes: vec![Scope::Admin],
                    expires_at: Some(1),
                    created_by: "local".into(),
                },
            ] {
                assert!(store.create_token(bad).await.is_err());
            }
        }
    }
}
