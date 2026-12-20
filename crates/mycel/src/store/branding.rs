//! The operator's branding: the name and help link the edges' own pages
//! (errors, "paused") show. The API node writes its `operator` and
//! `help_url` from mycel.toml at start; edges get them with the sync.
//! With several API nodes on one store, the last to start wins: give them
//! the same values.

use sea_orm::EntityTrait;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{Store, StoreError, entity::meta, kind, set_meta};

/// `operator` when mycel.toml sets none.
pub const DEFAULT_OPERATOR: &str = "Mycel";

/// `meta` key of the branding (JSON).
const BRANDING: &str = "branding";

/// The operator's name and help link.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Branding {
    /// `operator` in mycel.toml.
    pub operator: String,
    /// `help_url` in mycel.toml.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub help_url: Option<String>,
}

impl Default for Branding {
    fn default() -> Self {
        Self {
            operator: DEFAULT_OPERATOR.into(),
            help_url: None,
        }
    }
}

impl Store {
    /// Keeps `operator` and `help_url` as the branding edges show. A change
    /// is recorded only when the values differ from the stored ones, so a
    /// restart with the same config moves no version.
    pub async fn set_branding(
        &self,
        operator: &str,
        help_url: Option<&str>,
    ) -> Result<(), StoreError> {
        let branding = Branding {
            operator: operator.to_owned(),
            help_url: help_url.map(str::to_owned),
        };
        let mut write = self.begin_write().await?;
        let stored = meta::Entity::find_by_id(BRANDING.to_owned())
            .one(&*write)
            .await?
            .and_then(|row| serde_json::from_str::<Branding>(&row.value).ok());
        if stored.as_ref() != Some(&branding) {
            let value = serde_json::to_string(&branding).expect("two plain fields");
            set_meta(&*write, BRANDING, value).await?;
            write
                .record("", kind::BRANDING, Uuid::nil(), "update")
                .await?;
        }
        write.commit().await
    }

    /// The branding the API node wrote; none before it did (or when the
    /// stored value does not read).
    pub async fn branding(&self) -> Result<Option<Branding>, StoreError> {
        Ok(self
            .meta(BRANDING)
            .await?
            .and_then(|value| serde_json::from_str(&value).ok()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::testing;

    #[tokio::test]
    async fn branding_is_stored_and_versioned_once() {
        for test in testing::all().await {
            let store = &test.store;
            assert_eq!(store.branding().await.unwrap(), None);
            let before = store.version().await.unwrap();

            store
                .set_branding("Example CDN", Some("https://help.example.com"))
                .await
                .unwrap();
            let expected = Branding {
                operator: "Example CDN".into(),
                help_url: Some("https://help.example.com".into()),
            };
            assert_eq!(store.branding().await.unwrap(), Some(expected));
            let after = store.version().await.unwrap();
            assert!(after > before);

            // The same values again: no new version.
            store
                .set_branding("Example CDN", Some("https://help.example.com"))
                .await
                .unwrap();
            assert_eq!(store.version().await.unwrap(), after);

            // Dropping the link is a change.
            store.set_branding("Example CDN", None).await.unwrap();
            assert!(store.version().await.unwrap() > after);
            assert_eq!(store.branding().await.unwrap().unwrap().help_url, None);
        }
    }
}
