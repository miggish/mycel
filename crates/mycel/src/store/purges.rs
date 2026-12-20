//! Cache purges: recorded in the change log and in `cache_purges`, so that
//! every edge applies them, also one that was offline at the time.

use http::Uri;
pub use mycel_api::types::{Purge, PurgeSpec};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, QueryOrder, Set,
};

use super::{
    Key, Store, StoreError,
    entity::{cache_purge, site_hostname},
    kind, now, set_meta, sites,
};
use crate::sync::{PurgeWhat, SyncPurge};

/// Purges are kept this long. An edge further behind drops its whole cache.
const RETENTION_SECS: i64 = 7 * 86_400;
/// `meta` key: the highest purge version pruned so far.
const PRUNED_THROUGH: &str = "cache_purges_pruned_through";

/// The purges an edge has to apply after `since`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PurgeReplay {
    pub purges: Vec<SyncPurge>,
    /// Not all of them are known (another store, or pruned).
    pub purge_all: bool,
}

impl PurgeReplay {
    /// No purges listed; with `purge_all` the edge drops its whole cache.
    pub fn all(purge_all: bool) -> Self {
        Self {
            purges: Vec::new(),
            purge_all,
        }
    }
}

impl Store {
    pub async fn purge_cache(
        &self,
        owner: &str,
        key: &Key,
        spec: PurgeSpec,
    ) -> Result<Purge, StoreError> {
        let mut write = self.begin_write().await?;
        let site = sites::require(&*write, owner, key).await?;
        let hostnames: Vec<String> = site_hostname::Entity::find()
            .filter(site_hostname::Column::SiteId.eq(site.id))
            .all(&*write)
            .await?
            .into_iter()
            .map(|row| row.hostname)
            .collect();
        let what = match (spec.url, spec.prefix, spec.tag) {
            (None, None, None) => PurgeWhat::Site,
            (Some(url), None, None) => PurgeWhat::Url(host_path(&url, &hostnames)?),
            (None, Some(prefix), None) => PurgeWhat::Prefix(host_path(&prefix, &hostnames)?),
            (None, None, Some(tag)) => {
                let tag = tag.trim().to_owned();
                if tag.is_empty() || tag.len() > 256 || tag.contains([',', '\0']) {
                    return Err(StoreError::Invalid(format!("bad cache tag {tag:?}")));
                }
                PurgeWhat::Tag(tag)
            }
            _ => {
                return Err(StoreError::Invalid(
                    "give one of url, prefix and tag, or none for the whole site".into(),
                ));
            }
        };
        prune(&*write).await?;
        write.record(owner, kind::PURGE, site.id, "create").await?;
        let version = write.version.expect("just recorded");
        let (kind, value) = columns(&what);
        let created_at = now();
        cache_purge::ActiveModel {
            version: Set(version),
            owner: Set(owner.to_owned()),
            site_id: Set(site.id),
            kind: Set(kind.to_owned()),
            value: Set(value.to_owned()),
            created_at: Set(created_at),
        }
        .insert(&*write)
        .await?;
        write.commit().await?;
        Ok(Purge {
            version,
            site_id: site.id,
            what,
            created_at,
        })
    }

    /// The purges after `since` for an edge that has state from store
    /// `store_id` (`None` or `since <= 0`: nothing known, drop everything).
    pub async fn purges_since(
        &self,
        store_id: Option<&str>,
        since: i64,
    ) -> Result<PurgeReplay, StoreError> {
        let db = self.db();
        let pruned_through: i64 = self
            .meta(PRUNED_THROUGH)
            .await?
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        if store_id != Some(self.store_id()) || since <= 0 || since < pruned_through {
            return Ok(PurgeReplay::all(true));
        }
        let purges = cache_purge::Entity::find()
            .filter(cache_purge::Column::Version.gt(since))
            .order_by_asc(cache_purge::Column::Version)
            .all(db)
            .await?
            .into_iter()
            .filter_map(|row| {
                Some(SyncPurge {
                    version: row.version,
                    site: row.site_id,
                    what: what(&row.kind, row.value)?,
                })
            })
            .collect();
        Ok(PurgeReplay {
            purges,
            purge_all: false,
        })
    }
}

/// Deletes purges past the retention and remembers how far.
async fn prune(db: &impl ConnectionTrait) -> Result<(), StoreError> {
    let cutoff = now() - RETENTION_SECS;
    let Some(newest_old) = cache_purge::Entity::find()
        .filter(cache_purge::Column::CreatedAt.lt(cutoff))
        .order_by_desc(cache_purge::Column::Version)
        .one(db)
        .await?
    else {
        return Ok(());
    };
    cache_purge::Entity::delete_many()
        .filter(cache_purge::Column::Version.lte(newest_old.version))
        .exec(db)
        .await?;
    set_meta(db, PRUNED_THROUGH, newest_old.version.to_string()).await
}

fn columns(what: &PurgeWhat) -> (&'static str, &str) {
    match what {
        PurgeWhat::Site => ("site", ""),
        PurgeWhat::Url(v) => ("url", v),
        PurgeWhat::Prefix(v) => ("prefix", v),
        PurgeWhat::Tag(v) => ("tag", v),
    }
}

fn what(kind: &str, value: String) -> Option<PurgeWhat> {
    Some(match kind {
        "site" => PurgeWhat::Site,
        "url" => PurgeWhat::Url(value),
        "prefix" => PurgeWhat::Prefix(value),
        "tag" => PurgeWhat::Tag(value),
        _ => return None,
    })
}

/// `https://Host/path?q` -> `host/path?q`, if the host is one of the site's
/// (exactly, or under a `*.` wildcard).
fn host_path(url: &str, hostnames: &[String]) -> Result<String, StoreError> {
    let bad = |why: &str| StoreError::Invalid(format!("{url}: {why}"));
    if url.contains('*') {
        return Err(bad("wildcards (*) are not supported in a purge; give the \
                        exact URL, or a prefix (everything whose URL starts \
                        with it) without *"));
    }
    let uri: Uri = url.parse().map_err(|_| bad("not a URL"))?;
    if !matches!(uri.scheme_str(), Some("http" | "https")) {
        return Err(bad("needs http:// or https://"));
    }
    let host = uri
        .host()
        .ok_or_else(|| bad("no host"))?
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let covered = hostnames.iter().any(|h| {
        *h == host
            || h.strip_prefix("*.")
                .is_some_and(|parent| host.split_once('.').is_some_and(|(_, rest)| rest == parent))
    });
    if !covered {
        return Err(bad("host is not one of the site's hostnames"));
    }
    let path = uri.path_and_query().map_or("/", |p| p.as_str());
    Ok(format!("{host}{path}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::testing;

    #[test]
    fn urls_must_belong_to_the_site() {
        let hosts = vec!["example.com".to_owned(), "*.blog.example".to_owned()];
        assert_eq!(
            host_path("https://Example.com/pricing?x=1", &hosts).unwrap(),
            "example.com/pricing?x=1"
        );
        assert_eq!(
            host_path("http://example.com", &hosts).unwrap(),
            "example.com/"
        );
        assert_eq!(
            host_path("https://a.blog.example/p/", &hosts).unwrap(),
            "a.blog.example/p/"
        );
        assert!(host_path("https://other.example/", &hosts).is_err());
        assert!(host_path("https://a.b.blog.example/", &hosts).is_err());
        assert!(host_path("ftp://example.com/", &hosts).is_err());
        assert!(host_path("/pricing", &hosts).is_err());
        let err = host_path("https://example.com/blog/*", &hosts).unwrap_err();
        assert!(err.to_string().contains("wildcards"), "{err}");
    }

    #[tokio::test]
    async fn recorded_and_replayed() {
        for t in testing::all().await {
            recorded_and_replayed_on(&t.store).await;
        }
    }

    async fn recorded_and_replayed_on(store: &Store) {
        store
            .create_site(
                "o",
                testing::site_spec("s", &["s.example"], "http://127.0.0.1:9"),
            )
            .await
            .unwrap();
        let before = store.version().await.unwrap();
        let key = Key::Name("s".into());
        let url = store
            .purge_cache(
                "o",
                &key,
                PurgeSpec {
                    url: Some("https://s.example/a".into()),
                    ..PurgeSpec::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(url.what, PurgeWhat::Url("s.example/a".into()));
        let tag = store
            .purge_cache(
                "o",
                &key,
                PurgeSpec {
                    tag: Some("posts".into()),
                    ..PurgeSpec::default()
                },
            )
            .await
            .unwrap();
        let all = store
            .purge_cache("o", &key, PurgeSpec::default())
            .await
            .unwrap();
        assert!(url.version < tag.version && tag.version < all.version);
        assert!(
            store
                .purge_cache(
                    "o",
                    &key,
                    PurgeSpec {
                        url: Some("https://s.example/".into()),
                        tag: Some("x".into()),
                        ..PurgeSpec::default()
                    }
                )
                .await
                .is_err()
        );

        let id = store.store_id().to_owned();
        let replay = store.purges_since(Some(&id), before).await.unwrap();
        assert!(!replay.purge_all);
        let kinds: Vec<PurgeWhat> = replay.purges.into_iter().map(|p| p.what).collect();
        assert_eq!(
            kinds,
            vec![
                PurgeWhat::Url("s.example/a".into()),
                PurgeWhat::Tag("posts".into()),
                PurgeWhat::Site
            ]
        );
        let replay = store.purges_since(Some(&id), tag.version).await.unwrap();
        assert_eq!(replay.purges.len(), 1);
        assert!(
            store
                .purges_since(Some("other"), before)
                .await
                .unwrap()
                .purge_all
        );
        assert!(store.purges_since(Some(&id), 0).await.unwrap().purge_all);

        // The delta for edges carries them too.
        let update = store.sync_since(Some(&id), before).await.unwrap().unwrap();
        assert_eq!(update.purges.len(), 3);
        assert!(!update.purge_all);
    }
}
