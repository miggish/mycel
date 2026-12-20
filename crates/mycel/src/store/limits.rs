//! Owners' own limits (`owner_limits`): Pages storage and the most sites
//! and tunnels, each replacing the node's default for that owner. The
//! defaults come from the caller (`[pages] max_stored_per_owner` and
//! `[owners]` in mycel.toml); without them sites and tunnels are
//! unlimited. The checks run in the write's transaction, so two concurrent
//! writers cannot both pass the same count. An owner over a lowered limit
//! keeps what it has; only more is refused.

use mycel_api::types::{
    EffectiveLimits, OwnerLimits, OwnerLimitsChanged, OwnerLimitsView, OwnerUsed,
    events::kinds::OWNER_LIMITS_CHANGED,
};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, EntityTrait, PaginatorTrait, QueryFilter, Set,
};

use super::{
    PagesLimits, Store, StoreError, check_owner,
    entity::{owner_limit, site, tunnel},
    now,
};
use crate::config::OwnersConfig;

impl Store {
    /// Replaces `owner`'s own limits (`None` keeps the default; all `None`
    /// drops its row) and emits `owner.limits_changed` when they changed.
    /// Returns them as set.
    pub async fn set_owner_limits(
        &self,
        owner: &str,
        limits: &OwnerLimits,
    ) -> Result<OwnerLimits, StoreError> {
        check_owner(owner)?;
        let stored = |name: &str, value: Option<u64>| {
            value
                .map(|v| {
                    i64::try_from(v).map_err(|_| {
                        StoreError::Invalid(format!(
                            "{name} {v} is too large (at most {})",
                            i64::MAX
                        ))
                    })
                })
                .transpose()
        };
        let pages_storage = stored("pages_storage", limits.pages_storage)?;
        let max_sites = stored("max_sites", limits.max_sites)?;
        let max_tunnels = stored("max_tunnels", limits.max_tunnels)?;
        let mut write = self.begin_write().await?;
        let before = overrides(&*write, owner).await?;
        if before == *limits {
            return Ok(before);
        }
        owner_limit::Entity::delete_by_id(owner.to_owned())
            .exec(&*write)
            .await?;
        if *limits != OwnerLimits::default() {
            owner_limit::ActiveModel {
                owner: Set(owner.to_owned()),
                pages_storage: Set(pages_storage),
                max_sites: Set(max_sites),
                max_tunnels: Set(max_tunnels),
                updated_at: Set(now()),
            }
            .insert(&*write)
            .await?;
        }
        let data = OwnerLimitsChanged { overrides: *limits };
        write
            .event(
                Some(owner),
                OWNER_LIMITS_CHANGED,
                None,
                serde_json::to_value(data).expect("plain data"),
            )
            .await?;
        write.commit().await?;
        Ok(*limits)
    }

    /// `owner`'s own limits, those that apply with the node's defaults
    /// (`owners`, and `pages` for the storage), and what it has.
    pub async fn owner_limits_view(
        &self,
        owner: &str,
        owners: &OwnersConfig,
        pages: &PagesLimits,
    ) -> Result<OwnerLimitsView, StoreError> {
        let db = self.db();
        let overrides = overrides(db, owner).await?;
        Ok(OwnerLimitsView {
            owner: owner.to_owned(),
            overrides,
            effective: effective(&overrides, owners, pages),
            used: OwnerUsed {
                sites: count(db, owner, Counted::Sites).await?,
                tunnels: count(db, owner, Counted::Tunnels).await?,
                pages_stored: super::pages::stored(db, owner).await?,
            },
        })
    }
}

/// `owner`'s own limits as stored; all `None` without a row.
pub(super) async fn overrides(
    db: &impl ConnectionTrait,
    owner: &str,
) -> Result<OwnerLimits, StoreError> {
    let value = |v: Option<i64>| v.map(|v| u64::try_from(v).unwrap_or(0));
    Ok(owner_limit::Entity::find_by_id(owner.to_owned())
        .one(db)
        .await?
        .map(|row| OwnerLimits {
            pages_storage: value(row.pages_storage),
            max_sites: value(row.max_sites),
            max_tunnels: value(row.max_tunnels),
        })
        .unwrap_or_default())
}

/// The limits that apply: the owner's own, else the defaults.
fn effective(
    overrides: &OwnerLimits,
    owners: &OwnersConfig,
    pages: &PagesLimits,
) -> EffectiveLimits {
    EffectiveLimits {
        pages_storage: overrides
            .pages_storage
            .unwrap_or(pages.max_stored_per_owner),
        max_sites: overrides.max_sites.or(owners.max_sites),
        max_tunnels: overrides.max_tunnels.or(owners.max_tunnels),
    }
}

/// `pages` with `owner`'s own Pages storage, if it has one.
pub(super) async fn owner_pages(
    db: &impl ConnectionTrait,
    owner: &str,
    pages: &PagesLimits,
) -> Result<PagesLimits, StoreError> {
    Ok(PagesLimits {
        max_stored_per_owner: overrides(db, owner)
            .await?
            .pages_storage
            .unwrap_or(pages.max_stored_per_owner),
        ..*pages
    })
}

/// What a count limit counts.
#[derive(Debug, Clone, Copy)]
pub(super) enum Counted {
    Sites,
    Tunnels,
}

impl Counted {
    fn plural(self) -> &'static str {
        match self {
            Self::Sites => "sites",
            Self::Tunnels => "tunnels",
        }
    }

    fn limit_name(self) -> &'static str {
        match self {
            Self::Sites => "max_sites",
            Self::Tunnels => "max_tunnels",
        }
    }
}

/// How many sites or tunnels `owner` has.
async fn count(db: &impl ConnectionTrait, owner: &str, what: Counted) -> Result<u64, StoreError> {
    Ok(match what {
        Counted::Sites => {
            site::Entity::find()
                .filter(site::Column::Owner.eq(owner))
                .count(db)
                .await?
        }
        Counted::Tunnels => {
            tunnel::Entity::find()
                .filter(tunnel::Column::Owner.eq(owner))
                .count(db)
                .await?
        }
    })
}

/// Refuses (limit reached) `adding` more sites or tunnels for `owner` when
/// they would put it over its limit (its own, else `defaults`'). A move
/// (`moving`) says so in the message.
pub(super) async fn check_room(
    db: &impl ConnectionTrait,
    owner: &str,
    what: Counted,
    adding: u64,
    defaults: &OwnersConfig,
    moving: bool,
) -> Result<(), StoreError> {
    if adding == 0 {
        return Ok(());
    }
    let own = overrides(db, owner).await?;
    let max = match what {
        Counted::Sites => own.max_sites.or(defaults.max_sites),
        Counted::Tunnels => own.max_tunnels.or(defaults.max_tunnels),
    };
    let Some(max) = max else {
        return Ok(());
    };
    let has = count(db, owner, what).await?;
    if has.saturating_add(adding) <= max {
        return Ok(());
    }
    let (things, limit) = (what.plural(), what.limit_name());
    Err(StoreError::LimitReached(if moving {
        format!(
            "owner {owner} would have {} {things} after the move, over its limit {limit} = {max}",
            has.saturating_add(adding)
        )
    } else {
        format!("owner {owner} has {has} {things}, its limit {limit} = {max}: no new {things}")
    }))
}

#[cfg(test)]
mod tests {
    use mycel_api::types::{
        EffectiveLimits, OwnerLimits, OwnerLimitsChanged, OwnerUsed, events::kinds,
    };
    use sea_orm::{ColumnTrait, EntityTrait, QueryFilter, QueryOrder};

    use crate::{
        config::OwnersConfig,
        store::{
            Key, PagesLimits, Store, StoreError,
            entity::{event, owner_limit},
            testing::{self, site_spec},
        },
    };

    async fn limit_events(store: &Store, owner: &str) -> Vec<OwnerLimitsChanged> {
        event::Entity::find()
            .filter(event::Column::Owner.eq(owner))
            .filter(event::Column::Kind.eq(kinds::OWNER_LIMITS_CHANGED))
            .order_by_asc(event::Column::Id)
            .all(store.db())
            .await
            .unwrap()
            .into_iter()
            .map(|e| serde_json::from_str(&e.data).unwrap())
            .collect()
    }

    /// Defaults apply without overrides; an override replaces one; all
    /// `None` drops the row. Events only for changes.
    #[tokio::test]
    async fn defaults_overrides_and_used() {
        for test in testing::all().await {
            let store = &test.store;
            let owner = "acme";
            let pages = PagesLimits {
                max_stored_per_owner: 1000,
                ..PagesLimits::default()
            };
            let none = OwnersConfig::default();
            let view = store.owner_limits_view(owner, &none, &pages).await.unwrap();
            assert_eq!(view.owner, owner);
            assert_eq!(view.overrides, OwnerLimits::default());
            assert_eq!(
                view.effective,
                EffectiveLimits {
                    pages_storage: 1000,
                    max_sites: None,
                    max_tunnels: None,
                }
            );
            assert_eq!(view.used, OwnerUsed::default());

            let defaults = OwnersConfig {
                max_sites: Some(10),
                max_tunnels: Some(2),
            };
            let own = OwnerLimits {
                pages_storage: Some(50),
                max_sites: Some(3),
                max_tunnels: None,
            };
            assert_eq!(store.set_owner_limits(owner, &own).await.unwrap(), own);
            // The same again: no event.
            store.set_owner_limits(owner, &own).await.unwrap();
            store
                .create_site(
                    owner,
                    site_spec("web", &["web.example.com"], "http://10.0.0.1:80"),
                )
                .await
                .unwrap();
            store.create_tunnel(owner, "app").await.unwrap();
            let view = store
                .owner_limits_view(owner, &defaults, &pages)
                .await
                .unwrap();
            assert_eq!(view.overrides, own);
            assert_eq!(
                view.effective,
                EffectiveLimits {
                    pages_storage: 50,
                    max_sites: Some(3),
                    max_tunnels: Some(2),
                }
            );
            assert_eq!(
                view.used,
                OwnerUsed {
                    sites: 1,
                    tunnels: 1,
                    pages_stored: 0,
                }
            );

            store
                .set_owner_limits(owner, &OwnerLimits::default())
                .await
                .unwrap();
            assert!(
                owner_limit::Entity::find_by_id(owner.to_owned())
                    .one(store.db())
                    .await
                    .unwrap()
                    .is_none()
            );
            assert_eq!(
                limit_events(store, owner).await,
                [
                    OwnerLimitsChanged { overrides: own },
                    OwnerLimitsChanged {
                        overrides: OwnerLimits::default()
                    },
                ]
            );

            let huge = OwnerLimits {
                max_sites: Some(u64::MAX),
                ..OwnerLimits::default()
            };
            let err = store.set_owner_limits(owner, &huge).await.unwrap_err();
            assert!(matches!(err, StoreError::Invalid(_)), "{err}");
            assert!(store.set_owner_limits("a b", &own).await.is_err());
        }
    }

    /// At exactly the limit the next one is refused; a default applies
    /// without an override, an override replaces it; edits and deletes
    /// stay allowed over a lowered limit.
    #[tokio::test]
    async fn count_limits() {
        for test in testing::all().await {
            let store = &test.store;
            let owner = "acme";
            let defaults = OwnersConfig {
                max_sites: Some(2),
                max_tunnels: Some(1),
            };
            let spec = |name: &str| {
                let host = format!("{name}.example.com");
                site_spec(name, &[host.as_str()], "http://10.0.0.1:80")
            };
            for name in ["a", "b"] {
                store
                    .create_site_within(owner, spec(name), &defaults)
                    .await
                    .unwrap();
            }
            let version = store.version().await.unwrap();
            let err = store
                .create_site_within(owner, spec("c"), &defaults)
                .await
                .unwrap_err();
            assert!(
                matches!(&err, StoreError::LimitReached(m)
                    if m == "owner acme has 2 sites, its limit max_sites = 2: no new sites"),
                "{err}"
            );
            assert_eq!(store.version().await.unwrap(), version);
            // Without node defaults: unlimited.
            store.create_site(owner, spec("c")).await.unwrap();

            store
                .create_tunnel_within(owner, "one", &defaults)
                .await
                .unwrap();
            let err = store
                .create_tunnel_within(owner, "two", &defaults)
                .await
                .unwrap_err();
            assert!(
                matches!(&err, StoreError::LimitReached(m) if m.contains("max_tunnels = 1")),
                "{err}"
            );
            // Another owner has its own count.
            store
                .create_tunnel_within("other", "one", &defaults)
                .await
                .unwrap();

            // An override replaces the default, either way; it applies
            // without node defaults too.
            let own = OwnerLimits {
                max_sites: Some(1),
                max_tunnels: Some(2),
                ..OwnerLimits::default()
            };
            store.set_owner_limits(owner, &own).await.unwrap();
            store
                .create_tunnel_within(owner, "two", &defaults)
                .await
                .unwrap();
            let err = store.create_site(owner, spec("d")).await.unwrap_err();
            assert!(matches!(err, StoreError::LimitReached(_)), "{err}");
            // Over the limit: edits and deletes still work.
            let patch = mycel_api::types::SitePatch {
                cache: Some(false),
                ..Default::default()
            };
            store
                .update_site(
                    owner,
                    &Key::parse("a"),
                    crate::store::SiteChange::Patch(patch),
                )
                .await
                .unwrap();
            store.delete_site(owner, &Key::parse("c")).await.unwrap();
            store.delete_site(owner, &Key::parse("b")).await.unwrap();
            let err = store
                .create_site_within(owner, spec("d"), &defaults)
                .await
                .unwrap_err();
            assert!(matches!(err, StoreError::LimitReached(_)), "{err}");
            store.delete_site(owner, &Key::parse("a")).await.unwrap();
            store
                .create_site_within(owner, spec("d"), &defaults)
                .await
                .unwrap();
        }
    }
}
