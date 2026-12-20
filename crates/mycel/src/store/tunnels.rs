//! Tunnels and their one-time enrollment tokens in the store.

use std::collections::HashMap;

pub use mycel_api::types::{Enrollment, Tunnel, TunnelPatch};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, EntityTrait, ExprTrait, QueryFilter,
    QueryOrder, Set,
};
use uuid::Uuid;

use super::{
    Key, PagesLimits, Store, StoreError, check_entity_name, check_owner,
    entity::{enrollment, site, tunnel},
    kind,
    limits::{Counted, check_room},
    moves::{Moving, hand_over},
    now,
};
use crate::{
    config::OwnersConfig,
    state::{TOKEN_LIFETIME_SECS, new_enrollment_token, sha256_hex},
};

impl Store {
    pub async fn list_tunnels(&self, owner: &str) -> Result<Vec<Tunnel>, StoreError> {
        let models = tunnel::Entity::find()
            .filter(tunnel::Column::Owner.eq(owner))
            .order_by_asc(tunnel::Column::Name)
            .all(self.db())
            .await?;
        assemble(self.db(), models).await
    }

    pub async fn get_tunnel(&self, owner: &str, key: &Key) -> Result<Tunnel, StoreError> {
        load(self.db(), owner, key).await
    }

    /// [`Store::create_tunnel_within`] without node defaults: only the
    /// owner's own tunnel limit applies.
    pub async fn create_tunnel(
        &self,
        owner: &str,
        name: &str,
    ) -> Result<(Tunnel, Enrollment), StoreError> {
        self.create_tunnel_within(owner, name, &OwnersConfig::default())
            .await
    }

    /// Adds a tunnel with its first enrollment token. Refused while the
    /// owner is frozen or paused, or has as many tunnels as its limit
    /// allows (its own, else `defaults`').
    pub async fn create_tunnel_within(
        &self,
        owner: &str,
        name: &str,
        defaults: &OwnersConfig,
    ) -> Result<(Tunnel, Enrollment), StoreError> {
        check_owner(owner)?;
        check_entity_name(name)?;
        let mut write = self.begin_write().await?;
        super::owners::check_active(&*write, owner, "no new tunnels").await?;
        check_room(&*write, owner, Counted::Tunnels, 1, defaults, false).await?;
        check_name_free(&*write, owner, name, None).await?;
        let id = Uuid::new_v4();
        let now = now();
        tunnel::ActiveModel {
            id: Set(id),
            owner: Set(owner.to_owned()),
            name: Set(name.to_owned()),
            enabled: Set(true),
            enrolled_at: Set(None),
            created_at: Set(now),
            updated_at: Set(now),
        }
        .insert(&*write)
        .await?;
        let enrollment = add_enrollment(&*write, id).await?;
        write.record(owner, kind::TUNNEL, id, "create").await?;
        let tunnel = load(&*write, owner, &Key::Id(id)).await?;
        write.commit().await?;
        Ok((tunnel, enrollment))
    }

    pub async fn update_tunnel(
        &self,
        owner: &str,
        key: &Key,
        patch: TunnelPatch,
    ) -> Result<Tunnel, StoreError> {
        let mut write = self.begin_write().await?;
        let existing = require(&*write, owner, key).await?;
        let id = existing.id;
        let mut model: tunnel::ActiveModel = existing.into();
        if let Some(name) = patch.name {
            check_entity_name(&name)?;
            check_name_free(&*write, owner, &name, Some(id)).await?;
            model.name = Set(name);
        }
        if let Some(enabled) = patch.enabled {
            model.enabled = Set(enabled);
        }
        model.updated_at = Set(now());
        let model = model.update(&*write).await?;
        write.record(owner, kind::TUNNEL, id, "update").await?;
        let tunnel = assemble(&*write, vec![model]).await?.remove(0);
        write.commit().await?;
        Ok(tunnel)
    }

    /// [`Store::move_tunnel_within`] without node defaults for sites and
    /// tunnels: only `to`'s own limits apply.
    pub async fn move_tunnel(
        &self,
        owner: &str,
        key: &Key,
        to: &str,
        limits: &PagesLimits,
    ) -> Result<Tunnel, StoreError> {
        self.move_tunnel_within(owner, key, to, limits, &OwnersConfig::default())
            .await
    }

    /// Hands the tunnel and every site that uses it from `owner` to `to`:
    /// same IDs (agents, certificates, Pages versions, stats and purges
    /// stay with them), names kept, as [`Store::move_owned`] moves them.
    /// Refused when `to` is frozen or paused or already has a tunnel or
    /// site of one of those names, when a site that stays falls back to the
    /// tunnel or a moving site falls back to another tunnel, or when `to`
    /// would go over its site or tunnel limit (its own, else `defaults`')
    /// or its Pages storage (its own, else `limits`') with them. Recorded
    /// as updates, so edges pick up the new owner.
    pub async fn move_tunnel_within(
        &self,
        owner: &str,
        key: &Key,
        to: &str,
        limits: &PagesLimits,
        defaults: &OwnersConfig,
    ) -> Result<Tunnel, StoreError> {
        check_owner(to)?;
        let mut write = self.begin_write().await?;
        let existing = require(&*write, owner, key).await?;
        if to == owner {
            return Err(StoreError::Invalid(format!(
                "tunnel {} already belongs to {to}",
                existing.name
            )));
        }
        let id = existing.id;
        let sites = site::Entity::find()
            .filter(site::Column::OriginTunnelId.eq(id))
            .order_by_asc(site::Column::Name)
            .all(&*write)
            .await?;
        let moving = Moving {
            sites,
            tunnels: vec![existing],
            ..Moving::default()
        };
        let ttl = self.pages_uncommitted_ttl();
        hand_over(&mut write, to, moving, limits, defaults, ttl).await?;
        let tunnel = load(&*write, to, &Key::Id(id)).await?;
        write.commit().await?;
        Ok(tunnel)
    }

    /// Deletes a tunnel and its pending tokens; refused while a site uses it
    /// (as its origin or a fallback origin).
    pub async fn delete_tunnel(&self, owner: &str, key: &Key) -> Result<(), StoreError> {
        let mut write = self.begin_write().await?;
        let existing = require(&*write, owner, key).await?;
        let users: Vec<String> = site::Entity::find()
            .filter(site::Column::OriginTunnelId.eq(existing.id))
            .order_by_asc(site::Column::Name)
            .all(&*write)
            .await?
            .into_iter()
            .map(|s| s.name)
            .collect();
        if !users.is_empty() {
            return Err(StoreError::Conflict(format!(
                "tunnel {} is the origin of site(s) {}; change or delete them first",
                existing.name,
                users.join(", ")
            )));
        }
        let fallback_users: Vec<String> = super::sites::fallback_users(&*write, existing.id)
            .await?
            .into_iter()
            .map(|s| s.name)
            .collect();
        if !fallback_users.is_empty() {
            return Err(StoreError::Conflict(format!(
                "tunnel {} is a fallback origin of site(s) {}; change or delete them first",
                existing.name,
                fallback_users.join(", ")
            )));
        }
        // Recorded while the row is there: its event names the tunnel.
        write
            .record(owner, kind::TUNNEL, existing.id, "delete")
            .await?;
        enrollment::Entity::delete_many()
            .filter(enrollment::Column::TunnelId.eq(existing.id))
            .exec(&*write)
            .await?;
        tunnel::Entity::delete_by_id(existing.id)
            .exec(&*write)
            .await?;
        write.commit().await
    }

    /// A new one-time token for another agent (or a lost one).
    pub async fn create_enrollment(
        &self,
        owner: &str,
        key: &Key,
    ) -> Result<Enrollment, StoreError> {
        let write = self.begin_write().await?;
        let tunnel = require(&*write, owner, key).await?;
        let enrollment = add_enrollment(&*write, tunnel.id).await?;
        write.commit().await?;
        Ok(enrollment)
    }

    /// The enabled tunnel whose unused, unexpired token is `token`, without
    /// using it up.
    pub async fn enrollment_tunnel(&self, token: &str) -> Result<Option<Uuid>, StoreError> {
        enrollment_tunnel(self.db(), token).await
    }

    /// Uses up `token`: the tunnel it belongs to, or `None` if it is
    /// unknown, used, expired or its tunnel is disabled.
    pub async fn consume_enrollment(&self, token: &str) -> Result<Option<Uuid>, StoreError> {
        let write = self.begin_write().await?;
        let Some(tunnel_id) = enrollment_tunnel(&*write, token).await? else {
            return Ok(None);
        };
        let now = now();
        enrollment::Entity::delete_many()
            .filter(
                enrollment::Column::TokenSha256
                    .eq(sha256_hex(token))
                    .or(enrollment::Column::ExpiresAt.lte(now)),
            )
            .exec(&*write)
            .await?;
        tunnel::Entity::update_many()
            .col_expr(tunnel::Column::EnrolledAt, now.into())
            .filter(tunnel::Column::Id.eq(tunnel_id))
            .exec(&*write)
            .await?;
        write.commit().await?;
        Ok(Some(tunnel_id))
    }
}

/// The tunnel row of `owner`'s `key`, or `NotFound`.
pub(super) async fn require(
    db: &impl ConnectionTrait,
    owner: &str,
    key: &Key,
) -> Result<tunnel::Model, StoreError> {
    let query = tunnel::Entity::find().filter(tunnel::Column::Owner.eq(owner));
    let query = match key {
        Key::Id(id) => query.filter(tunnel::Column::Id.eq(*id)),
        Key::Name(name) => query.filter(tunnel::Column::Name.eq(name.as_str())),
    };
    query
        .one(db)
        .await?
        .ok_or_else(|| StoreError::NotFound(format!("no tunnel {key}")))
}

async fn load(db: &impl ConnectionTrait, owner: &str, key: &Key) -> Result<Tunnel, StoreError> {
    let model = require(db, owner, key).await?;
    Ok(assemble(db, vec![model]).await?.remove(0))
}

async fn check_name_free(
    db: &impl ConnectionTrait,
    owner: &str,
    name: &str,
    except: Option<Uuid>,
) -> Result<(), StoreError> {
    let taken = tunnel::Entity::find()
        .filter(tunnel::Column::Owner.eq(owner))
        .filter(tunnel::Column::Name.eq(name))
        .one(db)
        .await?;
    match taken {
        Some(t) if Some(t.id) != except => Err(StoreError::Conflict(format!(
            "a tunnel named {name} exists"
        ))),
        _ => Ok(()),
    }
}

async fn add_enrollment(
    db: &impl ConnectionTrait,
    tunnel_id: Uuid,
) -> Result<Enrollment, StoreError> {
    let token = new_enrollment_token();
    let expires_at = now() + i64::try_from(TOKEN_LIFETIME_SECS).unwrap_or(i64::MAX);
    enrollment::ActiveModel {
        token_sha256: Set(sha256_hex(&token)),
        tunnel_id: Set(tunnel_id),
        expires_at: Set(expires_at),
    }
    .insert(db)
    .await?;
    Ok(Enrollment { token, expires_at })
}

async fn enrollment_tunnel(
    db: &impl ConnectionTrait,
    token: &str,
) -> Result<Option<Uuid>, StoreError> {
    let Some(pending) = enrollment::Entity::find_by_id(sha256_hex(token))
        .one(db)
        .await?
    else {
        return Ok(None);
    };
    if pending.expires_at <= now() {
        return Ok(None);
    }
    let enabled = tunnel::Entity::find_by_id(pending.tunnel_id)
        .one(db)
        .await?
        .is_some_and(|t| t.enabled);
    Ok(enabled.then_some(pending.tunnel_id))
}

/// Adds pending enrollments and the sites using each tunnel.
async fn assemble(
    db: &impl ConnectionTrait,
    models: Vec<tunnel::Model>,
) -> Result<Vec<Tunnel>, StoreError> {
    let ids: Vec<Uuid> = models.iter().map(|m| m.id).collect();
    let mut pending: HashMap<Uuid, u64> = HashMap::new();
    for row in enrollment::Entity::find()
        .filter(enrollment::Column::TunnelId.is_in(ids.clone()))
        .filter(enrollment::Column::ExpiresAt.gt(now()))
        .all(db)
        .await?
    {
        *pending.entry(row.tunnel_id).or_default() += 1;
    }
    let mut sites: HashMap<Uuid, Vec<String>> = HashMap::new();
    for row in site::Entity::find()
        .filter(site::Column::OriginTunnelId.is_in(ids))
        .order_by_asc(site::Column::Name)
        .all(db)
        .await?
    {
        if let Some(tunnel_id) = row.origin_tunnel_id {
            sites.entry(tunnel_id).or_default().push(row.name);
        }
    }
    Ok(models
        .into_iter()
        .map(|m| Tunnel {
            pending_enrollments: pending.remove(&m.id).unwrap_or(0),
            sites: sites.remove(&m.id).unwrap_or_default(),
            connections: None,
            connectors: None,
            id: m.id,
            owner: m.owner,
            name: m.name,
            enabled: m.enabled,
            enrolled_at: m.enrolled_at,
            created_at: m.created_at,
            updated_at: m.updated_at,
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{DEFAULT_OWNER, SiteSpec, entity::cache_purge, testing};

    #[tokio::test]
    async fn tunnels_and_enrollment() {
        for test in testing::all().await {
            let store = &test.store;
            let owner = DEFAULT_OWNER;
            let (tunnel, enrollment) = store.create_tunnel(owner, "app").await.unwrap();
            assert!(enrollment.token.starts_with("mycel_enroll_"));
            assert_eq!(tunnel.pending_enrollments, 1);
            assert!(store.create_tunnel(owner, "app").await.is_err());
            assert!(store.create_tunnel(owner, "a b").await.is_err());
            store
                .create_tunnel("other", "app")
                .await
                .expect("per owner");

            store
                .create_site(
                    owner,
                    testing::site_spec("app", &["app.example.com"], "tunnel:app"),
                )
                .await
                .unwrap();
            let renamed = store
                .update_tunnel(
                    owner,
                    &Key::Name("app".into()),
                    TunnelPatch {
                        name: Some("main".into()),
                        enabled: None,
                    },
                )
                .await
                .unwrap();
            assert_eq!(renamed.sites, ["app"]);
            let site = store
                .get_site(owner, &Key::Name("app".into()))
                .await
                .unwrap();
            assert_eq!(
                site.origin.as_ref().unwrap().to_string(),
                "tunnel:main",
                "follows the rename"
            );
            assert_eq!(site.tunnel_id, Some(tunnel.id));

            let err = store
                .delete_tunnel(owner, &Key::Name("main".into()))
                .await
                .unwrap_err();
            assert!(matches!(err, StoreError::Conflict(_)), "{err}");

            assert_eq!(
                store
                    .consume_enrollment("mycel_enroll_wrong")
                    .await
                    .unwrap(),
                None
            );
            assert_eq!(
                store.enrollment_tunnel(&enrollment.token).await.unwrap(),
                Some(tunnel.id)
            );
            assert_eq!(
                store.consume_enrollment(&enrollment.token).await.unwrap(),
                Some(tunnel.id)
            );
            assert_eq!(
                store.consume_enrollment(&enrollment.token).await.unwrap(),
                None,
                "single use"
            );
            let tunnel = store.get_tunnel(owner, &Key::Id(tunnel.id)).await.unwrap();
            assert!(tunnel.enrolled_at.is_some());
            assert_eq!(tunnel.pending_enrollments, 0);

            let second = store
                .create_enrollment(owner, &Key::Id(tunnel.id))
                .await
                .unwrap();
            store
                .update_tunnel(
                    owner,
                    &Key::Id(tunnel.id),
                    TunnelPatch {
                        name: None,
                        enabled: Some(false),
                    },
                )
                .await
                .unwrap();
            assert_eq!(
                store.consume_enrollment(&second.token).await.unwrap(),
                None,
                "disabled tunnel"
            );

            store
                .delete_site(owner, &Key::Name("app".into()))
                .await
                .unwrap();
            store
                .delete_tunnel(owner, &Key::Name("main".into()))
                .await
                .unwrap();
            assert!(store.list_tunnels(owner).await.unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn a_tunnel_moves_with_its_sites() {
        for test in testing::all().await {
            let store = &test.store;
            let from = DEFAULT_OWNER;
            let web = Key::parse("web");
            let (tunnel, _) = store.create_tunnel(from, "web").await.unwrap();
            let spec = |name: &str, host: &str, origin: &str| SiteSpec {
                cache_rules: vec![mycel_api::types::Rule {
                    path: "/_next/static/*".into(),
                    action: mycel_api::types::Action::Ttl(31_536_000),
                }],
                https_redirect: true,
                header_rules: vec![mycel_api::types::HeaderRule {
                    path: "/*.txt".into(),
                    set: [("x-robots-tag".into(), "noindex".into())].into(),
                    remove: Vec::new(),
                }],
                fallback_origins: vec!["http://10.0.0.9:80".parse().unwrap()],
                rules: vec![mycel_api::types::AccessRule::new(
                    "/admin/*",
                    mycel_api::types::AccessAction::Block,
                )],
                ..testing::site_spec(name, &[host], origin)
            };
            store
                .create_site(from, spec("web", "web.example.com", "tunnel:web"))
                .await
                .unwrap();
            let site = store
                .set_routes(
                    from,
                    &web,
                    vec![mycel_api::types::Route {
                        path: "/api/*".into(),
                        target: mycel_api::types::RouteTarget::Origin,
                    }],
                )
                .await
                .unwrap();
            store
                .purge_cache(from, &web, crate::store::PurgeSpec::default())
                .await
                .unwrap();

            // Refused: the same owner, a bad owner, a name the new owner has.
            for to in [from, "a b", ""] {
                let err = store
                    .move_tunnel(from, &web, to, &PagesLimits::default())
                    .await
                    .unwrap_err();
                assert!(matches!(err, StoreError::Invalid(_)), "{to:?}: {err}");
            }
            store.create_tunnel("acct", "web").await.unwrap();
            let err = store
                .move_tunnel(from, &web, "acct", &PagesLimits::default())
                .await
                .unwrap_err();
            assert!(matches!(err, StoreError::Conflict(_)), "{err}");
            store.delete_tunnel("acct", &web).await.unwrap();
            store
                .create_site(
                    "acct",
                    spec("web", "other.example.com", "http://10.0.0.1:80"),
                )
                .await
                .unwrap();
            let err = store
                .move_tunnel(from, &web, "acct", &PagesLimits::default())
                .await
                .unwrap_err();
            assert!(matches!(err, StoreError::Conflict(_)), "{err}");
            store.delete_site("acct", &web).await.unwrap();
            // Nothing moved by the refusals.
            assert_eq!(store.get_site(from, &web).await.unwrap().id, site.id);

            let before = store.version().await.unwrap();
            let moved = store
                .move_tunnel(from, &web, "acct", &PagesLimits::default())
                .await
                .unwrap();
            assert!(
                store.version().await.unwrap() > before,
                "edges must hear of it"
            );
            assert_eq!((moved.id, moved.owner.as_str()), (tunnel.id, "acct"));
            assert_eq!(moved.sites, ["web"]);
            let there = store.get_site("acct", &web).await.unwrap();
            assert_eq!(there.id, site.id);
            assert_eq!(there.tunnel_id, Some(tunnel.id));
            assert_eq!(there.cache_rules, site.cache_rules);
            assert!(there.https_redirect);
            assert_eq!(there.header_rules, site.header_rules);
            assert_eq!(there.fallback_origins, site.fallback_origins);
            assert_eq!(there.fallback_origins.len(), 1);
            assert_eq!(there.rules, site.rules);
            assert_eq!(there.rules.len(), 1);
            assert_eq!(there.routes, site.routes);
            assert_eq!(there.routes.len(), 1);
            assert_eq!(there.hostnames, ["web.example.com"]);
            assert!(store.get_site(from, &web).await.is_err());
            assert!(store.list_tunnels(from).await.unwrap().is_empty());
            let purges = cache_purge::Entity::find()
                .filter(cache_purge::Column::SiteId.eq(site.id))
                .all(store.db())
                .await
                .unwrap();
            assert!(!purges.is_empty());
            assert!(purges.iter().all(|p| p.owner == "acct"));
            // Gone from the old owner.
            let err = store
                .move_tunnel(from, &web, "acct", &PagesLimits::default())
                .await
                .unwrap_err();
            assert!(matches!(err, StoreError::NotFound(_)), "{err}");
        }
    }

    /// A tunnel used as a fallback origin: renames follow, and deleting or
    /// moving it is refused while a site would be left falling back to a
    /// tunnel that is gone or another owner's.
    #[tokio::test]
    async fn tunnels_as_fallback_origins() {
        use crate::{
            store::{SiteChange, SitePatch},
            sync::SyncOrigin,
        };

        for test in testing::all().await {
            let store = &test.store;
            let owner = DEFAULT_OWNER;
            let limits = PagesLimits::default();
            let spec = |name: &str, origin: &str, fallbacks: &[&str]| SiteSpec {
                fallback_origins: fallbacks.iter().map(|f| f.parse().unwrap()).collect(),
                ..testing::site_spec(name, &[&format!("{name}.example.com")], origin)
            };
            let (spare, _) = store.create_tunnel(owner, "spare").await.unwrap();
            store.create_tunnel(owner, "main").await.unwrap();

            let web = store
                .create_site(owner, spec("web", "http://10.0.0.1:80", &["tunnel:spare"]))
                .await
                .unwrap();
            assert_eq!(web.fallback_origins[0].to_string(), "tunnel:spare");
            let update = store.sync_full().await.unwrap();
            assert_eq!(
                update.sites[0].fallback_origins,
                [SyncOrigin::Tunnel(spare.id)]
            );

            // Renames follow (stored by ID).
            store
                .update_tunnel(
                    owner,
                    &Key::parse("spare"),
                    TunnelPatch {
                        name: Some("backup".into()),
                        enabled: None,
                    },
                )
                .await
                .unwrap();
            let site = store.get_site(owner, &Key::parse("web")).await.unwrap();
            assert_eq!(site.fallback_origins[0].to_string(), "tunnel:backup");

            // Deleting it is refused while the site falls back to it.
            let err = store
                .delete_tunnel(owner, &Key::parse("backup"))
                .await
                .unwrap_err();
            assert!(matches!(err, StoreError::Conflict(_)), "{err}");
            assert_eq!(
                err.to_string(),
                "tunnel backup is a fallback origin of site(s) web; change or delete them first"
            );
            // So is moving it away from the site, which stays.
            let err = store
                .move_tunnel(owner, &Key::parse("backup"), "acct", &limits)
                .await
                .unwrap_err();
            assert!(matches!(err, StoreError::Conflict(_)), "{err}");
            assert_eq!(
                err.to_string(),
                format!(
                    "tunnel backup is a fallback origin of site(s) web, which stay with {owner}: \
                     change their fallback origins first"
                )
            );
            // And moving a site's tunnel when its fallback tunnel would stay
            // behind.
            store
                .create_site(owner, spec("app", "tunnel:main", &["tunnel:backup"]))
                .await
                .unwrap();
            let err = store
                .move_tunnel(owner, &Key::parse("main"), "acct", &limits)
                .await
                .unwrap_err();
            assert!(matches!(err, StoreError::Conflict(_)), "{err}");
            assert_eq!(
                err.to_string(),
                format!(
                    "site app falls back to tunnel backup, which stays with {owner}: change its \
                     fallback origins first"
                )
            );
            // Nothing moved.
            for name in ["main", "backup"] {
                let tunnel = store.get_tunnel(owner, &Key::parse(name)).await.unwrap();
                assert_eq!(tunnel.owner, owner);
            }
            assert_eq!(
                store
                    .get_site(owner, &Key::parse("app"))
                    .await
                    .unwrap()
                    .owner,
                owner
            );

            // Without the fallbacks, both go.
            for name in ["web", "app"] {
                store
                    .update_site(
                        owner,
                        &Key::parse(name),
                        SiteChange::Patch(SitePatch {
                            fallback_origins: Some(Vec::new()),
                            ..Default::default()
                        }),
                    )
                    .await
                    .unwrap();
            }
            store
                .move_tunnel(owner, &Key::parse("main"), "acct", &limits)
                .await
                .unwrap();
            store
                .delete_tunnel(owner, &Key::parse("backup"))
                .await
                .unwrap();
        }
    }
}
