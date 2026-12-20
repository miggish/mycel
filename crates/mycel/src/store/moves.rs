//! Moving zones, sites and tunnels from one owner to another (an admin's
//! job; a service in front of the API may decide who may move what). One
//! transaction, all or nothing; IDs and names stay.
//!
//! What goes along: a zone's certificate (by zone ID); a site's hostnames,
//! certificate, Pages versions (their blob rows are copied to the new
//! owner, see [`super::pages::move_site_versions`]) and past purges; a
//! tunnel's agents and enrollments. What stays: past usage (the day rows
//! keep their owner) and the change log. A moved zone's certificate is
//! also retired for the old owner, as on a delete, so its sites under the
//! zone keep TLS until they have their own.
//!
//! A move never leaves a site falling back to another owner's tunnel: it is
//! refused instead (see `check_fallbacks`).
//!
//! Every moved zone, site and tunnel is recorded as an update under the
//! new owner, so edges pick it up with the next sync. Edges keep Pages
//! bodies by hash only, not by owner: nothing to fetch again.

use std::collections::{BTreeMap, HashMap, HashSet};

use mycel_api::types::routes;
pub use mycel_api::types::{DetachedSite, MoveTunnels, OwnerMove, OwnerMoved};
use sea_orm::{ActiveModelTrait, ColumnTrait, EntityTrait, QueryFilter, QueryOrder, Set};
use uuid::Uuid;

use super::{
    Key, PagesLimits, Store, StoreError, Write, check_owner,
    entity::{cache_purge, site, tunnel, zone, zone_cert},
    kind,
    limits::{Counted, check_room},
    now,
    owners::check_active,
    sites::{fallback_tunnels, fallback_users, parse_stored},
};
use crate::config::OwnersConfig;

/// What one move hands over, found and checked for `from`.
#[derive(Default)]
pub(super) struct Moving {
    pub zones: Vec<zone::Model>,
    pub sites: Vec<site::Model>,
    pub tunnels: Vec<tunnel::Model>,
    /// Moving sites that lose their tunnel origin: (site, tunnel).
    pub detach: Vec<(Uuid, Uuid)>,
}

impl Store {
    /// [`Store::move_owned_within`] without node defaults for sites and
    /// tunnels: only `to`'s own limits apply.
    pub async fn move_owned(
        &self,
        from: &str,
        request: &OwnerMove,
        limits: &PagesLimits,
    ) -> Result<OwnerMoved, StoreError> {
        self.move_owned_within(from, request, limits, &OwnersConfig::default())
            .await
    }

    /// Hands `request`'s zones and sites of `from`, and the tunnels only
    /// they use, to `request.to` (see the module docs). With `dry_run` it
    /// runs the same checks and gives the same answer, but writes nothing.
    ///
    /// Besides what `hand_over` refuses: `NotFound` when `from` has no such
    /// zone or site, `Invalid` when `to` is `from` or not a valid owner
    /// name, and `Conflict` when a zone is another owner's or a moving
    /// site's tunnel is also the origin or a fallback origin of a staying
    /// site. With [`MoveTunnels::Detach`] the moving sites lose that tunnel
    /// instead, unless one of them routes paths to its origin or has
    /// fallback origins.
    pub async fn move_owned_within(
        &self,
        from: &str,
        request: &OwnerMove,
        limits: &PagesLimits,
        defaults: &OwnersConfig,
    ) -> Result<OwnerMoved, StoreError> {
        let to = request.to.as_str();
        check_owner(to)?;
        if to == from {
            return Err(StoreError::Invalid(format!(
                "the zones and sites already belong to {to}"
            )));
        }
        let mut write = self.begin_write().await?;
        let mut moving = Moving::default();

        let mut names = Vec::new();
        for name in &request.zones {
            names.push(super::normalize_zone(name)?);
        }
        names.sort();
        names.dedup();
        for name in names {
            let row = zone::Entity::find()
                .filter(zone::Column::Name.eq(name.as_str()))
                .one(&*write)
                .await?
                .ok_or_else(|| StoreError::NotFound(format!("no zone {name}")))?;
            if row.owner != from {
                return Err(StoreError::Conflict(format!(
                    "zone {name} belongs to another owner"
                )));
            }
            moving.zones.push(row);
        }

        let mut seen = HashSet::new();
        for key in &request.sites {
            let row = super::sites::require(&*write, from, &Key::parse(key)).await?;
            if seen.insert(row.id) {
                moving.sites.push(row);
            }
        }
        moving.sites.sort_by(|a, b| a.name.cmp(&b.name));

        // Each tunnel the moving sites use: along if no other site uses it.
        let mut users: BTreeMap<Uuid, Vec<&site::Model>> = BTreeMap::new();
        for s in &moving.sites {
            if let Some(tunnel_id) = s.origin_tunnel_id {
                users.entry(tunnel_id).or_default().push(s);
            }
        }
        for (tunnel_id, movers) in users {
            let row = super::tunnels::require(&*write, from, &Key::Id(tunnel_id)).await?;
            let staying: Vec<String> = site::Entity::find()
                .filter(site::Column::OriginTunnelId.eq(tunnel_id))
                .order_by_asc(site::Column::Name)
                .all(&*write)
                .await?
                .into_iter()
                .filter(|s| !seen.contains(&s.id))
                .map(|s| s.name)
                .collect();
            // A site that falls back to it uses it too.
            let staying_fallback: Vec<String> = fallback_users(&*write, tunnel_id)
                .await?
                .into_iter()
                .filter(|s| !seen.contains(&s.id))
                .map(|s| s.name)
                .collect();
            if staying.is_empty() && staying_fallback.is_empty() {
                moving.tunnels.push(row);
                continue;
            }
            if request.tunnels == MoveTunnels::Move {
                return Err(StoreError::Conflict(if staying.is_empty() {
                    format!(
                        "tunnel {} is also a fallback origin of site(s) {}, which stay with \
                         {from}: move them too, or detach the tunnel",
                        row.name,
                        staying_fallback.join(", ")
                    )
                } else {
                    format!(
                        "tunnel {} is also the origin of site(s) {}, which stay with {from}: move \
                         them too, or detach the tunnel",
                        row.name,
                        staying.join(", ")
                    )
                }));
            }
            for s in movers {
                let site_routes: Vec<routes::Route> =
                    parse_stored(s.id, "routes", s.routes.as_deref())?;
                if routes::to_origin(&site_routes) {
                    return Err(StoreError::Conflict(format!(
                        "site {} routes paths to its origin, tunnel {}, which sites staying with \
                         {from} use too: it cannot lose it (change its routes, or move them too)",
                        s.name, row.name
                    )));
                }
                // Fallbacks need an origin to fall back from.
                if s.fallback_origins.is_some() {
                    return Err(StoreError::Conflict(format!(
                        "site {} has fallback origins and would lose its origin, tunnel {}, which \
                         sites staying with {from} use too: change its fallback origins first (or \
                         move them too)",
                        s.name, row.name
                    )));
                }
                moving.detach.push((s.id, tunnel_id));
            }
        }
        moving.tunnels.sort_by(|a, b| a.name.cmp(&b.name));

        let moved = OwnerMoved {
            from: from.to_owned(),
            to: to.to_owned(),
            zones: moving.zones.iter().map(|z| z.name.clone()).collect(),
            sites: moving.sites.iter().map(|s| s.id.to_string()).collect(),
            tunnels: moving.tunnels.iter().map(|t| t.id.to_string()).collect(),
            detached: moving
                .detach
                .iter()
                .map(|(site, tunnel)| DetachedSite {
                    site: site.to_string(),
                    tunnel: tunnel.to_string(),
                })
                .collect(),
        };
        let ttl = self.pages_uncommitted_ttl();
        hand_over(&mut write, to, moving, limits, defaults, ttl).await?;
        if request.dry_run {
            // Dropping the transaction rolls it back.
            return Ok(moved);
        }
        write.commit().await?;
        Ok(moved)
    }
}

/// Checks and writes a move of `moving` (found for its owner) to `to` (also
/// used by the tunnel move): refused when `to` is frozen or paused, would go
/// over its site or tunnel limit (its own, else `defaults`') or its Pages
/// storage (its own, else `limits`'), already has a site or a tunnel of a
/// moving one's name, or a site would fall back to another owner's tunnel
/// (see `check_fallbacks`). `ttl` is the Pages TTL for the old owner's blob
/// rows nothing uses any more. In the events feed each moving zone, tunnel
/// and site is deleted for its owner and created for `to`.
pub(super) async fn hand_over(
    write: &mut Write<'_>,
    to: &str,
    moving: Moving,
    limits: &PagesLimits,
    defaults: &OwnersConfig,
    ttl: i64,
) -> Result<(), StoreError> {
    check_active(&**write, to, "nothing moves to it").await?;
    let moving_sites = moving.sites.len() as u64;
    let moving_tunnels = moving.tunnels.len() as u64;
    check_room(&**write, to, Counted::Sites, moving_sites, defaults, true).await?;
    check_room(
        &**write,
        to,
        Counted::Tunnels,
        moving_tunnels,
        defaults,
        true,
    )
    .await?;
    let site_ids: Vec<Uuid> = moving.sites.iter().map(|s| s.id).collect();
    super::pages::check_move_room(&**write, &site_ids, to, limits).await?;
    for s in &moving.sites {
        let taken = site::Entity::find()
            .filter(site::Column::Owner.eq(to))
            .filter(site::Column::Name.eq(s.name.as_str()))
            .one(&**write)
            .await?;
        if taken.is_some() {
            return Err(StoreError::Conflict(format!(
                "{to} already has a site named {}",
                s.name
            )));
        }
    }
    for t in &moving.tunnels {
        let taken = tunnel::Entity::find()
            .filter(tunnel::Column::Owner.eq(to))
            .filter(tunnel::Column::Name.eq(t.name.as_str()))
            .one(&**write)
            .await?;
        if taken.is_some() {
            return Err(StoreError::Conflict(format!(
                "{to} already has a tunnel named {}",
                t.name
            )));
        }
    }
    check_fallbacks(write, &moving).await?;

    let at = now();
    // As a delete does, before a certificate is retired.
    super::zones::prune_retired(write, at).await?;
    for z in moving.zones {
        let (id, from) = (z.id, z.owner.clone());
        // The old owner's sites under the zone keep its certificate until
        // they have their own, as after a delete.
        if let Some(cert) = zone_cert::Entity::find_by_id(id).one(&**write).await? {
            super::zones::retire(write, Uuid::new_v4(), &z, cert, at).await?;
        }
        let mut model: zone::ActiveModel = z.into();
        model.owner = Set(to.to_owned());
        model.updated_at = Set(at);
        model.update(&**write).await?;
        write.record_move(&from, to, kind::ZONE, id).await?;
    }
    for t in moving.tunnels {
        let (id, from) = (t.id, t.owner.clone());
        let mut model: tunnel::ActiveModel = t.into();
        model.owner = Set(to.to_owned());
        model.updated_at = Set(at);
        model.update(&**write).await?;
        write.record_move(&from, to, kind::TUNNEL, id).await?;
    }
    let detach: HashMap<Uuid, Uuid> = moving.detach.into_iter().collect();
    let site_ids: Vec<Uuid> = moving.sites.iter().map(|s| s.id).collect();
    for s in moving.sites {
        let (site_id, from) = (s.id, s.owner.clone());
        let mut model: site::ActiveModel = s.into();
        model.owner = Set(to.to_owned());
        if detach.contains_key(&site_id) {
            model.origin_tunnel_id = Set(None);
        }
        model.updated_at = Set(at);
        model.update(&**write).await?;
        // Past purges belong to the site wherever it goes.
        cache_purge::Entity::update_many()
            .col_expr(cache_purge::Column::Owner, to.into())
            .filter(cache_purge::Column::SiteId.eq(site_id))
            .exec(&**write)
            .await?;
        write.record_move(&from, to, kind::SITE, site_id).await?;
    }
    super::pages::move_site_versions(&**write, &site_ids, to, ttl).await?;
    Ok(())
}

/// Refuses a move that would leave a site falling back to another owner's
/// tunnel: a moving tunnel that a staying site falls back to, or a moving
/// site that falls back to a tunnel that stays.
async fn check_fallbacks(write: &Write<'_>, moving: &Moving) -> Result<(), StoreError> {
    let moving_sites: HashSet<Uuid> = moving.sites.iter().map(|s| s.id).collect();
    let moving_tunnels: HashSet<Uuid> = moving.tunnels.iter().map(|t| t.id).collect();
    for t in &moving.tunnels {
        let staying: Vec<String> = fallback_users(&**write, t.id)
            .await?
            .into_iter()
            .filter(|s| !moving_sites.contains(&s.id))
            .map(|s| s.name)
            .collect();
        if !staying.is_empty() {
            return Err(StoreError::Conflict(format!(
                "tunnel {} is a fallback origin of site(s) {}, which stay with {}: change their \
                 fallback origins first",
                t.name,
                staying.join(", "),
                t.owner
            )));
        }
    }
    for s in &moving.sites {
        for tunnel_id in fallback_tunnels(s)? {
            if moving_tunnels.contains(&tunnel_id) {
                continue;
            }
            let name = tunnel::Entity::find_by_id(tunnel_id)
                .one(&**write)
                .await?
                .map_or_else(|| tunnel_id.to_string(), |t| t.name);
            return Err(StoreError::Conflict(format!(
                "site {} falls back to tunnel {name}, which stays with {}: change its fallback \
                 origins first",
                s.name, s.owner
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use mycel_api::types::{OwnerStateKind, PagesCommit, PagesFile, Route, RouteTarget, ZoneSpec};

    use super::*;
    use crate::{
        blobs::hash_hex,
        store::{
            PagesLimits,
            entity::{pages_blob, retired_zone_cert},
            testing,
        },
    };

    const FROM: &str = "acme";
    const TO: &str = "acct";

    fn request(zones: &[&str], sites: &[&str]) -> OwnerMove {
        OwnerMove {
            to: TO.into(),
            zones: zones.iter().map(|z| z.to_string()).collect(),
            sites: sites.iter().map(|s| s.to_string()).collect(),
            tunnels: MoveTunnels::Move,
            dry_run: false,
        }
    }

    /// Uploads `data` for `owner`; its hash.
    async fn upload(store: &Store, owner: &str, data: &[u8]) -> String {
        let hash = hash_hex(data);
        let size = store
            .blobs()
            .unwrap()
            .put_bytes(&hash, Bytes::copy_from_slice(data))
            .await
            .unwrap();
        store
            .pages_blob_uploaded(owner, &hash, size, &PagesLimits::default())
            .await
            .unwrap();
        hash
    }

    /// Commits and activates a version of `site` with one file per hash.
    async fn deploy(store: &Store, owner: &str, site: &str, hashes: &[&str]) -> Uuid {
        let commit = PagesCommit {
            files: hashes
                .iter()
                .enumerate()
                .map(|(i, hash)| PagesFile {
                    path: format!("/{i}.html"),
                    hash: hash.to_string(),
                    content_type: None,
                })
                .collect(),
            not_found_handling: Default::default(),
            html_handling: Default::default(),
            markdown_negotiation: false,
            activate: true,
        };
        store
            .pages_commit(
                owner,
                &Key::parse(site),
                commit,
                "local",
                &PagesLimits::default(),
            )
            .await
            .unwrap()
            .id
    }

    async fn has_blob(store: &Store, owner: &str, hash: &str) -> bool {
        pages_blob::Entity::find_by_id((owner.to_owned(), hash.to_owned()))
            .one(store.db())
            .await
            .unwrap()
            .is_some()
    }

    /// Sets the Pages TTL to a minute and ages `owner`'s uploads past it,
    /// so bodies that no version of the owner uses go at once.
    async fn age_uploads(store: &Store, owner: &str) {
        use sea_orm::sea_query::{Expr, ExprTrait};

        store.set_pages_uncommitted_ttl(60);
        pages_blob::Entity::update_many()
            .col_expr(
                pages_blob::Column::CreatedAt,
                Expr::col(pages_blob::Column::CreatedAt).sub(120),
            )
            .filter(pages_blob::Column::Owner.eq(owner))
            .exec(store.db())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn a_zone_moves_with_its_sites_tunnel_certificates_and_pages() {
        for test in testing::all().await {
            let store = &test.store;
            store
                .put_zone(
                    "example.com",
                    &ZoneSpec {
                        owner: FROM.into(),
                        enabled: None,
                    },
                )
                .await
                .unwrap();
            let zone_id = store.zones().await.unwrap()[0].id;
            let names = vec!["example.com".to_owned(), "*.example.com".to_owned()];
            let (pem, key) = testing::cert(&["example.com", "*.example.com"], 2000, 3000);
            store
                .install_zone_cert(FROM, zone_id, &names, &pem, &key, 999)
                .await
                .unwrap();
            let (tunnel, _) = store.create_tunnel(FROM, "app").await.unwrap();
            let web = store
                .create_site(
                    FROM,
                    testing::site_spec("web", &["web.example.com"], "tunnel:app"),
                )
                .await
                .unwrap();
            let blog = store
                .create_site(
                    FROM,
                    testing::site_spec("blog", &["blog.example.com"], "http://10.0.0.1:80"),
                )
                .await
                .unwrap();
            // Stays: shares a body with `web`, under the zone too.
            store
                .create_site(
                    FROM,
                    testing::site_spec("keep", &["keep.example.com"], "http://10.0.0.1:80"),
                )
                .await
                .unwrap();
            let (site_pem, site_key) = testing::cert(&["web.example.com"], 2000, 3000);
            store
                .install_cert(
                    FROM,
                    web.id,
                    &["web.example.com".into()],
                    &site_pem,
                    &site_key,
                    999,
                )
                .await
                .unwrap();
            let (shared_data, own_data) = (b"<h1>shared</h1>", b"<h1>web only</h1>");
            let shared = upload(store, FROM, shared_data).await;
            let own = upload(store, FROM, own_data).await;
            let version = deploy(store, FROM, "web", &[&shared, &own]).await;
            deploy(store, FROM, "keep", &[&shared]).await;
            age_uploads(store, FROM).await;
            store
                .purge_cache(FROM, &Key::parse("web"), crate::store::PurgeSpec::default())
                .await
                .unwrap();

            // A dry run answers the same and changes nothing.
            let before = store.version().await.unwrap();
            let dry = store
                .move_owned(
                    FROM,
                    &OwnerMove {
                        dry_run: true,
                        ..request(&["Example.COM."], &["web", &blog.id.to_string()])
                    },
                    &PagesLimits::default(),
                )
                .await
                .unwrap();
            assert_eq!(store.version().await.unwrap(), before);
            assert_eq!(store.list_sites(FROM).await.unwrap().len(), 3);
            assert_eq!(store.list_tunnels(FROM).await.unwrap().len(), 1);
            assert_eq!(store.zones().await.unwrap()[0].owner, FROM);
            assert!(store.retired_zone_certs().await.unwrap().is_empty());
            assert!(!has_blob(store, TO, &shared).await);

            let moved = store
                .move_owned(
                    FROM,
                    &request(&["Example.COM.", "example.com"], &["web", "blog", "web"]),
                    &PagesLimits::default(),
                )
                .await
                .unwrap();
            assert_eq!(moved, dry);
            assert_eq!(
                moved,
                OwnerMoved {
                    from: FROM.into(),
                    to: TO.into(),
                    zones: vec!["example.com".into()],
                    sites: vec![blog.id.to_string(), web.id.to_string()],
                    tunnels: vec![tunnel.id.to_string()],
                    detached: Vec::new(),
                }
            );
            assert!(
                store.version().await.unwrap() > before,
                "edges must hear of it"
            );

            // Same IDs, new owner.
            let zone = &store.zones().await.unwrap()[0];
            assert_eq!((zone.id, zone.owner.as_str()), (zone_id, TO));
            let there = store.get_site(TO, &Key::parse("web")).await.unwrap();
            assert_eq!((there.id, there.tunnel_id), (web.id, Some(tunnel.id)));
            assert_eq!(there.pages_version, Some(version));
            assert_eq!(
                store
                    .get_tunnel(TO, &Key::parse("app"))
                    .await
                    .unwrap()
                    .sites,
                ["web"]
            );
            assert!(store.list_tunnels(FROM).await.unwrap().is_empty());
            let left: Vec<String> = store
                .list_sites(FROM)
                .await
                .unwrap()
                .into_iter()
                .map(|s| s.name)
                .collect();
            assert_eq!(left, ["keep"]);
            let purges = cache_purge::Entity::find()
                .filter(cache_purge::Column::SiteId.eq(web.id))
                .all(store.db())
                .await
                .unwrap();
            assert!(!purges.is_empty() && purges.iter().all(|p| p.owner == TO));

            // Certificates stay with their zone and site.
            assert!(store.zone_certs().await.unwrap().contains_key(&zone_id));
            assert!(store.site_certs().await.unwrap().contains_key(&web.id));
            assert_eq!(
                store
                    .get_owner_zone(TO, "example.com")
                    .await
                    .unwrap()
                    .cert
                    .covered,
                names
            );
            // The old owner's site under the zone keeps the zone's
            // certificate, retired for it.
            let retired = store.retired_zone_certs().await.unwrap();
            assert_eq!(retired.len(), 1);
            assert_eq!(
                (retired[0].name.as_str(), retired[0].owner.as_str()),
                ("example.com", FROM)
            );
            assert_ne!(retired[0].zone_id, zone_id);
            let snapshot = store.snapshot().await.unwrap();
            for host in ["web.example.com", "blog.example.com", "keep.example.com"] {
                assert!(snapshot.cert(host).is_some(), "{host}");
            }
            let served = snapshot.site("web.example.com").unwrap();
            assert_eq!((served.owner.as_str(), served.pages), (TO, Some(version)));
            assert_eq!(snapshot.site("keep.example.com").unwrap().owner, FROM);

            // Pages: the versions and their bodies' rows are the new
            // owner's; the old owner keeps the body its staying site uses,
            // the other one is gone from its quota.
            let versions = store.pages_versions(TO, &Key::parse("web")).await.unwrap();
            assert_eq!(versions.len(), 1);
            assert!(versions[0].active);
            assert!(has_blob(store, TO, &shared).await);
            assert!(has_blob(store, TO, &own).await);
            assert!(has_blob(store, FROM, &shared).await);
            assert!(!has_blob(store, FROM, &own).await);
            let manifest = store.pages_manifest(version).await.unwrap();
            assert_eq!(manifest.files.len(), 2);
            store
                .pages_gc(now() + 86_400, &PagesLimits::default())
                .await
                .unwrap();
            for hash in [&shared, &own] {
                assert!(store.blobs().unwrap().has(hash), "body {hash} on disk");
            }
            // The new owner deploys with them without uploading again.
            let limits = PagesLimits::default();
            assert!(
                store
                    .pages_missing(TO, &[shared.clone(), own.clone()], &limits)
                    .await
                    .unwrap()
                    .is_empty()
            );
            deploy(store, TO, "web", &[&own]).await;
            assert_eq!(
                store.pages_stored(TO).await.unwrap(),
                (shared_data.len() + own_data.len()) as u64
            );
        }
    }

    #[tokio::test]
    async fn refused_moves_change_nothing() {
        for test in testing::all().await {
            let store = &test.store;
            let zone = |owner: &str| ZoneSpec {
                owner: owner.into(),
                enabled: None,
            };
            store.put_zone("example.com", &zone(FROM)).await.unwrap();
            store.put_zone("example.org", &zone("other")).await.unwrap();
            store.create_tunnel(FROM, "app").await.unwrap();
            store
                .create_site(
                    FROM,
                    testing::site_spec("web", &["web.example.com"], "tunnel:app"),
                )
                .await
                .unwrap();

            let refused = |request: OwnerMove| async move {
                {
                    store
                        .move_owned(FROM, &request, &PagesLimits::default())
                        .await
                }
            };
            for to in [FROM, "", "a b"] {
                let err = refused(OwnerMove {
                    to: to.into(),
                    ..request(&[], &["web"])
                })
                .await
                .unwrap_err();
                assert!(matches!(err, StoreError::Invalid(_)), "{to:?}: {err}");
            }
            for (zones, sites) in [(&["example.net"][..], &[][..]), (&[], &["nope"])] {
                let err = refused(request(zones, sites)).await.unwrap_err();
                assert!(matches!(err, StoreError::NotFound(_)), "{err}");
            }
            let err = refused(request(&["example.org"], &[])).await.unwrap_err();
            assert!(matches!(err, StoreError::Conflict(_)), "{err}");

            // Names the new owner has.
            store.create_tunnel(TO, "app").await.unwrap();
            let err = refused(request(&["example.com"], &["web"]))
                .await
                .unwrap_err();
            assert!(
                matches!(&err, StoreError::Conflict(m) if m.contains("tunnel named app")),
                "{err}"
            );
            store.delete_tunnel(TO, &Key::parse("app")).await.unwrap();
            store
                .create_site(
                    TO,
                    testing::site_spec("web", &["other.example.net"], "http://10.0.0.1:80"),
                )
                .await
                .unwrap();
            let err = refused(request(&[], &["web"])).await.unwrap_err();
            assert!(
                matches!(&err, StoreError::Conflict(m) if m.contains("site named web")),
                "{err}"
            );
            store.delete_site(TO, &Key::parse("web")).await.unwrap();

            // A paused owner gets nothing, nor by a tunnel move.
            store.set_owner_paused(TO, true, None).await.unwrap();
            let err = refused(request(&["example.com"], &[])).await.unwrap_err();
            assert!(
                matches!(&err, StoreError::OwnerPaused(m)
                    if m == "owner acct is paused: nothing moves to it"),
                "{err}"
            );
            let err = store
                .move_tunnel(FROM, &Key::parse("app"), TO, &PagesLimits::default())
                .await
                .unwrap_err();
            assert!(matches!(err, StoreError::OwnerPaused(_)), "{err}");
            store.set_owner_paused(TO, false, None).await.unwrap();

            // Nothing moved by the refusals.
            assert_eq!(store.zones().await.unwrap()[0].owner, FROM);
            assert_eq!(store.list_sites(FROM).await.unwrap().len(), 1);
            assert_eq!(store.list_tunnels(FROM).await.unwrap().len(), 1);
            assert!(store.list_sites(TO).await.unwrap().is_empty());
            assert!(store.list_tunnels(TO).await.unwrap().is_empty());

            // Nothing to move is no change.
            let version = store.version().await.unwrap();
            let moved = store
                .move_owned(FROM, &request(&[], &[]), &PagesLimits::default())
                .await
                .unwrap();
            assert!(moved.zones.is_empty() && moved.sites.is_empty());
            assert_eq!(store.version().await.unwrap(), version);
        }
    }

    #[tokio::test]
    async fn a_tunnel_a_staying_site_uses_refuses_or_detaches() {
        for test in testing::all().await {
            let store = &test.store;
            let (tunnel, _) = store.create_tunnel(FROM, "app").await.unwrap();
            for (name, host) in [("web", "web.example.com"), ("api", "api.example.com")] {
                store
                    .create_site(FROM, testing::site_spec(name, &[host], "tunnel:app"))
                    .await
                    .unwrap();
            }
            let web = store.get_site(FROM, &Key::parse("web")).await.unwrap();

            let err = store
                .move_owned(FROM, &request(&[], &["web"]), &PagesLimits::default())
                .await
                .unwrap_err();
            assert!(
                matches!(&err, StoreError::Conflict(m) if m.contains("tunnel app") && m.contains("api")),
                "{err}"
            );

            // Routes to the origin need it.
            let api_route = vec![Route {
                path: "/api/*".into(),
                target: RouteTarget::Origin,
            }];
            store
                .set_routes(FROM, &Key::parse("web"), api_route)
                .await
                .unwrap();
            let detach = OwnerMove {
                tunnels: MoveTunnels::Detach,
                ..request(&[], &["web"])
            };
            let limits = PagesLimits::default();
            let err = store.move_owned(FROM, &detach, &limits).await.unwrap_err();
            assert!(
                matches!(&err, StoreError::Conflict(m) if m.contains("routes")),
                "{err}"
            );
            store
                .set_routes(FROM, &Key::parse("web"), Vec::new())
                .await
                .unwrap();

            let moved = store.move_owned(FROM, &detach, &limits).await.unwrap();
            assert!(moved.tunnels.is_empty());
            assert_eq!(
                moved.detached,
                [DetachedSite {
                    site: web.id.to_string(),
                    tunnel: tunnel.id.to_string(),
                }]
            );
            let there = store.get_site(TO, &Key::parse("web")).await.unwrap();
            assert_eq!((there.origin, there.tunnel_id), (None, None));
            let tunnel = store.get_tunnel(FROM, &Key::parse("app")).await.unwrap();
            assert_eq!(tunnel.sites, ["api"]);

            // Once every site using it moves, the tunnel goes along.
            let moved = store
                .move_owned(FROM, &request(&[], &["api"]), &limits)
                .await
                .unwrap();
            assert_eq!(moved.tunnels, [tunnel.id.to_string()]);
            assert!(store.list_tunnels(FROM).await.unwrap().is_empty());
        }
    }

    /// No site falls back to another owner's tunnel after a move: a tunnel
    /// a staying site falls back to stays (refused, or detached), a moving
    /// site that falls back to a tunnel that stays is refused, a detached
    /// site with fallbacks too; fallback tunnels that move along are fine,
    /// and the moved site keeps its fallbacks and rules.
    #[tokio::test]
    async fn fallback_tunnels_never_cross_owners() {
        use mycel_api::types::{AccessAction, AccessRule};

        use crate::store::{SiteChange, SitePatch, SiteSpec};

        for test in testing::all().await {
            let store = &test.store;
            let limits = PagesLimits::default();
            let spec = |name: &str, origin: &str, fallbacks: &[&str]| SiteSpec {
                fallback_origins: fallbacks.iter().map(|f| f.parse().unwrap()).collect(),
                ..testing::site_spec(name, &[&format!("{name}.example.com")], origin)
            };
            let set_fallbacks = |name: &'static str, fallbacks: Vec<&'static str>| async move {
                let patch = SitePatch {
                    fallback_origins: Some(fallbacks.iter().map(|f| f.parse().unwrap()).collect()),
                    ..Default::default()
                };
                store
                    .update_site(FROM, &Key::parse(name), SiteChange::Patch(patch))
                    .await
                    .unwrap();
            };
            let conflict = |err: StoreError, text: &str| {
                assert!(
                    matches!(&err, StoreError::Conflict(m) if m.contains(text)),
                    "{text}: {err}"
                );
            };
            let (app, _) = store.create_tunnel(FROM, "app").await.unwrap();
            for name in ["spare", "other"] {
                store.create_tunnel(FROM, name).await.unwrap();
            }
            store
                .create_site(FROM, spec("web", "tunnel:app", &[]))
                .await
                .unwrap();
            store
                .create_site(FROM, spec("stay", "http://10.0.0.1:80", &["tunnel:app"]))
                .await
                .unwrap();

            // A staying site falls back to the moving site's tunnel: it
            // stays, so the move is refused (also as a dry run) ...
            let err = store
                .move_owned(FROM, &request(&[], &["web"]), &limits)
                .await
                .unwrap_err();
            conflict(err, "tunnel app is also a fallback origin of site(s) stay");
            let dry = OwnerMove {
                dry_run: true,
                ..request(&[], &["web"])
            };
            let err = store.move_owned(FROM, &dry, &limits).await.unwrap_err();
            conflict(err, "fallback origin of site(s) stay");
            // ... or the moving site is detached, unless it has fallbacks
            // (they would be left without an origin).
            let detach = OwnerMove {
                tunnels: MoveTunnels::Detach,
                ..request(&[], &["web"])
            };
            set_fallbacks("web", vec!["http://10.0.0.9:80"]).await;
            let err = store.move_owned(FROM, &detach, &limits).await.unwrap_err();
            conflict(
                err,
                "site web has fallback origins and would lose its origin",
            );
            set_fallbacks("web", Vec::new()).await;
            let moved = store.move_owned(FROM, &detach, &limits).await.unwrap();
            assert!(moved.tunnels.is_empty());
            assert_eq!(moved.detached.len(), 1);
            let stay = store.get_site(FROM, &Key::parse("stay")).await.unwrap();
            assert_eq!(stay.fallback_origins[0].to_string(), "tunnel:app");
            assert_eq!(
                store.get_tunnel(FROM, &Key::parse("app")).await.unwrap().id,
                app.id
            );

            // A moving site falls back to a tunnel that stays: refused.
            store
                .create_site(FROM, spec("shop", "tunnel:spare", &["tunnel:other"]))
                .await
                .unwrap();
            let err = store
                .move_owned(FROM, &request(&[], &["shop"]), &limits)
                .await
                .unwrap_err();
            conflict(
                err,
                &format!(
                    "site shop falls back to tunnel other, which stays with {FROM}: change its \
                     fallback origins first"
                ),
            );
            let dry = OwnerMove {
                dry_run: true,
                ..request(&[], &["shop"])
            };
            let err = store.move_owned(FROM, &dry, &limits).await.unwrap_err();
            conflict(err, "site shop falls back to tunnel other");
            // Nothing moved.
            assert_eq!(store.list_tunnels(FROM).await.unwrap().len(), 3);
            assert_eq!(
                store
                    .get_site(FROM, &Key::parse("shop"))
                    .await
                    .unwrap()
                    .owner,
                FROM
            );

            // With the site whose origin it is, it moves along; the moved
            // site keeps its fallbacks and rules.
            let mut cart = spec("cart", "tunnel:other", &[]);
            cart.rules = vec![AccessRule::new("/admin/*", AccessAction::Block)];
            store.create_site(FROM, cart).await.unwrap();
            let moved = store
                .move_owned(FROM, &request(&[], &["shop", "cart"]), &limits)
                .await
                .unwrap();
            assert_eq!(moved.tunnels.len(), 2);
            let shop = store.get_site(TO, &Key::parse("shop")).await.unwrap();
            assert_eq!(shop.fallback_origins[0].to_string(), "tunnel:other");
            let other = store.get_tunnel(TO, &Key::parse("other")).await.unwrap();
            assert_eq!(other.owner, TO);
            let cart = store.get_site(TO, &Key::parse("cart")).await.unwrap();
            assert_eq!(cart.rules.len(), 1);
            assert_eq!(cart.rules[0].path, "/admin/*");
        }
    }

    #[tokio::test]
    async fn a_move_over_the_new_owners_pages_quota_is_refused() {
        for test in testing::all().await {
            let store = &test.store;
            for (name, host) in [("web", "web.example.com"), ("dup", "dup.example.com")] {
                store
                    .create_site(
                        FROM,
                        testing::site_spec(name, &[host], "http://10.0.0.1:80"),
                    )
                    .await
                    .unwrap();
            }
            let a = upload(store, FROM, &[b'a'; 20]).await;
            let b = upload(store, FROM, &[b'b'; 20]).await;
            let shared = upload(store, FROM, &[b'c'; 15]).await;
            deploy(store, FROM, "web", &[&a, &b]).await;
            deploy(store, FROM, "dup", &[&shared]).await;
            // The new owner keeps 30 bytes, and the body of `dup` among
            // them (counted once).
            upload(store, TO, &[b'x'; 15]).await;
            upload(store, TO, &[b'c'; 15]).await;

            let limits = |max| PagesLimits {
                max_stored_per_owner: max,
                ..PagesLimits::default()
            };
            let version = store.version().await.unwrap();
            for dry_run in [true, false] {
                let err = store
                    .move_owned(
                        FROM,
                        &OwnerMove {
                            dry_run,
                            ..request(&[], &["web"])
                        },
                        &limits(60),
                    )
                    .await
                    .unwrap_err();
                assert!(
                    matches!(&err, StoreError::Conflict(m)
                        if m.contains("acct would store 70 B of 60 B allowed for Pages")),
                    "{err}"
                );
            }
            assert_eq!(store.version().await.unwrap(), version);
            assert_eq!(store.list_sites(FROM).await.unwrap().len(), 2);
            assert!(store.list_sites(TO).await.unwrap().is_empty());
            assert!(!has_blob(store, TO, &a).await && has_blob(store, FROM, &a).await);
            assert!(
                store
                    .pages_versions(FROM, &Key::parse("web"))
                    .await
                    .unwrap()
                    .len()
                    == 1
            );
            assert_eq!(store.pages_stored(TO).await.unwrap(), 30);

            // Exactly the limit fits; the dry run says so too.
            let dry = OwnerMove {
                dry_run: true,
                ..request(&[], &["web"])
            };
            store.move_owned(FROM, &dry, &limits(70)).await.unwrap();
            assert_eq!(store.pages_stored(TO).await.unwrap(), 30);
            store
                .move_owned(FROM, &request(&[], &["web"]), &limits(70))
                .await
                .unwrap();
            assert_eq!(store.pages_stored(TO).await.unwrap(), 70);

            // A body the new owner already has is not counted twice: `dup`
            // fits at the limit.
            store
                .move_owned(FROM, &request(&[], &["dup"]), &limits(70))
                .await
                .unwrap();
            assert_eq!(store.pages_stored(TO).await.unwrap(), 70);
        }
    }

    #[tokio::test]
    async fn a_tunnel_move_over_the_new_owners_pages_quota_is_refused() {
        for test in testing::all().await {
            let store = &test.store;
            store.create_tunnel(FROM, "app").await.unwrap();
            store
                .create_site(
                    FROM,
                    testing::site_spec("web", &["web.example.com"], "tunnel:app"),
                )
                .await
                .unwrap();
            let hash = upload(store, FROM, &[b'a'; 20]).await;
            deploy(store, FROM, "web", &[&hash]).await;
            upload(store, TO, &[b'x'; 30]).await;
            let limits = |max| PagesLimits {
                max_stored_per_owner: max,
                ..PagesLimits::default()
            };
            let key = Key::parse("app");

            let err = store
                .move_tunnel(FROM, &key, TO, &limits(40))
                .await
                .unwrap_err();
            assert!(
                matches!(&err, StoreError::Conflict(m)
                    if m.contains("acct would store 50 B of 40 B allowed for Pages")),
                "{err}"
            );
            assert_eq!(store.list_tunnels(FROM).await.unwrap().len(), 1);
            assert!(store.list_tunnels(TO).await.unwrap().is_empty());
            assert!(!has_blob(store, TO, &hash).await);

            store
                .move_tunnel(FROM, &key, TO, &limits(50))
                .await
                .unwrap();
            assert_eq!(store.pages_stored(TO).await.unwrap(), 50);
        }
    }

    #[tokio::test]
    async fn a_zone_move_prunes_expired_retired_certificates() {
        for test in testing::all().await {
            let store = &test.store;
            for name in ["example.com", "example.org"] {
                store
                    .put_zone(
                        name,
                        &ZoneSpec {
                            owner: FROM.into(),
                            enabled: None,
                        },
                    )
                    .await
                    .unwrap();
                let id = store
                    .zones()
                    .await
                    .unwrap()
                    .into_iter()
                    .find(|z| z.name == name)
                    .unwrap()
                    .id;
                let (pem, key) = testing::cert(&[name], 2000, 3000);
                store
                    .install_zone_cert(FROM, id, &[name.to_owned()], &pem, &key, 999)
                    .await
                    .unwrap();
            }
            let limits = PagesLimits::default();
            store
                .move_owned(FROM, &request(&["example.com"], &[]), &limits)
                .await
                .unwrap();
            let retired = store.retired_zone_certs().await.unwrap();
            assert_eq!(retired.len(), 1);
            assert_eq!(retired[0].name, "example.com");

            // Expired by now: the next move clears it, as a delete does.
            retired_zone_cert::Entity::update_many()
                .col_expr(retired_zone_cert::Column::NotAfter, 1.into())
                .exec(store.db())
                .await
                .unwrap();
            store
                .move_owned(FROM, &request(&["example.org"], &[]), &limits)
                .await
                .unwrap();
            let retired = store.retired_zone_certs().await.unwrap();
            assert_eq!(retired.len(), 1);
            assert_eq!(retired[0].name, "example.org");
        }
    }

    #[tokio::test]
    async fn a_tunnel_move_takes_the_pages_along() {
        for test in testing::all().await {
            let store = &test.store;
            store.create_tunnel(FROM, "app").await.unwrap();
            store
                .create_site(
                    FROM,
                    testing::site_spec("web", &["web.example.com"], "tunnel:app"),
                )
                .await
                .unwrap();
            let hash = upload(store, FROM, b"<h1>hi</h1>").await;
            let version = deploy(store, FROM, "web", &[&hash]).await;
            age_uploads(store, FROM).await;

            store
                .move_tunnel(FROM, &Key::parse("app"), TO, &PagesLimits::default())
                .await
                .unwrap();
            let versions = store.pages_versions(TO, &Key::parse("web")).await.unwrap();
            assert_eq!(versions.len(), 1);
            assert_eq!(versions[0].id, version);
            assert!(has_blob(store, TO, &hash).await);
            assert!(!has_blob(store, FROM, &hash).await);
            assert_eq!(store.pages_stored(FROM).await.unwrap(), 0);
            // The new owner deploys with the body it got.
            deploy(store, TO, "web", &[&hash]).await;
        }
    }

    /// A frozen owner gets nothing, by either move, dry run or not; the
    /// moving owner's state does not matter.
    #[tokio::test]
    async fn a_move_to_a_frozen_owner_is_refused() {
        for test in testing::all().await {
            let store = &test.store;
            store.create_tunnel(FROM, "app").await.unwrap();
            store
                .create_site(
                    FROM,
                    testing::site_spec("web", &["web.example.com"], "tunnel:app"),
                )
                .await
                .unwrap();
            store
                .set_owner_state(TO, OwnerStateKind::Frozen, Some("review"))
                .await
                .unwrap();
            let version = store.version().await.unwrap();
            for dry_run in [true, false] {
                let move_web = OwnerMove {
                    dry_run,
                    ..request(&[], &["web"])
                };
                let err = store
                    .move_owned(FROM, &move_web, &PagesLimits::default())
                    .await
                    .unwrap_err();
                assert!(
                    matches!(&err, StoreError::OwnerFrozen(m)
                        if m == "owner acct is frozen: nothing moves to it"),
                    "{err}"
                );
            }
            let err = store
                .move_tunnel(FROM, &Key::parse("app"), TO, &PagesLimits::default())
                .await
                .unwrap_err();
            assert!(matches!(err, StoreError::OwnerFrozen(_)), "{err}");
            assert_eq!(store.version().await.unwrap(), version);
            assert!(store.list_sites(TO).await.unwrap().is_empty());

            // A frozen owner may give away.
            store
                .set_owner_state(TO, OwnerStateKind::Active, None)
                .await
                .unwrap();
            store
                .set_owner_state(FROM, OwnerStateKind::Frozen, None)
                .await
                .unwrap();
            store
                .move_owned(FROM, &request(&[], &["web"]), &PagesLimits::default())
                .await
                .unwrap();
            assert_eq!(store.list_tunnels(TO).await.unwrap().len(), 1);
        }
    }

    /// The new owner's site and tunnel counts after the move must fit its
    /// limits (its own, else the defaults); exactly at the limit fits.
    #[tokio::test]
    async fn a_move_over_the_new_owners_count_limits_is_refused() {
        for test in testing::all().await {
            let store = &test.store;
            store.create_tunnel(FROM, "app").await.unwrap();
            for (name, origin) in [("web", "tunnel:app"), ("blog", "tunnel:app")] {
                let host = format!("{name}.example.com");
                store
                    .create_site(FROM, testing::site_spec(name, &[host.as_str()], origin))
                    .await
                    .unwrap();
            }
            store
                .create_site(
                    TO,
                    testing::site_spec("own", &["own.example.net"], "http://10.0.0.1:80"),
                )
                .await
                .unwrap();
            let pages = PagesLimits::default();
            let defaults = OwnersConfig {
                max_sites: Some(2),
                max_tunnels: None,
            };
            let both = request(&[], &["web", "blog"]);
            for dry_run in [true, false] {
                let err = store
                    .move_owned_within(
                        FROM,
                        &OwnerMove {
                            dry_run,
                            ..both.clone()
                        },
                        &pages,
                        &defaults,
                    )
                    .await
                    .unwrap_err();
                assert!(
                    matches!(&err, StoreError::LimitReached(m)
                        if m == "owner acct would have 3 sites after the move, over its limit \
                                 max_sites = 2"),
                    "{err}"
                );
            }
            let err = store
                .move_tunnel_within(FROM, &Key::parse("app"), TO, &pages, &defaults)
                .await
                .unwrap_err();
            assert!(matches!(err, StoreError::LimitReached(_)), "{err}");

            // The new owner's own limits replace the defaults.
            let own = mycel_api::types::OwnerLimits {
                max_sites: Some(3),
                max_tunnels: Some(0),
                ..Default::default()
            };
            store.set_owner_limits(TO, &own).await.unwrap();
            let err = store.move_owned(FROM, &both, &pages).await.unwrap_err();
            assert!(
                matches!(&err, StoreError::LimitReached(m) if m.contains("max_tunnels = 0")),
                "{err}"
            );
            let own = mycel_api::types::OwnerLimits {
                max_tunnels: Some(1),
                ..own
            };
            store.set_owner_limits(TO, &own).await.unwrap();
            store
                .move_owned_within(FROM, &both, &pages, &defaults)
                .await
                .unwrap();
            assert_eq!(store.list_sites(TO).await.unwrap().len(), 3);
            assert_eq!(store.list_tunnels(TO).await.unwrap().len(), 1);
        }
    }

    /// The new owner's own Pages storage replaces the default in a move.
    #[tokio::test]
    async fn a_move_counts_the_new_owners_own_pages_storage() {
        for test in testing::all().await {
            let store = &test.store;
            store
                .create_site(
                    FROM,
                    testing::site_spec("web", &["web.example.com"], "http://10.0.0.1:80"),
                )
                .await
                .unwrap();
            let hash = upload(store, FROM, &[b'a'; 20]).await;
            deploy(store, FROM, "web", &[&hash]).await;
            let own = mycel_api::types::OwnerLimits {
                pages_storage: Some(10),
                ..Default::default()
            };
            store.set_owner_limits(TO, &own).await.unwrap();
            let err = store
                .move_owned(FROM, &request(&[], &["web"]), &PagesLimits::default())
                .await
                .unwrap_err();
            assert!(
                matches!(&err, StoreError::Conflict(m)
                    if m.contains("acct would store 20 B of 10 B allowed for Pages")),
                "{err}"
            );
        }
    }
}
