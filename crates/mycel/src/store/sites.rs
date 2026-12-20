//! Sites in the store.

use std::collections::HashMap;

use http::uri::Authority;
use mycel_api::types::{
    AccessRule,
    headers::{self, HeaderRule},
    redirects::{Redirect, Rewrite},
    routes::{self, Route},
    rules::MAX_ACCESS_RULES,
    sites::{any_https, check_fallback_origins_with},
};
pub use mycel_api::types::{Managed, OriginTls, Site, SitePatch, SiteProject, SiteSpec};
use mycel_cache::rules::{self, Rule};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, QueryOrder, Set,
};
use serde::de::DeserializeOwned;
use uuid::Uuid;

use super::{
    Key, Store, StoreError, Write, check_entity_name, check_owner,
    entity::{site, site_hostname, tunnel},
    kind,
    limits::Counted,
    now,
};
use crate::{
    config::OwnersConfig,
    sites::{Origin, normalize_hostname},
    sync::SyncOrigin,
};

/// How a site is changed.
#[derive(Debug, Clone)]
pub enum SiteChange {
    Replace(SiteSpec),
    Patch(SitePatch),
}

impl Store {
    pub async fn list_sites(&self, owner: &str) -> Result<Vec<Site>, StoreError> {
        let models = site::Entity::find()
            .filter(site::Column::Owner.eq(owner))
            .order_by_asc(site::Column::Name)
            .all(self.db())
            .await?;
        assemble(self.db(), models).await
    }

    /// Every owner's sites (for the certificate issuer).
    pub async fn all_sites(&self) -> Result<Vec<Site>, StoreError> {
        let models = site::Entity::find()
            .order_by_asc(site::Column::Owner)
            .order_by_asc(site::Column::Name)
            .all(self.db())
            .await?;
        assemble(self.db(), models).await
    }

    pub async fn get_site(&self, owner: &str, key: &Key) -> Result<Site, StoreError> {
        load(self.db(), owner, key).await
    }

    /// [`Store::create_site_within`] without node defaults: only the
    /// owner's own site limit applies.
    pub async fn create_site(&self, owner: &str, spec: SiteSpec) -> Result<Site, StoreError> {
        self.create_site_within(owner, spec, &OwnersConfig::default())
            .await
    }

    /// Adds a site. Refused while the owner is frozen or paused, or has as
    /// many sites as its limit allows (its own, else `defaults`').
    pub async fn create_site_within(
        &self,
        owner: &str,
        spec: SiteSpec,
        defaults: &OwnersConfig,
    ) -> Result<Site, StoreError> {
        check_owner(owner)?;
        let mut write = self.begin_write().await?;
        check_new_site(&*write, owner, defaults).await?;
        let id = Uuid::new_v4();
        save(&write, owner, id, None, spec, None).await?;
        write.record(owner, kind::SITE, id, "create").await?;
        let site = load(&*write, owner, &Key::Id(id)).await?;
        write.commit().await?;
        Ok(site)
    }

    pub async fn update_site(
        &self,
        owner: &str,
        key: &Key,
        change: SiteChange,
    ) -> Result<Site, StoreError> {
        let mut write = self.begin_write().await?;
        let existing = require(&*write, owner, key).await?;
        // An empty patch changes nothing (clients use it to have the
        // site's records checked again): fine for a managed site too.
        if !matches!(&change, SiteChange::Patch(patch) if *patch == SitePatch::default()) {
            check_unmanaged(&existing)?;
        }
        let id = existing.id;
        let spec = match change {
            SiteChange::Replace(spec) => spec,
            SiteChange::Patch(patch) => patch.apply(load(&*write, owner, &Key::Id(id)).await?),
        };
        save(&write, owner, id, Some(existing), spec, None).await?;
        write.record(owner, kind::SITE, id, "update").await?;
        let site = load(&*write, owner, &Key::Id(id)).await?;
        write.commit().await?;
        Ok(site)
    }

    /// Replaces the routes of a site; the rest of the site stays.
    pub async fn set_routes(
        &self,
        owner: &str,
        key: &Key,
        routes: Vec<Route>,
    ) -> Result<Site, StoreError> {
        let mut write = self.begin_write().await?;
        let existing = require(&*write, owner, key).await?;
        check_unmanaged(&existing)?;
        let id = existing.id;
        let has_origin = existing.origin_http.is_some() || existing.origin_tunnel_id.is_some();
        let json = site_routes_json(has_origin, &routes)?;
        site::ActiveModel {
            id: Set(id),
            routes: Set(json),
            updated_at: Set(now()),
            ..Default::default()
        }
        .update(&*write)
        .await?;
        write.record(owner, kind::SITE, id, "update").await?;
        let site = load(&*write, owner, &Key::Id(id)).await?;
        write.commit().await?;
        Ok(site)
    }

    /// Sets a whole site as a project file (`mycel.jsonc`) describes it,
    /// with its routes when given, and marks it managed by `by`; creates it
    /// when missing (`key` is then its name). True when created. A site the
    /// file leaves as it was is not recorded as changed (edges have nothing
    /// to fetch): only the mark is set. Creating is refused as
    /// [`Store::create_site_within`] refuses it; changing an existing site
    /// is not.
    pub async fn put_project(
        &self,
        owner: &str,
        key: &Key,
        project: SiteProject,
        by: &str,
        defaults: &OwnersConfig,
    ) -> Result<(Site, bool), StoreError> {
        let mut write = self.begin_write().await?;
        let routes = project.routes.as_deref();
        let (id, created) = match find(&*write, owner, key).await? {
            Some(existing) => {
                let id = existing.id;
                let before = assemble(&*write, vec![existing.clone()]).await?.remove(0);
                // Kept routes that send paths to the origin need one, and a managed site
                // cannot change its routes through `PUT .../routes`.
                if routes.is_none() && project.origin.is_none() && routes::to_origin(&before.routes)
                {
                    return Err(StoreError::Conflict(
                        "the site's routes send paths to its origin: give \"routes\" without them \
                         in the file, or keep \"origin\""
                            .into(),
                    ));
                }
                let spec = project.spec(existing.name.clone());
                save(&write, owner, id, Some(existing), spec, routes).await?;
                let after = load(&*write, owner, &Key::Id(id)).await?;
                let unchanged = Site {
                    updated_at: before.updated_at,
                    managed: before.managed.clone(),
                    ..after
                } == before;
                if unchanged {
                    set_managed(&*write, id, Some(by), Some(before.updated_at)).await?;
                } else {
                    set_managed(&*write, id, Some(by), None).await?;
                    write.record(owner, kind::SITE, id, "update").await?;
                }
                (id, false)
            }
            None => {
                let Key::Name(name) = key else {
                    return Err(StoreError::NotFound(format!("no site {key}")));
                };
                check_owner(owner)?;
                check_new_site(&*write, owner, defaults).await?;
                let id = Uuid::new_v4();
                save(&write, owner, id, None, project.spec(name.as_str()), routes).await?;
                set_managed(&*write, id, Some(by), None).await?;
                write.record(owner, kind::SITE, id, "create").await?;
                (id, true)
            }
        };
        let site = load(&*write, owner, &Key::Id(id)).await?;
        write.commit().await?;
        Ok((site, created))
    }

    /// The site is no longer managed by a project file: plain changes work
    /// again. Edges do not carry the mark, so no change is recorded.
    pub async fn clear_managed(&self, owner: &str, key: &Key) -> Result<Site, StoreError> {
        let write = self.begin_write().await?;
        let existing = require(&*write, owner, key).await?;
        set_managed(&*write, existing.id, None, None).await?;
        let site = load(&*write, owner, &Key::Id(existing.id)).await?;
        write.commit().await?;
        Ok(site)
    }

    pub async fn delete_site(&self, owner: &str, key: &Key) -> Result<(), StoreError> {
        let mut write = self.begin_write().await?;
        let existing = require(&*write, owner, key).await?;
        // Recorded while the row is there: its event names the site.
        write
            .record(owner, kind::SITE, existing.id, "delete")
            .await?;
        site_hostname::Entity::delete_many()
            .filter(site_hostname::Column::SiteId.eq(existing.id))
            .exec(&*write)
            .await?;
        let ttl = self.pages_uncommitted_ttl();
        super::pages::delete_site_versions(&*write, owner, existing.id, ttl).await?;
        site::Entity::delete_by_id(existing.id)
            .exec(&*write)
            .await?;
        write.commit().await
    }
}

/// Checks rules and turns them into the stored JSON (`None` for none). A rule
/// equal to one of the `stored` ones is not checked again: it stays as it was.
fn rules_json(list: &[Rule], stored: &[Rule]) -> Result<Option<String>, StoreError> {
    if list.len() > rules::MAX_RULES {
        return Err(StoreError::Invalid(format!(
            "at most {} cache rules per site",
            rules::MAX_RULES
        )));
    }
    for rule in list.iter().filter(|rule| !stored.contains(rule)) {
        rule.check().map_err(StoreError::Invalid)?;
    }
    Ok((!list.is_empty()).then(|| serde_json::to_string(list).expect("rules serialize")))
}

/// Normalizes and checks header rules and turns them into the stored JSON
/// (`None` for none). A rule equal to one of the `stored` ones is not checked
/// again.
fn header_rules_json(
    list: Vec<HeaderRule>,
    stored: &[HeaderRule],
) -> Result<Option<String>, StoreError> {
    if list.len() > headers::MAX_HEADER_RULES {
        return Err(StoreError::Invalid(format!(
            "at most {} header rules per site",
            headers::MAX_HEADER_RULES
        )));
    }
    let list: Vec<HeaderRule> = list.into_iter().map(HeaderRule::normalize).collect();
    for rule in list.iter().filter(|rule| !stored.contains(rule)) {
        rule.check().map_err(StoreError::Invalid)?;
    }
    Ok((!list.is_empty()).then(|| serde_json::to_string(&list).expect("rules serialize")))
}

/// Normalizes and checks access rules and turns them into the stored JSON
/// (`None` for none). A rule equal to one of the `stored` ones is not
/// checked again.
fn access_rules_json(
    list: Vec<AccessRule>,
    stored: &[AccessRule],
) -> Result<Option<String>, StoreError> {
    if list.len() > MAX_ACCESS_RULES {
        return Err(StoreError::Invalid(format!(
            "at most {MAX_ACCESS_RULES} access rules per site"
        )));
    }
    let list: Vec<AccessRule> = list.into_iter().map(AccessRule::normalize).collect();
    for (index, rule) in list.iter().enumerate() {
        if !stored.contains(rule) {
            rule.check().map_err(|error| {
                StoreError::Invalid(format!("access rule {}: {error}", index + 1))
            })?;
        }
    }
    Ok((!list.is_empty()).then(|| serde_json::to_string(&list).expect("rules serialize")))
}

/// The stored fallback origins of a site row, tunnels by ID.
pub(super) fn stored_fallbacks(m: &site::Model) -> Result<Vec<SyncOrigin>, StoreError> {
    parse_stored(m.id, "fallback origins", m.fallback_origins.as_deref())
}

/// The tunnels a site row falls back to.
pub(super) fn fallback_tunnels(m: &site::Model) -> Result<Vec<Uuid>, StoreError> {
    Ok(stored_fallbacks(m)?
        .into_iter()
        .filter_map(|origin| match origin {
            SyncOrigin::Tunnel(id) => Some(id),
            _ => None,
        })
        .collect())
}

/// The sites (of any owner, by name) with tunnel `tunnel_id` among their
/// fallback origins.
pub(super) async fn fallback_users(
    db: &impl ConnectionTrait,
    tunnel_id: Uuid,
) -> Result<Vec<site::Model>, StoreError> {
    let mut users = Vec::new();
    for model in site::Entity::find()
        .filter(site::Column::FallbackOrigins.is_not_null())
        .order_by_asc(site::Column::Name)
        .all(db)
        .await?
    {
        if fallback_tunnels(&model)?.contains(&tunnel_id) {
            users.push(model);
        }
    }
    Ok(users)
}

/// A stored fallback origin as the API shows it (`tunnel_names` by ID).
fn stored_origin(
    site: Uuid,
    stored: SyncOrigin,
    tunnel_names: &HashMap<Uuid, String>,
) -> Result<Origin, StoreError> {
    let authority = |text: String| {
        text.parse::<Authority>().map_err(|err| {
            StoreError::Invalid(format!("site {site}: stored fallback origin: {err}"))
        })
    };
    Ok(match stored {
        SyncOrigin::Http(text) => Origin::Http(authority(text)?),
        SyncOrigin::Https(text) => Origin::Https(authority(text)?),
        SyncOrigin::Tunnel(id) => {
            Origin::Tunnel(tunnel_names.get(&id).cloned().ok_or_else(|| {
                StoreError::Invalid(format!("site {site}: fallback tunnel {id} is gone"))
            })?)
        }
    })
}

/// The ID of `owner`'s tunnel `name`; `Invalid` without one.
async fn owned_tunnel(
    db: &impl ConnectionTrait,
    owner: &str,
    name: &str,
) -> Result<Uuid, StoreError> {
    Ok(tunnel::Entity::find()
        .filter(tunnel::Column::Owner.eq(owner))
        .filter(tunnel::Column::Name.eq(name))
        .one(db)
        .await?
        .ok_or_else(|| StoreError::Invalid(format!("no tunnel named {name}")))?
        .id)
}

/// Checks routes and turns them into the stored JSON (`None` for none).
fn routes_json(list: &[Route]) -> Result<Option<String>, StoreError> {
    routes::check(list).map_err(StoreError::Invalid)?;
    Ok((!list.is_empty()).then(|| serde_json::to_string(list).expect("routes serialize")))
}

/// [`routes_json`] for a site with or without an origin: without one,
/// routes can only send paths to its Pages version.
fn site_routes_json(has_origin: bool, list: &[Route]) -> Result<Option<String>, StoreError> {
    if !has_origin && routes::to_origin(list) {
        return Err(StoreError::Invalid(
            "the site has no origin: routes can only send paths to its Pages version (assets)"
                .into(),
        ));
    }
    routes_json(list)
}

/// Checks redirects and rewrites as a set (against the site's normalized
/// `hostnames`, for the loop check) and turns them into the stored JSON
/// (`None` for none). Stored rules are checked again: the hostnames they
/// are checked against may have changed.
fn path_rules_json(
    redirects: &[Redirect],
    rewrites: &[Rewrite],
    hostnames: &[String],
) -> Result<(Option<String>, Option<String>), StoreError> {
    if redirects.is_empty() && rewrites.is_empty() {
        return Ok((None, None));
    }
    mycel_api::redirects::check(redirects, rewrites, hostnames).map_err(StoreError::Invalid)?;
    Ok((
        (!redirects.is_empty())
            .then(|| serde_json::to_string(redirects).expect("redirects serialize")),
        (!rewrites.is_empty())
            .then(|| serde_json::to_string(rewrites).expect("rewrites serialize")),
    ))
}

/// Refuses a plain change of a site a project file manages.
fn check_unmanaged(site: &site::Model) -> Result<(), StoreError> {
    if site.managed_at.is_some() {
        return Err(StoreError::Conflict(format!(
            "site {} is managed by mycel.jsonc: change the file and deploy, or unlink it",
            site.name
        )));
    }
    Ok(())
}

/// Marks site `id` managed by `by` now, or not managed (`None`);
/// `updated_at`, when given, is set back to it.
async fn set_managed(
    db: &impl ConnectionTrait,
    id: Uuid,
    by: Option<&str>,
    updated_at: Option<i64>,
) -> Result<(), StoreError> {
    site::ActiveModel {
        id: Set(id),
        managed_at: Set(by.map(|_| now())),
        managed_by: Set(by.map(str::to_owned)),
        updated_at: updated_at.map_or(sea_orm::ActiveValue::NotSet, Set),
        ..Default::default()
    }
    .update(db)
    .await?;
    Ok(())
}

/// A JSON column of site `site` (`what` names it in the error); the
/// default when NULL.
pub(super) fn parse_stored<T: DeserializeOwned + Default>(
    site: Uuid,
    what: &str,
    json: Option<&str>,
) -> Result<T, StoreError> {
    json.map_or(Ok(T::default()), |json| {
        serde_json::from_str(json)
            .map_err(|err| StoreError::Invalid(format!("site {site}: stored {what}: {err}")))
    })
}

/// Refuses a new site for a frozen or paused `owner`, or one at its site
/// limit (its own, else `defaults`').
async fn check_new_site(
    db: &impl ConnectionTrait,
    owner: &str,
    defaults: &OwnersConfig,
) -> Result<(), StoreError> {
    super::owners::check_active(db, owner, "no new sites").await?;
    super::limits::check_room(db, owner, Counted::Sites, 1, defaults, false).await
}

/// The site row of `owner`'s `key`, or `NotFound`.
pub(super) async fn require(
    db: &impl ConnectionTrait,
    owner: &str,
    key: &Key,
) -> Result<site::Model, StoreError> {
    find(db, owner, key)
        .await?
        .ok_or_else(|| StoreError::NotFound(format!("no site {key}")))
}

/// The site row of `owner`'s `key`, if there is one.
async fn find(
    db: &impl ConnectionTrait,
    owner: &str,
    key: &Key,
) -> Result<Option<site::Model>, StoreError> {
    let query = site::Entity::find().filter(site::Column::Owner.eq(owner));
    let query = match key {
        Key::Id(id) => query.filter(site::Column::Id.eq(*id)),
        Key::Name(name) => query.filter(site::Column::Name.eq(name.as_str())),
    };
    Ok(query.one(db).await?)
}

async fn load(db: &impl ConnectionTrait, owner: &str, key: &Key) -> Result<Site, StoreError> {
    let model = require(db, owner, key).await?;
    Ok(assemble(db, vec![model]).await?.remove(0))
}

/// Adds hostnames and tunnel names to site rows.
pub(super) async fn assemble(
    db: &impl ConnectionTrait,
    models: Vec<site::Model>,
) -> Result<Vec<Site>, StoreError> {
    if models.is_empty() {
        return Ok(Vec::new());
    }
    let ids: Vec<Uuid> = models.iter().map(|m| m.id).collect();
    let mut hostnames: HashMap<Uuid, Vec<String>> = HashMap::new();
    for row in site_hostname::Entity::find()
        .filter(site_hostname::Column::SiteId.is_in(ids))
        .order_by_asc(site_hostname::Column::Position)
        .all(db)
        .await?
    {
        hostnames.entry(row.site_id).or_default().push(row.hostname);
    }
    let mut fallbacks: HashMap<Uuid, Vec<SyncOrigin>> = HashMap::new();
    for m in &models {
        fallbacks.insert(m.id, stored_fallbacks(m)?);
    }
    let tunnel_ids: Vec<Uuid> = models
        .iter()
        .filter_map(|m| m.origin_tunnel_id)
        .chain(fallbacks.values().flatten().filter_map(|f| match f {
            SyncOrigin::Tunnel(id) => Some(*id),
            _ => None,
        }))
        .collect();
    let tunnel_names: HashMap<Uuid, String> = if tunnel_ids.is_empty() {
        HashMap::new()
    } else {
        tunnel::Entity::find()
            .filter(tunnel::Column::Id.is_in(tunnel_ids))
            .all(db)
            .await?
            .into_iter()
            .map(|t| (t.id, t.name))
            .collect()
    };
    models
        .into_iter()
        .map(|m| {
            let origin = match (&m.origin_http, m.origin_tunnel_id) {
                // No origin: the site serves its Pages version only.
                (None, None) => None,
                (Some(authority), None) => {
                    let authority = authority.parse::<Authority>().map_err(|err| {
                        StoreError::Invalid(format!("site {}: stored origin: {err}", m.id))
                    })?;
                    Some(if m.origin_https {
                        Origin::Https(authority)
                    } else {
                        Origin::Http(authority)
                    })
                }
                (None, Some(tunnel_id)) => Some(Origin::Tunnel(
                    tunnel_names.get(&tunnel_id).cloned().ok_or_else(|| {
                        StoreError::Invalid(format!("site {}: tunnel {tunnel_id} is gone", m.id))
                    })?,
                )),
                (Some(_), Some(_)) => {
                    return Err(StoreError::Invalid(format!(
                        "site {}: stored origin is both a tunnel and an address",
                        m.id
                    )));
                }
            };
            let fallback_origins = fallbacks
                .remove(&m.id)
                .unwrap_or_default()
                .into_iter()
                .map(|stored| stored_origin(m.id, stored, &tunnel_names))
                .collect::<Result<Vec<Origin>, StoreError>>()?;
            let cache_rules = parse_stored(m.id, "cache rules", m.cache_rules.as_deref())?;
            let rules = parse_stored(m.id, "access rules", m.access_rules.as_deref())?;
            let header_rules = parse_stored(m.id, "header rules", m.header_rules.as_deref())?;
            let routes = parse_stored(m.id, "routes", m.routes.as_deref())?;
            let redirects = parse_stored(m.id, "redirects", m.redirects.as_deref())?;
            let rewrites = parse_stored(m.id, "rewrites", m.rewrites.as_deref())?;
            let hsts = parse_stored(m.id, "hsts", m.hsts.as_deref())?;
            // One TLS setting for the origin and the fallbacks, used only when one of
            // them is HTTPS.
            let origin_tls = if any_https(origin.as_ref(), &fallback_origins) {
                parse_stored(m.id, "origin_tls", m.origin_tls.as_deref())?
            } else {
                OriginTls::default()
            };
            Ok(Site {
                cache: m.cache,
                cache_rules,
                header_rules,
                fallback_origins,
                rules,
                hostnames: hostnames.remove(&m.id).unwrap_or_default(),
                origin,
                origin_tls,
                tunnel_id: m.origin_tunnel_id,
                id: m.id,
                owner: m.owner,
                name: m.name,
                owner_hints: m.owner_hints,
                https_redirect: m.https_redirect,
                canonical_hostname: m.canonical_hostname,
                http3: m.http3,
                hsts,
                pages_version: m.pages_version,
                managed: match (m.managed_at, m.managed_by) {
                    (Some(at), Some(by)) => Some(Managed { at, by }),
                    _ => None,
                },
                created_at: m.created_at,
                updated_at: m.updated_at,
                dns01: Vec::new(),
                routes,
                redirects,
                rewrites,
            })
        })
        .collect()
}

/// Checks `spec` and writes the site with ID `id` (`existing` = its current
/// row, or `None` to create it). `routes` replaces the site's routes,
/// checked against the new spec; `None` keeps them.
async fn save(
    write: &Write<'_>,
    owner: &str,
    id: Uuid,
    existing: Option<site::Model>,
    spec: SiteSpec,
    routes: Option<&[Route]>,
) -> Result<(), StoreError> {
    let db = &**write;
    check_entity_name(&spec.name)?;
    #[allow(clippy::type_complexity)]
    let (stored_cache, stored_headers, stored_access, stored_fallback_list): (
        Vec<Rule>,
        Vec<HeaderRule>,
        Vec<AccessRule>,
        Vec<SyncOrigin>,
    ) = match &existing {
        Some(e) => (
            parse_stored(id, "cache rules", e.cache_rules.as_deref())?,
            parse_stored(id, "header rules", e.header_rules.as_deref())?,
            parse_stored(id, "access rules", e.access_rules.as_deref())?,
            stored_fallbacks(e)?,
        ),
        None => Default::default(),
    };
    let hsts = match &spec.hsts {
        None => None,
        Some(hsts) => {
            hsts.check().map_err(StoreError::Invalid)?;
            Some(serde_json::to_string(hsts).expect("hsts serializes"))
        }
    };
    let cache_rules = rules_json(&spec.cache_rules, &stored_cache)?;
    let header_rules = header_rules_json(spec.header_rules, &stored_headers)?;
    let access_rules = access_rules_json(spec.rules, &stored_access)?;
    let hostnames = normalize_hostnames(&spec.hostnames)?;
    let canonical_hostname = spec
        .canonical_hostname
        .as_deref()
        .map(|name| check_canonical(name, &hostnames))
        .transpose()?;
    let (redirects, rewrites) = path_rules_json(&spec.redirects, &spec.rewrites, &hostnames)?;

    let name_taken = site::Entity::find()
        .filter(site::Column::Owner.eq(owner))
        .filter(site::Column::Name.eq(spec.name.as_str()))
        .filter(site::Column::Id.ne(id))
        .one(db)
        .await?;
    if name_taken.is_some() {
        return Err(StoreError::Conflict(format!(
            "a site named {} exists",
            spec.name
        )));
    }
    check_hostnames_free(db, owner, id, &hostnames).await?;

    // A port of `+80` or `0080` loads fine but is refused when written; an
    // origin that stays as stored (a patch of other fields) is let through.
    let unchanged = existing.as_ref().is_some_and(|e| {
        spec.origin
            .as_ref()
            .and_then(Origin::authority)
            .is_some_and(|authority| {
                e.origin_http.as_deref() == Some(authority.as_str())
                    && e.origin_https == matches!(spec.origin, Some(Origin::Https(_)))
            })
    });
    if !unchanged && let Some(origin) = &spec.origin {
        origin.check_port().map_err(StoreError::Invalid)?;
    }
    // The same for fallbacks: a stored one is let through.
    check_fallback_origins_with(spec.origin.as_ref(), &spec.fallback_origins, |fallback| {
        let stored = match fallback {
            Origin::Http(authority) => SyncOrigin::Http(authority.to_string()),
            Origin::Https(authority) => SyncOrigin::Https(authority.to_string()),
            Origin::Tunnel(_) => return true,
        };
        !stored_fallback_list.contains(&stored)
    })
    .map_err(StoreError::Invalid)?;
    // Routes that send paths to the origin need one.
    let routes = match routes {
        Some(routes) => site_routes_json(spec.origin.is_some(), routes)?,
        None => {
            let stored = existing.as_ref().and_then(|e| e.routes.clone());
            if spec.origin.is_none()
                && let Some(stored) = stored.as_deref()
            {
                let routes: Vec<Route> = parse_stored(id, "routes", Some(stored))?;
                if routes::to_origin(&routes) {
                    return Err(StoreError::Conflict(
                        "the site's routes send paths to its origin; change the routes first"
                            .into(),
                    ));
                }
            }
            stored
        }
    };

    let (origin_http, origin_tunnel_id) = match &spec.origin {
        None => (None, None),
        Some(Origin::Http(authority) | Origin::Https(authority)) => {
            (Some(authority.to_string()), None)
        }
        Some(Origin::Tunnel(name)) => (None, Some(owned_tunnel(db, owner, name).await?)),
    };
    // Tunnels by ID, as for the origin: renames follow.
    let mut fallbacks = Vec::with_capacity(spec.fallback_origins.len());
    for fallback in &spec.fallback_origins {
        fallbacks.push(match fallback {
            Origin::Http(authority) => SyncOrigin::Http(authority.to_string()),
            Origin::Https(authority) => SyncOrigin::Https(authority.to_string()),
            Origin::Tunnel(name) => SyncOrigin::Tunnel(owned_tunnel(db, owner, name).await?),
        });
    }
    let fallback_origins = (!fallbacks.is_empty())
        .then(|| serde_json::to_string(&fallbacks).expect("origins serialize"));

    // Only https origins (the origin or a fallback) have TLS settings; NULL
    // when default.
    let origin_https = matches!(spec.origin, Some(Origin::Https(_)));
    let origin_tls = if any_https(spec.origin.as_ref(), &spec.fallback_origins) {
        let tls = spec.origin_tls.checked().map_err(StoreError::Invalid)?;
        (!tls.is_default()).then(|| serde_json::to_string(&tls).expect("origin tls serializes"))
    } else {
        None
    };

    let now = now();
    let model = site::ActiveModel {
        id: Set(id),
        owner: Set(owner.to_owned()),
        name: Set(spec.name),
        origin_http: Set(origin_http),
        origin_https: Set(origin_https),
        origin_tls: Set(origin_tls),
        origin_tunnel_id: Set(origin_tunnel_id),
        fallback_origins: Set(fallback_origins),
        owner_hints: Set(spec.owner_hints),
        cache: Set(spec.cache),
        cache_rules: Set(cache_rules),
        https_redirect: Set(spec.https_redirect),
        canonical_hostname: Set(canonical_hostname),
        header_rules: Set(header_rules),
        access_rules: Set(access_rules),
        http3: Set(spec.http3),
        hsts: Set(hsts),
        // `set_routes` and a project file change them, a site spec never
        // does.
        routes: Set(routes),
        redirects: Set(redirects),
        rewrites: Set(rewrites),
        // Deploys set it (`Store::pages_commit`, `Store::pages_activate`), a site spec never does.
        pages_version: Set(existing.as_ref().and_then(|e| e.pages_version)),
        // `put_project` sets it after the save.
        managed_at: Set(existing.as_ref().and_then(|e| e.managed_at)),
        managed_by: Set(existing.as_ref().and_then(|e| e.managed_by.clone())),
        created_at: Set(existing.as_ref().map_or(now, |e| e.created_at)),
        updated_at: Set(now),
    };
    if existing.is_some() {
        model.update(db).await?;
        site_hostname::Entity::delete_many()
            .filter(site_hostname::Column::SiteId.eq(id))
            .exec(db)
            .await?;
    } else {
        model.insert(db).await?;
    }
    site_hostname::Entity::insert_many(hostnames.into_iter().enumerate().map(
        |(position, hostname)| site_hostname::ActiveModel {
            hostname: Set(hostname),
            site_id: Set(id),
            position: Set(i32::try_from(position).unwrap_or(i32::MAX)),
        },
    ))
    .exec(db)
    .await?;
    Ok(())
}

/// The canonical hostname normalized; it must be one of the site's
/// (normalized) exact hostnames.
fn check_canonical(name: &str, hostnames: &[String]) -> Result<String, StoreError> {
    let name = normalize_hostname(name).map_err(StoreError::Invalid)?;
    if name.starts_with("*.") {
        return Err(StoreError::Invalid(format!(
            "canonical hostname {name}: a wildcard cannot be canonical"
        )));
    }
    if !hostnames.contains(&name) {
        return Err(StoreError::Invalid(format!(
            "canonical hostname {name} is not one of the site's hostnames; add it, or change or \
             remove the canonical hostname first"
        )));
    }
    Ok(name)
}

/// Lowercase, checked, without duplicates; at least one.
fn normalize_hostnames(hostnames: &[String]) -> Result<Vec<String>, StoreError> {
    if hostnames.is_empty() {
        return Err(StoreError::Invalid(
            "a site needs at least one hostname".into(),
        ));
    }
    let mut normalized: Vec<String> = Vec::with_capacity(hostnames.len());
    for host in hostnames {
        let host = normalize_hostname(host).map_err(StoreError::Invalid)?;
        if !normalized.contains(&host) {
            normalized.push(host);
        }
    }
    Ok(normalized)
}

/// Fails if another site (of any owner) has one of `hostnames`. Another
/// owner's site is not named.
async fn check_hostnames_free(
    db: &impl ConnectionTrait,
    owner: &str,
    site_id: Uuid,
    hostnames: &[String],
) -> Result<(), StoreError> {
    let taken = site_hostname::Entity::find()
        .filter(site_hostname::Column::Hostname.is_in(hostnames.iter().map(String::as_str)))
        .filter(site_hostname::Column::SiteId.ne(site_id))
        .one(db)
        .await?;
    let Some(taken) = taken else {
        return Ok(());
    };
    let other = site::Entity::find_by_id(taken.site_id).one(db).await?;
    Err(StoreError::Conflict(match other {
        Some(other) if other.owner == owner => {
            format!("{} already belongs to site {}", taken.hostname, other.name)
        }
        _ => format!("{} is already in use", taken.hostname),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{DEFAULT_OWNER, testing};

    /// No node defaults: sites and tunnels unlimited.
    const NO_DEFAULTS: OwnersConfig = OwnersConfig {
        max_sites: None,
        max_tunnels: None,
    };

    #[tokio::test]
    async fn routes_are_set_kept_and_synced() {
        use mycel_api::types::RouteTarget;

        use crate::store::Snapshot;

        let route = |path: &str, target| Route {
            path: path.into(),
            target,
        };
        for test in testing::all().await {
            let store = &test.store;
            let owner = DEFAULT_OWNER;
            let key = Key::Name("web".into());
            let site = store
                .create_site(
                    owner,
                    testing::site_spec("web", &["web.example.com"], "http://10.0.0.1:80"),
                )
                .await
                .unwrap();
            assert!(site.routes.is_empty());

            let list = vec![
                route("/api/*", RouteTarget::Origin),
                route("/", RouteTarget::Assets),
            ];
            let before = store.version().await.unwrap();
            let site = store.set_routes(owner, &key, list.clone()).await.unwrap();
            assert_eq!(site.routes, list);
            assert_eq!(store.get_site(owner, &key).await.unwrap().routes, list);
            assert!(store.version().await.unwrap() > before);

            // The sync carries them, and the disk copy keeps them.
            let id = store.store_id().to_owned();
            let update = store.sync_since(Some(&id), before).await.unwrap().unwrap();
            assert_eq!(update.sites[0].routes, list);
            let snapshot = Snapshot::default().apply(store.sync_full().await.unwrap());
            assert_eq!(snapshot.site("web.example.com").unwrap().routes, list);
            let back = Snapshot::default().apply(snapshot.to_update());
            assert_eq!(back.site("web.example.com").unwrap().routes, list);

            // A bad list is refused and changes nothing.
            for bad in [
                vec![route("api/*", RouteTarget::Origin)],
                vec![route("/x", RouteTarget::Unknown)],
                vec![route("/x", RouteTarget::Origin); 101],
            ] {
                let err = store.set_routes(owner, &key, bad).await.unwrap_err();
                assert!(matches!(err, StoreError::Invalid(_)), "{err}");
            }
            let err = store
                .set_routes(owner, &Key::Name("none".into()), Vec::new())
                .await
                .unwrap_err();
            assert!(matches!(err, StoreError::NotFound(_)), "{err}");
            assert_eq!(store.get_site(owner, &key).await.unwrap().routes, list);

            // A patch and a replace of the site keep them.
            let patch = SitePatch {
                cache: Some(false),
                ..Default::default()
            };
            let site = store
                .update_site(owner, &key, SiteChange::Patch(patch))
                .await
                .unwrap();
            assert_eq!(site.routes, list);
            let mut replace = testing::site_spec("web", &["web.example.com"], "http://10.0.0.2:80");
            replace.cache = true;
            let site = store
                .update_site(owner, &key, SiteChange::Replace(replace))
                .await
                .unwrap();
            assert_eq!(site.routes, list);

            let site = store.set_routes(owner, &key, Vec::new()).await.unwrap();
            assert!(site.routes.is_empty());
        }
    }

    #[tokio::test]
    async fn origin_ports_are_checked_on_write() {
        for test in testing::all().await {
            let store = &test.store;
            let owner = DEFAULT_OWNER;
            for bad in ["http://origin.invalid:+80", "http://origin.invalid:0080"] {
                let err = store
                    .create_site(owner, testing::site_spec("web", &["web.example.com"], bad))
                    .await
                    .unwrap_err();
                assert!(matches!(err, StoreError::Invalid(_)), "{bad}: {err}");
                assert!(err.to_string().contains("bad port"), "{err}");
            }
            let site = store
                .create_site(
                    owner,
                    testing::site_spec("web", &["web.example.com"], "http://origin.invalid:80"),
                )
                .await
                .unwrap();
            let key = Key::Name("web".into());

            // Replace and patch reach the check too.
            let bad = testing::site_spec("web", &["web.example.com"], "http://origin.invalid:0080");
            let err = store
                .update_site(owner, &key, SiteChange::Replace(bad))
                .await
                .unwrap_err();
            assert!(matches!(err, StoreError::Invalid(_)), "{err}");
            let patch = SitePatch {
                origin: Some(Some("http://origin.invalid:+80".parse().unwrap())),
                ..Default::default()
            };
            let err = store
                .update_site(owner, &key, SiteChange::Patch(patch))
                .await
                .unwrap_err();
            assert!(matches!(err, StoreError::Invalid(_)), "{err}");
            assert_eq!(store.get_site(owner, &key).await.unwrap(), site);

            // A site stored with such a port loads, and a patch of something
            // else works.
            site::ActiveModel {
                id: Set(site.id),
                origin_http: Set(Some("origin.invalid:0080".into())),
                ..Default::default()
            }
            .update(store.db())
            .await
            .unwrap();
            let loaded = store.get_site(owner, &key).await.unwrap();
            assert_eq!(
                loaded.origin.as_ref().unwrap().to_string(),
                "http://origin.invalid:0080"
            );
            assert_eq!(store.list_sites(owner).await.unwrap().len(), 1);
            let patch = SitePatch {
                cache: Some(false),
                ..Default::default()
            };
            let patched = store
                .update_site(owner, &key, SiteChange::Patch(patch))
                .await
                .unwrap();
            assert_eq!(
                patched.origin.as_ref().unwrap().to_string(),
                "http://origin.invalid:0080"
            );
            // Another scheme is a changed origin: checked.
            let https =
                testing::site_spec("web", &["web.example.com"], "https://origin.invalid:0080");
            let err = store
                .update_site(owner, &key, SiteChange::Replace(https))
                .await
                .unwrap_err();
            assert!(matches!(err, StoreError::Invalid(_)), "{err}");
        }
    }

    #[tokio::test]
    async fn stored_rules_are_not_rechecked() {
        let stars = format!("/{}", "*/".repeat(9));
        let cache_json = format!(r#"[{{"path":"{stars}","action":{{"ttl":60}}}}]"#);
        let header_json = format!(r#"[{{"path":"{stars}","set":{{"x-a":"b"}}}}]"#);
        for test in testing::all().await {
            let store = &test.store;
            let owner = DEFAULT_OWNER;
            let site = store
                .create_site(
                    owner,
                    testing::site_spec("web", &["web.example.com"], "http://origin.invalid:80"),
                )
                .await
                .unwrap();
            let key = Key::Name("web".into());
            site::ActiveModel {
                id: Set(site.id),
                cache_rules: Set(Some(cache_json.clone())),
                header_rules: Set(Some(header_json.clone())),
                ..Default::default()
            }
            .update(store.db())
            .await
            .unwrap();
            let loaded = store.get_site(owner, &key).await.unwrap();
            assert_eq!(loaded.cache_rules.len(), 1);
            assert_eq!(loaded.header_rules.len(), 1);

            // Patching something else keeps them.
            let patch = SitePatch {
                cache: Some(false),
                ..Default::default()
            };
            let patched = store
                .update_site(owner, &key, SiteChange::Patch(patch))
                .await
                .unwrap();
            assert_eq!(patched.cache_rules, loaded.cache_rules);
            assert_eq!(patched.header_rules, loaded.header_rules);

            // A new rule with that many stars is still refused.
            let mut replace =
                testing::site_spec("web", &["web.example.com"], "http://origin.invalid:80");
            replace.cache_rules = loaded.cache_rules.clone();
            replace.header_rules = loaded.header_rules.clone();
            replace.cache_rules.push(Rule {
                path: format!("/a{stars}"),
                action: loaded.cache_rules[0].action,
            });
            let err = store
                .update_site(owner, &key, SiteChange::Replace(replace))
                .await
                .unwrap_err();
            assert!(matches!(err, StoreError::Invalid(_)), "{err}");
            let mut replace =
                testing::site_spec("web", &["web.example.com"], "http://origin.invalid:80");
            replace.header_rules = loaded.header_rules.clone();
            replace.header_rules[0].path = format!("/a{stars}");
            let err = store
                .update_site(owner, &key, SiteChange::Replace(replace))
                .await
                .unwrap_err();
            assert!(matches!(err, StoreError::Invalid(_)), "{err}");
        }
    }

    /// Fallback origins and access rules through the store, the sync, the
    /// edge's snapshot and project files; checked on every write.
    #[tokio::test]
    async fn fallbacks_and_access_rules() {
        use mycel_api::types::{AccessAction, OriginVerify, Rate};

        use crate::store::{Snapshot, Target};

        for test in testing::all().await {
            let store = &test.store;
            let owner = DEFAULT_OWNER;
            let (spare, _) = store.create_tunnel(owner, "spare").await.unwrap();
            store.create_tunnel("other", "theirs").await.unwrap();
            let mut web = testing::site_spec("web", &["web.example.com"], "http://10.0.0.1:80");
            web.fallback_origins = vec![
                "tunnel:spare".parse().unwrap(),
                "https://backup.example.com".parse().unwrap(),
            ];
            // Applies to the https fallback although the origin is http.
            web.origin_tls.verify = OriginVerify::None;
            let mut limit = AccessRule::new("/login", AccessAction::RateLimit);
            limit.rate = Some("10/min".parse::<Rate>().unwrap());
            limit.methods = vec!["post".into()];
            let mut block = AccessRule::new("*", AccessAction::Block);
            block.ips = vec!["203.0.113.9/24".into()];
            web.rules = vec![limit, block];
            let site = store.create_site(owner, web.clone()).await.unwrap();
            assert_eq!(site.fallback_origins, web.fallback_origins);
            assert_eq!(site.origin_tls.verify, OriginVerify::None);
            assert_eq!(site.rules[0].methods, ["POST"], "normalized");
            assert_eq!(site.rules[1].ips, ["203.0.113.0/24"]);
            let key = Key::Name("web".into());
            assert_eq!(store.get_site(owner, &key).await.unwrap(), site);

            // Synced with the tunnel by ID; the snapshot resolves both.
            let update = store.sync_full().await.unwrap();
            let synced = &update.sites[0];
            assert_eq!(
                synced.fallback_origins,
                [
                    SyncOrigin::Tunnel(spare.id),
                    SyncOrigin::Https("backup.example.com".into())
                ]
            );
            assert_eq!(synced.origin_tls.verify, OriginVerify::None);
            assert_eq!(synced.rules, site.rules);
            let snapshot = Snapshot::default().apply(update);
            let edge = snapshot.site("web.example.com").unwrap();
            let fallbacks = [
                Target::Tunnel(spare.id),
                Target::Https {
                    authority: "backup.example.com".parse().unwrap(),
                    tls: site.origin_tls.clone(),
                },
            ];
            assert_eq!(edge.fallbacks, fallbacks);
            assert_eq!(&*edge.rules, site.rules.as_slice());
            // The edge's disk copy keeps them, the TLS settings too.
            let back = Snapshot::default().apply(snapshot.to_update());
            let again = back.site("web.example.com").unwrap();
            assert_eq!(again.fallbacks, fallbacks);
            assert_eq!(again.rules, edge.rules);

            // A patch of something else keeps them.
            let patch = SitePatch {
                cache: Some(false),
                ..Default::default()
            };
            let patched = store
                .update_site(owner, &key, SiteChange::Patch(patch))
                .await
                .unwrap();
            assert_eq!(patched.fallback_origins, site.fallback_origins);
            assert_eq!(patched.rules, site.rules);
            assert_eq!(patched.origin_tls, site.origin_tls);

            // Refused, changing nothing.
            let tunnel_web = |fallbacks: &[&str]| {
                let mut spec = testing::site_spec("web", &["web.example.com"], "tunnel:spare");
                spec.fallback_origins = fallbacks.iter().map(|f| f.parse().unwrap()).collect();
                SiteChange::Replace(spec)
            };
            for (change, why) in [
                (tunnel_web(&["tunnel:spare"]), "the site's origin"),
                (tunnel_web(&["http://a.b", "http://a.b"]), "twice"),
                (
                    tunnel_web(&[
                        "http://a.b",
                        "http://c.d",
                        "http://e.f",
                        "http://g.h",
                        "http://i.j",
                    ]),
                    "at most 4",
                ),
                (tunnel_web(&["tunnel:nope"]), "no tunnel named nope"),
                // Another owner's tunnel is unknown here.
                (tunnel_web(&["tunnel:theirs"]), "no tunnel named theirs"),
                (tunnel_web(&["http://a.b:0080"]), "bad port"),
                (
                    SiteChange::Patch(SitePatch {
                        origin: Some(None),
                        ..Default::default()
                    }),
                    "without an origin",
                ),
                (
                    SiteChange::Patch(SitePatch {
                        rules: Some(vec![AccessRule::new("/x", AccessAction::RateLimit)]),
                        ..Default::default()
                    }),
                    "access rule 1: ",
                ),
                (
                    SiteChange::Patch(SitePatch {
                        rules: Some(vec![AccessRule::new("/x", AccessAction::Block); 101]),
                        ..Default::default()
                    }),
                    "at most 100 access rules",
                ),
            ] {
                let err = store.update_site(owner, &key, change).await.unwrap_err();
                assert!(matches!(err, StoreError::Invalid(_)), "{why}: {err}");
                assert!(err.to_string().contains(why), "{why}: {err}");
            }
            assert_eq!(store.get_site(owner, &key).await.unwrap(), patched);

            // `[]` clears them; NULL in the store.
            let patch = SitePatch {
                fallback_origins: Some(Vec::new()),
                rules: Some(Vec::new()),
                ..Default::default()
            };
            let cleared = store
                .update_site(owner, &key, SiteChange::Patch(patch))
                .await
                .unwrap();
            assert!(cleared.fallback_origins.is_empty() && cleared.rules.is_empty());
            // With no https origin left the TLS settings go.
            assert!(cleared.origin_tls.is_default());
            let row = find(store.db(), owner, &key).await.unwrap().unwrap();
            assert_eq!((row.fallback_origins, row.access_rules), (None, None));

            // A project file sets them, and leaves them out to clear them.
            let project: SiteProject = serde_json::from_str(
                r#"{"hostnames": ["docs.example.com"], "origin": "tunnel:spare",
                    "fallback_origins": ["http://10.0.0.2:80"],
                    "rules": [{"path": "/admin/*", "countries": ["xx"], "action": "block"}]}"#,
            )
            .unwrap();
            let docs = Key::Name("docs".into());
            let (site, created) = store
                .put_project(owner, &docs, project, "local", &NO_DEFAULTS)
                .await
                .unwrap();
            assert!(created);
            assert_eq!(site.fallback_origins[0].to_string(), "http://10.0.0.2:80");
            assert_eq!(site.rules[0].countries, ["XX"]);
            let project: SiteProject = serde_json::from_str(
                r#"{"hostnames": ["docs.example.com"], "origin": "tunnel:spare"}"#,
            )
            .unwrap();
            let (site, _) = store
                .put_project(owner, &docs, project, "local", &NO_DEFAULTS)
                .await
                .unwrap();
            assert!(site.fallback_origins.is_empty() && site.rules.is_empty());
            // Without an origin, fallbacks are refused there too.
            let project: SiteProject = serde_json::from_str(
                r#"{"hostnames": ["docs.example.com"], "fallback_origins": ["http://10.0.0.2:80"]}"#,
            )
            .unwrap();
            let err = store
                .put_project(owner, &docs, project, "local", &NO_DEFAULTS)
                .await
                .unwrap_err();
            assert!(err.to_string().contains("without an origin"), "{err}");
        }
    }

    /// A stored fallback with a port the write check refuses (`0080`) stays
    /// through changes of other fields, like the origin does.
    #[tokio::test]
    async fn stored_fallback_ports_are_not_rechecked() {
        let test = testing::sqlite().await;
        let store = &test.store;
        let owner = DEFAULT_OWNER;
        let key = Key::Name("web".into());
        let mut web = testing::site_spec("web", &["web.example.com"], "http://10.0.0.1:80");
        web.fallback_origins = vec!["http://10.0.0.2:8080".parse().unwrap()];
        let site = store.create_site(owner, web).await.unwrap();
        site::ActiveModel {
            id: Set(site.id),
            fallback_origins: Set(Some(r#"[{"http":"10.0.0.2:0080"}]"#.into())),
            ..Default::default()
        }
        .update(store.db())
        .await
        .unwrap();
        let patch = SitePatch {
            cache: Some(false),
            ..Default::default()
        };
        let site = store
            .update_site(owner, &key, SiteChange::Patch(patch))
            .await
            .unwrap();
        assert_eq!(site.fallback_origins[0].to_string(), "http://10.0.0.2:0080");
        // A new one with such a port is refused.
        let patch = SitePatch {
            fallback_origins: Some(vec!["http://10.0.0.3:0080".parse().unwrap()]),
            ..Default::default()
        };
        let err = store
            .update_site(owner, &key, SiteChange::Patch(patch))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("bad port"), "{err}");
    }

    #[tokio::test]
    async fn https_origins_keep_their_tls() {
        use mycel_api::types::OriginVerify;

        use crate::store::{Snapshot, Target};

        for test in testing::all().await {
            let store = &test.store;
            let owner = DEFAULT_OWNER;
            let mut https =
                testing::site_spec("web", &["web.example.com"], "https://origin.example.com");
            https.origin_tls = OriginTls {
                verify: OriginVerify::None,
                server_name: Some("Inner.Example.com.".into()),
            };
            let site = store.create_site(owner, https.clone()).await.unwrap();
            assert_eq!(
                site.origin.as_ref().unwrap().to_string(),
                "https://origin.example.com"
            );
            assert_eq!(site.origin_tls.verify, OriginVerify::None);
            assert_eq!(
                site.origin_tls.server_name.as_deref(),
                Some("inner.example.com")
            );
            let key = Key::Name("web".into());
            assert_eq!(store.get_site(owner, &key).await.unwrap(), site);

            // Sync and the edge's snapshot carry both.
            let update = store.sync_full().await.unwrap();
            assert_eq!(update.sites[0].origin_tls, site.origin_tls);
            let snapshot = Snapshot::default().apply(update);
            let target = Target::Https {
                authority: "origin.example.com".parse().unwrap(),
                tls: site.origin_tls.clone(),
            };
            assert_eq!(snapshot.site("web.example.com").unwrap().target, target);
            let back = Snapshot::default().apply(snapshot.to_update());
            assert_eq!(back.site("web.example.com").unwrap().target, target);

            // Default settings are stored as NULL; a bad name is refused.
            https.origin_tls = OriginTls::default();
            let site = store
                .update_site(owner, &key, SiteChange::Replace(https.clone()))
                .await
                .unwrap();
            assert!(site.origin_tls.is_default());
            https.origin_tls.server_name = Some("*.example.com".into());
            assert!(matches!(
                store
                    .update_site(owner, &key, SiteChange::Replace(https.clone()))
                    .await,
                Err(StoreError::Invalid(_))
            ));
            // Other origins ignore them.
            let mut http = testing::site_spec("web", &["web.example.com"], "http://10.0.0.1:80");
            http.origin_tls = https.origin_tls;
            let site = store
                .update_site(owner, &key, SiteChange::Replace(http))
                .await
                .unwrap();
            assert!(site.origin_tls.is_default());
        }
    }

    #[tokio::test]
    async fn sites_crud() {
        for test in testing::all().await {
            let store = &test.store;
            let owner = DEFAULT_OWNER;
            let mut changes = store.subscribe();
            let site = store
                .create_site(
                    owner,
                    testing::site_spec(
                        "blog",
                        &["Blog.Example.com.", "blog.example.com"],
                        "http://10.0.0.5:8080",
                    ),
                )
                .await
                .unwrap();
            assert_eq!(site.hostnames, ["blog.example.com"]);
            assert_eq!(
                site.origin.as_ref().unwrap().to_string(),
                "http://10.0.0.5:8080"
            );
            assert!(changes.has_changed().unwrap(), "{:?}", store.backend());
            changes.mark_unchanged();

            assert_eq!(
                store
                    .get_site(owner, &Key::Name("blog".into()))
                    .await
                    .unwrap(),
                site
            );
            assert_eq!(
                store.get_site(owner, &Key::Id(site.id)).await.unwrap(),
                site
            );
            assert!(matches!(
                store.get_site("other", &Key::Id(site.id)).await,
                Err(StoreError::NotFound(_))
            ));

            for (bad, why) in [
                (
                    testing::site_spec("blog", &["x.example.com"], "http://a.b"),
                    "name",
                ),
                (
                    testing::site_spec("b2", &["blog.example.com"], "http://a.b"),
                    "hostname",
                ),
                (testing::site_spec("b2", &[], "http://a.b"), "no hostname"),
                (
                    testing::site_spec("b2", &["localhost"], "http://a.b"),
                    "bad hostname",
                ),
                (
                    testing::site_spec("b2", &["x.example.com"], "tunnel:nope"),
                    "tunnel",
                ),
                (
                    testing::site_spec(
                        &Uuid::new_v4().to_string(),
                        &["x.example.com"],
                        "http://a.b",
                    ),
                    "uuid name",
                ),
            ] {
                assert!(store.create_site(owner, bad).await.is_err(), "{why}");
            }
            let err = store
                .create_site(
                    "someone",
                    testing::site_spec("blog", &["blog.example.com"], "http://a.b"),
                )
                .await
                .unwrap_err();
            assert_eq!(err.to_string(), "blog.example.com is already in use");
            store
                .create_site(
                    "someone",
                    testing::site_spec("blog", &["other.example.com"], "http://a.b"),
                )
                .await
                .expect("names are per owner");

            let patched = store
                .update_site(
                    owner,
                    &Key::Name("blog".into()),
                    SiteChange::Patch(SitePatch {
                        hostnames: Some(vec![
                            "*.blog.example.com".into(),
                            "blog.example.com".into(),
                        ]),
                        owner_hints: Some(Some(false)),
                        ..Default::default()
                    }),
                )
                .await
                .unwrap();
            assert_eq!(patched.id, site.id);
            assert_eq!(patched.name, "blog");
            assert_eq!(
                patched.hostnames,
                ["*.blog.example.com", "blog.example.com"]
            );
            assert_eq!(patched.owner_hints, Some(false));
            assert_eq!(patched.created_at, site.created_at);

            let replaced = store
                .update_site(
                    owner,
                    &Key::Id(site.id),
                    SiteChange::Replace(testing::site_spec(
                        "weblog",
                        &["blog.example.com"],
                        "http://a.b:81",
                    )),
                )
                .await
                .unwrap();
            assert_eq!(replaced.name, "weblog");
            assert_eq!(replaced.owner_hints, None);
            assert_eq!(store.list_sites(owner).await.unwrap(), [replaced]);

            store
                .delete_site(owner, &Key::Name("weblog".into()))
                .await
                .unwrap();
            assert!(matches!(
                store.delete_site(owner, &Key::Name("weblog".into())).await,
                Err(StoreError::NotFound(_))
            ));
            assert!(store.list_sites(owner).await.unwrap().is_empty());
            assert!(store.version().await.unwrap() >= 4);
        }
    }

    #[tokio::test]
    async fn an_unchanged_project_keeps_updated_at() {
        for test in testing::all().await {
            let store = &test.store;
            let owner = DEFAULT_OWNER;
            let key = Key::Name("web".into());
            let project: SiteProject = serde_json::from_str(
                r#"{"hostnames": ["Web.Example.com"], "origin": "http://10.0.0.1:80",
                    "routes": [{"path": "/api/*", "target": "origin"}],
                    "redirects": [{"source": "/old/*", "destination": "/new/:splat"}],
                    "rewrites": [{"source": "/app/*", "destination": "/index.html"}],
                    "fallback_origins": ["http://10.0.0.2:80"],
                    "rules": [{"path": "/login", "methods": ["post"], "ips": ["203.0.113.9/24"],
                               "countries": ["xx"], "action": "rate_limit",
                               "rate": {"requests": 10, "period": 60}}]}"#,
            )
            .unwrap();
            let (site, created) = store
                .put_project(owner, &key, project.clone(), "local", &NO_DEFAULTS)
                .await
                .unwrap();
            assert!(created);
            site::ActiveModel {
                id: Set(site.id),
                updated_at: Set(1),
                managed_at: Set(Some(1)),
                ..Default::default()
            }
            .update(store.db())
            .await
            .unwrap();
            let version = store.version().await.unwrap();

            let (site, created) = store
                .put_project(owner, &key, project.clone(), "ci", &NO_DEFAULTS)
                .await
                .unwrap();
            assert!(!created);
            assert_eq!(site.updated_at, 1);
            let managed = site.managed.unwrap();
            assert!(managed.at > 1);
            assert_eq!(managed.by, "ci");
            assert_eq!(store.version().await.unwrap(), version);

            let mut changed = project.clone();
            changed.cache = false;
            let (site, _) = store
                .put_project(owner, &key, changed, "ci", &NO_DEFAULTS)
                .await
                .unwrap();
            assert!(site.updated_at > 1);
            assert!(store.version().await.unwrap() > version);

            // Changed rules alone are a change too.
            let version = store.version().await.unwrap();
            let mut changed = project;
            changed.cache = false;
            changed.rewrites.clear();
            let (site, _) = store
                .put_project(owner, &key, changed, "ci", &NO_DEFAULTS)
                .await
                .unwrap();
            assert!(site.rewrites.is_empty());
            assert_eq!(site.redirects.len(), 1);
            assert!(store.version().await.unwrap() > version);
        }
    }

    #[tokio::test]
    async fn redirects_are_set_kept_and_cleared() {
        use mycel_api::types::{Redirect, Rewrite};

        for test in testing::all().await {
            let store = &test.store;
            let owner = DEFAULT_OWNER;
            let key = Key::Name("web".into());
            let redirects = vec![Redirect {
                source: "/old/*".into(),
                destination: "/new/:splat".into(),
                permanent: false,
                status: Some(301),
            }];
            let rewrites = vec![Rewrite {
                source: "/app/*".into(),
                destination: "/index.html".into(),
            }];
            let spec = SiteSpec {
                redirects: redirects.clone(),
                rewrites: rewrites.clone(),
                ..testing::site_spec("web", &["web.example.com"], "http://10.0.0.1:80")
            };
            let site = store.create_site(owner, spec).await.unwrap();
            assert_eq!(site.redirects, redirects);
            assert_eq!(site.rewrites, rewrites);
            assert_eq!(store.get_site(owner, &key).await.unwrap(), site);

            // A patch that does not mention them keeps them.
            let patch = SitePatch {
                cache: Some(false),
                ..Default::default()
            };
            let site = store
                .update_site(owner, &key, SiteChange::Patch(patch))
                .await
                .unwrap();
            assert_eq!(site.redirects, redirects);
            assert_eq!(site.rewrites, rewrites);

            // Empty lists clear them (stored as NULL).
            let patch = SitePatch {
                redirects: Some(Vec::new()),
                rewrites: Some(Vec::new()),
                ..Default::default()
            };
            let site = store
                .update_site(owner, &key, SiteChange::Patch(patch))
                .await
                .unwrap();
            assert!(site.redirects.is_empty() && site.rewrites.is_empty());
            let row = site::Entity::find_by_id(site.id)
                .one(store.db())
                .await
                .unwrap()
                .unwrap();
            assert_eq!((row.redirects, row.rewrites), (None, None));
        }
    }

    #[test]
    fn patch_tells_null_from_absent() {
        let patch: SitePatch = serde_json::from_str(r#"{"owner_hints": null}"#).unwrap();
        assert_eq!(patch.owner_hints, Some(None));
        let patch: SitePatch = serde_json::from_str("{}").unwrap();
        assert_eq!(patch.owner_hints, None);
        assert_eq!(patch.canonical_hostname, None);
        let patch: SitePatch = serde_json::from_str(r#"{"canonical_hostname": null}"#).unwrap();
        assert_eq!(patch.canonical_hostname, Some(None));
        let patch: SitePatch =
            serde_json::from_str(r#"{"canonical_hostname": "example.com"}"#).unwrap();
        assert_eq!(patch.canonical_hostname, Some(Some("example.com".into())));
        assert!(serde_json::from_str::<SitePatch>(r#"{"nme": "x"}"#).is_err());
    }
}
