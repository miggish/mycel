//! Reading what edges serve as [`SyncUpdate`]s: everything, or what changed
//! since a version (from the change log).

use std::collections::{HashMap, HashSet};

use sea_orm::{ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, QueryOrder, QuerySelect};
use uuid::Uuid;

use super::{
    Snapshot, Store, StoreError,
    entity::{
        acme_challenge, ca, change, meta, owner_state, retired_zone_cert, site, site_cert,
        site_hostname, tunnel, zone, zone_cert,
    },
    kind,
    listeners::load_listeners,
    now, parse_hostnames,
    sites::parse_stored,
};
use crate::sync::{
    OriginTls, SyncCas, SyncCert, SyncChallenge, SyncOrigin, SyncRetiredZoneCert, SyncSite,
    SyncTunnel, SyncUpdate, SyncZone, SyncZoneCert,
};

/// `meta` key of the store's random ID.
pub(super) const STORE_ID: &str = "store_id";
/// Beyond this many changed entities a full update is cheaper.
const MAX_DELTA: usize = 500;
/// Change rows read for one delta at most.
const MAX_CHANGE_ROWS: u64 = 5000;

/// What to load for a delta.
#[derive(Default)]
struct Changed {
    sites: HashSet<Uuid>,
    tunnels: HashSet<Uuid>,
    certs: HashSet<Uuid>,
    zones: HashSet<Uuid>,
    retired: HashSet<Uuid>,
    challenges: bool,
    listeners: bool,
    branding: bool,
}

impl Store {
    /// Everything edges serve, as of (at least) the returned version.
    pub async fn snapshot(&self) -> Result<Snapshot, StoreError> {
        Ok(Snapshot::default().apply(self.sync_full().await?))
    }

    /// The whole config.
    pub async fn sync_full(&self) -> Result<SyncUpdate, StoreError> {
        // The version first: a change after it shows up as a newer version.
        let version = self.version().await?;
        let db = self.db();
        let sites = load_sites(db, None).await?;
        let tunnels = load_tunnels(db, None).await?;
        let certs = load_certs(db, None).await?;
        let zones = load_zones(db, None).await?;
        let retired_zone_certs = load_retired(db, None).await?;
        Ok(SyncUpdate {
            store_id: self.store_id().to_owned(),
            version,
            full: true,
            cas: load_cas(db).await?,
            sites,
            tunnels,
            certs,
            zones,
            retired_zone_certs,
            challenges: Some(load_challenges(db).await?),
            edges: Some(load_listeners(db).await?),
            branding: self.branding().await?,
            ..SyncUpdate::default()
        })
    }

    /// What changed since `since` in store `store_id`; `None` when nothing
    /// did. A full update when the edge has nothing yet, comes from another
    /// store, is ahead of this one, or is too far behind.
    pub async fn sync_since(
        &self,
        store_id: Option<&str>,
        since: i64,
    ) -> Result<Option<SyncUpdate>, StoreError> {
        let version = self.version().await?;
        let same_store = store_id == Some(self.store_id());
        if !same_store || since <= 0 || since > version {
            let mut update = self.sync_full().await?;
            update.purge_all = true;
            return Ok(Some(update));
        }
        if since == version {
            return Ok(None);
        }
        let replay = self.purges_since(store_id, since).await?;
        let db = self.db();
        let rows = change::Entity::find()
            .filter(change::Column::Version.gt(since))
            .filter(change::Column::Version.lte(version))
            .order_by_asc(change::Column::Version)
            .limit(MAX_CHANGE_ROWS)
            .all(db)
            .await?;
        if rows.len() as u64 >= MAX_CHANGE_ROWS {
            return Ok(Some(self.sync_full().await?.with_purges(replay)));
        }
        let mut changed = Changed::default();
        for row in &rows {
            match row.kind.as_str() {
                kind::SITE => {
                    changed.sites.insert(row.entity_id);
                }
                kind::TUNNEL => {
                    changed.tunnels.insert(row.entity_id);
                }
                kind::CERT => {
                    changed.certs.insert(row.entity_id);
                }
                kind::ZONE => {
                    changed.zones.insert(row.entity_id);
                }
                kind::RETIRED_ZONE_CERT => {
                    changed.retired.insert(row.entity_id);
                }
                kind::CHALLENGE => changed.challenges = true,
                kind::LISTENER => changed.listeners = true,
                kind::BRANDING => changed.branding = true,
                // In every update anyway.
                kind::CA => {}
                // From `cache_purges`.
                kind::PURGE => {}
                other => tracing::debug!(kind = other, "change kind edges do not need"),
            }
        }
        let entities = changed.sites.len()
            + changed.tunnels.len()
            + changed.certs.len()
            + changed.zones.len()
            + changed.retired.len();
        if entities > MAX_DELTA {
            return Ok(Some(self.sync_full().await?.with_purges(replay)));
        }

        let sites = load_sites(db, Some(&changed.sites)).await?;
        let gone_sites = gone(&changed.sites, &sites, |s| s.id);
        let tunnels = load_tunnels(db, Some(&changed.tunnels)).await?;
        let gone_tunnels = gone(&changed.tunnels, &tunnels, |t| t.id);
        let certs = load_certs(db, Some(&changed.certs)).await?;
        let gone_certs = gone(&changed.certs, &certs, |c| c.site_id);
        let zones = load_zones(db, Some(&changed.zones)).await?;
        let gone_zones = gone(&changed.zones, &zones, |z| z.id);
        let retired_zone_certs = load_retired(db, Some(&changed.retired)).await?;
        let gone_retired_zone_certs = gone(&changed.retired, &retired_zone_certs, |r| r.zone_id);
        let challenges = match changed.challenges {
            true => Some(load_challenges(db).await?),
            false => None,
        };
        let edges = match changed.listeners {
            true => Some(load_listeners(db).await?),
            false => None,
        };
        let branding = match changed.branding {
            true => self.branding().await?,
            false => None,
        };
        Ok(Some(
            SyncUpdate {
                store_id: self.store_id().to_owned(),
                version,
                full: false,
                cas: load_cas(db).await?,
                sites,
                tunnels,
                certs,
                challenges,
                edges,
                gone_sites,
                gone_tunnels,
                gone_certs,
                purges: Vec::new(),
                purge_all: false,
                zones,
                gone_zones,
                retired_zone_certs,
                gone_retired_zone_certs,
                branding,
            }
            .with_purges(replay),
        ))
    }
}

/// The IDs in `changed` that the rows loaded for them lack: deleted.
fn gone<T>(changed: &HashSet<Uuid>, found: &[T], id: impl Fn(&T) -> Uuid) -> Vec<Uuid> {
    let found: HashSet<Uuid> = found.iter().map(id).collect();
    changed.difference(&found).copied().collect()
}

/// The store's ID, created on first open. Several API nodes may open a new
/// Postgres store at once: the first insert wins, everyone reads it back.
pub(super) async fn ensure_store_id(db: &impl ConnectionTrait) -> Result<String, StoreError> {
    if let Some(row) = meta::Entity::find_by_id(STORE_ID.to_owned())
        .one(db)
        .await?
    {
        return Ok(row.value);
    }
    let _ = meta::Entity::insert(meta::ActiveModel {
        key: sea_orm::Set(STORE_ID.to_owned()),
        value: sea_orm::Set(Uuid::new_v4().to_string()),
    })
    .exec(db)
    .await;
    meta::Entity::find_by_id(STORE_ID.to_owned())
        .one(db)
        .await?
        .map(|row| row.value)
        .ok_or_else(|| StoreError::Invalid("cannot create the store ID".into()))
}

async fn load_cas(db: &impl ConnectionTrait) -> Result<Option<SyncCas>, StoreError> {
    let mut rows: HashMap<String, String> = ca::Entity::find()
        .all(db)
        .await?
        .into_iter()
        .map(|row| (row.name, row.cert_pem))
        .collect();
    Ok(match (rows.remove("edge"), rows.remove("tunnel")) {
        (Some(edge_ca_pem), Some(tunnel_ca_pem)) => Some(SyncCas {
            edge_ca_pem,
            tunnel_ca_pem,
        }),
        _ => None,
    })
}

/// Sites (all, or those in `ids`) with their hostnames in order.
async fn load_sites(
    db: &impl ConnectionTrait,
    ids: Option<&HashSet<Uuid>>,
) -> Result<Vec<SyncSite>, StoreError> {
    if ids.is_some_and(HashSet::is_empty) {
        return Ok(Vec::new());
    }
    let mut query = site::Entity::find();
    let mut hostname_query = site_hostname::Entity::find();
    if let Some(ids) = ids {
        query = query.filter(site::Column::Id.is_in(ids.iter().copied()));
        hostname_query =
            hostname_query.filter(site_hostname::Column::SiteId.is_in(ids.iter().copied()));
    }
    let mut hostnames: HashMap<Uuid, Vec<(i32, String)>> = HashMap::new();
    for row in hostname_query.all(db).await? {
        hostnames
            .entry(row.site_id)
            .or_default()
            .push((row.position, row.hostname));
    }
    let paused: HashSet<String> = owner_state::Entity::find()
        .filter(owner_state::Column::State.eq(owner_state::PAUSED))
        .all(db)
        .await?
        .into_iter()
        .map(|row| row.owner)
        .collect();
    let mut sites = Vec::new();
    for m in query.order_by_asc(site::Column::Id).all(db).await? {
        let origin = match (m.origin_http, m.origin_tunnel_id) {
            (_, Some(tunnel_id)) => Some(SyncOrigin::Tunnel(tunnel_id)),
            (Some(authority), None) if m.origin_https => Some(SyncOrigin::Https(authority)),
            (Some(authority), None) => Some(SyncOrigin::Http(authority)),
            // Pages only.
            (None, None) => None,
        };
        let fallback_origins: Vec<SyncOrigin> =
            parse_stored(m.id, "fallback origins", m.fallback_origins.as_deref())?;
        // One TLS setting for the origin and the fallbacks, used only when one of
        // them is HTTPS.
        let any_https = origin
            .iter()
            .chain(&fallback_origins)
            .any(|o| matches!(o, SyncOrigin::Https(_)));
        let origin_tls = if any_https {
            parse_stored(m.id, "origin_tls", m.origin_tls.as_deref())?
        } else {
            OriginTls::default()
        };
        let mut names = hostnames.remove(&m.id).unwrap_or_default();
        names.sort();
        sites.push(SyncSite {
            id: m.id,
            name: m.name,
            hostnames: names.into_iter().map(|(_, h)| h).collect(),
            origin,
            origin_tls,
            owner_hints: m.owner_hints,
            cache: m.cache,
            cache_rules: parse_stored(m.id, "cache rules", m.cache_rules.as_deref())?,
            https_redirect: m.https_redirect,
            canonical_hostname: m.canonical_hostname,
            header_rules: parse_stored(m.id, "header rules", m.header_rules.as_deref())?,
            fallback_origins,
            rules: parse_stored(m.id, "access rules", m.access_rules.as_deref())?,
            http3: m.http3,
            hsts: parse_stored(m.id, "hsts", m.hsts.as_deref())?,
            routes: parse_stored(m.id, "routes", m.routes.as_deref())?,
            redirects: parse_stored(m.id, "redirects", m.redirects.as_deref())?,
            rewrites: parse_stored(m.id, "rewrites", m.rewrites.as_deref())?,
            pages: m.pages_version,
            paused: paused.contains(&m.owner),
            owner: m.owner,
        });
    }
    Ok(sites)
}

async fn load_tunnels(
    db: &impl ConnectionTrait,
    ids: Option<&HashSet<Uuid>>,
) -> Result<Vec<SyncTunnel>, StoreError> {
    if ids.is_some_and(HashSet::is_empty) {
        return Ok(Vec::new());
    }
    let mut query = tunnel::Entity::find();
    if let Some(ids) = ids {
        query = query.filter(tunnel::Column::Id.is_in(ids.iter().copied()));
    }
    Ok(query
        .order_by_asc(tunnel::Column::Id)
        .all(db)
        .await?
        .into_iter()
        .map(|t| SyncTunnel {
            id: t.id,
            owner: t.owner,
            name: t.name,
            enabled: t.enabled,
        })
        .collect())
}

/// Issued certificates (all, or of the sites in `ids`).
async fn load_certs(
    db: &impl ConnectionTrait,
    ids: Option<&HashSet<Uuid>>,
) -> Result<Vec<SyncCert>, StoreError> {
    if ids.is_some_and(HashSet::is_empty) {
        return Ok(Vec::new());
    }
    let mut query = site_cert::Entity::find();
    if let Some(ids) = ids {
        query = query.filter(site_cert::Column::SiteId.is_in(ids.iter().copied()));
    }
    Ok(query
        .order_by_asc(site_cert::Column::SiteId)
        .all(db)
        .await?
        .into_iter()
        .filter_map(|row| {
            Some(SyncCert {
                site_id: row.site_id,
                hostnames: parse_hostnames(&row.hostnames),
                cert_pem: row.cert_pem?,
                key_pem: row.key_pem?,
            })
        })
        .collect())
}

/// Zones (all, or those in `ids`) with their issued certificates.
async fn load_zones(
    db: &impl ConnectionTrait,
    ids: Option<&HashSet<Uuid>>,
) -> Result<Vec<SyncZone>, StoreError> {
    if ids.is_some_and(HashSet::is_empty) {
        return Ok(Vec::new());
    }
    let mut query = zone::Entity::find();
    let mut cert_query = zone_cert::Entity::find();
    if let Some(ids) = ids {
        query = query.filter(zone::Column::Id.is_in(ids.iter().copied()));
        cert_query = cert_query.filter(zone_cert::Column::ZoneId.is_in(ids.iter().copied()));
    }
    let mut certs: HashMap<Uuid, SyncZoneCert> = cert_query
        .all(db)
        .await?
        .into_iter()
        .filter_map(|row| {
            let cert = SyncZoneCert {
                hostnames: parse_hostnames(&row.hostnames),
                cert_pem: row.cert_pem?,
                key_pem: row.key_pem?,
            };
            Some((row.zone_id, cert))
        })
        .collect();
    Ok(query
        .order_by_asc(zone::Column::Id)
        .all(db)
        .await?
        .into_iter()
        .map(|row| SyncZone {
            id: row.id,
            cert: certs.remove(&row.id),
            name: row.name,
            owner: row.owner,
            enabled: row.enabled,
        })
        .collect())
}

/// Retired certificates of deleted zones (all, or those in `ids`) that
/// have not expired.
async fn load_retired(
    db: &impl ConnectionTrait,
    ids: Option<&HashSet<Uuid>>,
) -> Result<Vec<SyncRetiredZoneCert>, StoreError> {
    if ids.is_some_and(HashSet::is_empty) {
        return Ok(Vec::new());
    }
    let mut query =
        retired_zone_cert::Entity::find().filter(retired_zone_cert::Column::NotAfter.gt(now()));
    if let Some(ids) = ids {
        query = query.filter(retired_zone_cert::Column::ZoneId.is_in(ids.iter().copied()));
    }
    Ok(query
        .order_by_asc(retired_zone_cert::Column::ZoneId)
        .all(db)
        .await?
        .into_iter()
        .map(|row| SyncRetiredZoneCert {
            zone_id: row.zone_id,
            name: row.name,
            owner: row.owner,
            cert: SyncZoneCert {
                hostnames: parse_hostnames(&row.hostnames),
                cert_pem: row.cert_pem,
                key_pem: row.key_pem,
            },
        })
        .collect())
}

async fn load_challenges(
    db: &impl ConnectionTrait,
) -> Result<HashMap<String, SyncChallenge>, StoreError> {
    Ok(acme_challenge::Entity::find()
        .filter(acme_challenge::Column::ExpiresAt.gte(now()))
        .all(db)
        .await?
        .into_iter()
        .map(|m| {
            (
                m.token,
                SyncChallenge {
                    key_authorization: m.key_authorization,
                    expires_at: m.expires_at,
                },
            )
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use crate::store::{DEFAULT_OWNER, Key, SitePatch, ZoneSpec, testing};

    /// HTTP/3 and HSTS go through the store, the sync, the snapshot and the
    /// edge's disk copy; left out when default, they read back as the defaults.
    #[tokio::test]
    async fn http3_and_hsts_sync() {
        use mycel_api::types::Hsts;

        for test in testing::all().await {
            let store = &test.store;
            let hsts = Hsts {
                max_age: 31_536_000,
                include_subdomains: true,
                preload: true,
            };
            store
                .create_site(
                    DEFAULT_OWNER,
                    mycel_api::types::SiteSpec {
                        http3: false,
                        hsts: Some(hsts.clone()),
                        ..testing::site_spec("a", &["a.test"], "http://10.0.0.1:80")
                    },
                )
                .await
                .unwrap();
            store
                .create_site(
                    DEFAULT_OWNER,
                    testing::site_spec("b", &["b.test"], "http://10.0.0.1:80"),
                )
                .await
                .unwrap();
            let full = store.sync_full().await.unwrap();
            let (a, b) = (&full.sites[0], &full.sites[1]);
            let (a, b) = if a.name == "a" { (a, b) } else { (b, a) };
            assert!(!a.http3 && a.hsts.as_ref() == Some(&hsts));
            assert!(b.http3 && b.hsts.is_none());

            // Omitted on the wire when default.
            let json = serde_json::to_value(b).unwrap();
            assert!(json.get("http3").is_none() && json.get("hsts").is_none());
            let json = serde_json::to_value(a).unwrap();
            assert_eq!(json["http3"], false);
            assert_eq!(json["hsts"]["max_age"], 31_536_000);

            let snapshot = crate::store::Snapshot::default().apply(full.clone());
            let edge = snapshot.site("a.test").unwrap();
            assert!(!edge.http3);
            assert_eq!(
                edge.hsts.as_ref().unwrap(),
                "max-age=31536000; includeSubDomains; preload"
            );
            let edge = snapshot.site("b.test").unwrap();
            assert!(edge.http3 && edge.hsts.is_none());
            // The disk copy keeps the settings.
            assert_eq!(snapshot.to_update().sites, full.sites);
            let text = serde_json::to_string(&snapshot.to_update()).unwrap();
            let back: crate::sync::SyncUpdate = serde_json::from_str(&text).unwrap();
            assert_eq!(back.sites, full.sites);
        }
    }

    /// The branding goes out in full updates, and in a delta only when it
    /// changed since the edge's version.
    #[tokio::test]
    async fn branding_syncs() {
        use crate::store::Branding;

        for test in testing::all().await {
            let store = &test.store;
            let id = store.store_id().to_owned();
            assert_eq!(store.sync_full().await.unwrap().branding, None);

            store
                .set_branding("Example CDN", Some("https://help.example.com"))
                .await
                .unwrap();
            let branding = Branding {
                operator: "Example CDN".into(),
                help_url: Some("https://help.example.com".into()),
            };
            let full = store.sync_full().await.unwrap();
            assert_eq!(full.branding.as_ref(), Some(&branding));
            let snapshot = crate::store::Snapshot::default().apply(full);
            assert_eq!(snapshot.branding(), Some(&branding));
            // The disk copy keeps it.
            assert_eq!(snapshot.to_update().branding.as_ref(), Some(&branding));
            assert_eq!(store.snapshot().await.unwrap().branding(), Some(&branding));

            // Same values again: nothing to send.
            store
                .set_branding("Example CDN", Some("https://help.example.com"))
                .await
                .unwrap();
            assert!(
                store
                    .sync_since(Some(&id), snapshot.version)
                    .await
                    .unwrap()
                    .is_none()
            );

            // Other changes carry no branding.
            store.create_tunnel(DEFAULT_OWNER, "t").await.unwrap();
            let delta = store
                .sync_since(Some(&id), snapshot.version)
                .await
                .unwrap()
                .unwrap();
            assert!(!delta.full && delta.branding.is_none());
            let snapshot = snapshot.apply(delta);
            assert_eq!(snapshot.branding(), Some(&branding));

            // A change arrives as a delta and replaces the old one.
            store.set_branding("Other", None).await.unwrap();
            let delta = store
                .sync_since(Some(&id), snapshot.version)
                .await
                .unwrap()
                .unwrap();
            assert!(!delta.full);
            let other = Branding {
                operator: "Other".into(),
                help_url: None,
            };
            assert_eq!(delta.branding.as_ref(), Some(&other));
            assert_eq!(snapshot.apply(delta).branding(), Some(&other));
        }
    }

    #[tokio::test]
    async fn deltas_add_up_to_the_full_config() {
        for test in testing::all().await {
            let store = &test.store;
            let id = store.store_id().to_owned();
            store.create_tunnel(DEFAULT_OWNER, "t").await.unwrap();
            let a = store
                .create_site(
                    DEFAULT_OWNER,
                    testing::site_spec("a", &["a.test"], "tunnel:t"),
                )
                .await
                .unwrap();
            let full = store.sync_full().await.unwrap();
            assert!(full.full && full.cas.is_none());
            let mut snapshot = crate::store::Snapshot::default().apply(full);
            assert!(
                store
                    .sync_since(Some(&id), snapshot.version)
                    .await
                    .unwrap()
                    .is_none()
            );

            // A hostname moves from a to b; a tunnel comes and goes; CAs.
            store
                .update_site(
                    DEFAULT_OWNER,
                    &Key::Id(a.id),
                    crate::store::SiteChange::Patch(SitePatch {
                        hostnames: Some(vec!["other.test".into()]),
                        ..SitePatch::default()
                    }),
                )
                .await
                .unwrap();
            store
                .create_site(
                    DEFAULT_OWNER,
                    testing::site_spec("b", &["a.test"], "http://10.0.0.1:80"),
                )
                .await
                .unwrap();
            store.create_tunnel(DEFAULT_OWNER, "gone").await.unwrap();
            store
                .delete_tunnel(DEFAULT_OWNER, &Key::Name("gone".into()))
                .await
                .unwrap();
            store.init_cas().await.unwrap();
            store
                .open_challenges(
                    DEFAULT_OWNER,
                    a.id,
                    &[("tok".into(), "ka".into())],
                    crate::store::now() + 60,
                )
                .await
                .unwrap();

            // A zone with a certificate, and one that comes and goes.
            let zone = |owner: &str| ZoneSpec {
                owner: owner.into(),
                enabled: None,
            };
            store
                .put_zone("a.test", &zone(DEFAULT_OWNER))
                .await
                .unwrap();
            let zone_id = store.zones().await.unwrap()[0].id;
            let names = ["a.test".to_owned(), "*.a.test".to_owned()];
            let (pem, key) = testing::cert(&["a.test", "*.a.test"], 2000, 3000);
            store
                .install_zone_cert(DEFAULT_OWNER, zone_id, &names, &pem, &key, 0)
                .await
                .unwrap();
            store.put_zone("gone.test", &zone("x")).await.unwrap();
            store.delete_zone("gone.test").await.unwrap();

            let delta = store
                .sync_since(Some(&id), snapshot.version)
                .await
                .unwrap()
                .unwrap();
            assert!(!delta.full);
            assert_eq!(delta.gone_tunnels.len(), 1);
            assert_eq!(delta.zones.len(), 1);
            assert!(delta.zones[0].cert.is_some());
            assert_eq!(delta.gone_zones.len(), 1);
            assert!(delta.cas.is_some());
            snapshot = snapshot.apply(delta);
            assert_eq!(snapshot.site("a.test").unwrap().name, "b");
            assert_eq!(snapshot.site("other.test").unwrap().name, "a");
            assert_eq!(snapshot.challenge("tok"), Some("ka"));
            assert_eq!(snapshot.zone_cert_count(), 1);
            let fresh = store.snapshot().await.unwrap();
            assert_eq!(snapshot.to_update(), fresh.to_update());

            // The zone deleted and put again for another owner: its certificate
            // leaves the zone and is retired for the old owner.
            store.delete_zone("a.test").await.unwrap();
            store.put_zone("a.test", &zone("other")).await.unwrap();
            let delta = store
                .sync_since(Some(&id), snapshot.version)
                .await
                .unwrap()
                .unwrap();
            assert_eq!((delta.zones.len(), delta.gone_zones.len()), (1, 1));
            assert!(delta.zones[0].cert.is_none());
            assert_eq!(delta.retired_zone_certs.len(), 1);
            assert_eq!(delta.retired_zone_certs[0].zone_id, zone_id);
            assert_eq!(delta.retired_zone_certs[0].owner, DEFAULT_OWNER);
            snapshot = snapshot.apply(delta);
            assert_eq!(snapshot.zone_cert_count(), 0);
            assert_eq!(snapshot.retired_zone_cert_count(), 1);
            let full = store.sync_full().await.unwrap();
            assert_eq!(full.retired_zone_certs.len(), 1);
            assert_eq!(
                snapshot.to_update(),
                store.snapshot().await.unwrap().to_update()
            );

            // Expired and dropped: gone at the edge too.
            store.prune_retired_zone_certs(i64::MAX).await.unwrap();
            let delta = store
                .sync_since(Some(&id), snapshot.version)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(delta.gone_retired_zone_certs, [zone_id]);
            assert!(delta.retired_zone_certs.is_empty() && !delta.is_empty());
            snapshot = snapshot.apply(delta);
            assert_eq!(snapshot.retired_zone_cert_count(), 0);
            assert!(
                store
                    .sync_full()
                    .await
                    .unwrap()
                    .retired_zone_certs
                    .is_empty()
            );
            assert_eq!(
                snapshot.to_update(),
                store.snapshot().await.unwrap().to_update()
            );

            // Deleting a site drops it and its hostnames.
            store
                .delete_site(DEFAULT_OWNER, &Key::Name("b".into()))
                .await
                .unwrap();
            let delta = store
                .sync_since(Some(&id), snapshot.version)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(delta.gone_sites.len(), 1);
            assert!(delta.zones.is_empty() && delta.gone_zones.is_empty());
            snapshot = snapshot.apply(delta);
            assert!(snapshot.site("a.test").is_none());
            assert_eq!(
                snapshot.to_update(),
                store.snapshot().await.unwrap().to_update()
            );

            // Another store, nothing yet, or ahead: everything.
            for (store_id, since) in [(Some("other"), snapshot.version), (Some(&*id), 0)] {
                assert!(
                    store
                        .sync_since(store_id, since)
                        .await
                        .unwrap()
                        .unwrap()
                        .full
                );
            }
            let ahead = store
                .sync_since(Some(&id), snapshot.version + 10)
                .await
                .unwrap()
                .unwrap();
            assert!(ahead.full);
        }
    }
}
