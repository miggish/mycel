//! Zones: DNS zones the DNS operator reports (name and owner), each with one
//! certificate for the zone and its wildcard (`*.<zone>`). Such a certificate
//! serves the sites of the zone's owner whose names are the zone or one label
//! under it ([`serving_zone`], used by the edges' SNI, the certificate status
//! and the issuer). Changes to a zone or its certificate record a `zone`
//! change, so every edge picks them up.
//!
//! A deleted zone's certificate is kept as a retired one until it expires
//! (`retired_zone_cert` changes): the edges serve it to the old owner's
//! sites under the zone's name ([`retired_serves`]) while such a site has
//! no unexpired certificate of its own and no zone's certificate serves the
//! name, so deleting a zone leaves no TLS gap while the issuer orders the
//! sites' own. Retired certificates never spare a site its own order. A
//! zone moved to another owner ([`Store::move_owned`]) keeps its ID and
//! certificate; the old owner gets a retired copy the same way.
//!
//! Which certificate the edges serve for a name is [`served_cert`]; the
//! certificate status asks it too, for the names a zone's or a deleted
//! zone's certificate serves only as a fallback.

use std::{collections::HashMap, net::IpAddr};

use mycel_api::types::events::{
    CertFailed, CertIssued,
    kinds::{CERT_FAILED, CERT_ISSUED},
};
pub use mycel_api::types::{Zone, ZoneCertStatus, ZonePatch, ZoneServed, ZoneSpec};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, QueryOrder, Set,
};
use uuid::Uuid;

use super::{
    Retry, Store, StoreError, Write, cert_validity,
    certs::{cert_event, cert_rows},
    check_owner, covers,
    entity::{retired_zone_cert, zone, zone_cert},
    kind, now, parse_hostnames,
};
use crate::sites::normalize_hostname;

/// A zone as the store keeps it (the API shows a [`Zone`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneRow {
    pub id: Uuid,
    /// Lower case, without the trailing dot.
    pub name: String,
    pub owner: String,
    /// The per-zone switch.
    pub enabled: bool,
    pub created_at: i64,
    pub updated_at: i64,
}

impl From<zone::Model> for ZoneRow {
    fn from(m: zone::Model) -> Self {
        Self {
            id: m.id,
            name: m.name,
            owner: m.owner,
            enabled: m.enabled,
            created_at: m.created_at,
            updated_at: m.updated_at,
        }
    }
}

/// A zone's certificate and the issuer's bookkeeping for it (as
/// [`super::SiteCert`] for sites).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneCert {
    pub zone_id: Uuid,
    /// The names the certificate covers (empty before the first one).
    pub hostnames: Vec<String>,
    /// Certificate chain, leaf first.
    pub cert_pem: Option<String>,
    pub key_pem: Option<String>,
    /// Unix seconds.
    pub not_after: Option<i64>,
    /// Failed attempts in a row.
    pub failures: i32,
    pub last_error: Option<String>,
    /// Unix seconds; 0 = as soon as the issuer looks.
    pub next_attempt_at: i64,
    pub updated_at: i64,
}

cert_rows!(zone_cert, zone_id, ZoneCert);

/// The zone whose certificate may serve `host` (lower case) of a site of
/// `owner`; `zone_owner` gives the owner of a zone name, `None` for a name
/// that is not a zone. The zone is the closest one holding `host` (`host`
/// itself or a parent; switched off zones count too, so a subzone never
/// falls back to its parent); it serves only when `host` is the zone or one
/// label under it, and the site has the zone's owner. A wildcard hostname
/// `*.example.com` counts as one label under `example.com`.
///
/// Returns the zone's name (a part of `host`). Only `host` and its parent
/// need a look: a closest zone further up is too far anyway.
pub fn serving_zone<'h, 'z>(
    host: &'h str,
    owner: &str,
    zone_owner: impl Fn(&str) -> Option<&'z str>,
) -> Option<&'h str> {
    let (zone, zone_owner) =
        zone_candidates(host).find_map(|name| Some((name, zone_owner(name)?)))?;
    (zone_owner == owner).then_some(zone)
}

/// Whether the retired certificate of the deleted zone `retired`, whose
/// owner was `retired_owner`, may serve `host` (lower case) of a site of
/// `owner`: the site has the old owner, and the deleted zone would still
/// be the closest one holding `host` under [`serving_zone`]'s rule, with
/// `is_zone` saying which names are zones now. A new zone of the same name
/// (of any owner) does not stop it for the old owner's sites; a new subzone
/// does. Once a new zone of the old owner has its own certificate, that one
/// wins in SNI (see [`served_cert`]).
pub fn retired_serves(
    host: &str,
    owner: &str,
    retired: &str,
    retired_owner: &str,
    is_zone: impl Fn(&str) -> bool,
) -> bool {
    owner == retired_owner
        && zone_candidates(host).find(|name| *name == retired || is_zone(name)) == Some(retired)
}

/// A certificate as the edges weigh it for a TLS handshake
/// ([`served_cert`]): the edge's loaded certificate, or the store's row for
/// the certificate status.
pub trait WeighedCert {
    /// Whether the certificate names exactly `name` (`*.example.com`
    /// included).
    fn names(&self, name: &str) -> bool;

    /// Expiry of the leaf (Unix seconds); `None` (unreadable) counts as
    /// expired.
    fn expiry(&self) -> Option<i64>;

    /// Whether it covers `host` (see [`covers`]).
    fn covers(&self, host: &str) -> bool {
        covers(|name| self.names(name), host)
    }

    /// Not expired at `now`.
    fn fresh(&self, now: i64) -> bool {
        self.expiry().is_some_and(|not_after| now < not_after)
    }
}

/// Where the certificate the edges serve for a name comes from
/// ([`served_cert`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Served<'a, C> {
    /// The site's own.
    Site(&'a C),
    /// The zone's (`zone` is its name).
    Zone { zone: &'a str, cert: &'a C },
    /// A deleted zone's (`zone` is its name).
    Retired { zone: &'a str, cert: &'a C },
}

impl<'a, C> Served<'a, C> {
    pub fn cert(&self) -> &'a C {
        match *self {
            Self::Site(cert) | Self::Zone { cert, .. } | Self::Retired { cert, .. } => cert,
        }
    }
}

/// The certificate the edges serve for `host` (lower case) of a site of
/// `owner`, the one choice for SNI and the certificate status. `own` is the
/// site's certificate; `zone` gives a zone by name (its owner and its
/// certificate, if any); `retired` are the deleted zones' certificates (name,
/// owner when deleted, certificate).
///
/// Candidates are the site's certificate and that of the zone
/// [`serving_zone`] gives for `host` and `owner` (switched off or not: it
/// serves until the site has a newer one), each only if it covers `host`
/// (`host` itself, or the wildcard of its parent). If either has not
/// expired, the unexpired one that expires last serves, the site's on a
/// tie.
///
/// Otherwise an unexpired retired certificate that covers `host` and that
/// [`retired_serves`] allows serves, the one expiring last if there are
/// several. It stands in only until the site has its own.
///
/// Otherwise the site's certificate serves if it covers `host`, even when
/// it has expired.
pub fn served_cert<'a, C: WeighedCert>(
    host: &'a str,
    owner: &str,
    own: Option<&'a C>,
    zone: impl Fn(&str) -> Option<(&'a str, Option<&'a C>)>,
    retired: impl IntoIterator<Item = (&'a str, &'a str, &'a C)>,
    now: i64,
) -> Option<Served<'a, C>> {
    let own = own.filter(|c| c.covers(host));
    let zone_cert = serving_zone(host, owner, |name| Some(zone(name)?.0))
        .and_then(|name| Some((name, zone(name)?.1?)))
        .filter(|(_, c)| c.covers(host));
    let fresh_own = own.filter(|c| c.fresh(now));
    let fresh_zone = zone_cert.filter(|(_, c)| c.fresh(now));
    let pick = match (fresh_own, fresh_zone) {
        (Some(own), Some((_, zone))) if zone.expiry() <= own.expiry() => Some(Served::Site(own)),
        (_, Some((name, cert))) => Some(Served::Zone { zone: name, cert }),
        (Some(own), None) => Some(Served::Site(own)),
        (None, None) => None,
    };
    pick.or_else(|| {
        retired
            .into_iter()
            .filter(|(name, retired_owner, cert)| {
                retired_serves(host, owner, name, retired_owner, |n| zone(n).is_some())
                    && cert.covers(host)
                    && cert.fresh(now)
            })
            .reduce(|best, r| {
                if r.2.expiry() > best.2.expiry() {
                    r
                } else {
                    best
                }
            })
            .map(|(name, _, cert)| Served::Retired { zone: name, cert })
    })
    .or(own.map(Served::Site))
}

/// The names that may be the zone of `host`, closest first: `host` and its
/// parent; for `*.example.com` only `example.com`.
pub(super) fn zone_candidates(host: &str) -> impl Iterator<Item = &str> {
    let (closest, parent) = match host.strip_prefix("*.") {
        Some(base) => (base, None),
        None => (host, host.split_once('.').map(|(_, parent)| parent)),
    };
    [Some(closest), parent].into_iter().flatten()
}

/// Whether a zone's certificate is live: installed, and before the last
/// sixth of its lifetime (half of the issuer's renewal window of a third).
/// A live certificate serves the zone's sites, which then need none of
/// their own. Unreadable certificates are not live.
pub fn zone_cert_live(cert_pem: Option<&str>, now: i64) -> bool {
    cert_pem
        .and_then(|pem| cert_validity(pem).ok())
        .is_some_and(|(not_before, not_after)| now < not_after - (not_after - not_before) / 6)
}

/// A zone name as stored: lower case, without the trailing dot, checked
/// like a hostname; no wildcard, no IP address, at least two labels.
pub fn normalize_zone(name: &str) -> Result<String, StoreError> {
    let bad = |why: &str| Err(StoreError::Invalid(format!("bad zone {name:?}: {why}")));
    let normalized = match normalize_hostname(name) {
        Ok(normalized) => normalized,
        Err(err) => return Err(StoreError::Invalid(err.replacen("hostname", "zone", 1))),
    };
    if normalized.split('.').any(|label| label == "*") {
        return bad("a zone cannot be a wildcard");
    }
    if normalized.parse::<IpAddr>().is_ok() {
        return bad("a zone cannot be an IP address");
    }
    Ok(normalized)
}

/// Every zone with its certificate row, by name: [`serving_zone`] over the
/// store's zones.
#[derive(Debug, Clone, Default)]
pub struct ZoneIndex {
    zones: HashMap<String, ZoneRow>,
    certs: HashMap<Uuid, ZoneCert>,
}

impl ZoneIndex {
    pub fn new(zones: Vec<ZoneRow>, certs: HashMap<Uuid, ZoneCert>) -> Self {
        Self {
            zones: zones.into_iter().map(|z| (z.name.clone(), z)).collect(),
            certs,
        }
    }

    /// The zone whose certificate may serve `host` of a site of `owner`
    /// ([`serving_zone`]).
    pub fn serving(&self, host: &str, owner: &str) -> Option<&ZoneRow> {
        let name = serving_zone(host, owner, |n| self.zones.get(n).map(|z| z.owner.as_str()))?;
        self.zones.get(name)
    }

    /// The zone named `name` (normalized), of any owner.
    pub fn named(&self, name: &str) -> Option<&ZoneRow> {
        self.zones.get(name)
    }

    /// The certificate row of a zone.
    pub fn cert(&self, zone_id: Uuid) -> Option<&ZoneCert> {
        self.certs.get(&zone_id)
    }

    /// The zones, in no order.
    pub fn zones(&self) -> impl Iterator<Item = &ZoneRow> {
        self.zones.values()
    }

    /// The zone and certificate that take over `host` of a site of
    /// `owner`, so that the name needs no certificate of the site's own:
    /// the serving zone ([`ZoneIndex::serving`]) is switched on, and its
    /// certificate is live ([`zone_cert_live`]), covers `host` and
    /// serves at the edges ([`ZoneCert::serves_at_edge`]: its key loads, so
    /// a certificate the edges skip spares no site its own). The issuer's
    /// suppression and the certificate status
    /// ([`super::CertStatus::zone_served`]) both ask this. A switched-off
    /// zone's certificate may still serve in SNI (as a fallback,
    /// [`served_cert`]), but it does not count here.
    pub fn serving_cert(&self, host: &str, owner: &str, now: i64) -> Option<(&ZoneRow, &ZoneCert)> {
        let zone = self.serving(host, owner).filter(|zone| zone.enabled)?;
        let cert = self.certs.get(&zone.id)?;
        let takes_over = zone_cert_live(cert.cert_pem.as_deref(), now)
            && covers(|c| cert.hostnames.iter().any(|n| n == c), host)
            && cert.serves_at_edge(now);
        takes_over.then_some((zone, cert))
    }
}

/// The certificate of a deleted zone, kept until it expires (see the
/// module docs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetiredZoneCert {
    /// The deleted zone's ID.
    pub zone_id: Uuid,
    pub name: String,
    /// The zone's owner when it was deleted.
    pub owner: String,
    pub hostnames: Vec<String>,
    /// Unix seconds.
    pub not_after: i64,
    pub retired_at: i64,
}

impl Store {
    /// Every zone, by name.
    pub async fn zones(&self) -> Result<Vec<ZoneRow>, StoreError> {
        Ok(zone::Entity::find()
            .order_by_asc(zone::Column::Name)
            .all(self.db())
            .await?
            .into_iter()
            .map(ZoneRow::from)
            .collect())
    }

    /// Every zone's certificate row, by zone ID.
    pub async fn zone_certs(&self) -> Result<HashMap<Uuid, ZoneCert>, StoreError> {
        Ok(zone_cert::Entity::find()
            .all(self.db())
            .await?
            .into_iter()
            .map(|m| (m.zone_id, ZoneCert::from(m)))
            .collect())
    }

    /// Every zone with its certificate, for [`serving_zone`] lookups.
    pub async fn zone_index(&self) -> Result<ZoneIndex, StoreError> {
        Ok(ZoneIndex::new(
            self.zones().await?,
            self.zone_certs().await?,
        ))
    }

    /// Every owner's zones, by name.
    pub async fn list_zones(&self) -> Result<Vec<Zone>, StoreError> {
        views(self.db(), zone::Entity::find()).await
    }

    /// `owner`'s zones, by name.
    pub async fn list_owner_zones(&self, owner: &str) -> Result<Vec<Zone>, StoreError> {
        views(
            self.db(),
            zone::Entity::find().filter(zone::Column::Owner.eq(owner)),
        )
        .await
    }

    /// One of `owner`'s zones; another owner's is not found.
    pub async fn get_owner_zone(&self, owner: &str, name: &str) -> Result<Zone, StoreError> {
        let row = find(self.db(), &normalize_zone(name)?, Some(owner)).await?;
        view(self.db(), row).await
    }

    /// Creates the zone (switched on unless `spec` says otherwise), or sets
    /// the switch of the owner's zone (`enabled` absent keeps it). A zone
    /// of another owner is a conflict (delete it first, or move it with
    /// [`Store::move_owned`]). A call that changes nothing records no change,
    /// so the DNS operator may put a zone as often as it likes without
    /// waking the edges.
    pub async fn put_zone(&self, name: &str, spec: &ZoneSpec) -> Result<Zone, StoreError> {
        let name = normalize_zone(name)?;
        check_owner(&spec.owner)?;
        let mut write = self.begin_write().await?;
        let existing = zone::Entity::find()
            .filter(zone::Column::Name.eq(name.as_str()))
            .one(&*write)
            .await?;
        let now = now();
        let id = match existing {
            None => {
                let id = Uuid::new_v4();
                zone::ActiveModel {
                    id: Set(id),
                    name: Set(name),
                    owner: Set(spec.owner.clone()),
                    enabled: Set(spec.enabled.unwrap_or(true)),
                    created_at: Set(now),
                    updated_at: Set(now),
                }
                .insert(&*write)
                .await?;
                write.record(&spec.owner, kind::ZONE, id, "create").await?;
                id
            }
            // At the DNS side several owners may have a zone of the same
            // name: the first owner keeps the zone (and its certificate,
            // which its sites may depend on) until it is deleted or moved.
            Some(row) if row.owner != spec.owner => {
                return Err(StoreError::Conflict(format!(
                    "zone {name} belongs to another owner here: delete or move it first"
                )));
            }
            Some(row) => {
                let id = row.id;
                let enabled = spec.enabled.unwrap_or(row.enabled);
                set_enabled(&mut write, row, enabled, now).await?;
                id
            }
        };
        let zone = load(&*write, id).await?;
        write.commit().await?;
        Ok(zone)
    }

    /// Changes one of `owner`'s zones (the switch).
    pub async fn update_zone(
        &self,
        owner: &str,
        name: &str,
        patch: &ZonePatch,
    ) -> Result<Zone, StoreError> {
        let name = normalize_zone(name)?;
        let mut write = self.begin_write().await?;
        let row = find(&*write, &name, Some(owner)).await?;
        let id = row.id;
        if let Some(enabled) = patch.enabled {
            set_enabled(&mut write, row, enabled, now()).await?;
        }
        let zone = load(&*write, id).await?;
        write.commit().await?;
        Ok(zone)
    }

    /// Forgets a zone (any owner's); its unexpired certificate is retired
    /// (see the module docs).
    pub async fn delete_zone(&self, name: &str) -> Result<(), StoreError> {
        self.delete(None, name).await
    }

    /// Forgets one of `owner`'s zones, as [`Store::delete_zone`], checked
    /// in the same transaction: another owner's zone is not found, as an
    /// unknown one, and stays.
    pub async fn delete_owner_zone(&self, owner: &str, name: &str) -> Result<(), StoreError> {
        self.delete(Some(owner), name).await
    }

    async fn delete(&self, owner: Option<&str>, name: &str) -> Result<(), StoreError> {
        let name = normalize_zone(name)?;
        let mut write = self.begin_write().await?;
        let row = find(&*write, &name, owner).await?;
        let now = now();
        prune_retired(&mut write, now).await?;
        if let Some(cert) = zone_cert::Entity::find_by_id(row.id).one(&*write).await? {
            retire(&mut write, row.id, &row, cert, now).await?;
        }
        // Recorded while the row is there: its event names the zone.
        write
            .record(&row.owner, kind::ZONE, row.id, "delete")
            .await?;
        zone_cert::Entity::delete_by_id(row.id)
            .exec(&*write)
            .await?;
        zone::Entity::delete_by_id(row.id).exec(&*write).await?;
        write.commit().await
    }

    /// The retired certificates of deleted zones (expired ones too, until
    /// pruned), by name.
    pub async fn retired_zone_certs(&self) -> Result<Vec<RetiredZoneCert>, StoreError> {
        Ok(retired_zone_cert::Entity::find()
            .order_by_asc(retired_zone_cert::Column::Name)
            .order_by_asc(retired_zone_cert::Column::RetiredAt)
            .all(self.db())
            .await?
            .into_iter()
            .map(|m| RetiredZoneCert {
                zone_id: m.zone_id,
                hostnames: parse_hostnames(&m.hostnames),
                name: m.name,
                owner: m.owner,
                not_after: m.not_after,
                retired_at: m.retired_at,
            })
            .collect())
    }

    /// Drops the retired zone certificates that expired by `now` (the
    /// issuer's pass; deletes do it too). Returns how many.
    pub async fn prune_retired_zone_certs(&self, now: i64) -> Result<usize, StoreError> {
        let expired = retired_zone_cert::Entity::find()
            .filter(retired_zone_cert::Column::NotAfter.lte(now))
            .one(self.db())
            .await?;
        if expired.is_none() {
            return Ok(0);
        }
        let mut write = self.begin_write().await?;
        let pruned = prune_retired(&mut write, now).await?;
        write.commit().await?;
        Ok(pruned)
    }

    /// Lets the issuer try one of `owner`'s zones again at once (the
    /// failure count and so the backoff after the next failure stay), as
    /// [`Store::renew_cert_now`] for sites.
    pub async fn renew_zone_cert(&self, owner: &str, name: &str) -> Result<Zone, StoreError> {
        let name = normalize_zone(name)?;
        let write = self.begin_write().await?;
        let row = find(&*write, &name, Some(owner)).await?;
        if let Some(cert) = zone_cert::Entity::find_by_id(row.id).one(&*write).await? {
            let mut cert: zone_cert::ActiveModel = cert.into();
            cert.next_attempt_at = Set(0);
            cert.updated_at = Set(now());
            cert.update(&*write).await?;
        }
        let zone = view(&*write, row).await?;
        write.commit().await?;
        Ok(zone)
    }

    /// Stores a newly issued certificate of a zone of `owner`; edges serve
    /// it after their next reload. A zone gone meanwhile, or given to
    /// another owner (checked in the same transaction), is not found: the
    /// certificate was ordered for the previous owner. Writes a
    /// `cert.issued` event.
    pub async fn install_zone_cert(
        &self,
        owner: &str,
        zone_id: Uuid,
        hostnames: &[String],
        cert_pem: &str,
        key_pem: &str,
        not_after: i64,
    ) -> Result<(), StoreError> {
        let mut write = self.begin_write().await?;
        let zone = find_by_id(&*write, zone_id).await?;
        if zone.owner != owner {
            return Err(StoreError::NotFound(format!(
                "zone {} is not {owner}'s any more",
                zone.name
            )));
        }
        let renewal = has_cert(&*write, zone_id).await?;
        put_issued(&*write, zone_id, hostnames, cert_pem, key_pem, not_after).await?;
        write
            .record(&zone.owner, kind::ZONE, zone_id, "update")
            .await?;
        let issued = CertIssued {
            hostnames: hostnames.to_vec(),
            not_after,
            renewal,
            zone: Some(zone.name.clone()),
        };
        cert_event(&mut write, &zone.owner, &zone.name, CERT_ISSUED, issued).await?;
        write.commit().await
    }

    /// Notes an attempt for a zone that issued nothing; the certificate (if
    /// any) stays. A zone gone meanwhile is not found. A real failure
    /// ([`Retry::Failed`]) writes a `cert.failed` event.
    pub async fn zone_cert_attempt_failed(
        &self,
        zone_id: Uuid,
        error: &str,
        retry: Retry,
    ) -> Result<(), StoreError> {
        let mut write = self.begin_write().await?;
        let zone = find_by_id(&*write, zone_id).await?;
        put_failed(&*write, zone_id, error, retry).await?;
        if let Retry::Failed { at } = retry {
            let failed = CertFailed {
                error: error.to_owned(),
                next_attempt_at: Some(at),
                hostnames: zone_cert_names(&zone.name),
            };
            cert_event(&mut write, &zone.owner, &zone.name, CERT_FAILED, failed).await?;
        }
        write.commit().await
    }
}

/// The names of a zone's certificate: the zone and `*.<zone>`.
pub fn zone_cert_names(zone: &str) -> Vec<String> {
    vec![zone.to_owned(), format!("*.{zone}")]
}

/// Switches a zone on or off at `now`, recording the change; nothing to
/// do when it already is.
async fn set_enabled(
    write: &mut Write<'_>,
    row: zone::Model,
    enabled: bool,
    now: i64,
) -> Result<(), StoreError> {
    if enabled == row.enabled {
        return Ok(());
    }
    let (id, owner) = (row.id, row.owner.clone());
    let mut row: zone::ActiveModel = row.into();
    row.enabled = Set(enabled);
    row.updated_at = Set(now);
    row.update(&**write).await?;
    write.record(&owner, kind::ZONE, id, "update").await
}

/// Keeps the certificate of `zone` (deleted, or moved to another owner) as a
/// retired certificate of its old owner until it expires. `id` is the deleted
/// zone's ID, or a new ID when the zone itself stays. It replaces an older
/// retired certificate of the same name and owner. Without a readable,
/// unexpired certificate there is nothing to keep.
pub(super) async fn retire(
    write: &mut Write<'_>,
    id: Uuid,
    zone: &zone::Model,
    cert: zone_cert::Model,
    now: i64,
) -> Result<(), StoreError> {
    let (Some(cert_pem), Some(key_pem)) = (cert.cert_pem, cert.key_pem) else {
        return Ok(());
    };
    let not_after = match cert_validity(&cert_pem) {
        Ok((_, not_after)) if not_after > now => not_after,
        _ => return Ok(()),
    };
    let older = retired_zone_cert::Entity::find()
        .filter(retired_zone_cert::Column::Name.eq(zone.name.as_str()))
        .filter(retired_zone_cert::Column::Owner.eq(zone.owner.as_str()))
        .all(&**write)
        .await?;
    for old in older {
        retired_zone_cert::Entity::delete_by_id(old.zone_id)
            .exec(&**write)
            .await?;
        write
            .record(&old.owner, kind::RETIRED_ZONE_CERT, old.zone_id, "delete")
            .await?;
    }
    retired_zone_cert::ActiveModel {
        zone_id: Set(id),
        name: Set(zone.name.clone()),
        owner: Set(zone.owner.clone()),
        hostnames: Set(cert.hostnames),
        cert_pem: Set(cert_pem),
        key_pem: Set(key_pem),
        not_after: Set(not_after),
        retired_at: Set(now),
    }
    .insert(&**write)
    .await?;
    write
        .record(&zone.owner, kind::RETIRED_ZONE_CERT, id, "create")
        .await
}

/// Drops the retired zone certificates that expired by `now`.
pub(super) async fn prune_retired(write: &mut Write<'_>, now: i64) -> Result<usize, StoreError> {
    let expired = retired_zone_cert::Entity::find()
        .filter(retired_zone_cert::Column::NotAfter.lte(now))
        .all(&**write)
        .await?;
    for row in &expired {
        retired_zone_cert::Entity::delete_by_id(row.zone_id)
            .exec(&**write)
            .await?;
        write
            .record(&row.owner, kind::RETIRED_ZONE_CERT, row.zone_id, "delete")
            .await?;
    }
    Ok(expired.len())
}

/// The zone `name` (normalized), of `owner` if given.
async fn find(
    db: &impl ConnectionTrait,
    name: &str,
    owner: Option<&str>,
) -> Result<zone::Model, StoreError> {
    let mut query = zone::Entity::find().filter(zone::Column::Name.eq(name));
    if let Some(owner) = owner {
        query = query.filter(zone::Column::Owner.eq(owner));
    }
    query
        .one(db)
        .await?
        .ok_or_else(|| StoreError::NotFound(format!("no zone {name}")))
}

async fn find_by_id(db: &impl ConnectionTrait, id: Uuid) -> Result<zone::Model, StoreError> {
    zone::Entity::find_by_id(id)
        .one(db)
        .await?
        .ok_or_else(|| StoreError::NotFound(format!("no zone {id}")))
}

async fn load(db: &impl ConnectionTrait, id: Uuid) -> Result<Zone, StoreError> {
    view(db, find_by_id(db, id).await?).await
}

/// A zone row as the API shows it (without `dns01`, which the API adds).
async fn view(db: &impl ConnectionTrait, row: zone::Model) -> Result<Zone, StoreError> {
    let cert = zone_cert::Entity::find_by_id(row.id).one(db).await?;
    Ok(to_zone(row, cert.map(ZoneCert::from), now()))
}

/// The zones `query` finds, by name, as the API shows them.
async fn views(
    db: &impl ConnectionTrait,
    query: sea_orm::Select<zone::Entity>,
) -> Result<Vec<Zone>, StoreError> {
    let rows = query.order_by_asc(zone::Column::Name).all(db).await?;
    if rows.is_empty() {
        return Ok(Vec::new());
    }
    let mut certs: HashMap<Uuid, ZoneCert> = zone_cert::Entity::find()
        .filter(zone_cert::Column::ZoneId.is_in(rows.iter().map(|r| r.id)))
        .all(db)
        .await?
        .into_iter()
        .map(|m| (m.zone_id, ZoneCert::from(m)))
        .collect();
    let now = now();
    Ok(rows
        .into_iter()
        .map(|row| {
            let cert = certs.remove(&row.id);
            to_zone(row, cert, now)
        })
        .collect())
}

fn to_zone(row: zone::Model, cert: Option<ZoneCert>, now: i64) -> Zone {
    Zone {
        name: row.name,
        owner: row.owner,
        enabled: row.enabled,
        dns01: None,
        cert: cert.map(|c| zone_cert_status(&c, now)).unwrap_or_default(),
        created_at: row.created_at,
        updated_at: row.updated_at,
    }
}

/// A zone's certificate row as the API shows it.
fn zone_cert_status(cert: &ZoneCert, now: i64) -> ZoneCertStatus {
    ZoneCertStatus {
        covered: match cert.cert_pem {
            Some(_) => cert.hostnames.clone(),
            None => Vec::new(),
        },
        not_after: cert.not_after,
        live: zone_cert_live(cert.cert_pem.as_deref(), now),
        failures: cert.failures,
        last_error: cert.last_error.clone(),
        next_attempt_at: (cert.next_attempt_at > 0).then_some(cert.next_attempt_at),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;
    use crate::store::testing::{self, cert};

    fn spec(owner: &str, enabled: Option<bool>) -> ZoneSpec {
        ZoneSpec {
            owner: owner.into(),
            enabled,
        }
    }

    #[test]
    fn serving_zone_is_the_closest_zone_one_label_deep() {
        fn rule<'h>(host: &'h str, owner: &str) -> Option<&'h str> {
            let zones: HashMap<&str, &str> =
                [("example.com", "O"), ("team.example.com", "T")].into();
            serving_zone(host, owner, |n| zones.get(n).copied())
        }

        // The subzone of another owner is its own zone.
        assert_eq!(rule("team.example.com", "T"), Some("team.example.com"));
        assert_eq!(rule("team.example.com", "O"), None);
        assert_eq!(rule("a.team.example.com", "T"), Some("team.example.com"));
        assert_eq!(rule("*.team.example.com", "T"), Some("team.example.com"));
        assert_eq!(rule("*.team.example.com", "O"), None);
        // The zone itself, one label under it, not two.
        assert_eq!(rule("example.com", "O"), Some("example.com"));
        assert_eq!(rule("dash.example.com", "O"), Some("example.com"));
        assert_eq!(rule("*.example.com", "O"), Some("example.com"));
        assert_eq!(rule("a.b.example.com", "O"), None);
        assert_eq!(rule("*.b.example.com", "O"), None);
        assert_eq!(rule("example.org", "O"), None);
        assert_eq!(rule("com", "O"), None);

        // Without the subzone, T's site is in O's zone: nothing for T.
        let parent: HashMap<&str, &str> = [("example.com", "O")].into();
        let lookup = |n: &str| parent.get(n).copied();
        assert_eq!(serving_zone("team.example.com", "T", lookup), None);
        assert_eq!(
            serving_zone("team.example.com", "O", lookup),
            Some("example.com")
        );
    }

    #[test]
    fn retired_certificates_serve_the_old_owner_only() {
        // O's zone example.com was deleted; T has the subzone team.
        let zones = ["team.example.com"];
        let retired = |host: &str, owner: &str| {
            retired_serves(host, owner, "example.com", "O", |n| zones.contains(&n))
        };
        assert!(retired("example.com", "O"));
        assert!(retired("dash.example.com", "O"));
        assert!(retired("*.example.com", "O"));
        // Another owner's site; two labels deep; across the subzone.
        assert!(!retired("dash.example.com", "T"));
        assert!(!retired("a.b.example.com", "O"));
        assert!(!retired("team.example.com", "O"));
        assert!(!retired("x.team.example.com", "O"));
        assert!(!retired("example.org", "O"));
        // A zone of the same name again (anyone's) does not stop it.
        assert!(retired_serves(
            "dash.example.com",
            "O",
            "example.com",
            "O",
            |n| { n == "example.com" }
        ));
    }

    #[test]
    fn zone_names() {
        assert_eq!(normalize_zone("Example.COM.").unwrap(), "example.com");
        for bad in [
            "com",
            "*.example.com",
            "a.*.example.com",
            "192.0.2.1",
            "::1",
            "a b.com",
            "",
            "-a.com",
        ] {
            assert!(
                matches!(normalize_zone(bad), Err(StoreError::Invalid(_))),
                "{bad}"
            );
        }
    }

    #[test]
    fn live_certificates() {
        let (pem, _) = cert(&["example.com", "*.example.com"], 2000, 2600);
        let (not_before, not_after) = cert_validity(&pem).unwrap();
        let edge = not_after - (not_after - not_before) / 6;
        assert!(zone_cert_live(Some(&pem), edge - 1));
        assert!(!zone_cert_live(Some(&pem), edge));
        assert!(!zone_cert_live(None, 0));
        assert!(!zone_cert_live(Some("CERT"), 0));
        assert!(cert_validity("CERT").is_err());
    }

    #[tokio::test]
    async fn zones_and_their_certs() {
        for test in testing::all().await {
            let store = &test.store;
            let zone = store
                .put_zone("Example.com.", &spec("acme", None))
                .await
                .unwrap();
            assert_eq!((zone.name.as_str(), zone.enabled), ("example.com", true));
            assert_eq!(zone.cert, ZoneCertStatus::default());
            for bad in ["*.example.com", "10.0.0.1", "com"] {
                assert!(matches!(
                    store.put_zone(bad, &spec("acme", None)).await,
                    Err(StoreError::Invalid(_))
                ));
            }
            assert!(matches!(
                store
                    .put_zone("example.org", &spec("bad owner", None))
                    .await,
                Err(StoreError::Invalid(_))
            ));

            // The same again changes nothing, not even the version.
            let before = store.version().await.unwrap();
            let again = store
                .put_zone("example.com", &spec("acme", None))
                .await
                .unwrap();
            assert_eq!(again, zone);
            assert_eq!(store.version().await.unwrap(), before);

            // The switch: off stays off when the DNS operator puts it again.
            let off = store
                .update_zone(
                    "acme",
                    "example.com",
                    &ZonePatch {
                        enabled: Some(false),
                    },
                )
                .await
                .unwrap();
            assert!(!off.enabled);
            assert!(store.version().await.unwrap() > before);
            let again = store
                .put_zone("example.com", &spec("acme", None))
                .await
                .unwrap();
            assert!(!again.enabled);
            assert!(matches!(
                store
                    .update_zone("other", "example.com", &ZonePatch::default())
                    .await,
                Err(StoreError::NotFound(_))
            ));
            assert!(matches!(
                store.get_owner_zone("other", "example.com").await,
                Err(StoreError::NotFound(_))
            ));
            assert_eq!(
                store.get_owner_zone("acme", "EXAMPLE.com").await.unwrap(),
                again
            );

            // Bookkeeping and a certificate.
            let id = store.zones().await.unwrap()[0].id;
            store
                .zone_cert_attempt_failed(id, "no CNAME yet", Retry::Later { at: 100 })
                .await
                .unwrap();
            store
                .zone_cert_attempt_failed(id, "refused", Retry::Failed { at: 200 })
                .await
                .unwrap();
            let row = store.zone_certs().await.unwrap().remove(&id).unwrap();
            assert_eq!((row.failures, row.next_attempt_at), (1, 200));
            assert!(row.cert_pem.is_none());

            let before = store.version().await.unwrap();
            let names = vec!["example.com".to_owned(), "*.example.com".to_owned()];
            let (pem, key) = cert(&["example.com", "*.example.com"], 2000, 3000);
            store
                .install_zone_cert("acme", id, &names, &pem, &key, 999)
                .await
                .unwrap();
            assert!(store.version().await.unwrap() > before);
            let zone = store.get_owner_zone("acme", "example.com").await.unwrap();
            assert_eq!(zone.cert.covered, names);
            assert_eq!(zone.cert.not_after, Some(999));
            assert!(zone.cert.live);
            assert_eq!((zone.cert.failures, zone.cert.next_attempt_at), (0, None));

            // A failed renewal keeps the certificate; renew now.
            store
                .zone_cert_attempt_failed(id, "boom", Retry::Failed { at: 500 })
                .await
                .unwrap();
            let zone = store.renew_zone_cert("acme", "example.com").await.unwrap();
            assert_eq!(zone.cert.covered, names);
            assert_eq!((zone.cert.failures, zone.cert.next_attempt_at), (1, None));
            assert!(matches!(
                store.renew_zone_cert("other", "example.com").await,
                Err(StoreError::NotFound(_))
            ));

            // Another owner: a conflict, the zone and its certificate stay.
            // Once deleted, the zone can be put again without the certificate.
            let before = store.version().await.unwrap();
            assert!(matches!(
                store.put_zone("example.com", &spec("other", None)).await,
                Err(StoreError::Conflict(_))
            ));
            assert_eq!(store.version().await.unwrap(), before);
            assert!(!store.zone_certs().await.unwrap().is_empty());
            store.delete_zone("example.com").await.unwrap();
            let moved = store
                .put_zone("example.com", &spec("other", None))
                .await
                .unwrap();
            assert_eq!((moved.owner.as_str(), moved.enabled), ("other", true));
            assert_eq!(moved.cert, ZoneCertStatus::default());
            assert!(store.zone_certs().await.unwrap().is_empty());
            assert!(store.version().await.unwrap() > before);
            assert!(store.list_owner_zones("acme").await.unwrap().is_empty());
            assert_eq!(store.list_owner_zones("other").await.unwrap(), [moved]);
            let id = store.zones().await.unwrap()[0].id;

            store
                .put_zone("example.org", &spec("acme", Some(false)))
                .await
                .unwrap();
            let names: Vec<String> = store
                .list_zones()
                .await
                .unwrap()
                .into_iter()
                .map(|z| z.name)
                .collect();
            assert_eq!(names, ["example.com", "example.org"]);

            let names = vec!["example.com".to_owned(), "*.example.com".to_owned()];
            // For another owner than the zone's: not installed.
            assert!(matches!(
                store
                    .install_zone_cert("acme", id, &names, &pem, &key, 999)
                    .await,
                Err(StoreError::NotFound(_))
            ));
            assert!(store.zone_certs().await.unwrap().is_empty());
            store
                .install_zone_cert("other", id, &names, &pem, &key, 999)
                .await
                .unwrap();
            // Deleting: the zone and its certificate; gone ones not found.
            let before = store.version().await.unwrap();
            store.delete_zone("example.com.").await.unwrap();
            assert!(store.version().await.unwrap() > before);
            assert!(store.zone_certs().await.unwrap().is_empty());
            assert!(matches!(
                store.delete_zone("example.com").await,
                Err(StoreError::NotFound(_))
            ));
            assert!(matches!(
                store
                    .install_zone_cert("acme", id, &names, &pem, &key, 999)
                    .await,
                Err(StoreError::NotFound(_))
            ));
            assert!(matches!(
                store
                    .zone_cert_attempt_failed(id, "x", Retry::Later { at: 1 })
                    .await,
                Err(StoreError::NotFound(_))
            ));
        }
    }

    #[tokio::test]
    async fn owners_delete_their_zones_and_certificates_retire() {
        for test in testing::all().await {
            let store = &test.store;
            let zone_id = |name: &'static str| async move {
                store
                    .zones()
                    .await
                    .unwrap()
                    .into_iter()
                    .find(|z| z.name == name)
                    .unwrap()
                    .id
            };
            store
                .put_zone("example.com", &spec("acme", None))
                .await
                .unwrap();
            let id = zone_id("example.com").await;
            let names = vec!["example.com".to_owned(), "*.example.com".to_owned()];
            let (pem, key) = cert(&["example.com", "*.example.com"], 2000, 3000);
            store
                .install_zone_cert("acme", id, &names, &pem, &key, 999)
                .await
                .unwrap();

            // Another owner's zone, or an unknown one: not found, nothing
            // changes.
            let before = store.version().await.unwrap();
            for (owner, zone) in [("other", "example.com"), ("acme", "example.org")] {
                assert!(
                    matches!(
                        store.delete_owner_zone(owner, zone).await,
                        Err(StoreError::NotFound(_))
                    ),
                    "{owner} {zone}"
                );
            }
            assert_eq!(store.version().await.unwrap(), before);
            assert_eq!(store.zones().await.unwrap().len(), 1);
            assert_eq!(store.zone_certs().await.unwrap().len(), 1);
            assert!(store.retired_zone_certs().await.unwrap().is_empty());

            // The owner: the zone and its certificate row go (a change);
            // the certificate is retired.
            store
                .delete_owner_zone("acme", "Example.COM.")
                .await
                .unwrap();
            assert!(store.version().await.unwrap() > before);
            assert!(store.zones().await.unwrap().is_empty());
            assert!(store.zone_certs().await.unwrap().is_empty());
            let retired = store.retired_zone_certs().await.unwrap();
            assert_eq!(
                retired,
                [RetiredZoneCert {
                    zone_id: id,
                    name: "example.com".into(),
                    owner: "acme".into(),
                    hostnames: names.clone(),
                    not_after: cert_validity(&pem).unwrap().1,
                    retired_at: retired[0].retired_at,
                }]
            );

            // Again by the same owner: the newer certificate replaces it.
            store
                .put_zone("example.com", &spec("acme", None))
                .await
                .unwrap();
            let again = zone_id("example.com").await;
            let (pem, key) = cert(&["example.com", "*.example.com"], 2000, 3001);
            store
                .install_zone_cert("acme", again, &names, &pem, &key, 999)
                .await
                .unwrap();
            store.delete_zone("example.com").await.unwrap();
            let retired = store.retired_zone_certs().await.unwrap();
            assert_eq!(retired.len(), 1);
            assert_eq!(retired[0].zone_id, again);

            // Nothing to retire without a certificate, or with an expired
            // one.
            for (zone, years) in [("example.org", None), ("example.net", Some((1990, 2000)))] {
                store.put_zone(zone, &spec("acme", None)).await.unwrap();
                if let Some((from, until)) = years {
                    let id = zone_id(zone).await;
                    let wild = format!("*.{zone}");
                    let (pem, key) = cert(&[zone, &wild], from, until);
                    let names = [zone.to_owned(), wild.clone()];
                    store
                        .install_zone_cert("acme", id, &names, &pem, &key, 1)
                        .await
                        .unwrap();
                }
                store.delete_owner_zone("acme", zone).await.unwrap();
            }
            assert_eq!(store.retired_zone_certs().await.unwrap().len(), 1);

            // Pruned once expired (with a change), not before.
            let before = store.version().await.unwrap();
            assert_eq!(store.prune_retired_zone_certs(now()).await.unwrap(), 0);
            assert_eq!(store.version().await.unwrap(), before);
            assert_eq!(store.prune_retired_zone_certs(i64::MAX).await.unwrap(), 1);
            assert!(store.version().await.unwrap() > before);
            assert!(store.retired_zone_certs().await.unwrap().is_empty());
        }
    }
}
