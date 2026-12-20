//! Certificates for visitors, issued over ACME HTTP-01: the account per
//! directory, one certificate per site (with the issuer's backoff), and the
//! open challenges (zone certificates: `super::zones`). Installing a
//! certificate and opening or closing challenges record changes, so every edge
//! picks them up with its next snapshot.
//!
//! The issuer notes its switch `[acme] zone_certs` in the store each pass
//! and once a minute while it runs ([`Store::note_issuer_zone_certs`]), so
//! the certificate status of an API node without the issuer judges names as
//! the issuer does ([`ZoneCertsSwitch`]); a note older than
//! [`IssuerZoneCerts::MAX_AGE`] counts as off (no issuer runs).
//!
//! Whether a zone's certificate serves at the edges is one predicate
//! ([`ZoneCert::serves_at_edge`]), asked by the issuer (which names a site
//! still orders) and the certificate status alike
//! ([`ZoneIndex::serving_cert`]).

use std::{
    collections::{HashMap, HashSet},
    sync::{LazyLock, Mutex},
};

pub use mycel_api::types::CertStatus;
use mycel_api::types::events::{
    CertExpiring, CertFailed, CertIssued,
    kinds::{CERT_EXPIRING, CERT_FAILED, CERT_ISSUED},
};
use sea_orm::{ActiveModelTrait, ColumnTrait, EntityTrait, ExprTrait, QueryFilter, Set};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::{
    IN_CHUNK, Key, Served, Site, Store, StoreError, WeighedCert, Write, ZoneCert, ZoneIndex,
    ZoneRow, ZoneServed, certified_key,
    entity::{
        acme_account, acme_challenge, event, retired_zone_cert, site, site_cert, zone, zone_cert,
    },
    kind, now, parse_hostnames, served_cert, set_meta,
    zones::zone_candidates,
};

/// A certificate is expiring once it has this little time left (and was
/// not renewed): `cert.expiring`.
pub const EXPIRING_WITHIN: i64 = 14 * 86_400;

/// A certificate that expires soon, for [`Store::note_expiring_certs`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpiringCert {
    pub owner: String,
    /// The site's ID, or the zone's name.
    pub subject: String,
    /// Unix seconds.
    pub not_after: i64,
}

/// Writes a certificate event of `owner` about `subject` (a site's ID or
/// a zone's name).
pub(super) async fn cert_event(
    write: &mut Write<'_>,
    owner: &str,
    subject: &str,
    kind: &str,
    data: impl Serialize,
) -> Result<(), StoreError> {
    let data = serde_json::to_value(data).expect("plain fields");
    write.event(Some(owner), kind, Some(subject), data).await
}

/// `meta` key of the issuer's switch `[acme] zone_certs` ([`IssuerZoneCerts`]).
const ISSUER_ZONE_CERTS: &str = "acme_zone_certs";

/// The least time between two resets of a site's certificate backoff by
/// [`Store::renew_cert_now`]. A call inside it leaves the backoff alone (and
/// is no error), so a client calling renew in a loop cannot make the issuer
/// hammer the ACME server.
const RENEW_RESET_INTERVAL: i64 = 60;

/// The issuer's switch `[acme] zone_certs` as it last noted it in the store.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuerZoneCerts {
    pub on: bool,
    /// Unix seconds.
    pub at: i64,
}

impl IssuerZoneCerts {
    /// Seconds after which a note counts as off. The issuer notes its
    /// switch once a minute while it runs (so five notes, and a slow store
    /// or some clock skew between nodes does not flip it); an older note
    /// means no issuer runs any more.
    pub const MAX_AGE: i64 = 5 * 60;

    /// Whether the switch is on at `now` (see [`Self::MAX_AGE`]); a note from
    /// the future (clock skew) counts.
    pub fn on_at(&self, now: i64) -> bool {
        self.on && now - self.at <= Self::MAX_AGE
    }
}

/// Whose switch `[acme] zone_certs` decides which names zone certificates
/// take over in the certificate status: the issuer's, as the store has it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZoneCertsSwitch {
    /// This node runs the issuer (it has `[acme]`), with this switch.
    Local(bool),
    /// The issuer runs elsewhere: its switch as last noted in the store
    /// ([`Store::issuer_zone_certs`]); off while none is noted and once the
    /// note is older than [`IssuerZoneCerts::MAX_AGE`].
    Issuer,
}

/// A site's certificate and the issuer's bookkeeping for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteCert {
    pub site_id: Uuid,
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

/// What site and zone certificates share (tables `site_cert` and
/// `zone_cert`, the same columns except the key): reading a row into
/// `$cert`, and the module's private `put_issued` (stores an issued
/// certificate, its bookkeeping starts over), `put_failed` (notes an
/// attempt that issued nothing; the certificate, if any, stays) and
/// `has_cert` (the row holds a certificate).
macro_rules! cert_rows {
    ($entity:ident, $key:ident, $cert:ident) => {
        async fn has_cert(
            db: &impl sea_orm::ConnectionTrait,
            id: Uuid,
        ) -> Result<bool, StoreError> {
            use sea_orm::EntityTrait as _;
            Ok($entity::Entity::find_by_id(id)
                .one(db)
                .await?
                .is_some_and(|row| row.cert_pem.is_some()))
        }

        impl From<$entity::Model> for $cert {
            fn from(m: $entity::Model) -> Self {
                Self {
                    $key: m.$key,
                    hostnames: super::parse_hostnames(&m.hostnames),
                    cert_pem: m.cert_pem,
                    key_pem: m.key_pem,
                    not_after: m.not_after,
                    failures: m.failures,
                    last_error: m.last_error,
                    next_attempt_at: m.next_attempt_at,
                    updated_at: m.updated_at,
                }
            }
        }

        async fn put_issued(
            db: &impl sea_orm::ConnectionTrait,
            id: Uuid,
            hostnames: &[String],
            cert_pem: &str,
            key_pem: &str,
            not_after: i64,
        ) -> Result<(), StoreError> {
            use sea_orm::{ActiveModelTrait as _, EntityTrait as _, Set};
            let row = $entity::ActiveModel {
                $key: Set(id),
                hostnames: Set(super::hostnames_json(hostnames)),
                cert_pem: Set(Some(cert_pem.to_owned())),
                key_pem: Set(Some(key_pem.to_owned())),
                not_after: Set(Some(not_after)),
                failures: Set(0),
                last_error: Set(None),
                next_attempt_at: Set(0),
                updated_at: Set(super::now()),
            };
            if $entity::Entity::find_by_id(id).one(db).await?.is_some() {
                row.update(db).await?;
            } else {
                row.insert(db).await?;
            }
            Ok(())
        }

        async fn put_failed(
            db: &impl sea_orm::ConnectionTrait,
            id: Uuid,
            error: &str,
            retry: super::Retry,
        ) -> Result<(), StoreError> {
            use sea_orm::{ActiveModelTrait as _, EntityTrait as _, Set};
            let (at, failed) = retry.parts();
            match $entity::Entity::find_by_id(id).one(db).await? {
                Some(row) => {
                    let failures = row.failures + i32::from(failed);
                    let mut row: $entity::ActiveModel = row.into();
                    row.failures = Set(failures);
                    row.last_error = Set(Some(error.to_owned()));
                    row.next_attempt_at = Set(at);
                    row.updated_at = Set(super::now());
                    row.update(db).await?;
                }
                None => {
                    $entity::ActiveModel {
                        $key: Set(id),
                        hostnames: Set("[]".into()),
                        cert_pem: Set(None),
                        key_pem: Set(None),
                        not_after: Set(None),
                        failures: Set(i32::from(failed)),
                        last_error: Set(Some(error.to_owned())),
                        next_attempt_at: Set(at),
                        updated_at: Set(super::now()),
                    }
                    .insert(db)
                    .await?;
                }
            }
            Ok(())
        }
    };
}
pub(super) use cert_rows;

cert_rows!(site_cert, site_id, SiteCert);

/// What an attempt that issued nothing means for the next one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Retry {
    /// A real failure: counts towards the backoff.
    Failed { at: i64 },
    /// Nothing to try yet (no name points at the edges): no failure counted.
    Later { at: i64 },
}

impl Retry {
    /// When to try again, and whether this counts as a failure.
    pub(super) fn parts(self) -> (i64, bool) {
        match self {
            Retry::Failed { at } => (at, true),
            Retry::Later { at } => (at, false),
        }
    }
}

impl Store {
    /// The saved ACME account credentials (JSON) for `directory`.
    pub async fn acme_account(&self, directory: &str) -> Result<Option<String>, StoreError> {
        Ok(acme_account::Entity::find_by_id(directory.to_owned())
            .one(self.db())
            .await?
            .map(|m| m.credentials))
    }

    pub async fn save_acme_account(
        &self,
        directory: &str,
        credentials: &str,
    ) -> Result<(), StoreError> {
        let write = self.begin_write().await?;
        acme_account::Entity::delete_by_id(directory.to_owned())
            .exec(&*write)
            .await?;
        acme_account::ActiveModel {
            directory: Set(directory.to_owned()),
            credentials: Set(credentials.to_owned()),
            created_at: Set(now()),
        }
        .insert(&*write)
        .await?;
        write.commit().await
    }

    /// Every site's certificate row, by site ID.
    pub async fn site_certs(&self) -> Result<HashMap<Uuid, SiteCert>, StoreError> {
        Ok(site_cert::Entity::find()
            .all(self.db())
            .await?
            .into_iter()
            .map(|m| (m.site_id, SiteCert::from(m)))
            .collect())
    }

    /// Stores a newly issued certificate; edges serve it after their next
    /// reload. The change and the `cert.issued` event go to the site's
    /// owner as it is now (the site may have moved while the certificate
    /// was ordered); `owner` only for a site gone meanwhile, which gets no
    /// event.
    pub async fn install_cert(
        &self,
        owner: &str,
        site_id: Uuid,
        hostnames: &[String],
        cert_pem: &str,
        key_pem: &str,
        not_after: i64,
    ) -> Result<(), StoreError> {
        let mut write = self.begin_write().await?;
        let current = site::Entity::find_by_id(site_id)
            .one(&*write)
            .await?
            .map(|site| site.owner);
        let owner = current.as_deref().unwrap_or(owner);
        let renewal = has_cert(&*write, site_id).await?;
        put_issued(&*write, site_id, hostnames, cert_pem, key_pem, not_after).await?;
        write.record(owner, kind::CERT, site_id, "update").await?;
        if current.is_some() {
            let issued = CertIssued {
                hostnames: hostnames.to_vec(),
                not_after,
                renewal,
                zone: None,
            };
            let subject = site_id.to_string();
            cert_event(&mut write, owner, &subject, CERT_ISSUED, issued).await?;
        }
        write.commit().await
    }

    /// [`Store::cert_order_failed`] without the names ordered.
    pub async fn cert_attempt_failed(
        &self,
        site_id: Uuid,
        error: &str,
        retry: Retry,
    ) -> Result<(), StoreError> {
        self.cert_order_failed(site_id, &[], error, retry).await
    }

    /// Notes an attempt that issued nothing; the certificate (if any)
    /// stays. A real failure ([`Retry::Failed`]) writes a `cert.failed`
    /// event with `hostnames`, the names ordered, while the site exists.
    pub async fn cert_order_failed(
        &self,
        site_id: Uuid,
        hostnames: &[String],
        error: &str,
        retry: Retry,
    ) -> Result<(), StoreError> {
        let mut write = self.begin_write().await?;
        put_failed(&*write, site_id, error, retry).await?;
        if let Retry::Failed { at } = retry
            && let Some(site) = site::Entity::find_by_id(site_id).one(&*write).await?
        {
            let failed = CertFailed {
                error: error.to_owned(),
                next_attempt_at: Some(at),
                hostnames: hostnames.to_vec(),
            };
            let subject = site_id.to_string();
            cert_event(&mut write, &site.owner, &subject, CERT_FAILED, failed).await?;
        }
        write.commit().await
    }

    /// Writes `cert.expiring` for each of `certs` unless one was written
    /// for the same certificate (subject and expiry) already; how many it
    /// wrote. The issuer calls it for the certificates it keeps and has
    /// not renewed.
    pub async fn note_expiring_certs(&self, certs: &[ExpiringCert]) -> Result<usize, StoreError> {
        if certs.is_empty() {
            return Ok(0);
        }
        let mut write = self.begin_write().await?;
        let mut written = 0;
        for cert in certs {
            let earlier = event::Entity::find()
                .filter(event::Column::Owner.eq(cert.owner.as_str()))
                .filter(event::Column::Kind.eq(CERT_EXPIRING))
                .filter(event::Column::Subject.eq(cert.subject.as_str()))
                .all(&*write)
                .await?;
            let noted = earlier.iter().any(|row| {
                serde_json::from_str::<CertExpiring>(&row.data)
                    .is_ok_and(|data| data.not_after == cert.not_after)
            });
            if noted {
                continue;
            }
            let data = CertExpiring {
                not_after: cert.not_after,
            };
            cert_event(&mut write, &cert.owner, &cert.subject, CERT_EXPIRING, data).await?;
            written += 1;
        }
        write.commit().await?;
        Ok(written)
    }

    /// Clears the issuer's bookkeeping of a site's certificate row (the
    /// failure count, the last error and the next attempt; the certificate
    /// stays), once zone certificates take over all of its names: the
    /// site orders nothing any more, so an old error would only mislead.
    /// Records no change (edges do not need it).
    pub async fn forget_cert_attempts(&self, site_id: Uuid) -> Result<(), StoreError> {
        let write = self.begin_write().await?;
        if let Some(row) = site_cert::Entity::find_by_id(site_id).one(&*write).await? {
            let mut row: site_cert::ActiveModel = row.into();
            row.failures = Set(0);
            row.last_error = Set(None);
            row.next_attempt_at = Set(0);
            row.updated_at = Set(now());
            row.update(&*write).await?;
        }
        write.commit().await
    }

    /// Notes the issuer's switch `[acme] zone_certs` (with the time) for
    /// the certificate status on API nodes without the issuer; the issuer
    /// repeats it well within [`IssuerZoneCerts::MAX_AGE`]. Records no
    /// change: neither the edges nor the issuer itself need to wake up.
    pub async fn note_issuer_zone_certs(&self, on: bool) -> Result<(), StoreError> {
        let value = IssuerZoneCerts { on, at: now() };
        let value = serde_json::to_string(&value).expect("two plain fields");
        let write = self.begin_write().await?;
        set_meta(&*write, ISSUER_ZONE_CERTS, value).await?;
        write.commit().await
    }

    /// The issuer's switch `[acme] zone_certs` as it last noted it; `None`
    /// before any issuer did (or when the note does not read).
    pub async fn issuer_zone_certs(&self) -> Result<Option<IssuerZoneCerts>, StoreError> {
        Ok(self
            .meta(ISSUER_ZONE_CERTS)
            .await?
            .and_then(|value| serde_json::from_str(&value).ok()))
    }

    /// Whether zone certificates take names over, by `switch`: with
    /// [`ZoneCertsSwitch::Issuer`], the noted switch while the note is
    /// fresh ([`IssuerZoneCerts::on_at`]).
    async fn zone_certs_on(&self, switch: ZoneCertsSwitch) -> Result<bool, StoreError> {
        Ok(match switch {
            ZoneCertsSwitch::Local(on) => on,
            ZoneCertsSwitch::Issuer => self
                .issuer_zone_certs()
                .await?
                .is_some_and(|s| s.on_at(now())),
        })
    }

    /// The certificates of `owner`'s sites, in site order, with the names
    /// zone certificates serve ([`CertStatus::zone_served`]). With the
    /// issuer's switch `[acme] zone_certs` off (`switch`), no zone takes a
    /// name over, but zone certificates the edges still serve show as
    /// fallbacks.
    pub async fn cert_status(
        &self,
        owner: &str,
        switch: ZoneCertsSwitch,
    ) -> Result<Vec<CertStatus>, StoreError> {
        let sites = self.list_sites(owner).await?;
        let mut certs = self.site_certs_of(sites.iter().map(|s| s.id)).await?;
        let on = self.zone_certs_on(switch).await?;
        let zones = self.zone_serving(owner, &sites, on).await?;
        let now = now();
        Ok(sites
            .into_iter()
            .map(|site| {
                let row = certs.remove(&site.id);
                status(site, row, &zones, now)
            })
            .collect())
    }

    /// The certificate rows of the sites `ids`, by site ID.
    async fn site_certs_of(
        &self,
        ids: impl Iterator<Item = Uuid>,
    ) -> Result<HashMap<Uuid, SiteCert>, StoreError> {
        let ids: Vec<Uuid> = ids.collect();
        let mut certs = HashMap::new();
        for chunk in ids.chunks(IN_CHUNK) {
            let rows = site_cert::Entity::find()
                .filter(site_cert::Column::SiteId.is_in(chunk.iter().copied()))
                .all(self.db())
                .await?;
            certs.extend(rows.into_iter().map(|m| (m.site_id, SiteCert::from(m))));
        }
        Ok(certs)
    }

    /// Lets the issuer try a site again at once (the failure count and so
    /// the backoff after the next failure stay). At most once per
    /// [`RENEW_RESET_INTERVAL`] and site: a call sooner changes nothing.
    pub async fn renew_cert_now(&self, owner: &str, key: &Key) -> Result<Uuid, StoreError> {
        let site = super::sites::require(self.db(), owner, key).await?;
        let at = now();
        {
            let resets = self
                .inner
                .cert_resets
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if resets
                .get(&site.id)
                .is_some_and(|last| at - last < RENEW_RESET_INTERVAL)
            {
                return Ok(site.id);
            }
        }
        let write = self.begin_write().await?;
        if let Some(row) = site_cert::Entity::find_by_id(site.id).one(&*write).await? {
            let mut row: site_cert::ActiveModel = row.into();
            row.next_attempt_at = Set(0);
            row.updated_at = Set(now());
            row.update(&*write).await?;
        }
        write.commit().await?;
        // Only a reset that went through counts against the interval.
        let mut resets = self
            .inner
            .cert_resets
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        resets.retain(|_, last| at - *last < RENEW_RESET_INTERVAL);
        resets.insert(site.id, at);
        Ok(site.id)
    }

    /// [`Store::renew_cert_now`], answered with the site's status (see
    /// [`Store::cert_status`] for `switch`).
    pub async fn renew_cert(
        &self,
        owner: &str,
        key: &Key,
        switch: ZoneCertsSwitch,
    ) -> Result<CertStatus, StoreError> {
        let id = self.renew_cert_now(owner, key).await?;
        let site = self.get_site(owner, &Key::Id(id)).await?;
        let row = self.site_certs_of([id].into_iter()).await?.remove(&id);
        let on = self.zone_certs_on(switch).await?;
        let zones = self
            .zone_serving(owner, std::slice::from_ref(&site), on)
            .await?;
        Ok(status(site, row, &zones, now()))
    }

    /// What zones' and deleted zones' certificates may serve of `sites` (of
    /// `owner`), for the status. Only what [`ZoneIndex::serving_cert`] and
    /// [`served_cert`] may ask for is loaded: the zones named like a
    /// candidate zone of a site's name ([`zone_candidates`]; any owner's,
    /// since another owner's closer zone stops a parent's), the
    /// certificates of `owner`'s among them, and `owner`'s retired
    /// certificates under such names. Only those certificates are parsed.
    /// The `IN (...)` lists go in chunks of [`IN_CHUNK`].
    async fn zone_serving(
        &self,
        owner: &str,
        sites: &[Site],
        on: bool,
    ) -> Result<ZoneServing, StoreError> {
        let names: HashSet<&str> = sites
            .iter()
            .flat_map(|site| &site.hostnames)
            .flat_map(|host| zone_candidates(host))
            .collect();
        let mut names: Vec<&str> = names.into_iter().collect();
        names.sort_unstable();
        let mut rows: Vec<ZoneRow> = Vec::new();
        for chunk in names.chunks(IN_CHUNK) {
            let found = zone::Entity::find()
                .filter(zone::Column::Name.is_in(chunk.iter().copied()))
                .all(self.db())
                .await?;
            rows.extend(found.into_iter().map(ZoneRow::from));
        }
        let own: Vec<Uuid> = rows
            .iter()
            .filter(|z| z.owner == owner)
            .map(|z| z.id)
            .collect();
        let mut rows_certs: HashMap<Uuid, ZoneCert> = HashMap::new();
        for chunk in own.chunks(IN_CHUNK) {
            let found = zone_cert::Entity::find()
                .filter(zone_cert::Column::ZoneId.is_in(chunk.iter().copied()))
                .all(self.db())
                .await?;
            rows_certs.extend(found.into_iter().map(|m| (m.zone_id, ZoneCert::from(m))));
        }
        let certs = rows_certs
            .iter()
            .filter_map(|(id, row)| {
                let cert = StoredCert::new(
                    &row.hostnames,
                    row.cert_pem.as_deref(),
                    row.key_pem.as_deref(),
                )?;
                Some((*id, cert))
            })
            .collect();
        // The owner adds one bind parameter to each chunk's query; IN_CHUNK
        // leaves room for it.
        let mut retired_rows = Vec::new();
        for chunk in names.chunks(IN_CHUNK) {
            let found = retired_zone_cert::Entity::find()
                .filter(retired_zone_cert::Column::Owner.eq(owner))
                .filter(retired_zone_cert::Column::Name.is_in(chunk.iter().copied()))
                .all(self.db())
                .await?;
            retired_rows.extend(found);
        }
        // By name, then the oldest first, across the chunks (of equal
        // expiry, SNI's choice keeps the first).
        retired_rows.sort_by(|a, b| (&a.name, a.retired_at).cmp(&(&b.name, b.retired_at)));
        let retired = retired_rows
            .into_iter()
            .filter_map(|r| {
                let hostnames = parse_hostnames(&r.hostnames);
                let cert = StoredCert::new(&hostnames, Some(&r.cert_pem), Some(&r.key_pem))?;
                Some((r.name, r.owner, cert))
            })
            .collect();
        Ok(ZoneServing {
            on,
            zones: ZoneIndex::new(rows, rows_certs),
            certs,
            retired,
        })
    }

    /// Opens HTTP-01 challenges (token -> key authorization) for one of
    /// `owner`'s sites until `expires_at`.
    pub async fn open_challenges(
        &self,
        owner: &str,
        site_id: Uuid,
        challenges: &[(String, String)],
        expires_at: i64,
    ) -> Result<(), StoreError> {
        let mut write = self.begin_write().await?;
        for (token, key_authorization) in challenges {
            acme_challenge::Entity::delete_by_id(token.clone())
                .exec(&*write)
                .await?;
            acme_challenge::ActiveModel {
                token: Set(token.clone()),
                key_authorization: Set(key_authorization.clone()),
                expires_at: Set(expires_at),
            }
            .insert(&*write)
            .await?;
        }
        write
            .record(owner, kind::CHALLENGE, site_id, "create")
            .await?;
        write.commit().await
    }

    /// Closes challenges (and any that expired meanwhile).
    pub async fn close_challenges(
        &self,
        owner: &str,
        site_id: Uuid,
        tokens: &[String],
    ) -> Result<(), StoreError> {
        let mut write = self.begin_write().await?;
        acme_challenge::Entity::delete_many()
            .filter(
                acme_challenge::Column::Token
                    .is_in(tokens.iter().cloned())
                    .or(acme_challenge::Column::ExpiresAt.lt(now())),
            )
            .exec(&*write)
            .await?;
        write
            .record(owner, kind::CHALLENGE, site_id, "delete")
            .await?;
        write.commit().await
    }

    /// Open challenges that have not expired: token -> key authorization.
    pub async fn challenges(&self) -> Result<HashMap<String, String>, StoreError> {
        Ok(acme_challenge::Entity::find()
            .filter(acme_challenge::Column::ExpiresAt.gte(now()))
            .all(self.db())
            .await?
            .into_iter()
            .map(|m| (m.token, m.key_authorization))
            .collect())
    }
}

/// Validity (not before, not after; Unix seconds) of the first
/// certificate in a PEM chain.
pub fn cert_validity(chain_pem: &str) -> Result<(i64, i64), String> {
    let (_, pem) = x509_parser::pem::parse_x509_pem(chain_pem.as_bytes())
        .map_err(|err| format!("certificate: {err}"))?;
    let cert = pem
        .parse_x509()
        .map_err(|err| format!("certificate: {err}"))?;
    let validity = cert.validity();
    Ok((
        validity.not_before.timestamp(),
        validity.not_after.timestamp(),
    ))
}

/// A stored certificate as the edges weigh it ([`WeighedCert`]): its names
/// and the expiry of its leaf, read as an edge reads it.
struct StoredCert {
    hostnames: Vec<String>,
    not_after: Option<i64>,
}

impl StoredCert {
    /// As an edge loads it ([`super::EdgeCert`]): `None` without a
    /// certificate and key, or when they do not load ([`loads_at_edge`]),
    /// since an edge skips those; an expiry that does not read counts as
    /// expired.
    fn new(hostnames: &[String], cert_pem: Option<&str>, key_pem: Option<&str>) -> Option<Self> {
        let (cert_pem, key_pem) = cert_pem.zip(key_pem)?;
        if !loads_at_edge(cert_pem, key_pem) {
            return None;
        }
        Some(Self {
            hostnames: hostnames.to_vec(),
            not_after: cert_validity(cert_pem).ok().map(|(_, not_after)| not_after),
        })
    }
}

/// Whether a certificate chain and key load as an edge loads them
/// ([`certified_key`]).
///
/// Cached rather than checked when stored: the answer depends only on the
/// two PEMs, so it is remembered per SHA-256 of them, and the full
/// [`certified_key`] check runs once per pair and process (again after the
/// cache was cleared). A check on store alone would trust rows written
/// without it; the cache keeps the edge's exact check for every row, while
/// the certificate status and the issuer's passes parse each key only once.
fn loads_at_edge(cert_pem: &str, key_pem: &str) -> bool {
    /// Bound on the remembered pairs; cleared as a whole when reached.
    const MAX: usize = 100_000;
    static LOADS: LazyLock<Mutex<HashMap<[u8; 32], bool>>> = LazyLock::new(Default::default);

    let mut digest = Sha256::new();
    // The certificate's length first, so no two pairs hash the same bytes.
    digest.update((cert_pem.len() as u64).to_be_bytes());
    digest.update(cert_pem.as_bytes());
    digest.update(key_pem.as_bytes());
    let digest: [u8; 32] = digest.finalize().into();
    if let Some(loads) = LOADS.lock().expect("not poisoned").get(&digest) {
        return *loads;
    }
    let loads = certified_key(cert_pem, key_pem).is_ok();
    let mut cache = LOADS.lock().expect("not poisoned");
    if cache.len() >= MAX {
        cache.clear();
    }
    cache.insert(digest, loads);
    loads
}

impl ZoneCert {
    /// Whether the certificate serves at the edges at `now`: it has a
    /// certificate and key that load as an edge loads them
    /// ([`loads_at_edge`]), and its leaf has not expired. A zone whose
    /// certificate fails this check also needs a new one.
    pub fn serves_at_edge(&self, now: i64) -> bool {
        StoredCert::new(
            &self.hostnames,
            self.cert_pem.as_deref(),
            self.key_pem.as_deref(),
        )
        .is_some_and(|c| c.fresh(now))
    }
}

impl WeighedCert for StoredCert {
    fn names(&self, name: &str) -> bool {
        self.hostnames.iter().any(|n| n == name)
    }

    fn expiry(&self) -> Option<i64> {
        self.not_after
    }
}

/// What the edges serve beside the sites' own certificates, for the
/// certificate status.
struct ZoneServing {
    /// The issuer's switch `[acme] zone_certs` ([`ZoneCertsSwitch`]).
    on: bool,
    /// The zones [`ZoneIndex::serving_cert`] may ask for (see
    /// [`Store::zone_serving`]), with the certificate rows of the owner's.
    zones: ZoneIndex,
    /// Zone ID -> its certificate, as an edge loads it (the owner's zones).
    certs: HashMap<Uuid, StoredCert>,
    /// The owner's deleted zones' certificates, as an edge loads them:
    /// name, owner when deleted, certificate.
    retired: Vec<(String, String, StoredCert)>,
}

impl ZoneServing {
    /// The entry for `host` of a site of `owner` (with `own`, the site's
    /// certificate) in [`CertStatus::zone_served`]:
    /// - taken over by the issuer's rule ([`ZoneIndex::serving_cert`]: zone on, certificate live,
    ///   covering `host` and serving at the edges), only with the issuer's zone certificates on;
    /// - otherwise a fallback while the site has no unexpired certificate of its own covering
    ///   `host`, when the edges serve a zone's or a deleted zone's certificate for it anyway
    ///   ([`served_cert`], the choice SNI makes).
    ///
    /// The expiry is the leaf's, as the edges read it.
    fn served(
        &self,
        host: &str,
        owner: &str,
        own: Option<&StoredCert>,
        now: i64,
    ) -> Option<ZoneServed> {
        if self.on
            && let Some((zone, _)) = self.zones.serving_cert(host, owner, now)
            // Present: `serving_cert` only returns zones whose certificate loads.
            && let Some(not_after) = self.certs.get(&zone.id).and_then(|c| c.not_after)
        {
            return Some(ZoneServed {
                hostname: host.to_owned(),
                zone: zone.name.clone(),
                not_after,
                fallback: false,
                retired: false,
            });
        }
        if own.is_some_and(|c| c.covers(host) && c.fresh(now)) {
            return None;
        }
        let served = served_cert(
            host,
            owner,
            own,
            |name| {
                let zone = self.zones.named(name)?;
                Some((zone.owner.as_str(), self.certs.get(&zone.id)))
            },
            self.retired
                .iter()
                .map(|(name, owner, cert)| (name.as_str(), owner.as_str(), cert)),
            now,
        )?;
        let (zone, cert, retired) = match served {
            Served::Site(_) => return None,
            Served::Zone { zone, cert } => (zone, cert, false),
            Served::Retired { zone, cert } => (zone, cert, true),
        };
        Some(ZoneServed {
            hostname: host.to_owned(),
            zone: zone.to_owned(),
            // Unexpired, so known: SNI serves no zone's certificate otherwise.
            not_after: cert.not_after?,
            fallback: true,
            retired,
        })
    }
}

/// A site's certificate row as the API shows it, with the names zone
/// certificates serve ([`ZoneServing::served`]).
fn status(site: super::Site, row: Option<SiteCert>, zones: &ZoneServing, now: i64) -> CertStatus {
    let own = row
        .as_ref()
        .and_then(|r| StoredCert::new(&r.hostnames, r.cert_pem.as_deref(), r.key_pem.as_deref()));
    let zone_served = site
        .hostnames
        .iter()
        .filter_map(|host| zones.served(host, &site.owner, own.as_ref(), now))
        .collect();
    let row = row.unwrap_or(SiteCert {
        site_id: site.id,
        hostnames: Vec::new(),
        cert_pem: None,
        key_pem: None,
        not_after: None,
        failures: 0,
        last_error: None,
        next_attempt_at: 0,
        updated_at: 0,
    });
    CertStatus {
        site_id: site.id,
        site: site.name,
        hostnames: site.hostnames,
        covered: if row.cert_pem.is_some() {
            row.hostnames
        } else {
            Vec::new()
        },
        not_after: row.not_after,
        failures: row.failures,
        last_error: row.last_error,
        next_attempt_at: (row.next_attempt_at > 0).then_some(row.next_attempt_at),
        dns01: Vec::new(),
        zone_served,
    }
}

#[cfg(test)]
mod tests {
    use crate::store::{DEFAULT_OWNER, Key, Retry, SiteSpec, testing};

    async fn site(store: &crate::store::Store) -> uuid::Uuid {
        store
            .create_site(
                DEFAULT_OWNER,
                testing::site_spec("s", &["a.example.com"], "http://10.0.0.1:8080"),
            )
            .await
            .unwrap()
            .id
    }

    /// A certificate ordered for a site that moved meanwhile: its event
    /// goes to the new owner only.
    #[tokio::test]
    async fn an_issued_certificate_goes_to_the_sites_owner_now() {
        use mycel_api::types::{MoveTunnels, OwnerMove, events::kinds::CERT_ISSUED};

        use crate::store::{After, EventFilter, PagesLimits};

        for test in testing::all().await {
            let store = &test.store;
            let id = site(store).await;
            let request = OwnerMove {
                to: "acme".into(),
                zones: Vec::new(),
                sites: vec![id.to_string()],
                tunnels: MoveTunnels::Move,
                dry_run: false,
            };
            store
                .move_owned(DEFAULT_OWNER, &request, &PagesLimits::default())
                .await
                .unwrap();
            let names = vec!["a.example.com".to_owned()];
            store
                .install_cert(DEFAULT_OWNER, id, &names, "CERT", "KEY", 999)
                .await
                .unwrap();
            let issued = |owner: &str| EventFilter {
                owner: Some(owner.into()),
                kinds: Some(vec![CERT_ISSUED.into()]),
            };
            let page = |owner| async move {
                store
                    .events_page(&issued(owner), After::Oldest, 10)
                    .await
                    .unwrap()
                    .events
            };
            assert!(page(DEFAULT_OWNER).await.is_empty());
            let events = page("acme").await;
            assert_eq!(events.len(), 1);
            assert_eq!(events[0].subject, Some(id.to_string()));
        }
    }

    #[tokio::test]
    async fn certs_and_backoff() {
        for test in testing::all().await {
            let store = &test.store;
            let id = site(store).await;
            assert!(store.site_certs().await.unwrap().is_empty());

            store
                .cert_attempt_failed(id, "no name points here", Retry::Later { at: 100 })
                .await
                .unwrap();
            store
                .cert_attempt_failed(id, "refused", Retry::Failed { at: 200 })
                .await
                .unwrap();
            let row = store.site_certs().await.unwrap().remove(&id).unwrap();
            assert_eq!(row.failures, 1);
            assert_eq!(row.next_attempt_at, 200);
            assert_eq!(row.last_error.as_deref(), Some("refused"));
            assert!(row.cert_pem.is_none());

            let before = store.version().await.unwrap();
            let names = vec!["a.example.com".to_owned()];
            store
                .install_cert(DEFAULT_OWNER, id, &names, "CERT", "KEY", 999)
                .await
                .unwrap();
            assert!(store.version().await.unwrap() > before);
            let row = store.site_certs().await.unwrap().remove(&id).unwrap();
            assert_eq!(row.hostnames, names);
            assert_eq!(row.cert_pem.as_deref(), Some("CERT"));
            assert_eq!((row.failures, row.next_attempt_at), (0, 0));

            // A failed renewal keeps the certificate.
            store
                .cert_attempt_failed(id, "boom", Retry::Failed { at: 500 })
                .await
                .unwrap();
            store
                .renew_cert_now(DEFAULT_OWNER, &Key::Name("s".into()))
                .await
                .unwrap();
            let row = store.site_certs().await.unwrap().remove(&id).unwrap();
            assert_eq!(row.cert_pem.as_deref(), Some("CERT"));
            assert_eq!((row.failures, row.next_attempt_at), (1, 0));

            // A second renew inside the interval keeps the backoff.
            store
                .cert_attempt_failed(id, "boom", Retry::Failed { at: 700 })
                .await
                .unwrap();
            store
                .renew_cert_now(DEFAULT_OWNER, &Key::Name("s".into()))
                .await
                .unwrap();
            let row = store.site_certs().await.unwrap().remove(&id).unwrap();
            assert_eq!((row.failures, row.next_attempt_at), (2, 700));

            // Once zone certificates take over: the bookkeeping goes, the
            // certificate stays, no change for the edges.
            store
                .cert_attempt_failed(id, "boom", Retry::Failed { at: 600 })
                .await
                .unwrap();
            let before = store.version().await.unwrap();
            store.forget_cert_attempts(id).await.unwrap();
            assert_eq!(store.version().await.unwrap(), before);
            let row = store.site_certs().await.unwrap().remove(&id).unwrap();
            assert_eq!(row.cert_pem.as_deref(), Some("CERT"));
            assert_eq!(
                (row.failures, row.last_error, row.next_attempt_at),
                (0, None, 0)
            );

            // Deleting the site removes its certificate.
            store
                .delete_site(DEFAULT_OWNER, &Key::Id(id))
                .await
                .unwrap();
            assert!(store.site_certs().await.unwrap().is_empty());
        }
    }

    /// `zone_served`: per name, by the issuer's rule only with the issuer's
    /// zone certificates on; what the edges serve anyway as fallbacks.
    #[tokio::test]
    async fn names_zone_certificates_serve() {
        use crate::store::{
            ZoneCertsSwitch::{Issuer, Local},
            ZonePatch, ZoneSpec,
            testing::cert,
        };

        for test in testing::all().await {
            let store = &test.store;
            let hostnames = [
                "web.example.com",
                "example.com",
                "a.b.example.com",
                "example.org",
                "www.example.org",
                "sub.example.com",
                "x.sub.example.com",
                "off.test",
                "shop.example.net",
            ];
            store
                .create_site(
                    "o",
                    testing::site_spec("s", &hostnames, "http://10.0.0.1:8080"),
                )
                .await
                .unwrap();
            // Two zones of o with live certificates (example.org's for the
            // zone only), a subzone of another owner, a zone switched off.
            for (zone, owner, names, not_after) in [
                (
                    "example.com",
                    "o",
                    &["example.com", "*.example.com"][..],
                    1001,
                ),
                ("example.org", "o", &["example.org"][..], 1002),
                (
                    "sub.example.com",
                    "t",
                    &["sub.example.com", "*.sub.example.com"][..],
                    1003,
                ),
                ("off.test", "o", &["off.test", "*.off.test"][..], 1004),
            ] {
                let spec = ZoneSpec {
                    owner: owner.into(),
                    enabled: None,
                };
                store.put_zone(zone, &spec).await.unwrap();
                let id = store
                    .zones()
                    .await
                    .unwrap()
                    .into_iter()
                    .find(|z| z.name == zone)
                    .unwrap()
                    .id;
                let (pem, key) = cert(names, 2000, 3000);
                let names: Vec<String> = names.iter().map(|n| n.to_string()).collect();
                store
                    .install_zone_cert(owner, id, &names, &pem, &key, not_after)
                    .await
                    .unwrap();
            }
            let off = ZonePatch {
                enabled: Some(false),
            };
            store.update_zone("o", "off.test", &off).await.unwrap();

            // The rows say 1001 to 1004; the status shows the leaves'
            // expiry (until 3000), as the edges read it.
            let leaf = cert(&["x.test"], 2000, 3000).0;
            let leaf = crate::store::cert_validity(&leaf).unwrap().1;
            let on = vec![
                served("web.example.com", "example.com", leaf, false, false),
                served("example.com", "example.com", leaf, false, false),
                served("example.org", "example.org", leaf, false, false),
                // Switched off: not taken over, but still served.
                served("off.test", "off.test", leaf, true, false),
            ];
            let status =
                |switch| async move { store.cert_status("o", switch).await.unwrap().remove(0) };
            assert_eq!(status(Local(true)).await.zone_served, on);
            // Zone certificates off at the issuer: nothing taken over, the
            // edges serve them anyway.
            let off = vec![
                served("web.example.com", "example.com", leaf, true, false),
                served("example.com", "example.com", leaf, true, false),
                served("example.org", "example.org", leaf, true, false),
                served("off.test", "off.test", leaf, true, false),
            ];
            assert_eq!(status(Local(false)).await.zone_served, off);
            // The same on renew.
            let renew = |switch| async move {
                store
                    .renew_cert("o", &Key::Name("s".into()), switch)
                    .await
                    .unwrap()
                    .zone_served
            };
            assert_eq!(renew(Local(true)).await, on);
            assert_eq!(renew(Local(false)).await, off);

            // The issuer elsewhere: off until it noted its switch, then as
            // noted; a note records no change.
            assert_eq!(store.issuer_zone_certs().await.unwrap(), None);
            assert_eq!(status(Issuer).await.zone_served, off);
            let before = store.version().await.unwrap();
            store.note_issuer_zone_certs(true).await.unwrap();
            assert_eq!(store.version().await.unwrap(), before);
            let noted = store.issuer_zone_certs().await.unwrap().unwrap();
            assert!(noted.on && noted.at >= crate::store::now() - 60);
            assert_eq!(status(Issuer).await.zone_served, on);
            assert_eq!(renew(Issuer).await, on);
            // This node's own switch wins: it runs the issuer.
            assert_eq!(status(Local(false)).await.zone_served, off);
            store.note_issuer_zone_certs(false).await.unwrap();
            assert!(!store.issuer_zone_certs().await.unwrap().unwrap().on);
            assert_eq!(status(Issuer).await.zone_served, off);
            assert_eq!(renew(Issuer).await, off);
        }
    }

    fn served(
        hostname: &str,
        zone: &str,
        not_after: i64,
        fallback: bool,
        retired: bool,
    ) -> crate::store::ZoneServed {
        crate::store::ZoneServed {
            hostname: hostname.into(),
            zone: zone.into(),
            not_after,
            fallback,
            retired,
        }
    }

    /// Fallback entries: a zone's (or a deleted zone's) unexpired
    /// certificate the edges serve for a name the issuer's rule does not
    /// spare, while the site has no unexpired certificate of its own
    /// covering it; as SNI chooses.
    #[tokio::test]
    async fn fallbacks_while_the_site_has_none_of_its_own() {
        use crate::store::{
            ZoneCertsSwitch, ZonePatch, ZoneSpec, certified_key, now,
            testing::{cert, cert_between},
        };

        const DAY: i64 = 86_400;
        for test in testing::all().await {
            let store = &test.store;
            let create = |owner: &'static str, name: &'static str, hostnames: &[&str]| {
                let spec = testing::site_spec(name, hostnames, "http://10.0.0.1:8080");
                async move { store.create_site(owner, spec).await.unwrap().id }
            };
            let mine = create("o", "s", &["a.renew.test", "a.gone.test", "a.off.test"]).await;
            create(
                "t",
                "theirs",
                &["b.renew.test", "b.gone.test", "b.off.test"],
            )
            .await;
            let zone = |name: &'static str, owner: &'static str, pem: String, key: String| async move {
                let spec = ZoneSpec {
                    owner: owner.into(),
                    enabled: None,
                };
                store.put_zone(name, &spec).await.unwrap();
                let id = store
                    .zones()
                    .await
                    .unwrap()
                    .into_iter()
                    .find(|z| z.name == name)
                    .unwrap()
                    .id;
                let names = [name.to_owned(), format!("*.{name}")];
                let expiry = crate::store::cert_validity(&pem).unwrap().1;
                store
                    .install_zone_cert(owner, id, &names, &pem, &key, expiry)
                    .await
                    .unwrap();
                (expiry, certified_key(&pem, &key).unwrap().cert.clone())
            };
            // renew.test: renewing (not live any more, not expired);
            // gone.test: live; off.test: live, switched off.
            let now = now();
            let (pem, key) = cert_between(
                &["renew.test", "*.renew.test"],
                now - 60 * DAY,
                now + 5 * DAY,
            );
            let (renewing, renewing_leaf) = zone("renew.test", "o", pem, key).await;
            let (pem, key) = cert(&["gone.test", "*.gone.test"], 2000, 3000);
            let (live, gone_leaf) = zone("gone.test", "o", pem, key).await;
            let (pem, key) = cert(&["off.test", "*.off.test"], 2000, 3000);
            let (off, off_leaf) = zone("off.test", "o", pem, key).await;
            let switch_off = ZonePatch {
                enabled: Some(false),
            };
            store
                .update_zone("o", "off.test", &switch_off)
                .await
                .unwrap();

            let status = |owner: &'static str| async move {
                store
                    .cert_status(owner, ZoneCertsSwitch::Local(true))
                    .await
                    .unwrap()
                    .remove(0)
                    .zone_served
            };
            let fallbacks = vec![
                served("a.renew.test", "renew.test", renewing, true, false),
                served("a.gone.test", "gone.test", live, false, false),
                served("a.off.test", "off.test", off, true, false),
            ];
            assert_eq!(status("o").await, fallbacks);
            // SNI serves each name the zone certificate the status reports.
            let snapshot = store.snapshot().await.unwrap();
            for (host, leaf) in [
                ("a.renew.test", &renewing_leaf),
                ("a.gone.test", &gone_leaf),
                ("a.off.test", &off_leaf),
            ] {
                assert_eq!(snapshot.cert(host).unwrap().cert, *leaf, "{host}");
            }
            // Another owner's sites: never.
            assert!(status("t").await.is_empty());
            for host in ["b.renew.test", "b.gone.test", "b.off.test"] {
                assert!(snapshot.cert(host).is_none(), "{host}");
            }

            // gone.test deleted: its retired certificate stands in for the
            // old owner's site, also once another owner puts it again.
            store.delete_zone("gone.test").await.unwrap();
            let retired = vec![
                served("a.renew.test", "renew.test", renewing, true, false),
                served("a.gone.test", "gone.test", live, true, true),
                served("a.off.test", "off.test", off, true, false),
            ];
            assert_eq!(status("o").await, retired);
            let snapshot = store.snapshot().await.unwrap();
            assert_eq!(snapshot.cert("a.gone.test").unwrap().cert, gone_leaf);
            assert!(snapshot.cert("b.gone.test").is_none());
            let (pem, key) = cert(&["gone.test", "*.gone.test"], 2000, 2950);
            let (theirs, theirs_leaf) = zone("gone.test", "t", pem, key).await;
            assert_eq!(status("o").await, retired);
            // The new owner's site gets its zone's certificate, never the
            // retired one.
            assert_eq!(
                status("t").await,
                [served("b.gone.test", "gone.test", theirs, false, false)]
            );
            let snapshot = store.snapshot().await.unwrap();
            assert_eq!(snapshot.cert("a.gone.test").unwrap().cert, gone_leaf);
            assert_eq!(snapshot.cert("b.gone.test").unwrap().cert, theirs_leaf);
            // Zone certificates off at the issuer: nothing taken over, the
            // same fallbacks.
            let off_here = |owner: &'static str| async move {
                store
                    .cert_status(owner, ZoneCertsSwitch::Local(false))
                    .await
                    .unwrap()
                    .remove(0)
                    .zone_served
            };
            assert_eq!(off_here("o").await, retired);
            assert_eq!(
                off_here("t").await,
                [served("b.gone.test", "gone.test", theirs, true, false)]
            );

            // An expired certificate of the site's own changes nothing.
            let names = ["a.gone.test".to_owned(), "a.off.test".to_owned()];
            let (pem, key) = cert(&["a.gone.test", "a.off.test"], 2000, 2001);
            store
                .install_cert("o", mine, &names, &pem, &key, 0)
                .await
                .unwrap();
            assert_eq!(status("o").await, retired);
            // An unexpired one: no fallback for the names it covers.
            let (pem, key) = cert(&["a.gone.test", "a.off.test"], 2000, 2900);
            store
                .install_cert("o", mine, &names, &pem, &key, 0)
                .await
                .unwrap();
            assert_eq!(status("o").await, retired[..1]);
            assert_eq!(off_here("o").await, retired[..1]);
        }
    }

    /// Puts zone `name` of `owner` with a certificate for `name` and
    /// `*.name`, using `key` in place of the certificate's own key if given;
    /// returns the zone's ID.
    async fn zone_with_cert(
        store: &crate::store::Store,
        name: &str,
        owner: &str,
        key: Option<&str>,
    ) -> uuid::Uuid {
        let spec = crate::store::ZoneSpec {
            owner: owner.into(),
            enabled: None,
        };
        store.put_zone(name, &spec).await.unwrap();
        let id = store
            .zones()
            .await
            .unwrap()
            .into_iter()
            .find(|z| z.name == name)
            .unwrap()
            .id;
        let names = [name.to_owned(), format!("*.{name}")];
        let (pem, own_key) = testing::cert(&[&names[0], &names[1]], 2000, 3000);
        store
            .install_zone_cert(owner, id, &names, &pem, key.unwrap_or(&own_key), 0)
            .await
            .unwrap();
        id
    }

    fn spec(hostnames: &[&str]) -> SiteSpec {
        testing::site_spec("s", hostnames, "http://10.0.0.1:8080")
    }

    /// `zone_serving` loads only zones, certificates and retired certificates
    /// that may serve the owner's names.
    #[tokio::test]
    async fn loads_only_what_may_serve_the_owners_sites() {
        for test in testing::all().await {
            let store = &test.store;
            let hosts = ["www.example.com", "x.sub.example.com", "gone.test"];
            store.create_site("o", spec(&hosts)).await.unwrap();
            store
                .create_site("t", spec(&["a.elsewhere.test", "a.gone.test"]))
                .await
                .unwrap();
            let example = zone_with_cert(store, "example.com", "o", None).await;
            // Another owner's subzone: loaded (it stops the parent's), its
            // certificate not.
            let sub = zone_with_cert(store, "sub.example.com", "t", None).await;
            // Zones that match none of o's names: neither is loaded, though
            // mine.test is o's.
            zone_with_cert(store, "elsewhere.test", "t", None).await;
            zone_with_cert(store, "mine.test", "o", None).await;
            // Retired: o's under a candidate name; t's under the same name.
            zone_with_cert(store, "gone.test", "o", None).await;
            store.delete_zone("gone.test").await.unwrap();
            zone_with_cert(store, "gone.test", "t", None).await;
            store.delete_zone("gone.test").await.unwrap();
            assert_eq!(store.retired_zone_certs().await.unwrap().len(), 2);

            let sites = store.list_sites("o").await.unwrap();
            let serving = store.zone_serving("o", &sites, true).await.unwrap();
            let mut zones: Vec<_> = serving.zones.zones().map(|z| z.id).collect();
            zones.sort();
            let mut expected = vec![example, sub];
            expected.sort();
            assert_eq!(zones, expected);
            assert!(serving.zones.cert(example).is_some());
            assert!(serving.zones.cert(sub).is_none());
            assert_eq!(serving.certs.keys().collect::<Vec<_>>(), [&example]);
            let retired: Vec<_> = serving
                .retired
                .iter()
                .map(|(name, owner, _)| (name.as_str(), owner.as_str()))
                .collect();
            assert_eq!(retired, [("gone.test", "o")]);

            // Without names: nothing at all.
            let serving = store.zone_serving("o", &[], true).await.unwrap();
            assert_eq!(serving.zones.zones().count(), 0);
            assert!(serving.certs.is_empty() && serving.retired.is_empty());
        }
    }

    /// The cached check gives the same answer as `certified_key` for each
    /// pair: a key from another pair never loads, also on a cache hit.
    #[test]
    fn the_cached_check_tells_pairs_apart() {
        let (pem, key) = testing::cert(&["a.test"], 2000, 3000);
        let (other_pem, other) = testing::cert(&["a.test"], 2000, 3000);
        for _ in 0..2 {
            assert!(super::loads_at_edge(&pem, &key));
            assert!(super::loads_at_edge(&other_pem, &other));
            assert!(!super::loads_at_edge(&pem, &other));
            assert!(!super::loads_at_edge(&other_pem, &key));
            assert!(!super::loads_at_edge(&pem, "KEY"));
        }
    }

    /// A certificate whose key does not load serves nothing at the edges,
    /// so the status names none: neither taken over nor as a fallback, nor
    /// once retired.
    #[tokio::test]
    async fn certificates_that_do_not_load_serve_nothing() {
        use crate::store::ZoneCertsSwitch::Local;

        for test in testing::all().await {
            let store = &test.store;
            store
                .create_site("o", spec(&["a.bad.test", "bad.test"]))
                .await
                .unwrap();
            zone_with_cert(store, "bad.test", "o", Some("KEY")).await;
            let status =
                |switch| async move { store.cert_status("o", switch).await.unwrap().remove(0) };
            assert!(status(Local(true)).await.zone_served.is_empty());
            assert!(status(Local(false)).await.zone_served.is_empty());
            let snapshot = store.snapshot().await.unwrap();
            assert!(snapshot.cert("a.bad.test").is_none());

            store.delete_zone("bad.test").await.unwrap();
            assert_eq!(store.retired_zone_certs().await.unwrap().len(), 1);
            assert!(status(Local(true)).await.zone_served.is_empty());
            let snapshot = store.snapshot().await.unwrap();
            assert!(snapshot.cert("a.bad.test").is_none());
        }
    }

    /// The status reads its rows in chunks of `IN_CHUNK` (2 in tests): many
    /// sites, zones and retired certificates come out as in one go.
    #[tokio::test]
    async fn status_reads_in_chunks() {
        use crate::store::ZoneCertsSwitch::Local;

        let leaf = crate::store::cert_validity(&testing::cert(&["x.test"], 2000, 3000).0)
            .unwrap()
            .1;
        for test in testing::all().await {
            let store = &test.store;
            let mut ids = Vec::new();
            for n in 0..6 {
                let host = format!("www.z{n}.test");
                let mut spec = spec(&[&host]);
                spec.name = format!("s{n}");
                ids.push(store.create_site("o", spec).await.unwrap().id);
                zone_with_cert(store, &format!("z{n}.test"), "o", None).await;
            }
            // z4 and z5 deleted: their certificates retired.
            store.delete_zone("z4.test").await.unwrap();
            store.delete_zone("z5.test").await.unwrap();
            // Certificates of their own for s0 to s3.
            for (n, id) in ids.iter().enumerate().take(4) {
                let names = [format!("www.z{n}.test")];
                let (pem, key) = testing::cert(&[&names[0]], 2000, 2900);
                store
                    .install_cert("o", *id, &names, &pem, &key, 0)
                    .await
                    .unwrap();
            }

            let sites = store.list_sites("o").await.unwrap();
            let serving = store.zone_serving("o", &sites, true).await.unwrap();
            // 12 candidate names, 4 zones and 6 sites: several chunks each.
            const { assert!(super::IN_CHUNK < 4) };
            assert_eq!(serving.zones.zones().count(), 4);
            assert_eq!(serving.certs.len(), 4);
            assert_eq!(serving.retired.len(), 2);

            let status = store.cert_status("o", Local(true)).await.unwrap();
            assert_eq!(status.len(), 6);
            for (n, status) in status.iter().enumerate() {
                let host = format!("www.z{n}.test");
                let zone = format!("z{n}.test");
                assert_eq!(status.site, format!("s{n}"));
                match n {
                    0..4 => {
                        assert_eq!(status.covered, std::slice::from_ref(&host));
                        assert_eq!(
                            status.zone_served,
                            [served(&host, &zone, leaf, false, false)]
                        );
                    }
                    _ => {
                        assert!(status.covered.is_empty());
                        assert_eq!(status.zone_served, [served(&host, &zone, leaf, true, true)]);
                    }
                }
            }
        }
    }

    /// The issuer's noted switch counts only while the issuer keeps noting
    /// it: a note older than `MAX_AGE` is off.
    #[tokio::test]
    async fn an_old_note_of_the_issuer_counts_as_off() {
        use crate::store::{IssuerZoneCerts, ZoneCertsSwitch::Issuer, now};

        let fresh = IssuerZoneCerts { on: true, at: 1000 };
        assert!(fresh.on_at(1000 + IssuerZoneCerts::MAX_AGE));
        assert!(!fresh.on_at(1001 + IssuerZoneCerts::MAX_AGE));
        // From the future (clock skew): counts.
        assert!(fresh.on_at(900));
        assert!(
            !IssuerZoneCerts {
                on: false,
                at: 1000
            }
            .on_at(1000)
        );

        for test in testing::all().await {
            let store = &test.store;
            store
                .create_site("o", spec(&["www.example.com"]))
                .await
                .unwrap();
            zone_with_cert(store, "example.com", "o", None).await;
            let taken_over = || async {
                let status = store.cert_status("o", Issuer).await.unwrap().remove(0);
                status.zone_served.iter().any(|s| !s.fallback)
            };
            store.note_issuer_zone_certs(true).await.unwrap();
            assert!(taken_over().await);

            // A note from an issuer that stopped long ago.
            let old = IssuerZoneCerts {
                on: true,
                at: now() - IssuerZoneCerts::MAX_AGE - 60,
            };
            let value = serde_json::to_string(&old).unwrap();
            super::set_meta(store.db(), super::ISSUER_ZONE_CERTS, value)
                .await
                .unwrap();
            assert_eq!(store.issuer_zone_certs().await.unwrap(), Some(old));
            assert!(!taken_over().await);
        }
    }

    #[tokio::test]
    async fn challenges_and_account() {
        for test in testing::all().await {
            let store = &test.store;
            let id = site(store).await;
            let far = crate::store::now() + 600;
            store
                .open_challenges(
                    DEFAULT_OWNER,
                    id,
                    &[("t1".into(), "t1.k".into()), ("t2".into(), "t2.k".into())],
                    far,
                )
                .await
                .unwrap();
            store
                .open_challenges(DEFAULT_OWNER, id, &[("old".into(), "x".into())], 1)
                .await
                .unwrap();
            let open = store.challenges().await.unwrap();
            assert_eq!(open.len(), 2);
            assert_eq!(open["t1"], "t1.k");
            store
                .close_challenges(DEFAULT_OWNER, id, &["t1".into()])
                .await
                .unwrap();
            assert_eq!(
                store.challenges().await.unwrap().keys().collect::<Vec<_>>(),
                ["t2"]
            );

            let dir = "https://acme.test/dir";
            assert!(store.acme_account(dir).await.unwrap().is_none());
            store.save_acme_account(dir, "{\"a\":1}").await.unwrap();
            store.save_acme_account(dir, "{\"a\":2}").await.unwrap();
            assert_eq!(
                store.acme_account(dir).await.unwrap().as_deref(),
                Some("{\"a\":2}")
            );
        }
    }
}
