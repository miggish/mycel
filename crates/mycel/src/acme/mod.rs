//! Certificates for visitors from an ACME CA (Let's Encrypt by default),
//! over HTTP-01. The issuer looks at every site once a minute (and when the
//! store changes) and orders a certificate when a site has none, gained a
//! name, or its certificate expires soon.
//!
//! Before ordering it checks which names actually reach an edge: it opens a
//! probe challenge and fetches it through each name, like the CA would.
//! Names that do not answer (DNS not pointed yet) stay out of the order, so
//! they never count against the CA's failed-validation limits.
//!
//! Wildcard names need DNS-01: with `[acme.dns01]` they go through
//! [`dns01`] (CNAME delegation to a zone Mycel writes); without it they are
//! left out. A name B goes along over DNS-01 when `*.B` does.
//!
//! Zone certificates (`[acme] zone_certs`, needs `[acme.dns01]`): before
//! the sites, each zone the DNS operator reported gets one certificate for
//! `Z` and `*.Z` over DNS-01, when it is switched on and serves at least
//! one site's name ([`serving_zone`], the same rule SNI uses). It is due
//! when a site's certificate would be (none yet, other names, renewal
//! window) and also once it is no longer live. Its CNAME
//! `_acme-challenge.Z` must be in place first; while it is not, the zone
//! waits without a failure counted. A zone gone or given to another owner
//! while its order ran keeps nothing.
//!
//! A site then orders nothing of its own for a name whose zone is switched
//! on and has a live certificate covering it ([`zone_cert_live`]): a new
//! site under the zone gets no order, a site's certificate for only such
//! names is not renewed (SNI already prefers the zone's), and names two
//! labels down or in other zones still get one. "Live" ends before the
//! certificate does, so sites order their own again in time when the
//! zone's renewal keeps failing. With the switch off, or the zone off,
//! sites are ordered as without zones. The rule is
//! [`ZoneIndex::serving_cert`], which the certificate status uses too; a
//! zone certificate the edges do not serve (its key does not load, or it
//! expired) spares no site its own ([`ZoneCert::serves_at_edge`]). A site
//! whose names all are taken over has its old errors cleared (it orders
//! nothing any more). The issuer notes the switch in the store for API
//! nodes that do not run the issuer (see `note_zone_certs`).
//!
//! A deleted zone's certificate is retired: edges serve it to the old
//! owner's sites until they have their own, and it spares no site an
//! order, so the sites order theirs at once. Each pass drops the retired
//! certificates that expired.
//!
//! [`serving_zone`]: crate::store::serving_zone

pub mod dns01;

use std::{
    collections::HashSet,
    net::{IpAddr, SocketAddr},
    path::Path,
    time::Duration,
};

use http::{Request, StatusCode, Uri};
use http_body_util::{BodyExt, Empty, Limited};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::TokioExecutor,
};
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, AuthorizedIdentifier, ChallengeType,
    Identifier, NewAccount, NewOrder, OrderStatus, RetryPolicy,
};
use tracing::{info, warn};

use self::dns01::Dns01;
use crate::{
    config::AcmeConfig,
    store::{
        EXPIRING_WITHIN, ExpiringCert, IssuerZoneCerts, Retry, Site, SiteCert, Store, StoreError,
        ZoneCert, ZoneIndex, ZoneRow, cert_validity, certified_key, covers, now, zone_cert_live,
        zone_cert_names,
    },
};

/// How often the issuer looks at all sites.
const PASS_INTERVAL: Duration = Duration::from_secs(60);
/// Next look at a site whose names do not point at the edges yet.
const RECHECK: i64 = 10 * 60;
/// Backoff after failed orders: 5 min, doubling, at most a day.
const BACKOFF_BASE: i64 = 5 * 60;
const BACKOFF_MAX: i64 = 24 * 3600;
/// How long challenges stay open.
const CHALLENGE_TTL: i64 = 10 * 60;
/// Time for the edge in this process to pick up new challenges before the
/// CA looks.
const PUBLISH_DELAY: Duration = Duration::from_secs(2);
/// Remote edges seen within this many seconds must confirm new challenges
/// before the CA is asked.
const EDGE_ACTIVE_SECS: i64 = 120;
/// The CA is asked after this at the latest, confirmed or not.
const EDGE_ACK_TIMEOUT: Duration = Duration::from_secs(15);
/// The self-check's request timeout.
const PROBE_TIMEOUT: Duration = Duration::from_secs(10);
/// Waiting for the CA: validation, then the certificate.
const ORDER_POLL: RetryPolicy = RetryPolicy::new()
    .initial_delay(Duration::from_secs(1))
    .backoff(1.5)
    .timeout(Duration::from_secs(120));

#[derive(Debug, thiserror::Error)]
pub enum AcmeError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("ACME: {0}")]
    Acme(#[from] instant_acme::Error),
    #[error("{0}")]
    Other(String),
}

/// Requests and renews the sites' certificates.
pub struct Issuer {
    store: Store,
    directory: String,
    contact: Vec<String>,
    renew_before: i64,
    directory_ca: Option<std::path::PathBuf>,
    account: Option<Account>,
    probe: Client<HttpConnector, Empty<bytes::Bytes>>,
    /// Tests: send every self-check request here instead of resolving the
    /// name.
    probe_addr: Option<SocketAddr>,
    /// Wildcard names, with `[acme.dns01]`.
    dns01: Option<Dns01>,
    /// Zone certificates (`[acme] zone_certs`; always with `dns01`).
    zone_certs: bool,
}

impl Issuer {
    /// Fails when the DNS-01 TSIG secret cannot be read, or zone
    /// certificates are on without DNS-01.
    pub fn new(store: Store, config: &AcmeConfig) -> Result<Self, String> {
        let mut connector = HttpConnector::new();
        connector.set_connect_timeout(Some(PROBE_TIMEOUT));
        let dns01 = config.dns01.as_ref().map(Dns01::new).transpose()?;
        if config.zone_certs && dns01.is_none() {
            return Err("[acme] zone_certs = true needs [acme.dns01]".into());
        }
        Ok(Self {
            store,
            directory: config.directory_url().to_owned(),
            contact: config.contact.clone(),
            renew_before: i64::try_from(config.renew_before().as_secs()).unwrap_or(i64::MAX),
            directory_ca: config.directory_ca.clone(),
            account: None,
            probe: Client::builder(TokioExecutor::new()).build(connector),
            probe_addr: None,
            dns01,
            zone_certs: config.zone_certs,
        })
    }

    /// Tests: self-check requests go to `addr` (an edge's HTTP listener).
    pub fn with_probe_addr(mut self, addr: SocketAddr) -> Self {
        self.probe_addr = Some(addr);
        self
    }

    /// Runs until the task is dropped.
    pub async fn run(mut self) {
        info!(
            directory = %self.directory,
            dns01_zone = self.dns01.as_ref().map_or("off", |d| d.zone()),
            zone_certs = if self.zone_certs { "on" } else { "off" },
            "certificates for visitors: on"
        );
        let mut changes = self.store.subscribe();
        let mut tick = crate::ticker(PASS_INTERVAL);
        // The switch note runs in a task of its own, so a long or blocked pass
        // cannot let it go stale; it stops with this future.
        let _note = AbortOnDrop(tokio::spawn(note_zone_certs(
            self.store.clone(),
            self.zone_certs,
        )));
        loop {
            tokio::select! {
                _ = tick.tick() => {}
                _ = changes.changed() => {}
            }
            if let Err(err) = self.pass().await {
                warn!("certificates: {err}");
            }
        }
    }

    /// One look at every zone (with zone certificates on), then at every
    /// site; orders what is due, one at a time.
    pub async fn pass(&mut self) -> Result<(), AcmeError> {
        if let Err(err) = self.store.note_issuer_zone_certs(self.zone_certs).await {
            warn!("cannot note the zone certificate switch: {err}");
        }
        match self.store.prune_retired_zone_certs(now()).await {
            Ok(0) => {}
            Ok(pruned) => info!(pruned, "expired certificates of deleted zones dropped"),
            Err(err) => warn!("cannot drop expired certificates of deleted zones: {err}"),
        }
        let sites = self.store.all_sites().await?;
        let zones = match self.zone_certs {
            true => {
                let zones = self.store.zone_index().await?;
                self.zone_pass(&sites, &zones).await;
                // Read again: a zone certificate installed above already
                // spares the sites their own orders in this pass.
                Some(self.store.zone_index().await?)
            }
            false => None,
        };
        let certs = self.store.site_certs().await?;
        for site in sites {
            // Per site: an order of an earlier site may have taken minutes.
            let now = now();
            let wanted = wanted_names(&site, self.dns01.is_some(), zones.as_ref(), now);
            let row = certs.get(&site.id);
            if wanted.is_empty() {
                // Zone certificates took over every name: what the site's
                // own orders left behind no longer applies.
                if row.is_some_and(|r| {
                    r.failures > 0 || r.last_error.is_some() || r.next_attempt_at > 0
                }) && !wanted_names(&site, self.dns01.is_some(), None, now).is_empty()
                    && let Err(err) = self.store.forget_cert_attempts(site.id).await
                {
                    // Only bookkeeping: the other sites go on.
                    warn!(site = %site.name, "cannot clear old certificate errors: {err}");
                }
                continue;
            }
            if !site_due(row, &wanted, self.renew_before, now) {
                continue;
            }
            if let Err(err) = self.attempt(&site, &wanted, row).await {
                let wait = backoff(row.map_or(0, |r| r.failures));
                warn!(site = %site.name, retry_in_s = wait, "certificate: {err}");
                // The backoff counts from now: the order may have taken
                // minutes. A failure counts for this site only; the others go on.
                if let Err(err) = self
                    .store
                    .cert_order_failed(
                        site.id,
                        &wanted,
                        &err.to_string(),
                        Retry::Failed {
                            at: crate::store::now() + wait,
                        },
                    )
                    .await
                {
                    warn!(site = %site.name, "cannot note the failed attempt: {err}");
                }
            }
        }
        if let Err(err) = self.note_expiring(zones.as_ref()).await {
            warn!("cannot note expiring certificates: {err}");
        }
        Ok(())
    }

    /// Notes the certificates this issuer keeps that expire soon
    /// ([`expires_soon`]; at most half of `renew_before`, so a short one
    /// does not report every certificate before its renewal is due): the
    /// sites' that still need one of their own, and with zone
    /// certificates on (`zones`) the zones' that sites need. The store
    /// writes one `cert.expiring` per certificate.
    async fn note_expiring(&self, zones: Option<&ZoneIndex>) -> Result<(), AcmeError> {
        let now = now();
        let soon =
            |not_after: Option<i64>| not_after.filter(|t| expires_soon(*t, self.renew_before, now));
        let sites = self.store.all_sites().await?;
        let certs = self.store.site_certs().await?;
        let mut expiring = Vec::new();
        for site in &sites {
            let Some(not_after) = certs.get(&site.id).and_then(|r| soon(r.not_after)) else {
                continue;
            };
            if !wanted_names(site, self.dns01.is_some(), zones, now).is_empty() {
                expiring.push(ExpiringCert {
                    owner: site.owner.clone(),
                    subject: site.id.to_string(),
                    not_after,
                });
            }
        }
        if let Some(zones) = zones {
            for zone in zones_needing(zones, &sites) {
                if let Some(not_after) = zones.cert(zone.id).and_then(|r| soon(r.not_after)) {
                    expiring.push(ExpiringCert {
                        owner: zone.owner.clone(),
                        subject: zone.name.clone(),
                        not_after,
                    });
                }
            }
        }
        let noted = self.store.note_expiring_certs(&expiring).await?;
        if noted > 0 {
            warn!(noted, "certificates expire soon and are not renewed yet");
        }
        Ok(())
    }

    /// Orders the certificates of the zones that need one and are due.
    /// Each zone on its own: a failure is noted for that zone (with the
    /// sites' backoff) and the others go on.
    async fn zone_pass(&mut self, sites: &[Site], zones: &ZoneIndex) {
        for zone in zones_needing(zones, sites) {
            let row = zones.cert(zone.id);
            if !zone_due(row, &zone.name, self.renew_before, now()) {
                continue;
            }
            let err = match self.zone_attempt(zone).await {
                Ok(()) => continue,
                Err(AcmeError::Store(StoreError::NotFound(_))) => {
                    info!(zone = %zone.name, "zone gone meanwhile");
                    continue;
                }
                Err(err) => err,
            };
            let wait = backoff(row.map_or(0, |r| r.failures));
            warn!(zone = %zone.name, retry_in_s = wait, "zone certificate: {err}");
            // The backoff counts from now: an earlier zone's order may have
            // taken minutes.
            if let Err(err) = self
                .store
                .zone_cert_attempt_failed(
                    zone.id,
                    &err.to_string(),
                    Retry::Failed { at: now() + wait },
                )
                .await
            {
                warn!(zone = %zone.name, "cannot note the failed attempt: {err}");
            }
        }
    }

    /// Checks the CNAME, then orders `Z` and `*.Z` over DNS-01. Without the
    /// CNAME the zone waits (no failure counted) and its status tells the
    /// owner which record to create.
    async fn zone_attempt(&mut self, zone: &ZoneRow) -> Result<(), AcmeError> {
        let dns01 = self.dns01.as_ref().ok_or_else(|| {
            AcmeError::Other("zone certificates need DNS-01, which is off".into())
        })?;
        if let Err(problem) = dns01.delegated(&zone.name).await {
            self.store
                .zone_cert_attempt_failed(zone.id, &problem, recheck_later())
                .await?;
            return Ok(());
        }
        let names = zone_names(&zone.name);
        let (chain, key, not_after) = self.order(None, &names).await?;
        // Install only a pair the edges can load; one that does not load
        // counts as a failed attempt.
        loads_at_edges(&chain, &key)?;
        // The certificate is for the zone's owner when the order started.
        let now_zone = self
            .store
            .zones()
            .await?
            .into_iter()
            .find(|z| z.id == zone.id);
        if now_zone.is_none_or(|z| z.owner != zone.owner) {
            warn!(zone = %zone.name, owner = %zone.owner,
                "zone gone or given to another owner while ordering: certificate dropped");
            return Ok(());
        }
        match self
            .store
            .install_zone_cert(&zone.owner, zone.id, &names, &chain, &key, not_after)
            .await
        {
            Ok(()) => {
                info!(zone = %zone.name, names = ?names, not_after, "zone certificate installed");
            }
            Err(StoreError::NotFound(_)) => {
                warn!(zone = %zone.name, "zone gone while ordering: certificate dropped");
            }
            Err(err) => return Err(err.into()),
        }
        Ok(())
    }

    /// Self-check, then an order if there is something to order. Names
    /// over HTTP-01 must answer a probe through an edge; names over DNS-01
    /// need their CNAME delegation.
    async fn attempt(
        &mut self,
        site: &Site,
        wanted: &[String],
        row: Option<&SiteCert>,
    ) -> Result<(), AcmeError> {
        let mut problems = Vec::new();
        let mut via_dns: Vec<&str> = Vec::new();
        if let Some(dns01) = &self.dns01 {
            for name in wanted {
                if let Some(base) = name.strip_prefix("*.") {
                    match dns01.delegated(base).await {
                        Ok(()) => via_dns.push(name),
                        Err(problem) => problems.push(problem),
                    }
                }
            }
            // B goes along when *.B does: same record, no probe.
            let bases: Vec<&str> = via_dns.iter().map(|n| &n[2..]).collect();
            via_dns.extend(
                wanted
                    .iter()
                    .map(String::as_str)
                    .filter(|n| bases.contains(n)),
            );
        }
        let http: Vec<String> = wanted
            .iter()
            .filter(|n| !n.starts_with("*.") && !via_dns.contains(&n.as_str()))
            .cloned()
            .collect();
        let reachable = match http.is_empty() {
            true => Vec::new(),
            false => self.self_check(site, &http).await?,
        };
        let unreachable: Vec<&str> = http
            .iter()
            .filter(|n| !reachable.contains(*n))
            .map(String::as_str)
            .collect();
        if !unreachable.is_empty() {
            problems.insert(
                0,
                format!("not pointing at this edge yet: {}", unreachable.join(", ")),
            );
        }
        let ready: Vec<&str> = wanted
            .iter()
            .map(String::as_str)
            .filter(|n| via_dns.contains(n) || reachable.iter().any(|r| r == n))
            .collect();
        let names = order_names(&ready);

        let covered: HashSet<&str> = row
            .map(|r| r.hostnames.iter().map(String::as_str).collect())
            .unwrap_or_default();
        let renew =
            row.is_none_or(|r| renewal_due(r.cert_pem.as_deref(), self.renew_before, now()));
        let gains = names.iter().any(|n| !covers(|c| covered.contains(c), n));
        let problem = problems.join("; ");
        if names.is_empty() || !(renew || gains) {
            self.store
                .cert_attempt_failed(site.id, &problem, recheck_later())
                .await?;
            return Ok(());
        }

        let (chain, key, not_after) = self.order(Some(site), &names).await?;
        loads_at_edges(&chain, &key)?;
        self.store
            .install_cert(&site.owner, site.id, &names, &chain, &key, not_after)
            .await?;
        info!(site = %site.name, names = ?names, not_after, "certificate installed");
        if !problems.is_empty() {
            // Look again later for the names that are not ready yet.
            self.store
                .cert_attempt_failed(site.id, &problem, recheck_later())
                .await?;
        }
        Ok(())
    }

    /// Waits until the edges serve the challenges just stored: the edge in
    /// this process after [`PUBLISH_DELAY`], remote edges once they
    /// synced that version (at most [`EDGE_ACK_TIMEOUT`]).
    async fn publish(&self) {
        tokio::time::sleep(PUBLISH_DELAY).await;
        let version = match self.store.version().await {
            Ok(version) => version,
            Err(err) => {
                warn!("cannot read the change version: {err}");
                return;
            }
        };
        let deadline = tokio::time::Instant::now() + EDGE_ACK_TIMEOUT;
        loop {
            match self.store.edges_behind(version, EDGE_ACTIVE_SECS).await {
                Ok(0) => return,
                Ok(behind) if tokio::time::Instant::now() >= deadline => {
                    warn!(
                        edges = behind,
                        "edges did not confirm the challenges in time; asking the CA anyway"
                    );
                    return;
                }
                Ok(_) => tokio::time::sleep(Duration::from_millis(250)).await,
                Err(err) => {
                    warn!("cannot check the edges: {err}");
                    return;
                }
            }
        }
    }

    /// The names (of `wanted`) under which an edge answers a probe.
    async fn self_check(&self, site: &Site, wanted: &[String]) -> Result<Vec<String>, AcmeError> {
        let token = format!("mycel-probe-{:032x}", rand::random::<u128>());
        let value = format!("{:032x}", rand::random::<u128>());
        self.store
            .open_challenges(
                &site.owner,
                site.id,
                &[(token.clone(), value.clone())],
                now() + CHALLENGE_TTL,
            )
            .await?;
        self.publish().await;
        let mut reachable = Vec::new();
        for name in wanted {
            if self.probe(name, &token).await.as_deref() == Some(value.as_str()) {
                reachable.push(name.clone());
            }
        }
        self.store
            .close_challenges(&site.owner, site.id, &[token])
            .await?;
        Ok(reachable)
    }

    async fn probe(&self, name: &str, token: &str) -> Option<String> {
        let authority = match self.probe_addr {
            Some(addr) => addr.to_string(),
            None => name.to_owned(),
        };
        let uri: Uri = format!("http://{authority}/.well-known/acme-challenge/{token}")
            .parse()
            .ok()?;
        let request = Request::get(uri)
            .header(http::header::HOST, name)
            .body(Empty::new())
            .ok()?;
        let response = tokio::time::timeout(PROBE_TIMEOUT, self.probe.request(request))
            .await
            .ok()?
            .ok()?;
        if response.status() != StatusCode::OK {
            return None;
        }
        let body = Limited::new(response.into_body(), 1024)
            .collect()
            .await
            .ok()?;
        String::from_utf8(body.to_bytes().to_vec()).ok()
    }

    /// Orders a certificate for `names`: the chain, its key and expiry.
    /// HTTP-01 challenges are opened for `site`; an order without one (a
    /// zone's) goes over DNS-01 only.
    async fn order(
        &mut self,
        site: Option<&Site>,
        names: &[String],
    ) -> Result<(String, String, i64), AcmeError> {
        let account = self.account().await?.clone();
        let identifiers: Vec<Identifier> =
            names.iter().map(|n| Identifier::Dns(n.clone())).collect();
        let mut order = account.new_order(&NewOrder::new(&identifiers)).await?;
        // Base names whose wildcard is in the order: B and *.B over DNS-01.
        let dns_bases: HashSet<&str> = names.iter().filter_map(|n| n.strip_prefix("*.")).collect();

        let mut tokens = Vec::new();
        // (record name, value) of DNS-01 challenges, once written.
        let mut records: Vec<(String, String)> = Vec::new();
        let mut written = false;
        let result = async {
            let mut authorizations = order.authorizations();
            while let Some(authorization) = authorizations.next().await {
                let mut authorization = authorization?;
                match authorization.status {
                    AuthorizationStatus::Pending => {}
                    AuthorizationStatus::Valid => continue,
                    status => {
                        return Err(AcmeError::Other(format!(
                            "authorization for {:?} is {status:?}",
                            authorization.identifier()
                        )));
                    }
                }
                if let Some(base) = dns01_base(&authorization.identifier(), &dns_bases) {
                    let dns01 = self.dns01.as_ref().ok_or_else(|| {
                        AcmeError::Other(format!("{base} needs DNS-01, which is off"))
                    })?;
                    let challenge =
                        authorization
                            .challenge(ChallengeType::Dns01)
                            .ok_or_else(|| {
                                AcmeError::Other(format!(
                                    "the CA offers no dns-01 challenge for {base}"
                                ))
                            })?;
                    let value = challenge.key_authorization().dns_value();
                    records.push((dns01.record_name(&base), value));
                    continue;
                }
                let site = site.ok_or_else(|| {
                    AcmeError::Other(format!(
                        "{:?} needs HTTP-01, which this order does not use",
                        authorization.identifier()
                    ))
                })?;
                let mut challenge = authorization
                    .challenge(ChallengeType::Http01)
                    .ok_or_else(|| AcmeError::Other("the CA offers no http-01 challenge".into()))?;
                let token = challenge.token.clone();
                let key_authorization = challenge.key_authorization().as_str().to_owned();
                self.store
                    .open_challenges(
                        &site.owner,
                        site.id,
                        &[(token.clone(), key_authorization)],
                        now() + CHALLENGE_TTL,
                    )
                    .await?;
                tokens.push(token);
                self.publish().await;
                challenge.set_ready().await?;
            }

            if let Some(dns01) = self.dns01.as_ref().filter(|_| !records.is_empty()) {
                dns01
                    .add(&records)
                    .await
                    .map_err(|err| AcmeError::Other(err.to_string()))?;
                written = true;
                dns01.wait_propagated(&records).await;
                // The authorizations are cached: no requests until set_ready.
                let mut authorizations = order.authorizations();
                while let Some(authorization) = authorizations.next().await {
                    let mut authorization = authorization?;
                    if authorization.status != AuthorizationStatus::Pending
                        || dns01_base(&authorization.identifier(), &dns_bases).is_none()
                    {
                        continue;
                    }
                    if let Some(mut challenge) = authorization.challenge(ChallengeType::Dns01) {
                        challenge.set_ready().await?;
                    }
                }
            }

            let status = order.poll_ready(&ORDER_POLL).await?;
            if status != OrderStatus::Ready {
                return Err(AcmeError::Other(format!(
                    "order is {status:?}: {}",
                    order_problems(&mut order).await
                )));
            }
            let key = order.finalize().await?;
            let chain = order.poll_certificate(&ORDER_POLL).await?;
            let (_, not_after) = validity(&chain)?;
            Ok((chain, key, not_after))
        }
        .await;
        if let Some(site) = site
            && !tokens.is_empty()
            && let Err(err) = self
                .store
                .close_challenges(&site.owner, site.id, &tokens)
                .await
        {
            warn!(site = %site.name, "cannot close challenges: {err}");
        }
        if written
            && let Some(dns01) = &self.dns01
            && let Err(err) = dns01.remove(&records).await
        {
            warn!(names = ?names, "cannot remove DNS-01 records: {err}");
        }
        result
    }

    /// The account, loaded or created once and kept.
    async fn account(&mut self) -> Result<&Account, AcmeError> {
        if self.account.is_none() {
            let builder = || match &self.directory_ca {
                Some(path) => Account::builder_with_root(path),
                None => Account::builder(),
            };
            let account = match self.store.acme_account(&self.directory).await? {
                Some(json) => {
                    let credentials: AccountCredentials = serde_json::from_str(&json)
                        .map_err(|err| AcmeError::Other(format!("stored ACME account: {err}")))?;
                    builder()?.from_credentials(credentials).await?
                }
                None => {
                    let contact: Vec<&str> = self.contact.iter().map(String::as_str).collect();
                    let (account, credentials) = builder()?
                        .create(
                            &NewAccount {
                                contact: &contact,
                                terms_of_service_agreed: true,
                                only_return_existing: false,
                            },
                            self.directory.clone(),
                            None,
                        )
                        .await?;
                    let json = serde_json::to_string(&credentials)
                        .map_err(|err| AcmeError::Other(format!("ACME account: {err}")))?;
                    self.store.save_acme_account(&self.directory, &json).await?;
                    info!(directory = %self.directory, id = account.id(), "ACME account created");
                    account
                }
            };
            self.account = Some(account);
        }
        Ok(self.account.as_ref().expect("set above"))
    }
}

/// Notes the issuer's switch `[acme] zone_certs` in the store every pass
/// interval, for the certificate status on API nodes without the issuer
/// (a note older than [`IssuerZoneCerts::MAX_AGE`] counts as off there).
/// Each pass notes it as well. Runs until dropped.
async fn note_zone_certs(store: Store, on: bool) {
    let mut tick = crate::ticker(PASS_INTERVAL);
    loop {
        tick.tick().await;
        if let Err(err) = store.note_issuer_zone_certs(on).await {
            warn!("cannot note the zone certificate switch: {err}");
        }
    }
}

/// Aborts a task when dropped.
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Whether an issued chain and key load as the edges load them
/// ([`certified_key`]); the error names why not.
fn loads_at_edges(chain_pem: &str, key_pem: &str) -> Result<(), AcmeError> {
    certified_key(chain_pem, key_pem)
        .map(drop)
        .map_err(|err| AcmeError::Other(format!("issued certificate does not load: {err}")))
}

/// Several notes fit in the time a note stays fresh.
const _: () = assert!(IssuerZoneCerts::MAX_AGE >= 3 * PASS_INTERVAL.as_secs() as i64);

/// The names a site's own certificate is ordered for: the site's names
/// without IP addresses, without wildcards unless DNS-01 is on, and, with
/// zone certificates on (`zones`), without the names a zone certificate
/// takes over ([`ZoneIndex::serving_cert`]: only one the edges serve).
fn wanted_names(site: &Site, dns01: bool, zones: Option<&ZoneIndex>, now: i64) -> Vec<String> {
    site.hostnames
        .iter()
        .filter(|n| (dns01 || !n.starts_with("*.")) && n.parse::<IpAddr>().is_err())
        .filter(|n| zones.is_none_or(|zones| zones.serving_cert(n, &site.owner, now).is_none()))
        .cloned()
        .collect()
}

/// Whether a site's certificate is due for `wanted` (not before
/// `next_attempt_at`): none yet, in its renewal window, or a wanted name it
/// does not cover. Names a zone certificate takes over are not wanted, so
/// they never cause an order.
fn site_due(row: Option<&SiteCert>, wanted: &[String], renew_before: i64, now: i64) -> bool {
    let Some(row) = row else { return true };
    if row.next_attempt_at > now {
        return false;
    }
    let covered: HashSet<&str> = row.hostnames.iter().map(String::as_str).collect();
    renewal_due(row.cert_pem.as_deref(), renew_before, now)
        || wanted.iter().any(|n| !covers(|c| covered.contains(c), n))
}

/// The zones that want a certificate, by name: switched on, and serving
/// at least one name of a site (the rule SNI uses,
/// [`serving_zone`](crate::store::serving_zone)).
fn zones_needing<'z>(zones: &'z ZoneIndex, sites: &[Site]) -> Vec<&'z ZoneRow> {
    let mut needing: Vec<&ZoneRow> = Vec::new();
    for site in sites {
        for host in &site.hostnames {
            if let Some(zone) = zones.serving(host, &site.owner).filter(|z| z.enabled)
                && needing.iter().all(|z| z.id != zone.id)
            {
                needing.push(zone);
            }
        }
    }
    needing.sort_by(|a, b| a.name.cmp(&b.name));
    needing
}

/// The names of a zone's certificate: `Z` and `*.Z`.
fn zone_names(zone: &str) -> Vec<String> {
    zone_cert_names(zone)
}

/// Whether a zone's certificate is due (not before `next_attempt_at`):
/// none yet, other names than [`zone_names`], in its renewal window, no
/// longer live (which comes first with a short `renew_before`), or not
/// served at the edges ([`ZoneCert::serves_at_edge`]: its key does not
/// load, so the sites order their own until a new one is in).
fn zone_due(row: Option<&ZoneCert>, zone: &str, renew_before: i64, now: i64) -> bool {
    let Some(row) = row else { return true };
    if row.next_attempt_at > now {
        return false;
    }
    let names = zone_names(zone);
    let same =
        row.hostnames.len() == names.len() && names.iter().all(|n| row.hostnames.contains(n));
    let pem = row.cert_pem.as_deref();
    !same
        || renewal_due(pem, renew_before, now)
        || !zone_cert_live(pem, now)
        || !row.serves_at_edge(now)
}

/// Whether a certificate valid until `not_after` counts as expiring at
/// `now`: not expired yet, and at most [`EXPIRING_WITHIN`] left, or half of
/// `renew_before` when that is shorter.
fn expires_soon(not_after: i64, renew_before: i64, now: i64) -> bool {
    let within = EXPIRING_WITHIN.min(renew_before / 2);
    not_after > now && not_after <= now + within
}

/// After `failures` failed attempts in a row: 5 minutes, doubling, at most
/// a day.
fn backoff(failures: i32) -> i64 {
    BACKOFF_BASE
        .saturating_mul(1 << failures.clamp(0, 16))
        .min(BACKOFF_MAX)
}

/// Retry after [`RECHECK`] without counting a failure.
fn recheck_later() -> Retry {
    Retry::Later {
        at: now() + RECHECK,
    }
}

/// The names to order from those that are ready: without names a wildcard
/// among them covers (`a.example.com` next to `*.example.com`). They add
/// nothing, and CAs such as Let's Encrypt refuse them in the same order as
/// the wildcard.
fn order_names(ready: &[&str]) -> Vec<String> {
    ready
        .iter()
        .filter(|n| n.starts_with("*.") || !covers(|c| c != **n && ready.contains(&c), n))
        .map(|n| (*n).to_owned())
        .collect()
}

/// The base name, if this authorization goes over DNS-01: a wildcard, or
/// a name whose wildcard is in the order.
fn dns01_base(id: &AuthorizedIdentifier<'_>, dns_bases: &HashSet<&str>) -> Option<String> {
    let Identifier::Dns(name) = id.identifier else {
        return None;
    };
    (id.wildcard || dns_bases.contains(name.as_str())).then(|| name.clone())
}

/// Why the CA refused: the order's error and the challenges' errors.
async fn order_problems(order: &mut instant_acme::Order) -> String {
    let mut problems = Vec::new();
    if let Some(error) = &order.state().error {
        problems.push(error.to_string());
    }
    let mut authorizations = order.authorizations();
    while let Some(Ok(authorization)) = authorizations.next().await {
        for challenge in &authorization.challenges {
            if let Some(error) = &challenge.error {
                problems.push(format!("{:?}: {error}", authorization.identifier()));
            }
        }
    }
    if problems.is_empty() {
        "no details from the CA".into()
    } else {
        problems.join("; ")
    }
}

/// No certificate yet, or the current one is in its renewal window: the
/// last third of its lifetime, but at most `renew_before` seconds (so 90-day
/// certificates renew 30 days ahead and 6-day ones 2 days ahead).
fn renewal_due(cert_pem: Option<&str>, renew_before: i64, now: i64) -> bool {
    let Some(cert_pem) = cert_pem else {
        return true;
    };
    match validity(cert_pem) {
        Ok((not_before, not_after)) => {
            let window = ((not_after - not_before) / 3).min(renew_before);
            now >= not_after - window
        }
        Err(_) => true,
    }
}

/// Validity (not before, not after; Unix seconds) of the first
/// certificate in a PEM chain ([`cert_validity`]).
fn validity(chain_pem: &str) -> Result<(i64, i64), AcmeError> {
    cert_validity(chain_pem).map_err(|err| AcmeError::Other(format!("issued {err}")))
}

/// Reads the files `[acme]` names early, so a typo shows at startup and in
/// `mycel check`: the directory CA and the DNS-01 TSIG secret.
pub fn check_files(config: &AcmeConfig) -> Result<(), String> {
    if let Some(path) = &config.directory_ca {
        check_directory_ca(path)?;
    }
    if let Some(dns01) = &config.dns01 {
        Dns01::new(dns01)?;
    }
    Ok(())
}

fn check_directory_ca(path: &Path) -> Result<(), String> {
    std::fs::metadata(path)
        .map(|_| ())
        .map_err(|err| format!("[acme] directory_ca {}: {err}", path.display()))
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use uuid::Uuid;

    use super::*;
    use crate::store::testing::cert;

    /// 2030-01-01, Unix seconds.
    const Y2030: i64 = 1_893_456_000;
    /// 2029-01-01.
    const Y2029: i64 = 1_861_920_000;
    const THIRTY_DAYS: i64 = 30 * 86_400;

    fn site(owner: &str, hostnames: &[&str]) -> Site {
        Site {
            id: Uuid::new_v4(),
            owner: owner.into(),
            name: "s".into(),
            hostnames: hostnames.iter().map(|h| (*h).to_owned()).collect(),
            origin: Some("http://10.0.0.1:80".parse().unwrap()),
            origin_tls: Default::default(),
            tunnel_id: None,
            owner_hints: None,
            cache: true,
            cache_rules: Vec::new(),
            https_redirect: false,
            canonical_hostname: None,
            header_rules: Vec::new(),
            fallback_origins: Vec::new(),
            rules: Vec::new(),
            http3: true,
            hsts: None,
            pages_version: None,
            created_at: 0,
            updated_at: 0,
            dns01: Vec::new(),
            routes: Vec::new(),
            managed: None,
            redirects: Vec::new(),
            rewrites: Vec::new(),
        }
    }

    fn zone(name: &str, owner: &str, enabled: bool) -> ZoneRow {
        ZoneRow {
            id: Uuid::new_v4(),
            name: name.into(),
            owner: owner.into(),
            enabled,
            created_at: 0,
            updated_at: 0,
        }
    }

    /// A zone certificate row for `names`, valid from January 1 of `from`
    /// until January 1 of `until` (`None`: no certificate yet).
    fn zone_cert(zone: &ZoneRow, names: &[&str], years: Option<(i32, i32)>) -> ZoneCert {
        let (pem, key) = years.map(|(from, until)| cert(names, from, until)).unzip();
        ZoneCert {
            zone_id: zone.id,
            hostnames: match pem {
                Some(_) => names.iter().map(|n| (*n).to_owned()).collect(),
                None => Vec::new(),
            },
            cert_pem: pem,
            key_pem: key,
            not_after: None,
            failures: 0,
            last_error: None,
            next_attempt_at: 0,
            updated_at: 0,
        }
    }

    /// Zones of owner `o` (one with a subzone of owner `t`), some switched
    /// off, some without a (live) certificate. Live from 2000 until 2600;
    /// `old.test`'s (2020 to 2031) is past its live part in 2030 but not
    /// expired yet.
    fn zones() -> ZoneIndex {
        let rows = [
            (zone("example.com", "o", true), Some((2000, 2600)), true),
            (zone("sub.example.com", "t", true), Some((2000, 2600)), true),
            (zone("off.test", "o", false), Some((2000, 2600)), true),
            (zone("old.test", "o", true), Some((2020, 2031)), true),
            (zone("none.test", "o", true), None, true),
            (zone("partial.test", "o", true), Some((2000, 2600)), false),
            (zone("lonely.test", "o", true), Some((2000, 2600)), true),
        ];
        let mut certs = HashMap::new();
        for (zone, years, wildcard) in &rows {
            let wild = format!("*.{}", zone.name);
            let names: Vec<&str> = match wildcard {
                true => vec![zone.name.as_str(), wild.as_str()],
                false => vec![zone.name.as_str()],
            };
            certs.insert(zone.id, zone_cert(zone, &names, *years));
        }
        ZoneIndex::new(rows.into_iter().map(|(z, _, _)| z).collect(), certs)
    }

    #[test]
    fn zone_certificates_take_over_names() {
        let zones = zones();
        let wanted = |site: &Site| wanted_names(site, true, Some(&zones), Y2030);
        let site_o = site(
            "o",
            &[
                "example.com",
                "*.example.com",
                "www.example.com",
                "a.b.example.com",
                "*.b.example.com",
                "off.test",
                "www.old.test",
                "none.test",
                "partial.test",
                "www.partial.test",
                "blog.example.org",
                "sub.example.com",
                "x.sub.example.com",
                "10.0.0.1",
            ],
        );
        assert_eq!(
            wanted(&site_o),
            [
                // Two labels down.
                "a.b.example.com",
                "*.b.example.com",
                // Switched off.
                "off.test",
                // Not live any more: sites order their own again before the
                // zone's certificate runs out.
                "www.old.test",
                // No certificate yet.
                "none.test",
                // The certificate does not cover it.
                "www.partial.test",
                // No zone.
                "blog.example.org",
                // A subzone of another owner, not the parent's.
                "sub.example.com",
                "x.sub.example.com",
            ]
        );
        // The subzone's owner: its own pair.
        assert!(wanted(&site("t", &["sub.example.com", "a.sub.example.com"])).is_empty());
        // Another owner's site in the zone.
        assert_eq!(
            wanted(&site("x", &["www.example.com", "example.com"])),
            ["www.example.com", "example.com"]
        );
        // Live in 2029 too, not in 2031 (expired).
        let www_old = site("o", &["www.old.test"]);
        assert!(wanted_names(&www_old, true, Some(&zones), Y2029 - 86_400 * 300).is_empty());
        assert_eq!(
            wanted_names(&www_old, true, Some(&zones), Y2030 + 365 * 86_400),
            ["www.old.test"]
        );
        // Zone certificates off: as without zones.
        assert_eq!(
            wanted_names(&site_o, true, None, Y2030),
            &site_o.hostnames[..site_o.hostnames.len() - 1]
        );
    }

    /// A deleted zone's certificate is retired: it spares no site its own
    /// order.
    #[tokio::test]
    async fn retired_zone_certificates_spare_no_order() {
        for test in crate::store::testing::all().await {
            let store = &test.store;
            let spec = crate::store::ZoneSpec {
                owner: "o".into(),
                enabled: None,
            };
            store.put_zone("example.com", &spec).await.unwrap();
            let id = store.zones().await.unwrap()[0].id;
            let names = ["example.com".to_owned(), "*.example.com".to_owned()];
            let (pem, key) = cert(&["example.com", "*.example.com"], 2000, 2600);
            store
                .install_zone_cert("o", id, &names, &pem, &key, 0)
                .await
                .unwrap();
            let site = site("o", &["www.example.com", "example.com"]);
            let wanted = |zones: &ZoneIndex| wanted_names(&site, true, Some(zones), Y2030);
            assert!(wanted(&store.zone_index().await.unwrap()).is_empty());

            store.delete_owner_zone("o", "example.com").await.unwrap();
            assert_eq!(store.retired_zone_certs().await.unwrap().len(), 1);
            assert_eq!(
                wanted(&store.zone_index().await.unwrap()),
                ["www.example.com", "example.com"]
            );
        }
    }

    /// A zone certificate the edges do not serve (its key does not load)
    /// takes nothing over: the issuer orders the site's names, and the
    /// status shows no zone certificate for them. The same predicate
    /// decides both; a key that loads changes both.
    #[tokio::test]
    async fn zone_certificates_the_edges_skip_take_nothing_over() {
        use crate::store::{SiteSpec, ZoneCertsSwitch::Local, ZoneSpec};

        for test in crate::store::testing::all().await {
            let store = &test.store;
            let spec = ZoneSpec {
                owner: "o".into(),
                enabled: None,
            };
            store.put_zone("example.com", &spec).await.unwrap();
            let id = store.zones().await.unwrap()[0].id;
            let names = ["example.com".to_owned(), "*.example.com".to_owned()];
            let (pem, key) = cert(&["example.com", "*.example.com"], 2000, 2600);
            store
                .install_zone_cert("o", id, &names, &pem, "KEY", 0)
                .await
                .unwrap();
            let hosts = ["www.example.com", "example.com"];
            let site = store
                .create_site(
                    "o",
                    SiteSpec {
                        name: "s".into(),
                        hostnames: hosts.iter().map(|h| (*h).to_owned()).collect(),
                        origin: Some("http://10.0.0.1:8080".parse().unwrap()),
                        origin_tls: Default::default(),
                        owner_hints: None,
                        cache: true,
                        cache_rules: Vec::new(),
                        https_redirect: false,
                        canonical_hostname: None,
                        header_rules: Vec::new(),
                        fallback_origins: Vec::new(),
                        rules: Vec::new(),
                        http3: true,
                        hsts: None,
                        redirects: Vec::new(),
                        rewrites: Vec::new(),
                    },
                )
                .await
                .unwrap();
            let wanted = || async {
                let zones = store.zone_index().await.unwrap();
                wanted_names(&site, true, Some(&zones), now())
            };
            let served = || async {
                store
                    .cert_status("o", Local(true))
                    .await
                    .unwrap()
                    .remove(0)
                    .zone_served
            };
            assert_eq!(wanted().await, hosts);
            assert!(served().await.is_empty());
            assert!(store.snapshot().await.unwrap().cert(hosts[0]).is_none());

            // The key that belongs to it: taken over, on both sides.
            store
                .install_zone_cert("o", id, &names, &pem, &key, 0)
                .await
                .unwrap();
            assert!(wanted().await.is_empty());
            let served = served().await;
            assert_eq!(served.len(), 2);
            assert!(
                served
                    .iter()
                    .all(|s| !s.fallback && s.zone == "example.com")
            );
        }
    }

    #[test]
    fn taken_over_names_cause_no_order() {
        let zones = zones();
        let site = site("o", &["www.example.com", "a.b.example.com"]);
        let (pem, _) = cert(&["a.b.example.com"], 2000, 2600);
        let row = SiteCert {
            site_id: site.id,
            hostnames: vec!["a.b.example.com".into()],
            cert_pem: Some(pem),
            key_pem: None,
            not_after: None,
            failures: 0,
            last_error: None,
            next_attempt_at: 0,
            updated_at: 0,
        };
        let due = |row: &SiteCert, zones: Option<&ZoneIndex>| {
            let wanted = wanted_names(&site, true, zones, Y2030);
            site_due(Some(row), &wanted, THIRTY_DAYS, Y2030)
        };
        // www.example.com is the zone's: nothing gained.
        assert!(!due(&row, Some(&zones)));
        // Without zone certificates it is a name gained.
        assert!(due(&row, None));
        // A certificate for only taken-over names: no site name wanted any
        // more, so it is not renewed (the pass skips the site).
        let only = self::site("o", &["www.example.com", "example.com"]);
        assert!(wanted_names(&only, true, Some(&zones), Y2030).is_empty());
        assert!(site_due(None, &["x.test".to_owned()], THIRTY_DAYS, Y2030));
    }

    #[test]
    fn zones_that_need_a_certificate() {
        let zones = zones();
        let sites = [
            site("o", &["www.example.com", "off.test", "a.b.old.test"]),
            site("o", &["*.none.test", "partial.test", "example.com"]),
            // Another owner's names in o's zones: not o's sites.
            site("x", &["old.test", "lonely.test"]),
            site("t", &["sub.example.com"]),
        ];
        let names: Vec<&str> = zones_needing(&zones, &sites)
            .into_iter()
            .map(|z| z.name.as_str())
            .collect();
        assert_eq!(
            names,
            [
                "example.com",
                "none.test",
                "partial.test",
                "sub.example.com"
            ]
        );
        assert!(zones_needing(&zones, &[]).is_empty());
    }

    #[test]
    fn when_a_zone_certificate_is_due() {
        let z = zone("example.com", "o", true);
        let names = ["example.com", "*.example.com"];
        let due = |row: &ZoneCert, renew_before: i64, now: i64| {
            zone_due(Some(row), "example.com", renew_before, now)
        };
        assert!(zone_due(None, "example.com", THIRTY_DAYS, Y2030));

        // Live, far from its end: not due.
        let mut live = zone_cert(&z, &names, Some((2000, 2600)));
        assert!(!due(&live, THIRTY_DAYS, Y2030));
        // Other names (an older certificate, or another order).
        live.hostnames = vec!["example.com".into()];
        assert!(due(&live, THIRTY_DAYS, Y2030));
        live.hostnames = vec!["*.example.com".into(), "example.com".into()];
        assert!(!due(&live, THIRTY_DAYS, Y2030));
        // Not before the next attempt.
        live.hostnames = vec!["example.com".into()];
        live.next_attempt_at = Y2030 + 1;
        assert!(!due(&live, THIRTY_DAYS, Y2030));

        // No certificate yet (a row from a failed attempt), once it is time.
        let mut none = zone_cert(&z, &names, None);
        assert!(due(&none, THIRTY_DAYS, Y2030));
        none.next_attempt_at = Y2030 + 1;
        assert!(!due(&none, THIRTY_DAYS, Y2030));

        // 2020 to 2032: the renewal window (a third) opens in 2028, live
        // ends in 2030.
        let ending = zone_cert(&z, &names, Some((2020, 2032)));
        assert!(due(&ending, i64::MAX, Y2029));
        assert!(!due(&ending, THIRTY_DAYS, Y2029));
        // No longer live: due even before renew_before.
        assert!(due(&ending, THIRTY_DAYS, Y2030 + 86_400 * 60));

        // Live, but its key does not load (the edges skip it): due, once
        // it is time (the backoff after a failure stays).
        let mut skipped = zone_cert(&z, &names, Some((2000, 2600)));
        skipped.key_pem = Some("KEY".into());
        assert!(due(&skipped, THIRTY_DAYS, Y2030));
        skipped.next_attempt_at = Y2030 + 1;
        assert!(!due(&skipped, THIRTY_DAYS, Y2030));
        skipped.key_pem = None;
        skipped.next_attempt_at = 0;
        assert!(due(&skipped, THIRTY_DAYS, Y2030));
    }

    /// An issued pair (a site's or a zone's) is installed only when it loads
    /// as at the edges; otherwise the attempt fails (and so counts towards
    /// the backoff).
    #[test]
    fn issued_pairs_must_load_at_the_edges() {
        let (pem, key) = cert(&["example.com", "*.example.com"], 2000, 2600);
        assert!(loads_at_edges(&pem, &key).is_ok());
        let err = loads_at_edges(&pem, "KEY").unwrap_err().to_string();
        assert!(
            err.starts_with("issued certificate does not load: private key"),
            "{err}"
        );
        let err = loads_at_edges("CERT", &key).unwrap_err().to_string();
        assert!(err.contains("certificate"), "{err}");
        // Another pair's key: not the certificate's.
        let (_, other) = cert(&["x.test"], 2000, 2600);
        let err = loads_at_edges(&pem, &other).unwrap_err().to_string();
        assert!(err.contains("not the certificate's"), "{err}");
    }

    /// The note task stops with the issuer.
    #[tokio::test]
    async fn the_note_task_stops_when_dropped() {
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let task = AbortOnDrop(tokio::spawn(async move {
            let _tx = tx;
            std::future::pending::<()>().await;
        }));
        tokio::task::yield_now().await;
        drop(task);
        // Aborted: the sender goes with the task, nothing was sent.
        assert!(rx.await.is_err());
    }

    #[test]
    fn when_a_certificate_counts_as_expiring() {
        const DAY: i64 = 86_400;
        let now = 1_000 * DAY;
        let month = 30 * DAY;
        assert!(expires_soon(now + 14 * DAY, month, now));
        assert!(expires_soon(now + 1, month, now));
        assert!(!expires_soon(now + 14 * DAY + 1, month, now));
        assert!(!expires_soon(now, month, now));
        assert!(!expires_soon(now - DAY, month, now));
        // Renewal starts 10 days before: expiring from 5 days before.
        assert!(!expires_soon(now + 6 * DAY, 10 * DAY, now));
        assert!(expires_soon(now + 5 * DAY, 10 * DAY, now));
    }

    #[test]
    fn names_and_expiry() {
        let mut site = site("o", &["a.example.com", "*.example.com", "10.0.0.1"]);
        site.id = Uuid::nil();
        assert_eq!(wanted_names(&site, false, None, 0), ["a.example.com"]);
        assert_eq!(
            wanted_names(&site, true, None, 0),
            ["a.example.com", "*.example.com"]
        );

        assert_eq!(
            order_names(&[
                "example.com",
                "*.example.com",
                "www.example.com",
                "a.b.example.com",
                "www.example.org",
            ]),
            [
                "example.com",
                "*.example.com",
                "a.b.example.com",
                "www.example.org"
            ]
        );
        assert_eq!(order_names(&["www.example.com"]), ["www.example.com"]);

        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["a.example.com".to_owned()]).unwrap();
        params.not_before = rcgen::date_time_ymd(2030, 12, 27);
        params.not_after = rcgen::date_time_ymd(2031, 1, 2);
        let cert = params.self_signed(&key).unwrap();
        assert_eq!(
            validity(&cert.pem()).unwrap(),
            (1_925_078_400 - 6 * 86_400, 1_925_078_400)
        );

        // Renewal window: a third of the lifetime (6 days -> 2), at most
        // renew_before.
        let pem = cert.pem();
        let pem = Some(pem.as_str());
        let end = 1_925_078_400;
        assert!(!renewal_due(pem, THIRTY_DAYS, end - 2 * 86_400 - 1));
        assert!(renewal_due(pem, THIRTY_DAYS, end - 2 * 86_400));
        assert!(!renewal_due(pem, 86_400, end - 86_400 - 1));
        assert!(renewal_due(pem, 86_400, end - 86_400));
        assert!(renewal_due(None, THIRTY_DAYS, 0));
        assert_eq!(backoff(0), 5 * 60);
        assert_eq!(backoff(3), 40 * 60);
        assert_eq!(backoff(40), 24 * 3600);
    }
}
