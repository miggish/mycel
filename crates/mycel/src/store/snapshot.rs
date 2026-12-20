//! What an edge serves: sites by hostname, tunnels by ID, the sites' and
//! the zones' certificates (and those of deleted zones until they expire),
//! the open ACME challenges and the CA certificates. Built from
//! [`SyncUpdate`]s: the whole config once, then what changed. The edge
//! swaps in a new snapshot per update; visitors never wait for the
//! database or the API.

use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

use http::uri::Authority;
use rustls::{
    crypto::ring::sign::any_supported_type,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    sign::CertifiedKey,
};
use uuid::Uuid;

use super::{Branding, WeighedCert, cert_validity, served_cert};
use crate::sync::{
    OriginTls, SyncCas, SyncCert, SyncChallenge, SyncEdge, SyncOrigin, SyncRetiredZoneCert,
    SyncSite, SyncTunnel, SyncUpdate, SyncZone, SyncZoneCert,
};

pub type EdgeTunnel = SyncTunnel;

#[derive(Debug, Clone, Default)]
pub struct Snapshot {
    /// The change version this snapshot includes (at least).
    pub version: i64,
    /// The store it comes from (see [`SyncUpdate::store_id`]).
    pub store_id: String,
    cas: Option<SyncCas>,
    sites: HashMap<Uuid, Arc<EdgeSite>>,
    /// Hostname (exact or `*.example.com`) -> site ID.
    hostnames: HashMap<Arc<str>, Uuid>,
    tunnels: HashMap<Uuid, EdgeTunnel>,
    /// Site ID -> its certificate.
    certs: HashMap<Uuid, EdgeCert>,
    /// Zones by ID, with their certificates.
    zones: HashMap<Uuid, EdgeZone>,
    /// Zone name -> zone ID.
    zone_names: HashMap<String, Uuid>,
    /// Certificates of deleted zones by the zone's ID (few: only until
    /// they expire).
    retired: HashMap<Uuid, EdgeRetired>,
    /// Open HTTP-01 challenges by token.
    challenges: HashMap<String, SyncChallenge>,
    /// The edges' tunnel listeners.
    edges: Arc<Vec<SyncEdge>>,
    /// The operator's name and help link, as the API node set them; `None`
    /// until it sent any.
    branding: Option<Branding>,
}

/// A site's or zone's certificate, ready for TLS handshakes.
#[derive(Debug, Clone)]
pub struct EdgeCert {
    /// The names it covers (the site may have gained names since).
    pub hostnames: HashSet<String>,
    pub key: Arc<CertifiedKey>,
    /// Expiry of the leaf (Unix seconds), read when the snapshot took the
    /// certificate; `None` when it does not parse, which counts as expired.
    pub not_after: Option<i64>,
    /// As synced (for the disk copy, and to skip parsing it again).
    source: Arc<SyncZoneCert>,
}

impl EdgeCert {
    /// Parses a synced certificate; `what` names it in the log.
    fn load(source: SyncZoneCert, what: &str) -> Result<Self, String> {
        let key = certified_key(&source.cert_pem, &source.key_pem)?;
        let not_after = match cert_validity(&source.cert_pem) {
            Ok((_, not_after)) => Some(not_after),
            Err(err) => {
                tracing::warn!(
                    cert = what,
                    "no expiry in a certificate, taken as expired: {err}"
                );
                None
            }
        };
        Ok(Self {
            hostnames: source.hostnames.iter().cloned().collect(),
            key,
            not_after,
            source: Arc::new(source),
        })
    }
}

impl WeighedCert for EdgeCert {
    fn names(&self, name: &str) -> bool {
        self.hostnames.contains(name)
    }

    fn expiry(&self) -> Option<i64> {
        self.not_after
    }
}

/// A zone and its certificate (see [`super::serving_zone`]).
#[derive(Debug, Clone)]
pub struct EdgeZone {
    pub id: Uuid,
    pub name: String,
    pub owner: String,
    pub enabled: bool,
    pub cert: Option<EdgeCert>,
}

/// The certificate of a deleted zone (see [`super::retired_serves`]).
#[derive(Debug, Clone)]
pub struct EdgeRetired {
    pub name: String,
    /// The zone's owner when it was deleted.
    pub owner: String,
    pub cert: EdgeCert,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgeSite {
    pub id: Uuid,
    pub owner: String,
    pub name: String,
    pub hostnames: Vec<String>,
    pub target: Target,
    pub owner_hints: Option<bool>,
    pub cache: bool,
    pub cache_rules: Vec<mycel_cache::Rule>,
    pub https_redirect: bool,
    /// Requests for the site's other exact hostnames redirect here.
    pub canonical_hostname: Option<String>,
    pub header_rules: Vec<mycel_api::types::HeaderRule>,
    /// Tried in order after `target`, resolved like it (an HTTPS one is
    /// checked as the site's `origin_tls` says); none for a Pages-only
    /// site.
    pub fallbacks: Vec<Target>,
    /// The access rules as synced, in order, including rules with a field
    /// or action this edge does not know (see
    /// [`mycel_api::types::AccessRule::unknown`]), so the disk copy keeps
    /// them.
    pub rules: Arc<[mycel_api::types::AccessRule]>,
    /// `rules` compiled once when the snapshot takes the site (what the
    /// edge enforces: rules it does not know are left out).
    pub access: Arc<crate::access::AccessRules>,
    /// Offer HTTP/3 for the site (Alt-Svc); `false` = the site opted out.
    pub http3: bool,
    /// The `Strict-Transport-Security` value for HTTPS responses, built once
    /// from [`mycel_api::types::Hsts::header_value`]; `None` = no header.
    pub hsts: Option<http::HeaderValue>,
    pub routes: Vec<mycel_api::types::Route>,
    /// The site's redirects and rewrites, compiled once when the snapshot
    /// takes the site (rules that do not compile skipped, with a warning,
    /// but kept as source rules for the disk copy).
    pub path_rules: mycel_api::redirects::PathRules,
    /// The Pages version to serve (see [`crate::sync::SyncSite::pages`]).
    pub pages: Option<Uuid>,
    /// Serve the "paused" page (see [`crate::sync::SyncSite::paused`]).
    pub paused: bool,
}

/// Where a site's requests go.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Http(Authority),
    /// An HTTPS origin, its certificate checked as `tls` says.
    Https {
        authority: Authority,
        tls: OriginTls,
    },
    Tunnel(Uuid),
    /// No origin: the site serves its Pages version only.
    PagesOnly,
}

impl Target {
    /// The origin as synced; `None` for a Pages-only site.
    fn to_sync(&self) -> Option<SyncOrigin> {
        match self {
            Self::Http(authority) => Some(SyncOrigin::Http(authority.to_string())),
            Self::Https { authority, .. } => Some(SyncOrigin::Https(authority.to_string())),
            Self::Tunnel(id) => Some(SyncOrigin::Tunnel(*id)),
            Self::PagesOnly => None,
        }
    }
}

/// Where a synced site's requests go; an origin that does not parse is an
/// error.
fn target(origin: Option<SyncOrigin>, tls: OriginTls) -> Result<Target, http::uri::InvalidUri> {
    Ok(match origin {
        None => Target::PagesOnly,
        Some(SyncOrigin::Tunnel(id)) => Target::Tunnel(id),
        Some(SyncOrigin::Http(authority)) => Target::Http(authority.parse()?),
        Some(SyncOrigin::Https(authority)) => Target::Https {
            authority: authority.parse()?,
            tls,
        },
    })
}

/// The header value of a site's HSTS settings.
fn hsts_header(hsts: &mycel_api::types::Hsts) -> http::HeaderValue {
    http::HeaderValue::try_from(hsts.header_value()).expect("an HSTS value is visible ASCII")
}

/// The settings behind a value [`hsts_header`] built (for the disk copy).
fn hsts_from_header(value: &http::HeaderValue) -> Option<mycel_api::types::Hsts> {
    let mut hsts = mycel_api::types::Hsts {
        max_age: 0,
        include_subdomains: false,
        preload: false,
    };
    for part in value.to_str().ok()?.split("; ") {
        match part {
            "includeSubDomains" => hsts.include_subdomains = true,
            "preload" => hsts.preload = true,
            _ => hsts.max_age = part.strip_prefix("max-age=")?.parse().ok()?,
        }
    }
    Some(hsts)
}

/// [`EdgeCert::load`], or `None` after a warning with the log field given
/// (`site = %id` or `zone = %name`).
macro_rules! load_or_warn {
    ($source:expr, $what:expr, $field:ident = %$value:expr) => {
        match EdgeCert::load($source, $what) {
            Ok(cert) => Some(cert),
            Err(err) => {
                tracing::warn!($field = %$value, "skipping a certificate that does not load: {err}");
                None
            }
        }
    };
}

impl Snapshot {
    /// The site serving `host` (lowercase, without port). An exact hostname
    /// wins over a wildcard; `*.example.com` matches one label.
    pub fn site(&self, host: &str) -> Option<&EdgeSite> {
        self.site_entry(host).map(|(site, _)| site)
    }

    /// [`Snapshot::site`] and the site's hostname entry that matched
    /// (`*.example.com` for a wildcard), for the stats.
    pub fn site_entry(&self, host: &str) -> Option<(&EdgeSite, &Arc<str>)> {
        let (entry, id) = self.hostnames.get_key_value(host).or_else(|| {
            let (_, parent) = host.split_once('.')?;
            self.hostnames.get_key_value(format!("*.{parent}").as_str())
        })?;
        Some((&**self.sites.get(id)?, entry))
    }

    pub fn tunnel(&self, id: Uuid) -> Option<&EdgeTunnel> {
        self.tunnels.get(&id)
    }

    /// The certificate for a TLS handshake with SNI `host` (lowercase), for
    /// the site serving `host`: the site's, its zone's or a deleted zone's,
    /// as [`served_cert`] chooses (the certificate status uses the same
    /// choice).
    pub fn cert(&self, host: &str) -> Option<Arc<CertifiedKey>> {
        let site = self.site(host)?;
        let served = served_cert(
            host,
            &site.owner,
            self.certs.get(&site.id),
            |name| {
                let zone = self.zone_named(name)?;
                Some((zone.owner.as_str(), zone.cert.as_ref()))
            },
            self.retired
                .values()
                .map(|r| (r.name.as_str(), r.owner.as_str(), &r.cert)),
            super::now(),
        )?;
        Some(served.cert().key.clone())
    }

    fn zone_named(&self, name: &str) -> Option<&EdgeZone> {
        self.zones.get(self.zone_names.get(name)?)
    }

    /// The key authorization for an open HTTP-01 challenge token.
    pub fn challenge(&self, token: &str) -> Option<&str> {
        self.challenges
            .get(token)
            .filter(|c| c.expires_at >= super::now())
            .map(|c| c.key_authorization.as_str())
    }

    /// The edges' tunnel listeners, for agents.
    pub fn edges(&self) -> &Arc<Vec<SyncEdge>> {
        &self.edges
    }

    /// The operator's name and help link the API node set; `None` before it
    /// sent any (the edge then shows its own mycel.toml values).
    pub fn branding(&self) -> Option<&Branding> {
        self.branding.as_ref()
    }

    /// The CA certificates, once `mycel ca init` ran on the store.
    pub fn cas(&self) -> Option<&SyncCas> {
        self.cas.as_ref()
    }

    /// Sites with a certificate.
    pub fn cert_count(&self) -> usize {
        self.certs.len()
    }

    /// Zones with a certificate.
    #[cfg(test)]
    pub fn zone_cert_count(&self) -> usize {
        self.zones.values().filter(|z| z.cert.is_some()).count()
    }

    /// Certificates of deleted zones (expired ones too, until the store
    /// drops them).
    #[cfg(test)]
    pub fn retired_zone_cert_count(&self) -> usize {
        self.retired.len()
    }

    /// All sites, in no particular order.
    pub fn sites(&self) -> impl Iterator<Item = &EdgeSite> {
        self.sites.values().map(|site| &**site)
    }

    pub fn site_count(&self) -> usize {
        self.sites.len()
    }

    pub fn tunnel_count(&self) -> usize {
        self.tunnels.len()
    }

    /// This snapshot with `update` applied (`full` replaces everything).
    pub fn apply(&self, update: SyncUpdate) -> Snapshot {
        let mut next = if update.full {
            Snapshot::default()
        } else {
            self.clone()
        };
        next.version = update.version;
        next.store_id = update.store_id;
        if update.cas.is_some() {
            next.cas = update.cas;
        }
        if let Some(edges) = update.edges {
            next.edges = Arc::new(edges);
        }
        if update.branding.is_some() {
            next.branding = update.branding;
        }

        // Removals first: a hostname may move from one changed site to
        // another.
        let changed: Vec<Uuid> = update.sites.iter().map(|s| s.id).collect();
        for id in update.gone_sites.iter().chain(&changed) {
            if let Some(site) = next.sites.remove(id) {
                for hostname in &site.hostnames {
                    if next.hostnames.get(hostname.as_str()) == Some(id) {
                        next.hostnames.remove(hostname.as_str());
                    }
                }
            }
        }
        for id in &update.gone_sites {
            next.certs.remove(id);
        }
        for site in update.sites {
            let target = match target(site.origin, site.origin_tls.clone()) {
                Ok(target) => target,
                Err(err) => {
                    tracing::warn!(site = %site.id, "skipping site with a bad origin: {err}");
                    continue;
                }
            };
            // A fallback that does not parse is skipped, never the site.
            let fallbacks = if matches!(target, Target::PagesOnly) {
                Vec::new()
            } else {
                site.fallback_origins
                    .into_iter()
                    .filter_map(|origin| {
                        self::target(Some(origin), site.origin_tls.clone())
                            .inspect_err(|err| {
                                tracing::warn!(
                                    site = %site.id,
                                    "skipping a bad fallback origin: {err}"
                                );
                            })
                            .ok()
                    })
                    .collect()
            };
            // A rule this edge cannot compile (a newer Mycel's syntax, a lower
            // limit) is skipped with a warning; the site and its other rules
            // still apply. `PathRules` keeps every source rule for the disk
            // copy.
            let (path_rules, skipped) =
                mycel_api::redirects::PathRules::compile_lenient(&site.redirects, &site.rewrites);
            for message in skipped {
                tracing::warn!(
                    site = %site.id,
                    name = %site.name,
                    "skipping a redirect or rewrite: {message}"
                );
            }
            // Its warnings (rules skipped as unknown) name the site.
            let access = tracing::info_span!("site", site = %site.id, name = %site.name)
                .in_scope(|| Arc::new(crate::access::AccessRules::compile(&site.rules)));
            for hostname in &site.hostnames {
                next.hostnames.insert(hostname.as_str().into(), site.id);
            }
            next.sites.insert(
                site.id,
                Arc::new(EdgeSite {
                    id: site.id,
                    owner: site.owner,
                    name: site.name,
                    hostnames: site.hostnames,
                    target,
                    owner_hints: site.owner_hints,
                    cache: site.cache,
                    cache_rules: site.cache_rules,
                    https_redirect: site.https_redirect,
                    canonical_hostname: site.canonical_hostname,
                    header_rules: site.header_rules,
                    fallbacks,
                    access,
                    rules: site.rules.into(),
                    http3: site.http3,
                    hsts: site.hsts.as_ref().map(hsts_header),
                    routes: site.routes,
                    path_rules,
                    pages: site.pages,
                    paused: site.paused,
                }),
            );
        }

        for id in &update.gone_tunnels {
            next.tunnels.remove(id);
        }
        for tunnel in update.tunnels {
            next.tunnels.insert(tunnel.id, tunnel);
        }

        for id in &update.gone_certs {
            next.certs.remove(id);
        }
        for cert in update.certs {
            let site_id = cert.site_id;
            let source = SyncZoneCert {
                hostnames: cert.hostnames,
                cert_pem: cert.cert_pem,
                key_pem: cert.key_pem,
            };
            if let Some(old) = next.certs.get(&site_id)
                && *old.source == source
            {
                continue;
            }
            match load_or_warn!(source, &format!("site {site_id}"), site = %site_id) {
                Some(edge_cert) => {
                    next.certs.insert(site_id, edge_cert);
                }
                None => {
                    next.certs.remove(&site_id);
                }
            }
        }

        // Zones: removals first, as for sites.
        let changed: Vec<Uuid> = update.zones.iter().map(|z| z.id).collect();
        let mut old_certs = HashMap::new();
        for id in update.gone_zones.iter().chain(&changed) {
            if let Some(zone) = next.zones.remove(id) {
                if next.zone_names.get(&zone.name) == Some(id) {
                    next.zone_names.remove(&zone.name);
                }
                if let Some(cert) = zone.cert {
                    old_certs.insert(*id, cert);
                }
            }
        }
        for zone in update.zones {
            let cert = zone
                .cert
                .and_then(|source| match old_certs.remove(&zone.id) {
                    Some(old) if *old.source == source => Some(old),
                    _ => load_or_warn!(source, &format!("zone {}", zone.name), zone = %zone.name),
                });
            next.zone_names.insert(zone.name.clone(), zone.id);
            next.zones.insert(
                zone.id,
                EdgeZone {
                    id: zone.id,
                    name: zone.name,
                    owner: zone.owner,
                    enabled: zone.enabled,
                    cert,
                },
            );
        }

        for id in &update.gone_retired_zone_certs {
            next.retired.remove(id);
        }
        for retired in update.retired_zone_certs {
            let id = retired.zone_id;
            if let Some(old) = next.retired.get(&id)
                && *old.cert.source == retired.cert
            {
                continue;
            }
            let what = format!("retired zone {}", retired.name);
            match load_or_warn!(retired.cert, &what, zone = %retired.name) {
                Some(cert) => {
                    next.retired.insert(
                        id,
                        EdgeRetired {
                            name: retired.name,
                            owner: retired.owner,
                            cert,
                        },
                    );
                }
                None => {
                    next.retired.remove(&id);
                }
            }
        }

        if let Some(challenges) = update.challenges {
            next.challenges = challenges;
        }
        next
    }

    /// The whole snapshot as one full update (the edge's disk copy).
    pub fn to_update(&self) -> SyncUpdate {
        let mut sites: Vec<SyncSite> = self
            .sites
            .values()
            .map(|site| SyncSite {
                id: site.id,
                owner: site.owner.clone(),
                name: site.name.clone(),
                hostnames: site.hostnames.clone(),
                origin: site.target.to_sync(),
                fallback_origins: site.fallbacks.iter().filter_map(Target::to_sync).collect(),
                // The same for every HTTPS target of the site.
                origin_tls: std::iter::once(&site.target)
                    .chain(&site.fallbacks)
                    .find_map(|target| match target {
                        Target::Https { tls, .. } => Some(tls.clone()),
                        _ => None,
                    })
                    .unwrap_or_default(),
                owner_hints: site.owner_hints,
                cache: site.cache,
                cache_rules: site.cache_rules.clone(),
                https_redirect: site.https_redirect,
                canonical_hostname: site.canonical_hostname.clone(),
                header_rules: site.header_rules.clone(),
                rules: site.rules.to_vec(),
                http3: site.http3,
                hsts: site.hsts.as_ref().and_then(hsts_from_header),
                routes: site.routes.clone(),
                redirects: site.path_rules.redirects().to_vec(),
                rewrites: site.path_rules.rewrites().to_vec(),
                pages: site.pages,
                paused: site.paused,
            })
            .collect();
        sites.sort_by_key(|s| s.id);
        let mut tunnels: Vec<SyncTunnel> = self.tunnels.values().cloned().collect();
        tunnels.sort_by_key(|t| t.id);
        let mut certs: Vec<SyncCert> = self
            .certs
            .iter()
            .map(|(site_id, c)| SyncCert {
                site_id: *site_id,
                hostnames: c.source.hostnames.clone(),
                cert_pem: c.source.cert_pem.clone(),
                key_pem: c.source.key_pem.clone(),
            })
            .collect();
        certs.sort_by_key(|c| c.site_id);
        let mut zones: Vec<SyncZone> = self
            .zones
            .values()
            .map(|z| SyncZone {
                id: z.id,
                name: z.name.clone(),
                owner: z.owner.clone(),
                enabled: z.enabled,
                cert: z.cert.as_ref().map(|c| (*c.source).clone()),
            })
            .collect();
        zones.sort_by_key(|z| z.id);
        let mut retired_zone_certs: Vec<SyncRetiredZoneCert> = self
            .retired
            .iter()
            .map(|(id, r)| SyncRetiredZoneCert {
                zone_id: *id,
                name: r.name.clone(),
                owner: r.owner.clone(),
                cert: (*r.cert.source).clone(),
            })
            .collect();
        retired_zone_certs.sort_by_key(|r| r.zone_id);
        SyncUpdate {
            store_id: self.store_id.clone(),
            version: self.version,
            full: true,
            cas: self.cas.clone(),
            sites,
            tunnels,
            certs,
            zones,
            retired_zone_certs,
            challenges: Some(self.challenges.clone()),
            edges: Some((*self.edges).clone()),
            branding: self.branding.clone(),
            ..SyncUpdate::default()
        }
    }
}

/// Whether a certificate covers `host` (`has` tells whether a name is on
/// it): with the name itself, or with the wildcard one label up
/// (`*.example.com` covers `a.example.com`, not `example.com` or
/// `a.b.example.com`).
pub fn covers(has: impl Fn(&str) -> bool, host: &str) -> bool {
    has(host)
        || host
            .split_once('.')
            .is_some_and(|(_, parent)| has(&format!("*.{parent}")))
}

/// A PEM chain (leaf first) and its PEM private key, for rustls; the key
/// must belong to the leaf (else every handshake with it would fail).
pub fn certified_key(cert_pem: &str, key_pem: &str) -> Result<Arc<CertifiedKey>, String> {
    let chain = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| format!("certificate: {err}"))?;
    if chain.is_empty() {
        return Err("certificate: no PEM certificate".into());
    }
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
        .map_err(|err| format!("private key: {err}"))?;
    let signer = any_supported_type(&key).map_err(|err| format!("private key: {err}"))?;
    let certified = CertifiedKey::new(chain, signer);
    certified
        .keys_match()
        .map_err(|err| format!("private key: not the certificate's: {err}"))?;
    Ok(Arc::new(certified))
}

#[cfg(test)]
mod tests {
    use crate::store::{DEFAULT_OWNER, Target, testing};

    /// A key loads only with its own certificate.
    #[test]
    fn certified_key_needs_the_certificates_key() {
        let (pem, key) = testing::cert(&["a.test"], 2000, 3000);
        let (_, other) = testing::cert(&["a.test"], 2000, 3000);
        assert!(super::certified_key(&pem, &key).is_ok());
        let err = super::certified_key(&pem, &other).err().unwrap();
        assert!(
            err.starts_with("private key: not the certificate's"),
            "{err}"
        );
        assert!(super::certified_key(&pem, "KEY").is_err());
        assert!(super::certified_key("CERT", &key).is_err());
    }

    #[tokio::test]
    async fn routes_by_hostname() {
        let test = testing::sqlite().await;
        let store = &test.store;
        let (tunnel, _) = store.create_tunnel(DEFAULT_OWNER, "t").await.unwrap();
        for (name, host, origin) in [
            ("a", "app.example.com", "tunnel:t"),
            ("b", "*.example.com", "http://10.0.0.1:8080"),
        ] {
            store
                .create_site(DEFAULT_OWNER, testing::site_spec(name, &[host], origin))
                .await
                .unwrap();
        }
        let snapshot = store.snapshot().await.unwrap();
        assert_eq!(snapshot.version, store.version().await.unwrap());
        let app = snapshot.site("app.example.com").unwrap();
        assert_eq!(app.target, Target::Tunnel(tunnel.id));
        assert!(snapshot.tunnel(tunnel.id).unwrap().enabled);
        assert_eq!(snapshot.site("www.example.com").unwrap().name, "b");
        assert!(snapshot.site("a.b.example.com").is_none());
        assert!(snapshot.site("example.com").is_none());
    }

    #[tokio::test]
    async fn a_site_without_an_origin_syncs_as_pages_only() {
        let test = testing::sqlite().await;
        let store = &test.store;
        let spec = crate::store::SiteSpec {
            origin: None,
            ..testing::site_spec("docs", &["docs.example.com"], "http://10.0.0.1:80")
        };
        store.create_site(DEFAULT_OWNER, spec).await.unwrap();
        let update = store.sync_full().await.unwrap();
        assert_eq!(update.sites[0].origin, None);
        // On the wire as `null`, and back.
        let json = serde_json::to_string(&update).unwrap();
        assert!(json.contains(r#""origin":null"#), "{json}");
        let update: crate::sync::SyncUpdate = serde_json::from_str(&json).unwrap();
        let snapshot = super::Snapshot::default().apply(update);
        let docs = snapshot.site("docs.example.com").unwrap();
        assert_eq!(docs.target, Target::PagesOnly);
        let back = super::Snapshot::default().apply(snapshot.to_update());
        assert_eq!(
            back.site("docs.example.com").unwrap().target,
            Target::PagesOnly
        );
    }

    /// Redirects and rewrites reach the edge compiled and go back to the
    /// disk copy as they came; a site without them has none and syncs
    /// without them (no keys on the wire).
    #[tokio::test]
    async fn redirects_and_rewrites_round_trip() {
        use mycel_api::types::{Redirect, Rewrite};

        let test = testing::sqlite().await;
        let store = &test.store;
        let spec = crate::store::SiteSpec {
            redirects: vec![Redirect {
                source: "/old/*".into(),
                destination: "/new/:splat".into(),
                permanent: true,
                status: None,
            }],
            rewrites: vec![Rewrite {
                source: "/app/*".into(),
                destination: "/index.html".into(),
            }],
            ..testing::site_spec("web", &["web.example.com"], "http://10.0.0.1:80")
        };
        store
            .create_site(DEFAULT_OWNER, spec.clone())
            .await
            .unwrap();
        store
            .create_site(
                DEFAULT_OWNER,
                testing::site_spec("plain", &["plain.example.com"], "http://10.0.0.1:80"),
            )
            .await
            .unwrap();
        let update = store.sync_full().await.unwrap();
        let synced = update
            .sites
            .iter()
            .find(|s| s.name == "web")
            .unwrap()
            .clone();
        assert_eq!(synced.redirects, spec.redirects);
        assert_eq!(synced.rewrites, spec.rewrites);
        let plain = update.sites.iter().find(|s| s.name == "plain").unwrap();
        let json = serde_json::to_string(plain).unwrap();
        assert!(
            !json.contains("redirects") && !json.contains("rewrites"),
            "{json}"
        );

        let snapshot = super::Snapshot::default().apply(update);
        let web = snapshot.site("web.example.com").unwrap();
        assert_eq!(web.path_rules.redirects(), spec.redirects);
        assert_eq!(web.path_rules.rewrites(), spec.rewrites);
        assert!(
            snapshot
                .site("plain.example.com")
                .unwrap()
                .path_rules
                .is_empty()
        );
        let back = snapshot.to_update();
        assert_eq!(
            back.sites.iter().find(|s| s.name == "web").unwrap(),
            &synced
        );
        let again = super::Snapshot::default().apply(back);
        assert_eq!(
            again.site("web.example.com").unwrap().path_rules,
            web.path_rules
        );
    }

    /// A rule this edge cannot compile is skipped, the others apply, and
    /// the disk copy keeps it for an edge that can.
    #[test]
    fn rules_that_do_not_compile_are_skipped_and_kept() {
        use mycel_api::types::{Redirect, Rewrite};

        use crate::sync::{SyncSite, SyncUpdate};

        let redirect = |source: &str, destination: &str| Redirect {
            source: source.into(),
            destination: destination.into(),
            permanent: true,
            status: None,
        };
        let rewrite = |source: &str, destination: &str| Rewrite {
            source: source.into(),
            destination: destination.into(),
        };
        let redirects = vec![
            redirect("^/(", "/broken"),
            redirect("/old/*", "/new/:splat"),
        ];
        let rewrites = vec![
            rewrite("/app/*", "index.html"),
            rewrite("/spa/*", "/index.html"),
        ];
        let site = SyncSite {
            id: uuid::Uuid::nil(),
            owner: DEFAULT_OWNER.into(),
            name: "web".into(),
            hostnames: vec!["web.example.com".into()],
            origin: None,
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
            routes: Vec::new(),
            redirects: redirects.clone(),
            rewrites: rewrites.clone(),
            pages: None,
            paused: false,
        };
        let (_, skipped) = mycel_api::redirects::PathRules::compile_lenient(&redirects, &rewrites);
        assert_eq!(skipped.len(), 2, "{skipped:?}");

        let snapshot = super::Snapshot::default().apply(SyncUpdate {
            full: true,
            sites: vec![site.clone()],
            ..SyncUpdate::default()
        });
        let rules = &snapshot.site("web.example.com").unwrap().path_rules;
        let to = rules.redirect("/old/a", None).unwrap();
        assert_eq!((to.status.as_u16(), to.location.as_str()), (308, "/new/a"));
        assert_eq!(rules.redirect("/(", None), None);
        assert_eq!(
            rules.rewrite("/spa/x", None).unwrap().path_and_query,
            "/index.html"
        );
        assert_eq!(rules.rewrite("/app/x", None), None);

        // The disk copy has every rule as it came.
        let back = snapshot.to_update();
        assert_eq!(back.sites, [site]);
        let again = super::Snapshot::default().apply(back);
        assert_eq!(
            again
                .site("web.example.com")
                .unwrap()
                .path_rules
                .redirects(),
            redirects
        );
    }

    #[tokio::test]
    async fn certs_by_sni_and_challenges() {
        let test = testing::sqlite().await;
        let store = &test.store;
        let site = store
            .create_site(
                DEFAULT_OWNER,
                testing::site_spec(
                    "a",
                    &["a.example.com", "new.example.com"],
                    "http://10.0.0.1:8080",
                ),
            )
            .await
            .unwrap();
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["a.example.com".to_owned()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        store
            .install_cert(
                DEFAULT_OWNER,
                site.id,
                &["a.example.com".to_owned()],
                &cert.pem(),
                &key.serialize_pem(),
                i64::MAX,
            )
            .await
            .unwrap();
        store
            .open_challenges(
                DEFAULT_OWNER,
                site.id,
                &[("tok".into(), "tok.thumb".into())],
                crate::store::now() + 60,
            )
            .await
            .unwrap();
        let snapshot = store.snapshot().await.unwrap();
        assert_eq!(snapshot.cert_count(), 1);
        assert!(snapshot.cert("a.example.com").is_some());
        // Added to the site after the certificate was issued: not covered.
        assert!(snapshot.cert("new.example.com").is_none());
        assert!(snapshot.cert("other.example.com").is_none());
        assert_eq!(snapshot.challenge("tok"), Some("tok.thumb"));
        assert_eq!(snapshot.challenge("nope"), None);
    }

    #[tokio::test]
    async fn wildcard_certs_by_sni() {
        let test = testing::sqlite().await;
        let store = &test.store;
        let mut ids = Vec::new();
        for (name, hostnames) in [
            ("w", vec!["example.com", "*.example.com"]),
            ("exact", vec!["app.example.com"]),
        ] {
            let site = store
                .create_site(
                    DEFAULT_OWNER,
                    testing::site_spec(name, &hostnames, "http://10.0.0.1:8080"),
                )
                .await
                .unwrap();
            ids.push(site.id);
        }
        let names = vec!["example.com".to_owned(), "*.example.com".to_owned()];
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(names.clone())
            .unwrap()
            .self_signed(&key)
            .unwrap();
        store
            .install_cert(
                DEFAULT_OWNER,
                ids[0],
                &names,
                &cert.pem(),
                &key.serialize_pem(),
                i64::MAX,
            )
            .await
            .unwrap();
        let snapshot = store.snapshot().await.unwrap();
        assert!(snapshot.cert("example.com").is_some());
        assert!(snapshot.cert("www.example.com").is_some());
        assert_eq!(snapshot.site("www.example.com").unwrap().name, "w");
        // One label only, and an exact name of another site wins.
        assert!(snapshot.cert("a.b.example.com").is_none());
        assert!(snapshot.cert("app.example.com").is_none());

        assert!(super::covers(|n| n == "*.example.com", "a.example.com"));
        assert!(super::covers(|n| n == "*.example.com", "*.example.com"));
        assert!(!super::covers(|n| n == "*.example.com", "example.com"));
        assert!(!super::covers(|n| n == "a.example.com", "b.example.com"));
    }

    #[tokio::test]
    async fn zone_certs_by_sni() {
        use crate::store::{ZonePatch, ZoneSpec, testing::cert};

        let test = testing::sqlite().await;
        let store = &test.store;
        let site = |owner: &'static str, name: &'static str, hostnames: &[&str]| {
            let spec = testing::site_spec(name, hostnames, "http://10.0.0.1:8080");
            async move { store.create_site(owner, spec).await.unwrap() }
        };
        let dash = site(
            "O",
            "dash",
            &["dash.example.com", "example.com", "a.b.example.com"],
        )
        .await;
        site("O", "deep", &["y.team.example.com"]).await;
        site("T", "bt", &["team.example.com", "x.team.example.com"]).await;
        site("T", "theirs", &["t.example.com"]).await;
        let old = site("O", "old", &["old.example.org"]).await;

        let mut keys = Vec::new();
        for (zone, owner) in [("example.com", "O"), ("team.example.com", "T")] {
            store
                .put_zone(
                    zone,
                    &ZoneSpec {
                        owner: owner.into(),
                        enabled: None,
                    },
                )
                .await
                .unwrap();
            let id = store
                .zone_index()
                .await
                .unwrap()
                .serving(zone, owner)
                .unwrap()
                .id;
            let names = [zone.to_owned(), format!("*.{zone}")];
            let (pem, key) = cert(&[&names[0], &names[1]], 2000, 2900);
            store
                .install_zone_cert(owner, id, &names, &pem, &key, 0)
                .await
                .unwrap();
            keys.push(super::certified_key(&pem, &key).unwrap().cert.clone());
        }
        let (parent, team) = (&keys[0], &keys[1]);
        let install = |site: uuid::Uuid, host: &'static str, from: i32, until: i32| async move {
            let (pem, key) = cert(&[host], from, until);
            store
                .install_cert("O", site, &[host.to_owned()], &pem, &key, 0)
                .await
                .unwrap();
            super::certified_key(&pem, &key).unwrap().cert.clone()
        };
        let served =
            |snapshot: &super::Snapshot, host: &str| snapshot.cert(host).map(|k| k.cert.clone());

        let snapshot = store.snapshot().await.unwrap();
        assert_eq!(snapshot.zone_cert_count(), 2);
        assert_eq!(served(&snapshot, "dash.example.com").as_ref(), Some(parent));
        assert_eq!(served(&snapshot, "example.com").as_ref(), Some(parent));
        assert_eq!(served(&snapshot, "team.example.com").as_ref(), Some(team));
        assert_eq!(served(&snapshot, "x.team.example.com").as_ref(), Some(team));
        // Two labels deep; another owner's site; across another owner's
        // subzone; no site at all.
        assert_eq!(served(&snapshot, "a.b.example.com"), None);
        assert_eq!(served(&snapshot, "t.example.com"), None);
        assert_eq!(served(&snapshot, "y.team.example.com"), None);
        assert_eq!(served(&snapshot, "nosite.example.com"), None);

        // Switched off, the zone's certificate still serves.
        store
            .update_zone(
                "O",
                "example.com",
                &ZonePatch {
                    enabled: Some(false),
                },
            )
            .await
            .unwrap();
        let snapshot = store.snapshot().await.unwrap();
        assert_eq!(served(&snapshot, "dash.example.com").as_ref(), Some(parent));

        // An expired site certificate loses to the zone's; a newer one
        // wins; an older one loses.
        install(dash.id, "dash.example.com", 1990, 2000).await;
        let snapshot = store.snapshot().await.unwrap();
        assert_eq!(served(&snapshot, "dash.example.com").as_ref(), Some(parent));
        let newer = install(dash.id, "dash.example.com", 2000, 3000).await;
        let snapshot = store.snapshot().await.unwrap();
        assert_eq!(served(&snapshot, "dash.example.com"), Some(newer));
        // The site's certificate does not cover the zone's apex.
        assert_eq!(served(&snapshot, "example.com").as_ref(), Some(parent));
        install(dash.id, "dash.example.com", 2000, 2800).await;
        let snapshot = store.snapshot().await.unwrap();
        assert_eq!(served(&snapshot, "dash.example.com").as_ref(), Some(parent));

        // Only expired certificates: the site's.
        let expired = install(old.id, "old.example.org", 1990, 2000).await;
        let snapshot = store.snapshot().await.unwrap();
        assert_eq!(served(&snapshot, "old.example.org"), Some(expired));

        // The zone gone: its certificate is retired and still serves the
        // old owner's sites, which have none of their own.
        store.delete_zone("team.example.com").await.unwrap();
        let snapshot = store.snapshot().await.unwrap();
        assert_eq!(snapshot.zone_cert_count(), 1);
        assert_eq!(snapshot.retired_zone_cert_count(), 1);
        assert_eq!(served(&snapshot, "team.example.com").as_ref(), Some(team));
        // O's site under the former subzone: two labels down from O's
        // zone, and the retired certificate is T's.
        assert_eq!(served(&snapshot, "y.team.example.com"), None);
    }

    #[tokio::test]
    async fn retired_zone_certs_by_sni() {
        use crate::{
            store::{ZoneSpec, testing::cert},
            sync::{SyncRetiredZoneCert, SyncUpdate, SyncZoneCert},
        };

        let test = testing::sqlite().await;
        let store = &test.store;
        let site = |owner: &'static str, name: &'static str, hostnames: &[&str]| {
            let spec = testing::site_spec(name, hostnames, "http://10.0.0.1:8080");
            async move { store.create_site(owner, spec).await.unwrap() }
        };
        let dash = site(
            "O",
            "dash",
            &["dash.example.com", "example.com", "a.b.example.com"],
        )
        .await;
        site("T", "theirs", &["t.example.com"]).await;
        let zone_cert = |owner: &'static str, until: i32| async move {
            store
                .put_zone(
                    "example.com",
                    &ZoneSpec {
                        owner: owner.into(),
                        enabled: None,
                    },
                )
                .await
                .unwrap();
            let id = store.zones().await.unwrap()[0].id;
            let names = ["example.com".to_owned(), "*.example.com".to_owned()];
            let (pem, key) = cert(&["example.com", "*.example.com"], 2000, until);
            store
                .install_zone_cert(owner, id, &names, &pem, &key, 0)
                .await
                .unwrap();
            super::certified_key(&pem, &key).unwrap().cert.clone()
        };
        let served =
            |snapshot: &super::Snapshot, host: &str| snapshot.cert(host).map(|k| k.cert.clone());

        // O's zone deleted: its certificate stands in for O's site.
        let retired = zone_cert("O", 2900).await;
        store.delete_zone("example.com").await.unwrap();
        let snapshot = store.snapshot().await.unwrap();
        assert_eq!(snapshot.zone_cert_count(), 0);
        assert_eq!(
            served(&snapshot, "dash.example.com").as_ref(),
            Some(&retired)
        );
        assert_eq!(served(&snapshot, "example.com").as_ref(), Some(&retired));
        // Never another owner's site, nor two labels down.
        assert_eq!(served(&snapshot, "t.example.com"), None);
        assert_eq!(served(&snapshot, "a.b.example.com"), None);

        // The site's own certificate wins at once, though it ends sooner.
        let (pem, key) = cert(&["dash.example.com"], 2000, 2100);
        store
            .install_cert(
                "O",
                dash.id,
                &["dash.example.com".to_owned()],
                &pem,
                &key,
                0,
            )
            .await
            .unwrap();
        let own = super::certified_key(&pem, &key).unwrap().cert.clone();
        let snapshot = store.snapshot().await.unwrap();
        assert_eq!(served(&snapshot, "dash.example.com"), Some(own.clone()));
        assert_eq!(served(&snapshot, "example.com").as_ref(), Some(&retired));

        // Another owner puts the zone again: their site gets their zone's
        // certificate, never the retired one; O's site keeps it.
        let theirs = zone_cert("T", 2950).await;
        let snapshot = store.snapshot().await.unwrap();
        assert_eq!(served(&snapshot, "t.example.com").as_ref(), Some(&theirs));
        assert_eq!(served(&snapshot, "example.com").as_ref(), Some(&retired));
        store.delete_zone("example.com").await.unwrap();
        let snapshot = store.snapshot().await.unwrap();
        assert_eq!(snapshot.retired_zone_cert_count(), 2);
        assert_eq!(served(&snapshot, "t.example.com").as_ref(), Some(&theirs));
        assert_eq!(served(&snapshot, "example.com").as_ref(), Some(&retired));

        // O's zone again with its own certificate: it wins over the
        // retired one, even ending sooner.
        let again = zone_cert("O", 2500).await;
        let snapshot = store.snapshot().await.unwrap();
        assert_eq!(served(&snapshot, "example.com").as_ref(), Some(&again));
        // The site's own against a zone's: the one lasting longer.
        assert_eq!(served(&snapshot, "dash.example.com").as_ref(), Some(&again));

        // Expired: gone, at the edge and from the store.
        let (pem, key) = cert(&["old.example.org"], 1990, 2000);
        site("O", "old", &["old.example.org"]).await;
        let expired = |pem: &str, key: &str| SyncUpdate {
            version: snapshot.version,
            store_id: snapshot.store_id.clone(),
            retired_zone_certs: vec![SyncRetiredZoneCert {
                zone_id: uuid::Uuid::new_v4(),
                name: "example.org".into(),
                owner: "O".into(),
                cert: SyncZoneCert {
                    hostnames: vec!["example.org".into(), "*.example.org".into()],
                    cert_pem: pem.into(),
                    key_pem: key.into(),
                },
            }],
            ..SyncUpdate::default()
        };
        let snapshot = store.snapshot().await.unwrap();
        let edge = snapshot.apply(expired(&pem, &key));
        assert_eq!(
            edge.retired_zone_cert_count(),
            snapshot.retired_zone_cert_count() + 1
        );
        assert_eq!(served(&edge, "old.example.org"), None);
        let (pem, key) = cert(&["example.org", "*.example.org"], 2000, 2900);
        let edge = snapshot.apply(expired(&pem, &key));
        assert!(served(&edge, "old.example.org").is_some(), "not expired");
        assert_eq!(store.prune_retired_zone_certs(i64::MAX).await.unwrap(), 2);
        let snapshot = store.snapshot().await.unwrap();
        assert_eq!(snapshot.retired_zone_cert_count(), 0);
        assert_eq!(served(&snapshot, "t.example.com"), None);
    }
}
