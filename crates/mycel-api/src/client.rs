//! A typed async client for the Mycel API over HTTP(S): one method per
//! route, pooled connections (HTTP/1.1 and HTTP/2), rustls with ring, the
//! system's roots (the bundled webpki roots where the system has none) plus
//! an optional private CA, and a Bearer token.

use std::{error::Error as StdError, fmt, sync::Arc, time::Duration};

use bytes::Bytes;
use http::{Method, Request, Uri, header};
use http_body_util::{BodyExt, Full, combinators::UnsyncBoxBody};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::{
    client::legacy::{self, connect::HttpConnector},
    rt::{TokioExecutor, TokioTimer},
};
use rustls::pki_types::{CertificateDer, pem::PemObject};
use serde::{Serialize, de::DeserializeOwned};

use crate::types::{
    CertStatus, CreatedTunnel, EdgeStats, EdgeTop, EnrollmentInfo, ErrorBody, EventPage,
    EventsQuery, Info, NewTunnel, Owner, OwnerLimits, OwnerLimitsView, OwnerState, OwnerStateKind,
    OwnerStateSpec, PagesCommit, PagesMissing, PagesVersion, Purge, PurgeSpec, Route, Routes, Site,
    SitePatch, SiteProject, SiteSpec, StatsQuery, TopQuery, Tunnel, TunnelConnectors, TunnelPatch,
    TunnelStats, UsageDays, Zone, ZonePatch, ZoneSpec,
    events::MAX_WAIT,
    pages::{ON_BEHALF_OF, check_on_behalf_of},
    stats::percent_encode,
};

/// A request body: a buffer, or a stream of unknown length (sent chunked).
/// Build one from a stream with [`http_body_util::BodyExt::boxed_unsync`].
pub type UploadBody = UnsyncBoxBody<Bytes, Box<dyn StdError + Send + Sync>>;

/// Connecting (TCP and TLS) gives up after this long by default.
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// A whole request (connect, send, read the answer) gives up after this
/// long by default.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);
/// An idle pooled connection is closed after this long by default.
const DEFAULT_POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(90);
/// A whole upload of a Pages file (sending the body and reading the answer)
/// gives up after this long.
const UPLOAD_TIMEOUT: Duration = Duration::from_secs(300);

/// What went wrong with a call.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The API answered with an error status. Mycel always sends a `code`
    /// (see [`crate::types::ErrorCode`]); it is `None` only when the answer
    /// was not an error body (e.g. from a proxy in between).
    #[error("{message} ({status})")]
    Api {
        status: u16,
        code: Option<String>,
        message: String,
    },
    /// No answer: connecting, TLS or the connection failed.
    #[error("{0}")]
    Transport(String),
    /// Connecting or the whole request took too long.
    #[error("the request timed out")]
    Timeout,
    /// An answer that is not what the route returns.
    #[error("unexpected answer from the API: {0}")]
    Decode(String),
    /// A bad base URL or CA, found before any request.
    #[error("{0}")]
    Config(String),
}

impl Error {
    /// The HTTP status of an API error.
    pub fn status(&self) -> Option<u16> {
        match self {
            Self::Api { status, .. } => Some(*status),
            _ => None,
        }
    }

    /// The error code of an API error, e.g. `not_found`.
    pub fn code(&self) -> Option<&str> {
        match self {
            Self::Api { code, .. } => code.as_deref(),
            _ => None,
        }
    }
}

/// Settings for a [`Client`]; see [`Client::builder`].
#[derive(Clone)]
pub struct ClientBuilder {
    base_url: String,
    token: Option<String>,
    extra_ca_pem: Vec<Vec<u8>>,
    connect_timeout: Duration,
    timeout: Duration,
    pool_idle_timeout: Duration,
}

impl fmt::Debug for ClientBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientBuilder")
            .field("base_url", &self.base_url)
            .field("token", &self.token.as_ref().map(|_| "…"))
            .field("extra_ca_pem", &self.extra_ca_pem.len())
            .field("connect_timeout", &self.connect_timeout)
            .field("timeout", &self.timeout)
            .field("pool_idle_timeout", &self.pool_idle_timeout)
            .finish()
    }
}

impl ClientBuilder {
    /// The token sent as `Authorization: Bearer …` (`mycel_…`).
    pub fn token(mut self, secret: impl Into<String>) -> Self {
        self.token = Some(secret.into());
        self
    }

    /// Trusts the CA certificates in `pem` too, besides the system's roots
    /// (for an API with a certificate from a private CA). May be given more
    /// than once.
    pub fn extra_ca_pem(mut self, pem: impl AsRef<[u8]>) -> Self {
        self.extra_ca_pem.push(pem.as_ref().to_vec());
        self
    }

    /// How long connecting (TCP and TLS) may take [default: 5 s].
    pub fn connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// How long a whole request may take, reading the answer included
    /// [default: 30 s].
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// How long an idle pooled connection is kept before it is closed
    /// [default: 90 s].
    pub fn pool_idle_timeout(mut self, timeout: Duration) -> Self {
        self.pool_idle_timeout = timeout;
        self
    }

    /// Checks the settings and makes the client.
    pub fn build(self) -> Result<Client, Error> {
        let base = parse_base(&self.base_url)?;
        let tls = tls_config(&self.extra_ca_pem)?;
        let mut http = HttpConnector::new();
        http.enforce_http(false);
        http.set_nodelay(true);
        http.set_connect_timeout(Some(self.connect_timeout));
        let connector = HttpsConnectorBuilder::new()
            .with_tls_config(tls)
            .https_or_http()
            .enable_http1()
            .enable_http2()
            .wrap_connector(http);
        let http = legacy::Client::builder(TokioExecutor::new())
            // Without a timer hyper never reaps idle connections.
            .pool_timer(TokioTimer::new())
            .pool_idle_timeout(self.pool_idle_timeout)
            .build(connector);
        Ok(Client {
            inner: Arc::new(Inner {
                http,
                base,
                timeout: self.timeout,
            }),
            token: self.token.map(Arc::from),
            on_behalf_of: None,
        })
    }
}

/// A client for one Mycel API. Cheap to clone: clones share the connection
/// pool.
#[derive(Clone)]
pub struct Client {
    inner: Arc<Inner>,
    token: Option<Arc<str>>,
    on_behalf_of: Option<Arc<str>>,
}

struct Inner {
    http: legacy::Client<HttpsConnector<HttpConnector>, UploadBody>,
    /// `scheme://authority` and the path prefix, without a trailing `/`.
    base: String,
    timeout: Duration,
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("base", &self.inner.base)
            .field("token", &self.token.as_ref().map(|_| "…"))
            .finish()
    }
}

impl Client {
    /// Settings for a client of the API at `base_url`: `https://host[:port]`
    /// or `http://…`, optionally with a path prefix
    /// (`https://host/mycel`).
    pub fn builder(base_url: impl Into<String>) -> ClientBuilder {
        ClientBuilder {
            base_url: base_url.into(),
            token: None,
            extra_ca_pem: Vec::new(),
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            timeout: DEFAULT_TIMEOUT,
            pool_idle_timeout: DEFAULT_POOL_IDLE_TIMEOUT,
        }
    }

    /// The same client (and connection pool) with another token.
    pub fn with_token(&self, secret: impl Into<String>) -> Client {
        Client {
            inner: self.inner.clone(),
            token: Some(Arc::from(secret.into())),
            on_behalf_of: self.on_behalf_of.clone(),
        }
    }

    /// The same client (and connection pool) naming the principal it acts
    /// for on every request, in the
    /// [`ON_BEHALF_OF`](crate::types::pages::ON_BEHALF_OF) header (for a
    /// token trusted for every owner). A value the API would refuse (see
    /// [`check_on_behalf_of`]) fails each request with [`Error::Config`].
    pub fn on_behalf_of(&self, principal: impl Into<String>) -> Client {
        Client {
            inner: self.inner.clone(),
            token: self.token.clone(),
            on_behalf_of: Some(Arc::from(principal.into())),
        }
    }

    /// The base URL, as given without a trailing slash.
    pub fn base_url(&self) -> String {
        self.inner.base.clone()
    }

    /// The token this client sends, if any.
    pub fn token(&self) -> Option<&str> {
        self.token.as_deref()
    }

    /// `GET /v1/owners/{owner}/sites`.
    pub async fn list_sites(&self, owner: &str) -> Result<Vec<Site>, Error> {
        self.get(owner_path(owner, &["sites"])?).await
    }

    /// `GET /v1/owners/{owner}/sites/{site}`; `site` is a name or an ID.
    pub async fn get_site(&self, owner: &str, site: &str) -> Result<Site, Error> {
        self.get(owner_path(owner, &["sites", site])?).await
    }

    /// `POST /v1/owners/{owner}/sites`.
    pub async fn create_site(&self, owner: &str, spec: &SiteSpec) -> Result<Site, Error> {
        let path = owner_path(owner, &["sites"])?;
        self.json(Method::POST, path, Some(spec)).await
    }

    /// `PUT /v1/owners/{owner}/sites/{site}`: sets everything.
    pub async fn replace_site(
        &self,
        owner: &str,
        site: &str,
        spec: &SiteSpec,
    ) -> Result<Site, Error> {
        let path = owner_path(owner, &["sites", site])?;
        self.json(Method::PUT, path, Some(spec)).await
    }

    /// `PATCH /v1/owners/{owner}/sites/{site}`: changes the fields given.
    pub async fn update_site(
        &self,
        owner: &str,
        site: &str,
        patch: &SitePatch,
    ) -> Result<Site, Error> {
        let path = owner_path(owner, &["sites", site])?;
        self.json(Method::PATCH, path, Some(patch)).await
    }

    /// `GET /v1/owners/{owner}/sites/{site}/routes`.
    pub async fn routes(&self, owner: &str, site: &str) -> Result<Routes, Error> {
        self.get(owner_path(owner, &["sites", site, "routes"])?)
            .await
    }

    /// `PUT /v1/owners/{owner}/sites/{site}/routes`: replaces the site's
    /// routes; the answer is what is stored.
    pub async fn set_routes(
        &self,
        owner: &str,
        site: &str,
        routes: &[Route],
    ) -> Result<Routes, Error> {
        let path = owner_path(owner, &["sites", site, "routes"])?;
        /// Serializes as [`Routes`], without copying them.
        #[derive(Serialize)]
        struct Body<'a> {
            routes: &'a [Route],
        }
        self.json(Method::PUT, path, Some(&Body { routes })).await
    }

    /// `PUT /v1/owners/{owner}/sites/{site}/project`: sets the whole site
    /// (and its routes, when given) from a project file, creating it when
    /// missing (`site` is then its name), and marks it managed.
    pub async fn put_project(
        &self,
        owner: &str,
        site: &str,
        project: &SiteProject,
    ) -> Result<Site, Error> {
        let path = owner_path(owner, &["sites", site, "project"])?;
        self.json(Method::PUT, path, Some(project)).await
    }

    /// `DELETE /v1/owners/{owner}/sites/{site}/managed`: the site is no
    /// longer managed by a project file (plain changes work again).
    pub async fn clear_managed(&self, owner: &str, site: &str) -> Result<Site, Error> {
        let path = owner_path(owner, &["sites", site, "managed"])?;
        self.json(Method::DELETE, path, None::<&()>).await
    }

    /// `DELETE /v1/owners/{owner}/sites/{site}`.
    pub async fn delete_site(&self, owner: &str, site: &str) -> Result<(), Error> {
        let path = owner_path(owner, &["sites", site])?;
        self.empty(Method::DELETE, path).await
    }

    /// `POST /v1/owners/{owner}/sites/{site}/purge`: purges cached
    /// responses on every edge (the whole site, a URL, a prefix or a tag).
    pub async fn purge_site(
        &self,
        owner: &str,
        site: &str,
        spec: &PurgeSpec,
    ) -> Result<Purge, Error> {
        let path = owner_path(owner, &["sites", site, "purge"])?;
        self.json(Method::POST, path, Some(spec)).await
    }

    /// `POST /v1/owners/{owner}/sites/{site}/cert/renew`: the issuer tries
    /// the site's certificate again at once.
    pub async fn renew_site_cert(&self, owner: &str, site: &str) -> Result<CertStatus, Error> {
        let path = owner_path(owner, &["sites", site, "cert", "renew"])?;
        self.json(Method::POST, path, None::<&()>).await
    }

    /// `GET /v1/owners/{owner}/certs`: the certificate of every site, with
    /// the names a zone's certificate serves (see [`CertStatus::zone_served`]).
    pub async fn list_certs(&self, owner: &str) -> Result<Vec<CertStatus>, Error> {
        self.get(owner_path(owner, &["certs"])?).await
    }

    /// `GET /v1/owners/{owner}/stats`: traffic and cache results of the
    /// owner's sites, or of `query.sites` and `query.hostnames` only.
    pub async fn edge_stats(&self, owner: &str, query: &StatsQuery) -> Result<EdgeStats, Error> {
        self.get(with_query(owner_path(owner, &["stats"])?, query))
            .await
    }

    /// `GET /v1/owners/{owner}/stats/top`: the busiest paths, statuses,
    /// referrers, user agents or protocols of the owner's sites (`query`
    /// filters as for [`Client::edge_stats`]).
    pub async fn edge_top(
        &self,
        owner: &str,
        query: &StatsQuery,
        top: &TopQuery,
    ) -> Result<EdgeTop, Error> {
        let mut path = with_query(owner_path(owner, &["stats", "top"])?, query);
        path.push(if path.contains('?') { '&' } else { '?' });
        path.push_str(&top.to_query_string());
        self.get(path).await
    }

    /// `GET /v1/usage`: body bytes delivered per owner and UTC day, from
    /// `from` to `to` (`YYYY-MM-DD`, both included, at most 400 days). Needs
    /// a token for any owner with `sites:read`.
    pub async fn usage(&self, from: &str, to: &str) -> Result<UsageDays, Error> {
        self.get(format!(
            "/v1/usage?from={}&to={}",
            percent_encode(from),
            percent_encode(to)
        ))
        .await
    }

    /// `GET /v1/zones` (a token for any owner): every zone Mycel knows.
    pub async fn list_zones(&self) -> Result<Vec<Zone>, Error> {
        self.get("/v1/zones".into()).await
    }

    /// `PUT /v1/zones/{zone}` (a token for any owner): creates the zone for
    /// the owner its DNS belongs to, or sets its switch; a zone of another
    /// owner is a conflict (409).
    pub async fn put_zone(&self, zone: &str, spec: &ZoneSpec) -> Result<Zone, Error> {
        let path = format!("/v1/zones/{}", encode_segment(zone)?);
        self.json(Method::PUT, path, Some(spec)).await
    }

    /// `DELETE /v1/zones/{zone}` (a token for any owner): Mycel forgets
    /// the zone. Its certificate is retired: until it expires it still
    /// serves the old owner's sites that have none of their own yet (they
    /// order theirs at once); another owner's sites never get it.
    pub async fn delete_zone(&self, zone: &str) -> Result<(), Error> {
        let path = format!("/v1/zones/{}", encode_segment(zone)?);
        self.empty(Method::DELETE, path).await
    }

    /// `DELETE /v1/owners/{owner}/zones/{zone}`: Mycel forgets one of
    /// `owner`'s zones, as [`Client::delete_zone`] (the certificate is
    /// retired), with the owner checked in the same transaction: a zone of
    /// another owner is not found (404), as an unknown one, and stays.
    /// Needs a token for any owner, as [`Client::delete_zone`]: an
    /// owner-bound one is refused (403), also for its own owner.
    pub async fn delete_owner_zone(&self, owner: &str, zone: &str) -> Result<(), Error> {
        let path = owner_path(owner, &["zones", zone])?;
        self.empty(Method::DELETE, path).await
    }

    /// `PUT /v1/owners/{owner}/pause` (a token for any owner):
    /// pauses `owner` (its sites serve the edge's "paused" page) or unpauses
    /// it. Idempotent.
    pub async fn set_owner_paused(
        &self,
        owner: &str,
        paused: bool,
        reason: Option<&str>,
    ) -> Result<crate::types::OwnerPause, Error> {
        let spec = crate::types::OwnerPauseSpec {
            paused,
            reason: reason.map(str::to_owned),
        };
        self.json(Method::PUT, owner_path(owner, &["pause"])?, Some(&spec))
            .await
    }

    /// `POST /v1/owners/{owner}/move` (an admin for every owner): hands
    /// zones, sites and their tunnels from `owner` to `request.to` in one
    /// transaction, or with `dry_run` only says what would move. 404 for a
    /// zone or site `owner` does not have; 409 for a paused `to`, a name
    /// `to` has, another owner's zone or a tunnel a staying site uses too
    /// (unless detached); 400 when `to` is `owner` or not an owner.
    pub async fn move_owned(
        &self,
        owner: &str,
        request: &crate::types::OwnerMove,
    ) -> Result<crate::types::OwnerMoved, Error> {
        self.json(Method::POST, owner_path(owner, &["move"])?, Some(request))
            .await
    }

    /// `GET /v1/paused-owners` (a token for any owner): every paused owner.
    pub async fn paused_owners(&self) -> Result<Vec<crate::types::OwnerPause>, Error> {
        self.get("/v1/paused-owners".into()).await
    }

    /// `GET /v1/info`: the server's version, features, operator, and where
    /// visitors' DNS points.
    pub async fn info(&self) -> Result<Info, Error> {
        self.get("/v1/info".into()).await
    }

    /// `GET /v1/owners/{owner}`: the owner's state and limits.
    pub async fn get_owner(&self, owner: &str) -> Result<Owner, Error> {
        self.get(owner_path(owner, &[])?).await
    }

    /// `PUT /v1/owners/{owner}/state` (a token for any owner): makes
    /// `owner` active, frozen or paused, with `reason`. Idempotent.
    pub async fn set_owner_state(
        &self,
        owner: &str,
        state: OwnerStateKind,
        reason: Option<&str>,
    ) -> Result<OwnerState, Error> {
        let spec = OwnerStateSpec {
            state,
            reason: reason.map(str::to_owned),
        };
        self.json(Method::PUT, owner_path(owner, &["state"])?, Some(&spec))
            .await
    }

    /// `GET /v1/owner-states` (a token for any owner): every frozen and
    /// paused owner, or only those in `state`.
    pub async fn owner_states(
        &self,
        state: Option<OwnerStateKind>,
    ) -> Result<Vec<OwnerState>, Error> {
        let mut path = String::from("/v1/owner-states");
        if let Some(state) = state {
            path.push_str("?state=");
            path.push_str(state.as_str());
        }
        self.get(path).await
    }

    /// `GET /v1/owners/{owner}/limits`: the owner's own limits, those that
    /// apply, and what it has.
    pub async fn owner_limits(&self, owner: &str) -> Result<OwnerLimitsView, Error> {
        self.get(owner_path(owner, &["limits"])?).await
    }

    /// `PUT /v1/owners/{owner}/limits` (a token for any owner): replaces the
    /// owner's own limits; `None` keeps the default.
    pub async fn set_owner_limits(
        &self,
        owner: &str,
        limits: &OwnerLimits,
    ) -> Result<OwnerLimitsView, Error> {
        self.json(Method::PUT, owner_path(owner, &["limits"])?, Some(limits))
            .await
    }

    /// `GET /v1/events` (a token for any owner): every owner's events after
    /// `query.after`. With `query.wait` the answer may take that long; the
    /// request's timeout grows by it. 410 `cursor_expired`: see
    /// [`crate::types::events`].
    pub async fn events(&self, query: &EventsQuery) -> Result<EventPage, Error> {
        self.get_events("/v1/events".into(), query).await
    }

    /// `GET /v1/owners/{owner}/events`: `owner`'s events, as
    /// [`Client::events`].
    pub async fn owner_events(&self, owner: &str, query: &EventsQuery) -> Result<EventPage, Error> {
        self.get_events(owner_path(owner, &["events"])?, query)
            .await
    }

    /// `GET /v1/owners/{owner}/zones`: the owner's zones with their
    /// certificates.
    pub async fn list_owner_zones(&self, owner: &str) -> Result<Vec<Zone>, Error> {
        self.get(owner_path(owner, &["zones"])?).await
    }

    /// `GET /v1/owners/{owner}/zones/{zone}`.
    pub async fn get_owner_zone(&self, owner: &str, zone: &str) -> Result<Zone, Error> {
        self.get(owner_path(owner, &["zones", zone])?).await
    }

    /// `PATCH /v1/owners/{owner}/zones/{zone}`: turns the zone's certificate
    /// on or off.
    pub async fn update_zone(
        &self,
        owner: &str,
        zone: &str,
        patch: &ZonePatch,
    ) -> Result<Zone, Error> {
        let path = owner_path(owner, &["zones", zone])?;
        self.json(Method::PATCH, path, Some(patch)).await
    }

    /// `GET /v1/owners/{owner}/tunnels`.
    pub async fn list_tunnels(&self, owner: &str) -> Result<Vec<Tunnel>, Error> {
        self.get(owner_path(owner, &["tunnels"])?).await
    }

    /// `GET /v1/owners/{owner}/tunnels/{tunnel}`; `tunnel` is a name or an
    /// ID.
    pub async fn get_tunnel(&self, owner: &str, tunnel: &str) -> Result<Tunnel, Error> {
        self.get(owner_path(owner, &["tunnels", tunnel])?).await
    }

    /// `GET /v1/owners/{owner}/tunnels/{tunnel}/stats`: traffic through a
    /// tunnel (name or ID) and its agent sessions.
    pub async fn tunnel_stats(
        &self,
        owner: &str,
        tunnel: &str,
        query: &StatsQuery,
    ) -> Result<TunnelStats, Error> {
        let path = owner_path(owner, &["tunnels", tunnel, "stats"])?;
        self.get(with_query(path, query)).await
    }

    /// `GET /v1/owners/{owner}/tunnels/{tunnel}/connectors`: the agents
    /// connected to a tunnel (name or ID), across the edges.
    pub async fn tunnel_connectors(
        &self,
        owner: &str,
        tunnel: &str,
    ) -> Result<TunnelConnectors, Error> {
        self.get(owner_path(owner, &["tunnels", tunnel, "connectors"])?)
            .await
    }

    /// `POST /v1/owners/{owner}/tunnels`: the tunnel and its first
    /// enrollment token.
    pub async fn create_tunnel(
        &self,
        owner: &str,
        tunnel: &NewTunnel,
    ) -> Result<CreatedTunnel, Error> {
        let path = owner_path(owner, &["tunnels"])?;
        self.json(Method::POST, path, Some(tunnel)).await
    }

    /// `PATCH /v1/owners/{owner}/tunnels/{tunnel}`.
    pub async fn update_tunnel(
        &self,
        owner: &str,
        tunnel: &str,
        patch: &TunnelPatch,
    ) -> Result<Tunnel, Error> {
        let path = owner_path(owner, &["tunnels", tunnel])?;
        self.json(Method::PATCH, path, Some(patch)).await
    }

    /// `DELETE /v1/owners/{owner}/tunnels/{tunnel}` (refused while a site
    /// uses it).
    pub async fn delete_tunnel(&self, owner: &str, tunnel: &str) -> Result<(), Error> {
        let path = owner_path(owner, &["tunnels", tunnel])?;
        self.empty(Method::DELETE, path).await
    }

    /// `POST /v1/owners/{owner}/tunnels/{tunnel}/enrollments`: a new
    /// one-time token for `hypha enroll`.
    pub async fn create_enrollment(
        &self,
        owner: &str,
        tunnel: &str,
    ) -> Result<EnrollmentInfo, Error> {
        let path = owner_path(owner, &["tunnels", tunnel, "enrollments"])?;
        self.json(Method::POST, path, None::<&()>).await
    }

    /// `POST /v1/owners/{owner}/sites/{site}/pages/missing`: which of the
    /// BLAKE3 `hashes` (hex) the API has no body for yet.
    pub async fn pages_missing(
        &self,
        owner: &str,
        site: &str,
        hashes: &[String],
    ) -> Result<Vec<String>, Error> {
        let path = owner_path(owner, &["sites", site, "pages", "missing"])?;
        /// Serializes as [`crate::types::PagesMissingRequest`], without copying
        /// the hashes.
        #[derive(Serialize)]
        struct Body<'a> {
            hashes: &'a [String],
        }
        let missing: PagesMissing = self
            .json(Method::POST, path, Some(&Body { hashes }))
            .await?;
        Ok(missing.missing)
    }

    /// `PUT /v1/owners/{owner}/sites/{site}/pages/blobs/{hash}`: uploads a
    /// file's body; the API refuses it unless its BLAKE3 is `hash`. The whole
    /// request may take 5 minutes.
    pub async fn pages_put_blob(
        &self,
        owner: &str,
        site: &str,
        hash: &str,
        data: Bytes,
    ) -> Result<(), Error> {
        self.pages_put_blob_stream(owner, site, hash, full_body(data))
            .await
    }

    /// Like [`Client::pages_put_blob`] with the body as a stream (of
    /// unknown length: sent chunked).
    pub async fn pages_put_blob_stream(
        &self,
        owner: &str,
        site: &str,
        hash: &str,
        body: UploadBody,
    ) -> Result<(), Error> {
        let path = owner_path(owner, &["sites", site, "pages", "blobs", hash])?;
        self.send_body(
            Method::PUT,
            path,
            Some("application/octet-stream"),
            body,
            UPLOAD_TIMEOUT,
        )
        .await
        .map(drop)
    }

    /// `POST /v1/owners/{owner}/sites/{site}/pages/versions`: a version
    /// from files whose bodies are all uploaded; with `commit.activate` it
    /// is served at once.
    pub async fn pages_commit(
        &self,
        owner: &str,
        site: &str,
        commit: &PagesCommit,
    ) -> Result<PagesVersion, Error> {
        let path = owner_path(owner, &["sites", site, "pages", "versions"])?;
        self.json(Method::POST, path, Some(commit)).await
    }

    /// `GET /v1/owners/{owner}/sites/{site}/pages/versions`.
    pub async fn pages_versions(
        &self,
        owner: &str,
        site: &str,
    ) -> Result<Vec<PagesVersion>, Error> {
        self.get(owner_path(owner, &["sites", site, "pages", "versions"])?)
            .await
    }

    /// `POST /v1/owners/{owner}/sites/{site}/pages/versions/{id}/activate`:
    /// serves an earlier version again.
    pub async fn pages_activate(
        &self,
        owner: &str,
        site: &str,
        version_id: &str,
    ) -> Result<PagesVersion, Error> {
        let path = owner_path(
            owner,
            &["sites", site, "pages", "versions", version_id, "activate"],
        )?;
        self.json(Method::POST, path, None::<&()>).await
    }

    /// `POST /v1/owners/{owner}/sites/{site}/pages/deactivate`: the site's
    /// origin answers again (the versions stay); the answer is the site.
    pub async fn pages_deactivate(&self, owner: &str, site: &str) -> Result<Site, Error> {
        let path = owner_path(owner, &["sites", site, "pages", "deactivate"])?;
        self.json(Method::POST, path, None::<&()>).await
    }

    async fn get<T: DeserializeOwned>(&self, path: String) -> Result<T, Error> {
        self.json(Method::GET, path, None::<&()>).await
    }

    /// A page of events from `path` with `query`, given the request's
    /// timeout plus the time the server may wait (long poll).
    async fn get_events(&self, mut path: String, query: &EventsQuery) -> Result<EventPage, Error> {
        let wait = Duration::from_secs(query.wait.unwrap_or(0).min(MAX_WAIT));
        let query = query.to_query_string();
        if !query.is_empty() {
            path.push('?');
            path.push_str(&query);
        }
        let bytes = self
            .send_body(
                Method::GET,
                path,
                None,
                full_body(Bytes::new()),
                self.inner.timeout + wait,
            )
            .await?;
        serde_json::from_slice(&bytes).map_err(|err| Error::Decode(err.to_string()))
    }

    /// Sends a request and decodes the JSON answer.
    async fn json<T: DeserializeOwned>(
        &self,
        method: Method,
        path: String,
        body: Option<&impl Serialize>,
    ) -> Result<T, Error> {
        let bytes = self.send(method, path, body).await?;
        serde_json::from_slice(&bytes).map_err(|err| Error::Decode(err.to_string()))
    }

    /// Sends a request whose answer has no body.
    async fn empty(&self, method: Method, path: String) -> Result<(), Error> {
        self.send(method, path, None::<&()>).await.map(drop)
    }

    /// Sends a JSON request; the body of a successful answer.
    async fn send(
        &self,
        method: Method,
        path: String,
        body: Option<&impl Serialize>,
    ) -> Result<Bytes, Error> {
        let (content_type, body) = match body {
            Some(body) => (
                Some("application/json"),
                Bytes::from(serde_json::to_vec(body).expect("API types serialize")),
            ),
            None => (None, Bytes::new()),
        };
        self.send_body(
            method,
            path,
            content_type,
            full_body(body),
            self.inner.timeout,
        )
        .await
    }

    /// Sends a request with any body; the body of a successful answer.
    async fn send_body(
        &self,
        method: Method,
        path: String,
        content_type: Option<&str>,
        body: UploadBody,
        timeout: Duration,
    ) -> Result<Bytes, Error> {
        let uri: Uri = format!("{}{path}", self.inner.base)
            .parse()
            .map_err(|err| Error::Config(format!("API path {path}: {err}")))?;
        let mut request = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::ACCEPT, "application/json")
            .header(
                header::USER_AGENT,
                concat!("mycel-api/", env!("CARGO_PKG_VERSION")),
            );
        if let Some(token) = &self.token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        if let Some(principal) = &self.on_behalf_of {
            check_on_behalf_of(principal).map_err(Error::Config)?;
            request = request.header(ON_BEHALF_OF, principal.as_ref());
        }
        if let Some(content_type) = content_type {
            request = request.header(header::CONTENT_TYPE, content_type);
        }
        let request = request
            .body(body)
            .map_err(|err| Error::Config(err.to_string()))?;
        let exchange = async {
            let response = self
                .inner
                .http
                .request(request)
                .await
                .map_err(|err| transport(&err))?;
            let status = response.status();
            let bytes = response
                .into_body()
                .collect()
                .await
                .map_err(|err| transport(&err))?
                .to_bytes();
            Ok::<_, Error>((status, bytes))
        };
        let (status, bytes) = tokio::time::timeout(timeout, exchange)
            .await
            .map_err(|_| Error::Timeout)??;
        if status.is_success() {
            return Ok(bytes);
        }
        Err(match serde_json::from_slice::<ErrorBody>(&bytes) {
            Ok(error) => Error::Api {
                status: status.as_u16(),
                code: Some(error.code),
                message: error.message,
            },
            Err(_) => {
                let text = String::from_utf8_lossy(&bytes).trim().to_owned();
                Error::Api {
                    status: status.as_u16(),
                    code: None,
                    message: if text.is_empty() {
                        status.canonical_reason().unwrap_or("error").to_owned()
                    } else {
                        text
                    },
                }
            }
        })
    }
}

/// A buffer as a request body (with its length known).
fn full_body(data: Bytes) -> UploadBody {
    Full::new(data)
        .map_err(|never| match never {})
        .boxed_unsync()
}

/// [`Error::Timeout`] for a connect timeout, else [`Error::Transport`] with
/// the whole chain of causes (the outer errors say little on their own).
fn transport(err: &(dyn StdError + 'static)) -> Error {
    let mut message = err.to_string();
    let mut source = err.source();
    while let Some(cause) = source {
        if cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io| io.kind() == std::io::ErrorKind::TimedOut)
        {
            return Error::Timeout;
        }
        let text = cause.to_string();
        if !message.contains(&text) {
            message = format!("{message}: {text}");
        }
        source = cause.source();
    }
    Error::Transport(message)
}

/// `scheme://authority/prefix` without a trailing `/`.
fn parse_base(url: &str) -> Result<String, Error> {
    let bad = |why: &str| Error::Config(format!("API URL {url}: {why}"));
    let uri: Uri = url.parse().map_err(|err| bad(&format!("{err}")))?;
    let scheme = match uri.scheme_str() {
        Some(scheme @ ("http" | "https")) => scheme,
        _ => return Err(bad("use http:// or https://")),
    };
    let authority = uri.authority().ok_or_else(|| bad("no host"))?;
    if authority.as_str().contains('@') {
        return Err(bad("no user info in the URL"));
    }
    if uri.query().is_some() {
        return Err(bad("no query in the URL"));
    }
    let prefix = uri.path().trim_end_matches('/');
    Ok(format!("{scheme}://{authority}{prefix}"))
}

/// The system's roots (webpki-roots if the system has none) plus `extra`
/// (PEM), ring only.
fn tls_config(extra: &[Vec<u8>]) -> Result<rustls::ClientConfig, Error> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
    if roots.is_empty() {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    for pem in extra {
        let mut found = false;
        for cert in CertificateDer::pem_slice_iter(pem) {
            let cert = cert.map_err(|err| Error::Config(format!("API CA: {err}")))?;
            roots
                .add(cert)
                .map_err(|err| Error::Config(format!("API CA: {err}")))?;
            found = true;
        }
        if !found {
            return Err(Error::Config("API CA: no certificate in the PEM".into()));
        }
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    Ok(rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| Error::Config(err.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth())
}

/// `/v1/owners/{owner}/…` with every segment encoded.
fn owner_path(owner: &str, rest: &[&str]) -> Result<String, Error> {
    let mut path = format!("/v1/owners/{}", encode_segment(owner)?);
    for segment in rest {
        path.push('/');
        path.push_str(&encode_segment(segment)?);
    }
    Ok(path)
}

/// `path` with the query string of `query`, if it has one.
fn with_query(mut path: String, query: &StatsQuery) -> String {
    let query = query.to_query_string();
    if !query.is_empty() {
        path.push('?');
        path.push_str(&query);
    }
    path
}

/// Percent-encodes a path segment (everything but letters, digits and
/// `-._~`). Empty, `.` and `..` are refused: they cannot be a name or ID.
fn encode_segment(segment: &str) -> Result<String, Error> {
    if segment.is_empty() || segment == "." || segment == ".." {
        return Err(Error::Config(format!(
            "{segment:?} cannot be a path segment"
        )));
    }
    Ok(percent_encode(segment))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn segments_are_encoded() {
        assert_eq!(encode_segment("web-1.prod_a~").unwrap(), "web-1.prod_a~");
        assert_eq!(
            encode_segment("team:acc 1/2").unwrap(),
            "team%3Aacc%201%2F2"
        );
        assert_eq!(encode_segment("ä").unwrap(), "%C3%A4");
        assert_eq!(encode_segment("a..b").unwrap(), "a..b");
        for bad in ["", ".", ".."] {
            assert!(
                matches!(encode_segment(bad), Err(Error::Config(_))),
                "{bad:?}"
            );
        }
        assert_eq!(
            owner_path("acme", &["sites", "?x", "purge"]).unwrap(),
            "/v1/owners/acme/sites/%3Fx/purge"
        );
        assert!(owner_path("acme", &["sites", ".."]).is_err());
    }

    #[test]
    fn base_urls() {
        assert_eq!(
            parse_base("https://api.example.net").unwrap(),
            "https://api.example.net"
        );
        assert_eq!(
            parse_base("http://127.0.0.1:8080/mycel/").unwrap(),
            "http://127.0.0.1:8080/mycel"
        );
        for bad in [
            "api.example.net",
            "ftp://api.example.net",
            "https://user@api.example.net",
            "https://api.example.net/?a=1",
            "",
        ] {
            assert!(matches!(parse_base(bad), Err(Error::Config(_))), "{bad}");
        }
    }

    #[test]
    fn bad_ca_is_a_config_error() {
        let err = Client::builder("https://api.example.net")
            .extra_ca_pem("not a certificate")
            .build()
            .unwrap_err();
        assert!(matches!(err, Error::Config(_)), "{err}");
    }

    #[test]
    fn with_token_shares_the_pool() {
        let client = Client::builder("http://127.0.0.1:1").build().unwrap();
        let other = client.with_token("mycel_x");
        assert!(Arc::ptr_eq(&client.inner, &other.inner));
        assert!(client.token.is_none());
        assert_eq!(other.token(), Some("mycel_x"));
        assert_eq!(client.token(), None);
        assert_eq!(other.base_url(), "http://127.0.0.1:1");
        assert!(!format!("{other:?}").contains("mycel_x"));
    }
}
