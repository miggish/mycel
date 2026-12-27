//! The Mycel API (v1, JSON): sites, tunnels, zones and API tokens per owner.
//!
//! Who calls: over the local socket (or in-process, from the CLI) the caller
//! is admin; over TCP a Bearer token is required. Every route is registered
//! with the access it needs ([`Access`]) and checked before its handler
//! runs. A token bound to an owner acts only for that owner; an unbound one
//! (`owner:any`, e.g. a client acting for its users) acts for the owner in
//! the path; a few routes need an unbound one even with an owner in the
//! path ([`Access::AnyOwner`]). Errors are `{"code": "…", "message": "…"}`.
//!
//! Remote edges use `/v1/edge/*` with the client certificate they got from
//! `mycel edge enroll` (mTLS on the TCP listener), never a token.

mod auth;
mod edges;
mod error;
mod events;
mod info;
mod limits;
mod owners;
mod pages;
mod serve;
mod sessions;
mod sites;
mod stats;
mod tokens;
mod tunnels;
mod zones;

use std::sync::{Arc, Mutex};

use axum::{
    Extension, Json, Router,
    extract::{DefaultBodyLimit, FromRequest, FromRequestParts, Path, Request},
    http::{Method, StatusCode},
    middleware,
    routing::{MethodFilter, on},
};
pub use mycel_api::types::{
    Connector, ConnectorSession, CreatedToken, CreatedTunnel, EdgeCoverage, EdgeStats, EdgeTop,
    EnrollmentInfo, ErrorBody, ErrorCode, Health, InfoEdges, Me, NewTunnel, StatsQuery,
    TokenRequest, TopQuery, TunnelConnectors, TunnelMove, TunnelStats, UsageDays,
};
use serde::de::DeserializeOwned;

use self::{auth::authorize, error::ApiResult, sessions::Reports};
pub use self::{
    auth::{Access, Caller, EdgeCaller, Principal},
    edges::{CreatedEdge, MeshPatch, NewEdge},
    error::ApiError,
    serve::{ApiServer, ServeError},
};
pub use crate::store::PagesLimits;
use crate::{
    config::OwnersConfig,
    registry::Registry,
    state::State as StateDir,
    store::{Branding, CertStatus, Key, Scope, Site, Store, Zone, ZoneCertsSwitch},
};

/// Largest session report (every session of an edge in detail; other
/// bodies take axum's default of 2 MiB).
const MAX_SESSION_REPORT: usize = 16 << 20;
/// Largest Pages hash list or version commit (20 000 files fit easily).
const MAX_PAGES_LIST: usize = 16 << 20;

/// A registered route, for the route table test and the docs.
#[derive(Debug, Clone)]
pub struct RouteInfo {
    pub method: Method,
    pub path: &'static str,
    pub access: Access,
}

/// What handlers share.
#[derive(Clone)]
pub struct Api {
    store: Store,
    /// Agent sessions, where the edge runs in this process.
    registry: Option<Arc<Registry>>,
    /// This node's state directory, for the `hypha enroll` details.
    state: Option<StateDir>,
    /// Agent sessions remote edges reported.
    reports: Arc<Mutex<Reports>>,
    /// `[tunnel] public_endpoint`, for tunnel tokens.
    public_endpoint: Option<String>,
    /// `[acme.dns01] zone`, for the CNAMEs wildcard names need.
    dns01_zone: Option<String>,
    /// Whose `[acme] zone_certs` decides the names zone certificates take
    /// over.
    zone_certs: ZoneCertsSwitch,
    /// Pages limits (`[pages]` in mycel.toml).
    pages: PagesLimits,
    /// Default limits per owner (`[owners]` in mycel.toml).
    owner_defaults: OwnersConfig,
    /// Where visitors' DNS points (`[public]` in mycel.toml).
    public: InfoEdges,
    /// `operator` and `help_url` from mycel.toml.
    branding: Branding,
}

impl Api {
    pub fn new(store: Store) -> Self {
        Self {
            store,
            registry: None,
            state: None,
            reports: Arc::default(),
            public_endpoint: None,
            dns01_zone: None,
            zone_certs: ZoneCertsSwitch::Issuer,
            pages: PagesLimits::default(),
            owner_defaults: OwnersConfig::default(),
            public: InfoEdges::default(),
            branding: Branding::default(),
        }
    }

    /// Default limits per owner (`[owners]` in mycel.toml) [default:
    /// unlimited sites and tunnels]. The default Pages storage is
    /// [`PagesLimits::max_stored_per_owner`].
    pub fn with_owner_defaults(mut self, defaults: OwnersConfig) -> Self {
        self.owner_defaults = defaults;
        self
    }

    /// Where visitors' DNS points to reach the edges (`[public]` in
    /// mycel.toml, the target zone normalized), for `GET /v1/info`.
    pub fn with_public(mut self, edges: InfoEdges) -> Self {
        self.public = edges;
        self
    }

    /// The operator's name and help link (`operator` and `help_url` in
    /// mycel.toml), for `GET /v1/info` [default: Mycel, none].
    pub fn with_branding(mut self, branding: Branding) -> Self {
        self.branding = branding;
        self
    }

    /// The DNS-01 challenge zone (`[acme.dns01] zone`): sites and their
    /// certificate status then show the CNAMEs their wildcard names need.
    pub fn with_dns01_zone(mut self, zone: Option<String>) -> Self {
        self.dns01_zone = zone;
        self
    }

    /// Which `[acme] zone_certs` setting the certificate status uses: this
    /// node's when it runs the issuer (it has `[acme]`), otherwise the one
    /// the issuer noted in the store (the default; off while none is noted).
    /// When on, the status lists the names a zone certificate takes over
    /// (`zone_served`). Names the edges serve with a zone's or a deleted
    /// zone's certificate until the site has its own are listed either way
    /// (`fallback`).
    pub fn with_zone_certs(mut self, switch: ZoneCertsSwitch) -> Self {
        self.zone_certs = switch;
        self
    }

    /// `site` with the CNAMEs its wildcard names need.
    fn site(&self, mut site: Site) -> Site {
        if let Some(zone) = &self.dns01_zone {
            site.dns01 = crate::acme::dns01::delegations(&site.hostnames, zone);
        }
        site
    }

    fn cert_status(&self, mut status: CertStatus) -> CertStatus {
        if let Some(zone) = &self.dns01_zone {
            status.dns01 = crate::acme::dns01::delegations(&status.hostnames, zone);
        }
        status
    }

    /// `zone` with the CNAME its certificate needs (`_acme-challenge.<zone>`,
    /// the record of `*.<zone>`), while it is on.
    fn zone(&self, mut zone: Zone) -> Zone {
        zone.dns01 = match &self.dns01_zone {
            Some(challenge_zone) if zone.enabled => {
                let wildcard = [format!("*.{}", zone.name)];
                crate::acme::dns01::delegations(&wildcard, challenge_zone).pop()
            }
            _ => None,
        };
        zone
    }

    /// Where agents dial first, in tunnel tokens (`[tunnel]
    /// public_endpoint`). Without it, tokens name the first edge listener
    /// the store knows.
    pub fn with_public_endpoint(mut self, endpoint: Option<String>) -> Self {
        self.public_endpoint = endpoint;
        self
    }

    /// Agent sessions of the edge in this process (tunnel `connections`).
    pub fn with_registry(mut self, registry: Arc<Registry>) -> Self {
        self.registry = Some(registry);
        self
    }

    /// Pages limits (`[pages]` in mycel.toml); also the TTL the store
    /// applies at a site delete.
    pub fn with_pages_limits(mut self, limits: PagesLimits) -> Self {
        self.store.set_pages_uncommitted_ttl(limits.uncommitted_ttl);
        self.pages = limits;
        self
    }

    /// This node's state directory (server name for `hypha enroll`).
    pub fn with_state(mut self, state: StateDir) -> Self {
        self.state = Some(state);
        self
    }

    /// The API's routes. Callers add a [`Caller`] extension to each request
    /// (the listeners do); requests without one count as remote.
    pub fn router(self) -> Router {
        routes(self).0
    }

    pub fn routes(self) -> Vec<RouteInfo> {
        routes(self).1
    }
}

/// The route table: `METHOD "path", access => handler[, limit bytes];` per
/// line, each through [`Routes::add`].
macro_rules! route_table {
    (@limit) => {
        None
    };
    (@limit $limit:expr) => {
        Some($limit)
    };
    (
        $routes:expr;
        $($method:ident $path:literal, $access:expr => $handler:path $(, limit $limit:expr)?;)*
    ) => {
        $routes$(.add(
            Method::$method, $path, $access, route_table!(@limit $($limit)?), $handler
        ))*
    };
}

/// Builds every route through [`Routes::add`], so none lacks an access
/// check.
fn routes(api: Api) -> (Router, Vec<RouteInfo>) {
    use Access::{AnyOwner, Authenticated, Edge, Public};
    use Scope::{Admin, SitesRead, SitesWrite, TokensManage, TunnelsRead, TunnelsWrite};
    let need = Access::Scope;
    let routes = route_table! { Routes::new(api);
        GET "/v1/health", Public => health;
        GET "/v1/me", Authenticated => me;
        GET "/v1/info", Authenticated => info::info;
        GET "/v1/owners/{owner}/sites", need(SitesRead) => sites::list_sites;
        POST "/v1/owners/{owner}/sites", need(SitesWrite) => sites::create_site;
        GET "/v1/owners/{owner}/sites/{site}", need(SitesRead) => sites::get_site;
        PUT "/v1/owners/{owner}/sites/{site}", need(SitesWrite) => sites::replace_site;
        PATCH "/v1/owners/{owner}/sites/{site}", need(SitesWrite) => sites::patch_site;
        GET "/v1/owners/{owner}/sites/{site}/routes", need(SitesRead) => sites::get_routes;
        PUT "/v1/owners/{owner}/sites/{site}/routes", need(SitesWrite) => sites::put_routes;
        // A whole site from a project file (`mycel.jsonc`), created when
        // missing; a managed site refuses the plain PUT and PATCH (409).
        PUT "/v1/owners/{owner}/sites/{site}/project", need(SitesWrite) => sites::put_project;
        DELETE "/v1/owners/{owner}/sites/{site}/managed", need(SitesWrite) => sites::clear_managed;
        DELETE "/v1/owners/{owner}/sites/{site}", need(SitesWrite) => sites::delete_site;
        GET "/v1/owners/{owner}/certs", need(SitesRead) => sites::list_certs;
        POST "/v1/owners/{owner}/sites/{site}/cert/renew", need(SitesWrite) => sites::renew_cert;
        POST "/v1/owners/{owner}/sites/{site}/purge", need(SitesWrite) => sites::purge_site;
        POST "/v1/owners/{owner}/sites/{site}/pages/missing", need(SitesWrite) => pages::pages_missing, limit MAX_PAGES_LIST;
        // The body is streamed and limited by `[pages] max_file_size`.
        PUT "/v1/owners/{owner}/sites/{site}/pages/blobs/{hash}", need(SitesWrite) => pages::pages_put_blob;
        GET "/v1/owners/{owner}/sites/{site}/pages/versions", need(SitesRead) => pages::pages_versions;
        POST "/v1/owners/{owner}/sites/{site}/pages/versions", need(SitesWrite) => pages::pages_commit, limit MAX_PAGES_LIST;
        POST "/v1/owners/{owner}/sites/{site}/pages/versions/{version}/activate", need(SitesWrite) => pages::pages_activate;
        POST "/v1/owners/{owner}/sites/{site}/pages/deactivate", need(SitesWrite) => pages::pages_deactivate;
        GET "/v1/owners/{owner}/stats", need(SitesRead) => stats::edge_stats;
        GET "/v1/owners/{owner}/stats/top", need(SitesRead) => stats::edge_top;
        GET "/v1/owners/{owner}/zones", need(SitesRead) => zones::list_owner_zones;
        GET "/v1/owners/{owner}/zones/{zone}", need(SitesRead) => zones::get_owner_zone;
        PATCH "/v1/owners/{owner}/zones/{zone}", need(SitesWrite) => zones::patch_zone;
        // An owner's sites serve the "paused" page. Only a token for any
        // owner, never the owner's own.
        PUT "/v1/owners/{owner}/pause", AnyOwner(SitesWrite) => owners::set_owner_pause;
        GET "/v1/paused-owners", need(SitesRead) => owners::paused_owners;
        // An owner's state and limits: set only by a token for any owner,
        // read by the owner's own too.
        GET "/v1/owners/{owner}", need(SitesRead) => owners::get_owner;
        PUT "/v1/owners/{owner}/state", AnyOwner(SitesWrite) => owners::set_owner_state;
        GET "/v1/owner-states", need(SitesRead) => owners::owner_states;
        GET "/v1/owners/{owner}/limits", need(SitesRead) => limits::get_limits;
        PUT "/v1/owners/{owner}/limits", AnyOwner(SitesWrite) => limits::put_limits;
        // Every owner's events (a token for any owner), or one owner's.
        GET "/v1/events", need(SitesRead) => events::events;
        GET "/v1/owners/{owner}/events", need(SitesRead) => events::owner_events;
        // Forgets one of an owner's DNS zones; needs a token for any owner, like
        // `PUT /v1/zones/{zone}`.
        DELETE "/v1/owners/{owner}/zones/{zone}", AnyOwner(SitesWrite) => zones::delete_owner_zone;
        POST "/v1/owners/{owner}/zones/{zone}/cert/renew", need(SitesWrite) => zones::renew_zone_cert;
        // Across owners: a token for any owner.
        GET "/v1/usage", need(SitesRead) => stats::usage;
        // Across owners (a DNS service reports zones): a token for any
        // owner.
        GET "/v1/zones", need(SitesRead) => zones::list_zones;
        PUT "/v1/zones/{zone}", need(SitesWrite) => zones::put_zone;
        DELETE "/v1/zones/{zone}", need(SitesWrite) => zones::delete_zone;
        GET "/v1/owners/{owner}/tunnels", need(TunnelsRead) => tunnels::list_tunnels;
        POST "/v1/owners/{owner}/tunnels", need(TunnelsWrite) => tunnels::create_tunnel;
        GET "/v1/owners/{owner}/tunnels/{tunnel}", need(TunnelsRead) => tunnels::get_tunnel;
        PATCH "/v1/owners/{owner}/tunnels/{tunnel}", need(TunnelsWrite) => tunnels::patch_tunnel;
        DELETE "/v1/owners/{owner}/tunnels/{tunnel}", need(TunnelsWrite) => tunnels::delete_tunnel;
        GET "/v1/owners/{owner}/tunnels/{tunnel}/stats", need(TunnelsRead) => tunnels::tunnel_stats;
        GET "/v1/owners/{owner}/tunnels/{tunnel}/connectors", need(TunnelsRead) => tunnels::tunnel_connectors;
        POST "/v1/owners/{owner}/tunnels/{tunnel}/move", need(Admin) => tunnels::move_tunnel;
        // Moves zones, sites and their tunnels to another owner; needs the
        // socket or an admin token for any owner (checked in the handler, as
        // for the tunnel move).
        POST "/v1/owners/{owner}/move", need(Admin) => owners::move_owned;
        POST "/v1/owners/{owner}/tunnels/{tunnel}/enrollments", need(TunnelsWrite) => tunnels::create_enrollment;
        GET "/v1/owners/{owner}/tokens", need(TokensManage) => tokens::list_owner_tokens;
        POST "/v1/owners/{owner}/tokens", need(TokensManage) => tokens::create_owner_token;
        DELETE "/v1/owners/{owner}/tokens/{id}", need(TokensManage) => tokens::revoke_owner_token;
        GET "/v1/tokens", need(Admin) => tokens::list_all_tokens;
        POST "/v1/tokens", need(Admin) => tokens::create_any_token;
        DELETE "/v1/tokens/{id}", need(Admin) => tokens::revoke_any_token;
        GET "/v1/edges", need(Admin) => edges::list_edges;
        POST "/v1/edges", need(Admin) => edges::create_edge;
        GET "/v1/edges/{edge}", need(Admin) => edges::get_edge;
        DELETE "/v1/edges/{edge}", need(Admin) => edges::delete_edge;
        POST "/v1/edges/{edge}/enrollments", need(Admin) => edges::create_edge_enrollment;
        GET "/v1/mesh", need(Admin) => edges::list_mesh;
        PATCH "/v1/mesh/{node}", need(Admin) => edges::patch_mesh;
        GET "/v1/relay/stats", need(Admin) => stats::relay_stats;
        // The token in the body is the credential.
        POST "/v1/edge/enroll", Public => edges::edge_enroll;
        GET "/v1/edge/sync", Edge => edges::edge_sync;
        GET "/v1/edge/me", Edge => edges::edge_me;
        POST "/v1/edge/renew", Edge => edges::edge_renew;
        POST "/v1/edge/server-renew", Edge => edges::edge_server_renew;
        POST "/v1/edge/agent-enrollments", Edge => edges::edge_agent_enrollment;
        POST "/v1/edge/agent-renewals", Edge => edges::edge_agent_renewal;
        PUT "/v1/edge/sessions", Edge => sessions::edge_sessions, limit MAX_SESSION_REPORT;
        PUT "/v1/edge/listener", Edge => edges::edge_listener;
        PUT "/v1/edge/mesh", Edge => edges::edge_mesh;
        PUT "/v1/edge/stats", Edge => edges::edge_stats_report;
        GET "/v1/edge/pages/{version}", Edge => pages::edge_pages_manifest;
        GET "/v1/edge/pages/blobs/{hash}", Edge => pages::edge_pages_blob;
    };
    (routes.router.fallback(not_found), routes.table)
}

struct Routes {
    api: Api,
    router: Router,
    table: Vec<RouteInfo>,
}

impl Routes {
    fn new(api: Api) -> Self {
        Self {
            api,
            router: Router::new(),
            table: Vec::new(),
        }
    }

    /// A route behind [`authorize`], for bodies up to `limit` bytes if
    /// given.
    fn add<H, T>(
        mut self,
        method: Method,
        path: &'static str,
        access: Access,
        limit: Option<usize>,
        handler: H,
    ) -> Self
    where
        H: axum::handler::Handler<T, Api>,
        T: 'static,
    {
        let api = self.api.clone();
        let filter = MethodFilter::try_from(method.clone()).expect("a standard method");
        let mut route = on(filter, handler);
        if let Some(limit) = limit {
            route = route.layer(DefaultBodyLimit::max(limit));
        }
        let route = route
            .route_layer(middleware::from_fn(move |request, next| {
                authorize(api.clone(), access, request, next)
            }))
            .with_state(self.api.clone());
        self.router = self.router.route(path, route);
        self.table.push(RouteInfo {
            method,
            path,
            access,
        });
        self
    }
}

async fn not_found() -> ApiError {
    ApiError::not_found("no such route")
}

/// The owner and a site or tunnel (ID or name) from the path; rejected as
/// [`Path`] rejects.
struct OwnerKey(String, Key);

impl<S: Send + Sync> FromRequestParts<S> for OwnerKey {
    type Rejection = axum::extract::rejection::PathRejection;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        state: &S,
    ) -> Result<Self, Self::Rejection> {
        let Path((owner, key)) = Path::<(String, String)>::from_request_parts(parts, state).await?;
        Ok(Self(owner, Key::parse(&key)))
    }
}

/// A JSON body; malformed ones get an [`ApiError`].
struct Body<T>(T);

impl<S: Send + Sync, T: DeserializeOwned> FromRequest<S> for Body<T> {
    type Rejection = ApiError;

    async fn from_request(request: Request, state: &S) -> Result<Self, ApiError> {
        match Json::<T>::from_request(request, state).await {
            Ok(Json(value)) => Ok(Self(value)),
            Err(rejection) if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE => {
                Err(ApiError::too_large(rejection.body_text()))
            }
            Err(rejection) => Err(ApiError::bad_request(rejection.body_text())),
        }
    }
}

// Handlers (the others are in the submodules). `{owner}` was checked by
// `authorize` already.

async fn health() -> Json<Health> {
    Json(Health {
        ok: true,
        version: env!("CARGO_PKG_VERSION").into(),
    })
}

async fn me(Extension(principal): Extension<Principal>) -> Json<Me> {
    Json(match principal {
        Principal::Local => Me {
            kind: "local".into(),
            token: None,
        },
        Principal::Token(token) => Me {
            kind: "token".into(),
            token: Some(token),
        },
    })
}

/// Path parameters of a route, filled with sample values (tests).
#[cfg(test)]
fn sample_path(path: &str) -> String {
    let samples: std::collections::HashMap<&str, &str> = [
        ("owner", "acme"),
        ("site", "web"),
        ("tunnel", "app"),
        ("edge", "pop-c"),
        ("node", "pop-c"),
        ("id", "0123456789abcdef"),
        ("zone", "example.com"),
        (
            "hash",
            "0000000000000000000000000000000000000000000000000000000000000000",
        ),
        ("version", "00000000-0000-0000-0000-000000000000"),
    ]
    .into();
    path.split('/')
        .map(|segment| {
            segment
                .strip_prefix('{')
                .and_then(|s| s.strip_suffix('}'))
                .map_or(segment, |name| samples[name])
        })
        .collect::<Vec<_>>()
        .join("/")
}

#[cfg(test)]
mod tests;
