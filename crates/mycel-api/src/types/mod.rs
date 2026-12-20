//! Request and response bodies of the Mycel API, shared by the server and
//! its clients. Serde only; times are Unix seconds.

pub mod addresses;
pub mod api;
pub mod cache;
pub mod certs;
pub mod events;
pub mod headers;
pub mod info;
pub mod owners;
pub mod pages;
pub mod purges;
pub mod redirects;
pub mod routes;
pub mod rules;
pub mod sites;
pub mod stats;
pub mod tokens;
pub mod tunnels;
pub mod usage;
pub mod zones;

pub use api::{ErrorBody, ErrorCode, Health, Me};
pub use cache::{Action, Rule};
pub use certs::{CertStatus, Dns01Delegation, ZoneServed};
pub use events::{
    CertExpiring, CertFailed, CertIssued, Event, EventPage, EventsQuery, OwnerLimitsChanged,
    OwnerStateChanged, TunnelAgent, UsageDayFinal,
};
pub use headers::HeaderRule;
pub use info::{API_VERSION, Info, InfoAcme, InfoEdges};
pub use owners::{
    DetachedSite, EffectiveLimits, MoveTunnels, Owner, OwnerLimits, OwnerLimitsView, OwnerMove,
    OwnerMoved, OwnerPause, OwnerPauseSpec, OwnerState, OwnerStateKind, OwnerStateSpec, OwnerUsed,
};
pub use pages::{
    HtmlHandling, NotFoundHandling, PagesCommit, PagesFile, PagesManifest, PagesManifestFile,
    PagesMissing, PagesMissingRequest, PagesVersion,
};
pub use purges::{Purge, PurgeSpec, PurgeWhat};
pub use redirects::{Redirect, Rewrite, RuleTest};
pub use routes::{Route, RouteSpec, RouteTarget, Routes, RoutesSpec};
pub use rules::{AccessAction, AccessRule, Cidr, Rate, RateKey, check_access_rules};
pub use sites::{
    Hsts, MAX_FALLBACK_ORIGINS, Managed, Origin, OriginTls, OriginVerify, Site, SitePatch,
    SiteProject, SiteSpec, check_fallback_origins, check_name, normalize_hostname,
};
pub use stats::{
    EdgeCounts, EdgePoint, EdgeStats, EdgeTop, HostnameTotals, Latency, PopStats, SiteTotals,
    StatsQuery, TOP_DEFAULT_LIMIT, TOP_MAX_LIMIT, TOP_SLOW_MIN, TopDim, TopEntry, TopOrder,
    TopQuery, TunnelCounts, TunnelPoint, TunnelPop, TunnelStats,
};
pub use tokens::{ApiToken, CreatedToken, Scope, TOKEN_PREFIX, TokenRequest};
pub use tunnels::{
    AgentInfo, Connector, ConnectorSession, CreatedTunnel, EdgeCoverage, Enrollment,
    EnrollmentInfo, NewTunnel, Tunnel, TunnelConnectors, TunnelMove, TunnelPatch,
};
pub use usage::{UsageDay, UsageDays, UsageSite};
pub use zones::{Zone, ZoneCertStatus, ZonePatch, ZoneSpec};
