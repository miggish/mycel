//! The wire format: every fixture in `fixtures/` (as the server writes it)
//! decodes and encodes back byte for byte, so field names, order and
//! omissions stay as they are.

use mycel_api::types::{
    AccessAction, Action, ApiToken, CertStatus, CreatedToken, CreatedTunnel, Dns01Delegation,
    EdgeStats, EdgeTop, Enrollment, EnrollmentInfo, ErrorBody, ErrorCode, Health, Me, NewTunnel,
    Origin, OriginTls, OriginVerify, Purge, PurgeSpec, PurgeWhat, Scope, Site, SitePatch, SiteSpec,
    TokenRequest, TopDim, TopOrder, Tunnel, TunnelConnectors, TunnelPatch, TunnelStats, UsageDays,
    Zone, ZonePatch, ZoneSpec,
};
use serde::{Serialize, de::DeserializeOwned};

/// Decodes `fixtures/<name>.json` and checks that it encodes back to the
/// same text.
fn round_trip<T: Serialize + DeserializeOwned>(name: &str) -> T {
    let path = format!("{}/tests/fixtures/{name}.json", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path).unwrap();
    let value: T = serde_json::from_str(&text).unwrap_or_else(|err| panic!("{name}: {err}"));
    let mut again = serde_json::to_string_pretty(&value).unwrap();
    again.push('\n');
    assert_eq!(again, text, "{name}");
    value
}

#[test]
fn sites() {
    let site: Site = round_trip("site_http");
    assert_eq!(site.origin.unwrap().to_string(), "http://10.0.0.1:8080");
    assert_eq!(site.tunnel_id, None);
    assert_eq!(site.cache_rules[0].action, Action::Ttl(31_536_000));
    assert_eq!(site.cache_rules[1].action, Action::Bypass);
    assert!(!site.https_redirect);
    assert_eq!(site.canonical_hostname, None, "absent when none");
    assert_eq!(site.managed, None, "absent when not managed");

    let site: Site = round_trip("site_canonical");
    assert_eq!(site.canonical_hostname.as_deref(), Some("example.com"));

    let site: Site = round_trip("site_tunnel");
    assert_eq!(site.origin, Some(Origin::Tunnel("app".into())));
    assert!(site.tunnel_id.is_some());
    assert_eq!(site.owner_hints, Some(false));
    assert!(site.https_redirect);
    assert!(site.http3, "on when absent");
    assert_eq!(site.hsts, None, "absent when off");
    assert!(site.origin_tls.is_default(), "absent for the default");

    let site: Site = round_trip("site_hsts");
    assert!(!site.http3);
    assert_eq!(site.hsts.unwrap().max_age, 31_536_000);

    let site: Site = round_trip("site_https");
    assert_eq!(
        site.origin.unwrap().to_string(),
        "https://origin.example.net:8443"
    );
    assert_eq!(site.origin_tls.verify, OriginVerify::None);
    assert_eq!(
        site.origin_tls.server_name.as_deref(),
        Some("origin.example.net")
    );
    assert!(site.dns01.is_empty(), "absent without DNS-01");

    let site: Site = round_trip("site_dns01");
    assert_eq!(
        site.dns01,
        [Dns01Delegation {
            name: "_acme-challenge.web.example.com".into(),
            target: "a273ea6b8901dd0aeaaa4a63d20c7871.acme.example.net".into(),
        }]
    );
    assert!(site.header_rules.is_empty(), "absent without rules");

    let site: Site = round_trip("site_headers");
    assert_eq!(site.header_rules[0].set["x-robots-tag"], "noindex");
    assert_eq!(site.header_rules[1].remove, ["x-robots-tag"]);
    assert!(
        site.fallback_origins.is_empty() && site.rules.is_empty(),
        "absent without fallbacks and rules"
    );

    let site: Site = round_trip("site_access");
    assert_eq!(site.fallback_origins[0], Origin::Tunnel("spare".into()));
    assert_eq!(
        site.fallback_origins[1].to_string(),
        "https://backup.example.net"
    );
    assert_eq!(site.rules[0].action, AccessAction::RateLimit);
    assert_eq!(site.rules[0].rate.as_ref().unwrap().to_string(), "10/min");
    assert_eq!(site.rules[1].action, AccessAction::Block);
    assert_eq!(site.rules[1].user_agent.as_deref(), Some("BadBot"));
    let patch: SitePatch = round_trip("site_patch_access");
    assert_eq!(patch.fallback_origins, Some(Vec::new()), "[] clears them");
    assert_eq!(patch.rules.as_ref().map(Vec::len), Some(2));
    assert_eq!(patch.rules.unwrap()[0].action, AccessAction::Allow);

    let spec: SiteSpec = round_trip("site_spec");
    assert_eq!(spec.owner_hints, Some(true));
    assert!(!spec.https_redirect, "left out when off");
    let patch: SitePatch = round_trip("site_patch");
    assert_eq!(patch.owner_hints, Some(None));
    assert_eq!(patch.name, None);
    assert_eq!(patch.https_redirect, Some(true));
    let patch: SitePatch = round_trip("site_patch_tls");
    assert_eq!(patch.origin_tls.unwrap().verify, OriginVerify::Public);
    let patch: SitePatch = serde_json::from_str(r#"{"origin_tls": {}}"#).unwrap();
    assert_eq!(patch.origin_tls, Some(OriginTls::default()), "{{}} resets");
    let patch: SitePatch = round_trip("site_patch_empty");
    assert_eq!(patch, SitePatch::default());
    let patch: SitePatch = round_trip("site_patch_no_origin");
    assert_eq!(patch.origin, Some(None), "null removes the origin");

    // A site without an origin serves its Pages version only.
    let site: Site = round_trip("site_pages_only");
    assert_eq!(site.origin, None);
    assert_eq!(site.tunnel_id, None);
    assert!(site.pages_version.is_some());

    // A site set from a project file (mycel.jsonc).
    let site: Site = round_trip("site_managed");
    let managed = site.managed.unwrap();
    assert_eq!(managed.at, 1_763_300_100);
    assert_eq!(managed.by, "token:0123456789abcdef");
}

#[test]
fn site_input_defaults() {
    let spec: SiteSpec = serde_json::from_str(
        r#"{"name": "web", "hostnames": ["web.example.com"], "origin": "http://[2001:db8::1]:8080"}"#,
    )
    .unwrap();
    assert!(spec.cache, "cache is on unless switched off");
    assert!(spec.cache_rules.is_empty());
    assert_eq!(spec.owner_hints, None);
    assert!(
        !spec.https_redirect,
        "HTTP is served unless a spec says otherwise"
    );
    assert_eq!(
        spec.origin.unwrap().to_string(),
        "http://[2001:db8::1]:8080"
    );
    assert!(
        serde_json::from_str::<SiteSpec>(
            r#"{"name": "web", "hostnames": [], "origin": "https://a.example/path"}"#
        )
        .is_err(),
        "origins with a path are refused while decoding"
    );
    assert!(
        serde_json::from_str::<SiteSpec>(
            r#"{"name": "web", "hostnames": [], "origin": "tunnel:a", "extra": 1}"#
        )
        .is_err(),
        "unknown fields are refused"
    );
}

#[test]
fn tunnels() {
    let tunnel: Tunnel = round_trip("tunnel");
    assert_eq!(tunnel.connections, Some(2));
    let tunnel: Tunnel = round_trip("tunnel_no_connections");
    assert_eq!(tunnel.connections, None);
    let _: TunnelPatch = round_trip("tunnel_patch");
    let _: Enrollment = round_trip("enrollment");
    let info: EnrollmentInfo = round_trip("enrollment_info");
    assert_eq!(info.enrollment.token, "mycel_enroll_0123456789abcdef");
    assert_eq!(info.tunnel_token, None, "absent without an endpoint");
    let info: EnrollmentInfo = round_trip("enrollment_info_token");
    assert!(info.tunnel_token.unwrap().starts_with("hypha1_"));
    let _: NewTunnel = round_trip("new_tunnel");
    let created: CreatedTunnel = round_trip("created_tunnel");
    assert_eq!(created.tunnel.name, "app");
}

#[test]
fn tokens() {
    let token: ApiToken = round_trip("api_token");
    assert_eq!(
        token.scopes,
        [Scope::SitesWrite, Scope::TunnelsRead, Scope::TokensManage]
    );
    assert!(token.has(Scope::SitesRead));
    assert!(!token.has(Scope::TunnelsWrite));
    let me: Me = round_trip("me_token");
    assert_eq!(me.kind, "token");
    let me: Me = round_trip("me_local");
    assert_eq!(me.token, None);
    let request: TokenRequest = round_trip("token_request");
    assert_eq!(request.expires_in, Some(3600));
    let _: CreatedToken = round_trip("created_token");
}

#[test]
fn certs_and_purges() {
    let status: CertStatus = round_trip("cert_status");
    assert!(status.dns01.is_empty());
    let status: CertStatus = round_trip("cert_status_dns01");
    assert_eq!(status.dns01[0].name, "_acme-challenge.web.example.com");
    assert!(
        status.zone_served.is_empty(),
        "absent without a zone certificate"
    );
    let status: CertStatus = round_trip("cert_status_zone");
    let served: Vec<(&str, &str)> = status
        .zone_served
        .iter()
        .map(|z| (z.hostname.as_str(), z.zone.as_str()))
        .collect();
    assert_eq!(
        served,
        [
            ("web.example.com", "example.com"),
            ("shop.example.org", "example.org")
        ],
        "per hostname; a.b.example.com is two labels under example.com and gets no zone \
         certificate"
    );
    assert_eq!(status.zone_served[0].not_after, 1_772_000_000);
    assert!(
        !status.zone_served[0].fallback && !status.zone_served[0].retired,
        "absent: false"
    );
    let status: CertStatus = round_trip("cert_status_zone_fallback");
    let served: Vec<(&str, &str, bool, bool)> = status
        .zone_served
        .iter()
        .map(|z| (z.hostname.as_str(), z.zone.as_str(), z.fallback, z.retired))
        .collect();
    assert_eq!(
        served,
        [
            ("web.example.com", "example.com", false, false),
            ("shop.example.org", "example.org", true, false),
            ("example.net", "example.net", true, true)
        ],
        "taken over, standing in, retired"
    );
    let _: PurgeSpec = round_trip("purge_spec");
    let purge: Purge = round_trip("purge_site");
    assert_eq!(purge.what, PurgeWhat::Site);
    let purge: Purge = round_trip("purge_url");
    assert_eq!(purge.what, PurgeWhat::Url("web.example.com/a?b=1".into()));
    let purge: Purge = round_trip("purge_tag");
    assert_eq!(purge.what, PurgeWhat::Tag("posts".into()));

    let purge: Purge = serde_json::from_str(
        r#"{"version": 1, "site_id": "6f1c2a3b-4d5e-4f60-8172-839405a6b7c8",
            "kind": "prefix", "value": "web.example.com/blog/", "created_at": 2}"#,
    )
    .unwrap();
    assert_eq!(
        purge.what,
        PurgeWhat::Prefix("web.example.com/blog/".into())
    );
}

#[test]
fn tunnel_connectors() {
    let list: TunnelConnectors = round_trip("tunnel_connectors");
    let first = &list.connectors[0];
    assert_eq!(first.agent.as_ref().unwrap().hostname, "web-1");
    assert_eq!(first.sessions[0].edge_id, None, "the API's own edge");
    assert_eq!(first.sessions[1].pop, "pop-b");
    assert_eq!(list.connectors[1].agent.as_ref().unwrap().os, "macos");
    assert_eq!(list.edges.missing, ["pop-a"]);
}

#[test]
fn health_and_errors() {
    let health: Health = round_trip("health");
    assert!(health.ok);
    let error: ErrorBody = round_trip("error");
    assert_eq!(error.code.parse(), Ok(ErrorCode::NotFound));
}

/// `edge_stats`, `edge_top` and `tunnel_stats` are copies of the samples that the
/// server's stats tests and hypha's e2e test write to `target/stats-samples/`.
/// Nothing copies them automatically: when the stats format changes, copy the
/// new samples over by hand.
#[test]
fn stats() {
    let edge: EdgeStats = round_trip("edge_stats");
    let t = &edge.totals;
    assert_eq!(
        t.requests,
        t.s2xx + t.s3xx + t.s4xx + t.s5xx + t.other + t.edge_errors
    );
    assert_eq!(edge.series[0].t % edge.step, 0);
    assert_eq!(edge.hostnames[1].hostname, "*.apps.test");
    assert_eq!(t.origin_time.as_ref().unwrap().count, 6);
    let tunnel: TunnelStats = round_trip("tunnel_stats");
    assert_eq!(tunnel.totals.sessions, 2);
    assert_eq!(tunnel.pops[0].pop, "test");
    let top: EdgeTop = round_trip("edge_top");
    assert_eq!((top.dim, top.by), (TopDim::Path, TopOrder::Requests));
    assert_eq!(top.entries[0].key, "/cached");
    assert_eq!(top.entries[0].counts.requests, 3);
}

/// `usage_days` is a copy of the sample that the server's stats tests write to
/// `target/stats-samples/`; when the format changes, copy it over by hand.
#[test]
fn usage() {
    let usage: UsageDays = round_trip("usage_days");
    let day = &usage.days[0];
    assert_eq!(
        (day.day.as_str(), day.owner.as_str()),
        ("2026-11-22", "default")
    );
    assert!(!day.is_final);
    assert_eq!(
        day.bytes_out,
        day.sites.iter().map(|s| s.bytes_out).sum::<u64>()
    );
    assert_eq!(day.sites[0].site, "tun", "busiest first");
    let text = serde_json::to_string(day).unwrap();
    assert!(text.contains(r#""final":false"#), "{text}");
}

#[test]
fn zones() {
    let zone: Zone = round_trip("zone");
    assert!(zone.enabled && zone.cert.live);
    assert_eq!(
        zone.dns01.unwrap().name,
        "_acme-challenge.example.com",
        "the CNAME the zone's certificate needs"
    );
    let zone: Zone = round_trip("zone_off");
    assert!(!zone.enabled && zone.dns01.is_none() && zone.cert.covered.is_empty());
    let spec: ZoneSpec = round_trip("zone_spec");
    assert_eq!(spec.enabled, None, "absent: the switch stays as it is");
    let patch: ZonePatch = round_trip("zone_patch");
    assert_eq!(patch.enabled, Some(false));
    assert!(serde_json::from_str::<ZoneSpec>(r#"{"owner":"a","x":1}"#).is_err());
}
