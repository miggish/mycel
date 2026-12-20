//! The typed client of `mycel-api` against the real API: the TCP listener
//! with tokens (no local admin shortcut), over HTTP and HTTPS with a private
//! CA, and behind a path prefix.

use std::{net::SocketAddr, path::PathBuf, time::Duration};

use mycel::{
    api::{Api, ApiServer},
    config::ApiConfig,
    store::{NewToken, Store},
};
use mycel_api::{
    Client, Error,
    types::{
        AccessAction, AccessRule, Action, MoveTunnels, NewTunnel, Origin, OwnerMove, PurgeSpec,
        PurgeWhat, Rate, Rule, Scope, SitePatch, SiteSpec, TunnelPatch,
    },
};
use mycel_tunnel::{
    pki::{self, Ca},
    token::{TunnelToken, fingerprint},
};
use tokio::net::TcpListener;
use uuid::Uuid;

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A store with the API on 127.0.0.1, over HTTPS when `tls` is set.
struct Server {
    store: Store,
    api: Option<ApiServer>,
    addr: SocketAddr,
    /// The API's CA (PEM), with TLS.
    ca_pem: Option<String>,
    _dir: TempDir,
}

impl Server {
    async fn start(tls: bool) -> Self {
        let dir = TempDir(std::env::temp_dir().join(format!("mycel-client-{}", Uuid::new_v4())));
        std::fs::create_dir_all(&dir.0).unwrap();
        let store = Store::open_sqlite(&dir.0.join("mycel.db")).await.unwrap();
        store.init_cas().await.unwrap();
        let mut config = ApiConfig {
            listen: Some("127.0.0.1:0".parse().unwrap()),
            socket: Some(dir.0.join("api.sock")),
            tls_cert: None,
            tls_key: None,
        };
        let mut ca_pem = None;
        if tls {
            let ca = Ca::generate("test API CA").unwrap();
            let (cert, key) = ca.issue_server(&["localhost".into()]).unwrap();
            std::fs::write(dir.0.join("api.pem"), cert).unwrap();
            std::fs::write(dir.0.join("api.key"), key).unwrap();
            config.tls_cert = Some(dir.0.join("api.pem"));
            config.tls_key = Some(dir.0.join("api.key"));
            ca_pem = Some(ca.cert_pem().to_owned());
        }
        let api =
            Api::new(store.clone()).with_public_endpoint(Some("tunnel.example.com:443".into()));
        let api = ApiServer::start(api, &config, &dir.0.join("api.sock"))
            .await
            .unwrap();
        let addr = api.tcp_addr.unwrap();
        Self {
            store,
            api: Some(api),
            addr,
            ca_pem,
            _dir: dir,
        }
    }

    fn url(&self) -> String {
        match self.ca_pem {
            Some(_) => format!("https://localhost:{}", self.addr.port()),
            None => format!("http://{}", self.addr),
        }
    }

    /// A token with `scopes`, bound to `owner` (or any owner).
    async fn token(&self, owner: Option<&str>, scopes: &[Scope]) -> String {
        self.store
            .create_token(NewToken {
                name: "test".into(),
                owner: owner.map(Into::into),
                scopes: scopes.to_vec(),
                expires_at: None,
                created_by: "local".into(),
            })
            .await
            .unwrap()
            .1
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        if let Some(api) = self.api.take() {
            api.shutdown();
        }
    }
}

fn spec(name: &str, hostname: &str, origin: &str) -> SiteSpec {
    SiteSpec {
        name: name.into(),
        hostnames: vec![hostname.into()],
        origin: Some(origin.parse().unwrap()),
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
    }
}

/// The status and code of an API error.
fn api_error<T: std::fmt::Debug>(result: Result<T, Error>) -> (u16, String) {
    let err = result.unwrap_err();
    match &err {
        Error::Api { status, code, .. } => (*status, code.clone().unwrap_or_default()),
        other => panic!("not an API error: {other}"),
    }
}

#[tokio::test]
async fn sites_rules_and_purges() {
    let server = Server::start(false).await;
    let token = server.token(Some("acme"), &[Scope::SitesWrite]).await;
    let client = Client::builder(server.url()).token(token).build().unwrap();

    let mut web = spec("web", "Web.Example.com", "http://10.0.0.1:8080");
    web.cache_rules = vec![
        Rule {
            path: "/_next/static/*".into(),
            action: "1y".parse().unwrap(),
        },
        Rule {
            path: "/api/*".into(),
            action: Action::Bypass,
        },
    ];
    let site = client.create_site("acme", &web).await.unwrap();
    assert_eq!(site.hostnames, ["web.example.com"]);
    assert_eq!(site.cache_rules, web.cache_rules);
    assert_eq!(
        client.list_sites("acme").await.unwrap(),
        std::slice::from_ref(&site)
    );
    assert_eq!(client.get_site("acme", "web").await.unwrap(), site);
    assert_eq!(
        client.get_site("acme", &site.id.to_string()).await.unwrap(),
        site
    );

    let patched = client
        .update_site(
            "acme",
            "web",
            &SitePatch {
                owner_hints: Some(Some(false)),
                cache_rules: Some(vec![Rule {
                    path: "*".into(),
                    action: Action::Ttl(300),
                }]),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(patched.owner_hints, Some(false));
    assert_eq!(patched.cache_rules.len(), 1);
    let patched = client
        .update_site(
            "acme",
            "web",
            &SitePatch {
                owner_hints: Some(None),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(patched.owner_hints, None, "null resets");

    let replaced = client
        .replace_site(
            "acme",
            &site.id.to_string(),
            &spec("www", "web.example.com", "http://10.0.0.2"),
        )
        .await
        .unwrap();
    assert_eq!(replaced.name, "www");
    assert_eq!(
        replaced.origin.as_ref().unwrap().to_string(),
        "http://10.0.0.2"
    );
    assert!(replaced.cache_rules.is_empty());

    let bad_rule = SitePatch {
        cache_rules: Some(vec![Rule {
            path: "no-slash".into(),
            action: Action::Bypass,
        }]),
        ..Default::default()
    };
    assert_eq!(
        api_error(client.update_site("acme", "www", &bad_rule).await),
        (400, "bad_request".into())
    );

    let purge = client
        .purge_site("acme", "www", &PurgeSpec::default())
        .await
        .unwrap();
    assert_eq!(purge.what, PurgeWhat::Site);
    assert_eq!(purge.site_id, site.id);
    let purge = client
        .purge_site(
            "acme",
            "www",
            &PurgeSpec {
                url: Some("https://web.example.com/a?b=1".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(purge.what, PurgeWhat::Url("web.example.com/a?b=1".into()));
    let purge = client
        .purge_site(
            "acme",
            "www",
            &PurgeSpec {
                tag: Some("posts".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(purge.what, PurgeWhat::Tag("posts".into()));

    let certs = client.list_certs("acme").await.unwrap();
    assert_eq!(certs.len(), 1);
    assert_eq!(certs[0].site, "www");
    let cert = client.renew_site_cert("acme", "www").await.unwrap();
    assert_eq!(cert.site_id, site.id);

    client.delete_site("acme", "www").await.unwrap();
    assert_eq!(
        api_error(client.get_site("acme", "www").await),
        (404, "not_found".into())
    );
    assert!(client.list_sites("acme").await.unwrap().is_empty());
}

/// Fallback origins and access rules through the typed client: stored as
/// sent (rules normalized), kept by other patches, replaced as a whole,
/// refused with a 400 when bad; a tunnel a site falls back to cannot go
/// (409) and cannot move without the site.
#[tokio::test]
async fn fallback_origins_and_access_rules() {
    let server = Server::start(false).await;
    let token = server
        .token(Some("acme"), &[Scope::SitesWrite, Scope::TunnelsWrite])
        .await;
    let client = Client::builder(server.url()).token(token).build().unwrap();
    client
        .create_tunnel(
            "acme",
            &NewTunnel {
                name: "spare".into(),
            },
        )
        .await
        .unwrap();

    let mut web = spec("web", "web.example.com", "http://10.0.0.1:8080");
    web.fallback_origins = vec![
        "tunnel:spare".parse().unwrap(),
        "https://backup.example.net".parse().unwrap(),
    ];
    let mut login = AccessRule::new("/login", AccessAction::RateLimit);
    login.methods = vec!["post".into()];
    login.rate = Some("10/min".parse::<Rate>().unwrap());
    let mut geo = AccessRule::new("*", AccessAction::Block);
    geo.countries = vec!["xx".into()];
    web.rules = vec![login, geo];
    let site = client.create_site("acme", &web).await.unwrap();
    assert_eq!(site.fallback_origins, web.fallback_origins);
    assert_eq!(site.rules[0].methods, ["POST"]);
    assert_eq!(site.rules[1].countries, ["XX"]);
    assert_eq!(client.get_site("acme", "web").await.unwrap(), site);

    let patched = client
        .update_site(
            "acme",
            "web",
            &SitePatch {
                cache: Some(false),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        (patched.fallback_origins.len(), patched.rules.len()),
        (2, 2)
    );

    for bad in [
        SitePatch {
            fallback_origins: Some(vec!["http://10.0.0.1:8080".parse().unwrap()]),
            ..Default::default()
        },
        SitePatch {
            fallback_origins: Some(vec!["tunnel:nope".parse().unwrap()]),
            ..Default::default()
        },
        SitePatch {
            rules: Some(vec![AccessRule::new("/x", AccessAction::RateLimit)]),
            ..Default::default()
        },
    ] {
        assert_eq!(
            api_error(client.update_site("acme", "web", &bad).await),
            (400, "bad_request".into()),
            "{bad:?}"
        );
    }
    // The tunnel cannot go while the site falls back to it, nor the site
    // move without it.
    assert_eq!(
        api_error(client.delete_tunnel("acme", "spare").await),
        (409, "conflict".into())
    );
    let admin = server.token(None, &[Scope::Admin]).await;
    assert_eq!(
        api_error(
            client
                .with_token(&admin)
                .move_owned(
                    "acme",
                    &OwnerMove {
                        to: "acct".into(),
                        zones: Vec::new(),
                        sites: vec!["web".into()],
                        tunnels: MoveTunnels::Move,
                        dry_run: true,
                    }
                )
                .await
        ),
        (409, "conflict".into())
    );

    let patched = client
        .update_site(
            "acme",
            "web",
            &SitePatch {
                fallback_origins: Some(vec!["http://10.0.0.2:8080".parse().unwrap()]),
                rules: Some(Vec::new()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        patched.fallback_origins[0].to_string(),
        "http://10.0.0.2:8080"
    );
    assert!(patched.rules.is_empty());
    client.delete_tunnel("acme", "spare").await.unwrap();
}

#[tokio::test]
async fn tunnels_and_enrollments() {
    let server = Server::start(false).await;
    let token = server
        .token(Some("acme"), &[Scope::SitesWrite, Scope::TunnelsWrite])
        .await;
    let client = Client::builder(server.url()).token(token).build().unwrap();

    let created = client
        .create_tunnel("acme", &NewTunnel { name: "app".into() })
        .await
        .unwrap();
    assert_eq!(created.tunnel.name, "app");
    assert!(created.tunnel.enabled);
    assert!(created.enrollment.enrollment.token.starts_with("mycel_"));
    assert!(created.enrollment.edge_ca_pem.is_some());
    // The one-line form carries the same secret, the endpoint and the CA.
    let tunnel_token: TunnelToken = created
        .enrollment
        .tunnel_token
        .as_deref()
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(tunnel_token.endpoint, "tunnel.example.com:443");
    assert_eq!(tunnel_token.secret, created.enrollment.enrollment.token);
    let edge_ca = pki::certs_from_pem(created.enrollment.edge_ca_pem.as_deref().unwrap()).unwrap();
    assert_eq!(tunnel_token.ca, fingerprint(&edge_ca[0]));

    let site = client
        .create_site("acme", &spec("web", "web.example.com", "tunnel:app"))
        .await
        .unwrap();
    assert_eq!(site.origin, Some(Origin::Tunnel("app".into())));
    assert_eq!(site.tunnel_id, Some(created.tunnel.id));

    let tunnel = client.get_tunnel("acme", "app").await.unwrap();
    assert_eq!(tunnel.sites, ["web"]);
    assert_eq!(tunnel.pending_enrollments, 1);
    let info = client.create_enrollment("acme", "app").await.unwrap();
    assert_ne!(info.enrollment.token, created.enrollment.enrollment.token);
    let tunnel_token: TunnelToken = info.tunnel_token.as_deref().unwrap().parse().unwrap();
    assert_eq!(tunnel_token.secret, info.enrollment.token);
    let tunnel = client
        .update_tunnel(
            "acme",
            &tunnel.id.to_string(),
            &TunnelPatch {
                enabled: Some(false),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(!tunnel.enabled);
    assert_eq!(tunnel.pending_enrollments, 2);
    assert_eq!(client.list_tunnels("acme").await.unwrap().len(), 1);

    assert_eq!(
        api_error(client.delete_tunnel("acme", "app").await),
        (409, "conflict".into()),
        "a site uses it"
    );
    client.delete_site("acme", "web").await.unwrap();
    client.delete_tunnel("acme", "app").await.unwrap();
    assert!(client.list_tunnels("acme").await.unwrap().is_empty());
}

#[tokio::test]
async fn moves_to_another_owner() {
    let server = Server::start(false).await;
    let admin = server.token(None, &[Scope::Admin]).await;
    let client = Client::builder(server.url()).token(admin).build().unwrap();
    let tunnel = client
        .create_tunnel("acme", &NewTunnel { name: "app".into() })
        .await
        .unwrap()
        .tunnel;
    let site = client
        .create_site("acme", &spec("web", "web.example.com", "tunnel:app"))
        .await
        .unwrap();
    let request = |dry_run| OwnerMove {
        to: "acct".into(),
        zones: Vec::new(),
        sites: vec!["web".into()],
        tunnels: MoveTunnels::Move,
        dry_run,
    };

    let dry = client.move_owned("acme", &request(true)).await.unwrap();
    assert_eq!(client.list_sites("acme").await.unwrap().len(), 1);
    let moved = client.move_owned("acme", &request(false)).await.unwrap();
    assert_eq!(moved, dry);
    assert_eq!(
        (moved.sites, moved.tunnels),
        (vec![site.id.to_string()], vec![tunnel.id.to_string()])
    );
    assert_eq!(client.get_site("acct", "web").await.unwrap().id, site.id);
    assert_eq!(
        api_error(client.move_owned("acme", &request(false)).await),
        (404, "not_found".into())
    );
    let bound = server.token(Some("acct"), &[Scope::Admin]).await;
    assert_eq!(
        api_error(
            client
                .with_token(&bound)
                .move_owned(
                    "acct",
                    &OwnerMove {
                        to: "acme".into(),
                        ..request(false)
                    }
                )
                .await
        ),
        (403, "forbidden".into())
    );
}

#[tokio::test]
async fn errors() {
    let server = Server::start(false).await;
    let acme = server.token(Some("acme"), &[Scope::SitesRead]).await;
    let anonymous = Client::builder(server.url()).build().unwrap();

    let err = anonymous.list_sites("acme").await.unwrap_err();
    assert_eq!(err.status(), Some(401));
    assert_eq!(err.code(), Some("unauthorized"));
    assert!(err.to_string().contains("(401)"), "{err}");

    // Another token on the same pool.
    let client = anonymous.with_token(&acme);
    assert!(client.list_sites("acme").await.unwrap().is_empty());
    assert_eq!(
        api_error(client.list_sites("other").await),
        (403, "forbidden".into()),
        "another owner"
    );
    assert_eq!(
        api_error(
            client
                .create_site("acme", &spec("web", "web.example.com", "http://10.0.0.1"))
                .await
        ),
        (403, "forbidden".into()),
        "lacks sites:write"
    );
    assert_eq!(
        api_error(client.get_site("acme", "nope").await),
        (404, "not_found".into())
    );
    assert!(
        matches!(client.get_site("acme", "..").await, Err(Error::Config(_))),
        "no dot segments"
    );
    assert!(matches!(
        client.get_site("acme", "").await,
        Err(Error::Config(_))
    ));
    assert_eq!(client.token(), Some(acme.as_str()));
    assert_eq!(client.base_url(), server.url());
    assert_eq!(
        api_error(
            anonymous
                .with_token("mycel_0123456789abcdef_00")
                .list_sites("acme")
                .await
        ),
        (401, "unauthorized".into())
    );
}

#[tokio::test]
async fn https_with_a_private_ca() {
    let server = Server::start(true).await;
    let token = server.token(Some("acme"), &[Scope::SitesRead]).await;

    let untrusted = Client::builder(server.url()).token(&token).build().unwrap();
    assert!(
        matches!(untrusted.list_sites("acme").await, Err(Error::Transport(_))),
        "the private CA is not trusted without extra_ca_pem"
    );

    let client = Client::builder(server.url())
        .token(&token)
        .extra_ca_pem(server.ca_pem.as_deref().unwrap())
        .build()
        .unwrap();
    assert!(client.list_sites("acme").await.unwrap().is_empty());
}

#[tokio::test]
async fn base_url_with_a_path_prefix() {
    let server = Server::start(false).await;
    let token = server.token(Some("acme"), &[Scope::SitesWrite]).await;
    let router = axum::Router::new().nest("/mycel", Api::new(server.store.clone()).router());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await });

    let client = Client::builder(format!("http://{addr}/mycel/"))
        .token(token)
        .build()
        .unwrap();
    let site = client
        .create_site("acme", &spec("web", "web.example.com", "http://10.0.0.1"))
        .await
        .unwrap();
    assert_eq!(client.get_site("acme", "web").await.unwrap(), site);
}

#[tokio::test]
async fn timeouts_and_transport_errors() {
    // Accepts connections and never answers.
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = silent.local_addr().unwrap();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((tcp, _)) = silent.accept().await {
            held.push(tcp);
        }
    });
    let client = Client::builder(format!("http://{addr}"))
        .timeout(Duration::from_millis(300))
        .build()
        .unwrap();
    assert!(matches!(
        client.list_sites("acme").await,
        Err(Error::Timeout)
    ));

    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = closed.local_addr().unwrap();
    drop(closed);
    let client = Client::builder(format!("http://{addr}")).build().unwrap();
    let err = client.list_sites("acme").await.unwrap_err();
    assert!(matches!(err, Error::Transport(_)), "{err}");
    assert_eq!(err.status(), None);
}
