//! What runs on this machine: loading the configuration, opening the store, choosing the API
//! client, and the commands that need no API.

use std::path::Path;

use mycel::{
    Config,
    client::Client,
    config::{ConfigError, Role},
    store::{Snapshot, Store},
};

use super::{
    args::{Args, DEFAULT_CONFIG},
    output::{format_time, print_json},
};
use crate::daemon::api_for;

/// The configuration, with `--state-dir` applied. Without a configuration
/// file, `--state-dir` alone will do for the CLI.
pub(crate) fn load_config(args: &Args) -> Result<Config, String> {
    let path = args.config.clone().unwrap_or_else(|| DEFAULT_CONFIG.into());
    match Config::load(&path) {
        Ok(mut config) => {
            if let Some(dir) = &args.state_dir {
                config.state_dir = dir.clone();
            }
            Ok(config)
        }
        Err(ConfigError::Read { .. }) if args.config.is_none() && args.state_dir.is_some() => {
            Ok(Config::for_state_dir(args.state_dir.clone().unwrap()))
        }
        Err(err @ ConfigError::Read { .. }) => Err(format!("{err} (or pass --state-dir)")),
        Err(err) => Err(err.to_string()),
    }
}

/// Opens the store as the daemon would (migrations).
async fn open_store(config: &Config) -> Result<Store, String> {
    config.open_store().await.map_err(|err| err.to_string())
}

/// How the CLI reaches the API (see [`Client`]), and the local
/// configuration when there is one.
pub(crate) async fn client(args: &Args) -> Result<(Client, Option<Config>), String> {
    if let Some(url) = &args.api {
        let token = args
            .token
            .clone()
            .ok_or("--api needs --token (or MYCEL_TOKEN)")?;
        let ca = match &args.api_ca {
            Some(path) => Some(
                std::fs::read_to_string(path)
                    .map_err(|err| format!("{}: {err}", path.display()))?,
            ),
            None => None,
        };
        let client = Client::remote(url, token, ca.as_deref()).map_err(|err| err.to_string())?;
        return Ok((client, None));
    }
    // No --api: the Mycel on this machine, found through its config.
    let config = load_config(args).map_err(|err| {
        format!("{err}; for a remote Mycel pass --api URL --token … (or MYCEL_API, MYCEL_TOKEN)")
    })?;
    if !config.role.has_store() {
        return Err(
            "this node is a remote edge (role = \"edge\") without a store: use --api URL --token \
             … to reach the API"
                .into(),
        );
    }
    let socket = config.socket_path();
    if daemon_running(&socket).await {
        return Ok((Client::Socket(socket), Some(config)));
    }
    let store = open_store(&config).await?;
    let router = api_for(&config, store).router();
    Ok((Client::InProcess(router), Some(config)))
}

/// `mycel edge enroll`, on the edge node.
pub(crate) async fn edge_enroll(
    args: &Args,
    token: &str,
    server_names: &[String],
) -> Result<(), String> {
    let config = load_config(args)?;
    let Some(sync) = config.sync.as_ref().filter(|_| config.role == Role::Edge) else {
        return Err(
            "set role = \"edge\" and a [sync] section with the API's URL in mycel.toml first"
                .into(),
        );
    };
    let state = config.state();
    let enrolled = mycel::remote::enroll(sync, &state, token, server_names)
        .await
        .map_err(|err| err.to_string())?;
    if args.json {
        print_json(&enrolled.edge);
        return Ok(());
    }
    println!(
        "Enrolled as edge {} ({}) at {}",
        enrolled.edge.name, enrolled.edge.id, sync.api
    );
    println!("Certificates written to {}", state.dir().display());
    println!(
        "Agents pin {} (`hypha enroll --edge-ca`) and use --server-name {}.",
        state.edge_ca_path().display(),
        server_names[0]
    );
    println!("Start (or restart) mycel to sync and serve.");
    Ok(())
}

/// Creates the CAs in the store (once) and, with server names, this edge's
/// server certificate.
pub(crate) async fn ca_init(args: &Args, server_names: &[String]) -> Result<(), String> {
    let config = load_config(args)?;
    if !config.role.has_store() {
        return Err("a remote edge gets its certificates with `mycel edge enroll`".into());
    }
    let state = config.state();
    let store = open_store(&config).await?;
    if !server_names.is_empty() && state.has_server_identity() {
        return Err(format!(
            "{} has a server certificate already; remove edge.pem to start over",
            state.dir().display()
        ));
    }
    let (cas, created) = match store.cas().await.map_err(|err| err.to_string())? {
        Some(cas) => (cas, false),
        None => (store.init_cas().await.map_err(|err| err.to_string())?, true),
    };
    if created {
        println!("CAs created in the store");
    } else if server_names.is_empty() {
        println!("CAs exist in the store already");
    } else {
        println!("CAs exist in the store; issuing only this edge's server certificate");
    }
    if server_names.is_empty() {
        if config.role.runs_edge() {
            println!("This node serves tunnels only with a server certificate: add --server-name.");
        }
        println!("Restart mycel so edges can authenticate (mTLS on [api] listen).");
        return Ok(());
    }
    state
        .write_server(&cas.edge, server_names)
        .map_err(|err| err.to_string())?;
    println!("Server certificate written to {}", state.dir().display());
    println!(
        "Agents need {} (pin it with `hypha enroll --edge-ca`); a tunnel token carries its \
         fingerprint.",
        state.edge_ca_path().display()
    );
    if daemon_running(&config.socket_path()).await {
        println!("Restart mycel to turn tunnels on.");
    }
    Ok(())
}

/// Loads everything the daemon loads and checks that this host has the
/// listen addresses, without starting any listener.
pub(crate) async fn check(args: &Args) -> Result<(), String> {
    let config = load_config(args)?;
    println!(
        "{}: OK, PoP {}, role {}",
        args.config
            .as_deref()
            .unwrap_or(Path::new(DEFAULT_CONFIG))
            .display(),
        config.pop,
        config.role.as_str()
    );
    for line in config.listener_summary() {
        println!("{line}");
    }
    for warning in config.warnings() {
        println!("warning: {warning}");
    }
    check_binds(&config)?;
    if config.role == Role::Edge {
        if let Some(warning) = config.geoip_warning(saved_countries(&config)) {
            println!("warning: {warning}");
        }
        return check_remote_edge(&config).await;
    }
    let store = open_store(&config).await?;
    let snapshot = store.snapshot().await.map_err(|err| err.to_string())?;
    if let Some(warning) = config.geoip_warning(Some(snapshot_countries(&snapshot))) {
        println!("warning: {warning}");
    }
    println!(
        "store: {:?}, change version {}",
        store.backend(),
        snapshot.version
    );
    println!(
        "{} site(s), {} tunnel(s)",
        snapshot.site_count(),
        snapshot.tunnel_count()
    );
    let state = config.state();
    let cas = store.cas().await.map_err(|err| err.to_string())?.is_some();
    match (config.role, cas, state.has_server_identity()) {
        (Role::Api, true, _) => println!("CAs: yes (edges can enroll)"),
        (Role::Api, false, _) => println!("CAs: none (run `mycel ca init`)"),
        (_, true, true) => println!("tunnels: on"),
        _ => println!("tunnels: off (run `mycel ca init --server-name <name>`)"),
    }
    if config.role != Role::Api {
        print_server_cert(&state);
    }
    if let Some(acme) = &config.acme {
        mycel::acme::check_files(acme)?;
        match &acme.dns01 {
            Some(dns01) => println!(
                "certificates: on, wildcards over DNS-01 in {} (key {})",
                dns01.zone(),
                dns01.tsig_key
            ),
            None => println!("certificates: on (no wildcards: no [acme.dns01])"),
        }
        println!(
            "zone certificates: {}",
            match acme.zone_certs {
                true => "on (one for Z and *.Z per zone with sites)",
                false => "off (one certificate per site)",
            }
        );
    }
    let edges = store.list_edges().await.map_err(|err| err.to_string())?;
    if !edges.is_empty() {
        println!("{} remote edge(s)", edges.len());
    }
    let socket = config.socket_path();
    if daemon_running(&socket).await {
        println!("daemon: running ({})", socket.display());
    } else {
        println!("daemon: not running");
    }
    Ok(())
}

/// Whether a daemon answers on the API socket.
pub(crate) async fn daemon_running(socket: &Path) -> bool {
    tokio::net::UnixStream::connect(socket).await.is_ok()
}

/// `mycel check` on a remote edge: its files, and whether the API takes it.
async fn check_remote_edge(config: &Config) -> Result<(), String> {
    let state = config.state();
    let sync = config.sync.as_ref().expect("checked by Config::check");
    if !state.has_node_identity() {
        println!("not enrolled: run `mycel edge enroll <TOKEN> --server-name …`");
        return Ok(());
    }
    let (chain, _) = state.node_identity().map_err(|err| err.to_string())?;
    if let Some(at) = chain.first().and_then(mycel_tunnel::pki::not_after) {
        println!("client certificate: until {}", format_time(at));
    }
    match state.load_edge_config() {
        Ok(Some(saved)) => println!(
            "saved config: version {}, {} site(s), {} tunnel(s)",
            saved.version,
            saved.sites.len(),
            saved.tunnels.len()
        ),
        Ok(None) => println!("saved config: none yet (the daemon fetches it on start)"),
        Err(err) => println!("saved config: unreadable ({err}), the daemon fetches a new one"),
    }
    let tunnels = state.has_server_identity();
    println!(
        "tunnels: {}",
        if tunnels {
            "on"
        } else {
            "off (no server certificate)"
        }
    );
    print_server_cert(&state);
    let api = mycel::remote::RemoteApi::new(sync, state).map_err(|err| err.to_string())?;
    match api.me().await {
        Ok(edge) => println!(
            "API {}: OK, this is edge {} ({})",
            sync.api, edge.name, edge.id
        ),
        Err(err) => println!("API {}: {err}", sync.api),
    }
    Ok(())
}

/// The expiry of the server certificate in the state directory, if there is
/// one; the edge renews it on its own.
fn print_server_cert(state: &mycel::state::State) {
    if !state.has_server_identity() {
        return;
    }
    match state.server_chain() {
        Ok(chain) => {
            if let Some(at) = chain.first().and_then(mycel_tunnel::pki::not_after) {
                println!("server certificate: until {}", format_time(at));
            }
        }
        Err(err) => println!("server certificate: unreadable ({err})"),
    }
}

/// Whether the config a remote edge saved has a country rule; `None` when
/// it has none saved (not synced yet).
fn saved_countries(config: &Config) -> Option<bool> {
    let saved = config.state().load_edge_config().ok().flatten()?;
    Some(saved.sites.iter().any(|site| has_countries(&site.rules)))
}

/// Whether any site of the snapshot has a country rule.
fn snapshot_countries(snapshot: &Snapshot) -> bool {
    snapshot.sites().any(|site| has_countries(&site.rules))
}

/// Whether any rule has a country condition.
fn has_countries(rules: &[mycel_api::types::AccessRule]) -> bool {
    rules.iter().any(|rule| !rule.countries.is_empty())
}

/// What `mycel check` reports about the addresses this node binds: wildcards
/// (a warning: fine for a laptop, not for a PoP with several services) and
/// addresses that are not on this host (an error, the start would fail).
fn check_binds(config: &Config) -> Result<(), String> {
    let state = config.state();
    let binds = config.binds(state.has_server_identity());
    let mut errors = Vec::new();
    for bind in &binds {
        let proto = if bind.udp { "UDP" } else { "TCP" };
        if bind.is_wildcard() {
            println!(
                "warning: {} {} ({proto}) takes every address of this host: list the addresses to \
                 serve explicitly on a host with other services",
                bind.what, bind.addr
            );
        } else if let Err(err) = bind.probe() {
            errors.push(err);
        }
    }
    match errors.is_empty() {
        true => Ok(()),
        false => Err(errors.join("\n")),
    }
}

#[cfg(test)]
mod tests {
    use mycel::{store::DEFAULT_OWNER, sync::SyncUpdate};
    use mycel_api::types::{AccessAction, AccessRule};
    use uuid::Uuid;

    use super::*;

    struct TempDir(std::path::PathBuf);

    impl TempDir {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!("mycel-check-{}", Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn config(dir: &TempDir, extra: &str) -> Config {
        toml::from_str(&format!(
            "pop = \"test\"\nstate_dir = \"{}\"\n{extra}",
            dir.0.display()
        ))
        .unwrap()
    }

    fn country_rule() -> AccessRule {
        let mut rule = AccessRule::new("/*", AccessAction::Block);
        rule.countries = vec!["DE".into()];
        rule
    }

    #[test]
    fn countries_are_found_in_rules() {
        assert!(!has_countries(&[]));
        assert!(!has_countries(&[AccessRule::new(
            "/*",
            AccessAction::Block
        )]));
        assert!(has_countries(&[
            AccessRule::new("/*", AccessAction::Allow),
            country_rule()
        ]));
    }

    #[test]
    fn binds_must_be_on_this_host() {
        let dir = TempDir::new();
        // Loopback is bindable (port 0 is probed), a wildcard only warns.
        let ok = config(
            &dir,
            "http_listen = \"127.0.0.1:8080\"\nhttps_listen = \"0.0.0.0:8443\"",
        );
        assert_eq!(check_binds(&ok), Ok(()));
        // An address of the documentation range is on no host.
        let bad = config(
            &dir,
            "http_listen = \"192.0.2.1:8080\"\nhttps_listen = \"127.0.0.1:8443\"",
        );
        let err = check_binds(&bad).unwrap_err();
        assert!(err.contains("192.0.2.1 is not on this host"), "{err}");
        assert!(err.contains("http_listen"), "{err}");
        assert!(!err.contains("https_listen"), "{err}");
    }

    fn saved_update(rules: Vec<AccessRule>) -> SyncUpdate {
        let site = serde_json::json!({
            "id": Uuid::new_v4(),
            "owner": DEFAULT_OWNER,
            "name": "web",
            "hostnames": ["web.test"],
            "owner_hints": null,
            "cache": false,
            "rules": rules,
        });
        serde_json::from_value(serde_json::json!({
            "store_id": "s",
            "version": 1,
            "full": true,
            "sites": [site],
        }))
        .unwrap()
    }

    #[test]
    fn saved_edge_config_reports_country_rules() {
        let dir = TempDir::new();
        let mut config = config(&dir, "");
        config.role = Role::Edge;
        // Not synced yet: unknown, so the warning is the general one.
        assert_eq!(saved_countries(&config), None);
        let warning = config.geoip_warning(saved_countries(&config)).unwrap();
        assert!(warning.contains("no GeoIP database"), "{warning}");
        let state = config.state();
        state.save_edge_config(&saved_update(Vec::new())).unwrap();
        assert_eq!(saved_countries(&config), Some(false));
        assert_eq!(config.geoip_warning(saved_countries(&config)), None);
        state
            .save_edge_config(&saved_update(vec![country_rule()]))
            .unwrap();
        assert_eq!(saved_countries(&config), Some(true));
        let warning = config.geoip_warning(saved_countries(&config)).unwrap();
        assert!(
            warning.contains("country rules never match without a GeoIP database"),
            "{warning}"
        );
        let file = config.access.geoip(&config.state_dir);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(file, b"x").unwrap();
        assert_eq!(config.geoip_warning(saved_countries(&config)), None);
    }

    #[tokio::test]
    async fn store_snapshot_reports_country_rules() {
        let dir = TempDir::new();
        let config = config(&dir, "");
        let store = config.open_store().await.unwrap();
        let add = |name: &str, rules: Vec<AccessRule>| {
            let spec = serde_json::json!({
                "name": name,
                "hostnames": [format!("{name}.test")],
                "origin": "http://127.0.0.1:1",
                "rules": rules,
            });
            store.create_site(DEFAULT_OWNER, serde_json::from_value(spec).unwrap())
        };
        add("plain", vec![AccessRule::new("/*", AccessAction::Block)])
            .await
            .unwrap();
        let snapshot = store.snapshot().await.unwrap();
        assert!(!snapshot_countries(&snapshot));
        assert_eq!(
            config.geoip_warning(Some(snapshot_countries(&snapshot))),
            None
        );

        add("geo", vec![country_rule()]).await.unwrap();
        let snapshot = store.snapshot().await.unwrap();
        assert!(snapshot_countries(&snapshot));
        let warning = config
            .geoip_warning(Some(snapshot_countries(&snapshot)))
            .unwrap();
        assert!(warning.contains("country rules never match"), "{warning}");
    }
}
