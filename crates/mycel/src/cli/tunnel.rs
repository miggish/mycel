//! `mycel tunnel`.

use http::Method;
use mycel::{
    Config,
    api::{CreatedTunnel, EnrollmentInfo, NewTunnel, TunnelConnectors},
    client::{Client, ClientError},
    sites::Origin,
    store::{Site, SiteSpec, Tunnel, TunnelPatch},
};
use mycel_api::types::TunnelMove;
use mycel_tunnel::pki;

use super::{
    args::{Args, TunnelCommand},
    output::{
        NONE, format_time, output, owner_path, print_enrollment_token, print_json, seg, site_path,
    },
};

pub(crate) async fn tunnel_command(
    args: &Args,
    client: &Client,
    config: Option<&Config>,
    command: &TunnelCommand,
) -> Result<(), ClientError> {
    let tunnel_path =
        |tunnel: &str, rest: &str| owner_path(args, &format!("tunnels/{}{rest}", seg(tunnel)));
    match command {
        TunnelCommand::Create { name, hostnames } => {
            if !hostnames.is_empty() {
                let existing = client
                    .call::<Site>(Method::GET, &site_path(args, name, ""), NONE)
                    .await;
                if existing.is_ok() {
                    return Err(ClientError::Transport(format!(
                        "a site named {name} exists; create the site separately"
                    )));
                }
            }
            let created: CreatedTunnel = client
                .call(
                    Method::POST,
                    &owner_path(args, "tunnels"),
                    Some(&NewTunnel { name: name.clone() }),
                )
                .await?;
            let site = if hostnames.is_empty() {
                None
            } else {
                let spec = SiteSpec {
                    name: name.clone(),
                    hostnames: hostnames.clone(),
                    origin: Some(Origin::Tunnel(created.tunnel.name.clone())),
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
                };
                Some(
                    client
                        .call::<Site>(Method::POST, &owner_path(args, "sites"), Some(&spec))
                        .await
                        .map_err(|err| {
                            ClientError::Transport(format!(
                                "tunnel created, but not the site: {err}"
                            ))
                        })?,
                )
            };
            if args.json {
                print_json(&serde_json::json!({ "created": created, "site": site }));
                return Ok(());
            }
            println!("Tunnel {} ({})", created.tunnel.name, created.tunnel.id);
            if let Some(site) = site {
                println!(
                    "Site {} for {} -> {}",
                    site.name,
                    site.hostnames.join(", "),
                    created.tunnel.name
                );
            }
            print_enrollment(&created.enrollment, config);
        }
        TunnelCommand::List => {
            let tunnels: Vec<Tunnel> = client
                .call(Method::GET, &owner_path(args, "tunnels"), NONE)
                .await?;
            if args.json {
                print_json(&tunnels);
                return Ok(());
            }
            if tunnels.is_empty() {
                println!("no tunnels");
            }
            for tunnel in tunnels {
                let used_by = if tunnel.sites.is_empty() {
                    "no site".to_owned()
                } else {
                    format!("sites: {}", tunnel.sites.join(","))
                };
                println!(
                    "{}  {}  {used_by}  [{}]",
                    tunnel.id,
                    tunnel.name,
                    tunnel_status(&tunnel)
                );
            }
        }
        TunnelCommand::Show { tunnel } => {
            let tunnel: Tunnel = client
                .call(Method::GET, &tunnel_path(tunnel, ""), NONE)
                .await?;
            if args.json {
                print_json(&tunnel);
                return Ok(());
            }
            println!("{} ({})", tunnel.name, tunnel.id);
            println!("  owner:   {}", tunnel.owner);
            println!("  status:  {}", tunnel_status(&tunnel));
            println!(
                "  sites:   {}",
                if tunnel.sites.is_empty() {
                    "none".to_owned()
                } else {
                    tunnel.sites.join(", ")
                }
            );
            println!(
                "  pending: {} enrollment token(s)",
                tunnel.pending_enrollments
            );
            if let Some(at) = tunnel.enrolled_at {
                println!("  enrolled: {}", format_time(at));
            }
            // The agents and their certificates' expiry; nothing when the
            // list cannot be had (an older API).
            let connectors = client
                .call::<TunnelConnectors>(
                    Method::GET,
                    &tunnel_path(&tunnel.id.to_string(), "/connectors"),
                    NONE,
                )
                .await;
            if let Ok(connectors) = connectors {
                for line in connector_lines(&connectors, mycel::store::now()) {
                    println!("{line}");
                }
            }
        }
        TunnelCommand::Token { tunnel } => {
            let enrollment: EnrollmentInfo = client
                .call(Method::POST, &tunnel_path(tunnel, "/enrollments"), NONE)
                .await?;
            output(args, &enrollment, || print_enrollment(&enrollment, config));
        }
        TunnelCommand::Move { tunnel, to } => {
            let moved: Tunnel = client
                .call(
                    Method::POST,
                    &tunnel_path(tunnel, "/move"),
                    Some(&TunnelMove { to: to.clone() }),
                )
                .await?;
            output(args, &moved, || {
                println!(
                    "Tunnel {} now belongs to {}, with site(s): {}",
                    moved.name,
                    moved.owner,
                    if moved.sites.is_empty() {
                        "none".to_owned()
                    } else {
                        moved.sites.join(", ")
                    }
                );
            });
        }
        TunnelCommand::Rename { tunnel, new_name } => {
            let patch = TunnelPatch {
                name: Some(new_name.clone()),
                enabled: None,
            };
            let tunnel: Tunnel = client
                .call(Method::PATCH, &tunnel_path(tunnel, ""), Some(&patch))
                .await?;
            output(args, &tunnel, || println!("Tunnel {} renamed", tunnel.name));
        }
        TunnelCommand::Enable { tunnel } | TunnelCommand::Disable { tunnel } => {
            let enabled = matches!(command, TunnelCommand::Enable { .. });
            let patch = TunnelPatch {
                name: None,
                enabled: Some(enabled),
            };
            let tunnel: Tunnel = client
                .call(Method::PATCH, &tunnel_path(tunnel, ""), Some(&patch))
                .await?;
            output(args, &tunnel, || {
                println!(
                    "Tunnel {} {}",
                    tunnel.name,
                    if enabled { "enabled" } else { "disabled" }
                );
            });
        }
        TunnelCommand::Delete { tunnel } => {
            client
                .call_empty(Method::DELETE, &tunnel_path(tunnel, ""), NONE)
                .await?;
            if !args.json {
                println!("Tunnel {tunnel} deleted");
            }
        }
    }
    Ok(())
}

fn tunnel_status(tunnel: &Tunnel) -> String {
    let status = match (tunnel.enabled, tunnel.enrolled_at) {
        (false, _) => "disabled",
        (true, None) => "waiting for enrollment",
        (true, Some(_)) => "enrolled",
    };
    match tunnel.connections {
        Some(n) if tunnel.enabled => format!("{status}, {n} connection(s)"),
        _ => status.to_owned(),
    }
}

/// `mycel tunnel show`'s agents: one line each, with the newest expiry the
/// edges report for the client certificates of its sessions, and a warning
/// under each where that is within [`pki::CLIENT_RENEW_DAYS`].
fn connector_lines(list: &TunnelConnectors, now: i64) -> Vec<String> {
    let mut lines = vec![format!("  agents:  {}", list.connectors.len())];
    for connector in &list.connectors {
        let agent = connector.agent.as_ref();
        let host = agent
            .map(|a| a.hostname.as_str())
            .filter(|h| !h.is_empty())
            .unwrap_or("unknown host");
        let version = agent.map_or("?", |a| a.version.as_str());
        let mut line = format!(
            "    {host}  hypha {version}  {} session(s)",
            connector.sessions.len()
        );
        let not_after = connector.cert_not_after();
        if let Some(at) = not_after {
            line.push_str(&format!("  reported certificate until {}", format_time(at)));
        }
        lines.push(line);
        match not_after {
            Some(at) if at <= now => lines.push("    reported certificate expired".into()),
            Some(at) if at - now < pki::CLIENT_RENEW_DAYS * 86_400 => {
                let days = (at - now) / 86_400;
                lines.push(format!("    reported certificate expires in {days} days"));
            }
            _ => {}
        }
    }
    if !list.edges.missing.is_empty() {
        lines.push(format!(
            "    not reporting: {}",
            list.edges.missing.join(", ")
        ));
    }
    lines
}

/// The token and the `hypha enroll` command for it.
fn print_enrollment(enrollment: &EnrollmentInfo, config: Option<&Config>) {
    let token = &enrollment.enrollment.token;
    print_enrollment_token(&enrollment.enrollment);
    let Some(_) = &enrollment.edge_ca_pem else {
        println!("Tunnels are off until `mycel ca init` on the edge.");
        return;
    };
    if let Some(tunnel_token) = &enrollment.tunnel_token {
        println!("On the origin:");
        println!("  hypha enroll {tunnel_token}");
        return;
    }
    let ca_file = match config {
        Some(config) => format!("{} copied there", config.state().edge_ca_path().display()),
        None => "the edge CA saved as edge-ca.pem (`--json` prints it)".to_owned(),
    };
    let server_name = enrollment
        .server_name
        .as_deref()
        .unwrap_or("<the edge's server name>");
    println!("On the origin, with {ca_file}:");
    println!(
        "  hypha enroll --edge <this edge's address>:443 --server-name {server_name} \\\n    \
         --edge-ca edge-ca.pem --token {token}"
    );
    println!();
    println!("Set [tunnel] public_endpoint (or advertise) for a one-line `hypha enroll <token>`.");
}

#[cfg(test)]
mod tests {
    use mycel_api::types::{AgentInfo, Connector, ConnectorSession, EdgeCoverage};
    use uuid::Uuid;

    use super::*;

    fn session(cert_not_after: Option<i64>) -> ConnectorSession {
        ConnectorSession {
            session_id: Uuid::nil(),
            pop: "pop-a".into(),
            edge_id: None,
            remote_addr: "192.0.2.1:4000".parse().unwrap(),
            connected_at: 1,
            conn_index: 0,
            health: Default::default(),
            cert_not_after,
        }
    }

    fn connector(host: &str, sessions: Vec<ConnectorSession>) -> Connector {
        Connector {
            connector_id: Uuid::nil(),
            agent: Some(AgentInfo {
                version: "0.1.0".into(),
                hostname: host.into(),
                ..Default::default()
            }),
            connected_at: 1,
            sessions,
        }
    }

    #[test]
    fn agents_with_certificates_about_to_expire() {
        let now = 1_800_000_000;
        let day = 86_400;
        let list = TunnelConnectors {
            connectors: vec![
                // The newest reported expiry counts.
                connector(
                    "fresh",
                    vec![session(Some(now + 10 * day)), session(Some(now + 80 * day))],
                ),
                connector("old", vec![session(Some(now + 12 * day + 60))]),
                connector("gone", vec![session(Some(now - 1))]),
                connector("", vec![session(None)]),
            ],
            edges: EdgeCoverage {
                known: 2,
                reporting: 1,
                missing: vec!["pop-b".into()],
            },
        };
        let lines = connector_lines(&list, now);
        assert_eq!(lines[0], "  agents:  4");
        assert!(
            lines[1]
                .starts_with("    fresh  hypha 0.1.0  2 session(s)  reported certificate until ")
        );
        assert!(
            lines[2].starts_with("    old  hypha 0.1.0  1 session(s)  reported certificate until ")
        );
        assert_eq!(lines[3], "    reported certificate expires in 12 days");
        assert_eq!(lines[5], "    reported certificate expired");
        assert_eq!(lines[6], "    unknown host  hypha 0.1.0  1 session(s)");
        assert_eq!(lines[7], "    not reporting: pop-b");
        assert_eq!(lines.len(), 8);
    }
}
