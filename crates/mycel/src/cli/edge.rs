//! `mycel edge`, except `enroll` (see [`super::local`]).

use http::Method;
use mycel::{
    api::{CreatedEdge, MeshPatch, NewEdge, StatsQuery},
    client::{Client, ClientError},
    store::{EdgeNode, Enrollment, MeshNode, RelayPeerInfo, RelayStats},
};

use super::{
    args::{Args, EdgeCommand},
    output::{NONE, bytes_text, format_time, output, print_enrollment_token, print_json, seg},
};

pub(crate) async fn edge_command(
    args: &Args,
    client: &Client,
    command: &EdgeCommand,
) -> Result<(), ClientError> {
    let edge_path = |edge: &str, rest: &str| format!("/v1/edges/{}{rest}", seg(edge));
    match command {
        EdgeCommand::Create { name, mesh_address } => {
            let new = NewEdge {
                name: name.clone(),
                mesh_address: mesh_address.clone(),
            };
            let created: CreatedEdge = client.call(Method::POST, "/v1/edges", Some(&new)).await?;
            if args.json {
                print_json(&created);
                return Ok(());
            }
            println!("Edge {} ({})", created.edge.name, created.edge.id);
            if let Some(mesh) = &created.edge.mesh {
                println!("Mesh address {}", mesh.address);
            }
            print_edge_token(&created.enrollment, args.api.as_deref());
        }
        EdgeCommand::List => {
            let edges: Vec<EdgeNode> = client.call(Method::GET, "/v1/edges", NONE).await?;
            if args.json {
                print_json(&edges);
                return Ok(());
            }
            if edges.is_empty() {
                println!("no edges");
            }
            for edge in edges {
                println!(
                    "{}  {}  {}  {}  {}",
                    edge.name,
                    edge.server_names.join(","),
                    edge_status(&edge),
                    edge.id,
                    edge.mesh.as_ref().map_or("-", |m| m.address.as_str()),
                );
            }
        }
        EdgeCommand::Set { edge, mesh_address } => {
            let patch = MeshPatch {
                address: mesh_address.clone(),
            };
            if patch.address.is_none() {
                return Err(ClientError::Usage(
                    "nothing to change: pass --mesh-address".into(),
                ));
            }
            let node: MeshNode = client
                .call(
                    Method::PATCH,
                    &format!("/v1/mesh/{}", seg(edge)),
                    Some(&patch),
                )
                .await?;
            output(args, &node, || {
                println!("{} has mesh address {}", node.node, node.address)
            });
        }
        EdgeCommand::Mesh => {
            let nodes: Vec<MeshNode> = client.call(Method::GET, "/v1/mesh", NONE).await?;
            if args.json {
                print_json(&nodes);
                return Ok(());
            }
            if nodes.is_empty() {
                println!("no mesh nodes");
            }
            for node in nodes {
                println!(
                    "{}  {}  {}  {}",
                    node.node,
                    node.address,
                    key_text(node.public_key.as_deref()),
                    endpoints_text(node.endpoint_v6.as_deref(), node.endpoint_v4.as_deref())
                );
            }
        }
        EdgeCommand::Relay { hours } => {
            let to = mycel::store::now();
            let query = StatsQuery {
                from: Some(to - i64::from(*hours) * 3600),
                to: Some(to),
                ..StatsQuery::default()
            };
            let path = format!("/v1/relay/stats?{}", query.to_query_string());
            let stats: RelayStats = client.call(Method::GET, &path, NONE).await?;
            if args.json {
                print_json(&stats);
                return Ok(());
            }
            if stats.pairs.is_empty() {
                println!("no relay counts or peers (no edge with [relay] reported yet)");
            }
            for pair in &stats.pairs {
                let c = &pair.totals;
                println!(
                    "{} -> {}  sent {}  refused {}  failed {}  served {}  bytes to {} from {}  {}",
                    pair.pop,
                    pair.peer,
                    c.sent,
                    c.refused,
                    c.failed,
                    c.served,
                    bytes_text(c.bytes_to),
                    bytes_text(c.bytes_from),
                    peer_text(pair.state.as_ref()),
                );
            }
        }
        EdgeCommand::Show { edge } => {
            let edge: EdgeNode = client.call(Method::GET, &edge_path(edge, ""), NONE).await?;
            if args.json {
                print_json(&edge);
                return Ok(());
            }
            println!("{} ({})", edge.name, edge.id);
            println!("  status:              {}", edge_status(&edge));
            if !edge.server_names.is_empty() {
                println!("  server names:        {}", edge.server_names.join(", "));
            }
            if let Some(version) = edge.version_acked {
                println!("  version:             {version}");
            }
            if let Some(at) = edge.cert_not_after {
                println!("  client certificate:  until {}", format_time(at));
            }
            if let Some(at) = edge.server_cert_not_after {
                println!("  server certificate:  until {}", format_time(at));
            }
            if let Some(mesh) = &edge.mesh {
                println!(
                    "  mesh:                {} ({}, endpoints {})",
                    mesh.address,
                    key_text(mesh.public_key.as_deref()),
                    endpoints_text(mesh.endpoint_v6.as_deref(), mesh.endpoint_v4.as_deref())
                );
            }
            if edge.pending_enrollments > 0 {
                println!("  pending enrollment tokens: {}", edge.pending_enrollments);
            }
        }
        EdgeCommand::Token { edge } => {
            let enrollment: Enrollment = client
                .call(Method::POST, &edge_path(edge, "/enrollments"), NONE)
                .await?;
            output(args, &enrollment, || {
                print_edge_token(&enrollment, args.api.as_deref())
            });
        }
        EdgeCommand::Delete { edge } => {
            client
                .call_empty(Method::DELETE, &edge_path(edge, ""), NONE)
                .await?;
            if !args.json {
                println!("Edge {edge} deleted; its certificate no longer works");
            }
        }
        EdgeCommand::Enroll { .. } => unreachable!("handled without a client"),
    }
    Ok(())
}

/// A relay peer's state as the edge last reported it.
fn peer_text(state: Option<&RelayPeerInfo>) -> String {
    let Some(s) = state else {
        return "(no state)".into();
    };
    let link = match (s.connected, s.backed_off) {
        (false, _) => "not connected",
        (true, true) => "connected, backed off",
        (true, false) => "connected",
    };
    format!(
        "({link}, holds {} tunnels, as of {})",
        s.holders,
        format_time(s.as_of + 60)
    )
}

/// "key AbCdEfGh…", or that there is none yet.
fn key_text(key: Option<&str>) -> String {
    match key {
        Some(key) => format!("key {}…", key.chars().take(8).collect::<String>()),
        None => "no key yet".into(),
    }
}

/// The IPv6 endpoint, then the IPv4 one; "-" for one that is not set.
fn endpoints_text(v6: Option<&str>, v4: Option<&str>) -> String {
    format!("{} {}", v6.unwrap_or("-"), v4.unwrap_or("-"))
}

fn edge_status(edge: &EdgeNode) -> String {
    let Some(_) = edge.enrolled_at else {
        return "waiting for enrollment".into();
    };
    let seen = match edge.last_seen_at {
        Some(at) => {
            let ago = (mycel::store::now() - at).max(0);
            if ago < 120 {
                "online".to_owned()
            } else {
                format!("last seen {}", format_time(at))
            }
        }
        None => "never synced".to_owned(),
    };
    match edge.sessions {
        Some(n) => format!("{seen}, {n} agent session(s)"),
        None => seen,
    }
}

/// The edge token and what to run on the edge node.
fn print_edge_token(enrollment: &Enrollment, api: Option<&str>) {
    print_enrollment_token(enrollment);
    println!("On the edge node, mycel.toml with:");
    println!("  role = \"edge\"");
    println!("  [sync]");
    println!(
        "  api = \"{}\"",
        api.unwrap_or("https://<this API's [api] listen address>")
    );
    println!("then:");
    println!(
        "  mycel edge enroll {} --server-name <name agents use for that edge>",
        enrollment.token
    );
}
