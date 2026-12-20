use std::{
    io::IsTerminal,
    path::{Path, PathBuf},
    process::ExitCode,
};

use clap::{Parser, Subcommand, ValueEnum};
use hypha::{
    Agent, Config, agent::AgentError, credentials, discovery::KnownEdges, ingress::Ingress,
};
use tracing::info;
use tracing_subscriber::EnvFilter;

/// Config file used when `--config` is not given.
const DEFAULT_CONFIG: &str = "hypha.toml";

/// Mycel origin agent. Without a command it connects to the edges and serves
/// their requests.
#[derive(Parser)]
#[command(version)]
struct Args {
    /// Path to the configuration file [default: hypha.toml].
    #[arg(short, long, global = true)]
    config: Option<PathBuf>,
    /// Log format: text (colored on a terminal) or json (one object per line).
    #[arg(long, value_enum, default_value_t = LogFormat::Text, global = true)]
    log_format: LogFormat,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Check the configuration file and the credentials, then exit.
    Check,
    /// Get a client certificate from an edge with a one-time token:
    /// `hypha enroll <TOKEN>` with the tunnel token from `mycel tunnel
    /// create`, or the edge details as flags.
    Enroll {
        /// Tunnel token (`hypha1_…`): the endpoint, the edge CA's
        /// fingerprint and the secret in one.
        #[arg(conflicts_with_all = ["edge", "server_name", "edge_ca", "token"])]
        tunnel_token: Option<String>,
        /// `host:port` of the edge's tunnel listener.
        #[arg(long, requires_all = ["server_name", "edge_ca", "token"])]
        edge: Option<String>,
        /// Name in the edge's server certificate (`server-name` in its state
        /// directory).
        #[arg(long, requires = "edge")]
        server_name: Option<String>,
        /// The edge CA to pin (`edge-ca.pem` from the edge).
        #[arg(long, requires = "edge")]
        edge_ca: Option<PathBuf>,
        /// Enrollment token (`mycel_enroll_…`) from `mycel tunnel create`.
        #[arg(long, requires = "edge")]
        token: Option<String>,
        /// Where to write the credentials [default: `credentials_dir` from
        /// the configuration, else /etc/hypha].
        #[arg(long)]
        credentials_dir: Option<PathBuf>,
    },
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum LogFormat {
    Text,
    Json,
}

fn main() -> ExitCode {
    let args = Args::parse();
    let config_path = args.config.clone().unwrap_or_else(|| DEFAULT_CONFIG.into());
    let result = match args.command {
        None => run(&config_path, args.log_format),
        Some(Command::Check) => check(&config_path),
        Some(Command::Enroll {
            tunnel_token,
            edge,
            server_name,
            edge_ca,
            token,
            credentials_dir,
        }) => {
            let dir = credentials_dir
                .or_else(|| Config::load(&config_path).ok().map(|c| c.credentials_dir))
                .unwrap_or_else(|| "/etc/hypha".into());
            match (tunnel_token, edge, server_name, edge_ca, token) {
                (Some(tunnel_token), ..) => enroll_with_token(&tunnel_token, &dir),
                (None, Some(edge), Some(server_name), Some(edge_ca), Some(token)) => {
                    enroll(&edge, &server_name, &edge_ca, &token, &dir)
                }
                _ => Err(
                    "give the tunnel token (`hypha enroll <TOKEN>`), or --edge, --server-name, \
                     --edge-ca and --token"
                        .into(),
                ),
            }
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("hypha: {err}");
            ExitCode::FAILURE
        }
    }
}

fn runtime() -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Runtime::new().map_err(|err| format!("cannot start the runtime: {err}"))
}

fn check(config_path: &Path) -> Result<(), String> {
    let config = Config::load(config_path).map_err(|err| err.to_string())?;
    Ingress::new(&config.ingress).map_err(|err| err.to_string())?;
    for rule in &config.ingress {
        if rule.verify == Some(hypha::config::Verify::None) {
            println!(
                "warning: {}: verify = \"none\": the certificate is not checked",
                rule.service
            );
        }
    }
    let credentials =
        credentials::Credentials::load(&config.credentials_dir).map_err(|err| err.to_string())?;
    let edges = if config.discovers_edges() {
        let known = KnownEdges::load(&config.credentials_dir).edges.len();
        match config.endpoint.as_ref().or(credentials.endpoint.as_ref()) {
            Some(endpoint) => format!("edges found via {endpoint} ({known} known)"),
            None if known > 0 => format!("{known} known edge(s), no endpoint"),
            None => return Err(AgentError::NoEndpoint.to_string()),
        }
    } else {
        format!("{} edge(s)", config.edges.len())
    };
    println!(
        "{}: OK, tunnel {}, {edges}, {} ingress rule(s)",
        config_path.display(),
        credentials.tunnel_id,
        config.ingress.len()
    );
    Ok(())
}

fn enroll(
    edge: &str,
    server_name: &str,
    edge_ca: &Path,
    token: &str,
    dir: &Path,
) -> Result<(), String> {
    let edge_ca_pem = std::fs::read_to_string(edge_ca)
        .map_err(|err| format!("cannot read {}: {err}", edge_ca.display()))?;
    enrolled(
        credentials::enroll(edge, server_name, &edge_ca_pem, token, dir),
        dir,
    )
}

fn enroll_with_token(token: &str, dir: &Path) -> Result<(), String> {
    enrolled(credentials::enroll_with_token(token, dir), dir)
}

/// Runs an enrollment and says where the credentials went.
fn enrolled(
    enrollment: impl Future<Output = Result<uuid::Uuid, credentials::CredentialsError>>,
    dir: &Path,
) -> Result<(), String> {
    let tunnel_id = runtime()?
        .block_on(enrollment)
        .map_err(|err| err.to_string())?;
    println!(
        "Enrolled for tunnel {tunnel_id}; credentials in {}",
        dir.display()
    );
    Ok(())
}

fn run(config_path: &Path, log_format: LogFormat) -> Result<(), String> {
    init_logging(log_format);
    let config = Config::load(config_path).map_err(|err| err.to_string())?;
    runtime()?.block_on(async {
        let agent = Agent::start(&config).map_err(|err| err.to_string())?;
        info!(
            tunnel = %agent.tunnel_id,
            connector = %agent.connector_id,
            edges = if config.discovers_edges() {
                "discovered".to_owned()
            } else {
                config.edges.len().to_string()
            },
            "hypha running"
        );
        shutdown_signal().await;
        info!("shutting down");
        agent.shutdown().await;
        Ok(())
    })
}

async fn shutdown_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    let mut term = signal(SignalKind::terminate()).expect("SIGTERM handler");
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
    }
}

fn init_logging(format: LogFormat) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let builder = tracing_subscriber::fmt().with_env_filter(filter);
    match format {
        LogFormat::Text => builder
            .with_ansi(std::io::stderr().is_terminal())
            .with_writer(std::io::stderr)
            .init(),
        LogFormat::Json => builder.json().with_writer(std::io::stderr).init(),
    }
}

#[cfg(test)]
mod tests {
    use clap::{CommandFactory, Parser};

    use super::*;

    #[test]
    fn cli_parses() {
        Args::command().debug_assert();
        let enroll = |args: &[&str]| {
            Args::try_parse_from([&["hypha", "enroll"], args].concat()).map(|a| a.command)
        };
        assert!(matches!(
            enroll(&["hypha1_x"]),
            Ok(Some(Command::Enroll {
                tunnel_token: Some(_),
                ..
            }))
        ));
        let flags = [
            "--edge",
            "192.0.2.10:443",
            "--server-name",
            "e",
            "--edge-ca",
            "ca.pem",
            "--token",
            "t",
        ];
        assert!(matches!(
            enroll(&flags),
            Ok(Some(Command::Enroll {
                edge: Some(_),
                tunnel_token: None,
                ..
            }))
        ));
        assert!(enroll(&["hypha1_x", "--edge", "192.0.2.10:443"]).is_err());
        assert!(enroll(&["--edge", "192.0.2.10:443", "--token", "t"]).is_err());
    }
}
