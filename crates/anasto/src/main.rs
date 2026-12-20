//! The `anasto` daemon.

use std::{
    io::IsTerminal,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::ExitCode,
    sync::Arc,
    time::Duration,
};

use anasto::{key, mesh::Mesh, netlink::NetlinkDevice, server, state::StateFile};
use clap::{Parser, ValueEnum};
use tokio::{
    signal::unix::{SignalKind, signal},
    sync::Mutex,
};
use tracing::info;
use tracing_subscriber::EnvFilter;

/// How often the interface and the peers are checked.
const TICK: Duration = Duration::from_secs(5);

/// WireGuard mesh daemon of a Mycel edge: owns the node's WireGuard key and
/// the mesh interface, and sets its peers from what mycel sends on the
/// socket.
#[derive(Parser)]
#[command(version)]
struct Args {
    /// The WireGuard interface to own (created when missing, adopted when
    /// it is a WireGuard link, never deleted).
    #[arg(long, env = "ANASTO_INTERFACE", default_value = "mycel-mesh", value_parser = parse_interface)]
    interface: String,
    /// UDP port the interface listens on.
    #[arg(long, env = "ANASTO_PORT", default_value_t = 9535, value_parser = clap::value_parser!(u16).range(1..))]
    port: u16,
    /// Directory for the private key and the last applied state.
    #[arg(long, env = "ANASTO_STATE_DIR", default_value = "/var/lib/anasto")]
    state_dir: PathBuf,
    /// Unix socket mycel connects to.
    #[arg(long, env = "ANASTO_SOCKET", default_value = "/run/anasto/anasto.sock")]
    socket: PathBuf,
    /// Log format: text (colored on a terminal) or json (one object per
    /// line).
    #[arg(long, value_enum, default_value_t = LogFormat::Text)]
    log_format: LogFormat,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum LogFormat {
    Text,
    Json,
}

/// An interface name the kernel takes: 1 to 15 bytes, no `/`, `:` or
/// whitespace.
fn parse_interface(name: &str) -> Result<String, String> {
    if name.is_empty() || name.len() > 15 {
        return Err("an interface name has 1 to 15 characters".into());
    }
    if name.contains(['/', ':'])
        || name.chars().any(char::is_whitespace)
        || name == "."
        || name == ".."
    {
        return Err(format!("{name:?} is not a valid interface name"));
    }
    Ok(name.to_owned())
}

fn main() -> ExitCode {
    let args = Args::parse();
    init_logging(args.log_format);
    let result = tokio::runtime::Runtime::new()
        .map_err(|err| format!("cannot start the runtime: {err}"))
        .and_then(|runtime| runtime.block_on(run(&args)));
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            tracing::error!(error = %err, "anasto failed");
            eprintln!("anasto: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run(args: &Args) -> Result<(), String> {
    ensure_dir(&args.state_dir, 0o700)?;
    let key = key::load_or_create(&args.state_dir).map_err(|err| err.to_string())?;
    info!(
        interface = %args.interface,
        port = args.port,
        public_key = %key.public_base64(),
        "anasto starting"
    );
    let device = NetlinkDevice::connect(&args.interface).map_err(|err| err.to_string())?;
    let mesh = Mesh::start(device, key, args.port, StateFile::new(&args.state_dir))
        .await
        .map_err(|err| err.to_string())?;
    let mesh = Arc::new(Mutex::new(mesh));
    if let Some(dir) = args.socket.parent() {
        ensure_dir(dir, 0o750)?;
    }
    let listener = server::bind(&args.socket)?;
    info!(socket = %args.socket.display(), "listening for mycel");
    let server = tokio::spawn(server::serve(listener, mesh.clone()));
    let ticker = tokio::spawn({
        let mesh = mesh.clone();
        async move {
            let mut interval = tokio::time::interval(TICK);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            interval.tick().await;
            loop {
                interval.tick().await;
                mesh.lock().await.tick().await;
            }
        }
    });
    shutdown_signal().await?;
    // The interface stays as it is: the mesh keeps working while anasto
    // restarts or is updated.
    server.abort();
    ticker.abort();
    let _ = std::fs::remove_file(&args.socket);
    info!("anasto stopped; the mesh interface stays up");
    Ok(())
}

/// Creates `dir` with `mode` when missing (systemd's StateDirectory and
/// RuntimeDirectory usually create it first).
fn ensure_dir(dir: &Path, mode: u32) -> Result<(), String> {
    if dir.as_os_str().is_empty() || dir.is_dir() {
        return Ok(());
    }
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(mode)
        .create(dir)
        .map_err(|err| format!("cannot create {}: {err}", dir.display()))
}

/// Waits for SIGTERM or Ctrl-C.
async fn shutdown_signal() -> Result<(), String> {
    let mut term =
        signal(SignalKind::terminate()).map_err(|err| format!("no SIGTERM handler: {err}"))?;
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
    }
    Ok(())
}

/// Logs to stderr. The netlink crates log through `log`, which is not
/// bridged into tracing: their trace output dumps whole netlink messages, and
/// WireGuard ones carry the private key.
fn init_logging(format: LogFormat) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let builder = tracing_subscriber::fmt().with_env_filter(filter);
    let result = match format {
        LogFormat::Text => tracing::subscriber::set_global_default(
            builder
                .with_ansi(std::io::stderr().is_terminal())
                .with_writer(std::io::stderr)
                .finish(),
        ),
        LogFormat::Json => tracing::subscriber::set_global_default(
            builder.json().with_writer(std::io::stderr).finish(),
        ),
    };
    if let Err(err) = result {
        eprintln!("anasto: cannot set up logging: {err}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interface_names() {
        assert_eq!(parse_interface("mycel-mesh").unwrap(), "mycel-mesh");
        assert!(parse_interface("wgt-a").is_ok());
        for bad in ["", "a-very-long-name0", "a/b", "a b", "wg:0", ".."] {
            assert!(parse_interface(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn defaults() {
        let args = Args::try_parse_from(["anasto"]).unwrap();
        assert_eq!(args.interface, "mycel-mesh");
        assert_eq!(args.port, 9535);
        assert_eq!(args.state_dir, Path::new("/var/lib/anasto"));
        assert_eq!(args.socket, Path::new("/run/anasto/anasto.sock"));
        assert!(Args::try_parse_from(["anasto", "--port", "0"]).is_err());
    }
}
