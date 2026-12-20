mod cli;
mod daemon;

use std::process::ExitCode;

use clap::Parser;

use crate::{
    cli::{
        args::{Args, CaCommand, Command, EdgeCommand, PagesCommand},
        edge::edge_command,
        local::{ca_init, check, client, edge_enroll},
        owner::owner_command,
        pages::{deploy_command, pages_command, preview_command},
        site::{cache_command, cert_command, site_command},
        store::store_command,
        token::token_command,
        tunnel::tunnel_command,
    },
    daemon::{DaemonError, STORE_LOST_STATUS, run_daemon},
};

fn main() -> ExitCode {
    let args = Args::parse();
    let result = match &args.command {
        None => match run_daemon(&args) {
            Ok(()) => Ok(()),
            Err(DaemonError::Failed(err)) => Err(err),
            Err(DaemonError::StoreLost(why)) => {
                eprintln!("mycel: {why}");
                return ExitCode::from(STORE_LOST_STATUS);
            }
        },
        Some(command) => tokio::runtime::Runtime::new()
            .map_err(|err| format!("cannot start the runtime: {err}"))
            .and_then(|runtime| runtime.block_on(run_command(&args, command))),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("mycel: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run_command(args: &Args, command: &Command) -> Result<(), String> {
    // Commands that run without the API client built below; `edge enroll`
    // and `check` on a remote edge make their own.
    match command {
        Command::Check => return check(args).await,
        Command::Ca(CaCommand::Init { server_names }) => return ca_init(args, server_names).await,
        Command::Pages(PagesCommand::Preview {
            project,
            dir,
            host,
            port,
        }) => {
            return preview_command(project.as_deref(), dir.as_deref(), (*host, *port).into())
                .await;
        }
        Command::Edge(EdgeCommand::Enroll {
            token,
            server_names,
        }) => return edge_enroll(args, token, server_names).await,
        Command::Store(command) => return store_command(args, command).await,
        _ => {}
    }
    let (client, config) = client(args).await?;
    let result = match command {
        Command::Deploy(deploy) | Command::Pages(PagesCommand::Deploy(deploy)) => {
            return deploy_command(args, &client, deploy).await;
        }
        Command::Cert(command) => cert_command(args, &client, command).await,
        Command::Site(command) => site_command(args, &client, command).await,
        Command::Cache(command) => cache_command(args, &client, command).await,
        Command::Pages(command) => pages_command(args, &client, command).await,
        Command::Tunnel(command) => tunnel_command(args, &client, config.as_ref(), command).await,
        Command::Token(command) => token_command(args, &client, command).await,
        Command::Edge(command) => edge_command(args, &client, command).await,
        Command::Owner(command) => owner_command(args, &client, command).await,
        Command::Check | Command::Ca(_) | Command::Store(_) => {
            unreachable!("answered without a client")
        }
    };
    result.map_err(|err| err.to_string())
}
