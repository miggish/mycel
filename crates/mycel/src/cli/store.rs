//! `mycel store`: works on the store directly, without the API.

use mycel::store::{SQLITE_FILE, migrate_down};

use super::{
    args::{Args, StoreCommand},
    local::{daemon_running, load_config},
    output::print_json,
};

pub(crate) async fn store_command(args: &Args, command: &StoreCommand) -> Result<(), String> {
    match command {
        StoreCommand::MigrateDown { to, apply } => store_migrate_down(args, to, *apply).await,
    }
}

/// `mycel store migrate-down`: lists what going back to `to` reverts;
/// reverts it with `apply`, only when no mycel uses the store.
async fn store_migrate_down(args: &Args, to: &str, apply: bool) -> Result<(), String> {
    let config = load_config(args)?;
    if !config.role.has_store() {
        return Err(
            "this node is a remote edge (role = \"edge\") without a store: run this on the API \
             node"
                .into(),
        );
    }
    let url = config
        .store_url()
        .unwrap_or_else(|| format!("sqlite:{}", config.state_dir.join(SQLITE_FILE).display()));
    let socket = config.socket_path();
    let running = daemon_running(&socket).await;
    if apply && running {
        return Err(format!(
            "a mycel answers on {}: stop every mycel using this store (API nodes, role = \"all\" \
             daemons) first",
            socket.display()
        ));
    }
    let mut report = migrate_down(&url, to, apply)
        .await
        .map_err(|err| err.to_string())?;
    report.in_use |= running;
    if args.json {
        print_json(&report);
        return Ok(());
    }
    let backend = match report.backend {
        "postgres" => "Postgres",
        "sqlite" => "SQLite",
        other => other,
    };
    println!("store: {backend} {}", report.location);
    println!("newest migration: {}", report.from);
    if report.revert.is_empty() {
        println!(
            "nothing to revert: the store is not newer than {}",
            report.to
        );
        return Ok(());
    }
    match report.applied {
        true => println!("reverted (newest first):"),
        false => println!("would revert (newest first):"),
    }
    for revert in &report.revert {
        println!("  {}: {}", revert.migration, revert.gives_up);
    }
    if report.applied {
        println!(
            "reverted to {}; start the older mycel now (a newer one migrates the store up again \
             when it opens it, also for `mycel check`)",
            report.to
        );
        return Ok(());
    }
    if running {
        println!("in use: a mycel answers on {}", socket.display());
    } else if report.in_use {
        println!("in use: a running mycel holds the store");
    }
    println!(
        "nothing changed; run again with --apply to revert (stop every mycel using this store and \
         copy the store first)"
    );
    Ok(())
}
