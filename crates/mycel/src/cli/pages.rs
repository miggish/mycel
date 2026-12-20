//! `mycel deploy` and `mycel pages`.

use std::path::{Path, PathBuf};

use http::{Method, StatusCode};
use mycel::{
    client::{Client, ClientError},
    deploy::Assets,
    store::Site,
};
use mycel_api::types::{HtmlHandling, NotFoundHandling, Routes};

use super::{
    args::{Args, DeployArgs, PagesCommand},
    output::{NONE, format_time, output, print_json, seg, site_path},
};

/// Tells the user about the keys of the project file that have no meaning.
fn warn_ignored(file: &Path, config: &mycel::deploy::Project) {
    for key in &config.ignored {
        eprintln!(
            "warning: {}: \"{key}\" has no meaning; remove it",
            file.display()
        );
    }
}

pub(crate) async fn deploy_command(
    args: &Args,
    client: &Client,
    deploy: &DeployArgs,
) -> Result<(), String> {
    let DeployArgs {
        project,
        site,
        dir,
        no_upload,
    } = deploy;
    let project_dir = project.as_deref().unwrap_or(std::path::Path::new("."));
    let (config_path, config) = mycel::deploy::load_project(project_dir)?;
    let file = config_path.display();
    if !args.json {
        warn_ignored(&config_path, &config);
    }
    let site = site
        .clone()
        .or(config.site.clone())
        .ok_or_else(|| format!("{file}: no \"site\" (or use --site)"))?;
    if *no_upload && !config.manages_site() && config.routes.is_none() {
        return Err(format!(
            "{file}: nothing to deploy with --no-upload (no \"hostnames\" or \"routes\")"
        ));
    }
    // The files are read before anything changes: a missing build leaves
    // the site as it was.
    let upload = if *no_upload {
        None
    } else {
        upload_source(&config_path, &config, dir.as_deref())?
    };
    let upload = match upload {
        Some((out, assets)) => {
            let files = mycel::deploy::collect_files(&out)?;
            if files.is_empty() {
                return Err(format!("{}: no files", out.display()));
            }
            Some((files, assets))
        }
        None => None,
    };

    // Settings and routes first: edges apply them at the next sync but
    // switch to the new version only once they have all of it, so a path
    // routed to the origin never reaches the version (e.g. `/api/*` and an
    // SPA fallback).
    let mut applied: Option<Site> = None;
    let mut done = None;
    if let Some(project) = config.site_project() {
        let path = site_path(args, &site, "/project");
        let (status, s): (StatusCode, Site) = client
            .call_with_status(Method::PUT, &path, Some(&project))
            .await
            .map_err(|err| format!("site settings: {err}"))?;
        if !args.json {
            if status == StatusCode::CREATED {
                println!("Created site {site} from {file}");
            } else {
                println!("Applied {file} to site {site}");
            }
        }
        applied = Some(s);
        done = Some("site settings and routes were");
    } else if let Some(routes) = &config.routes {
        let path = site_path(args, &site, "/routes");
        let _: Routes = client
            .call(
                Method::PUT,
                &path,
                Some(&Routes {
                    routes: routes.clone(),
                }),
            )
            .await
            .map_err(|err| format!("routes: {err}"))?;
        if !args.json {
            println!("Routes set from {file}: {}", routes.len());
        }
        done = Some("routes were");
    }

    let Some((files, assets)) = upload else {
        if args.json {
            let site = match applied {
                Some(site) => site,
                None => client
                    .call(Method::GET, &site_path(args, &site, ""), NONE)
                    .await
                    .map_err(|err| err.to_string())?,
            };
            print_json(&site);
        } else if *no_upload {
            println!("Upload skipped (--no-upload)");
        } else {
            println!("No assets in {file}: settings only");
        }
        return Ok(());
    };
    let base = site_path(args, &site, "/pages");
    let deployed = mycel::deploy::deploy(client, &base, &files, &assets)
        .await
        .map_err(|err| match done {
            // The settings or routes are applied already and hold for the version still
            // served.
            Some(done) => format!("{done} already applied; {err}"),
            None => err.to_string(),
        })?;
    if args.json {
        print_json(&deployed.version);
    } else if deployed.version.unchanged {
        println!(
            "No changes to deploy ({} files) to site {site}: version {} stays active",
            files.len(),
            deployed.version.id
        );
    } else {
        println!(
            "Deployed {} files ({} uploaded, {} bytes) to site {site}: version {}",
            files.len(),
            deployed.uploaded,
            deployed.uploaded_bytes,
            deployed.version.id
        );
        println!("Edges serve it as soon as they have all of it (seconds).");
    }
    Ok(())
}

/// What to upload: the build output and its settings; `None` without
/// `assets` and `--dir` (a `--dir` alone takes the default settings).
fn upload_source(
    config_path: &Path,
    config: &mycel_api::deploy::Project,
    dir: Option<&Path>,
) -> Result<Option<(PathBuf, Assets)>, String> {
    let assets = match (&config.assets, dir) {
        (Some(assets), _) => assets.clone(),
        (None, Some(dir)) => Assets {
            directory: dir.to_owned(),
            not_found_handling: NotFoundHandling::default(),
            html_handling: HtmlHandling::default(),
            markdown_negotiation: false,
        },
        (None, None) => return Ok(None),
    };
    let out = mycel::deploy::output_dir(config_path, config, dir)?;
    Ok(Some((out, assets)))
}

pub(crate) async fn preview_command(
    project: Option<&Path>,
    dir: Option<&Path>,
    addr: std::net::SocketAddr,
) -> Result<(), String> {
    use mycel_api::preview::{Preview, serve};

    let project_dir = project.unwrap_or(Path::new("."));
    let (config_path, config) = mycel::deploy::load_project(project_dir)?;
    warn_ignored(&config_path, &config);
    let (assets, settings) = upload_source(&config_path, &config, dir)?.ok_or_else(|| {
        format!(
            "{}: no \"assets\" (nothing to preview; or use --dir)",
            config_path.display()
        )
    })?;
    let files = mycel::deploy::list_files(&assets)?;
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|err| format!("cannot listen on {addr}: {err}"))?;
    println!(
        "Previewing {} ({} files, html_handling {}, not_found_handling {}, markdown_negotiation \
         {})",
        assets.display(),
        files.len(),
        settings.html_handling.as_str(),
        settings.not_found_handling.as_str(),
        settings.markdown_negotiation,
    );
    if config
        .routes
        .as_ref()
        .is_some_and(|routes| !routes.is_empty())
    {
        println!("Routes are not previewed: paths routed to the origin get Pages files here");
    }
    println!("http://{addr}/  (Ctrl-C to stop)");
    let preview = Preview {
        dir: assets,
        html_handling: settings.html_handling,
        not_found_handling: settings.not_found_handling,
        markdown_negotiation: settings.markdown_negotiation,
    };
    tokio::select! {
        result = serve(listener, preview, |trace| println!("{trace}")) => {
            result.map_err(|err| format!("preview: {err}"))
        }
        _ = tokio::signal::ctrl_c() => Ok(()),
    }
}

pub(crate) async fn pages_command(
    args: &Args,
    client: &Client,
    command: &PagesCommand,
) -> Result<(), ClientError> {
    match command {
        PagesCommand::Versions { site } => {
            let path = site_path(args, site, "/pages/versions");
            let versions: Vec<mycel_api::types::PagesVersion> =
                client.call(Method::GET, &path, NONE).await?;
            if args.json {
                print_json(&versions);
            } else if versions.is_empty() {
                println!("No Pages versions for site {site}");
            } else {
                for v in versions {
                    println!(
                        "{}  {}  {:>6} files  {:>10} bytes  {:<24}  {:<20}  {}{}",
                        v.id,
                        format_time(v.created_at),
                        v.files,
                        v.bytes,
                        v.not_found_handling.as_str(),
                        v.html_handling.as_str(),
                        v.created_by,
                        if v.active { "  [active]" } else { "" }
                    );
                }
            }
        }
        PagesCommand::Deactivate { site } => {
            let path = site_path(args, site, "/pages/deactivate");
            let s: Site = client.call(Method::POST, &path, NONE).await?;
            output(args, &s, || {
                println!("Site {site} is served by its origin again")
            });
        }
        PagesCommand::Activate { site, version } => {
            let path = site_path(
                args,
                site,
                &format!("/pages/versions/{}/activate", seg(version)),
            );
            let v: mycel_api::types::PagesVersion = client.call(Method::POST, &path, NONE).await?;
            output(args, &v, || {
                println!(
                    "Site {site} serves version {} now (edges switch once they have it)",
                    v.id
                );
            });
        }
        PagesCommand::Deploy(_) | PagesCommand::Preview { .. } => {
            unreachable!("handled in run_command")
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use clap::Parser;
    use mycel::store::{DEFAULT_OWNER, Key, Store};

    use super::*;
    use crate::cli::args::Command;

    /// `mycel deploy` with the arguments after it.
    async fn deploy(client: &Client, argv: &[&str]) -> Result<(), String> {
        let args = Args::parse_from(["mycel", "deploy"].iter().chain(argv));
        let Some(Command::Deploy(deploy)) = &args.command else {
            unreachable!("a deploy");
        };
        deploy_command(&args, client, deploy).await
    }

    #[tokio::test]
    async fn managed_deploys() {
        let dir = std::env::temp_dir().join(format!("mycel-cli-deploy-{}", uuid::Uuid::new_v4()));
        let store = Store::open_sqlite(&dir.join("mycel.db")).await.unwrap();
        store.set_blobs(mycel::blobs::Blobs::open(dir.join("pages")).unwrap());
        let client = Client::InProcess(mycel::api::Api::new(store.clone()).router());
        let project = dir.join("web");
        std::fs::create_dir_all(project.join("out")).unwrap();
        std::fs::write(project.join("out/index.html"), "<h1>hi</h1>").unwrap();
        let config = project.join("mycel.jsonc");
        let write = |text: &str| std::fs::write(&config, text).unwrap();
        let path = project.to_str().unwrap();
        let key = Key::Name("web".into());
        let site = || store.get_site(DEFAULT_OWNER, &key);

        // Settings and routes only: the site is created, nothing uploaded.
        write(
            r#"{
  "site": "web",
  "assets": {"directory": "out"},
  "hostnames": ["web.example.com"],
  "cache": false,
  "routes": [{"path": "/", "target": "assets"}],
}"#,
        );
        deploy(&client, &[path, "--no-upload"]).await.unwrap();
        let s = site().await.unwrap();
        assert_eq!(s.managed.as_ref().unwrap().by, "local");
        assert!(!s.cache);
        assert_eq!(s.routes.len(), 1);
        assert_eq!(s.pages_version, None);

        // With the upload.
        deploy(&client, &[path]).await.unwrap();
        let s = site().await.unwrap();
        assert!(s.pages_version.is_some());
        let version = s.pages_version;

        // Without assets: settings only; an absent "cache" goes back to its default, the routes
        // stay.
        write(r#"{"site": "web", "hostnames": ["web.example.com"]}"#);
        deploy(&client, &[path]).await.unwrap();
        let s = site().await.unwrap();
        assert!(s.cache);
        assert_eq!(s.routes.len(), 1, "kept without \"routes\"");
        assert_eq!(s.pages_version, version);

        // A missing build changes nothing.
        write(
            r#"{"site": "web", "hostnames": ["web.example.com"], "cache": false,
                "assets": {"directory": "missing"}}"#,
        );
        let err = deploy(&client, &[path]).await.unwrap_err();
        assert!(err.contains("not a directory"), "{err}");
        assert!(site().await.unwrap().cache);

        // Unlinked, a file without hostnames leaves the settings alone.
        client
            .call_empty(
                Method::DELETE,
                &format!("/v1/owners/{DEFAULT_OWNER}/sites/web/managed"),
                NONE,
            )
            .await
            .unwrap();
        write(r#"{"site": "web", "assets": {"directory": "out"}, "routes": []}"#);
        deploy(&client, &[path]).await.unwrap();
        let s = site().await.unwrap();
        assert_eq!(s.managed, None);
        assert!(s.routes.is_empty());
        assert!(s.cache);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
