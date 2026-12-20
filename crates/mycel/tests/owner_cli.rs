//! `mycel owner` run as the built binary: on a state directory without a
//! daemon (the API in-process, acting for every owner), and with a token
//! bound to one owner against a listening API.

use std::path::{Path, PathBuf};

use mycel::{
    api::{Api, ApiServer},
    config::ApiConfig,
    store::{NewToken, Store},
};
use mycel_api::types::Scope;
use tokio::process::Command;
use uuid::Uuid;

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("mycel-owner-cli-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Run {
    success: bool,
    stdout: String,
    stderr: String,
}

/// `mycel --state-dir DIR args…`.
async fn local(dir: &Path, args: &[&str]) -> Run {
    run(Command::new(env!("CARGO_BIN_EXE_mycel"))
        .arg("--state-dir")
        .arg(dir)
        .args(args))
    .await
}

async fn run(command: &mut Command) -> Run {
    let output = command
        .env_remove("MYCEL_OWNER")
        .env_remove("MYCEL_API")
        .env_remove("MYCEL_TOKEN")
        .output()
        .await
        .unwrap();
    Run {
        success: output.status.success(),
        stdout: String::from_utf8(output.stdout).unwrap(),
        stderr: String::from_utf8(output.stderr).unwrap(),
    }
}

async fn ok(dir: &Path, args: &[&str]) -> String {
    let out = local(dir, args).await;
    assert!(out.success, "mycel {args:?} failed: {}", out.stderr);
    out.stdout
}

#[tokio::test]
async fn state_limits_and_list_on_the_store() {
    let dir = TempDir::new();
    let dir = &dir.0;

    let out = ok(dir, &["owner", "state", "acme"]).await;
    assert_eq!(out, "acme: active\n");

    let out = ok(
        dir,
        &[
            "owner",
            "state",
            "acme",
            "frozen",
            "--reason",
            "abuse report",
        ],
    )
    .await;
    assert!(out.starts_with("acme: frozen since "), "{out}");
    assert!(out.ends_with("UTC (reason: abuse report)\n"), "{out}");

    let out = ok(dir, &["owner", "list"]).await;
    assert!(out.starts_with("acme: frozen since "), "{out}");
    assert_eq!(out.lines().count(), 1);
    let out = ok(dir, &["owner", "list", "--state", "paused"]).await;
    assert_eq!(out, "no frozen or paused owners\n");
    let json: serde_json::Value =
        serde_json::from_str(&ok(dir, &["owner", "list", "--json"]).await).unwrap();
    assert_eq!(json[0]["owner"], "acme");
    assert_eq!(json[0]["state"], "frozen");
    assert_eq!(json[0]["reason"], "abuse report");

    let out = local(dir, &["owner", "list", "--state", "active"]).await;
    assert!(!out.success);
    assert!(
        out.stderr.contains("active owners are not listed"),
        "{}",
        out.stderr
    );

    let out = ok(dir, &["owner", "show", "acme"]).await;
    assert!(out.contains("acme: frozen"));
    assert!(
        out.contains("sites          0 of unlimited (default)"),
        "{out}"
    );

    let out = ok(dir, &["owner", "state", "acme", "active"]).await;
    assert_eq!(out, "acme: active\n");
    assert_eq!(
        ok(dir, &["owner", "list"]).await,
        "no frozen or paused owners\n"
    );

    // Each option replaces only its own limit.
    let out = ok(dir, &["owner", "limits", "acme", "--max-sites", "5"]).await;
    assert!(out.contains("sites          0 of 5 (own)"), "{out}");
    assert!(
        out.contains("tunnels        0 of unlimited (default)"),
        "{out}"
    );
    let out = ok(dir, &["owner", "limits", "acme", "--pages-storage", "1G"]).await;
    assert!(out.contains("sites          0 of 5 (own)"), "{out}");
    assert!(out.contains("pages storage  0 B of 1.0 GiB (own)"), "{out}");
    let out = ok(dir, &["owner", "limits", "acme", "--max-sites", "default"]).await;
    assert!(
        out.contains("sites          0 of unlimited (default)"),
        "{out}"
    );
    assert!(out.contains("(own)"), "{out}");
    let json: serde_json::Value =
        serde_json::from_str(&ok(dir, &["owner", "limits", "acme", "--json"]).await).unwrap();
    assert_eq!(json["overrides"]["max_sites"], serde_json::Value::Null);
    assert_eq!(json["overrides"]["pages_storage"], 1 << 30);
    let out = ok(dir, &["owner", "limits", "acme", "--reset"]).await;
    assert!(!out.contains("(own)"), "{out}");
    let out = ok(dir, &["owner", "limits", "acme"]).await;
    assert!(!out.contains("(own)"), "{out}");
}

#[tokio::test]
async fn an_owner_bound_token_reads_only_its_own_owner() {
    let dir = TempDir::new();
    let store = Store::open_sqlite(&dir.0.join("mycel.db")).await.unwrap();
    store.init_cas().await.unwrap();
    let secret = store
        .create_token(NewToken {
            name: "test".into(),
            owner: Some("acme".into()),
            scopes: vec![Scope::SitesRead],
            expires_at: None,
            created_by: "local".into(),
        })
        .await
        .unwrap()
        .1;
    let config = ApiConfig {
        listen: Some("127.0.0.1:0".parse().unwrap()),
        socket: None,
        tls_cert: None,
        tls_key: None,
    };
    let api = ApiServer::start(Api::new(store.clone()), &config, &dir.0.join("api.sock"))
        .await
        .unwrap();
    let url = format!("http://{}", api.tcp_addr.unwrap());
    let remote = |args: &[&str]| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_mycel"));
        command.args(["--api", &url, "--token", &secret]).args(args);
        async move { run(&mut command).await }
    };

    let out = remote(&["owner", "show", "acme"]).await;
    assert!(out.success, "{}", out.stderr);
    assert!(out.stdout.starts_with("acme: active"), "{}", out.stdout);

    let out = remote(&["owner", "state", "acme", "frozen"]).await;
    assert!(!out.success);
    assert!(
        out.stderr
            .contains("`mycel owner state` needs a token for any owner"),
        "{}",
        out.stderr
    );
    assert!(out.stderr.contains("bound to owner acme"), "{}", out.stderr);

    let out = remote(&["owner", "list"]).await;
    assert!(
        out.stderr
            .contains("`mycel owner list` needs a token for any owner")
    );

    let out = remote(&["owner", "limits", "acme", "--max-sites", "1"]).await;
    assert!(
        out.stderr
            .contains("`mycel owner limits` needs a token for any owner")
    );

    let out = remote(&["owner", "show", "other"]).await;
    assert!(!out.success);
    assert!(
        out.stderr.contains("can only read owner acme, not other"),
        "{}",
        out.stderr
    );

    api.shutdown();
}
