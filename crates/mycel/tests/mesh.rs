//! The edge in an API node's process (`role = "all"`) with `[mesh]`: it
//! takes its WireGuard public key and port from anasto (a fake here), writes
//! them and the endpoints into the store itself, as `local:<pop>`, gets the
//! first free mesh address, and hands that address back to anasto.

use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

use base64::{Engine, engine::general_purpose::STANDARD};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use uuid::Uuid;

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[tokio::test]
async fn the_api_nodes_edge_reports_its_mesh_key() {
    let dir = TempDir(std::env::temp_dir().join(format!("mycel-mesh-{}", Uuid::new_v4())));
    std::fs::create_dir_all(&dir.0).unwrap();
    let socket = dir.0.join("anasto.sock");
    let public_key = STANDARD.encode([7u8; 32]);
    // A fake anasto: every connection gets the hello, the line it sends
    // back is kept (empty for a key-only exchange), the answer is ok.
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let received: Arc<Mutex<Vec<String>>> = Arc::default();
    let hello = format!("{{\"public_key\":\"{public_key}\",\"port\":9600}}\n");
    let kept = received.clone();
    let fake = tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let (read, mut write) = stream.into_split();
            write.write_all(hello.as_bytes()).await.unwrap();
            let mut line = String::new();
            BufReader::new(read).read_line(&mut line).await.unwrap();
            kept.lock().unwrap().push(line.clone());
            if !line.is_empty() {
                write.write_all(b"{\"ok\":true}\n").await.unwrap();
            }
        }
    });
    let config: mycel::Config = toml::from_str(&format!(
        r#"
        pop = "test"
        state_dir = "{}"
        tunnel_listen = "127.0.0.1:0"
        http_listen = "127.0.0.1:0"
        https_listen = "127.0.0.1:0"

        [mesh]
        endpoint_v6 = "2001:db8::7"
        endpoint_v4 = "192.0.2.10"
        socket = "{}"
        "#,
        dir.0.join("state").display(),
        socket.display()
    ))
    .unwrap();
    let store = config.open_store().await.unwrap();
    // Tunnels on, as after `mycel ca init`: only an edge with a tunnel
    // listener is in the edge list and gets its mesh state pushed to anasto.
    let cas = store.init_cas().await.unwrap();
    config
        .state()
        .write_server(&cas.edge, &["edge.test".into()])
        .unwrap();
    // A remote edge, created first, holds fe80::1.
    store.create_edge("remote").await.unwrap();
    let edge = mycel::Edge::start(&config, store.clone()).await.unwrap();

    let mut node = None;
    for _ in 0..50 {
        node = store
            .mesh_nodes()
            .await
            .unwrap()
            .into_iter()
            .find(|n| n.node == "local:test");
        if node.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let node = node.expect("the edge reported its mesh key");
    assert_eq!(node.edge_id, None);
    assert_eq!(node.address, "fe80::2");
    assert_eq!(node.public_key.as_deref(), Some(public_key.as_str()));
    assert_eq!(node.endpoint_v6.as_deref(), Some("[2001:db8::7]:9600"));
    assert_eq!(node.endpoint_v4.as_deref(), Some("192.0.2.10:9600"));

    // The store change reaches anasto through the mesh watch, long before
    // the next 30 s round.
    let mut pushed = None;
    for _ in 0..80 {
        pushed = received
            .lock()
            .unwrap()
            .iter()
            .find(|line| !line.is_empty())
            .cloned();
        if pushed.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let pushed = pushed.expect("the edge handed its state to anasto");
    let state: serde_json::Value = serde_json::from_str(&pushed).unwrap();
    assert_eq!(state["address"], "fe80::2");
    edge.shutdown().await;
    fake.abort();
}
