//! `[api] listen` on several explicit addresses: one socket per address,
//! every one serves.

use std::path::PathBuf;

use bytes::Bytes;
use http_body_util::Full;
use hyper::Request;
use hyper_util::{client::legacy::Client, rt::TokioExecutor};
use uuid::Uuid;

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_api_listens_on_every_listed_address() {
    let dir = TempDir(std::env::temp_dir().join(format!("mycel-binds-api-{}", Uuid::new_v4())));
    std::fs::create_dir_all(&dir.0).unwrap();
    let store = mycel::store::Store::open_sqlite(&dir.0.join("mycel.db"))
        .await
        .unwrap();
    // 127.0.0.0/8 is all loopback on Linux.
    let config: mycel::config::ApiConfig =
        toml::from_str("listen = [\"127.0.0.1:0\", \"127.0.0.2:0\"]").unwrap();
    let server = mycel::api::ApiServer::start(
        mycel::api::Api::new(store),
        &config,
        &dir.0.join("api.sock"),
    )
    .await
    .unwrap();
    assert_eq!(server.tcp_addrs.len(), 2);
    assert_eq!(server.tcp_addr, Some(server.tcp_addrs[0]));
    let client = Client::builder(TokioExecutor::new()).build_http();
    for addr in &server.tcp_addrs {
        let response = client
            .request(
                Request::builder()
                    .uri(format!("http://{addr}/v1/owners/default/sites"))
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        // No token: refused, but answered on every address.
        assert_eq!(response.status(), 401, "{addr}");
    }
    server.shutdown();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_single_api_address_listens() {
    let dir = TempDir(std::env::temp_dir().join(format!("mycel-binds-one-{}", Uuid::new_v4())));
    std::fs::create_dir_all(&dir.0).unwrap();
    let store = mycel::store::Store::open_sqlite(&dir.0.join("mycel.db"))
        .await
        .unwrap();
    let config: mycel::config::ApiConfig = toml::from_str("listen = \"127.0.0.1:0\"").unwrap();
    let server = mycel::api::ApiServer::start(
        mycel::api::Api::new(store),
        &config,
        &dir.0.join("api.sock"),
    )
    .await
    .unwrap();
    assert_eq!(server.tcp_addrs.len(), 1);
    assert_eq!(server.tcp_addr, Some(server.tcp_addrs[0]));
    server.shutdown();
}
