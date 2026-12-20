//! The client's connection pool reaps idle connections: hyper ignores the
//! idle timeout unless the pool has a timer.

#![cfg(feature = "client")]

use std::{convert::Infallible, time::Duration};

use bytes::Bytes;
use http_body_util::Full;
use hyper::{Request, Response, body::Incoming, service::service_fn};
use hyper_util::{rt::TokioIo, server::conn::auto};
use mycel_api::Client;
use tokio::{net::TcpListener, sync::mpsc};

/// A server that answers an empty list and reports on a channel each time
/// a connection ends (the client closed it).
async fn server() -> (std::net::SocketAddr, mpsc::UnboundedReceiver<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (closed, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            let closed = closed.clone();
            tokio::spawn(async move {
                let service = service_fn(|_: Request<Incoming>| async {
                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"[]"))))
                });
                let _ = auto::Builder::new(hyper_util::rt::TokioExecutor::new())
                    .serve_connection(TokioIo::new(tcp), service)
                    .await;
                let _ = closed.send(());
            });
        }
    });
    (addr, rx)
}

#[tokio::test]
async fn idle_connections_are_closed() {
    let (addr, mut closed) = server().await;
    let client = Client::builder(format!("http://{addr}"))
        .pool_idle_timeout(Duration::from_millis(200))
        .build()
        .unwrap();
    client.list_sites("acme").await.unwrap();
    // Still pooled right after the call.
    assert!(closed.try_recv().is_err());
    tokio::time::timeout(Duration::from_secs(3), closed.recv())
        .await
        .expect("the idle connection was never closed")
        .unwrap();
}
