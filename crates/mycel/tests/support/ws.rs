//! WebSockets for tests: an origin that echoes bytes after the upgrade, and
//! a raw HTTP/1.1 client that asks for one. The edge passes the upgraded
//! bytes through as they are, so no WebSocket framing is needed here.
//! Also used by hypha's tests (`#[path]`); each uses part of it.
#![allow(dead_code)]

use std::{
    convert::Infallible,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use http_body_util::Full;
use hyper::{
    Request, Response, StatusCode, body::Incoming, server::conn::http1, service::service_fn,
};
use hyper_util::rt::TokioIo;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

/// Sent after the upgrade, makes the origin close its connection.
pub const CLOSE: &[u8] = b"close";

/// What the echo origin saw: requests, and upgraded connections still open.
#[derive(Debug, Default)]
pub struct Seen {
    pub requests: AtomicUsize,
    pub open: AtomicUsize,
}

/// An origin on loopback: a GET with `Connection: upgrade` and
/// `Upgrade: websocket` gets a 101 and its bytes echoed until it closes or
/// sends [`CLOSE`]; `/refuse` and everything else get a cacheable 200 that
/// tells which upgrade fields arrived.
pub async fn echo_origin() -> (SocketAddr, Arc<Seen>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Seen::default());
    let counter = seen.clone();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            tokio::spawn(serve_echo(tcp, counter.clone()));
        }
    });
    (addr, seen)
}

/// Serves one origin connection (plain or TLS) as [`echo_origin`] says.
pub async fn serve_echo<IO>(io: IO, seen: Arc<Seen>)
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let service = service_fn(move |request| answer(request, seen.clone()));
    let _ = http1::Builder::new()
        .serve_connection(TokioIo::new(io), service)
        .with_upgrades()
        .await;
}

fn field(request: &Request<Incoming>, name: &str) -> String {
    request
        .headers()
        .get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned()
}

async fn answer(
    mut request: Request<Incoming>,
    seen: Arc<Seen>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    seen.requests.fetch_add(1, Ordering::SeqCst);
    let upgrade = field(&request, "upgrade");
    let connection = field(&request, "connection");
    let wants = request.method() == hyper::Method::GET
        && upgrade.eq_ignore_ascii_case("websocket")
        && connection.to_ascii_lowercase().contains("upgrade");
    if !wants || request.uri().path() == "/refuse" {
        return Ok(Response::builder()
            .header("cache-control", "max-age=60")
            .body(Full::new(Bytes::from(format!(
                "plain {} upgrade={upgrade} connection={connection}",
                request.method()
            ))))
            .unwrap());
    }
    let on_upgrade = hyper::upgrade::on(&mut request);
    let seen_for = field(&request, "x-forwarded-for");
    tokio::spawn(async move {
        let Ok(upgraded) = on_upgrade.await else {
            return;
        };
        seen.open.fetch_add(1, Ordering::SeqCst);
        let mut io = TokioIo::new(upgraded);
        let mut buf = vec![0; 64 * 1024];
        loop {
            match io.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) if &buf[..n] == CLOSE => break,
                Ok(n) => {
                    if io.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = io.shutdown().await;
        seen.open.fetch_sub(1, Ordering::SeqCst);
    });
    Ok(Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header("connection", "upgrade")
        .header("upgrade", "websocket")
        .header("sec-websocket-accept", "test")
        .header("x-seen-for", seen_for)
        .header("cache-control", "max-age=60")
        .body(Full::new(Bytes::new()))
        .unwrap())
}

/// A response head as read off the wire.
#[derive(Debug)]
pub struct Head {
    pub status: u16,
    /// Lowercase names, in order.
    pub fields: Vec<(String, String)>,
}

impl Head {
    pub fn get(&self, name: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
}

/// Asks the edge at `edge` for a WebSocket upgrade of `host` + `path`
/// (`method` GET for a real one). The stream is right after the head.
pub async fn upgrade(edge: SocketAddr, method: &str, host: &str, path: &str) -> (TcpStream, Head) {
    let mut tcp = TcpStream::connect(edge).await.unwrap();
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: keep-alive, Upgrade\r\nUpgrade: \
         websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: \
         13\r\nContent-Length: 0\r\n\r\n"
    );
    tcp.write_all(request.as_bytes()).await.unwrap();
    let head = read_head(&mut tcp).await;
    (tcp, head)
}

/// Reads a response head byte by byte (nothing after it is consumed).
pub async fn read_head(io: &mut (impl AsyncRead + Unpin)) -> Head {
    let mut raw = Vec::new();
    while !raw.ends_with(b"\r\n\r\n") {
        let byte = tokio::time::timeout(Duration::from_secs(10), io.read_u8())
            .await
            .expect("response head in time")
            .expect("response head");
        raw.push(byte);
    }
    let text = String::from_utf8(raw).unwrap();
    let mut lines = text.split("\r\n");
    let status = lines.next().unwrap().split(' ').nth(1).unwrap();
    let fields = lines
        .filter(|line| !line.is_empty())
        .map(|line| {
            let (name, value) = line.split_once(':').unwrap();
            (name.trim().to_ascii_lowercase(), value.trim().to_owned())
        })
        .collect();
    Head {
        status: status.parse().unwrap(),
        fields,
    }
}

/// The body of a response with a Content-Length.
pub async fn read_body(io: &mut (impl AsyncRead + Unpin), head: &Head) -> String {
    let len: usize = head.get("content-length").unwrap().parse().unwrap();
    let mut body = vec![0; len];
    io.read_exact(&mut body).await.unwrap();
    String::from_utf8(body).unwrap()
}

/// Sends `message` and expects it back.
pub async fn echo(io: &mut (impl AsyncRead + AsyncWrite + Unpin), message: &[u8]) {
    io.write_all(message).await.unwrap();
    let mut back = vec![0; message.len()];
    tokio::time::timeout(Duration::from_secs(10), io.read_exact(&mut back))
        .await
        .expect("echo in time")
        .expect("echo");
    assert_eq!(back, message);
}

/// Whether the other side closes within `within` (EOF or reset).
pub async fn closes_within(io: &mut (impl AsyncRead + Unpin), within: Duration) -> bool {
    let mut buf = [0; 64];
    matches!(
        tokio::time::timeout(within, io.read(&mut buf)).await,
        Ok(Ok(0) | Err(_))
    )
}

/// Waits up to 10 s for `condition`.
pub async fn eventually(what: &str, condition: impl Fn() -> bool) {
    for _ in 0..200 {
        if condition() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {what}");
}
