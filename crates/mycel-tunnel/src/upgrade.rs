//! Upgraded connections (WebSockets): which requests are one, and the
//! bytes after the 101, between two connections or a connection and a
//! tunnel stream ([`crate::frame::UpgradeHead`]).

use std::{io::Cursor, sync::Mutex, time::Duration};

use bytes::BytesMut;
use futures_util::SinkExt;
use http::{HeaderMap, HeaderValue, Method, Version, header};
use tokio::{
    io::{self, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, Chain, Join},
    time::Instant,
};

use crate::conn::{FrameReader, FrameWriter};

/// The only protocol upgraded to.
pub const WEBSOCKET: &str = "websocket";

/// The protocol `headers` ask to switch to, if this is an upgrade the edge
/// passes on: `GET` over HTTP/1.1 with `Connection: upgrade` and
/// `Upgrade: websocket`. Other requests keep both fields out (hop-by-hop).
pub fn requested(method: &Method, version: Version, headers: &HeaderMap) -> Option<String> {
    if *method != Method::GET || version != Version::HTTP_11 {
        return None;
    }
    let connection_upgrade = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|token| token.trim().eq_ignore_ascii_case("upgrade"));
    let upgrade = headers.get(header::UPGRADE)?.to_str().ok()?.trim();
    (connection_upgrade && upgrade.eq_ignore_ascii_case(WEBSOCKET)).then(|| upgrade.to_owned())
}

/// Adds `Connection: upgrade` and `Upgrade: protocol` (to a request or a
/// 101 whose hop-by-hop fields were dropped).
pub fn add_fields(headers: &mut HeaderMap, protocol: &str) {
    headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
    if let Ok(protocol) = HeaderValue::from_str(protocol) {
        headers.insert(header::UPGRADE, protocol);
    }
}

/// A tunnel stream after the 101, as a byte stream: what the reader had
/// buffered comes first.
pub type StreamIo = Join<
    Chain<Cursor<BytesMut>, Box<dyn AsyncRead + Send + Unpin>>,
    Box<dyn AsyncWrite + Send + Unpin>,
>;

/// The stream of `writer` and `reader` as raw bytes, once the 101's head
/// is through (sent or read). Flushes the writer first.
pub async fn into_io(mut writer: FrameWriter, reader: FrameReader) -> io::Result<StreamIo> {
    writer.flush().await?;
    let parts = reader.into_parts();
    let buffered = Cursor::new(parts.read_buf);
    Ok(io::join(buffered.chain(parts.io), writer.into_inner()))
}

/// Which way bytes went in [`splice`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Way {
    AToB,
    BToA,
}

/// How much one read takes.
const CHUNK: usize = 16 * 1024;

/// Once one side closed, the other has this long without bytes moving
/// before it is closed too (a peer that never answers the close).
pub const HALF_CLOSED_IDLE: Duration = Duration::from_secs(30);

/// When bytes last moved or a side closed, and whether one did.
struct Activity {
    last: Instant,
    half_closed: bool,
}

/// Copies bytes between `a` and `b` both ways until both sides closed
/// (a side's end is passed on as a shutdown of the other's write half),
/// either fails, or nothing happened either way for `idle`
/// ([`HALF_CLOSED_IDLE`] at most once a side closed): bytes delivered and
/// a side closing both count, so the other side gets its full time to
/// answer a close. A side that stops reading stops its direction, not the
/// clock: writes that block count as idle. `count` sees each chunk once
/// written.
pub async fn splice<A, B>(
    a: A,
    b: B,
    idle: Option<Duration>,
    count: impl FnMut(Way, usize) + Send,
) -> io::Result<()>
where
    A: AsyncRead + AsyncWrite,
    B: AsyncRead + AsyncWrite,
{
    let (a_read, a_write) = io::split(a);
    let (b_read, b_write) = io::split(b);
    let activity = Mutex::new(Activity {
        last: Instant::now(),
        half_closed: false,
    });
    let count = Mutex::new(count);
    let both = async {
        tokio::try_join!(
            pump(a_read, b_write, Way::AToB, &activity, &count),
            pump(b_read, a_write, Way::BToA, &activity, &count),
        )
    };
    let watch = async {
        loop {
            let (last, half_closed) = {
                let activity = activity.lock().unwrap();
                (activity.last, activity.half_closed)
            };
            let limit = match (idle, half_closed) {
                (Some(idle), true) => idle.min(HALF_CLOSED_IDLE),
                (Some(idle), false) => idle,
                (None, true) => HALF_CLOSED_IDLE,
                (None, false) => Duration::from_secs(365 * 86_400),
            };
            let due = last + limit;
            let now = Instant::now();
            if now >= due {
                return;
            }
            // At least once a second: a side may close meanwhile.
            tokio::time::sleep_until(due.min(now + Duration::from_secs(1))).await;
        }
    };
    tokio::select! {
        done = both => done.map(|_| ()),
        () = watch => Err(io::Error::new(io::ErrorKind::TimedOut, "idle")),
    }
}

/// One way: reads from `from`, writes to `to`, passes the end on.
async fn pump<R, W, F>(
    mut from: R,
    mut to: W,
    way: Way,
    activity: &Mutex<Activity>,
    count: &Mutex<F>,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    F: FnMut(Way, usize),
{
    let mut buf = vec![0; CHUNK];
    loop {
        let n = from.read(&mut buf).await?;
        if n == 0 {
            {
                let mut activity = activity.lock().unwrap();
                activity.half_closed = true;
                activity.last = Instant::now();
            }
            return to.shutdown().await;
        }
        to.write_all(&buf[..n]).await?;
        to.flush().await?;
        activity.lock().unwrap().last = Instant::now();
        (count.lock().unwrap())(way, n);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fields(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.append(
                http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                value.parse().unwrap(),
            );
        }
        map
    }

    #[test]
    fn only_a_websocket_get_over_http_1_1_is_an_upgrade() {
        let ws = fields(&[
            ("connection", "keep-alive, Upgrade"),
            ("upgrade", "WebSocket"),
        ]);
        let get = Method::GET;
        assert_eq!(
            requested(&get, Version::HTTP_11, &ws).as_deref(),
            Some("WebSocket")
        );
        assert_eq!(requested(&Method::POST, Version::HTTP_11, &ws), None);
        assert_eq!(requested(&get, Version::HTTP_10, &ws), None);
        assert_eq!(requested(&get, Version::HTTP_2, &ws), None);
        let no_token = fields(&[("connection", "keep-alive"), ("upgrade", "websocket")]);
        assert_eq!(requested(&get, Version::HTTP_11, &no_token), None);
        let h2c = fields(&[("connection", "upgrade"), ("upgrade", "h2c")]);
        assert_eq!(requested(&get, Version::HTTP_11, &h2c), None);
        let two = fields(&[
            ("connection", "keep-alive"),
            ("connection", "upgrade"),
            ("upgrade", "websocket"),
        ]);
        assert!(requested(&get, Version::HTTP_11, &two).is_some());
    }

    #[tokio::test]
    async fn splices_both_ways_and_passes_the_end_on() {
        let (visitor, edge_a) = io::duplex(64);
        let (edge_b, origin) = io::duplex(64);
        let counted = std::sync::Arc::new(std::sync::Mutex::new((0, 0)));
        let sums = counted.clone();
        let task = tokio::spawn(splice(edge_a, edge_b, None, move |way, n| {
            let mut sums = sums.lock().unwrap();
            match way {
                Way::AToB => sums.0 += n,
                Way::BToA => sums.1 += n,
            }
        }));
        let (mut v_read, mut v_write) = io::split(visitor);
        let (mut o_read, mut o_write) = io::split(origin);
        v_write.write_all(b"hello").await.unwrap();
        let mut buf = [0; 5];
        o_read.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello");
        o_write.write_all(b"back!!").await.unwrap();
        let mut buf = [0; 6];
        v_read.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"back!!");
        // The visitor's end reaches the origin, which still answers.
        v_write.shutdown().await.unwrap();
        assert_eq!(o_read.read(&mut buf).await.unwrap(), 0);
        o_write.write_all(b"late").await.unwrap();
        o_write.shutdown().await.unwrap();
        let mut rest = Vec::new();
        v_read.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"late");
        task.await.unwrap().unwrap();
        assert_eq!(*counted.lock().unwrap(), (5, 10));
    }

    /// A visitor that stops reading while the origin pushes: the writes
    /// block, and that counts as idle.
    #[tokio::test]
    async fn a_stalled_reader_ends_it() {
        let (_visitor, edge_a) = io::duplex(64);
        let (edge_b, origin) = io::duplex(64);
        let started = tokio::time::Instant::now();
        let task = tokio::spawn(splice(
            edge_a,
            edge_b,
            Some(Duration::from_millis(300)),
            |_, _| {},
        ));
        let (_o_read, mut o_write) = io::split(origin);
        let pusher =
            tokio::spawn(async move { while o_write.write_all(&[7; 1024]).await.is_ok() {} });
        let ended = tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("the splice ends")
            .unwrap();
        assert_eq!(ended.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(2));
        pusher.abort();
    }

    #[tokio::test]
    async fn idle_ends_it() {
        let (mut visitor, edge_a) = io::duplex(64);
        let (edge_b, mut origin) = io::duplex(64);
        let idle = Duration::from_millis(200);
        let started = tokio::time::Instant::now();
        let task = tokio::spawn(splice(edge_a, edge_b, Some(idle), |_, _| {}));
        // Traffic keeps it open past the idle time.
        for _ in 0..4 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            visitor.write_all(b"x").await.unwrap();
            let mut buf = [0; 1];
            origin.read_exact(&mut buf).await.unwrap();
        }
        let err = task.await.unwrap().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() >= Duration::from_millis(600));
    }

    /// A side that closes starts the idle time over: the other side has
    /// all of it to answer, counted from the close, not from the last
    /// bytes.
    #[tokio::test]
    async fn a_half_close_resets_the_idle_time() {
        let (visitor, edge_a) = io::duplex(64);
        let (edge_b, origin) = io::duplex(64);
        let idle = Duration::from_millis(400);
        let task = tokio::spawn(splice(edge_a, edge_b, Some(idle), |_, _| {}));
        let (mut v_read, mut v_write) = io::split(visitor);
        let (mut o_read, mut o_write) = io::split(origin);
        v_write.write_all(b"x").await.unwrap();
        let mut buf = [0; 1];
        o_read.read_exact(&mut buf).await.unwrap();
        // The close comes late in the idle time ...
        tokio::time::sleep(Duration::from_millis(300)).await;
        v_write.shutdown().await.unwrap();
        assert_eq!(o_read.read(&mut buf).await.unwrap(), 0);
        // ... and the answer after the idle time since the last bytes, but
        // within it since the close.
        tokio::time::sleep(Duration::from_millis(250)).await;
        o_write.write_all(b"bye").await.unwrap();
        o_write.shutdown().await.unwrap();
        let mut rest = Vec::new();
        v_read.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"bye");
        task.await.unwrap().unwrap();
    }
}
