//! The unix socket mycel talks to (protocol: [`crate::proto`]). One
//! exchange per connection; requests are applied one at a time, under the
//! same lock as the tick.

use std::{
    io::ErrorKind,
    os::unix::fs::{FileTypeExt, PermissionsExt},
    path::Path,
    sync::Arc,
    time::Duration,
};

use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
    sync::Mutex,
};
use tracing::{debug, warn};

use crate::{
    device::Device,
    mesh::Mesh,
    proto::{DesiredState, Hello, Reply},
};

/// Longest request line.
pub const MAX_REQUEST: u64 = 1 << 20;

/// How long a client may take to send its request.
pub const READ_TIMEOUT: Duration = Duration::from_secs(5);

/// Binds the socket at `path`: a stale socket file from an earlier run is
/// removed first (anything else at that path is an error), the socket gets
/// mode 0660 so the service's group (mycel) can connect.
pub fn bind(path: &Path) -> Result<UnixListener, String> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_socket() => std::fs::remove_file(path)
            .map_err(|err| format!("cannot remove the old socket {}: {err}", path.display()))?,
        Ok(_) => return Err(format!("{} exists and is not a socket", path.display())),
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => return Err(format!("{}: {err}", path.display())),
    }
    let listener = UnixListener::bind(path)
        .map_err(|err| format!("cannot listen on {}: {err}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))
        .map_err(|err| format!("{}: {err}", path.display()))?;
    Ok(listener)
}

/// Serves connections on `listener` until the task is dropped.
pub async fn serve<D: Device + 'static>(listener: UnixListener, mesh: Arc<Mutex<Mesh<D>>>) {
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                let mesh = mesh.clone();
                tokio::spawn(async move {
                    if let Err(err) = exchange(stream, &mesh).await {
                        debug!(error = %err, "mesh socket client went away");
                    }
                });
            }
            Err(err) => {
                warn!(error = %err, "mesh socket accept failed");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

/// One exchange: hello, request, reply.
async fn exchange<D: Device>(stream: UnixStream, mesh: &Mutex<Mesh<D>>) -> std::io::Result<()> {
    let (read, mut write) = stream.into_split();
    let hello = {
        let mesh = mesh.lock().await;
        Hello {
            public_key: mesh.key().public_base64(),
            port: mesh.port(),
        }
    };
    write_line(&mut write, &hello).await?;
    let mut line = Vec::new();
    let mut reader = BufReader::new(read).take(MAX_REQUEST + 1);
    let reply = match tokio::time::timeout(READ_TIMEOUT, reader.read_until(b'\n', &mut line)).await
    {
        Err(_) => Reply::error("no request within 5 s"),
        Ok(Err(err)) => return Err(err),
        Ok(Ok(_)) if line.len() as u64 > MAX_REQUEST => Reply::error("request longer than 1 MiB"),
        // EOF or a blank line: the client only wanted the hello.
        Ok(Ok(_)) if line.trim_ascii().is_empty() => Reply::ok(),
        Ok(Ok(_)) => match serde_json::from_slice::<DesiredState>(&line) {
            Err(err) => Reply::error(format!("bad request: {err}")),
            Ok(state) => match mesh.lock().await.apply(state).await {
                Ok(()) => Reply::ok(),
                Err(err) => {
                    warn!(error = %err, "mesh state from mycel not fully applied");
                    Reply::error(err)
                }
            },
        },
    };
    // A client that closed after its request misses the reply.
    write_line(&mut write, &reply).await?;
    write.shutdown().await
}

/// Writes `value` as one JSON line.
async fn write_line(
    write: &mut (impl AsyncWriteExt + Unpin),
    value: &impl serde::Serialize,
) -> std::io::Result<()> {
    let mut line = serde_json::to_vec(value)?;
    line.push(b'\n');
    write.write_all(&line).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        key::KeyPair,
        mesh::tests::{FakeDevice, state, temp_dir},
        state::StateFile,
    };

    /// Connects, sends `request` (`None`: just closes the write side) and
    /// returns the hello and the reply lines.
    async fn talk(path: &Path, request: Option<&[u8]>) -> (Hello, String) {
        let mut stream = UnixStream::connect(path).await.unwrap();
        if let Some(request) = request {
            stream.write_all(request).await.unwrap();
        }
        stream.shutdown().await.unwrap();
        let mut text = String::new();
        stream.read_to_string(&mut text).await.unwrap();
        let mut lines = text.lines();
        let hello = serde_json::from_str(lines.next().unwrap()).unwrap();
        let reply = lines.next().unwrap_or_default().to_owned();
        assert!(lines.next().is_none());
        (hello, reply)
    }

    #[tokio::test]
    async fn exchanges() {
        let dir = temp_dir("server");
        let device = FakeDevice::default();
        let key = KeyPair::from_private([7; 32]);
        let mesh = Mesh::start(device.clone(), key.clone(), 9535, StateFile::new(&dir))
            .await
            .unwrap();
        let mesh = Arc::new(Mutex::new(mesh));
        let path = dir.join("anasto.sock");
        // A stale socket is replaced.
        drop(std::os::unix::net::UnixListener::bind(&path).unwrap());
        let listener = bind(&path).unwrap();
        let meta = std::fs::metadata(&path).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o660);
        let server = tokio::spawn(serve(listener, mesh.clone()));

        // Key only.
        let (hello, reply) = talk(&path, None).await;
        assert_eq!(hello.public_key, key.public_base64());
        assert_eq!(hello.port, 9535);
        assert_eq!(reply, r#"{"ok":true}"#);
        assert!(device.state().peers.is_empty());

        // A desired state.
        let mut request = serde_json::to_vec(&state(&[2, 3])).unwrap();
        request.push(b'\n');
        let (_, reply) = talk(&path, Some(&request)).await;
        assert_eq!(reply, r#"{"ok":true}"#);
        assert_eq!(device.state().peers.len(), 2);

        // Bad requests change nothing.
        for bad in [
            &b"{not json\n"[..],
            br#"{"address":"2001:db8::1","peers":[]}"#,
            br#"{"peers":[]}"#,
        ] {
            let (_, reply) = talk(&path, Some(bad)).await;
            let reply: Reply = serde_json::from_str(&reply).unwrap();
            assert!(!reply.ok && reply.error.is_some(), "{bad:?}");
        }
        assert_eq!(device.state().peers.len(), 2);
        let too_long = vec![b' '; MAX_REQUEST as usize + 10];
        let (_, reply) = talk(&path, Some(&too_long)).await;
        assert_eq!(reply, r#"{"ok":false,"error":"request longer than 1 MiB"}"#);

        // A client that never sends gets a timeout answer.
        let mut idle = UnixStream::connect(&path).await.unwrap();
        let mut text = String::new();
        let started = std::time::Instant::now();
        idle.read_to_string(&mut text).await.unwrap();
        assert!(started.elapsed() >= READ_TIMEOUT);
        assert!(text.ends_with("{\"ok\":false,\"error\":\"no request within 5 s\"}\n"));

        // Something else at the socket path is not removed.
        server.abort();
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, "x").unwrap();
        assert!(bind(&path).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
