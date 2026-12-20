//! Wire protocol, certificates and transport of the Mycel origin tunnel.
//!
//! An agent (`hypha`) next to an origin dials out to Mycel edges; the edges
//! send visitor requests back through that connection. This crate holds what
//! both sides share:
//!
//! - [`frame`]: the frames on a stream and their codec
//! - [`conn`]: a tunnel connection (QUIC) and its streams as frames
//! - [`body`]: HTTP heads and bodies to and from frames
//! - [`pki`]: the CAs and certificates (mTLS, tunnel ID in the client cert)
//! - [`tls`]: TLS and QUIC configuration
//! - [`token`]: the tunnel token `hypha enroll` takes
//! - [`upgrade`]: upgraded connections (WebSockets): which requests are one, a tunnel stream as raw
//!   bytes after the 101, copying both ways
//!
//! A connection carries one control stream, opened by the agent
//! (`Hello`, `Agent` → `Welcome`, then `Edges`), and one stream per request,
//! opened by the edge (`RequestHead`, `Data`…, `End` → `ResponseHead`, `Data`…,
//! `End`).
//!
//! Tunnel connections use the ALPN [`ALPN_TUNNEL`], and the agent's `Hello`
//! names [`PROTOCOL_VERSION`]; the edge refuses any other version. Right
//! after `Hello` the agent sends its details ([`frame::Frame::Agent`]:
//! version, hostname, OS and architecture) without waiting for an answer;
//! the edge reads them once the `Hello` checked out, before its `Welcome`,
//! and any other frame there gets a `Reject`. After `Welcome` the edge sends
//! the edge list on the control stream ([`frame::Frame::Edges`]), and again
//! whenever it changes; the agent sends its health checks
//! ([`frame::Frame::Health`]) there, once it checked them and on every
//! change. The agent renews its client certificate there too: it sends
//! [`frame::Frame::Renew`] with a CSR on its key, the edge answers
//! [`frame::Frame::Renewed`] with a new certificate for the tunnel of the
//! one the agent presented, or [`frame::Frame::RenewRefused`], which leaves
//! the session up. Both carry the `id` of the `Renew`. The edge works on one
//! `Renew` per session at a time and refuses another one it reads before
//! it sent the answer.
//! A request stream may start with [`frame::Frame::UpgradeHead`]
//! instead of `RequestHead` (WebSockets); after the agent's 101 the stream
//! carries raw bytes ([`upgrade`]).
//!
//! Edges reach each other over [`ALPN_RELAY`] (see `mycel::relay`): the edge
//! that dials opens a control stream (`RelayHello` → `Holders`, again on
//! every change) and one stream per relayed request (`Relay`, `RequestHead`
//! → `RelayAccepted` or `RelayRefused`; then the frames of a request as
//! above), or a `WhoHas` → `Holders` stream. Agents never see these frames.

pub mod body;
pub mod conn;
pub mod frame;
pub mod pki;
pub mod tls;
pub mod token;
pub mod upgrade;

use std::{
    fs,
    io::{self, Write as _},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};

/// ALPN of tunnel connections (client certificate required).
pub const ALPN_TUNNEL: &[u8] = b"mycel-tunnel-v1";
/// ALPN of enrollment connections (no client certificate).
pub const ALPN_ENROLL: &[u8] = b"mycel-enroll/1";
/// The tunnel protocol version, sent in [`frame::Hello::version`].
pub const PROTOCOL_VERSION: u16 = 1;
/// ALPN of relay connections between edges (client certificate from the
/// edge CA required on both sides).
pub const ALPN_RELAY: &[u8] = b"mycel-relay/1";
/// The relay protocol version, sent in [`frame::RelayHello::version`].
pub const RELAY_VERSION: u16 = 1;
/// The feature an edge that relays names in [`frame::RelayHello::features`].
pub const RELAY_FEATURE: &str = "relay/1";

/// An error and its sources on one line, `outer: inner: ...`.
pub fn error_chain(err: &dyn std::error::Error) -> String {
    let mut message = err.to_string();
    let mut source = err.source();
    while let Some(err) = source {
        message.push_str(": ");
        message.push_str(&err.to_string());
        source = err.source();
    }
    message
}

/// Writes `contents` to `path` atomically (a temporary file next to it,
/// synced, then renamed over it). `private` files are readable by the
/// owner only. For the certificates, keys and lists both sides keep on
/// disk (the edge's state directory, the agent's credentials).
pub fn write_atomic(path: &Path, contents: &str, private: bool) -> io::Result<()> {
    write_tmp_and_rename(path, contents, if private { 0o600 } else { 0o644 }, None)
}

/// Replaces the file at `path` with `contents` atomically, as
/// [`write_atomic`] does, keeping the permissions of the file it replaces
/// (`0644` if there is none), and syncs the directory so the rename
/// survives a crash.
pub fn replace_atomic(path: &Path, contents: &str) -> io::Result<()> {
    let permissions = match fs::metadata(path) {
        Ok(meta) => Some(meta.permissions()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => None,
        Err(err) => return Err(err),
    };
    write_tmp_and_rename(path, contents, 0o644, permissions)?;
    let dir = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::File::open(dir)?.sync_all()
}

/// Writes a new temporary file next to `path` (`.tmp-` and a random UUID,
/// the same length for any `path`; created with `mode`, or set to
/// `permissions`), syncs it and renames it over `path`.
/// When a step fails, the temporary file is removed.
fn write_tmp_and_rename(
    path: &Path,
    contents: &str,
    mode: u32,
    permissions: Option<fs::Permissions>,
) -> io::Result<()> {
    if path.file_name().is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a file path",
        ));
    }
    let tmp = path.with_file_name(format!(".tmp-{}", uuid::Uuid::new_v4().simple()));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&tmp)?;
    let write = || {
        if let Some(permissions) = permissions {
            file.set_permissions(permissions)?;
        }
        file.write_all(contents.as_bytes())?;
        file.sync_all()?;
        fs::rename(&tmp, path)
    };
    let written = write();
    if written.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    written
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    #[test]
    fn replace_keeps_the_mode() {
        let dir = std::env::temp_dir().join(format!("mycel-tunnel-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("hypha.pem");
        replace_atomic(&path, "one").unwrap();
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(fs::read_to_string(&path).unwrap(), "one");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        replace_atomic(&path, "two").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "two");
        assert_eq!(mode(&path), 0o640);
        // A path that cannot be replaced (a directory): no temporary file
        // stays behind.
        let blocked = dir.join("blocked.pem");
        fs::create_dir(&blocked).unwrap();
        fs::write(blocked.join("file"), "").unwrap();
        assert!(replace_atomic(&blocked, "three").is_err());
        let mut names: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        names.sort();
        assert_eq!(names, ["blocked.pem", "hypha.pem"]);
        fs::remove_dir_all(&dir).unwrap();
    }
}
