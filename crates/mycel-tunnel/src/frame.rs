//! Frames on a tunnel stream and their codec.
//!
//! A frame is `[type: u8][length: LEB128 varint][payload]`. `Data` carries its
//! payload as raw bytes, `End` has none, every other frame is a postcard
//! encoded message.

use std::{io, net::IpAddr};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tokio_util::codec::{Decoder, Encoder};
use uuid::Uuid;

/// Largest payload of one frame.
pub const MAX_FRAME: usize = 1 << 20;
/// Largest payload of one `Data` frame this crate writes. Bodies are split into
/// chunks of at most this size.
pub const MAX_DATA_CHUNK: usize = 64 * 1024;

/// HTTP header fields in their original order. Values are bytes because HTTP
/// allows values that are not UTF-8.
pub type Headers = Vec<(String, Vec<u8>)>;

/// First frame of the control stream, from the agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hello {
    /// The tunnel protocol version,
    /// [`PROTOCOL_VERSION`](crate::PROTOCOL_VERSION); the edge refuses any
    /// other.
    pub version: u16,
    /// Random ID of the agent process, the same on all its connections.
    pub connector_id: Uuid,
    /// Index of this connection among the agent's connections to this edge.
    pub conn_index: u8,
    /// Name and version of the agent, for logs.
    pub agent: String,
}

/// What the agent reports about itself, sent right after [`Hello`] and
/// before the edge answers. A frame of its own because postcard is not
/// self-describing: `Hello` stays as it is on the wire.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentInfo {
    /// Version of the agent, e.g. `0.1.0`.
    pub version: String,
    /// Name of the host it runs on; empty when unknown.
    pub hostname: String,
    /// Operating system, as Rust names it (`linux`, `macos`, …).
    pub os: String,
    /// CPU architecture, as Rust names it (`x86_64`, `aarch64`, …).
    pub arch: String,
}

/// The health of the agent's local services, sent by the agent on the
/// control stream: after `Welcome` once it checked them, and again
/// whenever a result changes. Every ingress rule in order, so the edge
/// finds the rule a request goes to as the agent would (first match).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthReport {
    pub rules: Vec<RuleHealth>,
}

/// One ingress rule in a [`HealthReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleHealth {
    /// As in hypha.toml: `app.example.com`, `*.example.com`; `None` for any.
    pub hostname: Option<String>,
    /// As in hypha.toml: `/exact`, `/prefix/*`; `None` for any.
    pub path: Option<String>,
    /// `false` while its health check fails; rules without one are healthy.
    pub healthy: bool,
}

impl RuleHealth {
    /// Whether the rule takes `host` (lowercase, without port) and `path`
    /// (without query), the way hypha matches its ingress rules.
    pub fn matches(&self, host: &str, path: &str) -> bool {
        let host_ok = match self.hostname.as_deref() {
            None | Some("*") => true,
            Some(name) => match name.strip_prefix('*') {
                Some(suffix) => host.ends_with(&suffix.to_ascii_lowercase()),
                None => name.eq_ignore_ascii_case(host),
            },
        };
        let path_ok = match self.path.as_deref() {
            None | Some("/*") => true,
            Some(pattern) => match pattern.strip_suffix('*') {
                Some(prefix) => path.starts_with(prefix),
                None => pattern == path,
            },
        };
        host_ok && path_ok
    }

    /// `hostname path` for people, `*` and `/*` for any.
    pub fn describe(&self) -> String {
        format!(
            "{} {}",
            self.hostname.as_deref().unwrap_or("*"),
            self.path.as_deref().unwrap_or("/*")
        )
    }
}

impl HealthReport {
    /// Whether the service a request for `host` and `path` goes to is
    /// healthy (a host or path no rule takes: yes).
    pub fn healthy_for(&self, host: &str, path: &str) -> bool {
        self.rules
            .iter()
            .find(|rule| rule.matches(host, path))
            .is_none_or(|rule| rule.healthy)
    }

    /// Whether every rule is healthy.
    pub fn all_healthy(&self) -> bool {
        self.rules.iter().all(|rule| rule.healthy)
    }
}

/// Answer of the edge to an accepted [`Hello`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Welcome {
    /// Name of the PoP the agent is connected to.
    pub pop: String,
    /// ID of this session on the edge, for logs on both sides.
    pub session_id: Uuid,
}

/// The edges agents can connect to, from the edge on the control stream:
/// after [`Welcome`], and again whenever it changes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeList {
    pub edges: Vec<EdgeInfo>,
}

/// One edge in an [`EdgeList`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EdgeInfo {
    /// Name of its PoP, as in its [`Welcome`].
    pub pop: String,
    /// `host:port` of its tunnel listener.
    pub address: String,
    /// Name in its server certificate.
    pub server_name: String,
}

/// Why the edge refused a [`Hello`], an [`Enroll`] or a [`Renew`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RejectCode {
    /// The edge does not speak the agent's protocol version.
    Version,
    /// The certificate names a tunnel the edge does not know.
    UnknownTunnel,
    /// The tunnel exists but is disabled.
    Disabled,
    /// The enrollment token is unknown, used or expired.
    BadToken,
    /// The request was malformed.
    Protocol,
    /// The edge failed internally.
    Internal,
    /// A renewal on this session is under way.
    Busy,
}

/// Answer of the edge to a refused [`Hello`] or [`Enroll`]; the edge closes
/// the connection after it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reject {
    pub code: RejectCode,
    pub reason: String,
}

/// Enrollment request of a new agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Enroll {
    /// One-time token from `mycel tunnel create`.
    pub token: String,
    /// PKCS#10 certificate signing request, DER. Only its public key is used.
    pub csr_der: Vec<u8>,
}

/// Answer of the edge to an accepted [`Enroll`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Enrolled {
    pub tunnel_id: Uuid,
    /// Client certificate for the agent, DER.
    pub cert_der: Vec<u8>,
}

/// Asks for a new client certificate on the agent's key, from the agent on
/// the control stream after [`Welcome`]. The edge answers with [`Renewed`]
/// or [`RenewRefused`] under the same `id`; the session goes on either way.
/// The edge works on one `Renew` per session at a time and refuses another
/// one it reads before it sent the answer ([`RejectCode::Busy`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Renew {
    /// Chosen by the agent; the answer carries it.
    pub id: u64,
    /// PKCS#10 certificate signing request, DER, on the key of the
    /// certificate the agent presented. Only its public key is used.
    pub csr_der: Vec<u8>,
}

/// Answer of the edge to an accepted [`Renew`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Renewed {
    /// The `id` of the `Renew`.
    pub id: u64,
    /// The new client certificate, DER, for the same tunnel and key.
    pub cert_der: Vec<u8>,
}

/// Answer of the edge to a refused [`Renew`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenewRefused {
    /// The `id` of the `Renew`.
    pub id: u64,
    pub code: RejectCode,
    pub reason: String,
}

/// Start of a request, from the edge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestHead {
    pub method: String,
    /// Scheme the visitor used (`http` or `https`).
    pub scheme: String,
    /// Host (and port) the visitor asked for.
    pub authority: String,
    /// Path and query.
    pub path: String,
    /// End-to-end header fields; hop-by-hop fields are removed.
    pub headers: Headers,
    /// Address of the visitor.
    pub client_ip: Option<IpAddr>,
}

/// Start of an upgrade request, from the edge: a `GET` that asked to
/// switch to [`Self::upgrade`], without a body. The agent answers with a
/// [`ResponseHead`]. A 101 switches the stream: from then on it carries
/// the upgraded connection's bytes as they are, both ways, no more frames;
/// each side finishes its half once its peer closed that way, a reset
/// aborts. Any other status is a response as usual
/// (`Data`…, `End`), and the edge sends nothing more.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpgradeHead {
    pub request: RequestHead,
    /// The protocol asked for (the `Upgrade` field), e.g. `websocket`.
    pub upgrade: String,
}

/// Start of a response, from the agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponseHead {
    pub status: u16,
    pub headers: Headers,
}

/// Why a request failed on the agent side.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ErrorCode {
    /// The origin service did not accept the connection. Before the
    /// response head: nothing of the request reached it, so the edge may
    /// send it to another agent; after: the body broke off.
    OriginUnreachable,
    /// The origin service did not answer in time.
    OriginTimeout,
    /// No ingress rule matched. Not sent: hypha's ingress always ends in a
    /// catch-all rule. Kept for the positional wire format.
    NoIngressMatch,
    /// The other side gave up on the request.
    Cancelled,
    /// A frame came in the wrong order or did not decode.
    Protocol,
    /// Anything else.
    Internal,
    /// The TLS handshake with an `https://` origin service failed.
    OriginTlsHandshake,
    /// The `https://` origin service's certificate did not pass the check.
    OriginTlsCertificate,
}

/// Ends a stream with an error instead of [`Frame::End`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamError {
    pub code: ErrorCode,
    pub message: String,
}

/// First frame of a relay connection's control stream, from the edge that
/// dialed ([`ALPN_RELAY`](crate::ALPN_RELAY)).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayHello {
    /// [`RELAY_VERSION`](crate::RELAY_VERSION); the peer refuses any
    /// other.
    pub version: u16,
    /// PoP of the edge that dialed (logs; the peer does not trust it for
    /// identity).
    pub pop: String,
    /// What the dialing edge can do, e.g.
    /// [`RELAY_FEATURE`](crate::RELAY_FEATURE).
    pub features: Vec<String>,
}

/// The tunnels a relay peer holds agent sessions of: its whole set, on the
/// control stream at once after [`RelayHello`] and again whenever it
/// changes. Also the answer to [`WhoHas`] (one entry or none).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Holders {
    /// PoP of the edge that holds them.
    pub pop: String,
    pub tunnels: Vec<Held>,
}

/// One tunnel in [`Holders`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Held {
    pub tunnel_id: Uuid,
    /// Distinct agents (connector IDs) with a session on that edge.
    pub connectors: u32,
    /// Agent sessions on that edge.
    pub sessions: u32,
}

/// First frame of a relayed request's stream, from the edge the visitor
/// reached; a [`RequestHead`] follows at once. The body comes only after
/// [`Frame::RelayAccepted`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayRequest {
    pub tunnel_id: Uuid,
    /// The visitor request's ID (`x-mycel-id`), for logs on both edges.
    pub request_id: String,
    /// How long the edge the visitor reached waits for the response head,
    /// in milliseconds: the holder waits as long (plus a little) before it
    /// gives up on its agent, whatever its own setting.
    pub response_timeout_ms: u64,
}

/// Why a relay peer did not take a relayed request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RelayRefuseCode {
    /// The peer holds no (usable) agent session of the tunnel.
    NoSession,
    /// A frame came in the wrong order or did not decode.
    Protocol,
    /// Anything else.
    Internal,
    /// The peer holds sessions of the tunnel but none could take the
    /// request in time (nothing reached an agent): try another, and give
    /// this peer a rest.
    Busy,
}

/// Answer of a relay peer to a [`RelayRequest`] it does not take.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayRefused {
    pub code: RelayRefuseCode,
    pub message: String,
}

/// Asks a relay peer whether it holds an agent session of a tunnel; the
/// answer is [`Holders`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WhoHas {
    pub tunnel_id: Uuid,
}

/// One frame on a tunnel stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    Hello(Hello),
    /// Right after `Hello`.
    Agent(AgentInfo),
    /// From the agent, after `Welcome`.
    Health(HealthReport),
    Welcome(Welcome),
    Reject(Reject),
    /// After `Welcome`, and whenever the list changes.
    Edges(EdgeList),
    Enroll(Enroll),
    Enrolled(Enrolled),
    /// From the agent, after `Welcome`.
    Renew(Renew),
    /// Answer to `Renew`.
    Renewed(Renewed),
    /// Answer to a refused `Renew`.
    RenewRefused(RenewRefused),
    RequestHead(RequestHead),
    /// Instead of `RequestHead`.
    UpgradeHead(UpgradeHead),
    ResponseHead(ResponseHead),
    /// A piece of a body.
    Data(Bytes),
    /// Trailer fields, after the last `Data`.
    Trailers(Headers),
    /// The body is complete.
    End,
    Error(StreamError),
    /// Relay control stream, from the edge that dialed.
    RelayHello(RelayHello),
    /// Relay control stream (and answer to `WhoHas`), from the peer.
    Holders(Holders),
    /// Start of a relayed request, before its `RequestHead`.
    Relay(RelayRequest),
    /// The peer took the relayed request: the body may follow.
    RelayAccepted,
    /// The peer did not take the relayed request; the stream ends.
    RelayRefused(RelayRefused),
    WhoHas(WhoHas),
}

impl Frame {
    /// Short name for logs and errors.
    pub fn name(&self) -> &'static str {
        match self {
            Frame::Hello(_) => "Hello",
            Frame::Agent(_) => "Agent",
            Frame::Health(_) => "Health",
            Frame::Welcome(_) => "Welcome",
            Frame::Reject(_) => "Reject",
            Frame::Edges(_) => "Edges",
            Frame::Enroll(_) => "Enroll",
            Frame::Enrolled(_) => "Enrolled",
            Frame::Renew(_) => "Renew",
            Frame::Renewed(_) => "Renewed",
            Frame::RenewRefused(_) => "RenewRefused",
            Frame::RequestHead(_) => "RequestHead",
            Frame::UpgradeHead(_) => "UpgradeHead",
            Frame::ResponseHead(_) => "ResponseHead",
            Frame::Data(_) => "Data",
            Frame::Trailers(_) => "Trailers",
            Frame::End => "End",
            Frame::Error(_) => "Error",
            Frame::RelayHello(_) => "RelayHello",
            Frame::Holders(_) => "Holders",
            Frame::Relay(_) => "Relay",
            Frame::RelayAccepted => "RelayAccepted",
            Frame::RelayRefused(_) => "RelayRefused",
            Frame::WhoHas(_) => "WhoHas",
        }
    }
}

mod kind {
    pub const HELLO: u8 = 0x01;
    pub const WELCOME: u8 = 0x02;
    pub const REJECT: u8 = 0x03;
    pub const ENROLL: u8 = 0x04;
    pub const ENROLLED: u8 = 0x05;
    pub const EDGES: u8 = 0x06;
    pub const AGENT: u8 = 0x07;
    pub const HEALTH: u8 = 0x08;
    pub const RENEW: u8 = 0x09;
    pub const RENEWED: u8 = 0x0a;
    pub const RENEW_REFUSED: u8 = 0x0b;
    pub const REQUEST_HEAD: u8 = 0x10;
    pub const RESPONSE_HEAD: u8 = 0x11;
    pub const DATA: u8 = 0x12;
    pub const TRAILERS: u8 = 0x13;
    pub const END: u8 = 0x14;
    pub const ERROR: u8 = 0x15;
    pub const UPGRADE_HEAD: u8 = 0x16;
    pub const RELAY_HELLO: u8 = 0x20;
    pub const HOLDERS: u8 = 0x21;
    pub const RELAY: u8 = 0x22;
    pub const RELAY_ACCEPTED: u8 = 0x23;
    pub const RELAY_REFUSED: u8 = 0x24;
    pub const WHO_HAS: u8 = 0x25;
}

/// Failure to read or write a frame.
#[derive(Debug, thiserror::Error)]
pub enum CodecError {
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error("unknown frame type {0:#04x}")]
    UnknownType(u8),
    #[error("frame of {0} bytes is larger than {MAX_FRAME}")]
    TooLarge(usize),
    #[error("malformed frame length")]
    Length,
    #[error("cannot decode {frame}: {source}")]
    Decode {
        frame: &'static str,
        source: postcard::Error,
    },
    #[error("cannot encode {frame}: {source}")]
    Encode {
        frame: &'static str,
        source: postcard::Error,
    },
}

impl From<CodecError> for io::Error {
    fn from(err: CodecError) -> Self {
        match err {
            CodecError::Io(err) => err,
            other => io::Error::new(io::ErrorKind::InvalidData, other),
        }
    }
}

/// [`Decoder`] and [`Encoder`] for [`Frame`]s.
#[derive(Debug, Default, Clone, Copy)]
pub struct FrameCodec;

impl Decoder for FrameCodec {
    type Item = Frame;
    type Error = CodecError;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Frame>, CodecError> {
        let Some(&kind) = src.first() else {
            return Ok(None);
        };
        let Some((len, len_bytes)) = read_varint(&src[1..])? else {
            return Ok(None);
        };
        if len > MAX_FRAME {
            return Err(CodecError::TooLarge(len));
        }
        let total = 1 + len_bytes + len;
        if src.len() < total {
            src.reserve(total - src.len());
            return Ok(None);
        }
        src.advance(1 + len_bytes);
        let payload = src.split_to(len).freeze();
        decode_payload(kind, payload).map(Some)
    }
}

impl Encoder<Frame> for FrameCodec {
    type Error = CodecError;

    fn encode(&mut self, frame: Frame, dst: &mut BytesMut) -> Result<(), CodecError> {
        let name = frame.name();
        let (kind, payload) = match frame {
            Frame::Hello(m) => (kind::HELLO, encode(name, &m)?),
            Frame::Agent(m) => (kind::AGENT, encode(name, &m)?),
            Frame::Health(m) => (kind::HEALTH, encode(name, &m)?),
            Frame::Welcome(m) => (kind::WELCOME, encode(name, &m)?),
            Frame::Reject(m) => (kind::REJECT, encode(name, &m)?),
            Frame::Edges(m) => (kind::EDGES, encode(name, &m)?),
            Frame::Enroll(m) => (kind::ENROLL, encode(name, &m)?),
            Frame::Enrolled(m) => (kind::ENROLLED, encode(name, &m)?),
            Frame::Renew(m) => (kind::RENEW, encode(name, &m)?),
            Frame::Renewed(m) => (kind::RENEWED, encode(name, &m)?),
            Frame::RenewRefused(m) => (kind::RENEW_REFUSED, encode(name, &m)?),
            Frame::RequestHead(m) => (kind::REQUEST_HEAD, encode(name, &m)?),
            Frame::UpgradeHead(m) => (kind::UPGRADE_HEAD, encode(name, &m)?),
            Frame::ResponseHead(m) => (kind::RESPONSE_HEAD, encode(name, &m)?),
            Frame::Data(bytes) => (kind::DATA, bytes),
            Frame::Trailers(m) => (kind::TRAILERS, encode(name, &m)?),
            Frame::End => (kind::END, Bytes::new()),
            Frame::Error(m) => (kind::ERROR, encode(name, &m)?),
            Frame::RelayHello(m) => (kind::RELAY_HELLO, encode(name, &m)?),
            Frame::Holders(m) => (kind::HOLDERS, encode(name, &m)?),
            Frame::Relay(m) => (kind::RELAY, encode(name, &m)?),
            Frame::RelayAccepted => (kind::RELAY_ACCEPTED, Bytes::new()),
            Frame::RelayRefused(m) => (kind::RELAY_REFUSED, encode(name, &m)?),
            Frame::WhoHas(m) => (kind::WHO_HAS, encode(name, &m)?),
        };
        if payload.len() > MAX_FRAME {
            return Err(CodecError::TooLarge(payload.len()));
        }
        dst.reserve(1 + 5 + payload.len());
        dst.put_u8(kind);
        write_varint(payload.len(), dst);
        dst.extend_from_slice(&payload);
        Ok(())
    }
}

fn encode<T: Serialize>(frame: &'static str, message: &T) -> Result<Bytes, CodecError> {
    postcard::to_stdvec(message)
        .map(Bytes::from)
        .map_err(|source| CodecError::Encode { frame, source })
}

fn decode<T: DeserializeOwned>(frame: &'static str, payload: &[u8]) -> Result<T, CodecError> {
    postcard::from_bytes(payload).map_err(|source| CodecError::Decode { frame, source })
}

fn decode_payload(kind: u8, payload: Bytes) -> Result<Frame, CodecError> {
    Ok(match kind {
        kind::HELLO => Frame::Hello(decode("Hello", &payload)?),
        kind::AGENT => Frame::Agent(decode("Agent", &payload)?),
        kind::HEALTH => Frame::Health(decode("Health", &payload)?),
        kind::WELCOME => Frame::Welcome(decode("Welcome", &payload)?),
        kind::REJECT => Frame::Reject(decode("Reject", &payload)?),
        kind::ENROLL => Frame::Enroll(decode("Enroll", &payload)?),
        kind::ENROLLED => Frame::Enrolled(decode("Enrolled", &payload)?),
        kind::EDGES => Frame::Edges(decode("Edges", &payload)?),
        kind::RENEW => Frame::Renew(decode("Renew", &payload)?),
        kind::RENEWED => Frame::Renewed(decode("Renewed", &payload)?),
        kind::RENEW_REFUSED => Frame::RenewRefused(decode("RenewRefused", &payload)?),
        kind::REQUEST_HEAD => Frame::RequestHead(decode("RequestHead", &payload)?),
        kind::UPGRADE_HEAD => Frame::UpgradeHead(decode("UpgradeHead", &payload)?),
        kind::RESPONSE_HEAD => Frame::ResponseHead(decode("ResponseHead", &payload)?),
        kind::DATA => Frame::Data(payload),
        kind::TRAILERS => Frame::Trailers(decode("Trailers", &payload)?),
        kind::END => Frame::End,
        kind::ERROR => Frame::Error(decode("Error", &payload)?),
        kind::RELAY_HELLO => Frame::RelayHello(decode("RelayHello", &payload)?),
        kind::HOLDERS => Frame::Holders(decode("Holders", &payload)?),
        kind::RELAY => Frame::Relay(decode("Relay", &payload)?),
        kind::RELAY_ACCEPTED => Frame::RelayAccepted,
        kind::RELAY_REFUSED => Frame::RelayRefused(decode("RelayRefused", &payload)?),
        kind::WHO_HAS => Frame::WhoHas(decode("WhoHas", &payload)?),
        other => return Err(CodecError::UnknownType(other)),
    })
}

/// Reads an unsigned LEB128 length. `None` if more bytes are needed.
fn read_varint(src: &[u8]) -> Result<Option<(usize, usize)>, CodecError> {
    let mut value = 0usize;
    for (i, &byte) in src.iter().enumerate().take(4) {
        value |= usize::from(byte & 0x7f) << (7 * i);
        if byte & 0x80 == 0 {
            return Ok(Some((value, i + 1)));
        }
    }
    // Four bytes hold 28 bits, far more than MAX_FRAME.
    if src.len() >= 4 {
        Err(CodecError::Length)
    } else {
        Ok(None)
    }
}

fn write_varint(mut value: usize, dst: &mut BytesMut) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            dst.put_u8(byte);
            return;
        }
        dst.put_u8(byte | 0x80);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(frame: Frame) {
        let mut buf = BytesMut::new();
        FrameCodec.encode(frame.clone(), &mut buf).unwrap();
        // Byte by byte: the decoder must wait for the whole frame.
        let bytes = buf.freeze();
        let mut src = BytesMut::new();
        for (i, &byte) in bytes.iter().enumerate() {
            src.put_u8(byte);
            let decoded = FrameCodec.decode(&mut src).unwrap();
            if i + 1 < bytes.len() {
                assert_eq!(decoded, None, "decoded early at byte {i}");
            } else {
                assert_eq!(decoded, Some(frame.clone()));
            }
        }
        assert!(src.is_empty());
    }

    #[test]
    fn every_frame_roundtrips() {
        roundtrip(Frame::Hello(Hello {
            version: 1,
            connector_id: Uuid::new_v4(),
            conn_index: 3,
            agent: "hypha 0.1.0".into(),
        }));
        roundtrip(Frame::Agent(AgentInfo {
            version: "0.1.0".into(),
            hostname: "web-1".into(),
            os: "linux".into(),
            arch: "x86_64".into(),
        }));
        roundtrip(Frame::Agent(AgentInfo::default()));
        roundtrip(Frame::Health(HealthReport::default()));
        roundtrip(Frame::Health(HealthReport {
            rules: vec![
                RuleHealth {
                    hostname: Some("*.example.com".into()),
                    path: Some("/api/*".into()),
                    healthy: false,
                },
                RuleHealth {
                    hostname: None,
                    path: None,
                    healthy: true,
                },
            ],
        }));
        roundtrip(Frame::Welcome(Welcome {
            pop: "pop-a".into(),
            session_id: Uuid::new_v4(),
        }));
        roundtrip(Frame::Reject(Reject {
            code: RejectCode::BadToken,
            reason: "token expired".into(),
        }));
        roundtrip(Frame::Edges(EdgeList::default()));
        roundtrip(Frame::Edges(EdgeList {
            edges: vec![
                EdgeInfo {
                    pop: "pop-c".into(),
                    address: "192.0.2.10:443".into(),
                    server_name: "pop-c.edge.example.com".into(),
                },
                EdgeInfo {
                    pop: "pop-b".into(),
                    address: "[2001:db8::10]:443".into(),
                    server_name: "pop-b.edge.example.com".into(),
                },
            ],
        }));
        roundtrip(Frame::Enroll(Enroll {
            token: "abc".into(),
            csr_der: vec![1, 2, 3],
        }));
        roundtrip(Frame::Enrolled(Enrolled {
            tunnel_id: Uuid::new_v4(),
            cert_der: vec![4; 700],
        }));
        roundtrip(Frame::Renew(Renew {
            id: 7,
            csr_der: vec![5; 300],
        }));
        roundtrip(Frame::Renewed(Renewed {
            id: 7,
            cert_der: vec![6; 700],
        }));
        roundtrip(Frame::RenewRefused(RenewRefused {
            id: 8,
            code: RejectCode::Busy,
            reason: "busy".into(),
        }));
        roundtrip(Frame::RequestHead(RequestHead {
            method: "GET".into(),
            scheme: "https".into(),
            authority: "app.example.com".into(),
            path: "/a?b=c".into(),
            headers: vec![("accept".into(), b"*/*".to_vec()), ("x".into(), vec![0xff])],
            client_ip: Some("2001:db8::1".parse().unwrap()),
        }));
        roundtrip(Frame::UpgradeHead(UpgradeHead {
            request: RequestHead {
                method: "GET".into(),
                scheme: "http".into(),
                authority: "app.example.com".into(),
                path: "/ws".into(),
                headers: vec![("sec-websocket-version".into(), b"13".to_vec())],
                client_ip: None,
            },
            upgrade: "websocket".into(),
        }));
        roundtrip(Frame::ResponseHead(ResponseHead {
            status: 204,
            headers: vec![],
        }));
        roundtrip(Frame::Data(Bytes::from(vec![7; 300])));
        roundtrip(Frame::Data(Bytes::new()));
        roundtrip(Frame::Trailers(vec![("grpc-status".into(), b"0".to_vec())]));
        roundtrip(Frame::End);
        roundtrip(Frame::Error(StreamError {
            code: ErrorCode::OriginUnreachable,
            message: "connection refused".into(),
        }));
        roundtrip(Frame::RelayHello(RelayHello {
            version: 1,
            pop: "pop-1".into(),
            features: vec!["relay/1".into()],
        }));
        roundtrip(Frame::Holders(Holders::default()));
        roundtrip(Frame::Holders(Holders {
            pop: "pop-2".into(),
            tunnels: vec![Held {
                tunnel_id: Uuid::new_v4(),
                connectors: 2,
                sessions: 4,
            }],
        }));
        roundtrip(Frame::Relay(RelayRequest {
            tunnel_id: Uuid::new_v4(),
            request_id: "00ff00ff00ff00ff".into(),
            response_timeout_ms: 30_000,
        }));
        roundtrip(Frame::RelayAccepted);
        roundtrip(Frame::RelayRefused(RelayRefused {
            code: RelayRefuseCode::NoSession,
            message: "no agent session".into(),
        }));
        roundtrip(Frame::RelayRefused(RelayRefused {
            code: RelayRefuseCode::Busy,
            message: "every session is busy".into(),
        }));
        roundtrip(Frame::WhoHas(WhoHas {
            tunnel_id: Uuid::new_v4(),
        }));
    }

    /// The `Hello` bytes on the wire stay as they are (postcard is
    /// positional).
    #[test]
    fn hello_wire_bytes_are_fixed() {
        let id = Uuid::from_u128(0x0102_0304_0506_0708_090a_0b0c_0d0e_0f10);
        let mut wire = vec![kind::HELLO, 25, 1, 16];
        wire.extend(1..=16u8);
        wire.extend([1, 5]);
        wire.extend(b"hypha");
        let hello = Hello {
            version: 1,
            connector_id: id,
            conn_index: 1,
            agent: "hypha".into(),
        };
        let mut buf = BytesMut::from(&wire[..]);
        assert_eq!(
            FrameCodec.decode(&mut buf).unwrap(),
            Some(Frame::Hello(hello.clone()))
        );
        let mut encoded = BytesMut::new();
        FrameCodec
            .encode(Frame::Hello(hello), &mut encoded)
            .unwrap();
        assert_eq!(&encoded[..], &wire[..]);
    }

    #[test]
    fn several_frames_in_one_buffer() {
        let mut buf = BytesMut::new();
        FrameCodec
            .encode(Frame::Data(Bytes::from_static(b"ab")), &mut buf)
            .unwrap();
        FrameCodec.encode(Frame::End, &mut buf).unwrap();
        assert_eq!(
            FrameCodec.decode(&mut buf).unwrap(),
            Some(Frame::Data(Bytes::from_static(b"ab")))
        );
        assert_eq!(FrameCodec.decode(&mut buf).unwrap(), Some(Frame::End));
        assert_eq!(FrameCodec.decode(&mut buf).unwrap(), None);
    }

    #[test]
    fn rejects_unknown_type_and_large_frames() {
        let mut buf = BytesMut::from(&[0x7e, 0x00][..]);
        assert!(matches!(
            FrameCodec.decode(&mut buf),
            Err(CodecError::UnknownType(0x7e))
        ));

        let mut buf = BytesMut::new();
        buf.put_u8(kind::DATA);
        write_varint(MAX_FRAME + 1, &mut buf);
        assert!(matches!(
            FrameCodec.decode(&mut buf),
            Err(CodecError::TooLarge(_))
        ));

        let mut buf = BytesMut::from(&[kind::DATA, 0x80, 0x80, 0x80, 0x80, 0x01][..]);
        assert!(matches!(
            FrameCodec.decode(&mut buf),
            Err(CodecError::Length)
        ));
    }

    #[test]
    fn health_follows_the_first_matching_rule() {
        let rule = |hostname: Option<&str>, path: Option<&str>, healthy| RuleHealth {
            hostname: hostname.map(Into::into),
            path: path.map(Into::into),
            healthy,
        };
        let report = HealthReport {
            rules: vec![
                rule(Some("App.example.com"), Some("/api/*"), false),
                rule(Some("app.example.com"), Some("/health"), true),
                rule(Some("*.example.com"), None, false),
                rule(None, None, true),
            ],
        };
        assert!(!report.healthy_for("app.example.com", "/api/x"));
        assert!(report.healthy_for("app.example.com", "/health"));
        assert!(!report.healthy_for("app.example.com", "/"));
        assert!(!report.healthy_for("www.example.com", "/api/x"));
        assert!(
            report.healthy_for("example.com", "/"),
            "*. needs a subdomain"
        );
        assert!(report.healthy_for("other.test", "/api/x"));
        assert!(HealthReport::default().healthy_for("a", "/"));
        assert!(!report.all_healthy());
        assert_eq!(report.rules[2].describe(), "*.example.com /*");
        assert_eq!(report.rules[3].describe(), "* /*");
    }

    /// Frame types are fixed on the wire: `Health`, `Renew`, `Renewed`,
    /// `RenewRefused` and `UpgradeHead` have types of their own, apart from
    /// the relay's.
    #[test]
    fn control_and_upgrade_frame_types() {
        let kind_of = |frame: Frame| {
            let mut buf = BytesMut::new();
            FrameCodec.encode(frame, &mut buf).unwrap();
            buf[0]
        };
        assert_eq!(kind_of(Frame::Health(HealthReport::default())), 0x08);
        let renew = Renew {
            id: 1,
            csr_der: vec![1],
        };
        assert_eq!(kind_of(Frame::Renew(renew)), 0x09);
        let renewed = Renewed {
            id: 1,
            cert_der: vec![1],
        };
        assert_eq!(kind_of(Frame::Renewed(renewed)), 0x0a);
        let refused = RenewRefused {
            id: 1,
            code: RejectCode::Busy,
            reason: String::new(),
        };
        assert_eq!(kind_of(Frame::RenewRefused(refused)), 0x0b);
        let request = RequestHead {
            method: "GET".into(),
            scheme: "http".into(),
            authority: "a".into(),
            path: "/".into(),
            headers: Vec::new(),
            client_ip: None,
        };
        let upgrade = UpgradeHead {
            request,
            upgrade: "websocket".into(),
        };
        assert_eq!(kind_of(Frame::UpgradeHead(upgrade)), 0x16);
    }

    #[test]
    fn varint_lengths() {
        for len in [0, 1, 127, 128, 16_383, 16_384, MAX_FRAME] {
            let mut buf = BytesMut::new();
            write_varint(len, &mut buf);
            assert_eq!(read_varint(&buf).unwrap(), Some((len, buf.len())));
        }
    }
}
