//! Talking to one server: signed updates and plain queries, over UDP (sent
//! up to three times) or TCP when the answer does not fit.

use std::{net::SocketAddr, time::Duration};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
};
use tracing::debug;

use super::{
    Builder, CLASS_IN, CLASS_NONE, FLAG_QR, FLAG_RD, Message, OPCODE_UPDATE, TYPE_SOA, TYPE_TXT,
    rcode_name,
    tsig::{self, Key},
    txt_rdata,
};

/// How long to wait for the answer to each UDP try, and for a whole TCP exchange.
const TRY_TIMEOUT: Duration = Duration::from_secs(3);
const UDP_TRIES: usize = 3;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct DnsError(pub String);

/// One change to a TXT record set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    /// Adds a value (a value that is there already stays once).
    Add {
        name: String,
        value: String,
        ttl: u32,
    },
    /// Deletes exactly this value; other values stay.
    Delete { name: String, value: String },
}

/// Sends updates for one zone to its primary, signed with a TSIG key.
#[derive(Debug, Clone)]
pub struct Client {
    /// `host:port`.
    server: String,
    zone: String,
    key: Key,
    tcp: bool,
}

impl Client {
    pub fn new(server: &str, zone: &str, key: Key) -> Self {
        Self {
            server: server.to_owned(),
            zone: super::normalize(zone),
            key,
            tcp: false,
        }
    }

    /// Updates over TCP only (tests; servers that take no UDP updates).
    pub fn tcp(mut self, tcp: bool) -> Self {
        self.tcp = tcp;
        self
    }

    pub fn zone(&self) -> &str {
        &self.zone
    }

    /// Applies `changes` in one UPDATE message (all or nothing).
    pub async fn update(&self, changes: &[Change]) -> Result<(), DnsError> {
        let id = rand::random();
        let mut message = Builder::new(id, OPCODE_UPDATE).question(&self.zone, TYPE_SOA, CLASS_IN);
        for change in changes {
            message = match change {
                Change::Add { name, value, ttl } => {
                    message.update(name, TYPE_TXT, CLASS_IN, *ttl, &txt_rdata(value))
                }
                Change::Delete { name, value } => {
                    message.update(name, TYPE_TXT, CLASS_NONE, 0, &txt_rdata(value))
                }
            };
        }
        let now = now();
        let (request, mac) = tsig::sign(&message.finish(), &self.key, None, now, 0, &[]);
        let addr = resolve(&self.server).await?;
        let answer = exchange(addr, &request, self.tcp).await?;
        let parsed = parse_answer(&answer, id, &self.server)?;
        let context = || format!("DNS update of {} at {}", self.zone, self.server);
        match parsed.tsig() {
            Some((_, tsig)) if tsig.error != 0 => {
                return Err(DnsError(format!(
                    "{}: {}",
                    context(),
                    self.tsig_problem(tsig.error, tsig.server_time(), now)
                )));
            }
            Some((record, tsig)) => {
                tsig::verify(
                    &answer,
                    record.offset,
                    tsig,
                    &record.name,
                    &self.key,
                    Some(&mac),
                    now,
                )
                .map_err(|invalid| {
                    DnsError(format!(
                        "{}: the answer's TSIG signature does not verify ({invalid:?})",
                        context()
                    ))
                })?;
            }
            // An unsigned answer is accepted, as BIND's nsupdate and lego do; a signed one
            // must verify.
            None => debug!(server = %self.server, "DNS update answer is not signed"),
        }
        match parsed.rcode() {
            0 => Ok(()),
            rcode => Err(DnsError(format!(
                "{}: {}",
                context(),
                self.rcode_problem(rcode)
            ))),
        }
    }

    fn tsig_problem(&self, error: u16, server_time: Option<u64>, now: u64) -> String {
        let key = format!("{} ({})", self.key.name(), self.key.algorithm().name());
        match error {
            tsig::BADKEY => format!("the server does not know the TSIG key {key} (BADKEY)"),
            tsig::BADSIG => {
                format!(
                    "the server says the signature with {key} is wrong: check the secret (BADSIG)"
                )
            }
            tsig::BADTIME => format!(
                "the clocks differ: server {}, here {now} (BADTIME): check NTP on both",
                server_time.map_or_else(|| "unknown".into(), |t| t.to_string())
            ),
            other => format!("TSIG error {other} ({})", rcode_name(other)),
        }
    }

    fn rcode_problem(&self, rcode: u16) -> String {
        let key = self.key.name();
        let name = rcode_name(rcode);
        match rcode {
            5 => format!(
                "the server refused it ({name}): may key {key} update TXT records in {}? (BIND: \
                 update-policy / allow-update)",
                self.zone
            ),
            9 => format!(
                "the server is not authoritative for {} or does not take key {key} ({name})",
                self.zone
            ),
            10 => format!("a name is not in zone {} ({name})", self.zone),
            2 => format!("the server failed ({name})"),
            4 => format!("the server does not take dynamic updates ({name})"),
            _ => format!("the server answered {name} ({rcode})"),
        }
    }
}

/// Asks `server` one question; `recursion` sets RD (for resolvers).
pub async fn query(
    server: SocketAddr,
    name: &str,
    rtype: u16,
    recursion: bool,
) -> Result<Message, DnsError> {
    let id = rand::random();
    let flags = if recursion { FLAG_RD } else { 0 };
    let request = Builder::new(id, flags)
        .question(name, rtype, CLASS_IN)
        .finish();
    let answer = exchange(server, &request, false).await?;
    parse_answer(&answer, id, &server.to_string())
}

fn parse_answer(answer: &[u8], id: u16, server: &str) -> Result<Message, DnsError> {
    let parsed = Message::parse(answer)
        .map_err(|err| DnsError(format!("DNS server {server}: bad answer: {err}")))?;
    if parsed.id != id || parsed.flags & FLAG_QR == 0 {
        return Err(DnsError(format!(
            "DNS server {server}: answer does not match the question"
        )));
    }
    Ok(parsed)
}

/// The first address of `host:port`.
pub async fn resolve(server: &str) -> Result<SocketAddr, DnsError> {
    tokio::net::lookup_host(server)
        .await
        .map_err(|err| DnsError(format!("DNS server {server}: {err}")))?
        .next()
        .ok_or_else(|| DnsError(format!("DNS server {server}: no address")))
}

/// Sends `request` and returns the answer: UDP first (unless `tcp`), TCP
/// when the UDP answer is truncated.
async fn exchange(server: SocketAddr, request: &[u8], tcp: bool) -> Result<Vec<u8>, DnsError> {
    let fail = |err: std::io::Error| DnsError(format!("DNS server {server}: {err}"));
    if !tcp {
        let answer = udp(server, request).await.map_err(fail)?;
        if Message::parse(&answer).is_ok_and(|m| !m.truncated()) {
            return Ok(answer);
        }
    }
    tokio::time::timeout(TRY_TIMEOUT, tcp_exchange(server, request))
        .await
        .map_err(|_| DnsError(format!("DNS server {server}: no answer over TCP")))?
        .map_err(fail)
}

async fn udp(server: SocketAddr, request: &[u8]) -> std::io::Result<Vec<u8>> {
    let local: SocketAddr = if server.is_ipv4() {
        "0.0.0.0:0".parse().unwrap()
    } else {
        "[::]:0".parse().unwrap()
    };
    let socket = UdpSocket::bind(local).await?;
    socket.connect(server).await?;
    let mut buf = vec![0; 65_535];
    for _ in 0..UDP_TRIES {
        socket.send(request).await?;
        let deadline = tokio::time::Instant::now() + TRY_TIMEOUT;
        // Skip stray datagrams (another ID) until the deadline.
        while let Ok(received) = tokio::time::timeout_at(deadline, socket.recv(&mut buf)).await {
            let n = received?;
            if n >= 2 && buf[..2] == request[..2] {
                return Ok(buf[..n].to_vec());
            }
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::TimedOut,
        format!("no answer over UDP after {UDP_TRIES} tries"),
    ))
}

async fn tcp_exchange(server: SocketAddr, request: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut stream = TcpStream::connect(server).await?;
    let mut framed = Vec::with_capacity(request.len() + 2);
    framed.extend((request.len() as u16).to_be_bytes());
    framed.extend(request);
    stream.write_all(&framed).await?;
    let len = stream.read_u16().await? as usize;
    let mut answer = vec![0; len];
    stream.read_exact(&mut answer).await?;
    Ok(answer)
}

fn now() -> u64 {
    u64::try_from(crate::store::now()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::tsig::Algorithm;

    #[test]
    fn problems_read_well() {
        let client = Client::new(
            "192.0.2.1:53",
            "acme.example.net.",
            Key::new("k", Algorithm::HmacSha256, b"s"),
        );
        assert_eq!(client.zone(), "acme.example.net");
        assert!(client.rcode_problem(5).contains("REFUSED"));
        assert!(client.rcode_problem(5).contains("acme.example.net"));
        assert!(
            client
                .tsig_problem(tsig::BADTIME, Some(100), 900)
                .contains("server 100, here 900")
        );
        assert!(
            client
                .tsig_problem(tsig::BADKEY, None, 0)
                .contains("k (hmac-sha256)")
        );
    }
}
