//! DNS-01 for wildcard names, through CNAME delegation (as acme-dns does):
//! Mycel writes challenge TXT records into one zone of its own over RFC
//! 2136, and whoever runs the DNS of `example.com` points
//! `_acme-challenge.example.com` there with a CNAME, once. The CA follows
//! the CNAME; Mycel never needs credentials for its users' zones.
//!
//! Every base name B (the `example.com` of `*.example.com`) has a fixed
//! record in the zone: `<label>.<zone>`, the label being the first 32 hex
//! digits of SHA-256(B) (B lowercase, without trailing dot). `*.B` and B
//! share it, so an order for both puts two values there.

use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use mycel_api::types::Dns01Delegation;
use sha2::{Digest, Sha256};
use tracing::{info, warn};

use crate::{
    config::Dns01Config,
    dns::{self, Change, DnsError, Rdata, TYPE_CNAME, TYPE_NS, TYPE_TXT, tsig::Key},
};

/// TTL of the challenge records.
const TXT_TTL: u32 = 60;
/// Interval between propagation checks.
const PROPAGATION_POLL: Duration = Duration::from_secs(2);
/// When the zone's nameservers are unknown: the wait before the CA looks.
const BLIND_WAIT: Duration = Duration::from_secs(10);

/// The label of base name `base` in the challenge zone.
pub fn label(base: &str) -> String {
    let digest = Sha256::digest(dns::normalize(base).as_bytes());
    digest[..16].iter().map(|b| format!("{b:02x}")).collect()
}

/// `_acme-challenge.<base>`: where the CA looks.
pub fn challenge_name(base: &str) -> String {
    format!("_acme-challenge.{}", dns::normalize(base))
}

/// The CNAMEs that `hostnames` need with challenge zone `zone`: one per
/// wildcard name, in order.
pub fn delegations(hostnames: &[String], zone: &str) -> Vec<Dns01Delegation> {
    let zone = dns::normalize(zone);
    let mut out: Vec<Dns01Delegation> = Vec::new();
    for base in hostnames.iter().filter_map(|h| h.strip_prefix("*.")) {
        let name = challenge_name(base);
        if out.iter().all(|d| d.name != name) {
            out.push(Dns01Delegation {
                name,
                target: format!("{}.{zone}", label(base)),
            });
        }
    }
    out
}

/// Writes and removes challenge records in the zone, and checks the
/// delegations.
#[derive(Debug)]
pub struct Dns01 {
    client: dns::Client,
    resolver: Option<String>,
    nameservers: Vec<String>,
    propagation_timeout: Duration,
}

impl Dns01 {
    /// Reads the TSIG secret; fails when the file is missing, open to
    /// others or not base64.
    pub fn new(config: &Dns01Config) -> Result<Self, String> {
        let key = Key::from_file(
            &config.tsig_key,
            config.algorithm()?,
            &config.tsig_secret_file,
        )
        .map_err(|err| format!("[acme.dns01] {err}"))?;
        Ok(Self {
            client: dns::Client::new(&config.server, &config.zone, key),
            resolver: config.resolver.clone(),
            nameservers: config.nameservers.clone(),
            propagation_timeout: config.propagation_timeout(),
        })
    }

    pub fn zone(&self) -> &str {
        self.client.zone()
    }

    /// The record of base name `base` in the zone.
    pub fn record_name(&self, base: &str) -> String {
        format!("{}.{}", label(base), self.client.zone())
    }

    async fn resolver(&self) -> Result<SocketAddr, String> {
        match &self.resolver {
            Some(resolver) => dns::resolve(resolver).await.map_err(|err| err.to_string()),
            None => system_resolver().ok_or_else(|| {
                "no nameserver in /etc/resolv.conf: set [acme.dns01] resolver".into()
            }),
        }
    }

    /// Whether `_acme-challenge.<base>` is a CNAME to its record; if not,
    /// what to tell the site's owner.
    pub async fn delegated(&self, base: &str) -> Result<(), String> {
        let name = challenge_name(base);
        let target = self.record_name(base);
        let missing = |found: &str| format!("DNS-01 needs {name} CNAME {target} ({found})");
        let resolver = self.resolver().await.map_err(|err| missing(&err))?;
        let answer = dns::query(resolver, &name, TYPE_CNAME, true)
            .await
            .map_err(|err| missing(&err.to_string()))?;
        let found = answer.answers.iter().find_map(|r| match &r.data {
            Rdata::Name(found) if r.rtype == TYPE_CNAME && r.name == name => Some(found),
            _ => None,
        });
        match found {
            Some(found) if *found == target => Ok(()),
            Some(found) => Err(missing(&format!("it points to {found}"))),
            None if answer.rcode() == 0 || answer.rcode() == 3 => Err(missing("not there yet")),
            None => Err(missing(&format!(
                "the resolver answered {}",
                dns::rcode_name(answer.rcode())
            ))),
        }
    }

    /// Adds the challenge values: (record name, value).
    pub async fn add(&self, values: &[(String, String)]) -> Result<(), DnsError> {
        let changes: Vec<Change> = values
            .iter()
            .map(|(name, value)| Change::Add {
                name: name.clone(),
                value: value.clone(),
                ttl: TXT_TTL,
            })
            .collect();
        self.client.update(&changes).await
    }

    /// Removes exactly these values; others at the same names stay.
    pub async fn remove(&self, values: &[(String, String)]) -> Result<(), DnsError> {
        let changes: Vec<Change> = values
            .iter()
            .map(|(name, value)| Change::Delete {
                name: name.clone(),
                value: value.clone(),
            })
            .collect();
        self.client.update(&changes).await
    }

    /// Waits until every nameserver of the zone answers with all `values`
    /// (at most the propagation timeout; then the CA is asked anyway).
    pub async fn wait_propagated(&self, values: &[(String, String)]) {
        let mut wanted: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for (name, value) in values {
            wanted.entry(name).or_default().push(value);
        }
        let mut pending = self.nameservers().await;
        if pending.is_empty() {
            warn!(zone = %self.client.zone(), wait_s = BLIND_WAIT.as_secs(),
                "DNS-01: cannot tell the zone's nameservers; waiting instead");
            tokio::time::sleep(BLIND_WAIT).await;
            return;
        }
        let deadline = tokio::time::Instant::now() + self.propagation_timeout;
        loop {
            let mut behind = Vec::new();
            for (server, addrs) in pending {
                if !has_all(&addrs, &wanted).await {
                    behind.push((server, addrs));
                }
            }
            pending = behind;
            if pending.is_empty() {
                return;
            }
            if tokio::time::Instant::now() >= deadline {
                let names: Vec<&str> = pending.iter().map(|(s, _)| s.as_str()).collect();
                warn!(zone = %self.client.zone(), nameservers = ?names,
                    "DNS-01: records not on every nameserver in time; asking the CA anyway");
                return;
            }
            tokio::time::sleep(PROPAGATION_POLL).await;
        }
    }

    /// The servers to check: `nameservers`, or the zone's NS records (port
    /// 53), each with its addresses.
    async fn nameservers(&self) -> Vec<(String, Vec<SocketAddr>)> {
        let endpoints: Vec<String> = if self.nameservers.is_empty() {
            match self.zone_ns().await {
                Ok(names) => names.into_iter().map(|n| format!("{n}:53")).collect(),
                Err(err) => {
                    warn!(zone = %self.client.zone(), "DNS-01: no NS records: {err}");
                    return Vec::new();
                }
            }
        } else {
            self.nameservers.clone()
        };
        let mut out = Vec::new();
        for endpoint in endpoints {
            let found = tokio::net::lookup_host(endpoint.as_str())
                .await
                .map(|addrs| addrs.collect::<Vec<_>>());
            match found {
                Ok(addrs) => out.push((endpoint, addrs)),
                Err(err) => warn!("DNS-01: nameserver {endpoint}: {err}"),
            }
        }
        out
    }

    async fn zone_ns(&self) -> Result<Vec<String>, String> {
        let resolver = self.resolver().await?;
        let answer = dns::query(resolver, self.client.zone(), TYPE_NS, true)
            .await
            .map_err(|err| err.to_string())?;
        let names: Vec<String> = answer
            .answers
            .iter()
            .filter(|r| r.rtype == TYPE_NS)
            .filter_map(|r| match &r.data {
                Rdata::Name(name) => Some(name.clone()),
                _ => None,
            })
            .collect();
        if names.is_empty() {
            return Err(format!(
                "the resolver answered {} with no NS records",
                dns::rcode_name(answer.rcode())
            ));
        }
        info!(zone = %self.client.zone(), nameservers = ?names, "DNS-01: checking the zone's nameservers");
        Ok(names)
    }
}

/// Whether one of `addrs` answers every wanted name with all its values.
async fn has_all(addrs: &[SocketAddr], wanted: &BTreeMap<&str, Vec<&str>>) -> bool {
    'addrs: for &addr in addrs {
        for (name, values) in wanted {
            let Ok(answer) = dns::query(addr, name, TYPE_TXT, false).await else {
                continue 'addrs;
            };
            let have: Vec<&str> = answer
                .answers
                .iter()
                .filter_map(|r| match &r.data {
                    Rdata::Txt(text) if r.name == *name => Some(text.as_str()),
                    _ => None,
                })
                .collect();
            if !values.iter().all(|v| have.contains(v)) {
                continue 'addrs;
            }
        }
        return true;
    }
    false
}

/// The first nameserver in /etc/resolv.conf, port 53.
fn system_resolver() -> Option<SocketAddr> {
    let text = std::fs::read_to_string("/etc/resolv.conf").ok()?;
    resolv_conf_nameserver(&text)
}

fn resolv_conf_nameserver(text: &str) -> Option<SocketAddr> {
    text.lines().find_map(|line| {
        let mut words = line.split_whitespace();
        if words.next() != Some("nameserver") {
            return None;
        }
        // A scope (`fe80::1%eth0`) is left out: link-local resolvers need
        // `resolver` in the configuration.
        let ip: IpAddr = words.next()?.parse().ok()?;
        Some(SocketAddr::new(ip, 53))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_and_delegations() {
        // printf %s example.com | sha256sum | cut -c1-32
        assert_eq!(label("example.com"), "a379a6f6eeafb9a55e378c118034e275");
        assert_eq!(label("Example.COM."), label("example.com"));
        assert_eq!(
            challenge_name("Blog.Example.com"),
            "_acme-challenge.blog.example.com"
        );
        let hostnames: Vec<String> = [
            "example.com",
            "*.example.com",
            "www.example.org",
            "*.blog.example.com",
        ]
        .map(String::from)
        .to_vec();
        assert_eq!(
            delegations(&hostnames, "Acme.Example.NET."),
            [
                Dns01Delegation {
                    name: "_acme-challenge.example.com".into(),
                    target: "a379a6f6eeafb9a55e378c118034e275.acme.example.net".into(),
                },
                Dns01Delegation {
                    name: "_acme-challenge.blog.example.com".into(),
                    target: format!("{}.acme.example.net", label("blog.example.com")),
                },
            ]
        );
        assert!(delegations(&hostnames[..1], "acme.example.net").is_empty());
    }

    #[test]
    fn resolv_conf() {
        let text = "# generated\nsearch example.com\nnameserver fe80::1%eth0\nnameserver \
                    192.0.2.53\nnameserver 2001:db8::53\n";
        assert_eq!(
            resolv_conf_nameserver(text),
            Some("192.0.2.53:53".parse().unwrap())
        );
        assert_eq!(resolv_conf_nameserver("options ndots:2\n"), None);
    }
}
