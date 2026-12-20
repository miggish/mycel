//! The private-origin guard (`[origins]`): which addresses `http://` and
//! `https://` origins may connect to. Checked on the URI host if it is an
//! address, on every DNS answer (refused ones are dropped, the rest are
//! tried) and on the connected peer as a last line of defence.

use std::{
    fmt,
    future::Future,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use http::Uri;
use hyper_util::{
    client::legacy::connect::{
        HttpConnector,
        dns::{GaiResolver, Name},
    },
    rt::TokioIo,
};
use mycel_api::types::addresses::{host_address, is_global};
use tokio::net::TcpStream;
use tower::Service;

use crate::config::{Cidr, OriginsConfig};

pub(crate) type BoxError = Box<dyn std::error::Error + Send + Sync>;
pub(crate) type BoxFuture<T> = Pin<Box<dyn Future<Output = Result<T, BoxError>> + Send>>;

/// The rules of `[origins]`.
#[derive(Debug, Clone)]
pub(crate) struct Policy {
    allow_private: bool,
    deny: Vec<Cidr>,
}

/// Why an address is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Why {
    /// Not global and `allow_private = false`.
    Private,
    /// In this `deny` network.
    Denied(Cidr),
}

impl fmt::Display for Why {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Private => f.write_str("not a public address"),
            Self::Denied(net) => write!(f, "in [origins] deny {net}"),
        }
    }
}

impl Policy {
    pub(crate) fn new(config: &OriginsConfig) -> Self {
        Self {
            allow_private: config.allow_private,
            deny: config.deny.clone(),
        }
    }

    /// Why `ip` is refused, if it is. IPv4-mapped IPv6 counts as the IPv4
    /// address.
    pub(crate) fn refusal(&self, ip: IpAddr) -> Option<Why> {
        let ip = ip.to_canonical();
        if let Some(net) = self.deny.iter().find(|net| net.contains(ip)) {
            return Some(Why::Denied(*net));
        }
        (!self.allow_private && !is_global(ip)).then_some(Why::Private)
    }

    /// The DNS answers for `host` that may be used; refused if there were
    /// answers but none is left.
    pub(crate) fn filter(
        &self,
        host: &str,
        addrs: impl IntoIterator<Item = SocketAddr>,
    ) -> Result<Vec<SocketAddr>, Refused> {
        let mut kept = Vec::new();
        let mut dropped = Vec::new();
        for addr in addrs {
            match self.refusal(addr.ip()) {
                None => kept.push(addr),
                Some(why) => dropped.push((addr.ip(), why)),
            }
        }
        if kept.is_empty() && !dropped.is_empty() {
            let list: Vec<String> = dropped
                .iter()
                .map(|(ip, why)| format!("{ip} ({why})"))
                .collect();
            return Err(Refused(format!(
                "origin {host} has no allowed address: {}",
                list.join(", ")
            )));
        }
        Ok(kept)
    }
}

/// A connection the policy does not allow; the fetch maps it to its own
/// error page.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub(crate) struct Refused(String);

impl Refused {
    fn address(ip: IpAddr, why: Why) -> Self {
        Self(format!("origin address {ip} is not allowed ({why})"))
    }

    #[cfg(test)]
    pub(crate) fn from_test(message: &str) -> Self {
        Self(message.to_owned())
    }

    fn peer(ip: IpAddr, why: Why) -> Self {
        Self(format!(
            "connected to {ip}, which is not allowed ({why}); closed"
        ))
    }
}

/// getaddrinfo, minus the refused answers.
#[derive(Clone)]
pub(crate) struct GuardedResolver {
    inner: GaiResolver,
    policy: Arc<Policy>,
}

impl Service<Name> for GuardedResolver {
    type Response = std::vec::IntoIter<SocketAddr>;
    type Error = BoxError;
    type Future = BoxFuture<Self::Response>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), BoxError>> {
        self.inner.poll_ready(cx).map_err(Into::into)
    }

    fn call(&mut self, name: Name) -> Self::Future {
        let policy = self.policy.clone();
        let host = name.as_str().to_owned();
        let lookup = self.inner.call(name);
        Box::pin(async move {
            let addrs = lookup.await?;
            Ok(policy.filter(&host, addrs)?.into_iter())
        })
    }
}

/// TCP to origins under the policy; https wraps it in TLS.
#[derive(Clone)]
pub(crate) struct GuardedConnector {
    inner: HttpConnector<GuardedResolver>,
    policy: Arc<Policy>,
}

impl GuardedConnector {
    pub(crate) fn new(policy: Policy, connect_timeout: Duration) -> Self {
        let policy = Arc::new(policy);
        Self::with_policies(policy.clone(), policy, connect_timeout)
    }

    /// The resolver's policy apart from the one on literals and peers
    /// (tests of the peer check).
    fn with_policies(
        resolver: Arc<Policy>,
        policy: Arc<Policy>,
        connect_timeout: Duration,
    ) -> Self {
        let mut inner = HttpConnector::new_with_resolver(GuardedResolver {
            inner: GaiResolver::new(),
            policy: resolver,
        });
        inner.set_connect_timeout(Some(connect_timeout));
        inner.set_nodelay(true);
        // https URIs too (the TLS connector checks the scheme).
        inner.enforce_http(false);
        Self { inner, policy }
    }
}

impl Service<Uri> for GuardedConnector {
    type Response = TokioIo<TcpStream>;
    type Error = BoxError;
    type Future = BoxFuture<Self::Response>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), BoxError>> {
        self.inner.poll_ready(cx).map_err(Into::into)
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        // HttpConnector skips the resolver for addresses it parses itself.
        if let Some(ip) = uri.host().and_then(host_address)
            && let Some(why) = self.policy.refusal(ip)
        {
            return Box::pin(std::future::ready(Err(Refused::address(ip, why).into())));
        }
        let policy = self.policy.clone();
        let connecting = self.inner.call(uri);
        Box::pin(async move {
            let io = connecting.await?;
            let peer = io.inner().peer_addr()?.ip();
            if let Some(why) = policy.refusal(peer) {
                return Err(Refused::peer(peer, why).into());
            }
            Ok(io)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(allow_private: bool, deny: &[&str]) -> Policy {
        Policy::new(&OriginsConfig {
            allow_private,
            deny: deny.iter().map(|d| d.parse().unwrap()).collect(),
        })
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn decisions() {
        let open = policy(true, &[]);
        for addr in ["127.0.0.1", "10.0.0.1", "::1", "8.8.8.8", "fe80::1"] {
            assert_eq!(open.refusal(ip(addr)), None, "{addr}");
        }

        let strict = policy(false, &[]);
        for addr in [
            "127.0.0.1",
            "10.0.0.1",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:192.168.0.1",
            "169.254.169.254",
            "fd00::1",
            "0.0.0.0",
        ] {
            assert_eq!(strict.refusal(ip(addr)), Some(Why::Private), "{addr}");
        }
        for addr in ["8.8.8.8", "::ffff:8.8.8.8", "2606:4700:4700::1111"] {
            assert_eq!(strict.refusal(ip(addr)), None, "{addr}");
        }

        // deny applies whatever allow_private says, to mapped addresses too.
        let deny = policy(true, &["127.0.0.0/8", "2001:db8::/32", "203.0.113.0/24"]);
        let net = |s: &str| Why::Denied(s.parse().unwrap());
        assert_eq!(deny.refusal(ip("127.0.0.1")), Some(net("127.0.0.0/8")));
        assert_eq!(
            deny.refusal(ip("::ffff:127.0.0.1")),
            Some(net("127.0.0.0/8"))
        );
        assert_eq!(deny.refusal(ip("2001:db8::1")), Some(net("2001:db8::/32")));
        assert_eq!(deny.refusal(ip("10.0.0.1")), None);
        assert_eq!(deny.refusal(ip("::1")), None);
        let both = policy(false, &["8.8.8.0/24"]);
        assert_eq!(both.refusal(ip("8.8.8.8")), Some(net("8.8.8.0/24")));
        assert_eq!(both.refusal(ip("10.0.0.1")), Some(Why::Private));
        assert_eq!(both.refusal(ip("1.1.1.1")), None);
        let mapped = policy(true, &["::ffff:10.0.0.0/104"]);
        assert!(mapped.refusal(ip("10.1.2.3")).is_some());
    }

    #[test]
    fn mixed_answers() {
        let strict = policy(false, &[]);
        let addr = |s: &str| SocketAddr::new(ip(s), 443);
        let kept = strict
            .filter(
                "mixed.test",
                [
                    addr("127.0.0.1"),
                    addr("8.8.8.8"),
                    addr("::1"),
                    addr("2606:4700::1"),
                ],
            )
            .unwrap();
        assert_eq!(kept, [addr("8.8.8.8"), addr("2606:4700::1")]);

        let err = strict
            .filter("localhost", [addr("127.0.0.1"), addr("::1")])
            .unwrap_err()
            .to_string();
        assert!(err.contains("localhost"), "{err}");
        assert!(err.contains("127.0.0.1 (not a public address)"), "{err}");
        assert!(err.contains("::1"), "{err}");

        // No answers is the resolver's problem, not a refusal.
        assert_eq!(strict.filter("empty.test", []).unwrap(), []);
        assert_eq!(
            policy(true, &[]).filter("x", [addr("127.0.0.1")]).unwrap(),
            [addr("127.0.0.1")]
        );
    }

    #[tokio::test]
    async fn peer_check() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                drop(tcp);
            }
        });
        let uri: Uri = format!("http://localhost:{port}/").parse().unwrap();
        let timeout = Duration::from_secs(5);

        // The resolver lets loopback through; the peer check stops it.
        let mut connector = GuardedConnector::with_policies(
            Arc::new(policy(true, &[])),
            Arc::new(policy(false, &[])),
            timeout,
        );
        let err = connector.call(uri.clone()).await.err().unwrap();
        let refused = err.downcast_ref::<Refused>().expect("a refusal");
        assert!(
            refused.to_string().starts_with("connected to "),
            "{refused}"
        );

        let mut open = GuardedConnector::new(policy(true, &[]), timeout);
        assert!(open.call(uri).await.is_ok());
    }
}
