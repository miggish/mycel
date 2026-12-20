//! Dialing an edge by name: every address the name resolves to, one after
//! the other, until one completes the QUIC handshake.
//!
//! An edge that agents reach over IPv4 and IPv6 advertises a name with A and
//! AAAA records. An agent on an IPv6-only (or IPv4-only) host then gets
//! addresses it cannot reach among those it can, in any order; it takes the
//! first that answers.

use std::{fmt, future::Future, net::SocketAddr, time::Duration};

use crate::credentials;

/// How long an address gets while more are left. A QUIC handshake to an
/// address the host cannot reach (another family, no route, a firewall)
/// does not fail, it only times out.
pub(crate) const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(3);

/// The order to try `resolved` in: as resolved (getaddrinfo sorts them),
/// starting at `start` (wrapping around), and `preferred`, the address that
/// worked last, first while it is still among them.
pub(crate) fn order(
    resolved: Vec<SocketAddr>,
    start: usize,
    preferred: Option<SocketAddr>,
) -> Vec<SocketAddr> {
    let mut addrs: Vec<SocketAddr> = Vec::with_capacity(resolved.len());
    for addr in resolved {
        if !addrs.contains(&addr) {
            addrs.push(addr);
        }
    }
    if !addrs.is_empty() {
        let len = addrs.len();
        addrs.rotate_left(start % len);
    }
    if let Some(preferred) = preferred
        && let Some(at) = addrs.iter().position(|addr| *addr == preferred)
    {
        let preferred = addrs.remove(at);
        addrs.insert(0, preferred);
    }
    addrs
}

/// Runs `attempt` on `addrs` in order until one succeeds. An attempt gets
/// `timeout` while more addresses are left, `last_timeout` on the last one
/// (so a single address gets the long one). The error names every address
/// and why it failed.
pub(crate) async fn first_that_connects<T, E, Fut>(
    addrs: &[SocketAddr],
    timeout: Duration,
    last_timeout: Duration,
    mut attempt: impl FnMut(SocketAddr) -> Fut,
) -> Result<(SocketAddr, T), String>
where
    Fut: Future<Output = Result<T, E>>,
    E: fmt::Display,
{
    let mut failed = Vec::with_capacity(addrs.len());
    for (at, &addr) in addrs.iter().enumerate() {
        let limit = if at + 1 == addrs.len() {
            last_timeout
        } else {
            timeout
        };
        match tokio::time::timeout(limit, attempt(addr)).await {
            Ok(Ok(connected)) => return Ok((addr, connected)),
            Ok(Err(err)) => failed.push(format!("{addr}: {err}")),
            Err(_) => failed.push(format!("{addr}: no handshake in time")),
        }
    }
    if failed.is_empty() {
        return Err("no address".into());
    }
    Err(failed.join("; "))
}

/// A QUIC connection to the first of `addrs` that completes the handshake,
/// with the address and the endpoint it runs on (keep it as long as the
/// connection).
pub(crate) async fn quic(
    client: &quinn::ClientConfig,
    addrs: &[SocketAddr],
    server_name: &str,
    last_timeout: Duration,
) -> Result<(SocketAddr, quinn::Endpoint, quinn::Connection), String> {
    let (addr, (endpoint, conn)) =
        first_that_connects(addrs, ATTEMPT_TIMEOUT, last_timeout, |addr| async move {
            // Fails right away on a host without this address family.
            let endpoint = credentials::client_endpoint(addr).map_err(|err| err.to_string())?;
            let conn = endpoint
                .connect_with(client.clone(), addr, server_name)
                .map_err(|err| err.to_string())?
                .await
                .map_err(|err| err.to_string())?;
            Ok::<_, String>((endpoint, conn))
        })
        .await?;
    Ok((addr, endpoint, conn))
}

#[cfg(test)]
mod tests {
    use std::{
        sync::{Arc, Mutex},
        time::Instant,
    };

    use super::*;

    fn addrs(list: &[&str]) -> Vec<SocketAddr> {
        list.iter().map(|addr| addr.parse().unwrap()).collect()
    }

    #[test]
    fn order_starts_and_prefers() {
        let resolved = addrs(&["[2001:db8::1]:443", "[2001:db8::2]:443", "192.0.2.1:443"]);
        assert_eq!(order(resolved.clone(), 0, None), resolved);
        assert_eq!(
            order(resolved.clone(), 1, None),
            addrs(&["[2001:db8::2]:443", "192.0.2.1:443", "[2001:db8::1]:443"])
        );
        assert_eq!(order(resolved.clone(), 3, None), resolved);
        // The address that worked last goes first, the rest keep their order.
        assert_eq!(
            order(resolved.clone(), 0, Some("192.0.2.1:443".parse().unwrap())),
            addrs(&["192.0.2.1:443", "[2001:db8::1]:443", "[2001:db8::2]:443"])
        );
        // ... unless the name no longer resolves to it.
        assert_eq!(
            order(resolved.clone(), 0, Some("192.0.2.9:443".parse().unwrap())),
            resolved
        );
        assert_eq!(
            order(addrs(&["192.0.2.1:443", "192.0.2.1:443"]), 1, None),
            addrs(&["192.0.2.1:443"])
        );
        assert!(order(Vec::new(), 1, None).is_empty());
    }

    /// Records the addresses tried; `answer` says what each one does.
    async fn run(
        list: &[SocketAddr],
        answer: impl Fn(SocketAddr) -> Option<Result<(), &'static str>>,
    ) -> (Result<SocketAddr, String>, Vec<SocketAddr>, Duration) {
        let tried = Arc::new(Mutex::new(Vec::new()));
        let started = Instant::now();
        let result = first_that_connects(
            list,
            Duration::from_millis(100),
            Duration::from_secs(1),
            |addr| {
                tried.lock().unwrap().push(addr);
                let answer = answer(addr);
                async move {
                    match answer {
                        Some(result) => result,
                        // An address that never answers.
                        None => std::future::pending().await,
                    }
                }
            },
        )
        .await
        .map(|(addr, ())| addr);
        let tried = tried.lock().unwrap().clone();
        (result, tried, started.elapsed())
    }

    #[tokio::test]
    async fn falls_through_to_the_address_that_answers() {
        let list = addrs(&["[2001:db8::1]:443", "192.0.2.1:443", "192.0.2.2:443"]);
        let v6 = list[0];
        let first_v4 = list[1];

        // The first address fails at once (no IPv6 on this host).
        let (result, tried, took) = run(&list, |addr| {
            Some(if addr == v6 { Err("no IPv6") } else { Ok(()) })
        })
        .await;
        assert_eq!(result, Ok(first_v4));
        assert_eq!(tried, &list[..2]);
        assert!(took < Duration::from_millis(100), "{took:?}");

        // It never answers: skipped after the short timeout.
        let (result, tried, took) =
            run(&list, |addr| if addr == v6 { None } else { Some(Ok(())) }).await;
        assert_eq!(result, Ok(first_v4));
        assert_eq!(tried, &list[..2]);
        assert!(took >= Duration::from_millis(100), "{took:?}");
        assert!(took < Duration::from_secs(1), "{took:?}");

        // Only the last answers.
        let (result, tried, _) = run(&list, |addr| (addr == list[2]).then_some(Ok(()))).await;
        assert_eq!(result, Ok(list[2]));
        assert_eq!(tried, list);
    }

    #[tokio::test]
    async fn names_every_address_that_failed() {
        let list = addrs(&["[2001:db8::1]:443", "192.0.2.1:443"]);
        let (result, tried, took) = run(&list, |addr| {
            if addr.is_ipv6() {
                Some(Err("no IPv6"))
            } else {
                None
            }
        })
        .await;
        assert_eq!(
            result,
            Err("[2001:db8::1]:443: no IPv6; 192.0.2.1:443: no handshake in time".into())
        );
        assert_eq!(tried, list);
        // The last address gets the long timeout.
        assert!(took >= Duration::from_secs(1), "{took:?}");

        // A single address gets the long timeout.
        let (result, _, took) = run(&list[1..], |_| None).await;
        assert!(result.is_err());
        assert!(took >= Duration::from_secs(1), "{took:?}");

        let (result, tried, _) = run(&[], |_| Some(Ok(()))).await;
        assert_eq!(result, Err("no address".into()));
        assert!(tried.is_empty());
    }
}
