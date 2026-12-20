//! Rate limits on one edge: GCRA (the generic cell rate algorithm) per
//! (site, rule, client). One stored time per key, the theoretical arrival
//! time (TAT): a request is let through when the TAT is at most the burst
//! tolerance ahead of now, and moves it one emission interval on. A key
//! whose TAT has passed is the same as a fresh one, so it can be dropped
//! any time.
//!
//! The map is sharded by key hash and bounded: a full shard first drops its
//! passed keys, then (under a flood of distinct clients) its oldest tenth.
//! A dropped client starts with a full burst again: memory wins over
//! accuracy. Each site has a quota of keys (an eighth of the bound, at
//! least 1000, see [`site_share`]) that it cannot grow past: a site over
//! it loses its own passed, then its own oldest keys, so one site's flood
//! of distinct clients does not reset another site's limits. The bound
//! stays the last resort.

use std::{
    collections::HashMap,
    hash::{BuildHasher, RandomState},
    net::IpAddr,
    sync::{Mutex, PoisonError},
    time::{Duration, Instant},
};

use mycel_api::types::rules::mask_v6;
use uuid::Uuid;

/// Keys an edge keeps by default (about 64 bytes each).
pub(crate) const DEFAULT_MAX_KEYS: usize = 100_000;
const SHARDS: usize = 16;
/// The least keys a site may hold, bound permitting.
const MIN_SITE_SHARE: usize = 1000;

/// Keys one site may hold of `max_keys`: an eighth, at least
/// [`MIN_SITE_SHARE`], never more than the bound.
fn site_share(max_keys: usize) -> usize {
    (max_keys / 8).max(MIN_SITE_SHARE).min(max_keys)
}

/// One shard: its keys, and how many of them each site holds.
#[derive(Default)]
struct Shard {
    keys: HashMap<Key, u64>,
    sites: HashMap<Uuid, usize>,
}

impl Shard {
    /// Counts the sites again after keys went.
    fn recount(&mut self) {
        self.sites.clear();
        for key in self.keys.keys() {
            *self.sites.entry(key.site).or_default() += 1;
        }
    }
}

/// A rate as GCRA timings, in nanoseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Gcra {
    /// Time one request takes off the bucket: period / requests.
    interval: u64,
    /// How far the TAT may run ahead of now: interval * (requests - 1),
    /// so `requests` fit in one burst.
    tolerance: u64,
}

impl Gcra {
    /// `requests` (at least 1) per `period` seconds (at least 1).
    pub(crate) fn new(requests: u32, period: u32) -> Self {
        let requests = u64::from(requests.max(1));
        let period = u64::from(period.max(1)) * 1_000_000_000;
        let interval = (period / requests).max(1);
        Self {
            interval,
            tolerance: interval * (requests - 1),
        }
    }
}

/// Whom a limit counts: the site, the rule (see
/// [`super::AccessRules::compile`]) and the client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct Key {
    pub site: Uuid,
    pub rule: u64,
    pub client: u128,
}

/// The client part of a key: an IPv4 address on its own (as its mapped
/// IPv6 form), an IPv6 address by its /64, which one subscriber usually
/// holds whole.
pub(crate) fn client_key(ip: IpAddr) -> u128 {
    match ip.to_canonical() {
        IpAddr::V4(v4) => u128::from(v4.to_ipv6_mapped()),
        IpAddr::V6(v6) => u128::from(v6) & mask_v6(64),
    }
}

/// The edge's limiter, shared by all sites.
pub(crate) struct Limiter {
    shards: Box<[Mutex<Shard>]>,
    per_shard: usize,
    /// Keys one site may hold in one shard.
    per_site: usize,
    hasher: RandomState,
    epoch: Instant,
}

impl Limiter {
    /// Keeps at most about `max_keys` keys.
    pub(crate) fn new(max_keys: usize) -> Self {
        Self::with_shards(max_keys, SHARDS)
    }

    fn with_shards(max_keys: usize, shards: usize) -> Self {
        let shards = shards.max(1);
        Self {
            shards: (0..shards).map(|_| Mutex::default()).collect(),
            per_shard: (max_keys / shards).max(1),
            per_site: (site_share(max_keys) / shards).max(1),
            hasher: RandomState::new(),
            epoch: Instant::now(),
        }
    }

    /// Now on the limiter's clock.
    pub(crate) fn now(&self) -> Duration {
        self.epoch.elapsed()
    }

    /// Counts one request at `now` (see [`Limiter::now`]): `Err` with the
    /// time until the next one is let through when over the limit.
    pub(crate) fn check_at(&self, key: Key, rate: Gcra, now: Duration) -> Result<(), Duration> {
        // Plus one: a stored TAT of 0 would pass for a fresh key anyway.
        let now = u64::try_from(now.as_nanos())
            .unwrap_or(u64::MAX / 2)
            .saturating_add(1);
        let shard = self.hasher.hash_one(key) as usize % self.shards.len();
        let mut shard = self.shards[shard]
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let stored = shard.keys.get(&key).copied();
        let tat = stored.unwrap_or(0).max(now);
        if tat - now > rate.tolerance {
            return Err(Duration::from_nanos(tat - rate.tolerance - now));
        }
        if stored.is_none() {
            // The site's own keys first, then anyone's.
            if shard.sites.get(&key.site).copied().unwrap_or(0) >= self.per_site {
                prune(&mut shard, now, self.per_site, Some(key.site));
            }
            if shard.keys.len() >= self.per_shard {
                prune(&mut shard, now, self.per_shard, None);
            }
            *shard.sites.entry(key.site).or_default() += 1;
        }
        shard.keys.insert(key, tat.saturating_add(rate.interval));
        Ok(())
    }

    /// Keys held, over all shards.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.shards
            .iter()
            .map(|shard| {
                shard
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .keys
                    .len()
            })
            .sum()
    }
}

/// Makes room in a full shard: drops passed keys, then, if more than nine tenths
/// of `cap` are still held, the oldest keys down to that. Only as many go as
/// that takes, even when several keys have the same time. With `site`, only
/// that site's keys count and go (`cap` is its share of the shard); one scan,
/// and it frees a tenth, so a flood pays for it once in a while, not per
/// request.
fn prune(shard: &mut Shard, now: u64, cap: usize, site: Option<Uuid>) {
    let mine = |key: &Key| site.is_none_or(|site| key.site == site);
    shard.keys.retain(|key, tat| !mine(key) || *tat > now);
    let held = shard.keys.keys().filter(|key| mine(key)).count();
    let keep = cap - cap / 10 - 1;
    if held > keep {
        let drop = held - keep;
        let mut by_age: Vec<(u64, Key)> = shard
            .keys
            .iter()
            .filter(|(key, _)| mine(key))
            .map(|(key, tat)| (*tat, *key))
            .collect();
        by_age.select_nth_unstable_by_key(drop - 1, |(tat, _)| *tat);
        for (_, key) in &by_age[..drop] {
            shard.keys.remove(key);
        }
    }
    shard.recount();
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use super::*;

    fn key(client: u128) -> Key {
        Key {
            site: Uuid::nil(),
            rule: 1,
            client,
        }
    }

    fn secs(s: f64) -> Duration {
        Duration::from_secs_f64(s)
    }

    #[test]
    fn burst_then_limited_then_refills() {
        let limiter = Limiter::new(1000);
        let rate = Gcra::new(3, 60);
        for _ in 0..3 {
            assert_eq!(limiter.check_at(key(1), rate, secs(0.0)), Ok(()));
        }
        // One request per 20 s comes back.
        let wait = limiter.check_at(key(1), rate, secs(0.0)).unwrap_err();
        assert_eq!(wait.as_secs_f64().round(), 20.0);
        let wait = limiter.check_at(key(1), rate, secs(5.0)).unwrap_err();
        assert_eq!(wait.as_secs_f64().round(), 15.0);
        // Rejected requests do not count.
        assert_eq!(limiter.check_at(key(1), rate, secs(20.0)), Ok(()));
        assert!(limiter.check_at(key(1), rate, secs(20.0)).is_err());
        // Another client has its own bucket.
        assert_eq!(limiter.check_at(key(2), rate, secs(20.0)), Ok(()));
        // After a full period the whole burst is back.
        for _ in 0..3 {
            assert_eq!(limiter.check_at(key(1), rate, secs(100.0)), Ok(()));
        }
        assert!(limiter.check_at(key(1), rate, secs(100.0)).is_err());
    }

    #[test]
    fn steady_rate_is_exact() {
        let limiter = Limiter::new(1000);
        let rate = Gcra::new(10, 1);
        let mut allowed = 0;
        // 100 requests a second for 10 s: the burst plus 10 per second.
        for step in 0..1000 {
            if limiter
                .check_at(key(1), rate, Duration::from_millis(step * 10))
                .is_ok()
            {
                allowed += 1;
            }
        }
        assert!((100..=110).contains(&allowed), "{allowed}");
    }

    #[test]
    fn one_per_period() {
        let limiter = Limiter::new(10);
        let rate = Gcra::new(1, 10);
        assert!(limiter.check_at(key(1), rate, secs(0.0)).is_ok());
        let wait = limiter.check_at(key(1), rate, secs(0.0)).unwrap_err();
        assert_eq!(wait.as_secs_f64().round(), 10.0);
        assert!(limiter.check_at(key(1), rate, secs(9.9)).is_err());
        assert!(limiter.check_at(key(1), rate, secs(10.0)).is_ok());
    }

    #[test]
    fn clients_by_address_and_slash_64() {
        let k = |s: &str| client_key(s.parse().unwrap());
        assert_ne!(k("192.0.2.1"), k("192.0.2.2"));
        assert_eq!(k("192.0.2.1"), k("::ffff:192.0.2.1"));
        assert_eq!(k("2001:db8:1:2::1"), k("2001:db8:1:2:ffff:ffff:ffff:ffff"));
        assert_ne!(k("2001:db8:1:2::1"), k("2001:db8:1:3::1"));
        // An IPv4 client never shares a key with an IPv6 /64.
        assert_ne!(k("0.0.0.0"), k("::"));
    }

    #[test]
    fn concurrent_requests_get_exactly_the_burst() {
        let limiter = Arc::new(Limiter::new(1000));
        let allowed = Arc::new(AtomicUsize::new(0));
        let rate = Gcra::new(100, 3_600);
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let limiter = limiter.clone();
                let allowed = allowed.clone();
                std::thread::spawn(move || {
                    for _ in 0..1000 {
                        if limiter.check_at(key(7), rate, secs(1.0)).is_ok() {
                            allowed.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
        assert_eq!(allowed.load(Ordering::Relaxed), 100);
    }

    #[test]
    fn map_stays_bounded() {
        let limiter = Limiter::with_shards(64, 4);
        let rate = Gcra::new(5, 3_600);
        for client in 0..10_000 {
            assert!(limiter.check_at(key(client), rate, secs(0.0)).is_ok());
            assert!(limiter.len() <= 64);
        }
        // The newest client is kept with its count.
        for _ in 0..4 {
            assert!(limiter.check_at(key(9_999), rate, secs(0.0)).is_ok());
        }
        assert!(limiter.check_at(key(9_999), rate, secs(0.0)).is_err());
    }

    #[test]
    fn keys_of_the_same_age_go_only_as_far_as_needed() {
        let limiter = Limiter::with_shards(10, 1);
        let rate = Gcra::new(1, 3_600);
        // Ten clients with the very same time: the shard is full.
        for client in 0..10 {
            assert!(limiter.check_at(key(client), rate, secs(0.0)).is_ok());
        }
        assert_eq!(limiter.len(), 10);
        // One more makes room for itself and a tenth, not for all.
        assert!(limiter.check_at(key(10), rate, secs(0.0)).is_ok());
        assert_eq!(limiter.len(), 9);
        // Again and again: it never falls below what the bound keeps.
        for client in 11..100 {
            assert!(limiter.check_at(key(client), rate, secs(0.0)).is_ok());
            assert!((8..=10).contains(&limiter.len()), "{}", limiter.len());
        }
    }

    #[test]
    fn passed_keys_go_first() {
        let limiter = Limiter::with_shards(10, 1);
        let short = Gcra::new(1, 1);
        let long = Gcra::new(1, 3_600);
        // A client limited for an hour, then nine short ones.
        assert!(limiter.check_at(key(0), long, secs(0.0)).is_ok());
        for client in 1..10 {
            assert!(limiter.check_at(key(client), short, secs(0.0)).is_ok());
        }
        assert_eq!(limiter.len(), 10);
        // Later the short ones have passed: room without touching key 0.
        assert!(limiter.check_at(key(100), short, secs(5.0)).is_ok());
        assert_eq!(limiter.len(), 2);
        assert!(limiter.check_at(key(0), long, secs(5.0)).is_err());
    }

    fn site_key(site: u128, client: u128) -> Key {
        Key {
            site: Uuid::from_u128(site),
            rule: 1,
            client,
        }
    }

    #[test]
    fn a_site_flood_leaves_other_sites_alone() {
        let limiter = Limiter::with_shards(8_000, 4);
        let rate = Gcra::new(3, 3_600);
        // Site 2: ten clients, their burst used up.
        for client in 0..10 {
            for _ in 0..3 {
                assert!(
                    limiter
                        .check_at(site_key(2, client), rate, secs(0.0))
                        .is_ok()
                );
            }
        }
        // Site 1 floods with 50 000 distinct clients (the bound is 8 000).
        for client in 0..50_000 {
            let now = secs(1.0 + client as f64 / 1e6);
            assert!(limiter.check_at(site_key(1, client), rate, now).is_ok());
            assert!(limiter.len() <= 8_000);
        }
        // Held to its share (1 000, a little under it by shard).
        let held = |site: u128| {
            limiter
                .shards
                .iter()
                .map(|shard| {
                    let shard = shard.lock().unwrap();
                    shard
                        .sites
                        .get(&Uuid::from_u128(site))
                        .copied()
                        .unwrap_or(0)
                })
                .sum::<usize>()
        };
        assert!(held(1) <= 1_000, "{}", held(1));
        // Site 2 is still limited.
        assert_eq!(held(2), 10);
        for client in 0..10 {
            assert!(
                limiter
                    .check_at(site_key(2, client), rate, secs(2.0))
                    .is_err(),
                "client {client}"
            );
        }
    }

    #[test]
    fn the_bound_holds_over_many_sites() {
        let limiter = Limiter::with_shards(64, 4);
        let rate = Gcra::new(5, 3_600);
        for client in 0..5_000u128 {
            let key = site_key(client % 40, client);
            assert!(limiter.check_at(key, rate, secs(0.0)).is_ok());
            assert!(limiter.len() <= 64);
        }
    }

    #[test]
    fn site_share_is_an_eighth_within_bounds() {
        assert_eq!(site_share(100_000), 12_500);
        assert_eq!(site_share(16_000), 2_000);
        assert_eq!(site_share(5_000), 1_000);
        assert_eq!(site_share(500), 500);
    }
}
