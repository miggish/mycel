//! The peer diff: what the kernel has and what mycel wants, as a list of
//! per-peer changes. Pure; [`crate::mesh::Mesh`] applies the steps.
//!
//! Peers are diffed one by one: new ones are added, changed ones updated,
//! missing ones removed with WGPEER_F_REMOVE_ME. Never WGDEVICE_F_REPLACE_PEERS,
//! which would drop every session. Endpoints are compared with the pair
//! mycel last sent ([`Track`]), not with the kernel's endpoint, which
//! WireGuard roams on its own.

use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv6Addr, SocketAddr},
    time::SystemTime,
};

use crate::{
    Key,
    device::{PeerInfo, PeerOp},
    endpoint::{Counters, Family, Observation, Track},
    proto::{Peer, allowed_ip},
};

/// Why a step is taken, for the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    /// A new peer.
    Added,
    /// Allowed IP, keepalive or preshared key fixed.
    Updated,
    /// mycel sent a new endpoint pair.
    NewEndpoints,
    /// The fallback switched families.
    Switched(Family),
    /// Not wanted anymore.
    Removed,
}

/// One change to make.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    pub op: PeerOp,
    pub change: Change,
    /// The peer's PoP, when mycel named it.
    pub pop: Option<String>,
    /// The peer's mesh address (for a removed peer: its first IPv6 allowed
    /// IP, if any).
    pub address: Option<Ipv6Addr>,
    /// The peer's track once the step worked (`None`: keep the current one;
    /// a removed peer's track goes).
    pub track: Option<Track>,
}

/// Whether two endpoints are the same address and port (the kernel may
/// report a flow label or scope ID mycel never sends).
fn same_endpoint(a: &SocketAddr, b: &SocketAddr) -> bool {
    a.ip() == b.ip() && a.port() == b.port()
}

/// The steps from `kernel` to `peers`. Feeds every tracked peer's
/// [`Track`] the kernel's numbers (so this is also the fallback tick) and
/// drops tracks of peers that are not wanted. Removals come first, so a
/// new key for an address never meets the old one. A peer that is not
/// tracked yet (anasto just started on an adopted interface) or got a new
/// pair keeps the kernel's endpoint when that is still one of the pair. No
/// endpoint is set then, so neither a restart nor a change of the other half
/// undoes roaming, a fallback or a working path.
pub fn plan(
    kernel: &[PeerInfo],
    peers: &[Peer],
    tracks: &mut HashMap<Key, Track>,
    now: SystemTime,
) -> Vec<Step> {
    let wanted: HashSet<&Key> = peers.iter().map(|peer| &peer.public_key).collect();
    tracks.retain(|key, _| wanted.contains(key));
    let mut steps: Vec<Step> = kernel
        .iter()
        .filter(|info| !wanted.contains(&info.public_key))
        .map(|info| Step {
            op: PeerOp::Remove(info.public_key),
            change: Change::Removed,
            pop: None,
            address: info.allowed_ips.iter().find_map(|(ip, _)| match ip {
                IpAddr::V6(ip) => Some(*ip),
                IpAddr::V4(_) => None,
            }),
            track: None,
        })
        .collect();
    let in_kernel: HashMap<&Key, &PeerInfo> =
        kernel.iter().map(|info| (&info.public_key, info)).collect();
    for peer in peers {
        let step = |op, change, track| Step {
            op,
            change,
            pop: peer.pop.clone(),
            address: Some(peer.address),
            track,
        };
        let Some(info) = in_kernel.get(&peer.public_key) else {
            let endpoint = peer.endpoints.preferred();
            let family = endpoint.as_ref().map(Family::of);
            let track = Track::new(peer.endpoints, family, now, Counters::default());
            let op = PeerOp::Set {
                public_key: peer.public_key,
                allowed_ip: Some(peer.address),
                endpoint,
                reset: true,
                update_only: false,
            };
            steps.push(step(op, Change::Added, Some(track)));
            continue;
        };
        let allowed_ok = info.allowed_ips == [allowed_ip(peer.address)];
        let extras_ok = info.keepalive == 0 && !info.preshared_key;
        let counters = Counters {
            tx: info.tx_bytes,
            rx: info.rx_bytes,
        };
        let (endpoint, change, track) = match tracks.get_mut(&peer.public_key) {
            Some(track) if track.endpoints == peer.endpoints => {
                let observation = Observation {
                    now,
                    counters,
                    last_handshake: info.last_handshake,
                    endpoint: info.endpoint,
                };
                match track.observe(observation) {
                    Some(family) => (
                        peer.endpoints.get(family),
                        Change::Switched(family),
                        Some(track.switched(family, now, counters)),
                    ),
                    None => (None, Change::Updated, None),
                }
            }
            _ => {
                let kernel_endpoint = info.endpoint.filter(|current| {
                    [
                        peer.endpoints.get(Family::V6),
                        peer.endpoints.get(Family::V4),
                    ]
                    .iter()
                    .flatten()
                    .any(|candidate| same_endpoint(current, candidate))
                });
                match kernel_endpoint {
                    Some(current) => {
                        let family = Some(Family::of(&current));
                        let track = Track::new(peer.endpoints, family, now, counters);
                        tracks.insert(peer.public_key, track);
                        (None, Change::Updated, None)
                    }
                    None => {
                        let endpoint = peer.endpoints.preferred();
                        let track = Track::new(
                            peer.endpoints,
                            endpoint.as_ref().map(Family::of),
                            now,
                            counters,
                        );
                        (endpoint, Change::NewEndpoints, Some(track))
                    }
                }
            }
        };
        if allowed_ok && extras_ok && endpoint.is_none() {
            if let Some(track) = track {
                // A new pair without endpoints: nothing to set.
                tracks.insert(peer.public_key, track);
            }
            continue;
        }
        let op = PeerOp::Set {
            public_key: peer.public_key,
            allowed_ip: (!allowed_ok).then_some(peer.address),
            endpoint,
            reset: !extras_ok,
            update_only: true,
        };
        steps.push(step(op, change, track));
    }
    steps
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::proto::Endpoints;

    fn at(secs: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000 + secs)
    }

    fn addr(n: u16) -> Ipv6Addr {
        Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, n, 1)
    }

    fn pair(n: u8) -> Endpoints {
        Endpoints {
            v6: Some(format!("[2001:db8::{n}]:9535").parse().unwrap()),
            v4: Some(format!("192.0.2.{n}:9535").parse().unwrap()),
        }
    }

    fn peer(n: u8) -> Peer {
        Peer {
            pop: Some(format!("pop{n}")),
            address: addr(n.into()),
            public_key: [n; 32],
            endpoints: pair(n),
        }
    }

    fn info(n: u8, endpoint: Option<SocketAddr>) -> PeerInfo {
        PeerInfo {
            public_key: [n; 32],
            endpoint,
            allowed_ips: vec![allowed_ip(addr(n.into()))],
            last_handshake: None,
            tx_bytes: 0,
            rx_bytes: 0,
            keepalive: 0,
            preshared_key: false,
        }
    }

    fn ops(steps: &[Step]) -> Vec<(PeerOp, Change)> {
        steps.iter().map(|s| (s.op.clone(), s.change)).collect()
    }

    /// Applies the steps' tracks, as the mesh does when they worked.
    fn commit(steps: Vec<Step>, tracks: &mut HashMap<Key, Track>) {
        for step in steps {
            match step.track {
                Some(track) => {
                    tracks.insert(*step.op.public_key(), track);
                }
                None if step.change == Change::Removed => {
                    tracks.remove(step.op.public_key());
                }
                None => {}
            }
        }
    }

    #[test]
    fn adds_removes_and_leaves_alone() {
        let mut tracks = HashMap::new();
        let kernel = [info(3, None), info(9, None)];
        let steps = plan(&kernel, &[peer(2), peer(3)], &mut tracks, at(0));
        let v6 = pair(2).get(Family::V6);
        assert_eq!(
            ops(&steps),
            [
                (PeerOp::Remove([9; 32]), Change::Removed),
                (
                    PeerOp::Set {
                        public_key: [2; 32],
                        allowed_ip: Some(addr(2)),
                        endpoint: v6,
                        reset: true,
                        update_only: false,
                    },
                    Change::Added
                ),
                // Peer 3 is in the kernel without an endpoint: set one.
                (
                    PeerOp::Set {
                        public_key: [3; 32],
                        allowed_ip: None,
                        endpoint: pair(3).get(Family::V6),
                        reset: false,
                        update_only: true,
                    },
                    Change::NewEndpoints
                ),
            ]
        );
        assert_eq!(steps[0].address, Some(addr(9)));
        assert_eq!(steps[1].pop.as_deref(), Some("pop2"));
        commit(steps, &mut tracks);
        assert_eq!(tracks.len(), 2);
        // The kernel now matches: nothing to do, every tick.
        let kernel = [info(2, v6), info(3, pair(3).get(Family::V6))];
        for t in [5, 10, 15] {
            assert!(plan(&kernel, &[peer(2), peer(3)], &mut tracks, at(t)).is_empty());
        }
    }

    #[test]
    fn fixes_allowed_ips_and_extras() {
        let mut tracks = HashMap::new();
        let endpoint = pair(2).get(Family::V6);
        let mut wrong = info(2, endpoint);
        wrong.allowed_ips.push((IpAddr::V6(addr(7)), 128));
        wrong.keepalive = 25;
        let steps = plan(&[wrong], &[peer(2)], &mut tracks, at(0));
        assert_eq!(
            ops(&steps),
            [(
                PeerOp::Set {
                    public_key: [2; 32],
                    allowed_ip: Some(addr(2)),
                    endpoint: None,
                    reset: true,
                    update_only: true,
                },
                Change::Updated
            )]
        );
        // Adopted the kernel's endpoint: tracked without a step.
        assert_eq!(tracks[&[2; 32]].family, Some(Family::V6));
        let mut psk = info(2, endpoint);
        psk.preshared_key = true;
        let steps = plan(&[psk], &[peer(2)], &mut tracks, at(5));
        assert!(matches!(steps[0].op, PeerOp::Set { reset: true, .. }));
    }

    #[test]
    fn adopts_the_kernel_endpoint_after_a_restart() {
        let mut tracks = HashMap::new();
        // On v4 (an earlier fallback or roaming): kept.
        let kernel = [info(2, pair(2).get(Family::V4))];
        assert!(plan(&kernel, &[peer(2)], &mut tracks, at(0)).is_empty());
        assert_eq!(tracks[&[2; 32]].family, Some(Family::V4));
        // An endpoint that is not one of the pair: set the pair's v6.
        let mut tracks = HashMap::new();
        let kernel = [info(2, Some("[2001:db8::99]:1".parse().unwrap()))];
        let steps = plan(&kernel, &[peer(2)], &mut tracks, at(0));
        assert_eq!(steps.len(), 1);
        assert_eq!(steps[0].change, Change::NewEndpoints);
    }

    #[test]
    fn new_pair_sets_the_endpoint_once() {
        let mut tracks = HashMap::new();
        let kernel = [info(2, None)];
        commit(plan(&kernel, &[peer(2)], &mut tracks, at(0)), &mut tracks);
        // mycel sends a new pair for the same key.
        let mut moved = peer(2);
        moved.endpoints = pair(8);
        let kernel = [info(2, pair(2).get(Family::V6))];
        let steps = plan(&kernel, std::slice::from_ref(&moved), &mut tracks, at(5));
        assert_eq!(
            ops(&steps),
            [(
                PeerOp::Set {
                    public_key: [2; 32],
                    allowed_ip: None,
                    endpoint: pair(8).get(Family::V6),
                    reset: false,
                    update_only: true,
                },
                Change::NewEndpoints
            )]
        );
        // The step failed: tried again next tick.
        let again = plan(&kernel, std::slice::from_ref(&moved), &mut tracks, at(10));
        assert_eq!(ops(&again), ops(&steps));
        commit(again, &mut tracks);
        // Worked; the kernel roams to v4 on its own: left alone.
        let kernel = [info(2, pair(8).get(Family::V4))];
        assert!(plan(&kernel, &[moved], &mut tracks, at(15)).is_empty());
    }

    #[test]
    fn new_key_for_an_address() {
        let mut tracks = HashMap::new();
        let mut rekeyed = peer(2);
        rekeyed.public_key = [5; 32];
        let kernel = [info(2, pair(2).get(Family::V6))];
        let steps = plan(&kernel, &[rekeyed], &mut tracks, at(0));
        assert_eq!(steps.len(), 2);
        assert_eq!(steps[0].op, PeerOp::Remove([2; 32]));
        assert!(matches!(
            steps[1].op,
            PeerOp::Set {
                public_key,
                update_only: false,
                ..
            } if public_key == [5; 32]
        ));
    }

    #[test]
    fn falls_back_through_the_plan() {
        let mut tracks = HashMap::new();
        commit(plan(&[], &[peer(2)], &mut tracks, at(0)), &mut tracks);
        let v6 = pair(2).get(Family::V6);
        let mut kernel = info(2, v6);
        for (t, tx) in [(5, 0), (10, 148), (15, 296), (20, 444)] {
            kernel.tx_bytes = tx;
            assert!(plan(&[kernel.clone()], &[peer(2)], &mut tracks, at(t)).is_empty());
        }
        kernel.tx_bytes = 592;
        let steps = plan(&[kernel.clone()], &[peer(2)], &mut tracks, at(25));
        assert_eq!(
            ops(&steps),
            [(
                PeerOp::Set {
                    public_key: [2; 32],
                    allowed_ip: None,
                    endpoint: pair(2).get(Family::V4),
                    reset: false,
                    update_only: true,
                },
                Change::Switched(Family::V4)
            )]
        );
        commit(steps, &mut tracks);
        assert_eq!(tracks[&[2; 32]].family, Some(Family::V4));
    }

    #[test]
    fn peer_without_endpoints() {
        let mut tracks = HashMap::new();
        let mut quiet = peer(2);
        quiet.endpoints = Endpoints::default();
        let steps = plan(&[], std::slice::from_ref(&quiet), &mut tracks, at(0));
        assert!(matches!(steps[0].op, PeerOp::Set { endpoint: None, .. }));
        commit(steps, &mut tracks);
        // It roamed in from somewhere: left alone.
        let kernel = [info(2, Some("[2001:db8::5]:1".parse().unwrap()))];
        assert!(plan(&kernel, std::slice::from_ref(&quiet), &mut tracks, at(5)).is_empty());
        // Untracked, no endpoints anywhere: nothing to do.
        let mut tracks = HashMap::new();
        assert!(plan(&[info(2, None)], &[quiet], &mut tracks, at(0)).is_empty());
        assert!(tracks.contains_key(&[2; 32]));
    }

    /// `info(n, endpoint)` mid-session: handshake at `hs`, `tx` sent and
    /// half as much received (traffic both ways).
    fn busy(n: u8, endpoint: Option<SocketAddr>, hs: u64, tx: u64) -> PeerInfo {
        PeerInfo {
            last_handshake: Some(at(hs)),
            tx_bytes: tx,
            rx_bytes: tx / 2,
            ..info(n, endpoint)
        }
    }

    #[test]
    fn restart_with_a_live_session_and_traffic_does_not_switch() {
        // anasto restarts at 100; the session from 95 carries data both
        // ways on v6 (and is rekeyed by the kernel; its age does not matter).
        let mut tracks = HashMap::new();
        let v6 = pair(2).get(Family::V6);
        for t in (100..400).step_by(5) {
            let kernel = [busy(2, v6, 95, t * 1000)];
            assert!(
                plan(&kernel, &[peer(2)], &mut tracks, at(t)).is_empty(),
                "{t}"
            );
        }
    }

    #[test]
    fn same_v6_new_v4_on_a_busy_peer_does_not_switch() {
        let mut tracks = HashMap::new();
        commit(plan(&[], &[peer(2)], &mut tracks, at(0)), &mut tracks);
        let v6 = pair(2).get(Family::V6);
        // Working on v6: handshake at 3, traffic.
        assert!(plan(&[busy(2, v6, 3, 1000)], &[peer(2)], &mut tracks, at(5)).is_empty());
        // mycel changes only the v4 half: no set, and no fallback later.
        let mut moved = peer(2);
        moved.endpoints.v4 = pair(8).v4;
        for t in (10..170).step_by(5) {
            let kernel = [busy(2, v6, 3, 1000 + t * 1000)];
            let steps = plan(&kernel, std::slice::from_ref(&moved), &mut tracks, at(t));
            assert!(steps.is_empty(), "{t}: {steps:?}");
        }
        assert_eq!(tracks[&[2; 32]].endpoints, moved.endpoints);
        // When v6 goes bad later, the fallback uses the new v4.
        let mut kernel = busy(2, v6, 3, 500_000);
        let mut switched = None;
        for t in (300..330).step_by(5) {
            kernel.tx_bytes += 148;
            let steps = plan(
                &[kernel.clone()],
                std::slice::from_ref(&moved),
                &mut tracks,
                at(t),
            );
            if let Some(step) = steps.into_iter().next() {
                switched = Some(step.op);
                break;
            }
        }
        assert!(matches!(
            switched,
            Some(PeerOp::Set { endpoint, .. }) if endpoint == pair(8).get(Family::V4)
        ));
    }
}
