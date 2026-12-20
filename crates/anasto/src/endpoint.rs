//! Which endpoint a peer gets: IPv6 first, IPv4 when IPv6 gets no
//! handshake, back to IPv6 once the peer is idle. A pure state machine; the
//! tick feeds it what the kernel reports.
//!
//! The mesh has no keepalive, so an idle peer never handshakes and "no
//! handshake" alone means nothing. The signal is the peer's `tx_bytes`:
//! kernel WireGuard adds every packet it sends to a peer to its `tx_bytes`,
//! handshake initiations included (`wg_packet_send_handshake_initiation` ->
//! `wg_socket_send_buffer_to_peer` -> `wg_socket_send_skb_to_peer` in
//! drivers/net/wireguard/send.c and socket.c, `peer->tx_bytes += skb_len`).
//! Data for a peer without a session is queued, not sent, so while a
//! handshake is pending `tx_bytes` grows by the initiations only. Caveat:
//! the counter only grows when the local send succeeds; with no route at all
//! for the family (ENETUNREACH) it stays flat and no fallback happens.
//!
//! What proves a path works: anything received from the peer (`rx_bytes`
//! grew; only authenticated packets and handshake messages count there).
//! Handshake times alone prove nothing: a session keeps carrying data
//! without a new handshake (until WireGuard rekeys after 120 s), both when
//! it was made before the endpoint was set (a restart, a fallback) and when
//! the path broke after it was made.
//!
//! An endpoint is set only for a new peer, a changed endpoint pair or a
//! fallback decision, never per tick: that would undo WireGuard's roaming.

use std::{
    net::SocketAddr,
    time::{Duration, SystemTime},
};

use crate::proto::Endpoints;

/// How long sent packets may go unanswered by a handshake before the other
/// family is tried. Three initiations go out in that time (one per 5 s,
/// WireGuard's REKEY_TIMEOUT).
pub const FALLBACK_AFTER: Duration = Duration::from_secs(15);

/// How long a session lives without a new handshake (WireGuard's
/// REJECT_AFTER_TIME); also how long a peer on IPv4 must be idle before it
/// goes back to IPv6.
pub const SESSION: Duration = Duration::from_secs(180);

/// An address family of an endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    V6,
    V4,
}

impl Family {
    /// The family of `addr`.
    pub fn of(addr: &SocketAddr) -> Self {
        match addr {
            SocketAddr::V6(_) => Self::V6,
            SocketAddr::V4(_) => Self::V4,
        }
    }

    pub fn other(self) -> Self {
        match self {
            Self::V6 => Self::V4,
            Self::V4 => Self::V6,
        }
    }

    /// `v6` or `v4`, for logs.
    pub fn name(self) -> &'static str {
        match self {
            Self::V6 => "v6",
            Self::V4 => "v4",
        }
    }
}

impl Endpoints {
    /// The endpoint of `family`, if the peer has one.
    pub fn get(&self, family: Family) -> Option<SocketAddr> {
        match family {
            Family::V6 => self.v6.map(SocketAddr::V6),
            Family::V4 => self.v4.map(SocketAddr::V4),
        }
    }
}

/// A peer's byte counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counters {
    /// Bytes sent to the peer so far.
    pub tx: u64,
    /// Bytes received from the peer so far.
    pub rx: u64,
}

/// What the kernel reports about a peer at one tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Observation {
    /// Wall-clock time of the tick (the kernel's handshake times are wall
    /// clock too).
    pub now: SystemTime,
    pub counters: Counters,
    /// The peer's last handshake, `None` for never.
    pub last_handshake: Option<SystemTime>,
    /// The peer's current endpoint (WireGuard roams it to where the peer
    /// last spoke from).
    pub endpoint: Option<SocketAddr>,
}

/// Sent packets waiting for a handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Trying {
    /// The previous tick: the packets left after it, so a handshake newer
    /// than this answers them.
    after: SystemTime,
    /// The tick that saw them; the fallback window starts here, so a peer
    /// idle for long after its endpoint was set still gets the full window
    /// once traffic starts.
    seen: SystemTime,
}

/// What anasto knows about a peer's endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Track {
    /// The pair mycel sent, as last applied.
    pub endpoints: Endpoints,
    /// The family in use: the one anasto set, or the one the kernel roamed
    /// to. `None` without an endpoint.
    pub family: Option<Family>,
    /// When anasto last set the endpoint (or took over the kernel's); the
    /// idle time before going back to IPv6 counts from here at the earliest.
    set_at: SystemTime,
    /// The counters at the previous tick.
    last: Counters,
    /// The previous tick.
    last_tick: SystemTime,
    trying: Option<Trying>,
}

impl Track {
    /// A track for an endpoint of `family` (`None`: none) set at `now`,
    /// with the peer's counters at that time.
    pub fn new(
        endpoints: Endpoints,
        family: Option<Family>,
        now: SystemTime,
        counters: Counters,
    ) -> Self {
        Self {
            endpoints,
            family,
            set_at: now,
            last: counters,
            last_tick: now,
            trying: None,
        }
    }

    /// The track after switching to `family` at `now`.
    pub fn switched(&self, family: Family, now: SystemTime, counters: Counters) -> Self {
        Self::new(self.endpoints, Some(family), now, counters)
    }

    /// Feeds one tick; returns the family to switch to, if any. The caller
    /// sets that endpoint and, once that worked, replaces this track with
    /// [`Self::switched`].
    ///
    /// - Live: the peer answers on the current family, i.e. `rx_bytes` grew since the last tick
    ///   (the family follows the kernel's endpoint). A handshake alone is no proof: a session made
    ///   before the path broke stays young for up to 180 s while nothing gets through.
    /// - On the current family: when `tx_bytes` grew while not live, and neither anything received
    ///   nor a handshake newer than the growth came within [`FALLBACK_AFTER`] of the tick that saw
    ///   it, switch to the other family. A working path always answers in time, even one-way
    ///   traffic: the peer sends a keepalive 10 s after data it got (KEEPALIVE_TIMEOUT); a pending
    ///   handshake gets its response.
    /// - On IPv4: when idle, i.e. both counters unchanged since the last tick and neither a
    ///   handshake nor the switch within [`SESSION`], go back to IPv6. (Counting from the switch
    ///   keeps a peer on IPv4 at least that long; a fresh switch has no handshake on IPv4 yet.)
    /// - A peer with one family never switches.
    pub fn observe(&mut self, obs: Observation) -> Option<Family> {
        // Follow the kernel when it roamed to the other family.
        if let Some(endpoint) = &obs.endpoint {
            self.family = Some(Family::of(endpoint));
        }
        let previous_tick = self.last_tick;
        self.last_tick = obs.now;
        let now = obs.counters;
        if now.tx < self.last.tx || now.rx < self.last.rx {
            // The counters restarted (the peer was re-added).
            self.last = now;
            self.trying = None;
            return None;
        }
        let sent = now.tx > self.last.tx;
        let received = now.rx > self.last.rx;
        self.last = now;
        let family = self.family?;
        let other = family.other();
        if self.endpoints.get(other).is_none() {
            self.trying = None;
            return None;
        }
        let age = |time: SystemTime| obs.now.duration_since(time).unwrap_or_default();
        if received {
            self.trying = None;
        } else if sent && self.trying.is_none() {
            self.trying = Some(Trying {
                after: previous_tick,
                seen: obs.now,
            });
        }
        if let Some(trying) = self.trying {
            if obs.last_handshake.is_some_and(|hs| hs > trying.after) {
                self.trying = None;
            } else if age(trying.seen) >= FALLBACK_AFTER {
                return Some(other);
            }
        }
        if family == Family::V4 && !sent && !received && self.trying.is_none() {
            let latest = obs
                .last_handshake
                .map_or(self.set_at, |hs| hs.max(self.set_at));
            if age(latest) >= SESSION {
                return Some(Family::V6);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: SystemTime = SystemTime::UNIX_EPOCH;

    fn at(secs: u64) -> SystemTime {
        T0 + Duration::from_secs(1_000_000 + secs)
    }

    fn both() -> Endpoints {
        Endpoints {
            v6: Some("[2001:db8::9]:9535".parse().unwrap()),
            v4: Some("192.0.2.9:9535".parse().unwrap()),
        }
    }

    fn tx(tx: u64) -> Counters {
        Counters { tx, rx: 0 }
    }

    /// A tick with nothing received.
    fn obs(secs: u64, tx_bytes: u64, hs: Option<u64>, family: Family) -> Observation {
        obs_rx(secs, tx_bytes, 0, hs, family)
    }

    fn obs_rx(secs: u64, tx: u64, rx: u64, hs: Option<u64>, family: Family) -> Observation {
        Observation {
            now: at(secs),
            counters: Counters { tx, rx },
            last_handshake: hs.map(at),
            endpoint: both().get(family),
        }
    }

    #[test]
    fn falls_back_when_initiations_go_unanswered() {
        let mut track = Track::new(both(), Some(Family::V6), at(0), tx(0));
        // Idle for an hour: nothing happens.
        for t in (5..3600).step_by(5) {
            assert_eq!(track.observe(obs(t, 0, None, Family::V6)), None, "{t}");
        }
        // Traffic starts: the first initiation; the window starts now.
        assert_eq!(track.observe(obs(3605, 148, None, Family::V6)), None);
        assert_eq!(track.observe(obs(3610, 296, None, Family::V6)), None);
        assert_eq!(track.observe(obs(3615, 444, None, Family::V6)), None);
        assert_eq!(
            track.observe(obs(3620, 592, None, Family::V6)),
            Some(Family::V4)
        );
        // The switch failed: the next tick asks for V4 again.
        assert_eq!(
            track.observe(obs(3625, 592, None, Family::V6)),
            Some(Family::V4)
        );
        let mut track = track.switched(Family::V4, at(3625), tx(592));
        assert_eq!(track.family, Some(Family::V4));
        // Works on v4: a handshake, then traffic both ways; stays on v4.
        assert_eq!(
            track.observe(obs_rx(3630, 740, 92, Some(3628), Family::V4)),
            None
        );
        assert_eq!(
            track.observe(obs_rx(3700, 9000, 4000, Some(3628), Family::V4)),
            None
        );
    }

    #[test]
    fn a_handshake_in_time_keeps_the_family() {
        let mut track = Track::new(both(), Some(Family::V6), at(0), tx(0));
        assert_eq!(track.observe(obs(5, 148, None, Family::V6)), None);
        // The handshake response (counted in rx) closes the window.
        assert_eq!(
            track.observe(obs_rx(10, 400, 92, Some(7), Family::V6)),
            None
        );
        // A live session: data keeps flowing both ways, no new handshake
        // needed.
        for t in (15..400).step_by(5) {
            assert_eq!(
                track.observe(obs_rx(t, 400 + t * 100, 92 + t * 50, Some(7), Family::V6)),
                None,
                "{t}"
            );
        }
        // A handshake newer than the growth closes the window too (rx not
        // seen yet in the same tick).
        let mut track = Track::new(both(), Some(Family::V6), at(0), tx(0));
        assert_eq!(track.observe(obs(5, 148, None, Family::V6)), None);
        assert_eq!(track.observe(obs(10, 400, Some(7), Family::V6)), None);
        assert_eq!(track.observe(obs(15, 400, Some(7), Family::V6)), None);
        assert_eq!(track.observe(obs(20, 400, Some(7), Family::V6)), None);
    }

    #[test]
    fn a_path_breaking_mid_session_falls_back_in_time() {
        // Session on v6 from 2, traffic both ways until 30; then v6 breaks:
        // tx keeps growing, nothing comes back, the handshake is still young.
        let mut track = Track::new(both(), Some(Family::V6), at(0), tx(0));
        for t in (5..=30).step_by(5) {
            assert_eq!(
                track.observe(obs_rx(t, t * 100, t * 50, Some(2), Family::V6)),
                None
            );
        }
        let rx = 30 * 50;
        let mut switched_at = None;
        for t in (35..=60).step_by(5) {
            if let Some(family) = track.observe(obs_rx(t, t * 100, rx, Some(2), Family::V6)) {
                assert_eq!(family, Family::V4);
                switched_at = Some(t);
                break;
            }
        }
        // The window opens at 35 (first tick without an answer): switch at 50.
        assert_eq!(switched_at, Some(50));
    }

    #[test]
    fn an_old_handshake_alone_does_not_count() {
        // A handshake from before the endpoint was set, and nothing comes
        // back: the new endpoint does not work.
        let mut track = Track::new(both(), Some(Family::V6), at(100), tx(1000));
        assert_eq!(track.observe(obs(105, 1148, Some(90), Family::V6)), None);
        assert_eq!(track.observe(obs(110, 1296, Some(90), Family::V6)), None);
        assert_eq!(track.observe(obs(115, 1444, Some(90), Family::V6)), None);
        assert_eq!(
            track.observe(obs(120, 1592, Some(90), Family::V6)),
            Some(Family::V4)
        );
        // Same, but the old session's answers arrive: it works.
        let mut track = Track::new(both(), Some(Family::V6), at(100), tx(1000));
        for t in (105..215).step_by(5) {
            assert_eq!(
                track.observe(obs_rx(t, 1000 + t * 10, t * 5, Some(90), Family::V6)),
                None,
                "{t}"
            );
        }
    }

    #[test]
    fn answers_clear_a_pending_window() {
        // Sent at one tick, the answer shows at the next; no handshake
        // known at all, the answers alone keep it.
        let mut track = Track::new(both(), Some(Family::V6), at(0), tx(0));
        let mut rx = 0;
        for t in (5..100).step_by(5) {
            // rx grows every other tick only (a passive keepalive every 10 s).
            if t % 10 == 0 {
                rx += 32;
            }
            assert_eq!(
                track.observe(obs_rx(t, t * 100, rx, None, Family::V6)),
                None,
                "{t}"
            );
        }
    }

    #[test]
    fn taken_over_busy_session_does_not_switch() {
        // anasto restarts at 100 while the peer's session (handshake at 90)
        // carries data; answers arrive every 10 s only (keepalives).
        let mut track = Track::new(
            both(),
            Some(Family::V6),
            at(100),
            Counters { tx: 5000, rx: 100 },
        );
        for t in (105..400).step_by(5) {
            let rx = 100 + (t / 10) * 32;
            assert_eq!(
                track.observe(obs_rx(t, 5000 + t * 100, rx, Some(90), Family::V6)),
                None,
                "{t}"
            );
        }
    }

    #[test]
    fn old_session_answering_on_v4_does_not_ping_pong() {
        // Switched to v4 at 20; the old session (handshake at 10) still
        // works there: data both ways, no new handshake until the rekey.
        let mut track = Track::new(both(), Some(Family::V6), at(0), tx(0)).switched(
            Family::V4,
            at(20),
            Counters { tx: 600, rx: 300 },
        );
        for t in (25..130).step_by(5) {
            assert_eq!(
                track.observe(obs_rx(t, 600 + t * 100, 300 + t * 50, Some(10), Family::V4)),
                None,
                "{t}"
            );
        }
        // The rekey on v4, more traffic: still v4.
        assert_eq!(
            track.observe(obs_rx(135, 20000, 9000, Some(132), Family::V4)),
            None
        );
    }

    #[test]
    fn an_expired_session_needs_a_new_handshake() {
        // Worked on v6, idle past the session, then v6 breaks.
        let mut track = Track::new(both(), Some(Family::V6), at(0), tx(0));
        assert_eq!(track.observe(obs(5, 500, Some(2), Family::V6)), None);
        assert_eq!(track.observe(obs(600, 500, Some(2), Family::V6)), None);
        assert_eq!(track.observe(obs(605, 648, Some(2), Family::V6)), None);
        assert_eq!(track.observe(obs(615, 796, Some(2), Family::V6)), None);
        assert_eq!(
            track.observe(obs(620, 944, Some(2), Family::V6)),
            Some(Family::V4)
        );
        // Same start, but the new handshake comes.
        let mut track = Track::new(both(), Some(Family::V6), at(0), tx(0));
        assert_eq!(track.observe(obs(5, 500, Some(2), Family::V6)), None);
        assert_eq!(track.observe(obs(600, 500, Some(2), Family::V6)), None);
        assert_eq!(track.observe(obs(605, 648, Some(2), Family::V6)), None);
        assert_eq!(track.observe(obs(615, 900, Some(603), Family::V6)), None);
        assert_eq!(track.observe(obs(620, 1200, Some(603), Family::V6)), None);
    }

    #[test]
    fn back_to_v6_when_idle_on_v4() {
        let track = Track::new(both(), Some(Family::V6), at(0), tx(0));
        let mut track = track.switched(Family::V4, at(20), tx(600));
        // Right after the switch: no handshake yet, but stays.
        assert_eq!(track.observe(obs(25, 600, None, Family::V4)), None);
        assert_eq!(track.observe(obs(30, 748, Some(28), Family::V4)), None);
        // Traffic for a while, then idle.
        assert_eq!(track.observe(obs(100, 5000, Some(28), Family::V4)), None);
        assert_eq!(track.observe(obs(205, 6000, Some(150), Family::V4)), None);
        assert_eq!(track.observe(obs(300, 6000, Some(150), Family::V4)), None);
        assert_eq!(track.observe(obs(330, 6100, Some(320), Family::V4)), None);
        // Idle, but not for SESSION yet.
        assert_eq!(track.observe(obs(495, 6100, Some(320), Family::V4)), None);
        assert_eq!(
            track.observe(obs(500, 6100, Some(320), Family::V4)),
            Some(Family::V6)
        );
        // Something received since the last tick: not idle.
        let mut track =
            Track::new(both(), Some(Family::V6), at(0), tx(0)).switched(Family::V4, at(20), tx(0));
        assert_eq!(
            track.observe(obs_rx(400, 0, 64, Some(28), Family::V4)),
            None
        );
        // No handshake for SESSION, but tx grew since the last tick: a new
        // initiation on v4, which gets its own window first.
        let mut track = Track::new(both(), Some(Family::V6), at(0), tx(0)).switched(
            Family::V4,
            at(20),
            tx(600),
        );
        assert_eq!(track.observe(obs(30, 748, Some(28), Family::V4)), None);
        assert_eq!(track.observe(obs(400, 900, Some(28), Family::V4)), None);
        assert_eq!(track.observe(obs(405, 900, Some(28), Family::V4)), None);
        // Switched to v4 and never a handshake: back after SESSION.
        let mut track = Track::new(both(), Some(Family::V6), at(0), tx(0)).switched(
            Family::V4,
            at(20),
            tx(600),
        );
        assert_eq!(track.observe(obs(195, 600, None, Family::V4)), None);
        assert_eq!(
            track.observe(obs(200, 600, None, Family::V4)),
            Some(Family::V6)
        );
    }

    #[test]
    fn v4_unanswered_goes_back_to_v6() {
        let mut track =
            Track::new(both(), Some(Family::V6), at(0), tx(0)).switched(Family::V4, at(0), tx(0));
        assert_eq!(track.observe(obs(5, 148, None, Family::V4)), None);
        assert_eq!(track.observe(obs(15, 296, None, Family::V4)), None);
        assert_eq!(
            track.observe(obs(20, 444, None, Family::V4)),
            Some(Family::V6)
        );
    }

    #[test]
    fn one_family_never_switches() {
        for endpoints in [
            Endpoints { v4: None, ..both() },
            Endpoints { v6: None, ..both() },
        ] {
            let family = if endpoints.v6.is_some() {
                Family::V6
            } else {
                Family::V4
            };
            let mut track = Track::new(endpoints, Some(family), at(0), tx(0));
            for t in (5..1000).step_by(5) {
                let o = Observation {
                    now: at(t),
                    counters: tx(t * 148),
                    last_handshake: None,
                    endpoint: endpoints.get(family),
                };
                assert_eq!(track.observe(o), None);
            }
        }
        // No endpoint at all.
        let mut track = Track::new(Endpoints::default(), None, at(0), tx(0));
        let o = Observation {
            now: at(100),
            counters: tx(9999),
            last_handshake: None,
            endpoint: None,
        };
        assert_eq!(track.observe(o), None);
    }

    #[test]
    fn follows_roaming_and_counter_resets() {
        let mut track = Track::new(both(), Some(Family::V6), at(0), tx(0));
        // The peer spoke from v4: the kernel roamed, a live session.
        assert_eq!(track.observe(obs(5, 300, Some(3), Family::V4)), None);
        assert_eq!(track.family, Some(Family::V4));
        // tx went down: the peer was re-added elsewhere; no growth.
        assert_eq!(track.observe(obs(10, 0, Some(3), Family::V4)), None);
        assert_eq!(track.observe(obs(15, 0, Some(3), Family::V4)), None);
    }
}
