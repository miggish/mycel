//! Renewal of the agent's client certificate. One task per agent process
//! looks at the certificate's expiry at start, whenever a session comes up
//! and every [`CHECK`]. With less than [`pki::CLIENT_RENEW_DAYS`] left it
//! asks for a new certificate on the same key over one live session's
//! control stream (the agent's connections take turns), uses it for every
//! new connection and writes it to `hypha.pem`.
//!
//! The edge then holds the new certificate for the session the renewal
//! went over. Every other session is replaced by a connection with the new
//! certificate, one at a time: the old connection is closed once the edge
//! welcomed the new one, and requests still in flight on it are cut. A
//! session whose replacement failed is tried again on the next check. When
//! no session's certificate on the edge is valid any more, one session is
//! replaced first and the renewal goes over it.

use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use mycel_tunnel::{frame::RenewRefused, pki};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::{
    sync::{mpsc, oneshot},
    time::Instant,
};
use tracing::{info, warn};

use crate::agent::{Shared, Target};

/// How often the expiry is looked at (a local check; the edge is asked
/// only when the certificate is due).
const CHECK: Duration = Duration::from_secs(3600);
/// How long handing a `Renew` to a session and the edge's answer may take
/// together.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(60);
/// How long replacing one session may take: resolving, dialing every
/// address and the edge's `Welcome`.
const MOVE_TIMEOUT: Duration = Duration::from_secs(60);
/// First pause after a failed renewal; it doubles up to [`MAX_RETRY`].
const MIN_RETRY: Duration = Duration::from_secs(60);
const MAX_RETRY: Duration = Duration::from_secs(3600);

/// Where a session hands back the edge's answer to a `Renew`: the new
/// certificate (DER) or the refusal.
pub(crate) type Answer = oneshot::Sender<Result<Vec<u8>, RenewRefused>>;

/// What the renewal task asks of a session.
pub(crate) enum ControlRequest {
    /// Send `Renew` with this id and CSR and hand back the edge's answer
    /// to it.
    Renew {
        id: u64,
        csr_der: Vec<u8>,
        answer: Answer,
    },
    /// Replace the connection by one with the current certificate by
    /// `deadline`. `done` says whether it was replaced; it is dropped when
    /// the session ends first.
    Move {
        deadline: Instant,
        done: oneshot::Sender<Result<(), String>>,
    },
}

/// One of the agent's connections: its target and index. The sessions of
/// one connection, one after the other, share it.
pub(crate) type Slot = (Target, u8);

/// A live session the renewal task can use.
pub(crate) struct LiveSession {
    pub requests: mpsc::Sender<ControlRequest>,
    /// Expiry of the certificate the edge holds for this session: the one
    /// it was dialed with, or the one renewed over it. The edge renews only
    /// for an unexpired one.
    pub cert_not_after: i64,
    pub slot: Slot,
}

/// What one look at the certificate came to.
enum Outcome {
    NotDue,
    Renewed,
    /// No session to ask over: wait for one.
    NoSession,
    /// No session's certificate on the edge is valid; one was replaced by
    /// a connection with the current certificate.
    Moved,
    Failed,
}

/// A live session as the renewal task looks at it.
struct Snapshot {
    slot: Slot,
    cert_not_after: i64,
    requests: mpsc::Sender<ControlRequest>,
}

/// Keeps the agent's certificate renewed until the agent stops.
pub(crate) async fn run(shared: Arc<Shared>, key: PrivateKeyDer<'static>, cert_path: PathBuf) {
    let mut renewal = Renewal {
        shared,
        key,
        cert_path,
        unsaved: None,
        next_id: 0,
        last: None,
    };
    let mut retry = MIN_RETRY;
    loop {
        // A session that comes up gets a look too: one that dialed with the
        // certificate from before a renewal is replaced right away.
        let (wait, for_session) = match renewal.check().await {
            Outcome::NotDue | Outcome::NoSession | Outcome::Moved => (CHECK, true),
            Outcome::Renewed => {
                retry = MIN_RETRY;
                (CHECK, true)
            }
            Outcome::Failed => {
                let wait = retry;
                retry = (retry * 2).min(MAX_RETRY);
                (wait, false)
            }
        };
        if for_session {
            tokio::select! {
                _ = tokio::time::sleep(wait) => {}
                _ = renewal.shared.session_up.notified() => {}
            }
        } else {
            tokio::time::sleep(wait).await;
        }
    }
}

struct Renewal {
    shared: Arc<Shared>,
    key: PrivateKeyDer<'static>,
    cert_path: PathBuf,
    /// A renewed certificate (PEM) not written to `cert_path` yet.
    unsaved: Option<String>,
    /// The id of the next `Renew`.
    next_id: u64,
    /// The connection the last renewal was tried over.
    last: Option<Slot>,
}

impl Renewal {
    async fn check(&mut self) -> Outcome {
        self.save();
        let cert = self.shared.identity.cert();
        let Some(mut not_after) = pki::not_after(&cert) else {
            warn!("cannot read the certificate's expiry; not renewing it");
            return Outcome::Failed;
        };
        let now = now();
        if not_after <= now {
            warn!("the certificate has expired and cannot be renewed: enroll hypha again");
            return Outcome::Failed;
        }
        let mut outcome = Outcome::NotDue;
        if not_after - now <= pki::CLIENT_RENEW_DAYS * 86_400 {
            let sessions = self.sessions();
            let views: Vec<(&Slot, u64, i64)> = sessions
                .iter()
                .map(|(id, live)| (&live.slot, *id, live.cert_not_after))
                .collect();
            let session = match when_due(&views, now, self.last.as_ref()) {
                Due::NoSession => return Outcome::NoSession,
                // The renewal goes over the session replaced, on the next
                // check; the others follow it.
                Due::MoveFirst => {
                    return match self.move_stale(not_after, true).await {
                        0 => Outcome::Failed,
                        _ => Outcome::Moved,
                    };
                }
                Due::Renew(session) => session,
            };
            let live = &sessions[&session];
            self.last = Some(live.slot.clone());
            outcome = match self.renew_over(session, &live.requests, &cert).await {
                Ok(until) => {
                    not_after = until;
                    Outcome::Renewed
                }
                Err(err) => {
                    warn!("cannot renew the certificate: {err}");
                    Outcome::Failed
                }
            };
        }
        self.move_stale(not_after, false).await;
        outcome
    }

    /// The live sessions by id.
    fn sessions(&self) -> BTreeMap<u64, Snapshot> {
        self.shared
            .sessions
            .lock()
            .unwrap()
            .iter()
            .map(|(id, live)| {
                let snapshot = Snapshot {
                    slot: live.slot.clone(),
                    cert_not_after: live.cert_not_after,
                    requests: live.requests.clone(),
                };
                (*id, snapshot)
            })
            .collect()
    }

    /// Renews over `session` and records the new certificate's expiry for
    /// it, as the edge does.
    async fn renew_over(
        &mut self,
        session: u64,
        requests: &mpsc::Sender<ControlRequest>,
        current: &CertificateDer<'static>,
    ) -> Result<i64, String> {
        let renewed = self.ask(requests, current).await?;
        let until = pki::not_after(&renewed).unwrap_or(0);
        if let Some(live) = self.shared.sessions.lock().unwrap().get_mut(&session) {
            live.cert_not_after = until;
        }
        info!(tunnel = %self.shared.tunnel_id, not_after = until, "certificate renewed");
        self.unsaved = Some(pki::cert_to_pem(&renewed));
        self.save();
        Ok(until)
    }

    /// Asks the edge over `requests`' session, checks the answer and uses
    /// it from now on.
    async fn ask(
        &mut self,
        requests: &mpsc::Sender<ControlRequest>,
        current: &CertificateDer<'static>,
    ) -> Result<CertificateDer<'static>, String> {
        let csr_der = pki::csr_for_key(&self.key, "hypha").map_err(|err| err.to_string())?;
        let id = self.next_id;
        self.next_id += 1;
        let (answer, answered) = oneshot::channel();
        let asked = async {
            requests
                .send(ControlRequest::Renew {
                    id,
                    csr_der,
                    answer,
                })
                .await
                .map_err(|_| "the connection ended".to_owned())?;
            answered
                .await
                .map_err(|_| "the connection ended".to_owned())
        };
        let cert = match tokio::time::timeout(ANSWER_TIMEOUT, asked).await {
            Ok(Ok(Ok(der))) => CertificateDer::from(der),
            Ok(Ok(Err(refused))) => {
                return Err(format!(
                    "edge refused ({:?}): {}",
                    refused.code, refused.reason
                ));
            }
            Ok(Err(err)) => return Err(err),
            Err(_) => return Err("no answer in time".into()),
        };
        if pki::tunnel_id(&cert) != Some(self.shared.tunnel_id) {
            return Err("the new certificate is for another tunnel".into());
        }
        if !pki::same_key(&cert, current) {
            return Err("the new certificate is on another key".into());
        }
        if pki::not_after(&cert) <= pki::not_after(current) {
            return Err("the new certificate does not last longer".into());
        }
        self.shared
            .identity
            .set(vec![cert.clone()], self.key.clone_key())
            .map_err(|err| err.to_string())?;
        Ok(cert)
    }

    /// Replaces the sessions whose certificate on the edge expires before
    /// `not_after` (see [`move_each`]); the others are tried again on the
    /// next check.
    async fn move_stale(&self, not_after: i64, first_only: bool) -> usize {
        let sessions = self.sessions();
        let expiries: Vec<(u64, i64)> = sessions
            .iter()
            .map(|(id, live)| (*id, live.cert_not_after))
            .collect();
        let stale: Vec<&mpsc::Sender<ControlRequest>> = stale(&expiries, not_after)
            .into_iter()
            .map(|id| &sessions[&id].requests)
            .collect();
        move_each(&stale, first_only).await
    }

    /// Writes a renewed certificate that is not on disk yet; on failure
    /// keeps it for the next check.
    fn save(&mut self) {
        let Some(pem) = &self.unsaved else { return };
        match mycel_tunnel::replace_atomic(&self.cert_path, pem) {
            Ok(()) => self.unsaved = None,
            Err(err) => warn!(
                "cannot write {}: {err}; the renewed certificate is in use but lost on restart: \
                 make the credentials directory writable for hypha",
                self.cert_path.display()
            ),
        }
    }
}

/// Has the sessions behind `sessions` replaced by connections with the
/// current certificate, one at a time, each within [`MOVE_TIMEOUT`]; with
/// `first_only` until one is replaced. Counts the replaced ones. A session
/// that ended counts as neither replaced nor failed: its reconnect presents
/// the current certificate.
async fn move_each(sessions: &[&mpsc::Sender<ControlRequest>], first_only: bool) -> usize {
    let mut replaced = 0;
    for requests in sessions {
        let deadline = Instant::now() + MOVE_TIMEOUT;
        let (done, answered) = oneshot::channel();
        let asked = async {
            requests
                .send(ControlRequest::Move { deadline, done })
                .await
                .ok()?;
            answered.await.ok()
        };
        match tokio::time::timeout_at(deadline, asked).await {
            Ok(Some(Ok(()))) => replaced += 1,
            Ok(Some(Err(err))) => {
                warn!("cannot move a session to the renewed certificate: {err}")
            }
            Ok(None) => {}
            Err(_) => warn!("cannot move a session to the renewed certificate in time"),
        }
        if first_only && replaced > 0 {
            break;
        }
    }
    replaced
}

/// What a check does when the certificate is due.
#[derive(Debug, PartialEq)]
enum Due {
    NoSession,
    /// Renew over this session.
    Renew(u64),
    /// No session's certificate on the edge is valid: replace one first.
    MoveFirst,
}

/// What to do with the certificate due, given the live `sessions`
/// (connection, session id, expiry of the certificate the edge holds for
/// it) and the connection the last renewal was tried over.
fn when_due<S: Ord>(sessions: &[(&S, u64, i64)], now: i64, last: Option<&S>) -> Due {
    if sessions.is_empty() {
        return Due::NoSession;
    }
    let mut valid: Vec<(&S, u64)> = sessions
        .iter()
        .filter(|(_, _, until)| *until > now)
        .map(|(slot, id, _)| (*slot, *id))
        .collect();
    valid.sort_unstable();
    next_in_rotation(&valid, last).map_or(Due::MoveFirst, Due::Renew)
}

/// The session to renew over next, of `valid` (connection and session id,
/// ascending): the first on a connection after `last`, else the first one.
fn next_in_rotation<S: Ord>(valid: &[(&S, u64)], last: Option<&S>) -> Option<u64> {
    last.and_then(|last| valid.iter().find(|(slot, _)| *slot > last))
        .or(valid.first())
        .map(|(_, id)| *id)
}

/// The sessions of `sessions` (id, expiry of the certificate the edge holds
/// for it) on a certificate that expires before `not_after`.
fn stale(sessions: &[(u64, i64)], not_after: i64) -> Vec<u64> {
    sessions
        .iter()
        .filter(|(_, until)| *until < not_after)
        .map(|(id, _)| *id)
        .collect()
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connections_take_turns() {
        let none: [(&u8, u64); 0] = [];
        assert_eq!(next_in_rotation(&none, None), None);
        assert_eq!(next_in_rotation(&none, Some(&3)), None);
        let valid = [(&2, 10), (&5, 4), (&9, 7)];
        assert_eq!(next_in_rotation(&valid, None), Some(10));
        assert_eq!(next_in_rotation(&valid, Some(&2)), Some(4));
        assert_eq!(next_in_rotation(&valid, Some(&5)), Some(7));
        assert_eq!(next_in_rotation(&valid, Some(&9)), Some(10));
        // The last connection is gone: the one after it, or from the start.
        assert_eq!(next_in_rotation(&valid, Some(&4)), Some(4));
        assert_eq!(next_in_rotation(&valid, Some(&12)), Some(10));
        assert_eq!(next_in_rotation(&[(&7, 1)], Some(&7)), Some(1));
        // A connection that keeps reconnecting gets new session ids; the
        // turn still comes back to the one before it.
        for id in 20..23 {
            let valid = [(&0, 1), (&1, id)];
            assert_eq!(next_in_rotation(&valid, Some(&0)), Some(id));
            assert_eq!(next_in_rotation(&valid, Some(&1)), Some(1));
        }
    }

    #[test]
    fn renews_over_a_valid_session_else_moves_one_first() {
        const NOW: i64 = 1_800_000_000;
        const DAY: i64 = 86_400;
        assert_eq!(when_due::<u8>(&[], NOW, None), Due::NoSession);
        let sessions = [(&0, 1, NOW - DAY), (&1, 2, NOW + DAY), (&2, 3, NOW + DAY)];
        assert_eq!(when_due(&sessions, NOW, None), Due::Renew(2));
        assert_eq!(when_due(&sessions, NOW, Some(&1)), Due::Renew(3));
        assert_eq!(when_due(&sessions, NOW, Some(&2)), Due::Renew(2));
        let expired = [(&0, 1, NOW - DAY), (&1, 2, NOW)];
        assert_eq!(when_due(&expired, NOW, Some(&0)), Due::MoveFirst);
    }

    /// A session that answers a `Move` with `result`, or ends on it (`None`).
    fn answering(result: Option<Result<(), String>>) -> mpsc::Sender<ControlRequest> {
        let (requests, mut asked) = mpsc::channel(1);
        tokio::spawn(async move {
            if let Some(ControlRequest::Move { done, .. }) = asked.recv().await
                && let Some(result) = result
            {
                let _ = done.send(result);
            }
        });
        requests
    }

    #[tokio::test]
    async fn moves_one_at_a_time() {
        let failing = answering(Some(Err("unreachable".into())));
        let ended = answering(None);
        let replaced = answering(Some(Ok(())));
        let (untouched, mut asked) = mpsc::channel(1);
        let sessions = [&failing, &ended, &replaced, &untouched];
        assert_eq!(move_each(&sessions, true).await, 1);
        assert!(
            asked.try_recv().is_err(),
            "asked after the first replacement"
        );

        let ended = answering(None);
        let failing = answering(Some(Err("unreachable".into())));
        let sessions = [&ended, &failing];
        assert_eq!(move_each(&sessions, true).await, 0);
        let replaced = [answering(Some(Ok(()))), answering(Some(Ok(())))];
        let sessions = [&replaced[0], &ended, &replaced[1]];
        assert_eq!(move_each(&sessions, false).await, 2);
    }

    #[test]
    fn stale_sessions_hold_an_older_certificate() {
        const NOW: i64 = 1_800_000_000;
        const DAY: i64 = 86_400;
        let sessions = [
            (0, NOW + 90 * DAY),
            (1, NOW + 10 * DAY),
            (2, NOW - DAY),
            (3, NOW + 91 * DAY),
        ];
        assert_eq!(stale(&sessions, NOW + 90 * DAY), [1, 2]);
        assert_eq!(stale(&sessions, NOW + 10 * DAY), [2]);
        assert!(stale(&sessions, NOW - DAY).is_empty());
        assert!(stale(&[], NOW).is_empty());
    }
}
