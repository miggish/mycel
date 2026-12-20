//! The listener for agent connections: enrollment and tunnel sessions.

use std::{sync::Arc, time::Duration};

use futures_util::{SinkExt, StreamExt, future::BoxFuture};
use mycel_tunnel::{
    ALPN_ENROLL, ALPN_TUNNEL, PROTOCOL_VERSION,
    conn::{Connection, FrameReader, FrameWriter},
    frame::{
        AgentInfo, EdgeList, Enroll, Enrolled, Frame, HealthReport, Hello, Reject, RejectCode,
        Renew, RenewRefused, Renewed, Welcome,
    },
    pki,
};
use tokio::{sync::watch, time::timeout};
use tracing::{debug, info, warn};

use crate::{edge::Ctx, registry::Session, sync};

/// Time an agent has for its first stream and frame.
const FIRST_FRAME_TIMEOUT: Duration = Duration::from_secs(10);
/// Time the agent has to read a final answer before the edge closes.
const LINGER: Duration = Duration::from_secs(5);
/// Longest value of an agent's details the edge keeps (they travel in
/// session reports).
const MAX_AGENT_FIELD: usize = 255;
/// Control frames of a session read in a row before the edge list and a
/// renewal in flight get a turn.
const READ_BUDGET: u32 = 32;

pub(crate) async fn serve(endpoint: quinn::Endpoint, ctx: Arc<Ctx>) {
    while let Some(incoming) = endpoint.accept().await {
        let ctx = ctx.clone();
        tokio::spawn(async move {
            let remote = incoming.remote_address();
            let conn = match incoming.await {
                Ok(conn) => Connection::from(conn),
                Err(err) => {
                    debug!(%remote, "agent handshake failed: {err}");
                    return;
                }
            };
            match conn.alpn().as_deref() {
                Some(ALPN_ENROLL) => enroll(conn, &ctx).await,
                Some(ALPN_TUNNEL) => session(conn, &ctx).await,
                _ => conn.close("unknown protocol"),
            }
        });
    }
}

/// The first stream the agent opens and its first frame.
async fn first_frame(conn: &Connection) -> Option<(FrameWriter, FrameReader, Frame)> {
    timeout(FIRST_FRAME_TIMEOUT, async {
        let (writer, mut reader) = conn.accept().await?;
        let frame = reader.next().await?.ok()?;
        Some((writer, reader, frame))
    })
    .await
    .ok()
    .flatten()
}

/// Sends a last frame, ends the stream and gives the agent time to read it.
async fn answer_and_close(conn: &Connection, mut writer: FrameWriter, frame: Frame) {
    let _ = writer.send(frame).await;
    let _ = writer.close().await;
    let _ = timeout(LINGER, conn.closed()).await;
    conn.close("done");
}

fn reject(code: RejectCode, reason: impl Into<String>) -> Frame {
    Frame::Reject(Reject {
        code,
        reason: reason.into(),
    })
}

async fn enroll(conn: Connection, ctx: &Ctx) {
    let remote = conn.remote_address();
    let Some((writer, _reader, frame)) = first_frame(&conn).await else {
        conn.close("no enrollment request");
        return;
    };
    let answer = match frame {
        Frame::Enroll(request) => enroll_answer(request, ctx).await,
        other => reject(
            RejectCode::Protocol,
            format!("expected Enroll, got {}", other.name()),
        ),
    };
    match &answer {
        Frame::Enrolled(enrolled) => {
            info!(%remote, tunnel = %enrolled.tunnel_id, "agent enrolled");
        }
        Frame::Reject(rejected) => {
            warn!(%remote, code = ?rejected.code, "enrollment refused: {}", rejected.reason);
        }
        _ => {}
    }
    answer_and_close(&conn, writer, answer).await;
}

async fn enroll_answer(request: Enroll, ctx: &Ctx) -> Frame {
    match ctx.enroll_agent(&request.token, &request.csr_der).await {
        Ok((tunnel_id, cert_der)) => Frame::Enrolled(Enrolled {
            tunnel_id,
            cert_der,
        }),
        Err(refusal) => reject(refusal.code, refusal.reason),
    }
}

/// A tunnel session.
async fn session(conn: Connection, ctx: &Ctx) {
    let remote = conn.remote_address();
    let Some(tunnel_id) = conn
        .peer_certificates()
        .and_then(|chain| chain.first().and_then(pki::tunnel_id))
    else {
        debug!(%remote, "tunnel connection without a tunnel certificate");
        conn.close("client certificate required");
        return;
    };
    let Some((mut writer, mut reader, frame)) = first_frame(&conn).await else {
        conn.close("no Hello");
        return;
    };
    let Frame::Hello(hello) = frame else {
        let frame = reject(
            RejectCode::Protocol,
            format!("expected Hello, got {}", frame.name()),
        );
        answer_and_close(&conn, writer, frame).await;
        return;
    };
    if let Some(refusal) = check_hello(&hello, tunnel_id, ctx).await {
        if let Frame::Reject(r) = &refusal {
            warn!(%remote, tunnel = %tunnel_id, code = ?r.code, "agent refused: {}", r.reason);
        }
        answer_and_close(&conn, writer, refusal).await;
        return;
    }
    // The agent sends its details right after Hello (read once the Hello
    // checked out: a wrong version gets its Reject at once).
    let agent = match timeout(FIRST_FRAME_TIMEOUT, reader.next()).await {
        Ok(Some(Ok(Frame::Agent(info)))) => agent_info(info),
        Ok(Some(Ok(other))) => {
            let frame = reject(
                RejectCode::Protocol,
                format!("expected Agent, got {}", other.name()),
            );
            answer_and_close(&conn, writer, frame).await;
            return;
        }
        _ => {
            conn.close("no Agent");
            return;
        }
    };

    let session = Arc::new(Session::new(
        tunnel_id,
        hello.connector_id,
        hello.conn_index,
        agent,
        conn.clone(),
    ));
    let welcome = Frame::Welcome(Welcome {
        pop: ctx.pop.clone(),
        session_id: session.id,
    });
    if writer.send(welcome).await.is_err() {
        return;
    }
    ctx.registry.add(session.clone());
    info!(
        %remote,
        tunnel = %tunnel_id,
        session = %session.id,
        connector = %hello.connector_id,
        conn = hello.conn_index,
        agent = %hello.agent,
        host = %session.agent.hostname,
        "agent connected"
    );

    // The session lives as long as the connection and its control stream.
    let reason = {
        let session = &*session;
        control(
            &mut reader,
            &mut writer,
            conn.closed(),
            ctx.edges.subscribe(),
            |report| ctx.registry.set_health(session, report),
            |renew| {
                Box::pin(async move { renew_answer(session, renew.id, &renew.csr_der, ctx).await })
            },
        )
        .await
    };
    let reason = if conn.is_closed() {
        conn.closed().await
    } else {
        reason
    };
    ctx.registry.remove(&session);
    conn.close("session ended");
    info!(tunnel = %tunnel_id, session = %session.id, "agent disconnected: {reason}");
}

/// Serves a session's control stream until it ends or `closed` resolves,
/// and says why. The agent gets the edge list at once and whenever it
/// changes; it reports its services' health (to `health`) and asks for
/// certificate renewals, one at a time (answered by `start_renewal`); the
/// session goes on while the store or the API signs. Frames the agent sent
/// come first, so a `Renew` read before the answer to the last one is
/// written is refused. After [`READ_BUDGET`] frames in a row the rest gets a turn,
/// so an agent that keeps sending cannot hold up its edge list or the
/// renewal in flight.
async fn control<'a>(
    reader: &mut FrameReader,
    writer: &mut FrameWriter,
    closed: impl Future<Output = String>,
    mut edges: watch::Receiver<Arc<Vec<sync::SyncEdge>>>,
    mut health: impl FnMut(HealthReport),
    start_renewal: impl Fn(Renew) -> BoxFuture<'a, Frame>,
) -> String {
    tokio::pin!(closed);
    let mut edges_open = true;
    let mut edges_due = true;
    let mut renewing: Option<BoxFuture<'a, Frame>> = None;
    let mut read = 0;
    loop {
        if edges_due {
            edges_due = false;
            let list = EdgeList {
                edges: edges
                    .borrow_and_update()
                    .iter()
                    .map(|e| e.to_info())
                    .collect(),
            };
            // A failed write shows as the end of the control stream.
            let _ = writer.send(Frame::Edges(list)).await;
        }
        tokio::select! {
            biased;
            frame = reader.next(), if read < READ_BUDGET => {
                read += 1;
                match frame {
                    Some(Ok(Frame::Health(report))) => health(report),
                    Some(Ok(Frame::Renew(renew))) if renewing.is_some() => {
                        let refusal = refuse_renewal(
                            renew.id,
                            RejectCode::Busy,
                            "a renewal is under way already",
                        );
                        let _ = writer.send(refusal).await;
                    }
                    Some(Ok(Frame::Renew(renew))) => renewing = Some(start_renewal(renew)),
                    Some(Ok(_)) => {}
                    _ => return "control stream ended".to_owned(),
                }
            }
            reason = &mut closed => return reason,
            changed = edges.changed(), if edges_open => {
                read = 0;
                match changed {
                    Ok(()) => edges_due = true,
                    Err(_) => edges_open = false,
                }
            }
            answer = in_flight(&mut renewing) => {
                read = 0;
                renewing = None;
                let _ = writer.send(answer).await;
            }
            // The rest had its turn; back to reading.
            () = std::future::ready(()), if read >= READ_BUDGET => read = 0,
        }
    }
}

/// The answer of the renewal in flight; pending while there is none.
async fn in_flight(renewing: &mut Option<BoxFuture<'_, Frame>>) -> Frame {
    match renewing {
        Some(renewal) => renewal.await,
        None => std::future::pending().await,
    }
}

/// Answers an agent's `Renew`: a certificate for the tunnel of the one on
/// the session, on the same key. Later renewals on the session go by the
/// new one.
async fn renew_answer(session: &Session, id: u64, csr_der: &[u8], ctx: &Ctx) -> Frame {
    let tunnel = session.tunnel_id;
    let Some(presented) = session.cert() else {
        return refuse_renewal(id, RejectCode::Protocol, "no certificate on this session");
    };
    match ctx.renew_agent(&presented, csr_der).await {
        Ok((tunnel_id, cert_der)) if tunnel_id == tunnel => {
            let cert = rustls::pki_types::CertificateDer::from(cert_der.clone());
            let not_after = pki::not_after(&cert).unwrap_or(0);
            ctx.registry.set_cert(session, cert);
            info!(%tunnel, session = %session.id, not_after, "agent certificate renewed");
            Frame::Renewed(Renewed { id, cert_der })
        }
        Ok((tunnel_id, _)) => {
            warn!(%tunnel, session = %session.id, "renewal came back for tunnel {tunnel_id}");
            refuse_renewal(id, RejectCode::Internal, "edge cannot renew now")
        }
        Err(refusal) => {
            warn!(
                %tunnel,
                session = %session.id,
                code = ?refusal.code,
                "certificate renewal refused: {}",
                refusal.reason
            );
            refuse_renewal(id, refusal.code, refusal.reason)
        }
    }
}

fn refuse_renewal(id: u64, code: RejectCode, reason: impl Into<String>) -> Frame {
    Frame::RenewRefused(RenewRefused {
        id,
        code,
        reason: reason.into(),
    })
}

/// The agent's details as the edge keeps them: without control characters
/// (JSON would write each as six bytes), each value cut to
/// [`MAX_AGENT_FIELD`] bytes.
fn agent_info(info: AgentInfo) -> sync::AgentInfo {
    let cut = |value: String| {
        let mut value: String = value.chars().filter(|c| !c.is_control()).collect();
        if value.len() > MAX_AGENT_FIELD {
            let mut end = MAX_AGENT_FIELD;
            while !value.is_char_boundary(end) {
                end -= 1;
            }
            value.truncate(end);
        }
        value
    };
    sync::AgentInfo {
        version: cut(info.version),
        hostname: cut(info.hostname),
        os: cut(info.os),
        arch: cut(info.arch),
    }
}

/// Refuses a `Hello` of another version than [`PROTOCOL_VERSION`], and
/// tunnels that are unknown or disabled.
async fn check_hello(hello: &Hello, tunnel_id: uuid::Uuid, ctx: &Ctx) -> Option<Frame> {
    if hello.version != PROTOCOL_VERSION {
        return Some(reject(
            RejectCode::Version,
            format!(
                "the edge speaks tunnel protocol version {PROTOCOL_VERSION}, the agent's Hello {}",
                hello.version
            ),
        ));
    }
    // A tunnel created a moment ago may not be in the snapshot yet.
    let enabled = match ctx.live.current().tunnel(tunnel_id) {
        Some(tunnel) => Some(tunnel.enabled),
        None => match ctx.refresh().await {
            Ok(()) => ctx.live.current().tunnel(tunnel_id).map(|t| t.enabled),
            Err(err) => {
                warn!("cannot fetch the config: {err}");
                return Some(reject(RejectCode::Internal, "edge cannot check the tunnel"));
            }
        },
    };
    match enabled {
        None => Some(reject(RejectCode::UnknownTunnel, "tunnel does not exist")),
        Some(false) => Some(reject(RejectCode::Disabled, "tunnel is disabled")),
        Some(true) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agent_details_are_cut() {
        let info = agent_info(AgentInfo {
            version: "0.1.0".into(),
            hostname: "ä".repeat(200),
            os: "x".repeat(300),
            arch: "x86\u{1}_\n64\u{7f}".into(),
        });
        assert_eq!(info.version, "0.1.0");
        assert_eq!(info.hostname, "ä".repeat(127), "at a char boundary");
        assert_eq!(info.os.len(), MAX_AGENT_FIELD);
        assert_eq!(info.arch, "x86_64");
    }

    /// An agent that sends without pause still gets the answer to its
    /// `Renew` and the changed edge list: the agent's frames here are all
    /// there to read at once, as on a stream that never runs dry.
    #[tokio::test]
    async fn control_frames_without_pause_hold_up_nothing() {
        use tokio_util::codec::{Encoder, FramedRead, FramedWrite};

        let mut sent = bytes::BytesMut::new();
        let mut codec = mycel_tunnel::frame::FrameCodec;
        let renew = Renew {
            id: 7,
            csr_der: Vec::new(),
        };
        codec.encode(Frame::Renew(renew), &mut sent).unwrap();
        for _ in 0..10_000 {
            let report = Frame::Health(HealthReport::default());
            codec.encode(report, &mut sent).unwrap();
        }
        let mut reader: FrameReader = FramedRead::new(
            Box::new(std::io::Cursor::new(sent.freeze())),
            mycel_tunnel::frame::FrameCodec,
        );
        let (written, answers) = tokio::io::duplex(1 << 20);
        let mut writer: FrameWriter =
            FramedWrite::new(Box::new(written), mycel_tunnel::frame::FrameCodec);

        let (edges, listed) = watch::channel(Arc::new(Vec::new()));
        let edge = sync::SyncEdge {
            pop: "test".into(),
            address: "edge.test:7844".into(),
            server_name: "edge.test".into(),
            mesh: None,
        };
        let mut reports = 0;
        let reason = control(
            &mut reader,
            &mut writer,
            std::future::pending(),
            listed,
            |_| {
                reports += 1;
                if reports == 100 {
                    edges.send_replace(Arc::new(vec![edge.clone()]));
                }
            },
            |renew| {
                Box::pin(async move {
                    // Answered on a later poll, as by the store.
                    tokio::task::yield_now().await;
                    Frame::Renewed(Renewed {
                        id: renew.id,
                        cert_der: Vec::new(),
                    })
                })
            },
        )
        .await;
        assert_eq!(reason, "control stream ended");
        assert_eq!(reports, 10_000);

        drop(writer);
        let frames: Vec<Frame> = FramedRead::new(answers, mycel_tunnel::frame::FrameCodec)
            .map(Result::unwrap)
            .collect()
            .await;
        let lists: Vec<usize> = frames
            .iter()
            .filter_map(|frame| match frame {
                Frame::Edges(list) => Some(list.edges.len()),
                _ => None,
            })
            .collect();
        assert_eq!(lists, [0, 1]);
        let renewed = frames
            .iter()
            .any(|frame| matches!(frame, Frame::Renewed(renewed) if renewed.id == 7));
        assert!(renewed, "{frames:?}");
    }
}
