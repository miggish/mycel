//! A tunnel connection (QUIC) and its streams as frames.

use std::{io, net::SocketAddr, time::Duration};

use rustls::pki_types::CertificateDer;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::codec::{FramedRead, FramedWrite};

use crate::frame::FrameCodec;

/// Receiving half of a stream, as frames.
pub type FrameReader = FramedRead<Box<dyn AsyncRead + Send + Unpin>, FrameCodec>;
/// Sending half of a stream, as frames. Closing it (`SinkExt::close`) ends the
/// stream gracefully.
pub type FrameWriter = FramedWrite<Box<dyn AsyncWrite + Send + Unpin>, FrameCodec>;

/// One tunnel connection between an agent and an edge.
#[derive(Debug, Clone)]
pub struct Connection(quinn::Connection);

impl From<quinn::Connection> for Connection {
    fn from(conn: quinn::Connection) -> Self {
        Self(conn)
    }
}

impl Connection {
    /// Opens a new bidirectional stream. The peer sees it with the first frame.
    pub async fn open(&self) -> io::Result<(FrameWriter, FrameReader)> {
        let (send, recv) = self.0.open_bi().await.map_err(io::Error::from)?;
        Ok(framed(send, recv))
    }

    /// Waits for the next stream the peer opens. `None` once the connection is
    /// closed.
    pub async fn accept(&self) -> Option<(FrameWriter, FrameReader)> {
        let (send, recv) = self.0.accept_bi().await.ok()?;
        Some(framed(send, recv))
    }

    /// Waits until the connection is closed, by either side or by timeout.
    /// Returns the reason.
    pub async fn closed(&self) -> String {
        self.0.closed().await.to_string()
    }

    /// Closes the connection at once; streams still open are reset.
    pub fn close(&self, reason: &str) {
        self.0.close(0u32.into(), reason.as_bytes());
    }

    pub fn remote_address(&self) -> SocketAddr {
        self.0.remote_address()
    }

    /// The current round-trip time estimate of the connection.
    pub fn rtt(&self) -> Duration {
        self.0.rtt()
    }

    /// Whether the connection is closed (by either side or by timeout).
    pub fn is_closed(&self) -> bool {
        self.0.close_reason().is_some()
    }

    /// The ALPN protocol both sides agreed on.
    pub fn alpn(&self) -> Option<Vec<u8>> {
        self.0
            .handshake_data()?
            .downcast::<quinn::crypto::rustls::HandshakeData>()
            .ok()?
            .protocol
    }

    /// The certificate chain the peer presented, leaf first.
    pub fn peer_certificates(&self) -> Option<Vec<CertificateDer<'static>>> {
        self.0
            .peer_identity()?
            .downcast::<Vec<CertificateDer<'static>>>()
            .ok()
            .map(|certs| *certs)
    }
}

fn framed(
    send: impl AsyncWrite + Send + Unpin + 'static,
    recv: impl AsyncRead + Send + Unpin + 'static,
) -> (FrameWriter, FrameReader) {
    let send: Box<dyn AsyncWrite + Send + Unpin> = Box::new(send);
    let recv: Box<dyn AsyncRead + Send + Unpin> = Box::new(recv);
    (
        FramedWrite::new(send, FrameCodec),
        FramedRead::new(recv, FrameCodec),
    )
}
