//! Watches the visitor's request body on its way to an origin. A fetch that
//! runs out of time while the edge waits on the visitor is the visitor's
//! fault (408, no origin or connector is backed off); a body that breaks off
//! is marked [`UploadFailed`] (400).

use std::{
    error::Error as StdError,
    fmt, io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
};

use bytes::Bytes;
use http::request::Parts;
use http_body_util::BodyExt;
use hyper::body::{Body, Frame, SizeHint};
use mycel_tunnel::body::TunnelBody;

/// How a visitor's upload goes; in the request's extensions while it is
/// fetched (see [`Upload::of`]).
#[derive(Clone, Default)]
pub(crate) struct Upload(Arc<State>);

#[derive(Default)]
struct State {
    /// The last poll of the body found nothing from the visitor yet.
    waiting: AtomicBool,
    /// The body ended or failed.
    done: AtomicBool,
}

impl Upload {
    /// Wraps `body` and returns it with the handle that reports how it goes.
    pub(crate) fn watch(body: TunnelBody) -> (TunnelBody, Self) {
        let upload = Self::default();
        let watched = Watched {
            inner: body,
            state: upload.0.clone(),
        };
        (watched.boxed_unsync(), upload)
    }

    /// The upload of the request with `parts`, if it is watched.
    pub(crate) fn of(parts: &Parts) -> Option<&Self> {
        parts.extensions.get::<Self>()
    }

    /// Whether the edge waits on the visitor for more of the body: its last
    /// read found nothing, and it has not ended. A body the origin does not
    /// read (it does not take more, or answers first) is not stalled.
    pub(crate) fn stalled(&self) -> bool {
        self.0.waiting.load(Ordering::Relaxed) && !self.0.done.load(Ordering::Relaxed)
    }
}

/// A body that notes in its [`State`] how its reads go.
struct Watched {
    inner: TunnelBody,
    state: Arc<State>,
}

impl Body for Watched {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        let polled = Pin::new(&mut self.inner).poll_frame(cx);
        let state = &self.state;
        match &polled {
            Poll::Pending => state.waiting.store(true, Ordering::Relaxed),
            Poll::Ready(Some(Ok(_))) => state.waiting.store(false, Ordering::Relaxed),
            Poll::Ready(None | Some(Err(_))) => {
                state.waiting.store(false, Ordering::Relaxed);
                state.done.store(true, Ordering::Relaxed);
            }
        }
        polled.map_err(|err| io::Error::other(UploadFailed(err)))
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// The visitor's request body broke off (or was not what it said): the
/// visitor's fault, not the origin's. Found in an error's causes by
/// `super::request_error`.
#[derive(Debug)]
pub(crate) struct UploadFailed(io::Error);

impl fmt::Display for UploadFailed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the visitor's request body: {}", self.0)
    }
}

impl StdError for UploadFailed {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        Some(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use mycel_tunnel::body::full_body;

    use super::*;

    type Sender = tokio::sync::mpsc::UnboundedSender<io::Result<Bytes>>;

    /// The parts sent on a channel as a body; an `Err` part fails it.
    struct Parts(tokio::sync::mpsc::UnboundedReceiver<io::Result<Bytes>>);

    impl Body for Parts {
        type Data = Bytes;
        type Error = io::Error;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
            self.0
                .poll_recv(cx)
                .map(|part| part.map(|part| part.map(Frame::data)))
        }
    }

    fn channel() -> (Sender, TunnelBody) {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        (tx, Parts(rx).boxed_unsync())
    }

    #[tokio::test]
    async fn stalled_only_while_waiting_on_the_visitor() {
        let (tx, body) = channel();
        let (mut body, upload) = Upload::watch(body);
        assert!(!upload.stalled(), "not read yet");
        tx.send(Ok(Bytes::from("part"))).unwrap();
        assert!(body.frame().await.unwrap().is_ok());
        assert!(!upload.stalled(), "it delivered");
        let next = tokio::time::timeout(Duration::from_millis(50), body.frame()).await;
        assert!(next.is_err());
        assert!(upload.stalled(), "waiting for more");
        drop(tx);
        assert!(body.frame().await.is_none());
        assert!(!upload.stalled(), "ended");

        let (_, upload) = Upload::watch(full_body("whole"));
        assert!(!upload.stalled());
    }

    #[tokio::test]
    async fn the_visitors_errors_are_marked() {
        let (tx, body) = channel();
        let (mut body, upload) = Upload::watch(body);
        tx.send(Err(io::Error::other("connection reset"))).unwrap();
        let err = body.frame().await.unwrap().unwrap_err();
        let marked = err.get_ref().unwrap().downcast_ref::<UploadFailed>();
        assert!(marked.is_some(), "{err}");
        assert!(err.to_string().contains("connection reset"), "{err}");
        assert!(!upload.stalled());
    }
}
