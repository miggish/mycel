//! HTTP heads and bodies to and from frames.

use std::io;

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt, stream};
use http::{HeaderMap, HeaderName, HeaderValue};
use http_body_util::{BodyExt, StreamBody, combinators::UnsyncBoxBody};
use hyper::body::{Body, Frame as BodyFrame};

use crate::{
    conn::{FrameReader, FrameWriter},
    frame::{CodecError, Frame, Headers, MAX_DATA_CHUNK},
};

/// A body that streams from a tunnel stream (or anywhere else).
pub type TunnelBody = UnsyncBoxBody<Bytes, io::Error>;

/// Header fields that apply to one connection only and are not forwarded
/// (RFC 9110, section 7.6.1).
const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// The end-to-end fields of `map` (RFC 9110, section 7.6.1).
fn end_to_end(map: &HeaderMap) -> impl Iterator<Item = (&HeaderName, &HeaderValue)> {
    let named_in_connection: Vec<String> = map
        .get_all(http::header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(|name| name.trim().to_ascii_lowercase())
        .collect();
    map.iter().filter(move |(name, _)| {
        let name = name.as_str();
        !HOP_BY_HOP.contains(&name) && !named_in_connection.iter().any(|n| n == name)
    })
}

/// The end-to-end fields of `map` for the wire: hop-by-hop fields and
/// fields named in `Connection` are left out.
pub fn headers_to_wire(map: &HeaderMap) -> Headers {
    end_to_end(map)
        .map(|(name, value)| (name.as_str().to_owned(), value.as_bytes().to_vec()))
        .collect()
}

/// The end-to-end fields of `map` as a new map, in the same order:
/// hop-by-hop fields and fields named in `Connection` are left out.
pub fn without_hop_by_hop(map: &HeaderMap) -> HeaderMap {
    let mut headers = HeaderMap::with_capacity(map.len());
    for (name, value) in end_to_end(map) {
        headers.append(name.clone(), value.clone());
    }
    headers
}

/// Header fields from the wire. Invalid names or values are dropped.
pub fn headers_from_wire(headers: Headers) -> HeaderMap {
    let mut map = HeaderMap::with_capacity(headers.len());
    for (name, value) in headers {
        if let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_bytes(&value),
        ) {
            map.append(name, value);
        }
    }
    map
}

/// Error while sending a body into a stream.
#[derive(Debug, thiserror::Error)]
pub enum SendBodyError {
    /// The body itself failed (e.g. the visitor's upload broke off).
    #[error("body: {0}")]
    Body(String),
    /// The stream failed.
    #[error("stream: {0}")]
    Stream(#[from] CodecError),
}

/// Sends `body` as `Data` frames (at most [`MAX_DATA_CHUNK`] each), its
/// trailers and `End`. Does not close the writer.
pub async fn send_body<B>(body: B, writer: &mut FrameWriter) -> Result<(), SendBodyError>
where
    B: Body<Data = Bytes>,
    B::Error: std::fmt::Display,
{
    let mut body = std::pin::pin!(body);
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|err| SendBodyError::Body(err.to_string()))?;
        match frame.into_data() {
            Ok(mut data) => {
                while !data.is_empty() {
                    let chunk = data.split_to(data.len().min(MAX_DATA_CHUNK));
                    writer.feed(Frame::Data(chunk)).await?;
                }
                writer.flush().await?;
            }
            Err(frame) => {
                if let Ok(trailers) = frame.into_trailers() {
                    writer
                        .feed(Frame::Trailers(headers_to_wire(&trailers)))
                        .await?;
                }
            }
        }
    }
    writer.send(Frame::End).await?;
    Ok(())
}

/// A body read from `Data` and `Trailers` frames until `End`. An `Error`
/// frame, an unexpected frame or the end of the stream before `End` make the
/// body fail.
pub fn recv_body(reader: FrameReader) -> TunnelBody {
    let frames = stream::unfold(Some(reader), |reader| async move {
        let mut reader = reader?;
        let item = match reader.next().await {
            Some(Ok(Frame::Data(data))) => Ok(BodyFrame::data(data)),
            Some(Ok(Frame::Trailers(trailers))) => {
                Ok(BodyFrame::trailers(headers_from_wire(trailers)))
            }
            Some(Ok(Frame::End)) => return None,
            Some(Ok(Frame::Error(err))) => {
                Err(io::Error::other(format!("{:?}: {}", err.code, err.message)))
            }
            Some(Ok(other)) => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected {} frame in a body", other.name()),
            )),
            Some(Err(err)) => Err(err.into()),
            None => Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "stream ended before the body was complete",
            )),
        };
        // An error ends the body.
        let reader = item.is_ok().then_some(reader);
        Some((item, reader))
    });
    StreamBody::new(frames).boxed_unsync()
}

/// A body with the whole content in memory.
pub fn full_body(data: impl Into<Bytes>) -> TunnelBody {
    http_body_util::Full::new(data.into())
        .map_err(|never| match never {})
        .boxed_unsync()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drops_hop_by_hop_fields() {
        let mut map = HeaderMap::new();
        map.insert("host", "app.example.com".parse().unwrap());
        map.insert("connection", "keep-alive, x-private".parse().unwrap());
        map.insert("keep-alive", "timeout=5".parse().unwrap());
        map.insert("x-private", "1".parse().unwrap());
        map.insert("transfer-encoding", "chunked".parse().unwrap());
        map.append("accept", "text/html".parse().unwrap());
        map.append("accept", "*/*".parse().unwrap());

        let wire = headers_to_wire(&map);
        let names: Vec<_> = wire.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(names, ["host", "accept", "accept"]);

        let back = headers_from_wire(wire);
        assert_eq!(back.get_all("accept").iter().count(), 2);
        assert_eq!(without_hop_by_hop(&map), back);
    }
}
