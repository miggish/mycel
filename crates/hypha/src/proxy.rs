//! One request stream: from the edge to the local service and back. An
//! upgrade becomes raw bytes both ways after the service's 101.

use std::{io, sync::Arc};

use futures_util::{SinkExt, StreamExt};
use http::{
    HeaderValue, Method, Request, Response, StatusCode, Uri,
    header::{self, HeaderName},
};
use http_body_util::BodyExt;
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::{TokioExecutor, TokioIo},
};
use mycel_tunnel::{
    body::{TunnelBody, full_body, headers_from_wire, headers_to_wire, recv_body, send_body},
    conn::{FrameReader, FrameWriter},
    error_chain,
    frame::{ErrorCode, Frame, RequestHead, ResponseHead, StreamError},
    upgrade,
};
use tracing::debug;

use crate::{
    ingress::{Ingress, Service},
    tls,
};

pub(crate) type OriginClient = Client<HttpConnector, TunnelBody>;

pub(crate) fn origin_client() -> OriginClient {
    Client::builder(TokioExecutor::new()).build_http()
}

const X_FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");
const X_FORWARDED_PROTO: HeaderName = HeaderName::from_static("x-forwarded-proto");

fn stream_error(code: ErrorCode, message: impl Into<String>) -> StreamError {
    StreamError {
        code,
        message: message.into(),
    }
}

/// Serves one request stream opened by the edge.
pub(crate) async fn handle(
    mut writer: FrameWriter,
    mut reader: FrameReader,
    ingress: Arc<Ingress>,
    client: OriginClient,
) {
    let (head, upgrade) = match reader.next().await {
        Some(Ok(Frame::RequestHead(head))) => (head, None),
        Some(Ok(Frame::UpgradeHead(head))) => (head.request, Some(head.upgrade)),
        other => {
            debug!("request stream did not start with RequestHead: {other:?}");
            let error = stream_error(ErrorCode::Protocol, "expected RequestHead");
            let _ = writer.send(Frame::Error(error)).await;
            let _ = writer.close().await;
            return;
        }
    };
    let host = host_of(&head.authority);
    let path = head.path.split('?').next().unwrap_or("/");
    let service = ingress.find(&host, path).clone();
    debug!(method = %head.method, %host, path = %head.path, ?service, ?upgrade, "request");
    // An upgrade has no body: the stream stays for the bytes after a 101.
    let (body, kept) = match upgrade {
        None => (recv_body(reader), None),
        Some(_) => (full_body(bytes::Bytes::new()), Some(reader)),
    };
    let protocol = upgrade.as_deref();

    let response = match service {
        Service::Status(status) => {
            let mut response = Response::new(full_body(bytes::Bytes::new()));
            *response.status_mut() = status;
            Ok(response)
        }
        Service::Http(authority) => match request(head, body, protocol, authority, "http") {
            Ok(request) => client
                .request(request)
                .await
                .map(|response| response.map(|body| body.map_err(io::Error::other).boxed_unsync()))
                .map_err(|err| {
                    let code = if err.is_connect() {
                        ErrorCode::OriginUnreachable
                    } else if upload_broke(&err) {
                        ErrorCode::Cancelled
                    } else {
                        ErrorCode::Internal
                    };
                    stream_error(code, error_chain(&err))
                }),
            Err(error) => Err(error),
        },
        Service::Https { authority, tls } => {
            let name = tls
                .server_name
                .clone()
                .unwrap_or_else(|| authority.host().to_owned());
            match (
                request(head, body, protocol, authority, "https"),
                ingress.https_client(&tls),
            ) {
                (Ok(request), Some(client)) => client
                    .request(request)
                    .await
                    .map(|response| {
                        response.map(|body| body.map_err(io::Error::other).boxed_unsync())
                    })
                    .map_err(|err| match upload_broke(&err) {
                        true => stream_error(ErrorCode::Cancelled, error_chain(&err)),
                        false => tls::origin_error(&err, &name),
                    }),
                (Err(error), _) => Err(error),
                (_, None) => Err(stream_error(
                    ErrorCode::Internal,
                    "no client for the service",
                )),
            }
        }
    };

    match response {
        Ok(response)
            if response.status() == StatusCode::SWITCHING_PROTOCOLS
                && let Some(reader) = kept =>
        {
            switch(response, writer, reader).await;
            return;
        }
        Ok(response) => {
            let (parts, body) = response.into_parts();
            let head = ResponseHead {
                status: parts.status.as_u16(),
                headers: headers_to_wire(&parts.headers),
            };
            if writer.send(Frame::ResponseHead(head)).await.is_err() {
                return;
            }
            if let Err(err) = send_body(body, &mut writer).await {
                debug!("response body: {err}");
                let error = stream_error(ErrorCode::OriginUnreachable, err.to_string());
                let _ = writer.send(Frame::Error(error)).await;
            }
        }
        Err(error) => {
            debug!(code = ?error.code, "request failed: {}", error.message);
            let _ = writer.send(Frame::Error(error)).await;
        }
    }
    let _ = writer.close().await;
}

/// The service switched protocols: the 101 to the edge, then the bytes
/// both ways until both sides closed (the edge minds the idle time).
async fn switch(mut response: Response<TunnelBody>, mut writer: FrameWriter, reader: FrameReader) {
    let upgraded = match hyper::upgrade::on(&mut response).await {
        Ok(upgraded) => upgraded,
        Err(err) => {
            debug!("upgrade: {err}");
            let error = stream_error(ErrorCode::Internal, format!("upgrade: {err}"));
            let _ = writer.send(Frame::Error(error)).await;
            let _ = writer.close().await;
            return;
        }
    };
    let head = ResponseHead {
        status: response.status().as_u16(),
        headers: headers_to_wire(response.headers()),
    };
    if writer.send(Frame::ResponseHead(head)).await.is_err() {
        return;
    }
    let stream = match upgrade::into_io(writer, reader).await {
        Ok(stream) => stream,
        Err(err) => return debug!("upgrade: {err}"),
    };
    if let Err(err) = upgrade::splice(stream, TokioIo::new(upgraded), None, |_, _| {}).await {
        debug!("upgraded connection: {err}");
    }
}

/// Whether a failed request broke off on the edge's side (the visitor's
/// upload stopped) rather than at the service.
fn upload_broke(err: &hyper_util::client::legacy::Error) -> bool {
    std::iter::successors(Some(err as &(dyn std::error::Error + 'static)), |err| {
        err.source()
    })
    .any(|cause| {
        cause
            .downcast_ref::<hyper::Error>()
            .is_some_and(hyper::Error::is_user)
    })
}

/// The request to the local service; with `upgrade`, asking it to switch
/// to that protocol.
fn request(
    head: RequestHead,
    body: TunnelBody,
    upgrade: Option<&str>,
    authority: http::uri::Authority,
    scheme: &str,
) -> Result<Request<TunnelBody>, StreamError> {
    let protocol = |message: String| stream_error(ErrorCode::Protocol, message);
    let uri = Uri::builder()
        .scheme(scheme)
        .authority(authority)
        .path_and_query(head.path.as_str())
        .build()
        .map_err(|err| protocol(format!("bad path {}: {err}", head.path)))?;
    let method = Method::from_bytes(head.method.as_bytes())
        .map_err(|err| protocol(format!("bad method {}: {err}", head.method)))?;

    let mut headers = headers_from_wire(head.headers);
    if !headers.contains_key(header::HOST)
        && let Ok(host) = HeaderValue::from_str(&head.authority)
    {
        headers.insert(header::HOST, host);
    }
    if let Some(ip) = head.client_ip {
        let value = match headers.get(&X_FORWARDED_FOR).and_then(|v| v.to_str().ok()) {
            Some(previous) => format!("{previous}, {ip}"),
            None => ip.to_string(),
        };
        if let Ok(value) = HeaderValue::from_str(&value) {
            headers.insert(X_FORWARDED_FOR, value);
        }
    }
    if let Ok(proto) = HeaderValue::from_str(&head.scheme) {
        headers.insert(X_FORWARDED_PROTO, proto);
    }

    if let Some(protocol) = upgrade {
        upgrade::add_fields(&mut headers, protocol);
    }

    let mut request = Request::new(body);
    *request.method_mut() = method;
    *request.uri_mut() = uri;
    *request.headers_mut() = headers;

    Ok(request)
}

/// Lowercase host without port.
fn host_of(authority: &str) -> String {
    let host = match authority.parse::<http::uri::Authority>() {
        Ok(authority) => authority.host().to_owned(),
        Err(_) => authority.to_owned(),
    };
    host.trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase()
}
