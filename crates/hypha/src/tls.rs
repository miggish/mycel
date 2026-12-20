//! TLS to `https://` local services: the certificate is checked against the
//! public roots, a CA file, or not at all (the handshake signatures are always
//! checked). ALPN offers HTTP/1.1 only: over h2 the URI's authority would
//! replace the visitor's `Host`.

use std::{error::Error as StdError, io, path::PathBuf, sync::Arc};

use hyper_rustls::{FixedServerNameResolver, HttpsConnector, HttpsConnectorBuilder};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::TokioExecutor,
};
use mycel_tunnel::{body::TunnelBody, frame::ErrorCode, pki};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::CryptoProvider,
    pki_types::{CertificateDer, ServerName, UnixTime},
};

pub(crate) type HttpsClient = Client<HttpsConnector<HttpConnector>, TunnelBody>;

/// How the certificate of an `https://` service is checked.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Trust {
    /// The webpki roots.
    Public,
    /// Only the CA(s) in this PEM file.
    Ca(PathBuf),
    /// Any certificate.
    Any,
}

/// What makes two `https://` services share a client.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TlsSettings {
    pub trust: Trust,
    /// SNI and the name the certificate must have [default: the URL's
    /// host].
    pub server_name: Option<String>,
}

/// `name` as a TLS server name (IPv6 literals without brackets).
pub(crate) fn server_name(name: &str) -> Result<ServerName<'static>, String> {
    let bare = name
        .strip_prefix('[')
        .and_then(|n| n.strip_suffix(']'))
        .unwrap_or(name);
    ServerName::try_from(bare.to_owned()).map_err(|err| format!("server_name {name:?}: {err}"))
}

/// The client for `settings`; reads the CA file.
pub(crate) fn client(settings: &TlsSettings) -> Result<HttpsClient, String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .expect("ring supports TLS 1.2 and 1.3");
    let config = match &settings.trust {
        Trust::Public => builder.with_root_certificates(RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        }),
        Trust::Ca(path) => builder.with_root_certificates(load_ca(path)?),
        Trust::Any => builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyCertificate(provider))),
    }
    .with_no_client_auth();
    let connector = HttpsConnectorBuilder::new()
        .with_tls_config(config)
        .https_only();
    let connector = match &settings.server_name {
        Some(name) => {
            connector.with_server_name_resolver(FixedServerNameResolver::new(server_name(name)?))
        }
        None => connector,
    }
    .enable_http1()
    .build();
    Ok(Client::builder(TokioExecutor::new()).build(connector))
}

fn load_ca(path: &PathBuf) -> Result<RootCertStore, String> {
    let pem = std::fs::read_to_string(path)
        .map_err(|err| format!("cannot read ca {}: {err}", path.display()))?;
    let certs = pki::certs_from_pem(&pem).map_err(|err| format!("ca {}: {err}", path.display()))?;
    let mut roots = RootCertStore::empty();
    for cert in certs {
        roots
            .add(cert)
            .map_err(|err| format!("ca {}: {err}", path.display()))?;
    }
    Ok(roots)
}

/// The stream error for a failed request to an origin service: a refused
/// connection, a failed TLS handshake or a bad certificate (only while
/// connecting: a TLS error later is a broken connection).
pub(crate) fn origin_error(
    err: &hyper_util::client::legacy::Error,
    name: &str,
) -> mycel_tunnel::frame::StreamError {
    use mycel_tunnel::frame::StreamError;
    let message = mycel_tunnel::error_chain(err);
    if !err.is_connect() {
        return StreamError {
            code: ErrorCode::Internal,
            message,
        };
    }
    for cause in causes(err) {
        if let Some(err) = cause.downcast_ref::<rustls::Error>() {
            return match err {
                rustls::Error::InvalidCertificate(cert) => StreamError {
                    code: ErrorCode::OriginTlsCertificate,
                    message: certificate_detail(cert, name),
                },
                other => StreamError {
                    code: ErrorCode::OriginTlsHandshake,
                    message: format!(
                        "TLS handshake with the service failed: {other} (does this port speak \
                         TLS?)"
                    ),
                },
            };
        }
    }
    StreamError {
        code: ErrorCode::OriginUnreachable,
        message,
    }
}

/// `err` and its sources, including what an `io::Error` wraps (its
/// `source()` skips that).
fn causes<'a>(
    err: &'a (dyn StdError + 'static),
) -> impl Iterator<Item = &'a (dyn StdError + 'static)> {
    std::iter::successors(Some(err), |&err| {
        match err.downcast_ref::<io::Error>().and_then(io::Error::get_ref) {
            Some(inner) => Some(inner as &(dyn StdError + 'static)),
            None => err.source(),
        }
    })
}

/// What is wrong with the service's certificate, for the log and the error
/// page.
fn certificate_detail(err: &CertificateError, name: &str) -> String {
    let what = match err {
        CertificateError::Expired | CertificateError::ExpiredContext { .. } => {
            "it has expired".to_owned()
        }
        CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. } => {
            "it is not valid yet (check the clocks)".to_owned()
        }
        CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. } => {
            format!("it is not valid for {name} (set server_name?)")
        }
        CertificateError::UnknownIssuer => {
            "its issuer is not a trusted CA (self-signed? use ca or verify = \"none\")".to_owned()
        }
        CertificateError::Revoked => "it is revoked".to_owned(),
        other => other.to_string(),
    };
    format!("service certificate invalid for {name}: {what}")
}

/// `verify = "none"`: any certificate, but the handshake must be signed by
/// its key.
#[derive(Debug)]
struct AnyCertificate(Arc<CryptoProvider>);

impl ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use std::{convert::Infallible, net::SocketAddr};

    use bytes::Bytes;
    use http::{Request, Response};
    use http_body_util::BodyExt;
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;
    use mycel_tunnel::{body::full_body, frame::StreamError};
    use tokio::{io::AsyncWriteExt, net::TcpListener};

    use super::*;

    /// An HTTPS service for `localhost` with a certificate from a fresh CA,
    /// and the file with that CA.
    async fn service() -> (SocketAddr, PathBuf) {
        let ca = pki::Ca::generate("hypha test ca").unwrap();
        let (cert, key) = ca.issue_server(&["localhost".to_owned()]).unwrap();
        let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            pki::certs_from_pem(&cert).unwrap(),
            pki::key_from_pem(&key).unwrap(),
        )
        .unwrap();
        // Offers h2 (but only speaks HTTP/1.1 afterwards: a client that
        // takes h2 fails).
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (tcp, _) = listener.accept().await.unwrap();
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let hello = service_fn(|request: Request<hyper::body::Incoming>| async move {
                        let body = if request.uri().path() == "/seen" {
                            let host = request.headers().get("host").and_then(|h| h.to_str().ok());
                            Bytes::from(format!("{:?} {}", request.version(), host.unwrap_or("-")))
                        } else {
                            Bytes::from_static(b"hello")
                        };
                        Ok::<_, Infallible>(Response::new(http_body_util::Full::new(body)))
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(tls), hello)
                        .await;
                });
            }
        });
        let path = std::env::temp_dir().join(format!("hypha-ca-{}.pem", uuid::Uuid::new_v4()));
        std::fs::write(&path, ca.cert_pem()).unwrap();
        (addr, path)
    }

    async fn get(addr: SocketAddr, settings: TlsSettings) -> Result<Bytes, StreamError> {
        let client = client(&settings).unwrap();
        let request = Request::get(format!("https://{addr}/"))
            .body(full_body(Bytes::new()))
            .unwrap();
        let name = settings
            .server_name
            .clone()
            .unwrap_or(addr.ip().to_string());
        let response = client
            .request(request)
            .await
            .map_err(|err| origin_error(&err, &name))?;
        Ok(response.into_body().collect().await.unwrap().to_bytes())
    }

    fn settings(trust: Trust, server_name: Option<&str>) -> TlsSettings {
        TlsSettings {
            trust,
            server_name: server_name.map(Into::into),
        }
    }

    #[tokio::test]
    async fn strict_by_default_and_opt_outs() {
        let (addr, ca_file) = service().await;

        let err = get(addr, settings(Trust::Public, Some("localhost")))
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::OriginTlsCertificate, "{}", err.message);
        assert!(err.message.contains("not a trusted CA"), "{}", err.message);

        let ca = settings(Trust::Ca(ca_file.clone()), Some("localhost"));
        assert_eq!(get(addr, ca).await.unwrap(), "hello");

        let wrong_name = settings(Trust::Ca(ca_file.clone()), Some("other.test"));
        let err = get(addr, wrong_name).await.unwrap_err();
        assert_eq!(err.code, ErrorCode::OriginTlsCertificate, "{}", err.message);
        assert!(err.message.contains("other.test"), "{}", err.message);

        // The URL's host (an IP) is not in the certificate.
        let err = get(addr, settings(Trust::Ca(ca_file.clone()), None))
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::OriginTlsCertificate, "{}", err.message);

        assert_eq!(
            get(addr, settings(Trust::Any, None)).await.unwrap(),
            "hello"
        );
        let _ = std::fs::remove_file(ca_file);
    }

    /// A service that offers h2 gets HTTP/1.1 and the visitor's `Host`.
    #[tokio::test]
    async fn http1_with_the_visitors_host() {
        let (addr, ca_file) = service().await;
        let client = client(&settings(Trust::Any, None)).unwrap();
        let request = Request::get(format!("https://{addr}/seen"))
            .header("host", "app.example.com")
            .body(full_body(Bytes::new()))
            .unwrap();
        let response = client.request(request).await.unwrap();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body, "HTTP/1.1 app.example.com");
        let _ = std::fs::remove_file(ca_file);
    }

    #[tokio::test]
    async fn plain_and_closed_ports() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut tcp, _) = listener.accept().await.unwrap();
                let _ = tcp
                    .write_all(b"HTTP/1.1 400 Bad Request\r\n\r\nnot tls at all")
                    .await;
            }
        });
        let err = get(addr, settings(Trust::Any, None)).await.unwrap_err();
        assert_eq!(err.code, ErrorCode::OriginTlsHandshake, "{}", err.message);

        let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = closed.local_addr().unwrap();
        drop(closed);
        let err = get(addr, settings(Trust::Any, None)).await.unwrap_err();
        assert_eq!(err.code, ErrorCode::OriginUnreachable, "{}", err.message);
    }

    #[test]
    fn bad_ca_files() {
        let dir = std::env::temp_dir().join(format!("hypha-ca-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let ca = |path: PathBuf| client(&settings(Trust::Ca(path), None)).err().unwrap();
        assert!(ca(dir.join("missing.pem")).contains("cannot read ca"));
        let empty = dir.join("empty.pem");
        std::fs::write(&empty, "no certificates here").unwrap();
        assert!(ca(empty).contains("ca "));
        let _ = std::fs::remove_dir_all(dir);
    }
}
