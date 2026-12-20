//! TLS for visitors, over TCP and QUIC (HTTP/3): every handshake gets the
//! certificate of the site that serves its SNI name, or of that name's zone
//! (see [`crate::store::Snapshot::cert`]), from the edge's current snapshot.
//! A name without a certificate fails the handshake; there is no default
//! certificate.

use std::{fmt, sync::Arc};

use rustls::{
    ServerConfig,
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};

use crate::edge::Ctx;

struct SniResolver(Arc<Ctx>);

impl fmt::Debug for SniResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SniResolver")
    }
}

impl ResolvesServerCert for SniResolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let name = hello
            .server_name()?
            .trim_end_matches('.')
            .to_ascii_lowercase();
        self.0.live.current().cert(&name)
    }
}

/// The visitors' TLS configuration: TLS 1.2 and 1.3, h2 and HTTP/1.1.
pub(crate) fn server_config(ctx: Arc<Ctx>) -> Result<Arc<ServerConfig>, rustls::Error> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SniResolver(ctx)));
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

/// The visitors' TLS configuration for HTTP/3: TLS 1.3 only (QUIC), `h3`,
/// no 0-RTT (early data could be replayed).
pub(crate) fn h3_server_config(ctx: Arc<Ctx>) -> Result<ServerConfig, rustls::Error> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SniResolver(ctx)));
    config.alpn_protocols = vec![b"h3".to_vec()];
    config.max_early_data_size = 0;
    Ok(config)
}
