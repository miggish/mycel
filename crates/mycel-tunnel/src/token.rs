//! The tunnel token: everything `hypha enroll` needs in one string.
//!
//! `hypha1_` followed by base64url (no padding) of a JSON object:
//!
//! ```json
//! {"endpoint": "tunnel.example.com:443", "ca": "<hex SHA-256>", "secret": "mycel_enroll_…"}
//! ```
//!
//! - `endpoint`: where the agent dials first, any edge of the deployment (a name with the edges'
//!   addresses, or one edge's address).
//! - `ca`: SHA-256 of the edge CA certificate (DER), lowercase hex. The agent has no CA yet; it
//!   trusts the edge if the chain the edge presents holds a CA with this fingerprint and the edge's
//!   certificate is valid under it, and keeps that CA from then on.
//! - `secret`: the one-time enrollment token the edge checks.
//!
//! The prefix carries the format version: a new format gets a new prefix.

use std::{fmt, str::FromStr};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rustls::pki_types::CertificateDer;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Prefix of a tunnel token, with the format version.
pub const TOKEN_PREFIX: &str = "hypha1_";

/// A parsed tunnel token.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelToken {
    /// `host:port` the agent dials first.
    pub endpoint: String,
    /// Hex SHA-256 of the edge CA certificate (DER).
    pub ca: String,
    /// The one-time enrollment secret.
    pub secret: String,
}

impl fmt::Debug for TunnelToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TunnelToken")
            .field("endpoint", &self.endpoint)
            .field("ca", &self.ca)
            .finish_non_exhaustive()
    }
}

/// Why a string is not a valid tunnel token.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum TokenError {
    #[error("not a tunnel token (a tunnel token starts with {TOKEN_PREFIX})")]
    Prefix,
    #[error("tunnel token: {0}")]
    Invalid(String),
}

impl TunnelToken {
    /// A token for `endpoint` with the edge CA `edge_ca` and the enrollment
    /// secret `secret`.
    pub fn new(endpoint: &str, edge_ca: &CertificateDer<'_>, secret: &str) -> Self {
        Self {
            endpoint: endpoint.to_owned(),
            ca: fingerprint(edge_ca),
            secret: secret.to_owned(),
        }
    }

    /// The CA fingerprint as bytes.
    pub fn ca_sha256(&self) -> [u8; 32] {
        let mut out = [0; 32];
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&self.ca[2 * i..2 * i + 2], 16).unwrap_or(0);
        }
        out
    }

    fn check(&self) -> Result<(), TokenError> {
        check_endpoint(&self.endpoint)
            .map_err(|err| TokenError::Invalid(format!("endpoint: {err}")))?;
        let hex_ok = self.ca.len() == 64
            && self
                .ca
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if !hex_ok {
            return Err(TokenError::Invalid(
                "ca is not a lowercase hex SHA-256".into(),
            ));
        }
        if self.secret.trim().is_empty() {
            return Err(TokenError::Invalid("no secret".into()));
        }
        Ok(())
    }
}

impl fmt::Display for TunnelToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Strings only: cannot fail.
        let json = serde_json::to_vec(self).unwrap_or_default();
        write!(f, "{TOKEN_PREFIX}{}", URL_SAFE_NO_PAD.encode(json))
    }
}

impl FromStr for TunnelToken {
    type Err = TokenError;

    fn from_str(text: &str) -> Result<Self, TokenError> {
        let rest = text
            .trim()
            .strip_prefix(TOKEN_PREFIX)
            .ok_or(TokenError::Prefix)?;
        let json = URL_SAFE_NO_PAD
            .decode(rest)
            .map_err(|err| TokenError::Invalid(err.to_string()))?;
        let token: Self =
            serde_json::from_slice(&json).map_err(|err| TokenError::Invalid(err.to_string()))?;
        token.check()?;
        Ok(token)
    }
}

/// Lowercase hex SHA-256 of a DER certificate.
pub fn fingerprint(cert: &CertificateDer<'_>) -> String {
    Sha256::digest(cert.as_ref())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Checks `host:port`: a DNS name, an IPv4 address or a bracketed IPv6
/// address, and a port other than 0.
pub fn check_endpoint(endpoint: &str) -> Result<(), String> {
    let (host, port) = split_endpoint(endpoint)?;
    if host.is_empty() {
        return Err(format!("{endpoint:?} has no host"));
    }
    if host.parse::<std::net::IpAddr>().is_err() {
        let ok = host.len() <= 253
            && host.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            });
        if !ok {
            return Err(format!("{endpoint:?}: bad host {host:?}"));
        }
    }
    if port == 0 {
        return Err(format!("{endpoint:?}: port 0"));
    }
    Ok(())
}

/// The host (without brackets) and port of `host:port`.
pub fn split_endpoint(endpoint: &str) -> Result<(&str, u16), String> {
    let (host, port) = endpoint
        .rsplit_once(':')
        .ok_or_else(|| format!("{endpoint:?} is not host:port"))?;
    let host = match host.strip_prefix('[') {
        Some(inner) => inner
            .strip_suffix(']')
            .ok_or_else(|| format!("{endpoint:?}: unclosed ["))?,
        None if host.contains(':') => {
            return Err(format!("{endpoint:?}: write IPv6 addresses as [addr]:port"));
        }
        None => host,
    };
    let port = port
        .parse()
        .map_err(|_| format!("{endpoint:?}: bad port {port:?}"))?;
    Ok((host, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token() -> TunnelToken {
        TunnelToken {
            endpoint: "tunnel.example.com:443".into(),
            ca: "ab".repeat(32),
            secret: "mycel_enroll_0123".into(),
        }
    }

    fn encode(json: &str) -> String {
        format!("{TOKEN_PREFIX}{}", URL_SAFE_NO_PAD.encode(json))
    }

    #[test]
    fn round_trip() {
        let token = token();
        let text = token.to_string();
        assert!(text.starts_with(TOKEN_PREFIX));
        assert!(!text.contains('='), "no padding");
        assert_eq!(text.parse::<TunnelToken>().unwrap(), token);
        // Pasted with a newline.
        assert_eq!(format!(" {text}\n").parse::<TunnelToken>().unwrap(), token);
        assert_eq!(token.ca_sha256(), [0xab; 32]);
        assert!(!format!("{token:?}").contains("mycel_enroll"));

        let ca = rustls::pki_types::CertificateDer::from(vec![1, 2, 3]);
        let made = TunnelToken::new("[2001:db8::1]:7844", &ca, "s");
        assert_eq!(made.ca, fingerprint(&ca));
        assert_eq!(made.to_string().parse::<TunnelToken>().unwrap(), made);
    }

    #[test]
    fn rejects() {
        let good = token();
        let cases = [
            ("mycel_enroll_0123".to_owned(), "prefix"),
            (format!("{TOKEN_PREFIX}not base64!"), "base64"),
            (encode("[1, 2]"), "json"),
            (
                encode(r#"{"endpoint": "a:1", "ca": "ab"}"#),
                "missing field",
            ),
            (
                TunnelToken {
                    ca: "AB".repeat(32),
                    ..good.clone()
                }
                .to_string(),
                "upper case hex",
            ),
            (
                TunnelToken {
                    ca: "ab".repeat(31),
                    ..good.clone()
                }
                .to_string(),
                "short fingerprint",
            ),
            (
                TunnelToken {
                    secret: " ".into(),
                    ..good.clone()
                }
                .to_string(),
                "empty secret",
            ),
            (
                TunnelToken {
                    endpoint: "tunnel.example.com".into(),
                    ..good.clone()
                }
                .to_string(),
                "no port",
            ),
            (
                TunnelToken {
                    endpoint: "2001:db8::1:443".into(),
                    ..good.clone()
                }
                .to_string(),
                "bare IPv6",
            ),
        ];
        for (text, why) in cases {
            assert!(text.parse::<TunnelToken>().is_err(), "{why}: {text}");
        }
        assert_eq!(
            "mycel_enroll_0123".parse::<TunnelToken>(),
            Err(TokenError::Prefix)
        );
    }

    #[test]
    fn endpoints() {
        for ok in [
            "tunnel.example.com:443",
            "192.0.2.1:7844",
            "[2001:db8::1]:443",
            "localhost:1",
        ] {
            assert!(check_endpoint(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            ":443",
            "example.com:0",
            "example.com:http",
            "exa mple.com:443",
            "[2001:db8::1:443",
            "a..b:1",
        ] {
            assert!(check_endpoint(bad).is_err(), "{bad}");
        }
        assert_eq!(
            split_endpoint("[2001:db8::1]:443"),
            Ok(("2001:db8::1", 443))
        );
    }
}
