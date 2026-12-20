//! Ingress rules: which local service answers which host and path.
//!
//! Which hostnames reach this tunnel at all is decided on the edge; these
//! rules only pick the local service.

use std::collections::HashMap;

use http::{StatusCode, Uri, uri::Authority};
use tracing::warn;

pub use crate::tls::{TlsSettings, Trust};
use crate::{
    config::{RuleConfig, Verify},
    tls::{self, HttpsClient},
};

#[derive(Debug, thiserror::Error)]
pub enum IngressError {
    #[error("no ingress rules")]
    Empty,
    #[error("the last ingress rule must match everything (no hostname, no path)")]
    NoCatchAll,
    #[error("ingress rule {0} matches everything, so the rules after it never match")]
    EarlyCatchAll(usize),
    #[error("ingress rule {rule}: {reason}")]
    Rule { rule: usize, reason: String },
}

/// Where a request goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Service {
    /// A local HTTP service; the request path is appended.
    Http(Authority),
    /// A local HTTPS service; the request path is appended.
    Https {
        authority: Authority,
        tls: TlsSettings,
    },
    /// A fixed status without body.
    Status(StatusCode),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum HostMatch {
    Any,
    Exact(String),
    /// `*.example.com`, stored as `.example.com`.
    Subdomain(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PathMatch {
    Any,
    Exact(String),
    /// `/api/*`, stored as `/api/`.
    Prefix(String),
}

#[derive(Debug, Clone)]
struct Rule {
    host: HostMatch,
    path: PathMatch,
    service: Service,
}

#[derive(Debug, Clone)]
pub struct Ingress {
    rules: Vec<Rule>,
    /// One per distinct TLS setting of the `https://` services.
    clients: HashMap<TlsSettings, HttpsClient>,
}

impl Ingress {
    pub fn new(configs: &[RuleConfig]) -> Result<Self, IngressError> {
        if configs.is_empty() {
            return Err(IngressError::Empty);
        }
        let mut rules = Vec::with_capacity(configs.len());
        let mut clients = HashMap::new();
        for (i, config) in configs.iter().enumerate() {
            let number = i + 1;
            let rule_err = |reason: String| IngressError::Rule {
                rule: number,
                reason,
            };
            let host = match config.hostname.as_deref() {
                None | Some("*") => HostMatch::Any,
                Some(name) => match name.strip_prefix('*') {
                    Some(suffix) if suffix.starts_with('.') => {
                        HostMatch::Subdomain(suffix.to_ascii_lowercase())
                    }
                    Some(_) => return Err(rule_err(format!("bad wildcard hostname {name}"))),
                    None => HostMatch::Exact(name.to_ascii_lowercase()),
                },
            };
            let path = match config.path.as_deref() {
                None | Some("/*") => PathMatch::Any,
                Some(path) if !path.starts_with('/') => {
                    return Err(rule_err(format!("path {path} must start with /")));
                }
                Some(path) => match path.strip_suffix('*') {
                    Some(prefix) => PathMatch::Prefix(prefix.to_owned()),
                    None => PathMatch::Exact(path.to_owned()),
                },
            };
            let service = parse_service(config).map_err(rule_err)?;
            if let Service::Https { tls, .. } = &service
                && !clients.contains_key(tls)
            {
                clients.insert(tls.clone(), tls::client(tls).map_err(rule_err)?);
            }
            let catch_all = host == HostMatch::Any && path == PathMatch::Any;
            if catch_all && number != configs.len() {
                return Err(IngressError::EarlyCatchAll(number));
            }
            if !catch_all && number == configs.len() {
                return Err(IngressError::NoCatchAll);
            }
            rules.push(Rule {
                host,
                path,
                service,
            });
        }
        Ok(Self { rules, clients })
    }

    /// The service of rule `index` (0-based, in hypha.toml's order).
    pub(crate) fn service(&self, index: usize) -> Option<&Service> {
        self.rules.get(index).map(|rule| &rule.service)
    }

    /// The client for an `https://` service's settings.
    pub(crate) fn https_client(&self, tls: &TlsSettings) -> Option<&HttpsClient> {
        self.clients.get(tls)
    }

    /// The service for `host` (lowercase, without port) and `path` (without
    /// query). The last rule matches everything, so there always is one.
    pub fn find(&self, host: &str, path: &str) -> &Service {
        self.rules
            .iter()
            .find(|rule| {
                let host_ok = match &rule.host {
                    HostMatch::Any => true,
                    HostMatch::Exact(name) => name == host,
                    HostMatch::Subdomain(suffix) => host.ends_with(suffix.as_str()),
                };
                let path_ok = match &rule.path {
                    PathMatch::Any => true,
                    PathMatch::Exact(exact) => exact == path,
                    PathMatch::Prefix(prefix) => path.starts_with(prefix.as_str()),
                };
                host_ok && path_ok
            })
            .map(|rule| &rule.service)
            .unwrap_or(&self.rules[self.rules.len() - 1].service)
    }
}

fn parse_service(config: &RuleConfig) -> Result<Service, String> {
    let service = config.service.as_str();
    let tls_keys = config.verify.is_some() || config.ca.is_some() || config.server_name.is_some();
    if let Some(code) = service.strip_prefix("http_status:") {
        if tls_keys {
            return Err("verify, ca and server_name are for https:// services".into());
        }
        return code
            .parse::<u16>()
            .ok()
            .and_then(|code| StatusCode::from_u16(code).ok())
            .map(Service::Status)
            .ok_or_else(|| format!("bad status in {service}"));
    }
    let uri: Uri = service
        .parse()
        .map_err(|err| format!("bad service {service}: {err}"))?;
    let https = match uri.scheme_str() {
        Some("http") => false,
        Some("https") => true,
        _ => {
            return Err(format!(
                "service {service} must start with http:// or https://"
            ));
        }
    };
    if uri.path() != "/" || uri.query().is_some() {
        return Err(format!("service {service} must not have a path"));
    }
    let authority = uri
        .authority()
        .cloned()
        .ok_or_else(|| format!("service {service} has no host"))?;
    if !https {
        if tls_keys {
            return Err("verify, ca and server_name are for https:// services".into());
        }
        return Ok(Service::Http(authority));
    }
    let trust = match (config.verify, &config.ca) {
        (Some(Verify::None), Some(_)) => {
            return Err("verify = \"none\" and ca exclude each other".into());
        }
        (Some(Verify::Public), Some(_)) => {
            return Err("ca replaces the public roots: drop verify = \"public\"".into());
        }
        (Some(Verify::None), None) => {
            warn!("{service}: verify = \"none\": the certificate is not checked");
            Trust::Any
        }
        (_, Some(path)) => Trust::Ca(path.clone()),
        (_, None) => Trust::Public,
    };
    if let Some(name) = &config.server_name {
        tls::server_name(name)?;
    } else {
        tls::server_name(authority.host())?;
    }
    Ok(Service::Https {
        authority,
        tls: TlsSettings {
            trust,
            server_name: config.server_name.clone(),
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(hostname: Option<&str>, path: Option<&str>, service: &str) -> RuleConfig {
        RuleConfig {
            hostname: hostname.map(Into::into),
            path: path.map(Into::into),
            service: service.into(),
            verify: None,
            ca: None,
            server_name: None,
            health: None,
        }
    }

    fn http(authority: &str) -> Service {
        Service::Http(authority.parse().unwrap())
    }

    #[test]
    fn first_match_wins() {
        let ingress = Ingress::new(&[
            rule(
                Some("app.example.com"),
                Some("/api/*"),
                "http://localhost:8080",
            ),
            rule(Some("app.example.com"), None, "http://localhost:3000"),
            rule(Some("*.example.com"), Some("/health"), "http_status:204"),
            rule(None, None, "http_status:404"),
        ])
        .unwrap();
        assert_eq!(
            ingress.find("app.example.com", "/api/users"),
            &http("localhost:8080")
        );
        assert_eq!(
            ingress.find("app.example.com", "/"),
            &http("localhost:3000")
        );
        assert_eq!(
            ingress.find("x.example.com", "/health"),
            &Service::Status(StatusCode::NO_CONTENT)
        );
        assert_eq!(
            ingress.find("x.example.com", "/healthz"),
            &Service::Status(StatusCode::NOT_FOUND)
        );
        assert_eq!(
            ingress.find("example.com", "/health"),
            &Service::Status(StatusCode::NOT_FOUND),
            "*.example.com does not match example.com"
        );
    }

    #[test]
    fn checks_the_rules() {
        assert!(matches!(Ingress::new(&[]), Err(IngressError::Empty)));
        assert!(matches!(
            Ingress::new(&[rule(Some("a.test"), None, "http_status:404")]),
            Err(IngressError::NoCatchAll)
        ));
        assert!(matches!(
            Ingress::new(&[
                rule(None, None, "http_status:404"),
                rule(None, None, "http_status:404")
            ]),
            Err(IngressError::EarlyCatchAll(1))
        ));
        for service in [
            "ftp://localhost",
            "https://localhost/x",
            "localhost:3000",
            "http://localhost/x",
            "http_status:99",
        ] {
            assert!(
                Ingress::new(&[rule(None, None, service)]).is_err(),
                "{service} accepted"
            );
        }
    }

    fn https(
        service: &str,
        verify: Option<Verify>,
        ca: Option<&str>,
        name: Option<&str>,
    ) -> RuleConfig {
        RuleConfig {
            verify,
            ca: ca.map(Into::into),
            server_name: name.map(Into::into),
            ..rule(None, None, service)
        }
    }

    #[test]
    fn https_services() {
        let dir = std::env::temp_dir().join(format!("hypha-ingress-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let ca = dir.join("ca.pem");
        std::fs::write(
            &ca,
            mycel_tunnel::pki::Ca::generate("test").unwrap().cert_pem(),
        )
        .unwrap();
        let ca = ca.to_str().unwrap();

        let find = |rule: RuleConfig| {
            Ingress::new(&[rule])
                .map(|ingress| ingress.find("x", "/").clone())
                .map_err(|err| err.to_string())
        };
        let service = |trust, name: Option<&str>| Service::Https {
            authority: "localhost:8443".parse().unwrap(),
            tls: TlsSettings {
                trust,
                server_name: name.map(Into::into),
            },
        };
        let url = "https://localhost:8443";
        assert_eq!(
            find(https(url, None, None, None)),
            Ok(service(Trust::Public, None))
        );
        assert_eq!(
            find(https(url, Some(Verify::Public), None, Some("app.internal"))),
            Ok(service(Trust::Public, Some("app.internal")))
        );
        assert_eq!(
            find(https(url, Some(Verify::None), None, None)),
            Ok(service(Trust::Any, None))
        );
        assert_eq!(
            find(https(url, None, Some(ca), None)),
            Ok(service(Trust::Ca(ca.into()), None))
        );

        let rejected = |rule: RuleConfig, reason: &str| {
            let err = find(rule).unwrap_err();
            assert!(err.contains(reason), "{err}");
        };
        rejected(https(url, Some(Verify::None), Some(ca), None), "exclude");
        rejected(https(url, Some(Verify::Public), Some(ca), None), "replaces");
        rejected(
            https(url, None, Some("/nonexistent/ca.pem"), None),
            "cannot read ca",
        );
        rejected(https(url, None, None, Some("not a name")), "server_name");
        let plain = "http://localhost:80";
        rejected(https(plain, Some(Verify::None), None, None), "https://");
        rejected(https(plain, None, Some(ca), None), "https://");
        rejected(https(plain, None, None, Some("a.test")), "https://");
        rejected(
            https("http_status:404", Some(Verify::None), None, None),
            "https://",
        );
        let _ = std::fs::remove_dir_all(dir);
    }
}
