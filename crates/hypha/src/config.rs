//! hypha's configuration file (`hypha.toml`).

use std::{
    path::{Path, PathBuf},
    time::Duration,
};

use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Directory with `hypha.key`, `hypha.pem` and `edge-ca.pem`, written by
    /// `hypha enroll`, and the edges hypha learned (`edges.json`).
    pub credentials_dir: PathBuf,
    /// Connections to each edge.
    #[serde(default = "default_connections")]
    pub connections: u8,
    /// `host:port` to dial first when hypha finds the edges itself (no
    /// `[[edge]]`) [default: `endpoint` in `credentials_dir`: the token's
    /// endpoint, or the `--edge` address when enrolled with flags].
    pub endpoint: Option<String>,
    /// Edges to connect to. Without any, hypha learns them from the edges
    /// (edge discovery).
    #[serde(default, rename = "edge")]
    pub edges: Vec<EdgeConfig>,
    /// Rules, first match wins; the last one must match everything.
    pub ingress: Vec<RuleConfig>,
}

fn default_connections() -> u8 {
    2
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EdgeConfig {
    /// `host:port` of the edge's tunnel listener (its unicast address).
    pub address: String,
    /// Name in the edge's server certificate.
    pub server_name: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleConfig {
    /// `app.example.com` or `*.example.com`; none matches every host.
    pub hostname: Option<String>,
    /// `/exact` or `/prefix/*`; none matches every path.
    pub path: Option<String>,
    /// `http://host:port`, `https://host:port` or `http_status:404`.
    pub service: String,
    /// `https://` services only: `public` (default) checks the certificate
    /// against the public roots (or `ca`), `none` takes any certificate.
    pub verify: Option<Verify>,
    /// `https://` services only: PEM file with the CA(s) to trust instead
    /// of the public roots.
    pub ca: Option<PathBuf>,
    /// `https://` services only: the name sent as SNI and checked in the
    /// certificate [default: the host of `service`].
    pub server_name: Option<String>,
    /// Checks the service (`http://` or `https://` only) every `interval`;
    /// while it fails, edges send its requests to other agents of the
    /// tunnel if they have a healthy one.
    pub health: Option<HealthConfig>,
}

/// `health = { path = "/healthz", interval = "10s" }`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HealthConfig {
    /// Asked with GET; a 2xx or 3xx answer passes.
    pub path: String,
    /// `500ms`, `10s`, `1m` or seconds as a number [default: 10s].
    #[serde(default)]
    pub interval: Option<toml::Value>,
}

/// Shortest health check interval.
const MIN_INTERVAL: Duration = Duration::from_millis(100);

impl HealthConfig {
    /// The interval [default: 10s]; an error if it does not parse or is below
    /// [`MIN_INTERVAL`].
    pub fn interval(&self) -> Result<Duration, String> {
        let bad = |text: &str| format!("bad interval {text:?} (e.g. 500ms, 10s or 1m)");
        let interval = match &self.interval {
            None => return Ok(Duration::from_secs(10)),
            Some(toml::Value::Integer(secs)) => u64::try_from(*secs)
                .map(Duration::from_secs)
                .map_err(|_| bad(&secs.to_string()))?,
            Some(toml::Value::String(text)) => parse_duration(text).ok_or_else(|| bad(text))?,
            Some(other) => return Err(bad(&other.to_string())),
        };
        if interval < MIN_INTERVAL {
            return Err(format!("interval {interval:?} is below {MIN_INTERVAL:?}"));
        }
        Ok(interval)
    }
}

/// `500ms`, `10s`, `2m`, or plain seconds.
fn parse_duration(text: &str) -> Option<Duration> {
    let text = text.trim();
    let (digits, unit) = match text.find(|c: char| !c.is_ascii_digit()) {
        Some(i) => text.split_at(i),
        None => (text, "s"),
    };
    let n: u64 = digits.parse().ok()?;
    match unit {
        "ms" => Some(Duration::from_millis(n)),
        "s" => Some(Duration::from_secs(n)),
        "m" => n.checked_mul(60).map(Duration::from_secs),
        _ => None,
    }
}

/// How an `https://` service's certificate is checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verify {
    Public,
    None,
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("cannot read {path}: {source}")]
    Read {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("{path}: {source}")]
    Parse {
        path: PathBuf,
        source: toml::de::Error,
    },
    #[error("{0}")]
    Invalid(String),
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.into(),
            source,
        })?;
        let config: Self = toml::from_str(&text).map_err(|source| ConfigError::Parse {
            path: path.into(),
            source,
        })?;
        config.check()?;
        Ok(config)
    }

    /// Rules serde cannot express.
    pub fn check(&self) -> Result<(), ConfigError> {
        if self.connections == 0 {
            return Err(ConfigError::Invalid(
                "connections must be at least 1".into(),
            ));
        }
        if let Some(endpoint) = &self.endpoint {
            mycel_tunnel::token::check_endpoint(endpoint)
                .map_err(|err| ConfigError::Invalid(format!("endpoint: {err}")))?;
            if !self.edges.is_empty() {
                return Err(ConfigError::Invalid(
                    "endpoint is for edge discovery: drop it or the [[edge]] entries".into(),
                ));
            }
        }
        for (i, rule) in self.ingress.iter().enumerate() {
            let Some(health) = &rule.health else { continue };
            let invalid = |reason: String| {
                ConfigError::Invalid(format!("ingress rule {}: health: {reason}", i + 1))
            };
            if !rule.service.starts_with("http://") && !rule.service.starts_with("https://") {
                return Err(invalid(
                    "only http:// and https:// services are checked".into(),
                ));
            }
            if !health.path.starts_with('/') {
                return Err(invalid(format!("path {} must start with /", health.path)));
            }
            health.interval().map_err(invalid)?;
        }
        Ok(())
    }

    /// Whether hypha learns the edges itself (no `[[edge]]`).
    pub fn discovers_edges(&self) -> bool {
        self.edges.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<Config, String> {
        let config: Config = toml::from_str(text).map_err(|err| err.to_string())?;
        config.check().map_err(|err| err.to_string())?;
        Ok(config)
    }

    const INGRESS: &str = "[[ingress]]\nservice = \"http_status:404\"\n";

    #[test]
    fn health_checks() {
        let rule = |service: &str, health: &str| {
            format!(
                "credentials_dir = \"/x\"\n[[ingress]]\nservice = \"{service}\"\nhealth = \
                 {health}\n"
            )
        };
        let http = |health: &str| rule("http://127.0.0.1:3000", health);
        let config = parse(&http("{ path = \"/healthz\" }")).unwrap();
        let health = config.ingress[0].health.as_ref().unwrap();
        assert_eq!(health.interval().unwrap(), Duration::from_secs(10));
        for (interval, expected) in [
            ("\"500ms\"", Duration::from_millis(500)),
            ("\"30s\"", Duration::from_secs(30)),
            ("\"2m\"", Duration::from_secs(120)),
            ("5", Duration::from_secs(5)),
        ] {
            let config =
                parse(&http(&format!("{{ path = \"/\", interval = {interval} }}"))).unwrap();
            let health = config.ingress[0].health.as_ref().unwrap();
            assert_eq!(health.interval().unwrap(), expected);
        }
        for broken in [
            "{ path = \"healthz\" }",
            "{ path = \"/\", interval = \"10x\" }",
            "{ path = \"/\", interval = \"50ms\" }",
            "{ path = \"/\", interval = -1 }",
            "{ path = \"/\", every = \"1s\" }",
        ] {
            assert!(parse(&http(broken)).is_err(), "{broken}");
        }
        assert!(parse(&rule("https://127.0.0.1:3443", "{ path = \"/\" }")).is_ok());
        assert!(
            parse(&rule("http_status:404", "{ path = \"/\" }")).is_err(),
            "a fixed status has nothing to check"
        );
    }

    #[test]
    fn with_and_without_edges() {
        let config = parse(&format!(
            "credentials_dir = \"/etc/hypha\"\n[[edge]]\naddress = \
             \"192.0.2.10:443\"\nserver_name = \"pop-c.edge.test\"\n[[edge]]\naddress = \
             \"198.51.100.7:443\"\nserver_name = \"pop-b.edge.test\"\n{INGRESS}"
        ))
        .unwrap();
        assert!(!config.discovers_edges());
        assert_eq!(config.edges.len(), 2);
        assert_eq!(config.connections, 2);

        let config = parse(&format!("credentials_dir = \"/etc/hypha\"\n{INGRESS}")).unwrap();
        assert!(config.discovers_edges());
        assert_eq!(config.endpoint, None);
        let config = parse(&format!(
            "credentials_dir = \"/etc/hypha\"\nendpoint = \"tunnel.example.com:443\"\n{INGRESS}"
        ))
        .unwrap();
        assert_eq!(config.endpoint.as_deref(), Some("tunnel.example.com:443"));

        assert!(
            parse(&format!(
                "credentials_dir = \"/x\"\nendpoint = \"tunnel.example.com\"\n{INGRESS}"
            ))
            .is_err()
        );
        assert!(
            parse(&format!(
                "credentials_dir = \"/x\"\nendpoint = \"a.example.com:1\"\n[[edge]]\naddress = \
                 \"192.0.2.10:443\"\nserver_name = \"e\"\n{INGRESS}"
            ))
            .is_err()
        );
        assert!(
            parse(&format!(
                "credentials_dir = \"/x\"\nconnections = 0\n{INGRESS}"
            ))
            .is_err()
        );
    }
}
