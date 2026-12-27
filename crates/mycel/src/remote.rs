//! A remote edge's link to the Mycel API (`role = "edge"`): enrollment,
//! config sync (long-poll), relayed agent enrollments and certificate
//! renewals, session reports and the renewal of its own client and server
//! certificates.
//! Every call but the enrollment authenticates with the client certificate
//! (mTLS).

use std::{
    collections::HashMap,
    sync::{Arc, RwLock},
    time::Duration,
};

use bytes::Bytes;
use http::{Method, Request, StatusCode, Uri, header};
use mycel_tunnel::pki;
use rustls::pki_types::CertificateDer;
use serde::{Serialize, de::DeserializeOwned};
use uuid::Uuid;

use crate::{
    client::{ClientError, api_error, parse_base, send_tcp, tls_config},
    config::SyncConfig,
    state::{State, StateError},
    store::{EdgeNode, EnrolledEdge},
    sync::{
        AgentEnrollRequest, AgentEnrolled, AgentRenewRequest, EdgeEnrollRequest, ListenerReport,
        MeshReport, RenewRequest, Renewed, ServerRenewRequest, ServerRenewed, SessionInfo,
        SessionReport, StatsReport, SyncEdge, SyncUpdate,
    },
};

/// How long a sync request is held when nothing changes.
pub const SYNC_WAIT: Duration = Duration::from_secs(30);
/// Extra time for the answer on top of the hold.
const SLACK: Duration = Duration::from_secs(15);
/// Time for one Pages body (up to `[pages] max_file_size`).
const BLOB_TIMEOUT: Duration = Duration::from_secs(120);
/// Renew the client certificate when less than this is left.
const RENEW_BEFORE_SECS: i64 = 30 * 86_400;

#[derive(Debug, thiserror::Error)]
pub enum RemoteError {
    #[error(transparent)]
    Client(#[from] ClientError),
    #[error(transparent)]
    State(#[from] StateError),
    #[error("{0}")]
    Other(String),
}

impl RemoteError {
    /// The API refused this edge's certificate (deleted or re-enrolled).
    pub fn is_refused(&self) -> bool {
        matches!(
            self,
            Self::Client(ClientError::Api { status, .. })
                if *status == StatusCode::UNAUTHORIZED || *status == StatusCode::FORBIDDEN
        )
    }

    /// The HTTP status of an API error.
    pub fn status(&self) -> Option<StatusCode> {
        match self {
            Self::Client(ClientError::Api { status, .. }) => Some(*status),
            _ => None,
        }
    }
}

/// Sends the report of `sessions` with `put`; the counts alone when the
/// details are too large (413), so the API keeps counting this edge's
/// sessions.
async fn send_session_report<F, Fut>(sessions: Vec<SessionInfo>, put: F) -> Result<(), RemoteError>
where
    F: Fn(SessionReport) -> Fut,
    Fut: Future<Output = Result<(), RemoteError>>,
{
    let mut tunnels = HashMap::<Uuid, usize>::new();
    for session in &sessions {
        *tunnels.entry(session.tunnel_id).or_default() += 1;
    }
    let report = SessionReport {
        tunnels: tunnels.clone(),
        sessions: Some(sessions),
    };
    match put(report).await {
        Err(err) if err.status() == Some(StatusCode::PAYLOAD_TOO_LARGE) => {
            tracing::warn!("session details too large ({err}): reporting the counts alone");
            put(SessionReport {
                tunnels,
                sessions: None,
            })
            .await
        }
        result => result,
    }
}

/// The API as a remote edge sees it.
pub struct RemoteApi {
    base: Uri,
    extra_ca: Option<String>,
    state: State,
    /// TLS with the current client certificate (swapped on renewal).
    tls: RwLock<Arc<rustls::ClientConfig>>,
}

impl RemoteApi {
    /// The API in `sync`, with the client certificate from `state`.
    pub fn new(sync: &SyncConfig, state: State) -> Result<Self, RemoteError> {
        if !state.has_node_identity() {
            return Err(RemoteError::Other(format!(
                "no client certificate in {}: run `mycel edge enroll` first",
                state.dir().display()
            )));
        }
        let extra_ca = read_api_ca(sync)?;
        let base = parse_base(&sync.api)?;
        let tls = tls_config(extra_ca.as_deref(), Some(state.node_identity()?))?;
        Ok(Self {
            base,
            extra_ca,
            state,
            tls: RwLock::new(Arc::new(tls)),
        })
    }

    pub fn url(&self) -> String {
        self.base.to_string()
    }

    async fn call<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<&impl Serialize>,
        timeout: Duration,
    ) -> Result<Option<T>, RemoteError> {
        let tls = self.tls.read().unwrap().clone();
        let (status, bytes) = send(&self.base, &tls, method, path, body, timeout).await?;
        if status == StatusCode::NO_CONTENT {
            return Ok(None);
        }
        decode(&success(status, bytes)?).map(Some)
    }

    /// [`Self::call`] for an answer with a body.
    async fn call_some<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<&impl Serialize>,
    ) -> Result<T, RemoteError> {
        self.call(method, path, body, SLACK)
            .await?
            .ok_or_else(|| RemoteError::Other("empty answer".into()))
    }

    /// PUTs `body`; the answer does not matter.
    async fn put(&self, path: &str, body: &impl Serialize) -> Result<(), RemoteError> {
        self.call::<serde_json::Value>(Method::PUT, path, Some(body), SLACK)
            .await
            .map(drop)
    }

    /// What changed since `since` (store `store_id`), waiting up to `wait`
    /// for a change; `None` when nothing did.
    pub async fn sync(
        &self,
        store_id: Option<&str>,
        since: i64,
        wait: Duration,
    ) -> Result<Option<SyncUpdate>, RemoteError> {
        let mut path = format!("/v1/edge/sync?since={since}&wait={}", wait.as_secs());
        // Store IDs are UUIDs; anything else is left out (= full update).
        let plain =
            |id: &&str| !id.is_empty() && id.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-');
        if let Some(store_id) = store_id.filter(plain) {
            path.push_str("&store=");
            path.push_str(store_id);
        }
        self.call(Method::GET, &path, None::<&()>, wait + SLACK)
            .await
    }

    /// A Pages version with its files.
    pub async fn pages_manifest(
        &self,
        version: Uuid,
    ) -> Result<mycel_api::types::PagesManifest, RemoteError> {
        let path = format!("/v1/edge/pages/{version}");
        self.call_some(Method::GET, &path, None::<&()>).await
    }

    /// A Pages body (the caller checks its hash).
    pub async fn pages_blob(&self, hash: &str) -> Result<Bytes, RemoteError> {
        let tls = self.tls.read().unwrap().clone();
        let path = format!("/v1/edge/pages/blobs/{hash}");
        let (status, bytes) = send(
            &self.base,
            &tls,
            Method::GET,
            &path,
            None::<&()>,
            BLOB_TIMEOUT,
        )
        .await?;
        success(status, bytes)
    }

    /// This edge as the API knows it.
    pub async fn me(&self) -> Result<EdgeNode, RemoteError> {
        self.call_some(Method::GET, "/v1/edge/me", None::<&()>)
            .await
    }

    /// Hands an agent's enrollment to the API: its tunnel and certificate.
    pub async fn enroll_agent(
        &self,
        token: &str,
        csr_der: &[u8],
    ) -> Result<(Uuid, Vec<u8>), RemoteError> {
        let request = AgentEnrollRequest {
            token: token.to_owned(),
            csr_pem: pki::csr_to_pem(csr_der),
        };
        let enrolled: AgentEnrolled = self
            .call_some(Method::POST, "/v1/edge/agent-enrollments", Some(&request))
            .await?;
        let cert = pki::certs_from_pem(&enrolled.cert_pem)
            .map_err(|err| RemoteError::Other(format!("agent certificate: {err}")))?
            .remove(0);
        Ok((enrolled.tunnel_id, cert.to_vec()))
    }

    /// Hands an agent's certificate renewal to the API: `presented` is the
    /// certificate on its session. Its tunnel and new certificate.
    pub async fn renew_agent(
        &self,
        presented: &CertificateDer<'_>,
        csr_der: &[u8],
    ) -> Result<(Uuid, Vec<u8>), RemoteError> {
        let request = AgentRenewRequest {
            cert_pem: pki::cert_to_pem(presented),
            csr_pem: pki::csr_to_pem(csr_der),
        };
        let renewed: AgentEnrolled = self
            .call_some(Method::POST, "/v1/edge/agent-renewals", Some(&request))
            .await?;
        let cert = pki::certs_from_pem(&renewed.cert_pem)
            .map_err(|err| RemoteError::Other(format!("agent certificate: {err}")))?
            .remove(0);
        Ok((renewed.tunnel_id, cert.to_vec()))
    }

    /// Tells the API about the agent sessions here: how many per tunnel,
    /// and each one in detail.
    pub async fn report_sessions(&self, sessions: Vec<SessionInfo>) -> Result<(), RemoteError> {
        send_session_report(sessions, |report| async move {
            self.put("/v1/edge/sessions", &report).await
        })
        .await
    }

    /// Tells the API where agents reach this edge (`None`: tunnels off).
    pub async fn report_listener(&self, listener: Option<SyncEdge>) -> Result<(), RemoteError> {
        self.put("/v1/edge/listener", &ListenerReport { listener })
            .await
    }

    /// Tells the API this edge's WireGuard public key and endpoints.
    pub async fn report_mesh(&self, report: &MeshReport) -> Result<(), RemoteError> {
        self.put("/v1/edge/mesh", report).await
    }

    /// Sends a minute of traffic counts.
    pub async fn report_stats(&self, report: &StatsReport) -> Result<(), RemoteError> {
        self.put("/v1/edge/stats", report).await
    }

    /// Renews the client certificate when it expires within 30 days;
    /// whether it did.
    pub async fn renew_if_due(&self) -> Result<bool, RemoteError> {
        let (chain, _) = self.state.node_identity()?;
        let not_after = chain.first().and_then(pki::not_after).unwrap_or(0);
        if not_after - crate::store::now() > RENEW_BEFORE_SECS {
            return Ok(false);
        }
        let (key_pem, csr) = pki::new_key("mycel edge")
            .map_err(|err| RemoteError::Other(format!("new key: {err}")))?;
        let request = RenewRequest {
            csr_pem: pki::csr_to_pem(&csr),
        };
        let renewed: Renewed = self
            .call_some(Method::POST, "/v1/edge/renew", Some(&request))
            .await?;
        self.state.write_node(&renewed.node_cert_pem, &key_pem)?;
        let tls = tls_config(self.extra_ca.as_deref(), Some(self.state.node_identity()?))?;
        *self.tls.write().unwrap() = Arc::new(tls);
        Ok(true)
    }

    /// A new server certificate on the key of `csr_der`, for the names
    /// this edge enrolled with, as PEM. An API without the route answers
    /// 404 or 405.
    pub async fn renew_server(&self, csr_der: &[u8]) -> Result<String, RemoteError> {
        let request = ServerRenewRequest {
            csr_pem: pki::csr_to_pem(csr_der),
        };
        let renewed: ServerRenewed = self
            .call_some(Method::POST, "/v1/edge/server-renew", Some(&request))
            .await?;
        Ok(renewed.server_cert_pem)
    }
}

/// `mycel edge enroll`: new keys, the token to the API, the certificates
/// into the state directory.
pub async fn enroll(
    sync: &SyncConfig,
    state: &State,
    token: &str,
    server_names: &[String],
) -> Result<EnrolledEdge, RemoteError> {
    let base = parse_base(&sync.api)?;
    let tls = Arc::new(tls_config(read_api_ca(sync)?.as_deref(), None)?);
    let new_key =
        |name| pki::new_key(name).map_err(|err| RemoteError::Other(format!("new key: {err}")));
    let (node_key, node_csr) = new_key("mycel edge")?;
    let (server_key, server_csr) = new_key("mycel edge server")?;
    let request = EdgeEnrollRequest {
        token: token.to_owned(),
        node_csr_pem: pki::csr_to_pem(&node_csr),
        server_csr_pem: pki::csr_to_pem(&server_csr),
        server_names: server_names.to_vec(),
    };
    let (status, bytes) = send(
        &base,
        &tls,
        Method::POST,
        "/v1/edge/enroll",
        Some(&request),
        SLACK,
    )
    .await?;
    let enrolled: EnrolledEdge = decode(&success(status, bytes)?)?;
    state.write_enrolled(
        (&enrolled.node_cert_pem, &node_key),
        (&enrolled.server_cert_pem, &server_key),
        server_names,
        &enrolled.edge_ca_pem,
    )?;
    Ok(enrolled)
}

/// The body of a successful answer; the API's error otherwise.
fn success(status: StatusCode, bytes: Bytes) -> Result<Bytes, RemoteError> {
    if !status.is_success() {
        return Err(api_error(status, &bytes).into());
    }
    Ok(bytes)
}

fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, RemoteError> {
    serde_json::from_slice(bytes)
        .map_err(|err| RemoteError::Other(format!("unexpected answer from the API: {err}")))
}

fn read_api_ca(sync: &SyncConfig) -> Result<Option<String>, RemoteError> {
    match &sync.api_ca {
        Some(path) => std::fs::read_to_string(path)
            .map(Some)
            .map_err(|err| RemoteError::Other(format!("{}: {err}", path.display()))),
        None => Ok(None),
    }
}

async fn send(
    base: &Uri,
    tls: &Arc<rustls::ClientConfig>,
    method: Method,
    path: &str,
    body: Option<&impl Serialize>,
    timeout: Duration,
) -> Result<(StatusCode, Bytes), RemoteError> {
    let mut request = Request::builder().method(method);
    let body = match body {
        Some(body) => {
            request = request.header(header::CONTENT_TYPE, "application/json");
            Bytes::from(
                serde_json::to_vec(body).map_err(|err| RemoteError::Other(err.to_string()))?,
            )
        }
        None => Bytes::new(),
    };
    tokio::time::timeout(timeout, send_tcp(base, Some(tls), request, path, body))
        .await
        .map_err(|_| RemoteError::Other(format!("{base}: no answer within {timeout:?}")))?
        .map_err(RemoteError::from)
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    fn session(tunnel_id: Uuid) -> SessionInfo {
        SessionInfo {
            id: Uuid::new_v4(),
            tunnel_id,
            connector_id: Uuid::new_v4(),
            pop: "pop-b".into(),
            remote_addr: "192.0.2.1:4000".parse().unwrap(),
            connected_at: 1_764_064_800,
            conn_index: 0,
            agent: crate::sync::AgentInfo::default(),
            health: Default::default(),
            cert_not_after: 0,
        }
    }

    /// A stand-in API that accepts every report and records it in `got`.
    async fn put_to(
        got: &Mutex<Vec<serde_json::Value>>,
        report: SessionReport,
    ) -> Result<(), RemoteError> {
        got.lock()
            .unwrap()
            .push(serde_json::to_value(&report).unwrap());
        Ok(())
    }

    #[tokio::test]
    async fn session_details_are_sent_in_one_report() {
        let tunnel = Uuid::new_v4();
        let sessions = vec![session(tunnel), session(tunnel)];

        let got = Mutex::new(Vec::new());
        send_session_report(sessions, |r| put_to(&got, r))
            .await
            .unwrap();
        let got = got.into_inner().unwrap();
        assert_eq!(got.len(), 1, "one report");
        assert_eq!(
            got[0]["tunnels"],
            serde_json::json!({tunnel.to_string(): 2})
        );
        assert_eq!(got[0]["sessions"].as_array().unwrap().len(), 2);

        // No sessions: the details still say so.
        let got = Mutex::new(Vec::new());
        send_session_report(Vec::new(), |r| put_to(&got, r))
            .await
            .unwrap();
        assert_eq!(
            got.into_inner().unwrap()[0],
            serde_json::json!({"tunnels": {}, "sessions": []})
        );
    }

    /// An API that answers `status` to a report with details.
    async fn refusing(
        got: &Mutex<Vec<serde_json::Value>>,
        status: StatusCode,
        report: SessionReport,
    ) -> Result<(), RemoteError> {
        let body = serde_json::to_value(&report).unwrap();
        got.lock().unwrap().push(body);
        match report.sessions {
            Some(_) => Err(ClientError::Api {
                status,
                code: "x".into(),
                message: "no".into(),
            }
            .into()),
            None => Ok(()),
        }
    }

    /// Too large: the counts still go; any other failure (also 400) is the
    /// caller's.
    #[tokio::test]
    async fn too_large_details_leave_the_counts() {
        let tunnel = Uuid::new_v4();
        let got = Mutex::new(Vec::new());
        let status = StatusCode::PAYLOAD_TOO_LARGE;
        send_session_report(vec![session(tunnel)], |r| refusing(&got, status, r))
            .await
            .unwrap();
        let got = got.into_inner().unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(
            got[1],
            serde_json::json!({"tunnels": {tunnel.to_string(): 1}})
        );

        for status in [StatusCode::INTERNAL_SERVER_ERROR, StatusCode::BAD_REQUEST] {
            let got = Mutex::new(Vec::new());
            let result =
                send_session_report(vec![session(tunnel)], |r| refusing(&got, status, r)).await;
            assert_eq!(result.unwrap_err().status(), Some(status));
            assert_eq!(got.into_inner().unwrap().len(), 1, "no second try");
        }
    }

    /// The API reads a report with counts only, and ignores unknown fields
    /// (from a newer edge's report).
    #[test]
    fn reports_with_counts_only_or_unknown_fields_parse() {
        let counts: SessionReport =
            serde_json::from_str(r#"{"tunnels": {"6f1c1a52-8a0e-4c5e-9f3b-2d7a4b1e0c11": 2}}"#)
                .unwrap();
        assert_eq!(counts.sessions, None);
        let newer: SessionReport = serde_json::from_str(
            r#"{"tunnels": {}, "sessions": [{"id": "0b8e4c1d-3f2a-4e6b-8c9d-1a2b3c4d5e6f",
                "tunnel_id": "6f1c1a52-8a0e-4c5e-9f3b-2d7a4b1e0c11",
                "connector_id": "9d8c7b6a-5f4e-4d3c-8b2a-1f0e9d8c7b6a", "pop": "pop-b",
                "remote_addr": "[2001:db8::1]:4000", "connected_at": 1, "conn_index": 0,
                "agent": {"version": "0.1.0", "hostname": "web-1", "os": "linux",
                "arch": "x86_64"}, "later": true}], "later": 1}"#,
        )
        .unwrap();
        let sessions = newer.sessions.unwrap();
        assert_eq!(sessions[0].agent.hostname, "web-1");
        assert_eq!(sessions[0].remote_addr.port(), 4000);
    }
}
