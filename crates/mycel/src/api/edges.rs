//! Remote edges: the admin routes (`/v1/edges`) and the routes the edges
//! call (`/v1/edge/*`, with their client certificate).

use std::time::Duration;

use axum::{
    Extension, Json,
    extract::{Path, Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use mycel_tunnel::pki;
use serde::{Deserialize, Serialize};
use tracing::info;

use super::{Api, ApiError, ApiResult, Body, EdgeCaller};
use crate::{
    store::{EdgeNode, EnrolledEdge, Enrollment, Key, MeshNode},
    sync::{
        AgentEnrollRequest, AgentEnrolled, AgentRenewRequest, EdgeEnrollRequest, ListenerReport,
        MeshReport, RenewRequest, Renewed, ServerRenewRequest, ServerRenewed, StatsReport,
        SyncQuery,
    },
};

/// Longest a sync request is held.
const MAX_SYNC_WAIT: u64 = 60;
/// Sync requests hold this long when the edge does not say.
const DEFAULT_SYNC_WAIT: u64 = 30;

/// `POST /v1/edges`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewEdge {
    pub name: String,
    /// Its WireGuard mesh address; when left out, the next free `fe80::<n>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mesh_address: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreatedEdge {
    pub edge: EdgeNode,
    /// For `mycel edge enroll`, shown only here.
    pub enrollment: Enrollment,
}

pub(super) async fn list_edges(State(api): State<Api>) -> ApiResult<Json<Vec<EdgeNode>>> {
    let edges = api.store.list_edges().await?;
    Ok(Json(
        edges.into_iter().map(|e| api.with_sessions(e)).collect(),
    ))
}

pub(super) async fn create_edge(
    State(api): State<Api>,
    Body(new): Body<NewEdge>,
) -> ApiResult<(StatusCode, Json<CreatedEdge>)> {
    let (edge, enrollment) = api
        .store
        .create_edge_with_mesh(&new.name, new.mesh_address.as_deref())
        .await?;
    Ok((StatusCode::CREATED, Json(CreatedEdge { edge, enrollment })))
}

pub(super) async fn get_edge(
    State(api): State<Api>,
    Path(edge): Path<String>,
) -> ApiResult<Json<EdgeNode>> {
    let edge = api.store.get_edge(&Key::parse(&edge)).await?;
    Ok(Json(api.with_sessions(edge)))
}

pub(super) async fn delete_edge(
    State(api): State<Api>,
    Path(edge): Path<String>,
) -> ApiResult<StatusCode> {
    let edge = api.store.get_edge(&Key::parse(&edge)).await?;
    api.store.delete_edge(&Key::Id(edge.id)).await?;
    api.reports.lock().unwrap().remove(&edge.id);
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn create_edge_enrollment(
    State(api): State<Api>,
    Path(edge): Path<String>,
) -> ApiResult<(StatusCode, Json<Enrollment>)> {
    let enrollment = api.store.create_edge_enrollment(&Key::parse(&edge)).await?;
    Ok((StatusCode::CREATED, Json(enrollment)))
}

fn csr(pem: &str) -> ApiResult<Vec<u8>> {
    pki::csr_from_pem(pem).map_err(|err| ApiError::bad_request(format!("bad CSR: {err}")))
}

pub(super) async fn edge_enroll(
    State(api): State<Api>,
    Body(request): Body<EdgeEnrollRequest>,
) -> ApiResult<Json<EnrolledEdge>> {
    let enrolled = api
        .store
        .enroll_edge(
            &request.token,
            &csr(&request.node_csr_pem)?,
            &csr(&request.server_csr_pem)?,
            &request.server_names,
        )
        .await?;
    info!(edge = %enrolled.edge.name, id = %enrolled.edge.id, "edge enrolled");
    Ok(Json(enrolled))
}

/// `GET /v1/edge/sync`: what changed since `since`, at once or as soon as
/// something does; 204 when nothing did within `wait` seconds.
pub(super) async fn edge_sync(
    State(api): State<Api>,
    Extension(caller): Extension<EdgeCaller>,
    Query(query): Query<SyncQuery>,
) -> ApiResult<Response> {
    let store = &api.store;
    store.edge_synced(caller.edge.id, query.since).await?;
    let wait = Duration::from_secs(query.wait.unwrap_or(DEFAULT_SYNC_WAIT).min(MAX_SYNC_WAIT));
    let deadline = tokio::time::Instant::now() + wait;
    let mut changes = store.subscribe();
    loop {
        if let Some(update) = store
            .sync_since(query.store.as_deref(), query.since)
            .await?
        {
            return Ok(Json(update).into_response());
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Ok(StatusCode::NO_CONTENT.into_response());
        }
        // Changes of this process wake at once; others (CLI without the
        // daemon, other API nodes) show within a second.
        let tick = (deadline - now).min(Duration::from_secs(1));
        tokio::select! {
            _ = changes.changed() => {}
            _ = tokio::time::sleep(tick) => {}
        }
    }
}

pub(super) async fn edge_me(
    State(api): State<Api>,
    Extension(caller): Extension<EdgeCaller>,
) -> Json<EdgeNode> {
    Json(api.with_sessions(caller.edge))
}

pub(super) async fn edge_renew(
    State(api): State<Api>,
    Extension(caller): Extension<EdgeCaller>,
    Body(request): Body<RenewRequest>,
) -> ApiResult<Json<Renewed>> {
    let node_cert_pem = api
        .store
        .renew_edge_cert(caller.edge.id, &caller.cert_sha256, &csr(&request.csr_pem)?)
        .await?;
    info!(edge = %caller.edge.name, "edge client certificate renewed");
    Ok(Json(Renewed { node_cert_pem }))
}

/// `POST /v1/edge/server-renew`: a new tunnel server certificate on the
/// key of the CSR, for the names stored at enrollment.
pub(super) async fn edge_server_renew(
    State(api): State<Api>,
    Extension(caller): Extension<EdgeCaller>,
    Body(request): Body<ServerRenewRequest>,
) -> ApiResult<Json<ServerRenewed>> {
    let server_cert_pem = api
        .store
        .renew_edge_server_cert(caller.edge.id, &csr(&request.csr_pem)?)
        .await?;
    info!(edge = %caller.edge.name, "edge server certificate renewed");
    Ok(Json(ServerRenewed { server_cert_pem }))
}

pub(super) async fn edge_agent_enrollment(
    State(api): State<Api>,
    Extension(caller): Extension<EdgeCaller>,
    Body(request): Body<AgentEnrollRequest>,
) -> ApiResult<Json<AgentEnrolled>> {
    let (tunnel_id, cert) = api
        .store
        .enroll_agent(&request.token, &csr(&request.csr_pem)?)
        .await?;
    info!(edge = %caller.edge.name, tunnel = %tunnel_id, "agent enrolled through an edge");
    Ok(Json(AgentEnrolled {
        tunnel_id,
        cert_pem: pki::cert_to_pem(&cert),
    }))
}

/// `POST /v1/edge/agent-renewals`: a new certificate for an agent of the
/// tunnel in the certificate it presented to the calling edge (checked
/// here against the tunnel CA, never the edge's word).
pub(super) async fn edge_agent_renewal(
    State(api): State<Api>,
    Extension(caller): Extension<EdgeCaller>,
    Body(request): Body<AgentRenewRequest>,
) -> ApiResult<Json<AgentEnrolled>> {
    let presented = pki::certs_from_pem(&request.cert_pem)
        .map_err(|err| ApiError::bad_request(format!("bad certificate: {err}")))?
        .remove(0);
    let (tunnel_id, cert) = api
        .store
        .renew_agent(&presented, &csr(&request.csr_pem)?)
        .await?;
    info!(edge = %caller.edge.name, tunnel = %tunnel_id, "agent certificate renewed through an edge");
    Ok(Json(AgentEnrolled {
        tunnel_id,
        cert_pem: pki::cert_to_pem(&cert),
    }))
}

/// `PUT /v1/edge/stats`: a closed minute of the calling edge's traffic
/// counts; replaces what the store has for that minute and PoP.
pub(super) async fn edge_stats_report(
    State(api): State<Api>,
    Body(report): Body<StatsReport>,
) -> ApiResult<StatusCode> {
    api.store.record_stats(&report).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `PUT /v1/edge/listener`: where agents reach the calling edge.
pub(super) async fn edge_listener(
    State(api): State<Api>,
    Extension(caller): Extension<EdgeCaller>,
    Body(report): Body<ListenerReport>,
) -> ApiResult<StatusCode> {
    if let Some(listener) = &report.listener {
        mycel_tunnel::token::check_endpoint(&listener.address)
            .map_err(|err| ApiError::bad_request(format!("address: {err}")))?;
    }
    let key = caller.edge.id.to_string();
    if api
        .store
        .set_edge_listener(&key, report.listener.as_ref())
        .await?
    {
        let address = report.listener.as_ref().map(|l| l.address.as_str());
        info!(edge = %caller.edge.name, address = address.unwrap_or("none"), "edge listener");
    }
    Ok(StatusCode::NO_CONTENT)
}

/// `PUT /v1/edge/mesh`: the calling edge's WireGuard public key and
/// endpoints.
pub(super) async fn edge_mesh(
    State(api): State<Api>,
    Extension(caller): Extension<EdgeCaller>,
    Body(report): Body<MeshReport>,
) -> ApiResult<StatusCode> {
    let key = caller.edge.id.to_string();
    if api.store.report_mesh(&key, &report).await? {
        info!(
            edge = %caller.edge.name,
            endpoint_v6 = report.endpoint_v6.as_deref().unwrap_or("none"),
            endpoint_v4 = report.endpoint_v4.as_deref().unwrap_or("none"),
            "edge mesh key"
        );
    }
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /v1/mesh`: every node of the WireGuard mesh.
pub(super) async fn list_mesh(State(api): State<Api>) -> ApiResult<Json<Vec<MeshNode>>> {
    Ok(Json(api.store.mesh_nodes().await?))
}

/// `PATCH /v1/mesh/{node}`: node is an edge name, ID or `local:<pop>`.
/// An empty body changes nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshPatch {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
}

pub(super) async fn patch_mesh(
    State(api): State<Api>,
    Path(node): Path<String>,
    Body(patch): Body<MeshPatch>,
) -> ApiResult<Json<MeshNode>> {
    if let Some(address) = &patch.address {
        return Ok(Json(api.store.set_mesh_address(&node, address).await?));
    }
    let nodes = api.store.mesh_nodes().await?;
    nodes
        .into_iter()
        .find(|n| n.node == node || n.edge_id.is_some_and(|id| id.to_string() == node))
        .map(Json)
        .ok_or_else(|| ApiError::not_found(format!("mesh node {node}")))
}
