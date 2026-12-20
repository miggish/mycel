//! Tunnels and their enrollments.

use axum::{
    Extension, Json,
    extract::{Path, RawQuery, State},
    http::StatusCode,
};
use mycel_tunnel::token::TunnelToken;

use super::{
    Api, ApiError, ApiResult, Body, CreatedTunnel, EnrollmentInfo, NewTunnel, OwnerKey, Principal,
    TunnelConnectors, TunnelMove, TunnelStats, stats::stats_query,
};
use crate::store::{Enrollment, Tunnel, TunnelPatch, now};

impl Api {
    /// The token plus what `hypha enroll` needs from this edge.
    async fn enrollment_info(&self, enrollment: Enrollment) -> ApiResult<EnrollmentInfo> {
        let mut server_name = self.state.as_ref().and_then(|s| s.server_name().ok());
        if server_name.is_none() {
            // An API node without an edge: a remote edge's name.
            server_name = self
                .store
                .list_edges()
                .await?
                .into_iter()
                .find_map(|e| e.server_names.into_iter().next());
        }
        let cas = self.store.cas().await?;
        let endpoint = match &self.public_endpoint {
            Some(endpoint) => Some(endpoint.clone()),
            None => self
                .store
                .edge_listeners()
                .await?
                .into_iter()
                .next()
                .map(|edge| edge.address),
        };
        let tunnel_token = match (&cas, endpoint) {
            (Some(cas), Some(endpoint)) => Some(
                TunnelToken::new(&endpoint, cas.edge.cert_der(), &enrollment.token).to_string(),
            ),
            _ => None,
        };
        Ok(EnrollmentInfo {
            enrollment,
            server_name,
            edge_ca_pem: cas.map(|cas| cas.edge.cert_pem().to_owned()),
            tunnel_token,
        })
    }
}

pub(super) async fn list_tunnels(
    State(api): State<Api>,
    Path(owner): Path<String>,
) -> ApiResult<Json<Vec<Tunnel>>> {
    let tunnels = api.store.list_tunnels(&owner).await?;
    let counts = api.session_counts();
    Ok(Json(tunnels.into_iter().map(|t| counts.apply(t)).collect()))
}

pub(super) async fn create_tunnel(
    State(api): State<Api>,
    Path(owner): Path<String>,
    Body(new): Body<NewTunnel>,
) -> ApiResult<(StatusCode, Json<CreatedTunnel>)> {
    let (tunnel, enrollment) = api
        .store
        .create_tunnel_within(&owner, &new.name, &api.owner_defaults)
        .await?;
    let created = CreatedTunnel {
        tunnel: api.with_connections(tunnel),
        enrollment: api.enrollment_info(enrollment).await?,
    };
    Ok((StatusCode::CREATED, Json(created)))
}

pub(super) async fn get_tunnel(
    State(api): State<Api>,
    OwnerKey(owner, tunnel): OwnerKey,
) -> ApiResult<Json<Tunnel>> {
    let tunnel = api.store.get_tunnel(&owner, &tunnel).await?;
    Ok(Json(api.with_connections(tunnel)))
}

pub(super) async fn patch_tunnel(
    State(api): State<Api>,
    OwnerKey(owner, tunnel): OwnerKey,
    Body(patch): Body<TunnelPatch>,
) -> ApiResult<Json<Tunnel>> {
    let tunnel = api.store.update_tunnel(&owner, &tunnel, patch).await?;
    Ok(Json(api.with_connections(tunnel)))
}

pub(super) async fn delete_tunnel(
    State(api): State<Api>,
    OwnerKey(owner, tunnel): OwnerKey,
) -> ApiResult<StatusCode> {
    api.store.delete_tunnel(&owner, &tunnel).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Hands the tunnel and its sites to another owner. Needs an admin for
/// every owner (the socket or an admin token not bound to an owner): an
/// admin bound to one owner must not put things into another's.
pub(super) async fn move_tunnel(
    State(api): State<Api>,
    Extension(principal): Extension<Principal>,
    OwnerKey(owner, tunnel): OwnerKey,
    Body(request): Body<TunnelMove>,
) -> ApiResult<Json<Tunnel>> {
    if !principal.may_act_for_any() {
        return Err(ApiError::forbidden(
            "moving to another owner needs an admin token not bound to an owner",
        ));
    }
    let tunnel = api
        .store
        .move_tunnel_within(
            &owner,
            &tunnel,
            &request.to,
            &api.pages,
            &api.owner_defaults,
        )
        .await?;
    Ok(Json(api.with_connections(tunnel)))
}

pub(super) async fn tunnel_connectors(
    State(api): State<Api>,
    OwnerKey(owner, tunnel): OwnerKey,
) -> ApiResult<Json<TunnelConnectors>> {
    let tunnel = api.store.get_tunnel(&owner, &tunnel).await?;
    let listeners = api.store.edge_listeners_by_key().await?;
    Ok(Json(api.connectors(tunnel.id, &listeners)))
}

pub(super) async fn tunnel_stats(
    State(api): State<Api>,
    OwnerKey(owner, tunnel): OwnerKey,
    RawQuery(query): RawQuery,
) -> ApiResult<Json<TunnelStats>> {
    let query = stats_query(query)?;
    let stats = api
        .store
        .tunnel_stats(&owner, &tunnel, &query, now())
        .await?;
    Ok(Json(stats))
}

pub(super) async fn create_enrollment(
    State(api): State<Api>,
    OwnerKey(owner, tunnel): OwnerKey,
) -> ApiResult<(StatusCode, Json<EnrollmentInfo>)> {
    let enrollment = api.store.create_enrollment(&owner, &tunnel).await?;
    Ok((
        StatusCode::CREATED,
        Json(api.enrollment_info(enrollment).await?),
    ))
}
