//! Zones: an owner's DNS zones and their certificates.

use axum::{
    Extension, Json,
    extract::{Path, State},
    http::StatusCode,
};

use super::{Api, ApiResult, Body, Principal};
use crate::store::{Zone, ZonePatch, ZoneSpec};

/// Every owner's zones.
pub(super) async fn list_zones(State(api): State<Api>) -> ApiResult<Json<Vec<Zone>>> {
    let zones = api.store.list_zones().await?;
    Ok(Json(zones.into_iter().map(|z| api.zone(z)).collect()))
}

/// Creates a zone, or sets its owner and whether its zone certificate is
/// enabled (see [`Store::put_zone`](crate::store::Store::put_zone)). The owner
/// in the body is checked like one in a path; this route already needs a
/// token for any owner.
pub(super) async fn put_zone(
    State(api): State<Api>,
    Extension(principal): Extension<Principal>,
    Path(zone): Path<String>,
    Body(spec): Body<ZoneSpec>,
) -> ApiResult<Json<Zone>> {
    principal.ensure_may_act_for(&spec.owner)?;
    Ok(Json(api.zone(api.store.put_zone(&zone, &spec).await?)))
}

/// Forgets a zone; its certificate serves the old owner's sites until they
/// have their own (see
/// [`Store::delete_zone`](crate::store::Store::delete_zone)).
pub(super) async fn delete_zone(
    State(api): State<Api>,
    Path(zone): Path<String>,
) -> ApiResult<StatusCode> {
    api.store.delete_zone(&zone).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn list_owner_zones(
    State(api): State<Api>,
    Path(owner): Path<String>,
) -> ApiResult<Json<Vec<Zone>>> {
    let zones = api.store.list_owner_zones(&owner).await?;
    Ok(Json(zones.into_iter().map(|z| api.zone(z)).collect()))
}

pub(super) async fn get_owner_zone(
    State(api): State<Api>,
    Path((owner, zone)): Path<(String, String)>,
) -> ApiResult<Json<Zone>> {
    let zone = api.store.get_owner_zone(&owner, &zone).await?;
    Ok(Json(api.zone(zone)))
}

/// Forgets one of the owner's zones, as `DELETE /v1/zones/{zone}`, in one
/// transaction with the owner check: another owner's zone is not found.
/// Only for a caller not bound to one owner
/// ([`Access::AnyOwner`](super::auth::Access::AnyOwner)): zones come from
/// the DNS operator, so an owner cannot drop one (and its certificate)
/// behind the operator's back.
pub(super) async fn delete_owner_zone(
    State(api): State<Api>,
    Path((owner, zone)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    api.store.delete_owner_zone(&owner, &zone).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Turns the zone's certificate on or off (`enabled`).
pub(super) async fn patch_zone(
    State(api): State<Api>,
    Path((owner, zone)): Path<(String, String)>,
    Body(patch): Body<ZonePatch>,
) -> ApiResult<Json<Zone>> {
    let zone = api.store.update_zone(&owner, &zone, &patch).await?;
    Ok(Json(api.zone(zone)))
}

/// Lets the issuer try the zone's certificate again at once.
pub(super) async fn renew_zone_cert(
    State(api): State<Api>,
    Path((owner, zone)): Path<(String, String)>,
) -> ApiResult<Json<Zone>> {
    let zone = api.store.renew_zone_cert(&owner, &zone).await?;
    Ok(Json(api.zone(zone)))
}
