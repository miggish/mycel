//! Owner state and pause, and moves to another owner.

use axum::{
    Extension, Json,
    extract::{Path, RawQuery, State},
};
use mycel_api::types::{Owner, OwnerState, OwnerStateKind, OwnerStateSpec};
use tracing::info;

use super::{Api, ApiError, ApiResult, Body, Principal};

/// An owner's state and limits. An owner with no stored state is active;
/// limits not set for the owner are the defaults. Only a caller acting for
/// any owner sees the state's reason (see [`reason_for`]).
pub(super) async fn get_owner(
    State(api): State<Api>,
    Extension(principal): Extension<Principal>,
    Path(owner): Path<String>,
) -> ApiResult<Json<Owner>> {
    let mut state = api.store.owner_state(&owner).await?;
    state.reason = reason_for(&principal, state.reason);
    let limits = api
        .store
        .owner_limits_view(&owner, &api.owner_defaults, &api.pages)
        .await?;
    Ok(Json(Owner {
        owner,
        state,
        limits,
    }))
}

/// Makes an owner active, frozen or paused: a frozen or paused owner gets
/// nothing new (sites, tunnels, Pages uploads, moves to it); a paused
/// one's sites serve the "paused" page.
pub(super) async fn set_owner_state(
    State(api): State<Api>,
    Path(owner): Path<String>,
    Body(spec): Body<OwnerStateSpec>,
) -> ApiResult<Json<OwnerState>> {
    let state = api
        .store
        .set_owner_state(&owner, spec.state, spec.reason.as_deref())
        .await?;
    info!(owner, state = %state.state, "owner state set");
    Ok(Json(state))
}

/// Every frozen and paused owner (`?state=` picks one of the two). The
/// route needs a caller for any owner; the reasons still go through
/// [`reason_for`].
pub(super) async fn owner_states(
    State(api): State<Api>,
    Extension(principal): Extension<Principal>,
    RawQuery(query): RawQuery,
) -> ApiResult<Json<Vec<OwnerState>>> {
    let state = state_filter(query.as_deref().unwrap_or(""))?;
    let mut states = api.store.owner_states(state).await?;
    for state in &mut states {
        state.reason = reason_for(&principal, state.reason.take());
    }
    Ok(Json(states))
}

/// An owner state's reason as `principal` may see it: whoever set it
/// (a caller for any owner) may keep internal notes there, so the owner's
/// own tokens never get it.
pub(super) fn reason_for(principal: &Principal, reason: Option<String>) -> Option<String> {
    reason.filter(|_| principal.may_act_for_any())
}

/// `state=frozen` or `state=paused` from a query string (other names are
/// ignored); active owners are not listed.
fn state_filter(query: &str) -> ApiResult<Option<OwnerStateKind>> {
    let mut filter = None;
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        if name != "state" {
            continue;
        }
        let state: OwnerStateKind = value.parse().map_err(ApiError::bad_request)?;
        if state == OwnerStateKind::Active {
            return Err(ApiError::bad_request(
                "active owners are not listed: state=frozen or state=paused",
            ));
        }
        filter = Some(state);
    }
    Ok(filter)
}

/// Pauses an owner or lifts its pause: its sites serve the "paused" page
/// while paused. Lifting the pause keeps a frozen owner frozen.
pub(super) async fn set_owner_pause(
    State(api): State<Api>,
    Path(owner): Path<String>,
    Body(spec): Body<mycel_api::types::OwnerPauseSpec>,
) -> ApiResult<Json<mycel_api::types::OwnerPause>> {
    let pause = api
        .store
        .set_owner_paused(&owner, spec.paused, spec.reason.as_deref())
        .await?;
    info!(owner, paused = pause.paused, "owner pause set");
    Ok(Json(pause))
}

/// Hands zones, sites and their tunnels to another owner, all or nothing.
/// Needs an admin for every owner (the socket or an admin token not bound
/// to an owner), like a tunnel move: an admin bound to one owner must not
/// put things into another's.
pub(super) async fn move_owned(
    State(api): State<Api>,
    Extension(principal): Extension<Principal>,
    Path(owner): Path<String>,
    Body(request): Body<mycel_api::types::OwnerMove>,
) -> ApiResult<Json<mycel_api::types::OwnerMoved>> {
    if !principal.may_act_for_any() {
        return Err(ApiError::forbidden(
            "moving to another owner needs an admin token not bound to an owner",
        ));
    }
    let moved = api
        .store
        .move_owned_within(&owner, &request, &api.pages, &api.owner_defaults)
        .await?;
    info!(
        from = owner,
        to = moved.to,
        zones = moved.zones.len(),
        sites = moved.sites.len(),
        tunnels = moved.tunnels.len(),
        detached = moved.detached.len(),
        dry_run = request.dry_run,
        "moved to another owner"
    );
    Ok(Json(moved))
}

/// Every paused owner.
pub(super) async fn paused_owners(
    State(api): State<Api>,
) -> ApiResult<Json<Vec<mycel_api::types::OwnerPause>>> {
    Ok(Json(api.store.paused_owners().await?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_filters() {
        assert_eq!(state_filter("").unwrap(), None);
        assert_eq!(
            state_filter("state=frozen").unwrap(),
            Some(OwnerStateKind::Frozen)
        );
        assert_eq!(
            state_filter("x=1&state=paused").unwrap(),
            Some(OwnerStateKind::Paused)
        );
        assert!(state_filter("state=active").is_err());
        assert!(state_filter("state=gone").is_err());
        assert!(state_filter("state=").is_err());
    }
}
