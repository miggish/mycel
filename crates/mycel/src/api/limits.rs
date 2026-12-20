//! Owners' own limits: Pages storage and the maximum number of sites and tunnels.

use axum::{
    Json,
    extract::{Path, State},
};
use mycel_api::types::{OwnerLimits, OwnerLimitsView};
use serde_json::Value;
use tracing::info;

use super::{Api, ApiError, ApiResult, Body};

/// The keys `PUT /v1/owners/{owner}/limits` takes.
const KEYS: [&str; 3] = ["pages_storage", "max_sites", "max_tunnels"];

/// The owner's own limits, those that apply, and what it has.
pub(super) async fn get_limits(
    State(api): State<Api>,
    Path(owner): Path<String>,
) -> ApiResult<Json<OwnerLimitsView>> {
    let view = api
        .store
        .owner_limits_view(&owner, &api.owner_defaults, &api.pages)
        .await?;
    Ok(Json(view))
}

/// Replaces the owner's own limits; `null` or missing keeps the default.
pub(super) async fn put_limits(
    State(api): State<Api>,
    Path(owner): Path<String>,
    Body(body): Body<Value>,
) -> ApiResult<Json<OwnerLimitsView>> {
    let limits = parse_limits(&body)?;
    let set = api.store.set_owner_limits(&owner, &limits).await?;
    info!(
        owner,
        pages_storage = set.pages_storage,
        max_sites = set.max_sites,
        max_tunnels = set.max_tunnels,
        "owner limits set"
    );
    let view = api
        .store
        .owner_limits_view(&owner, &api.owner_defaults, &api.pages)
        .await?;
    Ok(Json(view))
}

/// The body of a limits PUT: an object of [`KEYS`], each `null` or a whole
/// number from 0 up. [`OwnerLimits`] ignores unknown keys (answers use it too),
/// so they are refused here.
fn parse_limits(body: &Value) -> ApiResult<OwnerLimits> {
    let Some(object) = body.as_object() else {
        return Err(ApiError::bad_request(
            "the limits are an object: pages_storage, max_sites, max_tunnels",
        ));
    };
    for (key, value) in object {
        if !KEYS.contains(&key.as_str()) {
            return Err(ApiError::bad_request(format!(
                "unknown limit {key:?} (pages_storage, max_sites or max_tunnels)"
            )));
        }
        let fits = value.is_null() || value.as_u64().is_some_and(|v| i64::try_from(v).is_ok());
        if !fits {
            return Err(ApiError::bad_request(format!(
                "bad {key}: {value} is not null or a whole number from 0 up"
            )));
        }
    }
    serde_json::from_value(body.clone()).map_err(|err| ApiError::bad_request(err.to_string()))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn limit_bodies() {
        let limits = parse_limits(&json!({"max_sites": 3, "pages_storage": null})).unwrap();
        assert_eq!(
            limits,
            OwnerLimits {
                max_sites: Some(3),
                ..OwnerLimits::default()
            }
        );
        assert_eq!(parse_limits(&json!({})).unwrap(), OwnerLimits::default());
        for bad in [
            json!({"max_zones": 1}),
            json!({"max_sites": -1}),
            json!({"max_sites": 1.5}),
            json!({"max_sites": "3"}),
            json!({"max_sites": u64::MAX}),
            json!([1]),
            json!(null),
        ] {
            assert!(parse_limits(&bad).is_err(), "{bad}");
        }
    }
}
