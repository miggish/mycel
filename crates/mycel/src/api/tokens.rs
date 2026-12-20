//! API tokens.

use axum::{
    Extension, Json,
    extract::{Path, State},
    http::StatusCode,
};

use super::{Api, ApiError, ApiResult, Body, CreatedToken, Principal, TokenRequest};
use crate::store::{ApiToken, NewToken, now};

async fn new_token(
    api: &Api,
    principal: &Principal,
    owner: Option<String>,
    request: TokenRequest,
) -> ApiResult<(StatusCode, Json<CreatedToken>)> {
    // No escalation: only scopes the caller holds.
    if let Some(scope) = request.scopes.iter().find(|s| !principal.has(**s)) {
        return Err(ApiError::forbidden(format!(
            "cannot give scope {scope}: the caller lacks it"
        )));
    }
    let expires_at = match (request.expires_at, request.expires_in) {
        (Some(_), Some(_)) => {
            return Err(ApiError::bad_request(
                "give expires_at or expires_in, not both",
            ));
        }
        (Some(at), None) => Some(at),
        (None, Some(secs)) if secs > 0 => Some(now().saturating_add(secs)),
        (None, Some(_)) => return Err(ApiError::bad_request("expires_in must be positive")),
        (None, None) => None,
    };
    let (token, secret) = api
        .store
        .create_token(NewToken {
            name: request.name,
            owner,
            scopes: request.scopes,
            expires_at,
            created_by: principal.label(),
        })
        .await?;
    Ok((StatusCode::CREATED, Json(CreatedToken { token, secret })))
}

pub(super) async fn list_owner_tokens(
    State(api): State<Api>,
    Path(owner): Path<String>,
) -> ApiResult<Json<Vec<ApiToken>>> {
    Ok(Json(api.store.list_tokens(Some(&owner)).await?))
}

pub(super) async fn create_owner_token(
    State(api): State<Api>,
    Extension(principal): Extension<Principal>,
    Path(owner): Path<String>,
    Body(request): Body<TokenRequest>,
) -> ApiResult<(StatusCode, Json<CreatedToken>)> {
    if request.owner.as_ref().is_some_and(|o| *o != owner) {
        return Err(ApiError::bad_request(
            "owner in the body differs from the path",
        ));
    }
    new_token(&api, &principal, Some(owner), request).await
}

pub(super) async fn revoke_owner_token(
    State(api): State<Api>,
    Path((owner, id)): Path<(String, String)>,
) -> ApiResult<Json<ApiToken>> {
    Ok(Json(api.store.revoke_token(&id, Some(&owner)).await?))
}

pub(super) async fn list_all_tokens(State(api): State<Api>) -> ApiResult<Json<Vec<ApiToken>>> {
    Ok(Json(api.store.list_tokens(None).await?))
}

pub(super) async fn create_any_token(
    State(api): State<Api>,
    Extension(principal): Extension<Principal>,
    Body(mut request): Body<TokenRequest>,
) -> ApiResult<(StatusCode, Json<CreatedToken>)> {
    let owner = request.owner.take();
    new_token(&api, &principal, owner, request).await
}

pub(super) async fn revoke_any_token(
    State(api): State<Api>,
    Path(id): Path<String>,
) -> ApiResult<Json<ApiToken>> {
    Ok(Json(api.store.revoke_token(&id, None).await?))
}
