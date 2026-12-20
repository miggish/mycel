//! Pages: uploads, versions, and what edges fetch.

use axum::{
    Extension, Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use mycel_api::types::{
    PagesCommit, PagesManifest, PagesMissing, PagesMissingRequest, PagesVersion,
    pages::{ON_BEHALF_OF, check_hash, check_on_behalf_of},
};
use uuid::Uuid;

use super::{Api, ApiError, ApiResult, Body, OwnerKey, Principal};
use crate::{
    blobs::PutError,
    store::{Key, Site},
};

pub(super) async fn pages_missing(
    State(api): State<Api>,
    OwnerKey(owner, site): OwnerKey,
    Body(request): Body<PagesMissingRequest>,
) -> ApiResult<Json<PagesMissing>> {
    if request.hashes.len() > api.pages.max_files {
        return Err(ApiError::bad_request(format!(
            "{} hashes: at most {} per request",
            request.hashes.len(),
            api.pages.max_files
        )));
    }
    api.store.get_site(&owner, &site).await?;
    let missing = api
        .store
        .pages_missing(&owner, &request.hashes, &api.pages)
        .await?;
    Ok(Json(PagesMissing { missing }))
}

/// The body is the file, any content type; streamed to disk, hashed on the
/// way and refused unless it matches `{hash}`. A new body must fit the
/// owner's Pages quota (older versions are removed first to make room);
/// with a Content-Length this is checked before reading, otherwise once
/// the body is in (an owner already at the quota is refused at once). The
/// owner's own Pages storage replaces `[pages] max_stored_per_owner` where
/// set. Refused while the owner is frozen or paused.
pub(super) async fn pages_put_blob(
    State(api): State<Api>,
    Path((owner, site, hash)): Path<(String, String, String)>,
    headers: HeaderMap,
    body: axum::body::Body,
) -> ApiResult<StatusCode> {
    check_hash(&hash).map_err(ApiError::bad_request)?;
    api.store.get_site(&owner, &Key::parse(&site)).await?;
    let blobs = api.store.blobs()?;
    let limits = &api.pages;
    let length = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok()?.parse::<u64>().ok());
    let want = length.map_or(1, |len| len.min(limits.max_file_size));
    // `own_limits`: `limits` with the owner's own Pages storage.
    let (room, own_limits) = api
        .store
        .pages_upload_room(&owner, &hash, want, limits)
        .await?;
    let max = match (room, length) {
        (Some(room), Some(_)) => room.min(limits.max_file_size),
        _ => limits.max_file_size,
    };
    let size = blobs
        .put_stream(&hash, body.into_data_stream(), max)
        .await
        .map_err(|err| match err {
            PutError::TooLarge(_) if max < limits.max_file_size => {
                let used = own_limits.max_stored_per_owner.saturating_sub(max);
                ApiError::from(crate::store::pages_quota_exceeded(used, &own_limits))
            }
            PutError::TooLarge(_) => ApiError::too_large(err.to_string()),
            PutError::Mismatch { .. } | PutError::Body(_) => ApiError::bad_request(err.to_string()),
            PutError::Io(err) => ApiError::internal(format_args!("storing a Pages body: {err}")),
        })?;
    api.store
        .pages_blob_uploaded(&owner, &hash, size, limits)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn pages_versions(
    State(api): State<Api>,
    OwnerKey(owner, site): OwnerKey,
) -> ApiResult<Json<Vec<PagesVersion>>> {
    Ok(Json(api.store.pages_versions(&owner, &site).await?))
}

/// Who made a change: the caller's label, or, for a caller trusted for
/// every owner, the value it gives in [`ON_BEHALF_OF`] (stored unchanged).
/// Another caller naming one is refused (403), a bad value too (400).
pub(super) fn acting_as(principal: &Principal, headers: &HeaderMap) -> ApiResult<String> {
    match headers.get(ON_BEHALF_OF) {
        None => Ok(principal.label()),
        Some(_) if !principal.may_act_for_any() => Err(ApiError::forbidden(format!(
            "only a caller for every owner may name {ON_BEHALF_OF}"
        ))),
        Some(value) => {
            // Bytes beyond ASCII fail the check as replacement characters.
            let value = String::from_utf8_lossy(value.as_bytes());
            check_on_behalf_of(&value).map_err(ApiError::bad_request)?;
            Ok(value.into_owned())
        }
    }
}

/// `created_by` is [`acting_as`].
pub(super) async fn pages_commit(
    State(api): State<Api>,
    Extension(principal): Extension<Principal>,
    OwnerKey(owner, site): OwnerKey,
    headers: HeaderMap,
    Body(commit): Body<PagesCommit>,
) -> ApiResult<(StatusCode, Json<PagesVersion>)> {
    let created_by = acting_as(&principal, &headers)?;
    let version = api
        .store
        .pages_commit(&owner, &site, commit, &created_by, &api.pages)
        .await?;
    // No new version when the files match the active one.
    let status = if version.unchanged {
        StatusCode::OK
    } else {
        StatusCode::CREATED
    };
    Ok((status, Json(version)))
}

/// The site's origin serves again (without one: "Nothing deployed yet");
/// the answer is the site.
pub(super) async fn pages_deactivate(
    State(api): State<Api>,
    OwnerKey(owner, key): OwnerKey,
) -> ApiResult<Json<Site>> {
    api.store.pages_deactivate(&owner, &key).await?;
    Ok(Json(api.site(api.store.get_site(&owner, &key).await?)))
}

pub(super) async fn pages_activate(
    State(api): State<Api>,
    Path((owner, site, version)): Path<(String, String, String)>,
) -> ApiResult<Json<PagesVersion>> {
    let version = version_id(&version)?;
    Ok(Json(
        api.store
            .pages_activate(&owner, &Key::parse(&site), version)
            .await?,
    ))
}

/// A version's files, for an edge that is to serve it.
pub(super) async fn edge_pages_manifest(
    State(api): State<Api>,
    Path(version): Path<String>,
) -> ApiResult<Json<PagesManifest>> {
    Ok(Json(api.store.pages_manifest(version_id(&version)?).await?))
}

/// A Pages version ID from a path.
fn version_id(text: &str) -> Result<Uuid, ApiError> {
    Uuid::parse_str(text).map_err(|_| ApiError::bad_request(format!("bad version ID {text:?}")))
}

/// A body, for an edge (it checks the hash itself).
pub(super) async fn edge_pages_blob(
    State(api): State<Api>,
    Path(hash): Path<String>,
) -> ApiResult<Response> {
    check_hash(&hash).map_err(ApiError::bad_request)?;
    let blobs = api.store.blobs()?;
    let file = match tokio::fs::File::open(blobs.path(&hash)).await {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(ApiError::not_found(format!("no body {hash}")));
        }
        Err(err) => {
            return Err(ApiError::internal(format_args!(
                "reading a Pages body: {err}"
            )));
        }
    };
    let body = axum::body::Body::from_stream(tokio_util::io::ReaderStream::new(file));
    Ok(([(header::CONTENT_TYPE, "application/octet-stream")], body).into_response())
}
