//! Sites and their certificates.

use axum::{
    Extension, Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
};
use mycel_api::types::{Routes as SiteRoutes, RoutesSpec};

use super::{Api, ApiResult, Body, OwnerKey, Principal, pages::acting_as};
use crate::store::{
    CertStatus, Purge, PurgeSpec, Site, SiteChange, SitePatch, SiteProject, SiteSpec,
};

pub(super) async fn list_sites(
    State(api): State<Api>,
    Path(owner): Path<String>,
) -> ApiResult<Json<Vec<Site>>> {
    let sites = api.store.list_sites(&owner).await?;
    Ok(Json(sites.into_iter().map(|s| api.site(s)).collect()))
}

pub(super) async fn list_certs(
    State(api): State<Api>,
    Path(owner): Path<String>,
) -> ApiResult<Json<Vec<CertStatus>>> {
    let certs = api.store.cert_status(&owner, api.zone_certs).await?;
    Ok(Json(
        certs.into_iter().map(|c| api.cert_status(c)).collect(),
    ))
}

pub(super) async fn renew_cert(
    State(api): State<Api>,
    OwnerKey(owner, site): OwnerKey,
) -> ApiResult<Json<CertStatus>> {
    let status = api.store.renew_cert(&owner, &site, api.zone_certs).await?;
    Ok(Json(api.cert_status(status)))
}

/// Purges cached responses on every edge: the whole site, one URL, a
/// prefix or a cache tag. Edges apply it with their next config update.
pub(super) async fn purge_site(
    State(api): State<Api>,
    OwnerKey(owner, site): OwnerKey,
    Body(spec): Body<PurgeSpec>,
) -> ApiResult<(StatusCode, Json<Purge>)> {
    Ok((
        StatusCode::ACCEPTED,
        Json(api.store.purge_cache(&owner, &site, spec).await?),
    ))
}

pub(super) async fn create_site(
    State(api): State<Api>,
    Path(owner): Path<String>,
    Body(spec): Body<SiteSpec>,
) -> ApiResult<(StatusCode, Json<Site>)> {
    Ok((
        StatusCode::CREATED,
        Json(
            api.site(
                api.store
                    .create_site_within(&owner, spec, &api.owner_defaults)
                    .await?,
            ),
        ),
    ))
}

pub(super) async fn get_site(
    State(api): State<Api>,
    OwnerKey(owner, site): OwnerKey,
) -> ApiResult<Json<Site>> {
    let site = api.store.get_site(&owner, &site).await?;
    Ok(Json(api.site(site)))
}

pub(super) async fn replace_site(
    State(api): State<Api>,
    OwnerKey(owner, site): OwnerKey,
    Body(spec): Body<SiteSpec>,
) -> ApiResult<Json<Site>> {
    let change = SiteChange::Replace(spec);
    let site = api.store.update_site(&owner, &site, change).await?;
    Ok(Json(api.site(site)))
}

pub(super) async fn patch_site(
    State(api): State<Api>,
    OwnerKey(owner, site): OwnerKey,
    Body(patch): Body<SitePatch>,
) -> ApiResult<Json<Site>> {
    let change = SiteChange::Patch(patch);
    let site = api.store.update_site(&owner, &site, change).await?;
    Ok(Json(api.site(site)))
}

pub(super) async fn get_routes(
    State(api): State<Api>,
    OwnerKey(owner, site): OwnerKey,
) -> ApiResult<Json<SiteRoutes>> {
    let site = api.store.get_site(&owner, &site).await?;
    Ok(Json(SiteRoutes {
        routes: site.routes,
    }))
}

pub(super) async fn put_routes(
    State(api): State<Api>,
    OwnerKey(owner, site): OwnerKey,
    Body(body): Body<RoutesSpec>,
) -> ApiResult<Json<SiteRoutes>> {
    let site = api
        .store
        .set_routes(&owner, &site, body.into_routes())
        .await?;
    Ok(Json(SiteRoutes {
        routes: site.routes,
    }))
}

/// Sets the whole site from a project file and marks it managed: 201 when
/// it was created, 200 otherwise. Who applied it is [`acting_as`].
pub(super) async fn put_project(
    State(api): State<Api>,
    Extension(principal): Extension<Principal>,
    OwnerKey(owner, site): OwnerKey,
    headers: HeaderMap,
    Body(project): Body<SiteProject>,
) -> ApiResult<(StatusCode, Json<Site>)> {
    let by = acting_as(&principal, &headers)?;
    let (site, created) = api
        .store
        .put_project(&owner, &site, project, &by, &api.owner_defaults)
        .await?;
    let status = if created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((status, Json(api.site(site))))
}

/// The site is no longer managed by a project file.
pub(super) async fn clear_managed(
    State(api): State<Api>,
    OwnerKey(owner, site): OwnerKey,
) -> ApiResult<Json<Site>> {
    let site = api.store.clear_managed(&owner, &site).await?;
    Ok(Json(api.site(site)))
}

pub(super) async fn delete_site(
    State(api): State<Api>,
    OwnerKey(owner, site): OwnerKey,
) -> ApiResult<StatusCode> {
    api.store.delete_site(&owner, &site).await?;
    Ok(StatusCode::NO_CONTENT)
}
