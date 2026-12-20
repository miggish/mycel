//! Traffic stats and the delivered bytes (usage).

use axum::{
    Json,
    extract::{Path, RawQuery, State},
};

use super::{Api, ApiError, ApiResult, EdgeStats, EdgeTop, StatsQuery, TopQuery, UsageDays};
use crate::store::{RelayStats, now, usage_range};

/// `?from=&to=&step=&site=…&hostname=…`; `site` and `hostname` repeat.
pub(super) fn stats_query(query: Option<String>) -> ApiResult<StatsQuery> {
    StatsQuery::parse(query.as_deref().unwrap_or("")).map_err(ApiError::bad_request)
}

/// Traffic and cache results of the owner's sites (`site=` ones only, and
/// only the hostname entries in `hostname=`, if given).
pub(super) async fn edge_stats(
    State(api): State<Api>,
    Path(owner): Path<String>,
    RawQuery(query): RawQuery,
) -> ApiResult<Json<EdgeStats>> {
    let query = stats_query(query)?;
    Ok(Json(api.store.edge_stats(&owner, &query, now()).await?))
}

/// The busiest paths, statuses, referrers, user agents or HTTP versions of the
/// owner's sites: `dim=&by=&limit=` beside the stats' filters.
pub(super) async fn edge_top(
    State(api): State<Api>,
    Path(owner): Path<String>,
    RawQuery(query): RawQuery,
) -> ApiResult<Json<EdgeTop>> {
    let text = query.as_deref().unwrap_or("");
    let stats = stats_query(query.clone())?;
    let top = TopQuery::parse(text).map_err(ApiError::bad_request)?;
    Ok(Json(api.store.edge_top(&owner, &stats, &top, now()).await?))
}

/// Delivered bytes per owner and UTC day: `from=&to=` (`YYYY-MM-DD`, both
/// included, at most 400 days). Reads the day rows the rollup keeps; across
/// owners, so only for a token for any owner.
pub(super) async fn usage(
    State(api): State<Api>,
    RawQuery(query): RawQuery,
) -> ApiResult<Json<UsageDays>> {
    let (from, to) = usage_range(query.as_deref().unwrap_or(""))?;
    Ok(Json(api.store.usage(from, to, now()).await?))
}

/// What went over the relay between the edges, per pair of edges, with
/// each edge's relay peers as it last reported: `from=&to=&step=` as for
/// the other stats. Across owners and edges, so only for an admin token.
pub(super) async fn relay_stats(
    State(api): State<Api>,
    RawQuery(query): RawQuery,
) -> ApiResult<Json<RelayStats>> {
    let query = stats_query(query)?;
    Ok(Json(api.store.relay_stats(&query, now()).await?))
}
