//! The events feed: every owner's events, or one owner's, by cursor
//! (long poll).

use std::time::Duration;

use axum::{
    Extension, Json,
    extract::{Path, State},
    http::Uri,
};
use mycel_api::types::{
    EventPage,
    events::{DEFAULT_LIMIT, MAX_LIMIT, MAX_WAIT, kinds},
};

use super::{Api, ApiError, ApiResult, Principal};
use crate::store::{After, EventFilter};

/// Every owner's events after the cursor (also those of no owner).
pub(super) async fn events(State(api): State<Api>, uri: Uri) -> ApiResult<Json<EventPage>> {
    page(&api, None, &uri).await
}

/// The owner's events after the cursor. The owner's own tokens get
/// `owner.state_changed` without the reason (see
/// [`super::owners::reason_for`]).
pub(super) async fn owner_events(
    State(api): State<Api>,
    Extension(principal): Extension<Principal>,
    Path(owner): Path<String>,
    uri: Uri,
) -> ApiResult<Json<EventPage>> {
    let Json(mut answer) = page(&api, Some(owner), &uri).await?;
    if !principal.may_act_for_any() {
        for event in &mut answer.events {
            if event.kind == kinds::OWNER_STATE_CHANGED
                && let Some(data) = event.data.as_object_mut()
            {
                data.remove("reason");
            }
        }
    }
    Ok(Json(answer))
}

/// The parsed query: `after`, `wait`, `limit`, `kinds`.
#[derive(Debug)]
struct Query {
    after: Option<String>,
    wait: u64,
    limit: u64,
    kinds: Option<String>,
}

impl Query {
    /// `wait` and `limit` capped at [`MAX_WAIT`] and [`MAX_LIMIT`]; other
    /// names are ignored.
    fn parse(uri: &Uri) -> Result<Self, ApiError> {
        let mut query = Self {
            after: None,
            wait: 0,
            limit: u64::from(DEFAULT_LIMIT),
            kinds: None,
        };
        let axum::extract::Query(pairs) =
            axum::extract::Query::<Vec<(String, String)>>::try_from_uri(uri)
                .map_err(|err| ApiError::bad_request(err.body_text()))?;
        for (name, value) in pairs {
            let number = || {
                value.parse::<u64>().map_err(|_| {
                    ApiError::bad_request(format!("bad {name}: {value:?} is not a whole number"))
                })
            };
            match name.as_str() {
                "after" => query.after = Some(value.clone()),
                "wait" => query.wait = number()?.min(MAX_WAIT),
                "limit" => match number()? {
                    0 => return Err(ApiError::bad_request("bad limit: at least 1")),
                    limit => query.limit = limit.min(u64::from(MAX_LIMIT)),
                },
                "kinds" => query.kinds = Some(value.clone()),
                _ => {}
            }
        }
        Ok(query)
    }
}

/// A page of the feed; with `wait`, held until there is an event for the
/// caller or the time is up (then an empty page, its cursor past what the
/// filter skipped). Writes of this process wake it at once; others (CLI
/// without the daemon, other API nodes) show within a second.
async fn page(api: &Api, owner: Option<String>, uri: &Uri) -> ApiResult<Json<EventPage>> {
    let query = Query::parse(uri)?;
    let store = &api.store;
    let after = store.parse_after(query.after.as_deref())?;
    let filter = EventFilter {
        owner,
        kinds: match &query.kinds {
            Some(kinds) => EventFilter::parse_kinds(kinds)?,
            None => None,
        },
    };
    let deadline = tokio::time::Instant::now() + Duration::from_secs(query.wait);
    let mut written = store.subscribe_events();
    loop {
        // Marked seen before reading: a write after this wakes the wait.
        written.borrow_and_update();
        let page = store.events_page(&filter, after, query.limit).await?;
        let now = tokio::time::Instant::now();
        if !page.events.is_empty() || after == After::Head || now >= deadline {
            return Ok(Json(page));
        }
        let tick = (deadline - now).min(Duration::from_secs(1));
        tokio::select! {
            _ = written.changed() => {}
            _ = tokio::time::sleep(tick) => {}
        }
    }
}

#[cfg(test)]
mod tests;
