//! Raw artifact filters must be parsed before nostr::Filter discards extensions.
use super::api_error;
use crate::state::AppState;
use axum::{http::StatusCode, Json};
use buzz_core::artifact::{route_filter, FilterRoute};
use buzz_core::TenantContext;
use serde_json::Value;
use std::sync::Arc;

/// Serve explicit artifact queries; `None` leaves the request to the generic
/// path (including existing extensions such as `#buzz-channel`).
pub(super) async fn query(
    state: &Arc<AppState>,
    tenant: &TenantContext,
    reader: &nostr::PublicKey,
    filters: &[Value],
    count: bool,
) -> Option<Result<Json<Value>, (StatusCode, Json<Value>)>> {
    let mut artifact = false;
    for filter in filters {
        match route_filter(filter) {
            FilterRoute::Generic => {}
            FilterRoute::Artifact => artifact = true,
            FilterRoute::Rejected(reason) => {
                return Some(Err(api_error(StatusCode::BAD_REQUEST, reason)))
            }
        }
    }
    if !artifact {
        return None;
    }
    Some(execute(state, tenant, reader, filters, count).await)
}

async fn execute(
    state: &Arc<AppState>,
    tenant: &TenantContext,
    reader: &nostr::PublicKey,
    filters: &[Value],
    count: bool,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    // One filter avoids ambiguous OR-union count/page semantics. AND/OR inside
    // exact predicates still supports cross-channel multi-value lists.
    if filters.len() != 1 {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "artifact queries require exactly one filter",
        ));
    }
    let query = buzz_core::artifact::parse_query(&filters[0])
        .map_err(|e| api_error(StatusCode::BAD_REQUEST, e))?;
    // The query's statement_timeout is the enforced execution budget.
    let (events, n) = state
        .db
        .query_artifacts(tenant.community(), reader.as_bytes(), &query, count)
        .await
        .map_err(|_| {
            api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "artifact query failed or execution budget exceeded",
            )
        })?;
    if count {
        return Ok(Json(serde_json::json!({"count":n})));
    }
    let events = events
        .into_iter()
        .map(|e| serde_json::to_value(e.event).map(|row| list_row(row, query.omit_content)))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| {
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "artifact serialization failed",
            )
        })?;
    Ok(Json(Value::Array(events)))
}

/// A current-state row as served. Without its text, a row drops `content` and
/// the `sig` that no longer matches, and names both in `omitted`, so nobody
/// mistakes it for an artifact whose text is empty (never `"content": ""`).
fn list_row(mut row: Value, omit_content: bool) -> Value {
    if omit_content {
        if let Some(object) = row.as_object_mut() {
            object.remove("content");
            object.remove("sig");
            object.insert("omitted".into(), serde_json::json!(["content", "sig"]));
        }
    }
    row
}

#[cfg(test)]
mod tests {
    use super::list_row;
    use serde_json::json;

    #[test]
    fn a_row_without_text_says_so_and_keeps_its_id_and_tags() {
        let event = json!({"id":"aa","pubkey":"bb","created_at":1,"kind":45010,
            "tags":[["status","active"]],"content":"","sig":"cc"});
        let row = list_row(event.clone(), true);
        assert_eq!(
            row,
            json!({"id":"aa","pubkey":"bb","created_at":1,"kind":45010,
                "tags":[["status","active"]],"omitted":["content","sig"]})
        );
        assert_eq!(list_row(event.clone(), false), event);
    }
}
