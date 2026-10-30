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
    // Estiva: typing that names no word to find matches nothing.
    let words = query
        .search
        .as_deref()
        .and_then(buzz_search::WordStartSql::new);
    // The query's statement_timeout is the enforced execution budget.
    let (rows, n) = state
        .db
        .query_artifacts(
            tenant.community(),
            reader.as_bytes(),
            &query,
            words
                .as_ref()
                .map(|w| w as &dyn buzz_db::artifact_query::SearchSql),
            count,
        )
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
    let events = rows
        .into_iter()
        .map(|r| {
            serde_json::to_value(r.event.event)
                .map(|row| search_row(list_row(row, query.omit_content), r.matched))
        })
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

/// Estiva: a search hit says why it is there, in `"match"`: every field that
/// holds a typed word, best first, and, when the text holds one, the words
/// around it. Like `omitted`, it is the relay's statement beside the event,
/// never part of what was signed.
fn search_row(mut row: Value, matched: Option<buzz_db::artifact_query::SearchMatch>) -> Value {
    if let (Some(matched), Some(object)) = (matched, row.as_object_mut()) {
        let mut why = serde_json::json!({"fields": matched.fields});
        if let Some(words) = matched.words {
            why["words"] = words.into();
        }
        object.insert("match".into(), why);
    }
    row
}

#[cfg(test)]
mod tests {
    use super::{list_row, search_row};
    use buzz_db::artifact_query::SearchMatch;
    use serde_json::json;

    #[test]
    fn a_search_hit_says_which_field_matched_and_the_words_around_it() {
        let row = json!({"id":"aa","tags":[]});
        let spread = SearchMatch {
            fields: vec!["title", "text"],
            words: Some("plan mentions zebra once".into()),
        };
        assert_eq!(
            search_row(row.clone(), Some(spread)),
            json!({"id":"aa","tags":[],"match":{"fields":["title","text"],"words":"plan mentions zebra once"}})
        );
        let title = SearchMatch {
            fields: vec!["title"],
            words: None,
        };
        assert_eq!(
            search_row(row.clone(), Some(title)),
            json!({"id":"aa","tags":[],"match":{"fields":["title"]}})
        );
        assert_eq!(search_row(row.clone(), None), row);
    }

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
