//! Estiva: `/query` with `"fields": "newest"` (SPEC §6.13). A list of files
//! answers each first record a filter picks and, for each field, its current
//! change, never one that sets only the text. Every event is whole and signed:
//! both reads re-enter `/query` itself, so each passes the read rules a `REQ`
//! for it would pass.
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-file-is-its-fields-each-kept-in-order-by-the-relay.md

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use axum::{http::StatusCode, Json};
use buzz_core::fields::{self, FileAddress, Root};
use buzz_core::TenantContext;
use buzz_db::fields::ListedRoot;
use serde_json::{json, Value};

use crate::api::{api_error, internal_error};
use crate::state::AppState;

type QueryError = (StatusCode, Json<Value>);
type QueryResult = Result<Json<Value>, QueryError>;
/// A boxed re-entry into `/query`, which this read is itself called from.
type Reentry<'a> = Pin<Box<dyn Future<Output = Result<Vec<Value>, QueryError>> + Send + 'a>>;

/// Changes fetched per re-entered read, below `/query`'s page limit.
const IDS_PER_READ: usize = 500;

const FIELDS_KEY: &str = "fields";

/// Whether any filter asks for `fields`.
pub(super) fn requested(filters: &[Value]) -> bool {
    filters.iter().any(|f| f.get(FIELDS_KEY).is_some())
}

/// Every filter must say `"fields": "newest"` and pick only file kinds.
fn validate(filters: &[Value]) -> Result<(), QueryError> {
    let refuse = |msg| Err(api_error(StatusCode::BAD_REQUEST, msg));
    for filter in filters {
        if filter.get(FIELDS_KEY) != Some(&json!("newest")) {
            return refuse("fields: every filter must ask for \"fields\": \"newest\"");
        }
        let kinds = filter.get("kinds").and_then(Value::as_array);
        let file_kinds = kinds.is_some_and(|kinds| {
            !kinds.is_empty()
                && kinds.iter().all(|k| {
                    k.as_u64()
                        .and_then(|k| u32::try_from(k).ok())
                        .is_some_and(|k| fields::FILE_KINDS.contains(&k))
                })
        });
        if !file_kinds {
            return refuse("fields: kinds must be file kinds (30840, 30842, 30850, 30851, 30852)");
        }
    }
    Ok(())
}

/// Run filters through `/query`'s own read path.
fn read<'a>(
    state: &'a Arc<AppState>,
    tenant: &'a TenantContext,
    pubkey: nostr::PublicKey,
    filters: Vec<Value>,
) -> Reentry<'a> {
    Box::pin(async move {
        let body = serde_json::to_vec(&filters).map_err(|e| internal_error(&e.to_string()))?;
        let Json(events) = super::query_member_events(state, tenant, &body, pubkey).await?;
        match events {
            Value::Array(events) => Ok(events),
            _ => Err(internal_error("fields: /query did not answer a list")),
        }
    })
}

fn str_of<'a>(event: &'a Value, key: &str) -> Option<&'a str> {
    event.get(key).and_then(Value::as_str)
}

fn tags_of(event: &Value) -> Vec<Vec<String>> {
    event
        .get("tags")
        .and_then(|t| serde_json::from_value::<Vec<Vec<String>>>(t.clone()).ok())
        .unwrap_or_default()
}

/// A first record's address and fold inputs, read from its JSON.
fn listed_root(event: &Value) -> Option<ListedRoot> {
    let kind = u32::try_from(event.get("kind")?.as_u64()?).ok()?;
    let tags = tags_of(event);
    let d = tags
        .iter()
        .find(|t| t.first().is_some_and(|n| n == "d"))
        .and_then(|t| t.get(1))?
        .clone();
    Some(ListedRoot {
        file: FileAddress {
            kind,
            pubkey: str_of(event, "pubkey")?.to_owned(),
            d,
        },
        root: Root {
            id: str_of(event, "id")?.to_owned(),
            created_at: event.get("created_at")?.as_i64()?,
            folder: Root::folder_of(&tags),
        },
    })
}

/// Answer a `"fields": "newest"` query, or `None` when no filter asks for it.
pub(super) async fn query(
    state: &Arc<AppState>,
    tenant: &TenantContext,
    pubkey: nostr::PublicKey,
    raw_filters: &[Value],
) -> Option<QueryResult> {
    if !requested(raw_filters) {
        return None;
    }
    Some(answer(state, tenant, pubkey, raw_filters).await)
}

async fn answer(
    state: &Arc<AppState>,
    tenant: &TenantContext,
    pubkey: nostr::PublicKey,
    raw_filters: &[Value],
) -> QueryResult {
    validate(raw_filters)?;
    let root_filters: Vec<Value> = raw_filters
        .iter()
        .map(|f| {
            let mut f = f.clone();
            if let Some(f) = f.as_object_mut() {
                f.remove(FIELDS_KEY);
            }
            f
        })
        .collect();
    let roots = read(state, tenant, pubkey, root_filters).await?;
    let listed: Vec<(Value, ListedRoot)> = roots
        .into_iter()
        .filter_map(|event| listed_root(&event).map(|listed| (event, listed)))
        .collect();
    let picked: Vec<ListedRoot> = listed.iter().map(|(_, l)| l.clone()).collect();
    let newest = state
        .db
        .newest_changes(tenant.community(), &picked)
        .await
        .map_err(|e| internal_error(&format!("fields: newest changes: {e}")))?;

    let mut wanted: Vec<String> = newest
        .values()
        .flat_map(|n| n.ids.iter().cloned())
        .collect();
    wanted.sort_unstable();
    wanted.dedup();
    let mut changes: HashMap<String, Value> = HashMap::with_capacity(wanted.len());
    for chunk in wanted.chunks(IDS_PER_READ) {
        let filter = json!({
            "kinds": [buzz_core::kind::KIND_LL_CHANGE],
            "ids": chunk,
            "limit": chunk.len(),
        });
        for event in read(state, tenant, pubkey, vec![filter]).await? {
            if let Some(id) = str_of(&event, "id") {
                changes.insert(id.to_owned(), event);
            }
        }
    }

    let mut out_roots = Vec::with_capacity(listed.len());
    let mut out_changes = Vec::new();
    let mut seen = HashSet::new();
    for (event, listed) in listed {
        let Some(newest) = newest.get(&listed.file) else {
            continue;
        };
        let deleted = newest
            .deleted
            .as_ref()
            .and_then(|id| changes.get(id))
            .is_some_and(|change| {
                fields::value_of(&tags_of(change), fields::DELETED_FIELD) == Some("true")
            });
        if deleted {
            continue;
        }
        out_roots.push(event);
        for id in &newest.ids {
            if let Some(change) = changes.get(id) {
                if seen.insert(id.as_str()) {
                    out_changes.push(change.clone());
                }
            }
        }
    }
    out_roots.extend(out_changes);
    Ok(Json(Value::Array(out_roots)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_filter_must_ask_for_newest_file_kinds() {
        let ok = [json!({"fields": "newest", "kinds": [30850], "#d": ["x"]})];
        assert!(validate(&ok).is_ok());
        for bad in [
            json!({"fields": "all", "kinds": [30850]}),
            json!({"fields": "newest", "kinds": [1851]}),
            json!({"fields": "newest", "kinds": []}),
            json!({"fields": "newest"}),
        ] {
            assert!(validate(std::slice::from_ref(&bad)).is_err(), "{bad}");
        }
        let mixed = [ok[0].clone(), json!({"kinds": [30850]})];
        assert!(validate(&mixed).is_err());
        assert!(requested(&mixed) && !requested(&[json!({"kinds": [30850]})]));
    }

    #[test]
    fn a_root_is_read_from_its_json() {
        let event = json!({
            "id": "ab", "pubkey": "cd", "kind": 30850, "created_at": 7,
            "tags": [["d", "p1"], ["buzz-channel", "f1"]],
        });
        let listed = listed_root(&event).unwrap();
        assert_eq!(listed.file.to_tag_value(), "30850:cd:p1");
        assert_eq!(listed.root.folder.as_deref(), Some("f1"));
        assert_eq!(listed.root.created_at, 7);
    }
}
