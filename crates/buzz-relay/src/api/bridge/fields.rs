//! Estiva: `/query` with `"fields": "newest"` (SPEC §6.13). A list of files
//! answers each first record a filter picks and, for each field, its current
//! change, never one that sets only the text. Opening a file, `"text": true`
//! beside `#d`, adds the text's current change for a reader of its home. Every
//! event is whole and signed: both reads re-enter `/query` itself, so each
//! passes the read rules a `REQ` for it would pass.
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-file-is-its-fields-each-kept-in-order-by-the-relay.md
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/opening-a-file-reads-its-current-text-not-its-history.md

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use axum::{http::StatusCode, Json};
use buzz_core::fields::{self, FileAddress, Root};
use buzz_core::file_search;
use buzz_core::TenantContext;
use buzz_db::fields::ListedRoot;
use buzz_db::file_search::{FileHit, FileSearchQuery};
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

const TEXT_KEY: &str = "text";

/// Every filter must say `"fields": "newest"` and pick only file kinds;
/// `"text": true` comes only with `#d`, and never with `search`.
fn validate(filters: &[Value]) -> Result<(), QueryError> {
    let refuse = |msg| Err(api_error(StatusCode::BAD_REQUEST, msg));
    for filter in filters {
        if filter.get(FIELDS_KEY) != Some(&json!("newest")) {
            return refuse("fields: every filter must ask for \"fields\": \"newest\"");
        }
        match filter.get(TEXT_KEY) {
            None | Some(Value::Bool(false)) => {}
            Some(Value::Bool(true)) => {
                let named = filter
                    .get("#d")
                    .and_then(Value::as_array)
                    .is_some_and(|d| !d.is_empty());
                if !named {
                    return refuse("text: only with #d; a list never carries text");
                }
                if filter.get(SEARCH_KEY).is_some() {
                    return refuse("text: not with search");
                }
            }
            Some(_) => return refuse("text: must be true or false"),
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
    if let Some(search) = search_request(raw_filters)? {
        return search_answer(state, tenant, pubkey, search).await;
    }
    // The files whose text is asked for: those a filter with `"text": true`
    // names by `#d`.
    let text_for: HashSet<String> = raw_filters
        .iter()
        .filter(|f| f.get(TEXT_KEY) == Some(&Value::Bool(true)))
        .flat_map(|f| strings_of(f, "#d").unwrap_or_default())
        .collect();
    let root_filters: Vec<Value> = raw_filters
        .iter()
        .map(|f| {
            let mut f = f.clone();
            if let Some(f) = f.as_object_mut() {
                f.remove(FIELDS_KEY);
                f.remove(TEXT_KEY);
            }
            f
        })
        .collect();
    let roots = read(state, tenant, pubkey, root_filters).await?;
    let listed: Vec<(Value, ListedRoot)> = roots
        .into_iter()
        .filter_map(|event| listed_root(&event).map(|listed| (event, listed)))
        .collect();
    let (events, _) = with_newest_changes(state, tenant, pubkey, listed, &text_for).await?;
    Ok(Json(Value::Array(events)))
}

/// Of the files `text_for` names, those whose home the reader can read: their
/// first record's `h`, else its `buzz-channel`, as search reads it (SPEC
/// §6.13). A project stored workspace-wide is readable by everyone while its
/// text is not.
async fn text_readable(
    state: &Arc<AppState>,
    tenant: &TenantContext,
    pubkey: nostr::PublicKey,
    listed: &[(Value, ListedRoot)],
    text_for: &HashSet<String>,
) -> Result<HashSet<FileAddress>, QueryError> {
    let asked: Vec<&ListedRoot> = listed
        .iter()
        .map(|(_, l)| l)
        .filter(|l| text_for.contains(&l.file.d))
        .collect();
    if asked.is_empty() {
        return Ok(HashSet::new());
    }
    let homes: HashSet<uuid::Uuid> = state
        .get_accessible_channel_ids_cached(tenant.community(), &pubkey.to_bytes())
        .await
        .map_err(|e| internal_error(&format!("text: channel access lookup: {e}")))?
        .into_iter()
        .collect();
    Ok(asked
        .into_iter()
        .filter(|l| {
            l.root
                .folder
                .as_deref()
                .and_then(|f| uuid::Uuid::parse_str(f).ok())
                .is_some_and(|home| homes.contains(&home))
        })
        .map(|l| l.file.clone())
        .collect())
}

/// Each listed first record that is not deleted, then each field's current
/// change once, never one that sets only the text unless `text_for` names the
/// file and the reader can read its home; and the addresses of the files
/// kept, in the order listed.
async fn with_newest_changes(
    state: &Arc<AppState>,
    tenant: &TenantContext,
    pubkey: nostr::PublicKey,
    listed: Vec<(Value, ListedRoot)>,
    text_for: &HashSet<String>,
) -> Result<(Vec<Value>, Vec<FileAddress>), QueryError> {
    let picked: Vec<ListedRoot> = listed.iter().map(|(_, l)| l.clone()).collect();
    let mut newest = state
        .db
        .newest_changes(
            tenant.community(),
            &picked,
            state
                .field_heads_ready
                .load(std::sync::atomic::Ordering::Acquire),
        )
        .await
        .map_err(|e| internal_error(&format!("fields: newest changes: {e}")))?;
    let with_text = text_readable(state, tenant, pubkey, &listed, text_for).await?;
    for (file, newest) in &mut newest {
        if let Some(text) = newest.text.take().filter(|_| with_text.contains(file)) {
            newest.ids.push(text);
        }
    }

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
    let mut kept = Vec::with_capacity(listed.len());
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
        kept.push(listed.file);
    }
    out_roots.extend(out_changes);
    Ok((out_roots, kept))
}

const SEARCH_KEY: &str = "search";

/// Most files one search answers (SPEC §6.13); also its default.
const SEARCH_PAGE_MAX: usize = 20;

/// Files a search reads from the index before the read rules and the filter's
/// other conditions narrow them to a page.
const SEARCH_CANDIDATES: i64 = 100;

/// NIP-11 `file_list`: this relay's `/query` answers the list read, and
/// opening a file with `"text": true`, on its own key apart from `files`, the
/// switch (SPEC §6.13).
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-relay-advertises-the-list-read-apart-from-the-switch.md
pub(crate) fn file_list_descriptor() -> Value {
    json!({"newest": true, "text": true})
}

/// NIP-11 `file_search`: the types the list read finds by their words.
pub(crate) fn file_search_descriptor() -> Value {
    let types: Vec<&str> = file_search::INDEXED_TYPES.iter().map(|(_, t)| *t).collect();
    json!({"types": types, "max_page_size": SEARCH_PAGE_MAX})
}

/// A list read with `search`: its one filter and the typed text. A search on
/// a kind that is not indexed is refused, never answered empty: a person
/// would read an empty answer as "no such file".
fn search_request(filters: &[Value]) -> Result<Option<(&Value, &str)>, QueryError> {
    if !filters.iter().any(|f| f.get(SEARCH_KEY).is_some()) {
        return Ok(None);
    }
    let refuse = |msg: &str| Err(api_error(StatusCode::BAD_REQUEST, msg));
    let [filter] = filters else {
        return refuse("search: send one filter");
    };
    let Some(text) = filter.get(SEARCH_KEY).and_then(Value::as_str) else {
        return refuse("search: must be a string");
    };
    let kinds = filter.get("kinds").and_then(Value::as_array);
    for kind in kinds.into_iter().flatten() {
        let kind = kind
            .as_u64()
            .and_then(|k| u32::try_from(k).ok())
            .unwrap_or_default();
        if !file_search::is_indexed_kind(kind) {
            let ty = file_search::type_of_kind(kind);
            return refuse(&format!("search: {ty} is not indexed"));
        }
    }
    Ok(Some((filter, text)))
}

fn strings_of(filter: &Value, key: &str) -> Option<Vec<String>> {
    filter.get(key).and_then(Value::as_array).map(|values| {
        values
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect()
    })
}

/// Answer a search (SPEC §6.13): `{"events", "matches"}`, the files in rank
/// order. A file is found only from its home Folder, which the reader must be
/// able to read; its first record is then read through `/query` itself, so a
/// match is answered only for a file whose first record is in `events`.
async fn search_answer(
    state: &Arc<AppState>,
    tenant: &TenantContext,
    pubkey: nostr::PublicKey,
    (filter, text): (&Value, &str),
) -> QueryResult {
    // Until the backfill has rewritten every row, a row may still hold words
    // a later save or removal took out (a relay that predates the index wrote
    // in between): refuse rather than answer from it.
    if !state
        .file_search_ready
        .load(std::sync::atomic::Ordering::Acquire)
    {
        return Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "search: the index is still being filled",
        ));
    }
    let empty = || Ok(Json(json!({"events": [], "matches": []})));
    let limit = filter
        .get("limit")
        .and_then(Value::as_u64)
        .map_or(SEARCH_PAGE_MAX, |l| {
            usize::try_from(l).map_or(SEARCH_PAGE_MAX, |l| l.min(SEARCH_PAGE_MAX))
        });
    let Some(words) = buzz_search::WordStartSql::new(text).filter(|_| limit > 0) else {
        return empty();
    };
    let community = tenant.community();
    let homes = state
        .get_accessible_channel_ids_cached(community, &pubkey.to_bytes())
        .await
        .map_err(|e| internal_error(&format!("search: channel access lookup: {e}")))?;
    let kinds = filter
        .get("kinds")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|k| k.as_u64().and_then(|k| u32::try_from(k).ok()))
        .collect();
    let query = FileSearchQuery {
        kinds,
        homes,
        authors: strings_of(filter, "authors"),
        ids: strings_of(filter, "#d"),
        limit: SEARCH_CANDIDATES,
    };
    let hits = state
        .db
        .search_files(community, &query, &words)
        .await
        .map_err(|e| internal_error(&format!("search: {e}")))?;
    if hits.is_empty() {
        return empty();
    }

    // The candidates' first records, through the read rules and every other
    // condition of the filter.
    let mut ids: Vec<&str> = hits.iter().map(|h| h.file.d.as_str()).collect();
    ids.sort_unstable();
    ids.dedup();
    let mut root_filter = filter.clone();
    if let Some(f) = root_filter.as_object_mut() {
        f.remove(FIELDS_KEY);
        f.remove(SEARCH_KEY);
        f.insert("#d".to_owned(), json!(ids));
        f.insert("limit".to_owned(), json!(hits.len()));
    }
    let mut roots: HashMap<FileAddress, (Value, ListedRoot)> =
        read(state, tenant, pubkey, vec![root_filter])
            .await?
            .into_iter()
            .filter_map(|event| listed_root(&event).map(|l| (l.file.clone(), (event, l))))
            .collect();
    let picked: Vec<(Value, ListedRoot)> = hits
        .iter()
        .filter_map(|hit| roots.remove(&hit.file))
        .take(limit)
        .collect();
    let (events, kept) =
        with_newest_changes(state, tenant, pubkey, picked, &HashSet::new()).await?;

    let by_file: HashMap<&FileAddress, &FileHit> = hits.iter().map(|h| (&h.file, h)).collect();
    let in_text: Vec<FileAddress> = kept
        .iter()
        .filter(|file| {
            by_file
                .get(file)
                .is_some_and(|h| h.fields.contains(&"text"))
        })
        .cloned()
        .collect();
    let around = state
        .db
        .search_files_around(community, &in_text, &words)
        .await
        .map_err(|e| internal_error(&format!("search: words around: {e}")))?;
    let matches: Vec<Value> = kept
        .iter()
        .filter_map(|file| by_file.get(file))
        .map(|hit| {
            let mut found = json!({"fields": hit.fields});
            if let Some(words) = around.get(&hit.file) {
                found["around"] = json!(words);
            }
            json!({"a": hit.file.to_tag_value(), "match": found})
        })
        .collect();
    Ok(Json(json!({"events": events, "matches": matches})))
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
    fn text_is_asked_for_only_beside_d() {
        for ok in [
            json!({"fields": "newest", "kinds": [30850], "#d": ["x"], "text": true}),
            json!({"fields": "newest", "kinds": [30850], "text": false}),
        ] {
            assert!(validate(std::slice::from_ref(&ok)).is_ok(), "{ok}");
        }
        for bad in [
            json!({"fields": "newest", "kinds": [30850], "text": true}),
            json!({"fields": "newest", "kinds": [30850], "#d": [], "text": true}),
            json!({"fields": "newest", "kinds": [30850], "#d": ["x"], "text": "yes"}),
            json!({"fields": "newest", "kinds": [30850], "#d": ["x"], "text": true, "search": "a"}),
        ] {
            assert!(validate(std::slice::from_ref(&bad)).is_err(), "{bad}");
        }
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
