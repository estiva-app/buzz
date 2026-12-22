//! Estiva: `/query` with `"fields": "newest"` (SPEC §6.13). A list of files
//! answers each first record a filter picks and, for each field, its current
//! change, never one that sets only the text. Opening a file, `"text": true`
//! beside `#d`, adds the text's current change for a reader of its home. Every
//! event is whole and signed: both reads re-enter `/query` itself, so each
//! passes the read rules a `REQ` for it would pass. `"fields": "times"`
//! answers only when each of those changes was made, from the same read.
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-file-is-its-fields-each-kept-in-order-by-the-relay.md
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/opening-a-file-reads-its-current-text-not-its-history.md

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use axum::{http::StatusCode, Json};
use buzz_core::fields::{self, FileAddress, Root};
use buzz_core::file_search;
use buzz_core::kind::{KIND_LL_CHANGE, KIND_NAMED_FILE};
use buzz_core::TenantContext;
use buzz_db::fields::{ListedRoot, NewestChanges};
use futures_util::stream::{self, StreamExt};

use super::ProvenCaller;
use buzz_db::file_search::{FileHit, FileSearchQuery};
use serde_json::{json, Value};

use crate::api::{api_error, db_read_error, internal_error};
use crate::handlers::read_scope::{ReadScope, ReadableError};
use crate::handlers::req::FILTER_QUERY_CONCURRENCY;
use crate::state::AppState;

type QueryError = (StatusCode, Json<Value>);
type QueryResult = Result<Json<Value>, QueryError>;
/// A boxed re-entry into `/query`, which this read is itself called from.
type Reentry<'a> = Pin<Box<dyn Future<Output = Result<Vec<Value>, QueryError>> + Send + 'a>>;

/// Changes fetched per read by id, below `/query`'s page limit.
const IDS_PER_READ: usize = 500;

const FIELDS_KEY: &str = "fields";

/// Whether any filter asks for `fields`.
pub(super) fn requested(filters: &[Value]) -> bool {
    filters.iter().any(|f| f.get(FIELDS_KEY).is_some())
}

const TEXT_KEY: &str = "text";

/// What a list read answers: the signed records (`"newest"`), or only when
/// each field last changed (`"times"`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Newest,
    Times,
}

/// Every filter must ask for the same `"fields"`, `"newest"` or `"times"`,
/// and pick only file kinds; `"text": true` comes only with `#d`, and never
/// with `search`; `"times"` takes neither.
fn validate(filters: &[Value]) -> Result<Mode, QueryError> {
    let refuse = |msg| Err(api_error(StatusCode::BAD_REQUEST, msg));
    let mode = match filters.first().and_then(|f| f.get(FIELDS_KEY)) {
        Some(v) if v == "times" => Mode::Times,
        _ => Mode::Newest,
    };
    let asked = match mode {
        Mode::Newest => "newest",
        Mode::Times => "times",
    };
    for filter in filters {
        if filter.get(FIELDS_KEY) != Some(&json!(asked)) {
            return refuse(
                "fields: every filter must ask for the same \"fields\", \"newest\" or \"times\"",
            );
        }
        if mode == Mode::Times
            && (filter.get(TEXT_KEY).is_some() || filter.get(SEARCH_KEY).is_some())
        {
            return refuse("fields: \"times\" takes neither text nor search");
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
    Ok(mode)
}

/// Why a catch-up (NIP-77) cannot take `filter` as a list read, in the words
/// `/query` refuses it with; `None` when it can. A catch-up takes only
/// `"fields": "newest"` (SPEC §5.3), and then the list read's own rules: file
/// kinds only, and no text (a `NEG-OPEN` refuses `text` as a key).
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-file-list-catches-up-with-nip-77-too.md
pub(crate) fn catch_up_refusal(filter: &Value) -> Option<String> {
    if filter.get(FIELDS_KEY) != Some(&json!("newest")) {
        return Some("fields: a catch-up takes only \"newest\"".to_owned());
    }
    validate(std::slice::from_ref(filter))
        .err()
        .map(|(_, Json(body))| {
            body.get("error")
                .and_then(Value::as_str)
                .unwrap_or("fields: refused")
                .to_owned()
        })
}

/// Changes a list's catch-up reads by id at a time, as the list read does.
pub(crate) const CATCH_UP_IDS_PER_READ: usize = IDS_PER_READ;

/// The first records the times read answers beyond a list's: every form of a
/// converted file that is not its current one, which a read by kind leaves
/// out, so a reader can tell the file has become something else and a `ref`
/// it held stays taken (§6.15). Each filter's own kinds, tags and `limit`
/// pick those forms' ids, which are read again by `#d` through the same read
/// path; a filter that names `#d` or `ids` already has every form.
async fn other_forms(
    state: &Arc<AppState>,
    tenant: &TenantContext,
    caller: &ProvenCaller,
    raw_filters: &[Value],
    listed: &[Value],
) -> Result<Vec<Value>, QueryError> {
    let mut filters = Vec::new();
    for mut filter in root_filters(raw_filters) {
        let Some(object) = filter.as_object_mut() else {
            continue;
        };
        if object.contains_key("#d") || object.contains_key("ids") {
            continue;
        }
        let kinds: Vec<i32> = object
            .get("kinds")
            .and_then(Value::as_array)
            .map(|kinds| {
                kinds
                    .iter()
                    .filter_map(|k| k.as_u64().and_then(|k| i32::try_from(k).ok()))
                    .collect()
            })
            .unwrap_or_default();
        let tags: Vec<(String, Vec<String>)> = object
            .iter()
            .filter_map(|(key, values)| {
                let name = key.strip_prefix('#').filter(|n| n.chars().count() == 1)?;
                let values: Vec<String> = values
                    .as_array()?
                    .iter()
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect();
                Some((name.to_owned(), values))
            })
            .collect();
        let limit = object
            .get("limit")
            .and_then(Value::as_i64)
            .unwrap_or(OTHER_FORMS_LIMIT)
            .clamp(0, OTHER_FORMS_LIMIT);
        if kinds.is_empty() || limit == 0 {
            continue;
        }
        let ids = state
            .db
            .earlier_forms(tenant.community(), &kinds, &tags, limit)
            .await
            .map_err(|e| db_read_error("fields: earlier forms", &e))?;
        if ids.is_empty() {
            continue;
        }
        object.insert("#d".into(), json!(ids));
        filters.push(filter);
    }
    if filters.is_empty() {
        return Ok(Vec::new());
    }
    let have: HashSet<&str> = listed.iter().filter_map(|e| str_of(e, "id")).collect();
    let more = read(state, tenant, caller, filters).await?;
    Ok(more
        .into_iter()
        .filter(|e| str_of(e, "id").is_some_and(|id| !have.contains(id)))
        .collect())
}

/// The most earlier forms one times filter answers, when it names no smaller
/// `limit`.
const OTHER_FORMS_LIMIT: i64 = 1000;

/// Run filters through `/query`'s own read path.
fn read<'a>(
    state: &'a Arc<AppState>,
    tenant: &'a TenantContext,
    caller: &'a ProvenCaller,
    filters: Vec<Value>,
) -> Reentry<'a> {
    Box::pin(async move {
        let body = serde_json::to_vec(&filters).map_err(|e| internal_error(&e.to_string()))?;
        let Json(events) = super::query_member_events(state, tenant, &body, caller).await?;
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
    listed_from(
        u32::try_from(event.get("kind")?.as_u64()?).ok()?,
        str_of(event, "pubkey")?,
        str_of(event, "id")?,
        event.get("created_at")?.as_i64()?,
        &tags_of(event),
    )
}

/// A first record's address and fold inputs, from its parts.
pub(crate) fn listed_from(
    kind: u32,
    pubkey: &str,
    id: &str,
    created_at: i64,
    tags: &[Vec<String>],
) -> Option<ListedRoot> {
    let d = tags
        .iter()
        .find(|t| t.first().is_some_and(|n| n == "d"))
        .and_then(|t| t.get(1))?
        .clone();
    Some(ListedRoot {
        file: FileAddress {
            kind,
            pubkey: pubkey.to_owned(),
            d,
        },
        root: Root {
            id: id.to_owned(),
            created_at,
            folder: Root::folder_of(tags),
        },
    })
}

/// Answer a `"fields": "newest"` query, or `None` when no filter asks for it.
pub(crate) async fn query(
    state: &Arc<AppState>,
    tenant: &TenantContext,
    caller: &ProvenCaller,
    raw_filters: &[Value],
) -> Option<QueryResult> {
    if !requested(raw_filters) {
        return None;
    }
    Some(answer(state, tenant, caller, raw_filters).await)
}

async fn answer(
    state: &Arc<AppState>,
    tenant: &TenantContext,
    caller: &ProvenCaller,
    raw_filters: &[Value],
) -> QueryResult {
    let mode = validate(raw_filters)?;
    if let Some(search) = search_request(raw_filters)? {
        return search_answer(state, tenant, caller, search).await;
    }
    let mut roots = read(state, tenant, caller, root_filters(raw_filters)).await?;
    if mode == Mode::Times {
        roots.extend(other_forms(state, tenant, caller, raw_filters, &roots).await?);
    }
    let listed: Vec<(Value, ListedRoot)> = roots
        .into_iter()
        .filter_map(|event| listed_root(&event).map(|listed| (event, listed)))
        .collect();
    if mode == Mode::Times {
        return times_answer(state, tenant, caller, listed).await;
    }
    // The files whose text is asked for: those a filter with `"text": true`
    // names by `#d`.
    let text_for: HashSet<String> = raw_filters
        .iter()
        .filter(|f| f.get(TEXT_KEY) == Some(&Value::Bool(true)))
        .flat_map(|f| strings_of(f, "#d").unwrap_or_default())
        .collect();
    let (events, _) = with_newest_changes(state, tenant, caller, listed, &text_for).await?;
    Ok(Json(Value::Array(events)))
}

/// The filters that pick first records: the list read's own, without its keys.
fn root_filters(raw_filters: &[Value]) -> Vec<Value> {
    raw_filters
        .iter()
        .map(|f| {
            let mut f = f.clone();
            if let Some(f) = f.as_object_mut() {
                f.remove(FIELDS_KEY);
                f.remove(TEXT_KEY);
            }
            f
        })
        .collect()
}

/// Of the files `text_for` names, those whose home the reader can read: their
/// first record's `h`, else its `buzz-channel`, as search reads it (SPEC
/// §6.13). A project stored workspace-wide is readable by everyone while its
/// text is not.
async fn text_readable(
    state: &Arc<AppState>,
    tenant: &TenantContext,
    caller: &ProvenCaller,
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
        .get_accessible_channel_ids_cached(tenant.community(), &caller.pubkey.to_bytes())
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
    caller: &ProvenCaller,
    listed: Vec<(Value, ListedRoot)>,
    text_for: &HashSet<String>,
) -> Result<(Vec<Value>, Vec<FileAddress>), QueryError> {
    let (newest, _) = current_changes(state, tenant, caller, &listed, text_for).await?;
    let ids = change_ids(&newest);
    let scope = change_scope(state, tenant, caller).await?;
    let mut changes: HashMap<String, Value> = HashMap::with_capacity(ids.len());
    let reads: Vec<_> = ids
        .chunks(IDS_PER_READ)
        .map(|chunk| scope.readable_change_events(state, tenant.community(), chunk))
        .collect();
    let mut reads = stream::iter(reads).buffered(FILTER_QUERY_CONCURRENCY);
    while let Some(events) = reads.next().await {
        for event in events.map_err(change_read_error)? {
            if let Some(id) = str_of(&event, "id") {
                changes.insert(id.to_owned(), event);
            }
        }
    }
    let (roots, out_changes) = keep_listed(listed, &newest, &changes, tags_of);
    let kept = roots.iter().map(|(_, file)| file.clone()).collect();
    let mut out: Vec<Value> = roots.into_iter().map(|(event, _)| event).collect();
    out.extend(out_changes.into_iter().cloned());
    Ok((out, kept))
}

/// Of `listed`, the files that are not deleted, in order, and each one's
/// current changes that `changes` holds, once: what a list read answers.
/// `/query`'s list read and a list's catch-up (NIP-77) both keep files by it,
/// so the two never disagree on which files and changes a list has.
pub(crate) fn keep_listed<'c, R, C>(
    listed: Vec<(R, ListedRoot)>,
    newest: &HashMap<FileAddress, NewestChanges>,
    changes: &'c HashMap<String, C>,
    tags: impl Fn(&C) -> Vec<Vec<String>>,
) -> (Vec<(R, FileAddress)>, Vec<&'c C>) {
    let mut roots = Vec::with_capacity(listed.len());
    let mut out_changes = Vec::new();
    let mut seen = HashSet::new();
    for (root, listed) in listed {
        let Some(newest) = newest.get(&listed.file) else {
            continue;
        };
        let deleted = newest
            .deleted
            .as_ref()
            .and_then(|id| changes.get(id))
            .is_some_and(|change| {
                fields::value_of(&tags(change), fields::DELETED_FIELD) == Some("true")
            });
        if deleted {
            continue;
        }
        roots.push((root, listed.file));
        for id in &newest.ids {
            if let Some(change) = changes.get(id) {
                if seen.insert(id.as_str()) {
                    out_changes.push(change);
                }
            }
        }
    }
    (roots, out_changes)
}

/// Every change `newest` picks, once.
fn change_ids(newest: &HashMap<FileAddress, NewestChanges>) -> Vec<nostr::EventId> {
    let mut ids: Vec<nostr::EventId> = newest
        .values()
        .flat_map(|n| n.ids.iter())
        .filter_map(|id| nostr::EventId::from_hex(id).ok())
        .collect();
    ids.sort_unstable();
    ids.dedup();
    ids
}

/// What the caller may read of changes, by the rule `/query` reads them by
/// ([`ReadScope`]). The changes picked are read through it as rows: `/query`
/// makes a typed event of each and JSON of it again, which was about 0.4 s of
/// the 1 s Miky's 1,000 issues took, on one core (SAPOCW-9).
async fn change_scope(
    state: &Arc<AppState>,
    tenant: &TenantContext,
    caller: &ProvenCaller,
) -> Result<ReadScope, QueryError> {
    let changes = nostr::Filter::new().kind(nostr::Kind::from(KIND_LL_CHANGE as u16));
    ReadScope::resolve(
        state,
        tenant.community(),
        &caller.pubkey.to_bytes(),
        None,
        std::slice::from_ref(&changes),
    )
    .await
    .map_err(|e| db_read_error("fields: read scope", &e.error))
}

fn change_read_error(e: ReadableError) -> QueryError {
    match e {
        ReadableError::Db(e) => db_read_error("fields: changes by id", &e),
        e => internal_error(&format!("fields: changes by id: {e:?}")),
    }
}

/// Each listed file's current changes, picked and not yet read: each field's
/// current change once, never a `member:<P>` one, and the text's only when
/// `text_for` names the file and the reader can read its home; and the files
/// whose text that is. Which of them the reader may read is not decided here:
/// both answers read them through [`change_scope`].
async fn current_changes(
    state: &Arc<AppState>,
    tenant: &TenantContext,
    caller: &ProvenCaller,
    listed: &[(Value, ListedRoot)],
    text_for: &HashSet<String>,
) -> Result<(HashMap<FileAddress, NewestChanges>, HashSet<FileAddress>), QueryError> {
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
        .map_err(|e| db_read_error("fields: newest changes", &e))?;
    let with_text = text_readable(state, tenant, caller, listed, text_for).await?;
    for (file, newest) in &mut newest {
        if let Some(text) = newest.text.take().filter(|_| with_text.contains(file)) {
            newest.ids.push(text);
        }
    }
    Ok((newest, with_text))
}

/// Answer a `"fields": "times"` read (SPEC §6.13): for each first record the
/// filters pick, its address, Folder, first `a` (the file it sits under) and
/// time, and for each of its current changes the change's id, time and the
/// names of the fields it sets, never their values. The relay's statement,
/// not signed events: it is built from the same records and changes the list
/// read would return, so a time is answered only where its event would be;
/// the text is named, by its own change or one that sets more, only to a
/// reader of the file's home. A deleted file is answered too, its `deleted`
/// change among the rest, since its events stay readable by id.
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-relay-may-answer-when-a-file-changed-without-the-change.md
async fn times_answer(
    state: &Arc<AppState>,
    tenant: &TenantContext,
    caller: &ProvenCaller,
    listed: Vec<(Value, ListedRoot)>,
) -> QueryResult {
    let every: HashSet<String> = listed.iter().map(|(_, l)| l.file.d.clone()).collect();
    let (newest, with_text) = current_changes(state, tenant, caller, &listed, &every).await?;
    let ids = change_ids(&newest);
    let scope = change_scope(state, tenant, caller).await?;
    // When each change the caller may read was made, by id.
    let mut times: HashMap<String, u64> = HashMap::with_capacity(ids.len());
    let reads: Vec<_> = ids
        .chunks(IDS_PER_READ)
        .map(|chunk| scope.readable_change_times(state, tenant.community(), chunk))
        .collect();
    let mut reads = stream::iter(reads).buffered(FILTER_QUERY_CONCURRENCY);
    while let Some(rows) = reads.next().await {
        let rows = rows.map_err(change_read_error)?;
        times.extend(rows.into_iter().map(|(at, id)| (id.to_hex(), at)));
    }
    let mut files = Vec::with_capacity(listed.len());
    for (event, listed) in &listed {
        let text = with_text.contains(&listed.file);
        let mut current: Vec<Value> = Vec::new();
        if let Some(newest) = newest.get(&listed.file) {
            let mut ids: Vec<&String> = newest.ids.iter().collect();
            ids.sort_unstable();
            ids.dedup();
            current.extend(
                ids.into_iter().filter_map(|id| {
                    change_times(id, *times.get(id)?, newest.names.get(id)?, text)
                }),
            );
        }
        current.sort_by_key(|c| std::cmp::Reverse(c["created_at"].as_i64().unwrap_or_default()));
        let tags = tags_of(event);
        let under = tags
            .iter()
            .find(|t| t.first().is_some_and(|n| n == "a"))
            .and_then(|t| t.get(1));
        let mut file = json!({
            "a": listed.file.to_tag_value(),
            "created_at": listed.root.created_at,
            "h": listed.root.folder,
            "changes": current,
        });
        if let Some(under) = under {
            file["under"] = json!(under);
        }
        files.push(file);
    }
    Ok(Json(json!({ "times": files })))
}

/// One current change as the times read answers it: its id, its time, and
/// the names of the fields it sets, never a value. The text is named only
/// when `text` says the reader can read the file's home; a change left
/// naming nothing is not answered.
fn change_times(id: &str, created_at: u64, names: &[String], text: bool) -> Option<Value> {
    let names: Vec<&String> = names
        .iter()
        .filter(|name| text || *name != fields::TEXT_FIELD)
        .collect();
    if names.is_empty() {
        return None;
    }
    Some(json!({"id": id, "created_at": created_at, "fields": names}))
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
    json!({"newest": true, "text": true, "times": true})
}

/// NIP-11 `file_search`: the types the list read finds by their words, each
/// once every file of it is indexed; `None` while none is.
pub(crate) fn file_search_descriptor(ready: &file_search::Ready) -> Option<Value> {
    let types = ready.types();
    (!types.is_empty()).then(|| json!({"types": types, "max_page_size": SEARCH_PAGE_MAX}))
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
            let ty = file_search::type_of_kind(kind, None);
            return refuse(&format!("search: {ty} is not indexed"));
        }
    }
    // A named type is asked for by `#k` (§6.13), on a search of named files
    // or of every kind: one search never finds is refused, as a kind is,
    // never answered empty, and so is an empty `#k`, which asks for nothing.
    if let Some(named) = named_types_asked(filter) {
        if named.is_empty() {
            return refuse("search: #k names no type");
        }
        for ty in named {
            let Some(ty) = ty.as_str() else {
                return refuse("search: #k holds type names");
            };
            if !file_search::is_indexed_file(KIND_NAMED_FILE, Some(ty)) {
                return refuse(&format!("search: {ty} is not indexed"));
            }
        }
    }
    Ok(Some((filter, text)))
}

/// The `#k` of a search that can find named files (its kinds name 30852, or
/// it names none): the named types it asks for. `None` for any other search,
/// whose `#k` only narrows its first records as in any list read.
fn named_types_asked(filter: &Value) -> Option<&Vec<Value>> {
    let named_files = match filter.get("kinds").and_then(Value::as_array) {
        None => true,
        Some(kinds) => {
            kinds.is_empty()
                || kinds
                    .iter()
                    .any(|k| k.as_u64() == Some(u64::from(KIND_NAMED_FILE)))
        }
    };
    named_files
        .then(|| filter.get("#k").and_then(Value::as_array))
        .flatten()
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
    caller: &ProvenCaller,
    (filter, text): (&Value, &str),
) -> QueryResult {
    // Until the backfill has rewritten every row, a row may still hold words
    // a later save or removal took out (a relay that predates the index wrote
    // in between): refuse rather than answer from it. Each type asked for
    // must be ready. With none named, the search is of the types that are:
    // a type joining the index never takes search away from the ones in it
    // (§6.13), so a search naming no kinds waits only while none is ready.
    let mut kinds: Vec<u32> = filter
        .get("kinds")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|k| k.as_u64().and_then(|k| u32::try_from(k).ok()))
        .collect();
    // A kind is ready when every type it is asked for by is: a named file's
    // are the `#k` the filter names. A search that names none is of the named
    // types that are ready, as a search naming no kinds is of the kinds that
    // are: Artifacts joining never take highlights away.
    // A `#k` asks for named files alone: no project, issue or page takes a
    // candidate's place, and only the types it names must be ready.
    let mut named: Option<Vec<String>> = named_types_asked(filter).map(|types| {
        types
            .iter()
            .filter_map(|t| t.as_str().map(str::to_owned))
            .collect()
    });
    if named.is_some() {
        kinds = vec![KIND_NAMED_FILE];
    } else if kinds.is_empty() || kinds.contains(&KIND_NAMED_FILE) {
        let ready_named: Vec<String> = file_search::INDEXED_TYPES
            .iter()
            .filter(|(k, name)| *k == KIND_NAMED_FILE && state.file_search_ready.is_ready(name))
            .map(|(_, name)| (*name).to_owned())
            .collect();
        if !ready_named.is_empty() {
            named = Some(ready_named);
        }
    }
    let ready = |kind: &u32| {
        file_search::INDEXED_TYPES
            .iter()
            .filter(|(k, name)| {
                *k == *kind
                    && (*kind != KIND_NAMED_FILE
                        || named.as_ref().is_none_or(|ks| ks.iter().any(|t| t == name)))
            })
            .all(|(_, name)| state.file_search_ready.is_ready(name))
    };
    let all_ready = if kinds.is_empty() {
        kinds = file_search::INDEXED_TYPES
            .iter()
            .map(|(k, _)| *k)
            .filter(ready)
            .collect();
        kinds.dedup();
        !kinds.is_empty()
    } else {
        kinds.iter().all(ready)
    };
    if !all_ready {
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
        .get_accessible_channel_ids_cached(community, &caller.pubkey.to_bytes())
        .await
        .map_err(|e| internal_error(&format!("search: channel access lookup: {e}")))?;
    let query = FileSearchQuery {
        kinds,
        homes,
        authors: strings_of(filter, "authors"),
        ids: strings_of(filter, "#d"),
        // Only the named types asked for, or ready: one still being indexed
        // is never answered from.
        types: named,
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
        // The types searched, also when the filter named none: an event of
        // another kind with a hit's `d` never takes its place in the read.
        f.insert("kinds".to_owned(), json!(query.kinds));
        f.insert("limit".to_owned(), json!(hits.len()));
    }
    let mut roots: HashMap<FileAddress, (Value, ListedRoot)> =
        read(state, tenant, caller, vec![root_filter])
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
        with_newest_changes(state, tenant, caller, picked, &HashSet::new()).await?;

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
    fn times_is_asked_for_by_every_filter_alone() {
        let ok = [
            json!({"fields": "times", "kinds": [30851], "#a": ["30850:p:d"]}),
            json!({"fields": "times", "kinds": [30842], "#d": ["x"]}),
        ];
        assert_eq!(validate(&ok).ok(), Some(Mode::Times));
        assert_eq!(
            validate(&[json!({"fields": "newest", "kinds": [30850]})]).ok(),
            Some(Mode::Newest)
        );
        for bad in [
            vec![ok[0].clone(), json!({"fields": "newest", "kinds": [30850]})],
            vec![json!({"fields": "newest", "kinds": [30850]}), ok[0].clone()],
            vec![json!({"fields": "times", "kinds": [30850], "#d": ["x"], "text": true})],
            vec![json!({"fields": "times", "kinds": [30850], "search": "a"})],
            vec![json!({"fields": "times", "kinds": [1851]})],
        ] {
            assert!(validate(&bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_change_is_answered_as_the_names_it_sets_the_text_only_to_its_home() {
        let several = ["status".to_owned(), "description".to_owned()];
        // A reader of the file's home: both names.
        assert_eq!(
            change_times("c1", 9, &several, true),
            Some(json!({"id": "c1", "created_at": 9, "fields": ["status", "description"]}))
        );
        // Anyone else: the change's time for its status, never that the text changed.
        assert_eq!(
            change_times("c1", 9, &several, false),
            Some(json!({"id": "c1", "created_at": 9, "fields": ["status"]}))
        );
        assert_eq!(change_times("c2", 3, &several[1..], false), None);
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
