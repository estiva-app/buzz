//! Estiva: a file's fields, each kept in order (SPEC §6.2, §6.13).
//!
//! Each field's current change is folded from the stored `kind:1851`s, reading
//! their light tags only, never a `value`: under a per-file lock to check a
//! change's `prev`, and for every file at once to answer a list. Deleted
//! changes drop out by `deleted_at`. The fold is also kept, in
//! `file_field_heads` ([`field_heads`](crate::field_heads)), and read from
//! there once the relay's backfill has found the two equal. Search keeps the
//! words of each file's current fields, in `file_search`.
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-file-is-its-fields-each-kept-in-order-by-the-relay.md

use std::collections::{HashMap, HashSet};

use buzz_core::fields::{self, Change, FileAddress, Root};
use buzz_core::kind::{KIND_LL_CHANGE, KIND_NAMED_FILE};
use buzz_core::{CommunityId, StoredEvent};
use buzz_datastore_tracing::datastore_span;
use chrono::{DateTime, Utc};
use nostr::Event;
use uuid::Uuid;

use crate::event::ThreadMetadataParams;
use crate::{CommunityTx, Db, Result};

/// Outcome of [`Db::insert_change_checked`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChangeWriteStatus {
    /// Stored.
    Inserted,
    /// The same event is already stored.
    Duplicate,
    /// Refused, nothing written. The message starts `conflict:` (an app reads
    /// the current change and sends again) or `invalid:` (malformed).
    Refused(String),
}

/// A change's tags without any `value`: what the fold and the check read.
pub(crate) const LIGHT_TAGS: &str = "jsonb_path_query_array(tags, \
     'strict $[*] ? (@.size() >= 2 && (@[0] == \"a\" || @[0] == \"h\" || @[0] == \"O\" \
     || @[0] == \"field\" || @[0] == \"ts\" || @[0] == \"prev\"))', '{}', true) \
     || COALESCE((SELECT jsonb_agg(CASE WHEN jsonb_array_length(t) >= 4 \
          THEN jsonb_build_array('set', t->1, '', t->3) ELSE jsonb_build_array('set', t->1, '') END) \
        FROM jsonb_array_elements(tags) t \
        WHERE jsonb_typeof(t) = 'array' AND t->>0 = 'set'), '[]'::jsonb)";

/// A first record's Folder tags.
const ROOT_TAGS: &str = "jsonb_path_query_array(tags, \
     'strict $[*] ? (@.size() >= 2 && (@[0] == \"h\" || @[0] == \"buzz-channel\"))', '{}', true)";

pub(crate) fn tags_of(value: serde_json::Value) -> Vec<Vec<String>> {
    let serde_json::Value::Array(tags) = value else {
        return Vec::new();
    };
    tags.into_iter()
        .filter_map(|tag| serde_json::from_value::<Vec<String>>(tag).ok())
        .collect()
}

/// A change's file, over `events e`: its first `a` with a value, as
/// [`fields::parse_change`] reads it.
const CHANGE_FILE: &str = "(jsonb_path_query_first(e.tags, \
     'strict $[*] ? (@[0] == \"a\" && @.size() >= 2 && @[1] != \"\")[1]', '{}', true) #>> '{}')";

/// How many characters of [`CHANGE_FILE`] the index `idx_events_change_file`
/// (migrations/1010) keeps: a btree entry has a size limit, and a change
/// naming a longer file must still be stored.
const CHANGE_FILE_KEY_CHARS: usize = 256;

/// AND, for a read of changes only, the [`changes_to_files`] index key of the
/// `#a` values bound here, so the read walks `idx_events_change_file` instead
/// of rechecking every change's tags against the jsonpath, which still follows
/// as the exact match. A change carries one `a` (refused otherwise), so its
/// first `a` is every `a` it has. The literal kind lets the planner prove the
/// index's predicate under a generic plan too; `deleted_at IS NULL` is every
/// read's.
// scope-lint: manual: only adds an AND; each caller binds community_id first
pub(crate) fn push_change_file_key(
    qb: &mut sqlx::QueryBuilder<sqlx::Postgres>,
    col_prefix: &str,
    files: &[String],
) {
    let n = CHANGE_FILE_KEY_CHARS;
    let key = CHANGE_FILE.replace("e.tags", &format!("{col_prefix}tags"));
    qb.push(format!(
        " AND {col_prefix}kind = {KIND_LL_CHANGE} AND left({key}, {n}) = ANY(ARRAY(SELECT left(f, {n}) FROM unnest("
    ))
    .push_bind(files.to_vec())
    .push("::text[]) f))");
}

/// The live changes (over `events e`) in community `$1` to one of the files
/// the `text[]` parameter `files` names, read through
/// `idx_events_change_file`. The index key is spelled exactly as the index
/// keeps it, which the planner uses only beside the literal kind and
/// `deleted_at` (also under a generic plan); any other spelling scans every
/// change. The full value is then compared, since two files may share the
/// key's first characters.
pub(crate) fn changes_to_files(files: &str) -> String {
    let n = CHANGE_FILE_KEY_CHARS;
    format!(
        "e.community_id = $1 AND e.kind = {KIND_LL_CHANGE} AND e.deleted_at IS NULL \
         AND left({CHANGE_FILE}, {n}) = ANY(ARRAY(SELECT left(f, {n}) FROM unnest({files}) f)) \
         AND {CHANGE_FILE} = ANY({files})"
    )
}

type LightRow = (Vec<u8>, DateTime<Utc>, serde_json::Value, String);

/// Parse stored changes; a malformed one is skipped, as a reader skips it.
/// Each one's `file` is the address its file's lines are kept under (the
/// first form's, for a converted file).
fn parse_rows(rows: Vec<LightRow>) -> Vec<Change> {
    rows.into_iter()
        .filter_map(|(id, created_at, tags, kept_under)| {
            let mut change =
                fields::parse_change(&hex::encode(id), created_at.timestamp(), &tags_of(tags))
                    .ok()
                    .flatten()?;
            if let Some(file) = fields::parse_file_address(&kept_under) {
                change.file = file;
            }
            Some(change)
        })
        .collect()
}

/// The type a named file's live first record says in its `k` (§6.1).
async fn named_type(
    conn: &mut sqlx::PgConnection,
    community: CommunityId,
    file: &FileAddress,
) -> Result<Option<String>> {
    let Ok(pubkey) = hex::decode(&file.pubkey) else {
        return Ok(None);
    };
    let row: Option<(serde_json::Value,)> = sqlx::query_as(
        "SELECT tags FROM events \
         WHERE community_id = $1 AND kind = $2 AND pubkey = $3 AND d_tag = $4 \
         AND deleted_at IS NULL ORDER BY created_at DESC, id ASC LIMIT 1",
    )
    .bind(community.as_uuid())
    .bind(file.kind as i32)
    .bind(pubkey)
    .bind(&file.d)
    .fetch_optional(conn)
    .await?;
    Ok(row.and_then(|(tags,)| {
        tags_of(tags)
            .into_iter()
            .find(|t| t.first().is_some_and(|n| n == "k"))
            .and_then(|t| t.get(1).cloned())
    }))
}

/// The live first record at `file`'s address (the newest version, NIP-01).
async fn load_root(
    conn: &mut sqlx::PgConnection,
    community: CommunityId,
    file: &FileAddress,
) -> Result<Option<Root>> {
    let Ok(pubkey) = hex::decode(&file.pubkey) else {
        return Ok(None);
    };
    let row: Option<(Vec<u8>, DateTime<Utc>, serde_json::Value)> =
        // scope-lint: manual: checked by hand: binds community_id = $1 (the fold through changes_to_files)
        sqlx::query_as(sqlx::AssertSqlSafe(format!(
            // scope-lint: manual: checked by hand: binds community_id = $1 (the fold through changes_to_files)
            "SELECT id, created_at, {ROOT_TAGS} FROM events \
         WHERE community_id = $1 AND kind = $2 AND pubkey = $3 AND d_tag = $4 \
         AND deleted_at IS NULL ORDER BY created_at DESC, id ASC LIMIT 1"
        )))
        .bind(community.as_uuid())
        .bind(file.kind as i32)
        .bind(pubkey)
        .bind(&file.d)
        .fetch_optional(conn)
        .await?;
    Ok(row.map(|(id, created_at, tags)| Root {
        id: hex::encode(id),
        created_at: created_at.timestamp(),
        folder: Root::folder_of(&tags_of(tags)),
    }))
}

/// The live changes naming one of `addresses` by `a` that can be a field's
/// current change, light tags only: per file, Folder and field, only the
/// newest by §6.3's order (trusted `ts`, else `created_at`, then the higher
/// id), so the rows returned stay as many as the fields, however long the
/// history. The fold picks among Folders. A `member:<P>`=`false` not signed by
/// `P` is left out, as a reader ignores it (§11.8). Every change stored since
/// ingest parses changes is well formed; one stored before that a reader would
/// skip could hide an older change of its field.
///
/// Each change's tags are unpacked once, for every value the order needs, and
/// only the winners' light tags are built. A change's tags carry its values,
/// a project's whole text among them: unpacked five times over and the winners
/// read back from `events`, a list of 89 projects (1,189 changes) took 4.7 s on
/// production's database, and 0.7 s this way, with the same rows (ALO-14).
///
/// With `kept`, the relay's backfill has found `file_field_heads` equal to
/// this fold, and the same changes are read from it instead: one row per
/// field, however many changes the files have had (ALO-25). The row keeps the
/// change's light tags too, so a change's values are never unpacked, except
/// where a relay that predates them wrote the row (SAPOCW-10).
pub(crate) async fn load_changes(
    conn: &mut sqlx::PgConnection,
    community: CommunityId,
    addresses: &[String],
    kept: bool,
) -> Result<Vec<Change>> {
    if addresses.is_empty() {
        return Ok(Vec::new());
    }
    // A converted file's lines are kept under its first form, and its changes
    // name any of its forms (§6.15).
    let (kept_under, named) =
        crate::store::forms::every_form(&mut *conn, community, addresses).await?;
    if kept {
        // scope-lint: manual: checked by hand: binds community_id = $1 (the fold through changes_to_files)
        let rows: Vec<LightRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            // scope-lint: manual: checked by hand: binds community_id = $1 (the fold through changes_to_files)
            "SELECT DISTINCT ON (e.id) e.id, e.created_at, \
               CASE WHEN h.light_tags_of = h.change_id AND h.light_tags IS NOT NULL \
                 THEN h.light_tags ELSE {LIGHT_TAGS} END, h.file \
             FROM file_field_heads h \
             JOIN events e ON e.community_id = h.community_id AND e.id = h.change_id \
               AND e.created_at = h.change_created_at \
             WHERE h.community_id = $1 AND h.file = ANY($2) AND e.deleted_at IS NULL"
        )))
        .bind(community.as_uuid())
        .bind(&kept_under)
        .fetch_all(conn)
        .await?;
        return Ok(parse_rows(rows));
    }
    // Each listed file's changes come by index, so the read grows with those
    // changes alone; a jsonpath OR over every address cost changes × files
    // (20.7 s for 2,000 files on production, 8 Dec 2026).
    let sql = format!(
        // scope-lint: manual: checked by hand: binds community_id = $1 (the fold through changes_to_files)
        "WITH {changes}, {CANDIDATES_CTE}, ranked AS ( \
           SELECT DISTINCT ON (c.a, c.folder, c.field) c.id, c.created_at, c.tags, c.a \
           FROM candidates c \
           ORDER BY c.a, c.folder, c.field, {HEAD_ORDER} \
         ) \
         SELECT DISTINCT ON (id) id, created_at, {LIGHT_TAGS}, a FROM ranked",
        changes = changes_cte(&changes_to_files("$2")),
    );
    if named.len() < MEMOIZE_OFF_FROM {
        return Ok(parse_rows(fold_rows(conn, &sql, community, &named).await?));
    }
    // A list: Memoize would cache each change's unpacked tags under its tags,
    // which no two changes share; off, it is a quarter faster on production.
    // Only lists pay the transaction, never a write's one-file fold.
    let mut tx = sqlx::Connection::begin(conn).await?;
    sqlx::query("SET LOCAL enable_memoize = off")
        .execute(&mut *tx)
        .await?;
    let rows = fold_rows(&mut tx, &sql, community, &named).await?;
    tx.commit().await?;
    Ok(parse_rows(rows))
}

/// From how many listed files [`load_changes`] folds with Memoize off.
const MEMOIZE_OFF_FROM: usize = 50;

async fn fold_rows(
    conn: &mut sqlx::PgConnection,
    sql: &str,
    community: CommunityId,
    files: &[String],
) -> Result<Vec<LightRow>> {
    // scope-lint: manual: checked by hand: binds community_id = $1 (the fold through changes_to_files)
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(community.as_uuid())
        .bind(files)
        .fetch_all(conn)
        .await?)
}

/// `changes`: the stored changes `filter` keeps (over `events e`), each one's
/// tags unpacked once for every value the order needs: its first `a`, `h` and
/// `ts`, its first `value`, the fields it sets, and its second. A change to a
/// converted file has as `a` its file's first form, whichever form it names,
/// since a field is one line per file across its forms (§6.15).
pub(crate) fn changes_cte(filter: &str) -> String {
    format!(
        "changes AS ( \
           SELECT e.id, e.created_at, e.pubkey, e.tags, COALESCE(ff.first_form, x.a) AS a, \
             x.h, x.ts, x.value, x.fields, \
             floor(extract(epoch FROM e.created_at))::bigint AS secs \
           FROM events e \
           CROSS JOIN LATERAL ( \
             SELECT \
               (array_agg(t->>1 ORDER BY n) \
                 FILTER (WHERE t->>0 = 'a' AND COALESCE(t->>1, '') <> ''))[1] AS a, \
               (array_agg(t->>1 ORDER BY n) \
                 FILTER (WHERE t->>0 = 'h' AND COALESCE(t->>1, '') <> ''))[1] AS h, \
               (array_agg(t->>1 ORDER BY n) \
                 FILTER (WHERE t->>0 = 'ts' AND COALESCE(t->>1, '') <> ''))[1] AS ts, \
               (array_agg(t->>1 ORDER BY n) FILTER (WHERE t->>0 = 'value'))[1] AS value, \
               array_agg(t->>1) FILTER (WHERE jsonb_typeof(t) = 'array' \
                 AND t->>0 IN ('field', 'set') AND COALESCE(t->>1, '') <> '') AS fields \
             FROM jsonb_array_elements(e.tags) WITH ORDINALITY x(t, n) \
           ) x \
           {kept_under} \
           WHERE {filter} \
         )",
        kept_under = crate::store::forms::kept_under_join("e", "x.a"),
    )
}

/// `candidates`: each (change, field it sets) that can be the field's current
/// change, with its Folder (`''` for none) and its §6.3 order in ms (a `ts`
/// in the change's own second, else `created_at`). A `member:<P>`=`false` not
/// signed by `P` is left out, as a reader ignores it (§11.8).
pub(crate) const CANDIDATES_CTE: &str = "candidates AS ( \
       SELECT c.id, c.created_at, c.tags, c.a, COALESCE(c.h, '') AS folder, f.field, \
         COALESCE(CASE WHEN c.ts ~ '^[+-]?0*[0-9]{1,18}$' THEN \
           CASE WHEN floor(c.ts::numeric / 1000) = c.secs THEN c.ts::bigint END END, \
           c.secs * 1000) AS order_ms \
       FROM changes c \
       CROSS JOIN LATERAL unnest(c.fields) AS f(field) \
       WHERE NOT (f.field LIKE 'member:%' AND c.value = 'false' \
                  AND f.field <> 'member:' || encode(c.pubkey, 'hex')) \
     )";

/// Newest first by §6.3: the order, then the higher id.
pub(crate) const HEAD_ORDER: &str = "c.order_ms DESC, c.id DESC";

/// The per-file lock every checked change takes, so two changes to one file
/// are checked one after the other.
pub(crate) async fn lock_file(tx: &mut CommunityTx, file: &FileAddress) -> Result<()> {
    let key = crate::store::replaceable::event_replacement_lock_key(
        tx.community(),
        KIND_LL_CHANGE as i32,
        &[],
        Some(file.d.as_bytes()),
    );
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(key)
        .execute(tx.conn())
        .await?;
    Ok(())
}

/// Why `change` is refused against what is stored, or `None`.
///
/// A change filed in another Folder than its file's is answered as if the file
/// were not stored, so it learns nothing about a file in a Folder its author
/// may not read: not that it exists, nor its current changes. A reader never
/// folds such a change (§6.2), and it learns none of the file's current
/// changes: it is refused with an absent first record's words, as a change
/// to a file that is not stored is (§6.13).
fn refusal(change: &Change, root: Option<&Root>, stored: &[Change]) -> Option<String> {
    let Some(stored_root) = root else {
        return fields::fence_refusal(change, None);
    };
    let Some(root) = Some(stored_root).filter(|root| fields::folds_into(change, root)) else {
        return Some(fields::fence_refusal(change, None).unwrap_or_else(|| {
            "invalid: the file's first record is not on this relay".to_owned()
        }));
    };
    if let Some(refusal) = fields::fence_refusal(change, Some(root)) {
        return Some(refusal);
    }
    let same_file = stored.iter().filter(|c| c.file == change.file);
    let heads = fields::fold_heads(root, same_file);
    let refused = fields::check_prevs(change, root, &heads).err()?;
    // A file with no home folds changes from every Folder, so its current
    // change is named to nobody (§6.2); otherwise the change folds only from
    // the home, and ingest names it to a signer who can read that.
    Some(match root.folder {
        None => fields::conflict_without_current(&refused).unwrap_or(refused),
        Some(_) => refused,
    })
}

/// Whether a live first record is stored at `file`'s address.
async fn form_stored(
    conn: &mut sqlx::PgConnection,
    community: CommunityId,
    file: &FileAddress,
) -> Result<bool> {
    Ok(load_root(conn, community, file).await?.is_some())
}

/// Why a change setting `form` is refused, beyond its `prev` (§6.15): its
/// value is not the address of a first record of the same file on this relay,
/// or the file is deleted.
async fn form_change_refusal(
    tx: &mut CommunityTx,
    event: &Event,
    change: &Change,
    heads: &HashMap<String, fields::Head>,
) -> Result<Option<String>> {
    if !change
        .fields
        .iter()
        .any(|f| f.name == buzz_core::forms::FORM_FIELD)
    {
        return Ok(None);
    }
    let tags: Vec<Vec<String>> = event.tags.iter().map(|t| t.as_slice().to_vec()).collect();
    // Its address as the relay writes one (a lowercase key), so lists and the
    // stale-tab check, which compare addresses as text, find the form.
    let target = fields::value_of(&tags, buzz_core::forms::FORM_FIELD)
        .and_then(fields::parse_file_address)
        .filter(|target| {
            target.d == change.file.d
                && target.pubkey.len() == 64
                && target
                    .pubkey
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        });
    let community = tx.community();
    let stored = match &target {
        Some(target) => form_stored(tx.conn(), community, target).await?,
        None => false,
    };
    if !stored {
        return Ok(Some(
            "invalid: a file's form is the address of one of its first records on this relay"
                .to_owned(),
        ));
    }
    if let Some(id) = heads
        .get(fields::DELETED_FIELD)
        .and_then(|head| hex::decode(&head.id).ok())
    {
        let deleted: Option<serde_json::Value> =
            sqlx::query_scalar("SELECT tags FROM events WHERE community_id = $1 AND id = $2")
                .bind(community.as_uuid())
                .bind(id)
                .fetch_optional(tx.conn())
                .await?;
        if deleted.is_some_and(|tags| {
            fields::value_of(&tags_of(tags), fields::DELETED_FIELD) == Some("true")
        }) {
            return Ok(Some(
                "invalid: the file is deleted; it converts no more".to_owned(),
            ));
        }
    }
    Ok(None)
}

/// Why a change of a highlight's sources is refused, beyond its `prev`: the
/// list only grows, so its value must be the current one with passages added
/// at the end. The current value is read here, with the file locked, so two
/// people adding a passage at once cannot drop each other's. It is decided
/// by the file's first form as well as the form the change names: a
/// highlight converted to another type keeps its sources under its first
/// form, and a change naming the new form must not rewrite them unchecked.
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/an-item-shows-its-source-as-marked-and-the-relay-refuses-one-its-readers-cannot-read.md
async fn sources_change_refusal(
    tx: &mut CommunityTx,
    event: &Event,
    change: &Change,
    kept_under: &FileAddress,
    root: &fields::Root,
    heads: &HashMap<String, fields::Head>,
) -> Result<Option<String>> {
    if (change.file.kind != KIND_NAMED_FILE && kept_under.kind != KIND_NAMED_FILE)
        || !change
            .fields
            .iter()
            .any(|f| f.name == fields::SOURCES_FIELD)
    {
        return Ok(None);
    }
    let tags: Vec<Vec<String>> = event.tags.iter().map(|t| t.as_slice().to_vec()).collect();
    let next = fields::value_of(&tags, fields::SOURCES_FIELD);
    let head = fields::head_of(heads, root, fields::SOURCES_FIELD);
    let stored: Option<serde_json::Value> = match hex::decode(&head.id) {
        Ok(id) => {
            sqlx::query_scalar("SELECT tags FROM events WHERE community_id = $1 AND id = $2")
                .bind(tx.community().as_uuid())
                .bind(id)
                .fetch_optional(tx.conn())
                .await?
        }
        Err(_) => None,
    };
    let stored = stored.map(tags_of).unwrap_or_default();
    Ok(fields::sources_change_refusal(
        fields::value_of(&stored, fields::SOURCES_FIELD),
        next,
    ))
}

/// Whether a stored change makes the file's search words change: a convert,
/// or a field its current type is found by.
fn converts_to_or_words(change: &Change, current: &FileAddress) -> bool {
    change.fields.iter().any(|f| {
        f.name == buzz_core::forms::FORM_FIELD
            || buzz_core::file_search::changes_words(current.kind, &f.name)
    })
}

/// Store a change to a file after checking it under the file's lock: every
/// `prev` it carries must be its field's current change, and the order's rules
/// apply to every file (§6.13). Refusals write nothing; a change setting
/// several fields is taken whole or refused whole. A stored change is kept
/// as its fields' current change in the same transaction; with `kept`, the
/// check reads those instead of folding the file's changes.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn insert_change_checked(
    pool: &sqlx::PgPool,
    community: CommunityId,
    event: &Event,
    change: &Change,
    channel_id: Option<Uuid>,
    thread_meta: Option<ThreadMetadataParams<'_>>,
    kept: bool,
    push_enqueue: Option<crate::runtime::push_enqueue::PushEnqueue>,
) -> Result<(StoredEvent, ChangeWriteStatus)> {
    let received_at = Utc::now();
    let mut tx = crate::begin_community_event_write_transaction(
        pool,
        crate::WriteScope::Community(community),
        crate::observability::WriterOperation::EventWrite,
    )
    .await?;
    tx.set_push_enqueue(push_enqueue);
    lock_file(&mut tx, &change.file).await?;
    let unchanged = |status| {
        (
            StoredEvent::with_received_at(event.clone(), received_at, channel_id, false),
            status,
        )
    };

    let stored: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM events WHERE community_id = $1 AND id = $2)",
    )
    .bind(community.as_uuid())
    .bind(event.id.as_bytes().as_slice())
    .fetch_one(tx.conn())
    .await?;
    if stored {
        tx.rollback().await?;
        return Ok(unchanged(ChangeWriteStatus::Duplicate));
    }

    // A converted file's lines are kept by its id across its forms, under its
    // first form, whose first record starts each of them (§6.15).
    let forms = crate::store::forms::forms_of(tx.conn(), community, &change.file.d).await?;
    let kept_under = forms.as_ref().map_or(&change.file, |f| &f.first);
    let root = match &forms {
        // A change under a form that is not on this relay is refused as one
        // naming an absent file.
        Some(_) if !form_stored(tx.conn(), community, &change.file).await? => None,
        _ => load_root(tx.conn(), community, kept_under).await?,
    };
    // Only a change that folds is checked against the file's changes, so one
    // from another Folder costs the same as one naming an absent file.
    let changes = match &root {
        Some(root) if fields::folds_into(change, root) => {
            load_changes(tx.conn(), community, &[kept_under.to_tag_value()], kept).await?
        }
        _ => Vec::new(),
    };
    let under_kept = Change {
        file: kept_under.clone(),
        ..change.clone()
    };
    if let Some(reason) = refusal(&under_kept, root.as_ref(), &changes) {
        tx.rollback().await?;
        return Ok(unchanged(ChangeWriteStatus::Refused(reason)));
    }
    let folds = root
        .as_ref()
        .is_some_and(|root| fields::folds_into(change, root));
    if let (true, Some(root)) = (folds, root.as_ref()) {
        let heads = fields::fold_heads(root, changes.iter().filter(|c| c.file == *kept_under));
        let form_head = fields::head_of(&heads, root, buzz_core::forms::FORM_FIELD).id;
        let current = forms.as_ref().map_or(&change.file, |f| &f.current);
        let refused = match buzz_core::forms::stale_form_conflict(change, current, &form_head) {
            Some(conflict) => Some(conflict),
            None => match form_change_refusal(&mut tx, event, change, &heads).await? {
                Some(reason) => Some(reason),
                None => {
                    sources_change_refusal(&mut tx, event, change, kept_under, root, &heads).await?
                }
            },
        };
        if let Some(reason) = refused {
            tx.rollback().await?;
            return Ok(unchanged(ChangeWriteStatus::Refused(reason)));
        }
    }
    // A named file's type is its first record's `k` (§6.1): a change that
    // says another is refused (§6.2). Only for a change that folds, so one
    // from another Folder learns nothing about the file.
    if change.file.kind == KIND_NAMED_FILE
        && root
            .as_ref()
            .is_some_and(|root| fields::folds_into(change, root))
    {
        let event_tags: Vec<Vec<String>> =
            event.tags.iter().map(|t| t.as_slice().to_vec()).collect();
        if let Some(said) = fields::said_type(&event_tags) {
            let is = named_type(tx.conn(), community, &change.file).await?;
            if let Some(is) = is.filter(|is| is != said) {
                tx.rollback().await?;
                return Ok(unchanged(ChangeWriteStatus::Refused(
                    fields::type_mismatch(said, &is),
                )));
            }
        }
    }

    let (stored, inserted) =
        crate::event::insert_event_with_thread_metadata_tx(&mut tx, event, channel_id, thread_meta)
            .await?;
    if !inserted {
        tx.rollback().await?;
        return Ok((stored, ChangeWriteStatus::Duplicate));
    }
    crate::insert_mentions_in_transaction(&mut tx, event, channel_id).await?;
    crate::store::field_heads::add_change(&mut tx, event.id.as_bytes().as_slice()).await?;
    let event_tags: Vec<Vec<String>> = event.tags.iter().map(|t| t.as_slice().to_vec()).collect();
    let converts_to = fields::value_of(&event_tags, buzz_core::forms::FORM_FIELD)
        .and_then(fields::parse_file_address);
    if let Some(target) = &converts_to {
        crate::store::forms::set_current(&mut tx, &change.file.d, &target.to_tag_value()).await?;
    }
    // Search reads the new words in this write, so they are findable once
    // its `OK` is sent (§6.13); a convert indexes the file as its new type.
    let current = converts_to
        .or_else(|| forms.map(|f| f.current))
        .unwrap_or_else(|| change.file.clone());
    if converts_to_or_words(change, &current) {
        crate::store::file_search::reindex_file(&mut tx, &current).await?;
    }
    tx.commit().await?;
    Ok((stored, ChangeWriteStatus::Inserted))
}

/// Store a suggestion about a file (SPEC §6.16) after checking it under the
/// file's lock as a change is checked, apart from `prev`: the file's first
/// record is on this relay and in the suggestion's team, the form it names is
/// current, it says the file's type, and the file is not deleted. A
/// suggestion filed in another team is answered as one about an absent file,
/// so it learns nothing. Nothing of the file changes: no field's current
/// change, no search words.
pub(crate) async fn insert_suggestion_checked(
    pool: &sqlx::PgPool,
    community: CommunityId,
    event: &Event,
    suggestion: &Change,
    channel_id: Option<Uuid>,
    kept: bool,
) -> Result<(StoredEvent, ChangeWriteStatus)> {
    let received_at = Utc::now();
    let mut tx = crate::begin_community_event_write_transaction(
        pool,
        crate::WriteScope::Community(community),
        crate::observability::WriterOperation::EventWrite,
    )
    .await?;
    lock_file(&mut tx, &suggestion.file).await?;
    let refused = |reason: String| {
        (
            StoredEvent::with_received_at(event.clone(), received_at, channel_id, false),
            ChangeWriteStatus::Refused(reason),
        )
    };
    const ABSENT: &str = "invalid: the file's first record is not on this relay";

    let forms = crate::store::forms::forms_of(tx.conn(), community, &suggestion.file.d).await?;
    let kept_under = forms.as_ref().map_or(&suggestion.file, |f| &f.first);
    let root = match &forms {
        Some(_) if !form_stored(tx.conn(), community, &suggestion.file).await? => None,
        _ => load_root(tx.conn(), community, kept_under).await?,
    };
    // A file with no home has no team a suggestion could be filed in.
    let Some(root) =
        root.filter(|root| root.folder.is_some() && fields::folds_into(suggestion, root))
    else {
        tx.rollback().await?;
        return Ok(refused(ABSENT.to_owned()));
    };
    let changes = load_changes(tx.conn(), community, &[kept_under.to_tag_value()], kept).await?;
    let heads = fields::fold_heads(&root, changes.iter().filter(|c| c.file == *kept_under));
    let current = forms.as_ref().map_or(&suggestion.file, |f| &f.current);
    if suggestion.file != *current {
        let form_head = fields::head_of(&heads, &root, buzz_core::forms::FORM_FIELD).id;
        tx.rollback().await?;
        return Ok(refused(format!(
            "conflict: {} follows {form_head}",
            buzz_core::forms::FORM_FIELD
        )));
    }
    if let Some(id) = heads
        .get(fields::DELETED_FIELD)
        .and_then(|head| hex::decode(&head.id).ok())
    {
        let deleted: Option<serde_json::Value> =
            sqlx::query_scalar("SELECT tags FROM events WHERE community_id = $1 AND id = $2")
                .bind(community.as_uuid())
                .bind(id)
                .fetch_optional(tx.conn())
                .await?;
        if deleted.is_some_and(|tags| {
            fields::value_of(&tags_of(tags), fields::DELETED_FIELD) == Some("true")
        }) {
            tx.rollback().await?;
            return Ok(refused(
                "invalid: the file is deleted; nothing is suggested about it".to_owned(),
            ));
        }
    }
    let event_tags: Vec<Vec<String>> = event.tags.iter().map(|t| t.as_slice().to_vec()).collect();
    if suggestion.file.kind == KIND_NAMED_FILE {
        if let Some(said) = fields::said_type(&event_tags) {
            let is = named_type(tx.conn(), community, &suggestion.file).await?;
            if let Some(is) = is.filter(|is| is != said) {
                tx.rollback().await?;
                return Ok(refused(fields::type_mismatch(said, &is)));
            }
        }
    }

    let (stored, inserted) =
        crate::event::insert_event_with_thread_metadata_tx(&mut tx, event, channel_id, None)
            .await?;
    if !inserted {
        tx.rollback().await?;
        return Ok((stored, ChangeWriteStatus::Duplicate));
    }
    crate::insert_mentions_in_transaction(&mut tx, event, channel_id).await?;
    tx.commit().await?;
    Ok((stored, ChangeWriteStatus::Inserted))
}

/// A first record a list picked, as [`Db::newest_changes`] needs it.
#[derive(Clone, Debug)]
pub struct ListedRoot {
    /// Its address.
    pub file: FileAddress,
    /// Its fold inputs.
    pub root: Root,
}

/// What a list returns with one first record.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NewestChanges {
    /// The changes to return, by id: each field's current change once.
    pub ids: Vec<String>,
    /// The `deleted` field's current change, when it has one; the list reads
    /// its value to leave a deleted file out.
    pub deleted: Option<String>,
    /// The text's current change, when it has one; opening a file returns it
    /// to a reader of the file's home (`"text": true`).
    pub text: Option<String>,
    /// For each change above, by id, the names of the fields it sets, in its
    /// tags' order: the times read answers them (§6.13).
    pub names: HashMap<String, Vec<String>>,
}

/// One stored change, as much as a list's NIP-77 set needs of it
/// ([`Db::change_rows`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChangeRow {
    /// Its event id, raw bytes.
    pub id: Vec<u8>,
    /// Its `created_at`, in seconds.
    pub created_at: u64,
    /// The team it is stored in, as a by-id read scopes it.
    pub channel_id: Option<Uuid>,
    /// Its tags, only when one of them names the `deleted` field.
    pub deleted_tags: Option<Vec<Vec<String>>>,
}

/// One stored change as the event its author signed, in JSON, and the team it
/// is stored in, as a by-id read scopes it ([`Db::change_events`]).
#[derive(Clone, Debug, PartialEq)]
pub struct ChangeEvent {
    /// The team it is stored in.
    pub channel_id: Option<Uuid>,
    /// The signed event, as `/query` answers it.
    pub event: serde_json::Value,
}

impl Db {
    /// Store a change to a file after checking it under the file's lock: every
    /// `prev` it carries must be its field's current change, and the order's
    /// rules apply to every file (§6.13). Refusals write nothing; a change
    /// setting several fields is taken whole or refused whole.
    #[allow(clippy::too_many_arguments)]
    #[datastore_span(name = "insert_change_checked", system = "postgresql")]
    pub async fn insert_change_checked(
        &self,
        community: CommunityId,
        event: &Event,
        change: &Change,
        channel_id: Option<Uuid>,
        thread_meta: Option<ThreadMetadataParams<'_>>,
        kept: bool,
    ) -> Result<(StoredEvent, ChangeWriteStatus)> {
        insert_change_checked(
            &self.pool,
            community,
            event,
            change,
            channel_id,
            thread_meta,
            kept,
            self.push_enqueue.clone(),
        )
        .await
    }

    /// Store a suggestion about a file after checking it against that file
    /// under its lock (SPEC §6.16). Refusals write nothing.
    pub async fn insert_suggestion_checked(
        &self,
        community: CommunityId,
        event: &Event,
        suggestion: &Change,
        channel_id: Option<Uuid>,
        kept: bool,
    ) -> Result<(StoredEvent, ChangeWriteStatus)> {
        insert_suggestion_checked(&self.pool, community, event, suggestion, channel_id, kept).await
    }

    /// The stored, undeleted changes among `ids`: each one's id, time and
    /// team, and its tags only when it sets `deleted` (§6.13). A list's
    /// NIP-77 set needs no more of a change, and rebuilding each one as an
    /// event cost Miky's issue list (about 3,200 current changes) some 0.5 s
    /// of a 0.85 s comparison on production (5 Dec 2026). The caller admits
    /// each row by its team as the same by-id read would.
    #[datastore_span(name = "change_rows", system = "postgresql")]
    pub async fn change_rows(
        &self,
        community: CommunityId,
        ids: &[Vec<u8>],
    ) -> Result<Vec<ChangeRow>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut conn = crate::observability::acquire_writer(
            &self.pool,
            crate::observability::WriterOperation::SubscriptionHistory,
        )
        .await?;
        type Row = (
            Vec<u8>,
            DateTime<Utc>,
            Option<Uuid>,
            Option<serde_json::Value>,
        );
        let rows: Vec<Row> = sqlx::query_as(
            "SELECT e.id, e.created_at, e.channel_id, \
               CASE WHEN EXISTS (SELECT 1 FROM jsonb_array_elements(e.tags) t \
                 WHERE jsonb_typeof(t) = 'array' AND t->>0 IN ('field', 'set') AND t->>1 = $4) \
               THEN e.tags END \
             FROM events e \
             WHERE e.community_id = $1 AND e.kind = $2 AND e.id = ANY($3) AND e.deleted_at IS NULL",
        )
        .bind(community.as_uuid())
        .bind(KIND_LL_CHANGE as i32)
        .bind(ids)
        .bind(fields::DELETED_FIELD)
        .fetch_all(&mut *conn)
        .await?;
        Ok(rows
            .into_iter()
            .map(|(id, created_at, channel_id, tags)| ChangeRow {
                id,
                created_at: created_at.timestamp().max(0) as u64,
                channel_id: crate::channel_from_db(channel_id),
                deleted_tags: tags.map(tags_of),
            })
            .collect())
    }

    /// The stored, undeleted changes among `ids`: each one's id, time and
    /// team, no tag read. The times read needs no more: the fold already named
    /// the fields each sets ([`NewestChanges::names`]). The caller admits each
    /// row by its team as the same by-id read would.
    #[datastore_span(name = "change_teams", system = "postgresql")]
    pub async fn change_teams(
        &self,
        community: CommunityId,
        ids: &[Vec<u8>],
    ) -> Result<Vec<ChangeRow>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut conn = crate::observability::acquire_writer(
            &self.pool,
            crate::observability::WriterOperation::SubscriptionHistory,
        )
        .await?;
        let rows: Vec<(Vec<u8>, DateTime<Utc>, Option<Uuid>)> = sqlx::query_as(
            "SELECT e.id, e.created_at, e.channel_id FROM events e \
             WHERE e.community_id = $1 AND e.kind = $2 AND e.id = ANY($3) \
               AND e.deleted_at IS NULL AND e.pubkey <> ''::bytea",
        )
        .bind(community.as_uuid())
        .bind(KIND_LL_CHANGE as i32)
        .bind(ids)
        .fetch_all(&mut *conn)
        .await?;
        Ok(rows
            .into_iter()
            .map(|(id, created_at, channel_id)| ChangeRow {
                id,
                created_at: created_at.timestamp().max(0) as u64,
                channel_id: crate::channel_from_db(channel_id),
                deleted_tags: None,
            })
            .collect())
    }

    /// The stored, undeleted changes among `ids` as their signed events, the
    /// JSON put together from the row: parsing each into a typed event and
    /// back took about 60 of the 80 ms a 500-change read cost the relay on
    /// production (22 Dec 2026, SAPOCW-9). The caller admits each one by its
    /// team as the same by-id read would. An erased author's row is kept
    /// without a key or signature: it is never an event.
    #[datastore_span(name = "change_events", system = "postgresql")]
    pub async fn change_events(
        &self,
        community: CommunityId,
        ids: &[Vec<u8>],
    ) -> Result<Vec<ChangeEvent>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut conn = crate::observability::acquire_writer(
            &self.pool,
            crate::observability::WriterOperation::SubscriptionHistory,
        )
        .await?;
        type Row = (
            Vec<u8>,
            Vec<u8>,
            DateTime<Utc>,
            serde_json::Value,
            String,
            Vec<u8>,
            Option<Uuid>,
        );
        let rows: Vec<Row> = sqlx::query_as(
            "SELECT e.id, e.pubkey, e.created_at, e.tags, e.content, e.sig, e.channel_id \
             FROM events e \
             WHERE e.community_id = $1 AND e.kind = $2 AND e.id = ANY($3) \
               AND e.deleted_at IS NULL AND e.pubkey <> ''::bytea",
        )
        .bind(community.as_uuid())
        .bind(KIND_LL_CHANGE as i32)
        .bind(ids)
        .fetch_all(&mut *conn)
        .await?;
        Ok(rows
            .into_iter()
            .map(
                |(id, pubkey, created_at, tags, content, sig, channel_id)| ChangeEvent {
                    channel_id: crate::channel_from_db(channel_id),
                    event: serde_json::json!({
                        "id": hex::encode(id),
                        "pubkey": hex::encode(pubkey),
                        "created_at": created_at.timestamp(),
                        "kind": KIND_LL_CHANGE,
                        "tags": tags,
                        "content": content,
                        "sig": hex::encode(sig),
                    }),
                },
            )
            .collect())
    }

    /// For each root, the ids of the changes a list returns with it (§6.13):
    /// each field's current change once, never one that sets only the text
    /// and never a `member:<P>` change. One light read for every root; with
    /// `kept`, from each field's kept current change (ALO-25).
    #[datastore_span(name = "newest_changes", system = "postgresql")]
    pub async fn newest_changes(
        &self,
        community: CommunityId,
        roots: &[ListedRoot],
        kept: bool,
    ) -> Result<HashMap<FileAddress, NewestChanges>> {
        let mut conn = crate::observability::acquire_writer(
            &self.pool,
            crate::observability::WriterOperation::SubscriptionHistory,
        )
        .await?;
        let addresses: Vec<String> = roots.iter().map(|r| r.file.to_tag_value()).collect();
        let changes = load_changes(&mut conn, community, &addresses, kept).await?;
        // A converted file's changes are kept under its first form, whichever
        // form is listed (§6.15).
        let ids: Vec<String> = roots.iter().map(|r| r.file.d.clone()).collect();
        let forms = crate::store::forms::load_forms(&mut conn, community, &ids).await?;
        let mut by_file: HashMap<&FileAddress, Vec<&Change>> = HashMap::new();
        for change in &changes {
            by_file.entry(&change.file).or_default().push(change);
        }
        Ok(roots
            .iter()
            .map(|listed| {
                let kept_under = forms.get(&listed.file.d).map_or(&listed.file, |f| &f.first);
                let changes = by_file.get(kept_under).map(Vec::as_slice).unwrap_or(&[]);
                let heads = fields::fold_heads(&listed.root, changes.iter().copied());
                let ids = fields::listed_change_ids(&heads, changes.iter().copied());
                let deleted = heads.get(fields::DELETED_FIELD).map(|head| head.id.clone());
                let text = heads.get(fields::TEXT_FIELD).map(|head| head.id.clone());
                let returned: HashSet<&String> = ids.iter().chain(&text).collect();
                let names = changes
                    .iter()
                    .filter(|c| returned.contains(&c.id))
                    .map(|c| {
                        let names = c.fields.iter().map(|f| f.name.clone()).collect();
                        (c.id.clone(), names)
                    })
                    .collect();
                let newest = NewestChanges {
                    ids,
                    deleted,
                    text,
                    names,
                };
                (listed.file.clone(), newest)
            })
            .collect())
    }

    /// Whether a first record was ever written at `file`'s address with
    /// another id than `id`, deleted versions included, and the Folder of the
    /// newest one. The relay refuses a republished first record (§6.1).
    pub async fn first_record_elsewhere(
        &self,
        community: CommunityId,
        file: &FileAddress,
        id: &[u8],
    ) -> Result<Option<Option<String>>> {
        let Ok(pubkey) = hex::decode(&file.pubkey) else {
            return Ok(None);
        };
        let mut conn = crate::observability::acquire_writer(
            &self.pool,
            crate::observability::WriterOperation::EventWrite,
        )
        .await?;
        // scope-lint: manual: checked by hand: binds community_id = $1 (the fold through changes_to_files)
        let row: Option<(serde_json::Value,)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            // scope-lint: manual: checked by hand: binds community_id = $1 (the fold through changes_to_files)
            "SELECT {ROOT_TAGS} FROM events \
             WHERE community_id = $1 AND kind = $2 AND pubkey = $3 AND d_tag = $4 AND id <> $5 \
             ORDER BY created_at DESC, id ASC LIMIT 1"
        )))
        .bind(community.as_uuid())
        .bind(file.kind as i32)
        .bind(pubkey)
        .bind(&file.d)
        .bind(id)
        .fetch_optional(&mut *conn)
        .await?;
        Ok(row.map(|(tags,)| Root::folder_of(&tags_of(tags))))
    }

    /// Whether a team's list names a file stored in `group`, or a file stored
    /// globally names `group` as its team by `buzz-channel` (SPEC §3.1); a
    /// git repository's `buzz-channel`, which says who reads it, does not.
    /// A list is each team's latest `kind:30890`, wherever it is stored; it
    /// names a file by its address (`a`) or, for a file kind, by its id (`o`,
    /// the file's `d`), each compared exactly, as the list holds them (ingest
    /// takes only a canonical address). A `buzz-channel` is read in any
    /// spelling ingest parses as the group's id. A file still held counts, one
    /// deleted by its own field included; a row removed for good does not.
    /// One read, run only when a group that is not a team is made private.
    pub async fn group_is_listed_or_placed(
        &self,
        community: CommunityId,
        group: Uuid,
    ) -> Result<bool> {
        let kinds: Vec<i32> = fields::FILE_KINDS.iter().map(|k| *k as i32).collect();
        let mut conn = crate::observability::acquire_writer(
            &self.pool,
            crate::observability::WriterOperation::EventWrite,
        )
        .await?;
        let (found,): (bool,) = sqlx::query_as(
            "WITH lists AS ( \
               SELECT DISTINCT ON (d_tag) tags FROM events \
               WHERE community_id = $1 AND kind = $4 AND deleted_at IS NULL \
               ORDER BY d_tag, created_at DESC \
             ), entries AS ( \
               SELECT t->>0 AS tag, t->>1 AS value \
               FROM lists, jsonb_array_elements(lists.tags) AS t \
               WHERE t->>0 IN ('a', 'o') \
             ) \
             SELECT EXISTS ( \
               SELECT 1 FROM events e JOIN entries en ON \
                 (en.tag = 'a' AND en.value = e.kind::text || ':' || encode(e.pubkey, 'hex') || ':' || e.d_tag) \
                 OR (en.tag = 'o' AND e.kind = ANY($3) AND en.value = e.d_tag) \
               WHERE e.community_id = $1 AND e.channel_id = $2 \
                 AND e.d_tag IS NOT NULL AND e.deleted_at IS NULL \
             ) OR EXISTS ( \
               SELECT 1 FROM events e \
               WHERE e.community_id = $1 AND e.deleted_at IS NULL \
                 AND e.channel_id IS NULL AND e.kind = ANY($3) \
                 AND e.tags @> '[[\"buzz-channel\"]]'::jsonb \
                 AND EXISTS ( \
                   SELECT 1 FROM jsonb_array_elements(e.tags) AS b \
                   WHERE b->>0 = 'buzz-channel' \
                     AND regexp_replace(lower(b->>1), '^urn:uuid:|[{}-]', '', 'g') \
                         = replace($2::text, '-', '') \
                 ) \
             )",
        )
        .bind(community.as_uuid())
        .bind(group)
        .bind(&kinds)
        .bind(buzz_core::kind::KIND_FOLDER_STATE as i32)
        .fetch_one(&mut *conn)
        .await?;
        Ok(found)
    }

    /// Every address of a file kind written with one of `ids` as its `d`,
    /// deleted versions included (a deleted file still holds its id, §6.1),
    /// each once, as `kind:pubkey:d`. Unbounded by a page: one row per
    /// address, and the relay keeps one address per id.
    pub async fn file_addresses_holding(
        &self,
        community: CommunityId,
        ids: &[String],
    ) -> Result<Vec<String>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let kinds: Vec<i32> = fields::FILE_KINDS.iter().map(|k| *k as i32).collect();
        let mut conn = crate::observability::acquire_writer(
            &self.pool,
            crate::observability::WriterOperation::EventWrite,
        )
        .await?;
        // A converted file is held at its current form's address (§6.15).
        // scope-lint: manual: checked by hand: binds community_id = $1 (the fold through changes_to_files)
        let rows: Vec<(i32, Vec<u8>, String)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            // scope-lint: manual: checked by hand: binds community_id = $1 (the fold through changes_to_files)
            "SELECT DISTINCT kind, pubkey, d_tag FROM events \
             WHERE community_id = $1 AND kind = ANY($2) AND d_tag = ANY($3) AND {}",
            crate::store::forms::current_form_only("events.")
        )))
        .bind(community.as_uuid())
        .bind(&kinds)
        .bind(ids)
        .fetch_all(&mut *conn)
        .await?;
        Ok(rows
            .into_iter()
            .map(|(kind, pubkey, d)| format!("{kind}:{}:{d}", hex::encode(pubkey)))
            .collect())
    }

    /// The kind and Folder of each file (a first record of any file kind) a
    /// deletion names: by `a` (its address), and by `e` (its first record, or
    /// a change whose `a` names one). The relay refuses a `kind:5` naming any
    /// file (§6.13).
    pub async fn ordered_file_folders_named(
        &self,
        community: CommunityId,
        event_ids: &[Vec<u8>],
        addresses: &[FileAddress],
    ) -> Result<Vec<(u32, Option<String>)>> {
        // Every file kind: each base type has a switch, and the caller asks
        // the switches which of these it keeps in order.
        const ORDERED: [u32; 5] = fields::FILE_KINDS;
        let mut conn = crate::observability::acquire_writer(
            &self.pool,
            crate::observability::WriterOperation::EventWrite,
        )
        .await?;
        let mut files: Vec<FileAddress> = addresses
            .iter()
            .filter(|a| ORDERED.contains(&a.kind))
            .cloned()
            .collect();
        let mut folders = Vec::new();
        if !event_ids.is_empty() {
            let rows: Vec<(i32, serde_json::Value, serde_json::Value)> =
                // scope-lint: manual: checked by hand: binds community_id = $1 (the fold through changes_to_files)
                sqlx::query_as(sqlx::AssertSqlSafe(format!(
                    // scope-lint: manual: checked by hand: binds community_id = $1 (the fold through changes_to_files)
                    "SELECT kind, {ROOT_TAGS}, {LIGHT_TAGS} FROM events \
                 WHERE community_id = $1 AND id = ANY($2) AND kind = ANY($3)"
                )))
                .bind(community.as_uuid())
                .bind(event_ids)
                .bind(
                    ORDERED
                        .iter()
                        .chain([KIND_LL_CHANGE].iter())
                        .map(|k| *k as i32)
                        .collect::<Vec<i32>>(),
                )
                .fetch_all(&mut *conn)
                .await?;
            for (kind, root_tags, light) in rows {
                let kind = kind as u32;
                if ORDERED.contains(&kind) {
                    folders.push((kind, Root::folder_of(&tags_of(root_tags))));
                } else if let Some(file) = tags_of(light)
                    .iter()
                    .find(|t| t.first().is_some_and(|n| n == "a"))
                    .and_then(|t| t.get(1))
                    .and_then(|a| fields::parse_file_address(a))
                    .filter(|f| ORDERED.contains(&f.kind))
                {
                    files.push(file);
                }
            }
        }
        for file in files {
            let Ok(pubkey) = hex::decode(&file.pubkey) else {
                continue;
            };
            // scope-lint: manual: checked by hand: binds community_id = $1 (the fold through changes_to_files)
            let row: Option<(serde_json::Value,)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
                // scope-lint: manual: checked by hand: binds community_id = $1 (the fold through changes_to_files)
                "SELECT {ROOT_TAGS} FROM events \
                 WHERE community_id = $1 AND kind = $2 AND pubkey = $3 AND d_tag = $4 \
                 ORDER BY created_at DESC, id ASC LIMIT 1"
            )))
            .bind(community.as_uuid())
            .bind(file.kind as i32)
            .bind(pubkey)
            .bind(&file.d)
            .fetch_optional(&mut *conn)
            .await?;
            match row {
                Some((tags,)) => folders.push((file.kind, Root::folder_of(&tags_of(tags)))),
                // A named first record is kept in order wherever it is, stored or not.
                None if file.kind == KIND_NAMED_FILE => folders.push((file.kind, None)),
                None => {}
            }
        }
        Ok(folders)
    }

    /// The team of each stored suggestion (`kind:1853`) a deletion names by
    /// `e`. The relay refuses a `kind:5` naming one: a suggestion is kept, and
    /// its signer takes it back with a signed statement (SPEC §6.16).
    pub async fn suggestion_teams_named(
        &self,
        community: CommunityId,
        event_ids: &[Vec<u8>],
    ) -> Result<Vec<Option<String>>> {
        if event_ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut conn = crate::observability::acquire_writer(
            &self.pool,
            crate::observability::WriterOperation::EventWrite,
        )
        .await?;
        let rows: Vec<(serde_json::Value,)> = sqlx::query_as(
            "SELECT tags FROM events WHERE community_id = $1 AND id = ANY($2) AND kind = $3",
        )
        .bind(community.as_uuid())
        .bind(event_ids)
        .bind(buzz_core::kind::KIND_ESTIVA_SUGGESTION as i32)
        .fetch_all(&mut *conn)
        .await?;
        Ok(rows
            .into_iter()
            .map(|(tags,)| Root::folder_of(&tags_of(tags)))
            .collect())
    }

    /// How many first records of `kinds` were ever filed in `channel`, the
    /// removed ones included (SPEC §3.3, "once the team ever held a file").
    pub async fn count_first_records_ever_filed_in(
        &self,
        community: CommunityId,
        channel: uuid::Uuid,
        kinds: &[u32],
    ) -> Result<i64> {
        let mut conn = crate::observability::acquire_writer(
            &self.pool,
            crate::observability::WriterOperation::EventWrite,
        )
        .await?;
        Ok(sqlx::query_scalar(
            "SELECT count(*) FROM events \
             WHERE community_id = $1 AND channel_id = $2 AND kind = ANY($3)",
        )
        .bind(community.as_uuid())
        .bind(channel)
        .bind(kinds.iter().map(|k| *k as i32).collect::<Vec<i32>>())
        .fetch_one(&mut *conn)
        .await?)
    }

    /// The kind and Folder of the file a removal of the event `event_id`
    /// would take something from for good (SPEC §9.2 R6): the event is a
    /// file's first record, or the current change of one of its fields.
    /// `None` for anything else: a message, a comment, a change a later one
    /// replaced, an event that is not stored. The `bool` is whether the event
    /// is the first record.
    pub async fn file_a_removal_names(
        &self,
        community: CommunityId,
        event_id: &[u8],
    ) -> Result<Option<(u32, Option<String>, bool)>> {
        let mut conn = crate::observability::acquire_writer(
            &self.pool,
            crate::observability::WriterOperation::EventWrite,
        )
        .await?;
        let row: Option<(i32, serde_json::Value, serde_json::Value)> =
            // scope-lint: manual: checked by hand: binds community_id = $1 (the fold through changes_to_files)
            sqlx::query_as(sqlx::AssertSqlSafe(format!(
                // scope-lint: manual: checked by hand: binds community_id = $1 (the fold through changes_to_files)
                "SELECT kind, {ROOT_TAGS}, {LIGHT_TAGS} FROM events \
                 WHERE community_id = $1 AND id = $2 AND deleted_at IS NULL"
            )))
            .bind(community.as_uuid())
            .bind(event_id)
            .fetch_optional(&mut *conn)
            .await?;
        let Some((kind, root_tags, light)) = row else {
            return Ok(None);
        };
        let kind = kind as u32;
        if fields::FILE_KINDS.contains(&kind) {
            return Ok(Some((kind, Root::folder_of(&tags_of(root_tags)), true)));
        }
        if kind != KIND_LL_CHANGE {
            return Ok(None);
        }
        let light = tags_of(light);
        let Some((address, file)) = light
            .iter()
            .find(|t| t.first().is_some_and(|n| n == "a"))
            .and_then(|t| t.get(1))
            .and_then(|a| Some((a, fields::parse_file_address(a)?)))
        else {
            return Ok(None);
        };
        let Some(root) = load_root(&mut conn, community, &file).await? else {
            return Ok(None);
        };
        // Current in the file's own team only: a stray change filed in
        // another team is folded by no reader, and saying it is kept would
        // tell that team's admin the file exists.
        let current: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM file_field_heads \
             WHERE community_id = $1 AND file = $2 AND change_id = $3 AND folder = $4)",
        )
        .bind(community.as_uuid())
        .bind(address)
        .bind(event_id)
        .bind(root.folder.as_deref().unwrap_or(""))
        .fetch_one(&mut *conn)
        .await?;
        Ok(current.then_some((file.kind, root.folder, false)))
    }
}
