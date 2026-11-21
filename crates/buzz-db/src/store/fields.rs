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

use std::collections::HashMap;

use buzz_core::fields::{self, Change, Fences, FileAddress, Root};
use buzz_core::kind::{KIND_LL_CHANGE, KIND_NAMED_FILE};
use buzz_core::{CommunityId, StoredEvent};
use buzz_datastore_tracing::datastore_span;
use chrono::{DateTime, Utc};
use nostr::Event;
use uuid::Uuid;

use crate::event::ThreadMetadataParams;
use crate::{AdmittedTx, Db, Result};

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
const LIGHT_TAGS: &str = "jsonb_path_query_array(tags, \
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

/// `kind:pubkey:d`, matched exactly on any `a` tag.
fn a_tag_jsonpath(addresses: &[String]) -> String {
    crate::event::exact_tag_jsonpath("a", addresses)
}

type LightRow = (Vec<u8>, DateTime<Utc>, serde_json::Value);

/// Parse stored changes; a malformed one is skipped, as a reader skips it.
fn parse_rows(rows: Vec<LightRow>) -> Vec<Change> {
    rows.into_iter()
        .filter_map(|(id, created_at, tags)| {
            fields::parse_change(&hex::encode(id), created_at.timestamp(), &tags_of(tags))
                .ok()
                .flatten()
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
        sqlx::query_as(sqlx::AssertSqlSafe(format!(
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
/// field, however many changes the files have had (ALO-25).
pub(crate) async fn load_changes(
    conn: &mut sqlx::PgConnection,
    community: CommunityId,
    addresses: &[String],
    kept: bool,
) -> Result<Vec<Change>> {
    if addresses.is_empty() {
        return Ok(Vec::new());
    }
    if kept {
        let rows: Vec<LightRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT DISTINCT ON (e.id) e.id, e.created_at, {LIGHT_TAGS} \
             FROM file_field_heads h \
             JOIN events e ON e.community_id = h.community_id AND e.id = h.change_id \
               AND e.created_at = h.change_created_at \
             WHERE h.community_id = $1 AND h.file = ANY($2) AND e.deleted_at IS NULL"
        )))
        .bind(community.as_uuid())
        .bind(addresses)
        .fetch_all(conn)
        .await?;
        return Ok(parse_rows(rows));
    }
    let rows: Vec<LightRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "WITH {changes}, {CANDIDATES_CTE}, ranked AS ( \
           SELECT DISTINCT ON (c.a, c.folder, c.field) c.id, c.created_at, c.tags \
           FROM candidates c \
           ORDER BY c.a, c.folder, c.field, {HEAD_ORDER} \
         ) \
         SELECT DISTINCT ON (id) id, created_at, {LIGHT_TAGS} FROM ranked",
        changes = changes_cte(
            "e.community_id = $1 AND e.kind = $2 AND e.deleted_at IS NULL \
             AND e.tags @? $3::jsonpath"
        ),
    )))
    .bind(community.as_uuid())
    .bind(KIND_LL_CHANGE as i32)
    .bind(a_tag_jsonpath(addresses))
    .fetch_all(conn)
    .await?;
    Ok(parse_rows(rows))
}

/// `changes`: the stored changes `filter` keeps (over `events e`), each one's
/// tags unpacked once for every value the order needs: its first `a`, `h` and
/// `ts`, its first `value`, the fields it sets, and its second.
pub(crate) fn changes_cte(filter: &str) -> String {
    format!(
        "changes AS ( \
           SELECT e.id, e.created_at, e.pubkey, e.tags, x.a, x.h, x.ts, x.value, x.fields, \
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
           WHERE {filter} \
         )"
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
pub(crate) async fn lock_file(tx: &mut AdmittedTx, file: &FileAddress) -> Result<()> {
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
/// changes. Fenced, it is refused with an absent first record's words. A
/// missing first record is refused only on a project (§6.2), so under the
/// fence a change from another Folder still tells a stored file of another
/// type apart from a missing one; with the fence off, nothing does.
fn refusal(
    change: &Change,
    root: Option<&Root>,
    stored: &[Change],
    fence: &Fences,
) -> Option<String> {
    let kind = change.file.kind;
    let Some(stored_root) = root else {
        return fence
            .covers_file(kind, change.folder.as_deref())
            .then(|| fields::fence_refusal(change, None, fence))
            .flatten();
    };
    let Some(root) = Some(stored_root).filter(|root| fields::folds_into(change, root)) else {
        let fenced = fence.covers_file(kind, change.folder.as_deref())
            || fence.covers_file(kind, stored_root.folder.as_deref());
        return fenced.then(|| {
            fields::fence_refusal(change, None, fence).unwrap_or_else(|| {
                "invalid: the file's first record is not on this relay".to_owned()
            })
        });
    };
    if fence.covers_file(kind, root.folder.as_deref()) {
        if let Some(refusal) = fields::fence_refusal(change, Some(root), fence) {
            return Some(refusal);
        }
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

/// Store a change to a file after checking it under the file's lock: every
/// `prev` it carries must be its field's current change, and the fence's rules
/// apply when its file is fenced. Refusals write nothing; a change setting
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
    fence: &Fences,
    kept: bool,
    push_enqueue: Option<crate::runtime::push_enqueue::PushEnqueue>,
) -> Result<(StoredEvent, ChangeWriteStatus)> {
    let received_at = Utc::now();
    let mut tx = crate::begin_community_event_write_transaction(
        pool,
        community,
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

    let root = load_root(tx.conn(), community, &change.file).await?;
    // Only a change that folds is checked against the file's changes, so one
    // from another Folder costs the same as one naming an absent file.
    let changes = match &root {
        Some(root) if fields::folds_into(change, root) => {
            load_changes(tx.conn(), community, &[change.file.to_tag_value()], kept).await?
        }
        _ => Vec::new(),
    };
    if let Some(reason) = refusal(change, root.as_ref(), &changes, fence) {
        tx.rollback().await?;
        return Ok(unchanged(ChangeWriteStatus::Refused(reason)));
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
    // Search reads the new words in this write, so they are findable once
    // its `OK` is sent (§6.13).
    if change
        .fields
        .iter()
        .any(|f| buzz_core::file_search::changes_words(change.file.kind, &f.name))
    {
        crate::store::file_search::reindex_file(&mut tx, &change.file).await?;
    }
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
}

impl Db {
    /// Store a change to a file after checking it under the file's lock: every
    /// `prev` it carries must be its field's current change, and the fence's
    /// rules apply when its file is fenced. Refusals write nothing; a change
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
        fence: &Fences,
        kept: bool,
    ) -> Result<(StoredEvent, ChangeWriteStatus)> {
        insert_change_checked(
            &self.pool,
            community,
            event,
            change,
            channel_id,
            thread_meta,
            fence,
            kept,
            self.push_enqueue.clone(),
        )
        .await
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
        let mut by_file: HashMap<&FileAddress, Vec<&Change>> = HashMap::new();
        for change in &changes {
            by_file.entry(&change.file).or_default().push(change);
        }
        Ok(roots
            .iter()
            .map(|listed| {
                let changes = by_file.get(&listed.file).map(Vec::as_slice).unwrap_or(&[]);
                let heads = fields::fold_heads(&listed.root, changes.iter().copied());
                let ids = fields::listed_change_ids(&heads, changes.iter().copied());
                let deleted = heads.get(fields::DELETED_FIELD).map(|head| head.id.clone());
                let text = heads.get(fields::TEXT_FIELD).map(|head| head.id.clone());
                (listed.file.clone(), NewestChanges { ids, deleted, text })
            })
            .collect())
    }

    /// Whether a first record was ever written at `file`'s address with
    /// another id than `id`, deleted versions included, and the Folder of the
    /// newest one. The fence refuses a republished first record (§6.1).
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
        let row: Option<(serde_json::Value,)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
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
        let rows: Vec<(i32, Vec<u8>, String)> = sqlx::query_as(
            "SELECT DISTINCT kind, pubkey, d_tag FROM events \
             WHERE community_id = $1 AND kind = ANY($2) AND d_tag = ANY($3)",
        )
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
    /// a change whose `a` names one). The fence refuses a `kind:5` naming one
    /// of a type it keeps in order (§6.13); a named first record is always
    /// fenced.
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
                sqlx::query_as(sqlx::AssertSqlSafe(format!(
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
            let row: Option<(serde_json::Value,)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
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
                // A named first record is fenced wherever it is, stored or not.
                None if file.kind == KIND_NAMED_FILE => folders.push((file.kind, None)),
                None => {}
            }
        }
        Ok(folders)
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
            sqlx::query_as(sqlx::AssertSqlSafe(format!(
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
