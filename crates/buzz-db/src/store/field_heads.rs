//! Estiva: each file field's current change, kept as it is written (SPEC §6.2,
//! §6.13; migrations/1007_file_field_heads.sql).
//!
//! `file_field_heads` holds one row per (file, Folder, field): the change a
//! list returns for it, by §6.3's order. It is exactly what folding the stored
//! changes picks ([`fields::load_changes`](crate::fields)), kept instead of
//! recomputed, so a list of files reads one row per field however many changes
//! they have had: QA-1's 89 projects (1,189 changes) took 0.6–0.7 s of
//! database time to fold on production, and the time grew with every save
//! (ALO-25).
//!
//! It is written under the file's lock, in the admitted transaction that
//! stores a change ([`add_change`]) or deletes one ([`refresh_after_deletion`],
//! which folds the file again). Rows for changes stored before it existed, or
//! by a relay that predates it, come from [`Db::backfill_field_heads`], which
//! the relay runs at every start; the relay reads the table only once that
//! backfill finds it equal to the fold (docs/database.md: expand, deploy,
//! backfill, switch). Until then every read folds the stored changes.
//!
//! Beside each change the row keeps its tags without any value
//! (`light_tags`), all a list's fold reads of it: worked out from `events` on
//! every read, they cost three quarters of a list's database time, because a
//! change's tags carry a page's whole text (SAPOCW-10). `light_tags_of` names
//! the change they were taken from, since a relay that predates them replaces
//! `change_id` alone.
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-file-is-its-fields-each-kept-in-order-by-the-relay.md

use buzz_core::fields::{self, FILE_KINDS};
use buzz_core::kind::KIND_LL_CHANGE;
use buzz_core::CommunityId;
use buzz_datastore_tracing::datastore_span;

use crate::store::fields::{changes_cte, lock_file, CANDIDATES_CTE, HEAD_ORDER, LIGHT_TAGS};
use crate::{CommunityTx, Db, Result};

/// What [`Db::backfill_field_heads`] did in one community.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HeadsBackfill {
    /// Files it folded again.
    pub files: usize,
    /// Rows after it ran.
    pub rows: i64,
    /// (file, Folder, field)s where the table and a fold of the stored changes
    /// disagree, on the change or on its light tags, read in one snapshot after
    /// the rewrite. Zero means a list may read the table.
    pub differences: i64,
}

/// `a` values that name a file of [`FILE_KINDS`], as a regex. Only changes to
/// those reach [`add_change`]; a `kind:1851` on any other address (a Folder's
/// `archived`) is stored like any event and is never a row.
fn file_address_regex() -> String {
    let kinds: Vec<String> = FILE_KINDS.iter().map(u32::to_string).collect();
    format!("^({}):[^:]+:.+$", kinds.join("|"))
}

/// A change with more tags than this keeps no light tags in its rows, and a
/// list works them out from the change. A change has a row per field it sets,
/// each with all of its light tags, and nothing limits how many fields one
/// sets: at 3,000 the rows took 39 s to write. The largest on production sets
/// 6 (22 Dec 2026).
const MAX_KEPT_TAGS: usize = 32;

/// A `ranked` row's light tags, NULL over [`MAX_KEPT_TAGS`]. The tags are
/// counted before any are worked out.
fn kept_light_tags() -> String {
    format!("CASE WHEN jsonb_array_length(tags) <= {MAX_KEPT_TAGS} THEN {LIGHT_TAGS} END")
}

/// Every (file, Folder, field)'s current change among the stored changes that
/// `filter` keeps, as `ranked (file, folder, field, id, created_at, order_ms,
/// tags)`. The caller takes [`LIGHT_TAGS`] of the winners alone.
fn ranked_cte(filter: &str) -> String {
    format!(
        "{changes}, {CANDIDATES_CTE}, ranked AS ( \
           SELECT DISTINCT ON (c.a, c.folder, c.field) \
             c.a AS file, c.folder, c.field, c.id, c.created_at, c.order_ms, c.tags \
           FROM candidates c WHERE c.a ~ $3 \
           ORDER BY c.a, c.folder, c.field, {HEAD_ORDER} \
         )",
        changes = changes_cte(filter),
    )
}

/// Keep the change `event_id`, just stored in `tx`, as its fields' current
/// change wherever it is newer than the one kept. Its file is locked by the
/// caller ([`fields::insert_change_checked`](crate::fields)).
pub(crate) async fn add_change(tx: &mut CommunityTx, event_id: &[u8]) -> Result<()> {
    let community = tx.community();
    // scope-lint: manual: checked by hand: the ranked CTE binds e.community_id = $1
    sqlx::query(sqlx::AssertSqlSafe(format!(
        // scope-lint: manual: checked by hand: the ranked CTE binds e.community_id = $1
        "WITH {ranked} \
         INSERT INTO file_field_heads \
           (community_id, file, folder, field, change_id, change_created_at, order_ms, \
            light_tags, light_tags_of) \
         SELECT $1, file, folder, field, id, created_at, order_ms, {light}, id \
         FROM ranked \
         ON CONFLICT (community_id, file, folder, field) DO UPDATE SET \
           change_id = EXCLUDED.change_id, \
           change_created_at = EXCLUDED.change_created_at, \
           order_ms = EXCLUDED.order_ms, \
           light_tags = EXCLUDED.light_tags, \
           light_tags_of = EXCLUDED.light_tags_of \
         WHERE (EXCLUDED.order_ms, EXCLUDED.change_id) \
           > (file_field_heads.order_ms, file_field_heads.change_id)",
        light = kept_light_tags(),
        ranked = ranked_cte(
            "e.community_id = $1 AND e.kind = $2 AND e.id = $4 AND e.deleted_at IS NULL"
        ),
    )))
    .bind(community.as_uuid())
    .bind(KIND_LL_CHANGE as i32)
    .bind(file_address_regex())
    .bind(event_id)
    .execute(tx.conn())
    .await?;
    Ok(())
}

/// Fold `files` again from their stored changes and keep the result, under
/// each file's lock.
async fn refresh_files(tx: &mut CommunityTx, files: &[String]) -> Result<()> {
    if files.is_empty() {
        return Ok(());
    }
    for file in files.iter().filter_map(|f| fields::parse_file_address(f)) {
        lock_file(tx, &file).await?;
    }
    let community = tx.community();
    // A converted file's lines are kept under its first form, and its changes
    // name any of its forms (§6.15).
    let (kept_under, named) = crate::store::forms::every_form(tx.conn(), community, files).await?;
    let (files, named) = (kept_under.as_slice(), named.as_slice());
    sqlx::query("DELETE FROM file_field_heads WHERE community_id = $1 AND file = ANY($2)")
        .bind(community.as_uuid())
        .bind(files)
        .execute(tx.conn())
        .await?;
    // scope-lint: manual: checked by hand: the ranked CTE binds e.community_id = $1
    sqlx::query(sqlx::AssertSqlSafe(format!(
        // scope-lint: manual: checked by hand: the ranked CTE binds e.community_id = $1
        "WITH {ranked} \
         INSERT INTO file_field_heads \
           (community_id, file, folder, field, change_id, change_created_at, order_ms, \
            light_tags, light_tags_of) \
         SELECT $1, file, folder, field, id, created_at, order_ms, {light}, id \
         FROM ranked \
         WHERE file = ANY($4)",
        light = kept_light_tags(),
        ranked = ranked_cte(&crate::store::fields::changes_to_files("$2")),
    )))
    .bind(community.as_uuid())
    .bind(named)
    .bind(file_address_regex())
    .bind(files)
    .execute(tx.conn())
    .await?;
    crate::store::forms::refresh_current(tx, files).await?;
    Ok(())
}

/// Fold the file of the change `event_id` again, after a deletion removed the
/// change (`kind:5` by id, `9005`): its field's previous change counts again.
pub(crate) async fn refresh_after_deletion(
    tx: &mut CommunityTx,
    event_id: &[u8],
    kind: i32,
    created_at: chrono::DateTime<chrono::Utc>,
) -> Result<()> {
    if kind != KIND_LL_CHANGE as i32 {
        return Ok(());
    }
    // `created_at` is the partition key: the read stays in the event's month.
    let file: Option<Option<String>> = sqlx::query_scalar(
        "SELECT (SELECT t->>1 FROM jsonb_array_elements(tags) WITH ORDINALITY x(t, n) \
                 WHERE t->>0 = 'a' AND COALESCE(t->>1, '') <> '' ORDER BY n LIMIT 1) \
         FROM events WHERE community_id = $1 AND id = $2 AND kind = $3 AND created_at = $4",
    )
    .bind(tx.community().as_uuid())
    .bind(event_id)
    .bind(KIND_LL_CHANGE as i32)
    .bind(created_at)
    .fetch_optional(tx.conn())
    .await?;
    // A change to anything but a file (a Folder's `archived`) is never a row.
    match file.flatten() {
        Some(file) if fields::parse_file_address(&file).is_some() => {
            refresh_files(tx, &[file]).await
        }
        _ => Ok(()),
    }
}

impl Db {
    /// Communities whose deletion has started and is neither done nor
    /// aborted. The backfill cannot write one; an abort makes it active again
    /// with no rows, so lists must not read the kept heads while one exists.
    pub async fn communities_mid_deletion(&self) -> Result<i64> {
        Ok(sqlx::query_scalar(
            "SELECT count(*) FROM communities \
             WHERE deletion_state <> 'active' AND deleted_at IS NULL",
        )
        .fetch_one(&self.pool)
        .await?)
    }

    /// Fold every file with a stored change in `community` again and keep the
    /// result, then count where the table and a fold of the stored changes
    /// disagree. Idempotent, one file per admitted transaction; a community
    /// whose deletion has started is skipped. Writes after it keep the table
    /// by their own transactions, so the count is taken in one snapshot of
    /// both.
    #[datastore_span(name = "backfill_field_heads", system = "postgresql")]
    pub async fn backfill_field_heads(&self, community: CommunityId) -> Result<HeadsBackfill> {
        let files: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT a FROM ( \
               SELECT (SELECT t->>1 FROM jsonb_array_elements(tags) WITH ORDINALITY x(t, n) \
                       WHERE t->>0 = 'a' AND COALESCE(t->>1, '') <> '' ORDER BY n LIMIT 1) AS a \
               FROM events WHERE community_id = $1 AND kind = $2 AND deleted_at IS NULL \
             ) c WHERE a ~ $3 \
             UNION SELECT file FROM file_field_heads WHERE community_id = $1 \
             ORDER BY 1",
        )
        .bind(community.as_uuid())
        .bind(KIND_LL_CHANGE as i32)
        .bind(file_address_regex())
        .fetch_all(&self.pool)
        .await?;
        // One file per transaction, so it holds one file's lock at a time and
        // cannot deadlock with the search backfill, which runs alongside it
        // and takes the same locks in its own order.
        for file in &files {
            let Some(mut tx) = crate::begin_community_sweep_transaction(
                &self.pool,
                community,
                crate::observability::WriterOperation::Maintenance,
            )
            .await?
            else {
                return Ok(HeadsBackfill::default());
            };
            refresh_files(&mut tx, std::slice::from_ref(file)).await?;
            tx.commit().await?;
        }
        // scope-lint: manual: checked by hand: the ranked CTE binds e.community_id = $1
        let (rows, differences): (i64, i64) = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            // scope-lint: manual: checked by hand: the ranked CTE binds e.community_id = $1
            "WITH {ranked}, kept AS ( \
               SELECT file, folder, field, change_id, light_tags, light_tags_of \
               FROM file_field_heads \
               WHERE community_id = $1 \
             ) \
             SELECT (SELECT count(*) FROM kept), count(*) FILTER ( \
               WHERE r.id IS DISTINCT FROM k.change_id \
                 OR CASE WHEN jsonb_array_length(tags) <= {MAX_KEPT_TAGS} \
                      THEN k.light_tags_of = k.change_id \
                        AND k.light_tags IS DISTINCT FROM ({LIGHT_TAGS}) \
                      ELSE false END) \
             FROM ranked r FULL JOIN kept k \
               ON k.file = r.file AND k.folder = r.folder AND k.field = r.field",
            ranked = ranked_cte("e.community_id = $1 AND e.kind = $2 AND e.deleted_at IS NULL"),
        )))
        .bind(community.as_uuid())
        .bind(KIND_LL_CHANGE as i32)
        .bind(file_address_regex())
        .fetch_one(&self.pool)
        .await?;
        Ok(HeadsBackfill {
            files: files.len(),
            rows,
            differences,
        })
    }
}
