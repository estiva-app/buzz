//! Estiva: search over each file's current fields (SPEC §6.13).
//!
//! `file_search` holds one row per indexed file: the words of its current
//! title, summary, key and text, weighted in that order, its home Folder, and
//! whether it is deleted. [`reindex_file`] rewrites the row from what is
//! stored, under the file's lock, inside the admitted transaction of every
//! write that can change it: a first record, a change to a word field or to
//! `deleted`, and the deletion of either. So a word is findable once its
//! change's `OK` is sent, and a word only in an older or removed change never
//! is. Indexing never refuses a write: a text it cannot read adds no words.
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/search-finds-a-file-by-the-words-of-its-current-fields.md

use std::collections::HashMap;

use buzz_core::fields::{self, FileAddress, Root, DELETED_FIELD, TEXT_FIELD};
use buzz_core::file_search::{self as words, Text, INDEXED_TYPES};
use buzz_core::kind::{KIND_LL_CHANGE, KIND_NAMED_FILE};
use buzz_core::CommunityId;
use buzz_datastore_tracing::datastore_span;
use chrono::{DateTime, Utc};
use sqlx::{Postgres, QueryBuilder, Row};
use uuid::Uuid;

use crate::store::fields::{load_changes, lock_file, tags_of};
use crate::{CommunityTx, Db, Result};

/// The SQL of a person's typed search, written by `buzz-search`, which owns
/// SPEC §5.2's matching rule, for this query to place.
pub trait SearchSql: Sync {
    /// Push the tsquery the typed words make.
    fn push_tsquery(&self, qb: &mut QueryBuilder<Postgres>);
    /// Push a tsquery that matches any one typed word or phrase, leaving out
    /// the exclusions: what a single field must hold to have matched.
    fn push_any_tsquery(&self, qb: &mut QueryBuilder<Postgres>);
    /// Push an integer: how many typed words are whole words of `column`.
    fn push_whole_words(&self, qb: &mut QueryBuilder<Postgres>, column: &str);
}

/// The fields a match names, best first, each with its weight in
/// `file_search.search_tsv`.
pub const MATCH_FIELDS: [(&str, char); 4] = [
    ("title", 'a'),
    ("summary", 'b'),
    ("key", 'c'),
    ("text", 'd'),
];

/// Words around a match: one fragment of up to 16 words, unmarked.
const AROUND_OPTIONS: &str = "MaxFragments=1, MaxWords=16, MinWords=6, ShortWord=0, StartSel=\"\", StopSel=\"\", FragmentDelimiter=\" … \"";

/// Files rewritten per admitted transaction by the backfill.
const BACKFILL_BATCH: usize = 50;

/// What a search may find.
#[derive(Clone, Debug)]
pub struct FileSearchQuery {
    /// First-record kinds, each indexed.
    pub kinds: Vec<u32>,
    /// The Folders the reader may read: a file is found only from its home.
    pub homes: Vec<Uuid>,
    /// Only files by these authors (lowercase hex), when given.
    pub authors: Option<Vec<String>>,
    /// Only files with these ids, when given.
    pub ids: Option<Vec<String>>,
    /// Only named files (30852) of these types (`k`), when given; other kinds
    /// are unaffected. Applied before the limit, so another type's hits never
    /// crowd these out.
    pub types: Option<Vec<String>>,
    /// Most files answered.
    pub limit: i64,
}

/// One file a search found, in rank order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileHit {
    /// Its address.
    pub file: FileAddress,
    /// Every field of [`MATCH_FIELDS`] that holds a typed word, best first.
    pub fields: Vec<&'static str>,
}

/// What the backfill did in one community.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BackfillCount {
    /// Rows before it ran.
    pub rows_before: i64,
    /// Files it rewrote.
    pub files: usize,
    /// Rows after it ran.
    pub rows_after: i64,
    /// Live first records of an indexed kind with no row afterwards, counting
    /// only a file's current form (a record of a file now in another form is
    /// indexed under that form); the backfill is complete only at zero.
    pub missing: i64,
}

/// `file`'s author as bytes, when its address names a key.
fn pubkey_of(file: &FileAddress) -> Option<Vec<u8>> {
    hex::decode(&file.pubkey).ok().filter(|key| key.len() == 32)
}

fn first<'a>(tags: &'a [Vec<String>], name: &str) -> Option<&'a str> {
    tags.iter()
        .find(|t| t.first().is_some_and(|n| n == name))
        .and_then(|t| t.get(1))
        .map(String::as_str)
}

/// Rewrite `file`'s row from what `tx` sees stored, under the file's lock.
/// A file of a kind that is not indexed is left alone; one with no live first
/// record loses its row. A converted file is found as its current form only,
/// whichever form `file` names (§6.15).
pub(crate) async fn reindex_file(tx: &mut CommunityTx, file: &FileAddress) -> Result<()> {
    lock_file(tx, file).await?;
    let community = tx.community();
    let forms = crate::store::forms::forms_of(tx.conn(), community, &file.d).await?;
    let file = forms.as_ref().map_or(file, |forms| &forms.current);
    let Some(pubkey) = pubkey_of(file) else {
        return Ok(());
    };
    if forms.is_some() {
        sqlx::query(
            "DELETE FROM file_search WHERE community_id = $1 AND file_d = $4 \
             AND NOT (file_kind = $2 AND file_pubkey = $3)",
        )
        .bind(community.as_uuid())
        .bind(file.kind as i32)
        .bind(&pubkey)
        .bind(&file.d)
        .execute(tx.conn())
        .await?;
    }
    if !words::is_indexed_kind(file.kind) {
        return Ok(());
    }
    // Its fields set at its birth are on its first form's first record.
    let born = forms.as_ref().map_or(file, |forms| &forms.first);
    let Some(born_pubkey) = pubkey_of(born) else {
        return Ok(());
    };
    let root: Option<(Vec<u8>, DateTime<Utc>, serde_json::Value, String)> = sqlx::query_as(
        "SELECT id, created_at, tags, content FROM events \
         WHERE community_id = $1 AND kind = $2 AND pubkey = $3 AND d_tag = $4 \
         AND deleted_at IS NULL ORDER BY created_at DESC, id ASC LIMIT 1",
    )
    .bind(community.as_uuid())
    .bind(born.kind as i32)
    .bind(&born_pubkey)
    .bind(&file.d)
    .fetch_optional(tx.conn())
    .await?;
    // A named file has words only when it is a highlight (its `k`, §6.1): as
    // born and, when converted since, as its current form says too, so a
    // highlight turned into another named type leaves search.
    let current_k: Option<String> = if forms.is_some() && file.kind == KIND_NAMED_FILE {
        sqlx::query_scalar(
            "SELECT (SELECT t->>1 FROM jsonb_array_elements(tags) t WHERE t->>0 = 'k' LIMIT 1) \
             FROM events WHERE community_id = $1 AND kind = $2 AND pubkey = $3 AND d_tag = $4 \
             AND deleted_at IS NULL ORDER BY created_at DESC, id ASC LIMIT 1",
        )
        .bind(community.as_uuid())
        .bind(file.kind as i32)
        .bind(&pubkey)
        .bind(&file.d)
        .fetch_optional(tx.conn())
        .await?
        .flatten()
    } else {
        None
    };
    let converted_away = forms.is_some()
        && file.kind == KIND_NAMED_FILE
        && !words::is_indexed_file(file.kind, current_k.as_deref());
    let root = root
        .map(|(id, at, tags, content)| (id, at, tags_of(tags), content))
        .filter(|(_, _, tags, _)| {
            !converted_away && words::is_indexed_file(file.kind, first(tags, "k"))
        });
    let Some((root_id, created_at, root_tags, root_content)) = root else {
        sqlx::query(
            "DELETE FROM file_search WHERE community_id = $1 AND file_kind = $2 \
             AND file_pubkey = $3 AND file_d = $4",
        )
        .bind(community.as_uuid())
        .bind(file.kind as i32)
        .bind(&pubkey)
        .bind(&file.d)
        .execute(tx.conn())
        .await?;
        return Ok(());
    };
    let root = Root {
        id: hex::encode(&root_id),
        created_at: created_at.timestamp(),
        folder: Root::folder_of(&root_tags),
    };

    // Each field's current change, as a reader folds it (§6.2, §6.3): only
    // changes filed in the file's home count, and a removed one drops out.
    // A converted file has the fields it has as a whole, whichever form set
    // them (§6.15).
    let changes = load_changes(tx.conn(), community, &[file.to_tag_value()], false).await?;
    let heads = fields::fold_heads(&root, changes.iter().filter(|c| c.file.d == file.d));
    // A named file's words are its type's: a highlight's title, an Artifact's page too.
    let ty = current_k.as_deref().or_else(|| first(&root_tags, "k"));
    let [title, summary, key, text_field] = words::word_fields(file.kind, ty);
    let head_ids: Vec<Vec<u8>> = words::word_fields(file.kind, ty)
        .iter()
        .chain([&DELETED_FIELD])
        .filter_map(|field| heads.get(*field))
        .filter_map(|head| hex::decode(&head.id).ok())
        .collect();
    let rows: Vec<(Vec<u8>, serde_json::Value)> = sqlx::query_as(
        "SELECT id, tags FROM events WHERE community_id = $1 AND kind = $2 \
         AND id = ANY($3) AND deleted_at IS NULL",
    )
    .bind(community.as_uuid())
    .bind(KIND_LL_CHANGE as i32)
    .bind(&head_ids)
    .fetch_all(tx.conn())
    .await?;
    let head_tags: HashMap<String, Vec<Vec<String>>> = rows
        .into_iter()
        .map(|(id, tags)| (hex::encode(id), tags_of(tags)))
        .collect();
    // A field's current value: its current change's, else the first record's.
    // A slot the type has no field for holds no words (a topic's text).
    let current = |field: &str| -> Option<(&str, Option<&str>)> {
        if field == words::NO_FIELD {
            return None;
        }
        match heads.get(field) {
            Some(head) => {
                let tags = head_tags.get(&head.id)?;
                let value = fields::value_of(tags, field)?;
                Some((value, first(tags, "content-format")))
            }
            None => {
                let value = match field {
                    "title" => first(&root_tags, "name").or_else(|| first(&root_tags, "title")),
                    TEXT_FIELD => first(&root_tags, TEXT_FIELD).or(Some(root_content.as_str())),
                    other => first(&root_tags, other),
                }
                // A named first record sets its fields (§6.1).
                .or_else(|| fields::value_of(&root_tags, field))?;
                Some((value, first(&root_tags, "content-format")))
            }
        }
    };
    let value = |field| current(field).map_or("", |(value, _)| value);
    let text =
        current(text_field).map_or_else(Text::default, |(value, format)| Text { value, format });
    // A first record's text is its `description` tag, else its content, and
    // only while no `description` change exists (§6.1): an issue's is its
    // content until its text is first changed.
    let found = words::search_words(value(title), value(summary), value(key), text);
    let deleted = heads.contains_key(DELETED_FIELD) && value(DELETED_FIELD) == "true";
    let home: Option<Uuid> = root.folder.as_deref().and_then(|f| f.parse().ok());

    sqlx::query(
        "INSERT INTO file_search \
           (community_id, file_kind, file_pubkey, file_d, home, deleted, search_tsv, search_text) \
         VALUES ($1, $2, $3, $4, $5, $6, \
           setweight(to_tsvector('simple', $7), 'A') || setweight(to_tsvector('simple', $8), 'B') \
           || setweight(to_tsvector('simple', $9), 'C') || setweight(to_tsvector('simple', $10), 'D'), \
           $10) \
         ON CONFLICT (community_id, file_kind, file_pubkey, file_d) DO UPDATE SET \
           home = EXCLUDED.home, deleted = EXCLUDED.deleted, \
           search_tsv = EXCLUDED.search_tsv, search_text = EXCLUDED.search_text",
    )
    .bind(community.as_uuid())
    .bind(file.kind as i32)
    .bind(&pubkey)
    .bind(&file.d)
    .bind(home)
    .bind(deleted)
    .bind(&found.title)
    .bind(&found.summary)
    .bind(&found.key)
    .bind(&found.text)
    .execute(tx.conn())
    .await?;
    Ok(())
}

/// Rewrite the row of the file whose first record or change `event_id` is,
/// after a deletion removed it (`kind:5` by id, `9005`).
pub(crate) async fn reindex_after_deletion(
    tx: &mut CommunityTx,
    event_id: &[u8],
    kind: i32,
    created_at: chrono::DateTime<chrono::Utc>,
) -> Result<()> {
    match u32::try_from(kind) {
        Ok(KIND_LL_CHANGE) => {}
        Ok(kind) if words::is_indexed_kind(kind) => {}
        _ => return Ok(()),
    }
    // `created_at` is the partition key: the read stays in the event's month.
    let row: Option<(i32, Vec<u8>, Option<String>, serde_json::Value)> = sqlx::query_as(
        "SELECT kind, pubkey, d_tag, \
           jsonb_path_query_array(tags, 'strict $[*] ? (@.size() >= 2 && @[0] == \"a\")') \
         FROM events WHERE community_id = $1 AND id = $2 AND created_at = $3",
    )
    .bind(tx.community().as_uuid())
    .bind(event_id)
    .bind(created_at)
    .fetch_optional(tx.conn())
    .await?;
    let Some((kind, pubkey, d_tag, a_tags)) = row else {
        return Ok(());
    };
    let file = match u32::try_from(kind) {
        Ok(KIND_LL_CHANGE) => first(&tags_of(a_tags), "a").and_then(fields::parse_file_address),
        Ok(kind) if words::is_indexed_kind(kind) => d_tag.map(|d| FileAddress {
            kind,
            pubkey: hex::encode(pubkey),
            d,
        }),
        _ => None,
    };
    match file {
        Some(file) => reindex_file(tx, &file).await,
        None => Ok(()),
    }
}

impl Db {
    /// The files a person's typing finds (SPEC §6.13), best first: by the best
    /// field holding a typed word (title, then summary and key, then text),
    /// then how many typed words are whole words, then how closely they
    /// match. Only files whose home is one of `query.homes` and that are not
    /// deleted are found.
    #[datastore_span(name = "search_files", system = "postgresql")]
    pub async fn search_files(
        &self,
        community: CommunityId,
        query: &FileSearchQuery,
        words: &dyn SearchSql,
    ) -> Result<Vec<FileHit>> {
        if query.homes.is_empty() || query.kinds.is_empty() || query.limit <= 0 {
            return Ok(Vec::new());
        }
        let mut tx = self.search_transaction().await?;
        let mut qb =
            // scope-lint: manual: checked by hand: binds community_id = $1
            QueryBuilder::<Postgres>::new("SELECT s.file_kind, s.file_pubkey, s.file_d, ARRAY[");
        for (i, (_, weight)) in MATCH_FIELDS.iter().enumerate() {
            if i > 0 {
                qb.push(",");
            }
            qb.push(format!(
                "ts_filter(s.search_tsv, '{{{weight}}}') @@ sq.any_query"
            ));
        }
        qb.push("] AS match_in FROM file_search s CROSS JOIN LATERAL (SELECT ");
        words.push_tsquery(&mut qb);
        qb.push(" AS query, ");
        words.push_any_tsquery(&mut qb);
        qb.push(" AS any_query) sq WHERE s.community_id = ")
            .push_bind(community.as_uuid())
            .push(" AND NOT s.deleted AND s.file_kind = ANY(")
            .push_bind(query.kinds.iter().map(|k| *k as i32).collect::<Vec<_>>())
            .push(") AND s.home = ANY(")
            .push_bind(query.homes.clone())
            .push(") AND s.search_tsv @@ sq.query");
        if let Some(authors) = &query.authors {
            let authors: Vec<Vec<u8>> =
                authors.iter().filter_map(|a| hex::decode(a).ok()).collect();
            qb.push(" AND s.file_pubkey = ANY(")
                .push_bind(authors)
                .push(")");
        }
        if let Some(ids) = &query.ids {
            qb.push(" AND s.file_d = ANY(")
                .push_bind(ids.clone())
                .push(")");
        }
        if let Some(types) = &query.types {
            qb.push(
                " AND (s.file_kind <> 30852 OR EXISTS (SELECT 1 FROM events e \
                 WHERE e.community_id = s.community_id AND e.kind = s.file_kind \
                 AND e.pubkey = s.file_pubkey AND e.d_tag = s.file_d AND e.deleted_at IS NULL \
                 AND (SELECT t->>1 FROM jsonb_array_elements(e.tags) WITH ORDINALITY AS x(t, n) \
                      WHERE t->>0 = 'k' ORDER BY n LIMIT 1) = ANY(",
            )
            .push_bind(types.clone())
            // Its type is its first `k`, as the index reads it.
            .push("::text[])))");
        }
        // A hit ranks by its best field: title, then summary and key, then text.
        qb.push(
            " ORDER BY CASE WHEN ts_filter(s.search_tsv, '{a}') @@ sq.any_query THEN 0 \
             WHEN ts_filter(s.search_tsv, '{b,c}') @@ sq.any_query THEN 1 ELSE 2 END, ",
        );
        words.push_whole_words(&mut qb, "s.search_tsv");
        qb.push(" DESC, ts_rank_cd(s.search_tsv, sq.query) DESC, s.file_d, s.file_pubkey LIMIT ")
            .push_bind(query.limit);
        let rows = qb.build().fetch_all(&mut *tx).await?;
        tx.commit().await?;
        let mut hits = Vec::with_capacity(rows.len());
        for row in rows {
            let kind: i32 = row.try_get("file_kind")?;
            let pubkey: Vec<u8> = row.try_get("file_pubkey")?;
            let found: Vec<bool> = row.try_get("match_in")?;
            hits.push(FileHit {
                file: FileAddress {
                    kind: kind as u32,
                    pubkey: hex::encode(pubkey),
                    d: row.try_get("file_d")?,
                },
                fields: MATCH_FIELDS
                    .iter()
                    .zip(found)
                    .filter_map(|((field, _), found)| found.then_some(*field))
                    .collect(),
            });
        }
        Ok(hits)
    }

    /// The words around a typed word in each file's text, as plain text: only
    /// for the files a page answers, since it reads their text.
    #[datastore_span(name = "search_files_around", system = "postgresql")]
    pub async fn search_files_around(
        &self,
        community: CommunityId,
        files: &[FileAddress],
        words: &dyn SearchSql,
    ) -> Result<HashMap<FileAddress, String>> {
        if files.is_empty() {
            return Ok(HashMap::new());
        }
        let mut tx = self.search_transaction().await?;
        // scope-lint: manual: checked by hand: binds community_id = $1
        let mut qb = QueryBuilder::<Postgres>::new(
            "SELECT s.file_kind, s.file_pubkey, s.file_d, ts_headline('simple', s.search_text, sq.any_query, ",
        );
        qb.push_bind(AROUND_OPTIONS)
            .push(") AS around FROM file_search s JOIN unnest(")
            .push_bind(files.iter().map(|f| f.kind as i32).collect::<Vec<_>>())
            .push("::int[], ")
            .push_bind(
                files
                    .iter()
                    .map(|f| hex::decode(&f.pubkey).unwrap_or_default())
                    .collect::<Vec<_>>(),
            )
            .push("::bytea[], ")
            .push_bind(files.iter().map(|f| f.d.clone()).collect::<Vec<_>>())
            .push(
                "::text[]) AS f(kind, pubkey, d) \
                 ON s.file_kind = f.kind AND s.file_pubkey = f.pubkey AND s.file_d = f.d \
                 CROSS JOIN LATERAL (SELECT ",
            );
        words.push_any_tsquery(&mut qb);
        qb.push(" AS any_query) sq WHERE s.community_id = ")
            .push_bind(community.as_uuid());
        let rows = qb.build().fetch_all(&mut *tx).await?;
        tx.commit().await?;
        let mut around = HashMap::with_capacity(rows.len());
        for row in rows {
            let kind: i32 = row.try_get("file_kind")?;
            let pubkey: Vec<u8> = row.try_get("file_pubkey")?;
            let words: String = row.try_get("around")?;
            if words.trim().is_empty() {
                continue;
            }
            around.insert(
                FileAddress {
                    kind: kind as u32,
                    pubkey: hex::encode(pubkey),
                    d: row.try_get("file_d")?,
                },
                words.trim().to_owned(),
            );
        }
        Ok(around)
    }

    /// A read-only snapshot with a short statement timeout, so one search
    /// cannot hold a connection. Labeled as the history read it is, so it
    /// neither takes community admission nor counts as an event write.
    async fn search_transaction(&self) -> Result<sqlx::Transaction<'static, Postgres>> {
        let connection = crate::observability::acquire_writer(
            &self.pool,
            crate::observability::WriterOperation::SubscriptionHistory,
        )
        .await?;
        let mut tx = sqlx::Transaction::begin(connection, None).await?;
        sqlx::query("SET LOCAL statement_timeout = '2s'")
            .execute(&mut *tx)
            .await?;
        Ok(tx)
    }

    /// Rewrite the row of every indexed file of `kind` and type `name` in `community` from
    /// what is stored: each live first record of it, and each row whose first
    /// record is gone. Idempotent, in batches of [`BACKFILL_BATCH`] files,
    /// each its own admitted transaction; a community whose deletion has
    /// started is skipped. Writes after it are indexed by their own
    /// transactions, so once `missing` is zero every file whose current form
    /// is `kind` is indexed. A kind that is not indexed counts nothing.
    #[datastore_span(name = "backfill_file_search", system = "postgresql")]
    pub async fn backfill_file_search(
        &self,
        community: CommunityId,
        kind: u32,
        name: &str,
    ) -> Result<BackfillCount> {
        if !INDEXED_TYPES.iter().any(|(k, n)| *k == kind && *n == name) {
            return Ok(BackfillCount::default());
        }
        let kinds: Vec<i32> = vec![kind as i32];
        // Of named files only the type `name` (a file's first `k`, as the
        // index reads it) is this run's: the others are neither read again
        // nor counted as missing. The rows already in the index are read
        // again whatever their type, and the row counts are the kind's.
        const ONLY_THIS_TYPE: &str =
            "(kind <> 30852 OR (SELECT t->>1 FROM jsonb_array_elements(tags) \
             WITH ORDINALITY AS x(t, n) WHERE t->>0 = 'k' ORDER BY n LIMIT 1) = $3::text)";
        let count_rows = |pool: sqlx::PgPool| async move {
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM file_search WHERE community_id = $1 AND file_kind = $2",
            )
            .bind(community.as_uuid())
            .bind(kind as i32)
            .fetch_one(&pool)
            .await
        };
        let rows_before = count_rows(self.pool.clone()).await?;
        let addresses: Vec<(i32, Vec<u8>, String)> = sqlx::query_as(
            // scope-lint: manual: checked by hand: binds community_id = $1
            sqlx::AssertSqlSafe(format!("SELECT kind, pubkey, d_tag FROM events \
             WHERE community_id = $1 AND kind = ANY($2) AND deleted_at IS NULL AND d_tag IS NOT NULL \
             AND {ONLY_THIS_TYPE} UNION SELECT file_kind, file_pubkey, file_d FROM file_search \
             WHERE community_id = $1 AND file_kind = ANY($2) \
             ORDER BY 1, 2, 3",
        )),
        )
        .bind(community.as_uuid())
        .bind(&kinds)
        .bind(name)
        .fetch_all(&self.pool)
        .await?;
        let files: Vec<FileAddress> = addresses
            .into_iter()
            .map(|(kind, pubkey, d)| FileAddress {
                kind: kind as u32,
                pubkey: hex::encode(pubkey),
                d,
            })
            .collect();
        for batch in files.chunks(BACKFILL_BATCH) {
            let Some(mut tx) = crate::begin_community_sweep_transaction(
                &self.pool,
                community,
                crate::observability::WriterOperation::Maintenance,
            )
            .await?
            else {
                return Ok(BackfillCount::default());
            };
            for file in batch {
                reindex_file(&mut tx, file).await?;
            }
            tx.commit().await?;
        }
        let rows_after = count_rows(self.pool.clone()).await?;
        // A record of a file whose current form is another one is not this
        // kind's to index: `reindex_file` indexes the current form instead.
        // scope-lint: manual: checked by hand: binds community_id = $1
        let missing: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            // scope-lint: manual: checked by hand: binds community_id = $1
            "SELECT count(DISTINCT (e.kind, e.pubkey, e.d_tag)) FROM events e \
             WHERE e.community_id = $1 AND e.kind = ANY($2) AND e.deleted_at IS NULL \
             AND e.d_tag IS NOT NULL AND {} AND {} AND NOT EXISTS (SELECT 1 FROM file_search s \
               WHERE s.community_id = e.community_id AND s.file_kind = e.kind \
               AND s.file_pubkey = e.pubkey AND s.file_d = e.d_tag)",
            crate::store::forms::current_form_only("e."),
            ONLY_THIS_TYPE
                .replace("kind", "e.kind")
                .replace("tags", "e.tags"),
        )))
        .bind(community.as_uuid())
        .bind(&kinds)
        .bind(name)
        .fetch_one(&self.pool)
        .await?;
        Ok(BackfillCount {
            rows_before,
            files: files.len(),
            rows_after,
            missing,
        })
    }

    /// Every community that still admits writes, for the backfill.
    pub async fn active_community_ids(&self) -> Result<Vec<CommunityId>> {
        let ids: Vec<Uuid> = sqlx::query_scalar(
            "SELECT id FROM communities WHERE deletion_state = 'active' AND deleted_at IS NULL \
             ORDER BY id",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(ids.into_iter().map(CommunityId::from_uuid).collect())
    }
}
