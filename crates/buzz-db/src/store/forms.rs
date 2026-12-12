//! Estiva: a converted file's forms (SPEC §6.15; migrations/1008_file_forms.sql).
//!
//! A file with more than one form has a `file_forms` row: the address of its
//! first form, under which every field's line is kept, and of its current
//! form, which a `form` change names. A file with one form has no row, so its
//! reads and writes are what they were before converts. The rules that need
//! no database are in [`buzz_core::forms`].
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-file-converts-in-place-keeps-every-form-it-has-had-and-can-be-turned-back.md

use std::collections::HashMap;

use buzz_core::fields::{self, parse_file_address, FileAddress, Root, DELETED_FIELD};
use buzz_core::forms::{self as core_forms, Held};
use buzz_core::CommunityId;
use chrono::{DateTime, Utc};
use nostr::Event;
use uuid::Uuid;

use crate::store::artifact::OLD_FILE_KINDS;
use crate::store::fields::{load_changes, tags_of};
use crate::{CommunityTx, Result};

/// A converted file's first and current form.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Forms {
    /// The file's earliest first record's address: every field's line is kept
    /// under it.
    pub first: FileAddress,
    /// The address its `form` field names: the one readers draw.
    pub current: FileAddress,
}

/// The forms of each of `ids` that has more than one, by id.
pub(crate) async fn load_forms(
    conn: &mut sqlx::PgConnection,
    community: CommunityId,
    ids: &[String],
) -> Result<HashMap<String, Forms>> {
    if ids.is_empty() {
        return Ok(HashMap::new());
    }
    let rows: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT d, first_form, current_form FROM file_forms \
         WHERE community_id = $1 AND d = ANY($2)",
    )
    .bind(community.as_uuid())
    .bind(ids)
    .fetch_all(conn)
    .await?;
    Ok(rows
        .into_iter()
        .filter_map(|(d, first, current)| {
            Some((
                d,
                Forms {
                    first: parse_file_address(&first)?,
                    current: parse_file_address(&current)?,
                },
            ))
        })
        .collect())
}

/// The forms of the file `id`, when it has more than one.
pub(crate) async fn forms_of(
    conn: &mut sqlx::PgConnection,
    community: CommunityId,
    id: &str,
) -> Result<Option<Forms>> {
    Ok(load_forms(conn, community, &[id.to_owned()])
        .await?
        .remove(id))
}

/// Every address of a first record of a file kind holding `id`, oldest first.
pub(crate) async fn form_addresses(
    conn: &mut sqlx::PgConnection,
    community: CommunityId,
    id: &str,
) -> Result<Vec<String>> {
    Ok(first_records(conn, community, id)
        .await?
        .into_iter()
        .map(|r| r.address)
        .collect())
}

/// For a fold of `addresses`' changes: the address each file's lines are kept
/// under (its first form's, for a converted file) and every address a change
/// to them may name (each form of a converted file).
pub(crate) async fn every_form(
    conn: &mut sqlx::PgConnection,
    community: CommunityId,
    addresses: &[String],
) -> Result<(Vec<String>, Vec<String>)> {
    let ids: Vec<String> = addresses
        .iter()
        .filter_map(|a| parse_file_address(a).map(|f| f.d))
        .collect();
    let forms = load_forms(conn, community, &ids).await?;
    if forms.is_empty() {
        return Ok((addresses.to_vec(), addresses.to_vec()));
    }
    let mut kept = Vec::with_capacity(addresses.len());
    let mut named = Vec::with_capacity(addresses.len());
    for address in addresses {
        match parse_file_address(address).and_then(|f| forms.get(&f.d).map(|forms| (f.d, forms))) {
            Some((d, forms)) => {
                kept.push(forms.first.to_tag_value());
                named.extend(form_addresses(conn, community, &d).await?);
            }
            None => {
                kept.push(address.clone());
                named.push(address.clone());
            }
        }
    }
    kept.sort_unstable();
    kept.dedup();
    named.sort_unstable();
    named.dedup();
    Ok((kept, named))
}

/// The SQL join that makes a change's `a` (`{a}`) the address its file's lines
/// are kept under: a converted file's first form, whichever form it names.
pub(crate) fn kept_under_join(e: &str, a: &str) -> String {
    format!(
        "LEFT JOIN file_forms ff ON ff.community_id = {e}.community_id \
         AND ff.d = substring({a} from '^[0-9]+:[0-9a-f]+:(.+)$')"
    )
}

struct FirstRecord {
    address: String,
    kind: u32,
    created_at: i64,
    id: String,
    tags: Vec<Vec<String>>,
}

/// The live first record at each address holding `id`, oldest first.
async fn first_records(
    conn: &mut sqlx::PgConnection,
    community: CommunityId,
    id: &str,
) -> Result<Vec<FirstRecord>> {
    type Row = (i32, Vec<u8>, Vec<u8>, DateTime<Utc>, serde_json::Value);
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT DISTINCT ON (kind, pubkey) kind, pubkey, id, created_at, tags FROM events \
         WHERE community_id = $1 AND kind = ANY($2) AND d_tag = $3 AND deleted_at IS NULL \
         ORDER BY kind, pubkey, created_at DESC, id ASC",
    )
    .bind(community.as_uuid())
    .bind(OLD_FILE_KINDS.as_slice())
    .bind(id)
    .fetch_all(conn)
    .await?;
    let mut records: Vec<FirstRecord> = rows
        .into_iter()
        .map(|(kind, pubkey, event_id, created_at, tags)| FirstRecord {
            address: format!("{kind}:{}:{id}", hex::encode(&pubkey)),
            kind: kind as u32,
            created_at: created_at.timestamp(),
            id: hex::encode(event_id),
            tags: tags_of(tags),
        })
        .collect();
    records.sort_by(|a, b| (a.created_at, &a.id).cmp(&(b.created_at, &b.id)));
    Ok(records)
}

/// What a first record on an id a file already holds is.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum NewForm {
    /// Not a form of a file: a channel or an artifact holds the id, or two
    /// files written before ids were unique do; refused as "One id, one file"
    /// says (§6.1).
    NotAForm,
    /// Refused `form-mismatch`, said only to a member of the file's team.
    Refused(String),
    /// A new form of the file: stored like any first record.
    Accepted,
}

/// Check a first record of a file kind whose `d` a file holds as a new form of
/// that file (§6.15), under the id's lock the caller holds, and record the
/// file's forms when it is one.
pub(crate) async fn check_new_form(tx: &mut CommunityTx, event: &Event, d: &str) -> Result<NewForm> {
    let community = tx.community();
    let other: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM channels WHERE community_id = $1 AND id = $2) \
         OR EXISTS(SELECT 1 FROM artifact_heads WHERE community_id = $1 AND artifact_id = $2)",
    )
    .bind(community.as_uuid())
    .bind(Uuid::parse_str(d).ok())
    .fetch_one(tx.conn())
    .await?;
    if other {
        return Ok(NewForm::NotAForm);
    }
    let records = first_records(tx.conn(), community, d).await?;
    let forms = forms_of(tx.conn(), community, d).await?;
    let first = match &forms {
        Some(forms) => records
            .iter()
            .find(|r| r.address == forms.first.to_tag_value()),
        // A file with one form has one address; two mean two files written
        // before ids were unique, which take no convert.
        None if records.len() == 1 => records.first(),
        None => None,
    };
    let Some(first) = first else {
        return Ok(NewForm::NotAForm);
    };
    let Some(first_address) = parse_file_address(&first.address) else {
        return Ok(NewForm::NotAForm);
    };
    // A file filed by an old `buzz-channel` tag alone has no `h` for ingest to
    // check the signer's membership of: it takes no new form.
    if !first
        .tags
        .iter()
        .any(|t| t.first().is_some_and(|n| n == "h"))
    {
        return Ok(NewForm::NotAForm);
    }

    let tags: Vec<Vec<String>> = event.tags.iter().map(|t| t.as_slice().to_vec()).collect();
    let kind = u32::from(event.kind.as_u16());
    let held = Held {
        kind: first.kind,
        created_at: first.created_at,
        tags: first.tags.clone(),
        forms: records
            .iter()
            .map(|r| (r.kind, core_forms::named_type(r.kind, &r.tags)))
            .collect(),
        deleted: is_deleted(tx, first, &first_address).await?,
    };
    if let Some(refused) = core_forms::new_form_refusal(
        kind,
        &tags,
        &event.content,
        event.created_at.as_secs() as i64,
        &held,
    ) {
        // `form-mismatch` says a file holds the id: only to someone who may
        // read the file's team (§3.3).
        let home = Root::folder_of(&first.tags);
        let reads = match home.as_deref().and_then(|h| Uuid::parse_str(h).ok()) {
            Some(team) => {
                crate::store::channel_members::is_member_in_transaction(
                    tx,
                    team,
                    event.pubkey.to_bytes().as_slice(),
                )
                .await?
            }
            None => false,
        };
        return Ok(if reads {
            NewForm::Refused(refused)
        } else {
            NewForm::NotAForm
        });
    }
    if forms.is_none() {
        sqlx::query(
            "INSERT INTO file_forms (community_id, d, first_form, current_form) \
             VALUES ($1, $2, $3, $3) ON CONFLICT (community_id, d) DO NOTHING",
        )
        .bind(community.as_uuid())
        .bind(d)
        .bind(&first.address)
        .execute(tx.conn())
        .await?;
    }
    Ok(NewForm::Accepted)
}

/// Whether the file whose first form is `first` is deleted: its `deleted`
/// field's current change says `true` (§6.5).
async fn is_deleted(
    tx: &mut CommunityTx,
    first: &FirstRecord,
    address: &FileAddress,
) -> Result<bool> {
    let community = tx.community();
    let root = Root {
        id: first.id.clone(),
        created_at: first.created_at,
        folder: Root::folder_of(&first.tags),
    };
    let changes = load_changes(tx.conn(), community, &[address.to_tag_value()], false).await?;
    let heads = fields::fold_heads(&root, changes.iter().filter(|c| c.file.d == address.d));
    let Some(head) = heads.get(DELETED_FIELD) else {
        return Ok(false);
    };
    let Ok(id) = hex::decode(&head.id) else {
        return Ok(false);
    };
    let tags: Option<serde_json::Value> =
        sqlx::query_scalar("SELECT tags FROM events WHERE community_id = $1 AND id = $2")
            .bind(community.as_uuid())
            .bind(id)
            .fetch_optional(tx.conn())
            .await?;
    Ok(tags.is_some_and(|tags| fields::value_of(&tags_of(tags), DELETED_FIELD) == Some("true")))
}

/// Make `current` the file's current form, once a `form` change naming it is
/// stored. A file whose `form` names its first form while it has no other
/// keeps no row.
pub(crate) async fn set_current(tx: &mut CommunityTx, d: &str, current: &str) -> Result<()> {
    sqlx::query("UPDATE file_forms SET current_form = $3 WHERE community_id = $1 AND d = $2")
        .bind(tx.community().as_uuid())
        .bind(d)
        .bind(current)
        .execute(tx.conn())
        .await?;
    Ok(())
}

/// After a fold of `kept_under` again (a change was deleted), make each
/// converted file's current form the one its `form` field's kept current
/// change names, else its first form.
pub(crate) async fn refresh_current(tx: &mut CommunityTx, kept_under: &[String]) -> Result<()> {
    sqlx::query(
        "UPDATE file_forms ff SET current_form = COALESCE(( \
           SELECT COALESCE( \
             (SELECT t->>2 FROM jsonb_array_elements(e.tags) t \
              WHERE t->>0 = 'set' AND t->>1 = 'form' LIMIT 1), \
             (SELECT v->>1 FROM jsonb_array_elements(e.tags) v \
              WHERE v->>0 = 'value' AND e.tags @> '[[\"field\", \"form\"]]' LIMIT 1)) \
           FROM file_field_heads h \
           JOIN events e ON e.community_id = h.community_id AND e.id = h.change_id \
           WHERE h.community_id = ff.community_id AND h.file = ff.first_form \
             AND h.field = 'form' \
           ORDER BY h.order_ms DESC, h.change_id DESC LIMIT 1), ff.first_form) \
         WHERE ff.community_id = $1 AND ff.first_form = ANY($2)",
    )
    .bind(tx.community().as_uuid())
    .bind(kept_under)
    .execute(tx.conn())
    .await?;
    Ok(())
}

impl crate::Db {
    /// Every address of a first record holding the file `id`, oldest first:
    /// a converted file's forms, its first form first, whose first record
    /// starts its lines (§6.15). One address for a file never converted.
    pub async fn file_form_addresses(
        &self,
        community: CommunityId,
        id: &str,
    ) -> Result<Vec<String>> {
        let mut conn = crate::observability::acquire_writer(
            &self.pool,
            crate::observability::WriterOperation::EventWrite,
        )
        .await?;
        form_addresses(&mut conn, community, id).await
    }

    /// The ids of converted files with a form that is not current among the
    /// first records of `kinds` carrying, for each `(name, values)` in `tags`,
    /// one of `values`; newest first, at most `limit`. They are what the times
    /// read answers beyond a list by the same filter (§6.15).
    pub async fn earlier_forms(
        &self,
        community: CommunityId,
        kinds: &[i32],
        tags: &[(String, Vec<String>)],
        limit: i64,
    ) -> Result<Vec<String>> {
        let mut sql = String::from(
            "SELECT e.d_tag FROM file_forms ff \
             JOIN events e ON e.community_id = ff.community_id AND e.d_tag = ff.d \
             WHERE ff.community_id = $1 AND e.kind = ANY($2) AND e.deleted_at IS NULL \
             AND ff.current_form <> (e.kind::text || ':' || encode(e.pubkey, 'hex') || ':' || e.d_tag)",
        );
        for n in 0..tags.len() {
            sql.push_str(&format!(" AND e.tags @? ${}::jsonpath", n + 4));
        }
        sql.push_str(" ORDER BY e.created_at DESC, e.d_tag LIMIT $3");
        let mut conn = crate::observability::acquire_writer(
            &self.pool,
            crate::observability::WriterOperation::SubscriptionHistory,
        )
        .await?;
        // scope-lint: manual: checked by hand: binds ff.community_id = $1
        let mut query = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
            .bind(community.as_uuid())
            .bind(kinds)
            .bind(limit);
        for (name, values) in tags {
            query = query.bind(crate::event::exact_tag_jsonpath(name, values));
        }
        Ok(query.fetch_all(&mut *conn).await?)
    }
}

/// The SQL that keeps a row of `events` (aliased `{p}`) unless it is a first
/// record of a converted file that is not the file's current form: a list by
/// kind, `#k` or `#h` shows a file under its current form only (§6.15).
pub(crate) fn current_form_only(p: &str) -> String {
    let kinds: Vec<String> = OLD_FILE_KINDS.iter().map(i32::to_string).collect();
    format!(
        "({p}kind NOT IN ({kinds}) OR NOT EXISTS (SELECT 1 FROM file_forms ff \
           WHERE ff.community_id = {p}community_id AND ff.d = {p}d_tag \
           AND ff.current_form <> ({p}kind::text || ':' || encode({p}pubkey, 'hex') || ':' || {p}d_tag)))",
        kinds = kinds.join(", "),
    )
}
