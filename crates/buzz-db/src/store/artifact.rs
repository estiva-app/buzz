//! NIP-AR atomic artifact acceptance. Payloads remain opaque signed events.
//!
//! Channel write permission is checked by the relay's ordinary ingest gates
//! before this transaction; here the relay only serializes each identity and
//! compares the expected head.
use crate::{Db, DbError, Result, Scope};
use buzz_core::artifact::{ArtifactEnvelope, ArtifactOp};
use buzz_core::{CommunityId, StoredEvent};
use nostr::{Event, EventBuilder, Keys, Kind, Tag};
use sqlx::Row;
use uuid::Uuid;

/// Acceptance outcome. Only a stale-`prev` conflict carries the current head,
/// which the caller discloses after authorizing its channel.
#[derive(Debug)]
pub enum ArtifactOutcome {
    /// Accepted once; stored events to publish (the revision, plus the source
    /// removal on a move).
    Accepted(Vec<StoredEvent>),
    /// Identical previously accepted event; no repeated side effects.
    Duplicate,
    /// `prev` or identity no longer matches; the client should reconcile.
    Conflict(&'static str),
    /// Protocol violation with a public-safe reason.
    Rejected(&'static str),
}

/// Conflict for a non-create revision whose artifact is missing or lives
/// outside every channel the sender was authorized for.
pub const HEAD_UNAVAILABLE: &str = "artifact head unavailable";

/// Refusal for a create whose identity is taken. Estiva gives a channel's id
/// and an old-shape file's `d` the same answer as upstream's taken artifact, so
/// a client retries every one the same way and learns nothing about which.
pub const IDENTITY_TAKEN: &str = "artifact identity is taken";

/// File kinds whose `d` is a file's id: a Peek topic, a Leaf document, a
/// project, an issue and a named first record. No two first records, of any
/// of these kinds and any authors, deleted ones included, share one; nor does
/// a channel or an artifact.
pub(crate) const OLD_FILE_KINDS: [i32; 5] = [
    buzz_core::kind::KIND_FILE as i32,
    buzz_core::kind::KIND_DOCUMENT as i32,
    buzz_core::kind::KIND_LL_PROJECT as i32,
    buzz_core::kind::KIND_LL_ISSUE as i32,
    buzz_core::kind::KIND_NAMED_FILE as i32,
];

/// Lock `id` the way [`Db::accept_artifact`] locks an artifact's identity, so a
/// channel, an artifact and a first record are never created on one id at
/// once, then say whether a file holds it: an artifact, deleted or retired
/// included (a head stays after both), or a first record of any file kind,
/// deleted included. A channel create calls this inside its own transaction.
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-files-id-is-unique-across-every-kind.md
pub(crate) async fn lock_id_held_by_file(
    conn: &mut sqlx::PgConnection,
    community: CommunityId,
    id: Uuid,
) -> Result<bool> {
    let id = id.to_string();
    lock_identity(conn, community, &id).await?;
    id_held(conn, community, &id, None).await
}

/// Lock `d` as [`lock_id_held_by_file`] does, then say whether anything other
/// than a first record of `kind` by `pubkey` holds it: a channel, an artifact,
/// or a first record of another file kind or another author, deleted ones
/// included. A new first record calls this inside its own transaction.
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-files-id-is-unique-across-every-kind.md
pub(crate) async fn lock_id_held_by_another(
    conn: &mut sqlx::PgConnection,
    community: CommunityId,
    d: &str,
    kind: i32,
    pubkey: &[u8],
) -> Result<bool> {
    lock_identity(conn, community, d).await?;
    if let Ok(id) = Uuid::parse_str(d) {
        let channel: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM channels WHERE community_id=$1 AND id=$2)",
        )
        .bind(community.as_uuid())
        .bind(id)
        .fetch_one(&mut *conn)
        .await?;
        if channel {
            return Ok(true);
        }
    }
    id_held(conn, community, d, Some((kind, pubkey))).await
}

/// Whether an artifact or a first record of a file kind holds `d`, leaving out
/// first records of `except`'s `(kind, pubkey)`.
async fn id_held(
    conn: &mut sqlx::PgConnection,
    community: CommunityId,
    d: &str,
    except: Option<(i32, &[u8])>,
) -> Result<bool> {
    let (except_kind, except_pubkey) = except.map_or((None, None), |(k, p)| (Some(k), Some(p)));
    Ok(sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM artifact_heads WHERE community_id=$1 AND artifact_id=$2) \
         OR EXISTS(SELECT 1 FROM events WHERE community_id=$1 AND kind=ANY($3) AND tags @> $4 \
                   AND NOT (kind IS NOT DISTINCT FROM $5 AND pubkey IS NOT DISTINCT FROM $6))",
    )
    .bind(community.as_uuid())
    // A `d` that is not a uuid is no artifact's id.
    .bind(Uuid::parse_str(d).ok())
    .bind(OLD_FILE_KINDS.as_slice())
    .bind(serde_json::json!([["d", d]]))
    .bind(except_kind)
    .bind(except_pubkey)
    .fetch_one(conn)
    .await?)
}

async fn lock_identity(
    conn: &mut sqlx::PgConnection,
    community: CommunityId,
    id: &str,
) -> Result<()> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))")
        .bind(format!("artifact:{}:{}", community.as_uuid(), id))
        .execute(conn)
        .await?;
    Ok(())
}

/// Whether a new artifact's `d` is a channel's id (Folders, DMs, conversation
/// spaces, soft-deleted ones included) or an old-shape file's `d`. Read under
/// the identity lock, so a channel created on it after this check waits.
async fn id_held_outside_artifacts(
    conn: &mut sqlx::PgConnection,
    community: CommunityId,
    id: Uuid,
) -> Result<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM channels WHERE community_id=$1 AND id=$2) \
         OR EXISTS(SELECT 1 FROM events WHERE community_id=$1 AND kind=ANY($3) AND tags @> $4)",
    )
    .bind(community.as_uuid())
    .bind(id)
    .bind(OLD_FILE_KINDS.as_slice())
    .bind(serde_json::json!([["d", id.to_string()]]))
    .fetch_one(conn)
    .await?)
}

fn invalid(message: &str) -> DbError {
    DbError::InvalidData(message.into())
}

/// The replaced revision (`prev`) was readable in the source, so it
/// distinguishes repeated moves without revealing other activity.
fn removal_marker(keys: &Keys, artifact: Uuid, source: Uuid, prev: &[u8]) -> Result<Event> {
    let tags = [
        ["ar", "1"].map(str::to_owned),
        ["d".into(), artifact.to_string()],
        ["h".into(), source.to_string()],
        ["reason".into(), "moved".into()],
        ["prev".into(), hex::encode(prev)],
    ]
    .into_iter()
    .map(Tag::parse)
    .collect::<std::result::Result<Vec<_>, _>>()
    .map_err(|e| invalid(&e.to_string()))?;
    EventBuilder::new(Kind::Custom(45011), "")
        .tags(tags)
        .sign_with_keys(keys)
        .map_err(|e| invalid(&e.to_string()))
}

impl Db {
    /// Check the durable acceptance ledger, which survives redaction and retention.
    ///
    /// Scope: any community scope (lookup by artifact or event id). The caller
    /// passes the most specific scope it knows; this is a remaining cross-scope
    /// query.
    pub async fn artifact_accepted(&self, scope: Scope, id: &[u8]) -> Result<bool> {
        let community = scope.community_key()?;
        let mut conn = crate::observability::acquire_writer(
            &self.pool,
            crate::observability::WriterOperation::EventWrite,
        )
        .await?;
        Ok(sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM artifact_revisions WHERE community_id=$1 AND event_id=$2)",
        )
        .bind(community.as_uuid())
        .bind(id)
        .fetch_one(&mut *conn)
        .await?)
    }

    /// Estiva: how many artifacts are homed in `channel`, deleted ones included
    /// (a restore needs its home) and retired ones not (their current revision
    /// was redacted, so nothing shows them). A Folder delete is refused while
    /// this is above zero.
    pub async fn count_artifacts_homed_in(
        &self,
        community: CommunityId,
        channel: Uuid,
    ) -> Result<i64> {
        let mut conn = crate::observability::acquire_writer(
            &self.pool,
            crate::observability::WriterOperation::EventWrite,
        )
        .await?;
        Ok(sqlx::query_scalar(
            "SELECT count(*) FROM artifact_heads a JOIN events e ON e.community_id=a.community_id AND e.id=a.event_id \
             WHERE a.community_id=$1 AND a.channel_id=$2 AND e.deleted_at IS NULL",
        )
        .bind(community.as_uuid())
        .bind(channel)
        .fetch_one(&mut *conn)
        .await?)
    }

    /// Current home channel, read before authorizing a move's source.
    ///
    /// Scope: any community scope (lookup by artifact or event id). The caller
    /// passes the most specific scope it knows; this is a remaining cross-scope
    /// query.
    pub async fn artifact_home(&self, scope: Scope, artifact: Uuid) -> Result<Option<Uuid>> {
        let community = scope.community_key()?;
        let mut conn = crate::observability::acquire_writer(
            &self.pool,
            crate::observability::WriterOperation::EventWrite,
        )
        .await?;
        Ok(sqlx::query_scalar(
            "SELECT channel_id FROM artifact_heads WHERE community_id=$1 AND artifact_id=$2",
        )
        .bind(community.as_uuid())
        .bind(artifact)
        .fetch_optional(&mut *conn)
        .await?)
    }

    /// Atomically compare the expected head, store the full revision, advance
    /// the head, and on a move store the source removal. `authorized_source` is
    /// the move source the caller authorized; a head that has since moved elsewhere
    /// conflicts. Relay keys only sign removals.
    ///
    /// Scope: [`Scope::Channel`] of the artifact's home, `env.home`; any other
    /// channel is rejected. A move also writes the source channel, so this is
    /// a remaining cross-scope write.
    pub async fn accept_artifact(
        &self,
        scope: Scope,
        event: &Event,
        env: &ArtifactEnvelope,
        authorized_source: Option<Uuid>,
        relay_keys: &Keys,
    ) -> Result<ArtifactOutcome> {
        let (community, home) = scope.channel_key()?;
        if home != env.home {
            return Err(invalid("artifact scope is not the artifact home channel"));
        }
        let mut tx = self
            .begin_event_write_transaction(crate::WriteScope::Channel(community, home))
            .await?;
        sqlx::query("SET LOCAL statement_timeout='5s'")
            .execute(tx.conn())
            .await?;
        // A coordinate lock handles the missing-row create race as well as edits.
        lock_identity(tx.conn(), community, &env.id.to_string()).await?;
        let duplicate: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM artifact_revisions WHERE community_id=$1 AND event_id=$2)",
        )
        .bind(community.as_uuid())
        .bind(event.id.as_bytes().as_slice())
        .fetch_one(tx.conn())
        .await?;
        if duplicate {
            return Ok(ArtifactOutcome::Duplicate);
        }
        let head = sqlx::query(
            "SELECT event_id,channel_id,artifact_type,root,deleted FROM artifact_heads WHERE community_id=$1 AND artifact_id=$2 FOR UPDATE",
        )
        .bind(community.as_uuid())
        .bind(env.id)
        .fetch_optional(tx.conn())
        .await?;
        let source = head.as_ref().map(|h| h.get::<Uuid, _>("channel_id"));
        let old_root = head
            .as_ref()
            .and_then(|h| h.get::<Option<Vec<u8>>, _>("root"));
        match (&head, env.op) {
            (Some(_), ArtifactOp::Create) => return Ok(ArtifactOutcome::Conflict(IDENTITY_TAKEN)),
            (None, ArtifactOp::Create) => {
                if id_held_outside_artifacts(tx.conn(), community, env.id).await? {
                    return Ok(ArtifactOutcome::Conflict(IDENTITY_TAKEN));
                }
            }
            (None, _) => return Ok(ArtifactOutcome::Conflict(HEAD_UNAVAILABLE)),
            // The caller authorized writes only in `h`, or for a move in the
            // source it read before this transaction. A head anywhere else
            // answers like a missing one, before any check that describes it.
            (Some(_), op)
                if source
                    != match op {
                        ArtifactOp::Move => authorized_source,
                        _ => Some(env.home),
                    } =>
            {
                return Ok(ArtifactOutcome::Conflict(HEAD_UNAVAILABLE))
            }
            (Some(head), op) => {
                let current: Vec<u8> = head.get("event_id");
                if env.prev.as_deref() != Some(current.as_slice()) {
                    return Ok(ArtifactOutcome::Conflict("artifact head changed"));
                }
                if env.artifact_type != head.get::<String, _>("artifact_type") {
                    return Ok(ArtifactOutcome::Rejected("artifact type is immutable"));
                }
                if head.get::<bool, _>("deleted") != (op == ArtifactOp::Restore) {
                    return Ok(ArtifactOutcome::Rejected(
                        "deleted artifacts require restore; live artifacts cannot restore",
                    ));
                }
                if (op == ArtifactOp::Move) != (source != Some(env.home)) {
                    return Ok(ArtifactOutcome::Rejected(
                        "only move changes home and move must change home",
                    ));
                }
                if op == ArtifactOp::Delete && env.root != old_root {
                    return Ok(ArtifactOutcome::Rejected("delete preserves root"));
                }
            }
        }
        if head.is_none() || env.root != old_root || source != Some(env.home) {
            if let Some(root) = &env.root {
                let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM events WHERE community_id=$1 AND id=$2 AND channel_id=$3 AND deleted_at IS NULL AND kind IN (9,40002,45001,45003))")
                    .bind(community.as_uuid()).bind(root).bind(env.home).fetch_one(tx.conn()).await?;
                if !exists {
                    return Ok(ArtifactOutcome::Rejected(
                        "root must be an existing conversation anchor in home",
                    ));
                }
            }
        }
        sqlx::query(
            "INSERT INTO artifact_revisions (community_id,event_id,artifact_id,source_channel_id,modified_at) VALUES ($1,$2,$3,$4,clock_timestamp())",
        )
        .bind(community.as_uuid())
        .bind(event.id.as_bytes().as_slice())
        .bind(env.id)
        .bind(if env.op == ArtifactOp::Move { source } else { None })
        .execute(tx.conn())
        .await?;
        sqlx::query("INSERT INTO artifact_heads (community_id,artifact_id,event_id,channel_id,artifact_type,root,deleted,modified_at) VALUES ($1,$2,$3,$4,$5,$6,$7,clock_timestamp()) ON CONFLICT (community_id,artifact_id) DO UPDATE SET event_id=EXCLUDED.event_id,channel_id=EXCLUDED.channel_id,root=EXCLUDED.root,deleted=EXCLUDED.deleted,modified_at=clock_timestamp()")
            .bind(community.as_uuid()).bind(env.id).bind(event.id.as_bytes().as_slice()).bind(env.home).bind(&env.artifact_type).bind(&env.root).bind(env.op == ArtifactOp::Delete).execute(tx.conn()).await?;
        let (stored, _) =
            crate::event::insert_event_in_transaction(&mut tx, event, Some(env.home)).await?;
        crate::insert_mentions_in_transaction(&mut tx, event, Some(env.home)).await?;
        let mut accepted = vec![stored];
        if let (ArtifactOp::Move, Some(source), Some(prev)) = (env.op, source, &env.prev) {
            let removal = removal_marker(relay_keys, env.id, source, prev)?;
            let (stored, _) =
                crate::event::insert_event_in_transaction(&mut tx, &removal, Some(source)).await?;
            accepted.push(stored);
        }
        tx.commit().await?;
        Ok(ArtifactOutcome::Accepted(accepted))
    }
}
