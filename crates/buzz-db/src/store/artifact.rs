//! NIP-AR atomic artifact acceptance. Payloads remain opaque signed events.
//!
//! Channel write permission is checked by the relay's ordinary ingest gates
//! before this transaction; here the relay only serializes each identity and
//! compares the expected head.
use crate::{Db, DbError, Result};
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

/// Old-shape file kinds whose `d` a new artifact may not take: a Peek topic, a
/// Leaf document, a project and an issue, any author, deleted ones included.
pub(crate) const OLD_FILE_KINDS: [i32; 4] = [
    buzz_core::kind::KIND_FILE as i32,
    buzz_core::kind::KIND_DOCUMENT as i32,
    buzz_core::kind::KIND_LL_PROJECT as i32,
    buzz_core::kind::KIND_LL_ISSUE as i32,
];

/// Lock `id` the way [`Db::accept_artifact`] locks an artifact's identity, so a
/// channel and an artifact are never created on one id at once, then say
/// whether an artifact holds it, deleted or retired included (a head stays
/// after both). A channel create calls this inside its own transaction.
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-files-id-is-unique-across-every-kind.md
pub(crate) async fn lock_id_held_by_artifact(
    conn: &mut sqlx::PgConnection,
    community: CommunityId,
    id: Uuid,
) -> Result<bool> {
    lock_identity(conn, community, id).await?;
    Ok(sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM artifact_heads WHERE community_id=$1 AND artifact_id=$2)",
    )
    .bind(community.as_uuid())
    .bind(id)
    .fetch_one(conn)
    .await?)
}

async fn lock_identity(
    conn: &mut sqlx::PgConnection,
    community: CommunityId,
    id: Uuid,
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
    pub async fn artifact_accepted(&self, community: CommunityId, id: &[u8]) -> Result<bool> {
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
    pub async fn artifact_home(
        &self,
        community: CommunityId,
        artifact: Uuid,
    ) -> Result<Option<Uuid>> {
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
    pub async fn accept_artifact(
        &self,
        community: CommunityId,
        event: &Event,
        env: &ArtifactEnvelope,
        authorized_source: Option<Uuid>,
        relay_keys: &Keys,
    ) -> Result<ArtifactOutcome> {
        let mut tx = self.begin_event_write_transaction(community).await?;
        sqlx::query("SET LOCAL statement_timeout='5s'")
            .execute(tx.conn())
            .await?;
        // A coordinate lock handles the missing-row create race as well as edits.
        lock_identity(tx.conn(), community, env.id).await?;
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
            "INSERT INTO artifact_revisions (community_id,event_id,artifact_id) VALUES ($1,$2,$3)",
        )
        .bind(community.as_uuid())
        .bind(event.id.as_bytes().as_slice())
        .bind(env.id)
        .execute(tx.conn())
        .await?;
        // Estiva: the head carries the words of this save and no other, so a
        // search never finds a file by an old version's words (SPEC §5.2).
        // why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/every-file-is-an-artifact-the-relay-keeps-in-order.md
        let words = buzz_core::artifact_search::search_fields(event, env);
        sqlx::query(
            "INSERT INTO artifact_heads (community_id,artifact_id,event_id,channel_id,artifact_type,root,deleted,search_tsv,search_text) \
             SELECT $1,$2,$3,$4,$5,$6,$7, \
               CASE WHEN $8 THEN setweight(to_tsvector('simple',$9),'A') || setweight(to_tsvector('simple',$10),'B') \
                 || setweight(to_tsvector('simple',$11),'C') || setweight(to_tsvector('simple',$12),'D') END, \
               CASE WHEN $8 THEN $12 END \
             ON CONFLICT (community_id,artifact_id) DO UPDATE SET event_id=EXCLUDED.event_id,channel_id=EXCLUDED.channel_id,root=EXCLUDED.root,deleted=EXCLUDED.deleted,search_tsv=EXCLUDED.search_tsv,search_text=EXCLUDED.search_text",
        )
        .bind(community.as_uuid())
        .bind(env.id)
        .bind(event.id.as_bytes().as_slice())
        .bind(env.home)
        .bind(&env.artifact_type)
        .bind(&env.root)
        .bind(env.op == ArtifactOp::Delete)
        .bind(words.is_some())
        .bind(words.as_ref().map_or("", |w| w.title.as_str()))
        .bind(words.as_ref().map_or("", |w| w.summary.as_str()))
        .bind(words.as_ref().map_or("", |w| w.key.as_str()))
        .bind(words.as_ref().map_or("", |w| w.text.as_str()))
        .execute(tx.conn())
        .await?;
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
