//! Estiva: the workspace's Company Folder (SPEC §3.4). The relay marks one
//! Folder per workspace in its `kind:39000` and keeps it for good: made when a
//! workspace is set up, or marked once by the operator on a workspace that
//! predates the mark. The mark never moves and is never cleared.
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/every-workspace-has-one-company-folder-the-relay-marks-and-keeps.md

use sqlx::PgConnection;
use uuid::Uuid;

use crate::error::{DbError, Result};
use crate::{CommunityTx, Db};
use buzz_core::{CommunityId, StoredEvent};
use buzz_datastore_tracing::datastore_span;

/// "In the company" of `$1`, for the key `$k` (bytes): a workspace member that
/// is not a service, or an agent whose owner is one (SPEC §3.4). Shared by the
/// roster sync and the Company team's refusals, as a literal for sqlx's audit.
macro_rules! in_company {
    ($k:literal) => {
        concat!(
            "(EXISTS (SELECT 1 FROM relay_members rm WHERE rm.community_id = $1 \
               AND NOT rm.service AND rm.pubkey = encode(",
            $k,
            ", 'hex')) OR EXISTS (SELECT 1 FROM users u JOIN relay_members ro \
               ON ro.community_id = u.community_id AND NOT ro.service \
               AND ro.pubkey = encode(u.agent_owner_pubkey, 'hex') \
               WHERE u.community_id = $1 AND u.pubkey = ",
            $k,
            "))"
        )
    };
}

/// Keep the Company team's roster equal to everyone in the company, in the
/// caller's transaction (SPEC §3.4).
///
/// Every workspace member that is not a service, and is not on the roster, is
/// put on it with a `kind:9000` the relay signs and stores; everyone on the
/// roster who is no longer in the company is taken off with a `kind:9001`.
/// A person's own agent (a key the relay holds an owner for) is never put on,
/// even one that is a workspace member itself: it stands where its person
/// stands (SPEC §3.3, §3.4). A workspace with no Company team is left alone.
/// Returns the stored commands, for the relay to fan out and to republish the
/// team's `kind:39002` after commit.
///
/// Takes the team's membership lock, so call it before the `kind:13534` list
/// lock, which comes last.
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/everyone-in-the-company-is-on-the-company-teams-list-and-the-relay-keeps-it.md
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-service-key-is-let-in-but-is-not-in-the-company.md
pub(crate) async fn sync_company_roster(
    tx: &mut CommunityTx,
    relay_keypair: &nostr::Keys,
) -> Result<Vec<StoredEvent>> {
    let community = tx.community();
    let channel: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM channels WHERE community_id = $1 AND company AND deleted_at IS NULL",
    )
    .bind(community.as_uuid())
    .fetch_optional(tx.conn())
    .await?;
    let Some(channel) = channel else {
        return Ok(Vec::new());
    };
    crate::channel_members::acquire_channel_membership_lock(tx.conn(), community, channel).await?;

    // scope-lint: roster: anyone with an active row, a writer included, is already in
    let newcomers: Vec<String> = sqlx::query_scalar(
        "SELECT rm.pubkey FROM relay_members rm \
         WHERE rm.community_id = $1 AND NOT rm.service AND NOT EXISTS ( \
           SELECT 1 FROM channel_members cm WHERE cm.community_id = $1 AND cm.channel_id = $2 \
           AND cm.removed_at IS NULL AND encode(cm.pubkey, 'hex') = rm.pubkey) \
         AND NOT EXISTS (SELECT 1 FROM users ag WHERE ag.community_id = $1 \
           AND encode(ag.pubkey, 'hex') = rm.pubkey AND ag.agent_owner_pubkey IS NOT NULL) \
         ORDER BY rm.created_at ASC, rm.pubkey ASC",
    )
    .bind(community.as_uuid())
    .bind(channel)
    .fetch_all(tx.conn())
    .await?;
    // scope-lint: manual: in_company! binds community_id = $1 in both arms
    let leaving: Vec<(Vec<u8>, bool)> = sqlx::query_as(concat!(
        "SELECT cm.pubkey, cm.role = 'owner' FROM channel_members cm \
         WHERE cm.community_id = $1 AND cm.channel_id = $2 AND cm.removed_at IS NULL AND NOT ",
        in_company!("cm.pubkey"),
        " ORDER BY cm.pubkey"
    ))
    .bind(community.as_uuid())
    .bind(channel)
    .fetch_all(tx.conn())
    .await?;
    // The team's last owner stays, so the Company team is never left with
    // nobody who can rename it or give its roles (project Later list): when
    // every owner is leaving, the first of them is kept.
    let owners: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM channel_members WHERE community_id = $1 AND channel_id = $2 \
         AND removed_at IS NULL AND role = 'owner'",
    )
    .bind(community.as_uuid())
    .bind(channel)
    .fetch_one(tx.conn())
    .await?;
    let owners_leaving = leaving.iter().filter(|(_, owner)| *owner).count() as i64;
    let mut keep_an_owner = owners_leaving > 0 && owners_leaving == owners;
    let departed: Vec<Vec<u8>> = leaving
        .into_iter()
        .filter(|(_, owner)| !(*owner && std::mem::take(&mut keep_an_owner)))
        .map(|(pubkey, _)| pubkey)
        .collect();

    let relay = relay_keypair.public_key().to_bytes();
    let mut stored = Vec::with_capacity(newcomers.len() + departed.len());
    for pubkey in newcomers {
        let Ok(bytes) = hex::decode(&pubkey) else {
            // Not a key a client can sign with; nothing to put on.
            tracing::warn!(%pubkey, "workspace member is not a hex pubkey; left off the Company team");
            continue;
        };
        sqlx::query(
            "INSERT INTO channel_members (community_id, channel_id, pubkey, role, invited_by) \
             VALUES ($1, $2, $3, 'member', $4) \
             ON CONFLICT (community_id, channel_id, pubkey) DO UPDATE SET \
               role = 'member', invited_by = EXCLUDED.invited_by, joined_at = NOW(), \
               sync_modified_at = CASE WHEN channel_members.removed_at IS NOT NULL \
                 THEN clock_timestamp() ELSE channel_members.sync_modified_at END, \
               removed_at = NULL, removed_by = NULL",
        )
        .bind(community.as_uuid())
        .bind(channel)
        .bind(&bytes)
        .bind(relay.as_slice())
        .execute(tx.conn())
        .await?;
        stored.push(store_roster_command(tx, relay_keypair, 9000, channel, &pubkey).await?);
    }
    for bytes in departed {
        sqlx::query(
            "UPDATE channel_members SET removed_at = clock_timestamp(), \
               sync_modified_at = clock_timestamp(), removed_by = $4 \
             WHERE community_id = $1 AND channel_id = $2 AND pubkey = $3",
        )
        .bind(community.as_uuid())
        .bind(channel)
        .bind(&bytes)
        .bind(relay.as_slice())
        .execute(tx.conn())
        .await?;
        stored.push(
            store_roster_command(tx, relay_keypair, 9001, channel, &hex::encode(&bytes)).await?,
        );
    }
    Ok(stored)
}

/// Sign and store the relay's own `kind:9000` / `kind:9001` on the Company
/// team, so a reader dates a member's start from it (SPEC §11.8).
async fn store_roster_command(
    tx: &mut CommunityTx,
    relay_keypair: &nostr::Keys,
    kind: u16,
    channel: Uuid,
    pubkey: &str,
) -> Result<StoredEvent> {
    use nostr::{EventBuilder, Kind, Tag};
    let tag = |parts: [&str; 2]| {
        Tag::parse(parts).map_err(|e| DbError::InvalidData(format!("failed to build tag: {e}")))
    };
    let event = EventBuilder::new(Kind::Custom(kind), "")
        .tags([tag(["h", &channel.to_string()])?, tag(["p", pubkey])?])
        .sign_with_keys(relay_keypair)
        .map_err(|e| DbError::InvalidData(format!("failed to sign kind:{kind}: {e}")))?;
    let (stored, _) = crate::event::insert_event_in_transaction(tx, &event, Some(channel)).await?;
    Ok(stored)
}

/// Keep the Company team's roster on its own, outside any workspace change:
/// the relay's startup reconcile, which is also the upgrade's backfill.
pub async fn reconcile_company_roster(
    pool: &sqlx::PgPool,
    community: CommunityId,
    relay_keypair: &nostr::Keys,
) -> Result<Vec<StoredEvent>> {
    let mut tx = crate::begin_community_write_transaction(
        pool,
        community,
        crate::observability::WriterOperation::Authorization,
    )
    .await?;
    let stored = sync_company_roster(&mut tx, relay_keypair).await?;
    tx.commit().await?;
    Ok(stored)
}

/// Whether `pubkey` (hex) is in the company: a workspace member that is not a
/// service, or an agent whose owner is one (SPEC §3.4).
pub async fn is_in_company(
    pool: &sqlx::PgPool,
    community: CommunityId,
    pubkey: &str,
) -> Result<bool> {
    let Ok(bytes) = hex::decode(pubkey) else {
        return Ok(false);
    };
    let mut connection = crate::observability::acquire_writer(
        pool,
        crate::observability::WriterOperation::Authorization,
    )
    .await?;
    // scope-lint: manual: in_company! binds community_id = $1 in both arms
    Ok(sqlx::query_scalar(concat!("SELECT ", in_company!("$2")))
        .bind(community.as_uuid())
        .bind(bytes)
        .fetch_one(&mut *connection)
        .await?)
}

/// The name a workspace's Company Folder is born with. Its owners and admins
/// may rename it.
pub const COMPANY_FOLDER_NAME: &str = "Company";

/// What [`Db::mark_company_folder`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompanyMark {
    /// The Folder is now the Company Folder.
    Marked,
    /// The Folder already was.
    Kept,
    /// Another Folder is; the mark never moves.
    Elsewhere(Uuid),
    /// The Folder cannot be marked: it is not an open, live stream here.
    Ineligible,
}

/// Create the Company Folder of a workspace being set up, in its transaction:
/// an open stream owned by the workspace's owner, marked. The caller emits
/// its relay-signed state once the workspace is committed.
pub(crate) async fn insert_company_folder(
    conn: &mut PgConnection,
    community: Uuid,
    owner: &[u8],
) -> Result<Uuid> {
    if owner.len() != 32 {
        return Err(DbError::InvalidData(format!(
            "pubkey must be 32 bytes, got {}",
            owner.len()
        )));
    }
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO channels (id, community_id, name, channel_type, visibility, created_by, company) \
         VALUES ($1, $2, $3, 'stream', 'open', $4, TRUE)",
    )
    .bind(id)
    .bind(community)
    .bind(COMPANY_FOLDER_NAME)
    .bind(owner)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "INSERT INTO channel_members (community_id, channel_id, pubkey, role, invited_by) \
         VALUES ($1, $2, $3, 'owner', $3)",
    )
    .bind(community)
    .bind(id)
    .bind(owner)
    .execute(&mut *conn)
    .await?;
    Ok(id)
}

impl Db {
    /// Keep the Company team's roster on its own (startup reconcile, SPEC §3.4).
    pub async fn reconcile_company_roster(
        &self,
        community: CommunityId,
        relay_keypair: &nostr::Keys,
    ) -> Result<Vec<StoredEvent>> {
        reconcile_company_roster(&self.pool, community, relay_keypair).await
    }

    /// Whether `pubkey` (hex) is a workspace member marked a service, which is
    /// on no team (SPEC §3.4).
    pub async fn is_service(&self, community: CommunityId, pubkey: &str) -> Result<bool> {
        let mut connection = crate::observability::acquire_writer(
            &self.pool,
            crate::observability::WriterOperation::Authorization,
        )
        .await?;
        Ok(sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM relay_members \
             WHERE community_id = $1 AND pubkey = $2 AND service)",
        )
        .bind(community.as_uuid())
        .bind(pubkey.to_ascii_lowercase())
        .fetch_one(&mut *connection)
        .await?)
    }

    /// Whether `pubkey` (hex) is in the company (SPEC §3.4).
    pub async fn is_in_company(&self, community: CommunityId, pubkey: &str) -> Result<bool> {
        is_in_company(&self.pool, community, pubkey).await
    }

    /// The workspace's Company Folder, if one is marked.
    #[datastore_span(name = "company_folder", system = "postgresql")]
    pub async fn company_folder(&self, community: CommunityId) -> Result<Option<Uuid>> {
        let mut conn = crate::observability::acquire_writer(
            &self.pool,
            crate::observability::WriterOperation::EventWrite,
        )
        .await?;
        Ok(sqlx::query_scalar(
            "SELECT id FROM channels WHERE community_id = $1 AND company AND deleted_at IS NULL",
        )
        .bind(community.as_uuid())
        .fetch_optional(&mut *conn)
        .await?)
    }

    /// Mark `channel` as the workspace's Company Folder, when none is marked
    /// and it is an open stream with no TTL, neither archived nor deleted. The caller has
    /// checked that it has its relay-signed `kind:30890`.
    #[datastore_span(name = "mark_company_folder", system = "postgresql")]
    pub async fn mark_company_folder(
        &self,
        community: CommunityId,
        channel: Uuid,
    ) -> Result<CompanyMark> {
        let mut tx = crate::begin_community_write_transaction(
            &self.pool,
            community,
            crate::observability::WriterOperation::EventWrite,
        )
        .await?;
        let marked: Option<Uuid> = sqlx::query_scalar(
            "SELECT id FROM channels WHERE community_id = $1 AND company FOR UPDATE",
        )
        .bind(community.as_uuid())
        .fetch_optional(tx.conn())
        .await?;
        if let Some(marked) = marked {
            tx.rollback().await?;
            return Ok(if marked == channel {
                CompanyMark::Kept
            } else {
                CompanyMark::Elsewhere(marked)
            });
        }
        let updated = sqlx::query(
            "UPDATE channels SET company = TRUE \
             WHERE community_id = $1 AND id = $2 \
               AND channel_type = 'stream' AND visibility = 'open' \
               AND ttl_seconds IS NULL \
               AND archived_at IS NULL AND deleted_at IS NULL",
        )
        .bind(community.as_uuid())
        .bind(channel)
        .execute(tx.conn())
        .await?
        .rows_affected();
        if updated == 0 {
            tx.rollback().await?;
            return Ok(CompanyMark::Ineligible);
        }
        tx.commit().await?;
        Ok(CompanyMark::Marked)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::community::CreateCommunityWithOwnerResult;

    /// A workspace is set up with its Company Folder; the mark never moves,
    /// and the store refuses to archive or delete the Folder.
    #[tokio::test]
    #[ignore = "requires Postgres"]
    async fn a_workspace_is_born_with_its_company_folder_and_keeps_it() {
        let pool = sqlx::PgPool::connect(&crate::test_support::database_url())
            .await
            .expect("connect to test DB");
        let db = Db::from_pool(pool.clone());
        let host = format!("company-{}.example", Uuid::new_v4().simple());
        let owner = nostr::Keys::generate();
        let write = db
            .create_community_with_owner(
                crate::Scope::Fleet,
                &host,
                &owner.public_key().to_hex(),
                &nostr::Keys::generate(),
            )
            .await
            .expect("create community");
        let CreateCommunityWithOwnerResult::Created(created) = write.outcome else {
            panic!("expected a new community");
        };
        let community = created.id;

        let folder = db
            .company_folder(community)
            .await
            .unwrap()
            .expect("a Company Folder from the start");
        let channel = db.get_channel(crate::Scope::Channel(community, folder)).await.unwrap();
        assert!(channel.company);
        assert_eq!(
            (
                channel.name.as_str(),
                channel.channel_type.as_str(),
                channel.visibility.as_str()
            ),
            (COMPANY_FOLDER_NAME, "stream", "open")
        );
        assert_eq!(channel.created_by, owner.public_key().to_bytes().to_vec());
        let role = db
            .get_member_role(crate::Scope::Channel(community, folder), &owner.public_key().to_bytes())
            .await
            .unwrap();
        assert_eq!(role.as_deref(), Some("owner"));
        let tags = crate::channel::group_metadata_tags(&channel, &[]);
        assert!(tags.contains(&vec!["company".to_string()]));

        // The mark never moves, and naming it again keeps it.
        let other = db
            .create_channel(crate::Scope::Home(community),
                "Other",
                crate::channel::ChannelType::Stream,
                crate::channel::ChannelVisibility::Open,
                None,
                &owner.public_key().to_bytes(),
                None,
            )
            .await
            .unwrap();
        assert_eq!(
            db.mark_company_folder(community, other.id).await.unwrap(),
            CompanyMark::Elsewhere(folder)
        );
        assert_eq!(
            db.mark_company_folder(community, folder).await.unwrap(),
            CompanyMark::Kept
        );
        assert!(!db.get_channel(crate::Scope::Channel(community, other.id)).await.unwrap().company);

        // The store's backstop: never archived, deleted, private or ephemeral.
        let owner_key = owner.public_key().to_bytes();
        let update = |updates| {
            db.update_channel(crate::Scope::Channel(community, folder), updates, &owner_key)
        };
        for result in [
            db.archive_channel(crate::Scope::Channel(community, folder)).await,
            db.soft_delete_channel(crate::Scope::Channel(community, folder)).await.map(|_| ()),
            update(crate::channel::ChannelUpdate {
                visibility: Some("private".into()),
                ..Default::default()
            })
            .await
            .map(|_| ()),
            update(crate::channel::ChannelUpdate {
                ttl_seconds: Some(Some(3600)),
                ..Default::default()
            })
            .await
            .map(|_| ()),
        ] {
            assert!(
                matches!(&result, Err(DbError::AccessDenied(r)) if *r == crate::channel::company_folder_kept()),
                "{result:?}"
            );
        }
        assert!(db.archive_channel(crate::Scope::Channel(community, other.id)).await.is_ok());
        let renamed = update(crate::channel::ChannelUpdate {
            name: Some("Estiva HQ".into()),
            ..Default::default()
        })
        .await
        .unwrap();
        assert!(renamed.company && renamed.visibility == "open" && renamed.ttl_seconds.is_none());
    }

    /// A workspace that predates the mark has none until the operator names
    /// one, which must be an open, live stream.
    #[tokio::test]
    #[ignore = "requires Postgres"]
    async fn an_older_workspace_is_marked_once_on_an_open_stream() {
        let pool = sqlx::PgPool::connect(&crate::test_support::database_url())
            .await
            .expect("connect to test DB");
        let db = Db::from_pool(pool.clone());
        let host = format!("company-old-{}.example", Uuid::new_v4().simple());
        let community = db.ensure_configured_community(crate::Scope::Fleet, &host).await.unwrap().id;
        assert_eq!(db.company_folder(community).await.unwrap(), None);
        let owner = nostr::Keys::generate().public_key().to_bytes();
        let open = crate::channel::ChannelVisibility::Open;
        let create = |name: &'static str, channel_type, visibility, ttl| {
            db.create_channel(crate::Scope::Home(community), name, channel_type, visibility, None, &owner, ttl)
        };
        let stream = crate::channel::ChannelType::Stream;
        let private = create(
            "Private",
            stream,
            crate::channel::ChannelVisibility::Private,
            None,
        )
        .await
        .unwrap();
        let forum = create("Forum", crate::channel::ChannelType::Forum, open, None)
            .await
            .unwrap();
        let dm = create("Dm", crate::channel::ChannelType::Dm, open, None)
            .await
            .unwrap();
        let ephemeral = create("Ephemeral", stream, open, Some(3600)).await.unwrap();
        let archived = create("Archived", stream, open, None).await.unwrap();
        db.archive_channel(crate::Scope::Channel(community, archived.id)).await.unwrap();
        let deleted = create("Deleted", stream, open, None).await.unwrap();
        db.soft_delete_channel(crate::Scope::Channel(community, deleted.id)).await.unwrap();
        let hq = create("HQ", stream, open, None).await.unwrap();
        for id in [
            private.id,
            forum.id,
            dm.id,
            ephemeral.id,
            archived.id,
            deleted.id,
            Uuid::new_v4(),
        ] {
            assert_eq!(
                db.mark_company_folder(community, id).await.unwrap(),
                CompanyMark::Ineligible,
                "{id}"
            );
        }
        assert_eq!(
            db.mark_company_folder(community, hq.id).await.unwrap(),
            CompanyMark::Marked
        );
        assert_eq!(db.company_folder(community).await.unwrap(), Some(hq.id));
    }
}
