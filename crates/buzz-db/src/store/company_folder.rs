//! Estiva: the workspace's Company Folder (SPEC §3.4). The relay marks one
//! Folder per workspace in its `kind:39000` and keeps it for good: made when a
//! workspace is set up, or marked once by the operator on a workspace that
//! predates the mark. The mark never moves and is never cleared.
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/every-workspace-has-one-company-folder-the-relay-marks-and-keeps.md

use sqlx::PgConnection;
use uuid::Uuid;

use crate::error::{DbError, Result};
use crate::Db;
use buzz_core::CommunityId;
use buzz_datastore_tracing::datastore_span;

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
        let channel = db.get_channel(community, folder).await.unwrap();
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
            .get_member_role(community, folder, &owner.public_key().to_bytes())
            .await
            .unwrap();
        assert_eq!(role.as_deref(), Some("owner"));
        let tags = crate::channel::group_metadata_tags(&channel, &[]);
        assert!(tags.contains(&vec!["company".to_string()]));

        // The mark never moves, and naming it again keeps it.
        let other = db
            .create_channel(
                community,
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
        assert!(!db.get_channel(community, other.id).await.unwrap().company);

        // The store's backstop: never archived, deleted, private or ephemeral.
        let update = |updates| db.update_channel(community, folder, updates);
        for result in [
            db.archive_channel(community, folder).await,
            db.soft_delete_channel(community, folder).await.map(|_| ()),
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
                matches!(&result, Err(DbError::AccessDenied(r)) if r == crate::channel::COMPANY_FOLDER_KEPT),
                "{result:?}"
            );
        }
        assert!(db.archive_channel(community, other.id).await.is_ok());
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
        let community = db.ensure_configured_community(&host).await.unwrap().id;
        assert_eq!(db.company_folder(community).await.unwrap(), None);
        let owner = nostr::Keys::generate().public_key().to_bytes();
        let open = crate::channel::ChannelVisibility::Open;
        let create = |name: &'static str, channel_type, visibility, ttl| {
            db.create_channel(community, name, channel_type, visibility, None, &owner, ttl)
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
        db.archive_channel(community, archived.id).await.unwrap();
        let deleted = create("Deleted", stream, open, None).await.unwrap();
        db.soft_delete_channel(community, deleted.id).await.unwrap();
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
