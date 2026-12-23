//! NIP-29 and NIP-25 side-effect handlers.

use buzz_db::Scope;
use std::sync::Arc;

use nostr::{Event, EventBuilder, Kind, Tag};
use tracing::{error, info, warn};
use uuid::Uuid;

use buzz_core::kind::{
    event_kind_u32, is_parameterized_replaceable, AUTHOR_ONLY_KINDS, KIND_AGENT_PROFILE,
    KIND_DM_VISIBILITY, KIND_FOLDER_COMMAND, KIND_FOLDER_STATE, KIND_GIT_REPO_ANNOUNCEMENT,
    KIND_IA_ARCHIVED, KIND_IA_ARCHIVED_LIST, KIND_IA_UNARCHIVED, KIND_MEMBER_ADDED_NOTIFICATION,
    KIND_MEMBER_REMOVED_NOTIFICATION, KIND_NIP29_GROUP_ADMINS, KIND_NIP29_GROUP_MEMBERS,
    KIND_NIP29_GROUP_METADATA, KIND_NIP43_MEMBERSHIP_LIST, KIND_REACTION, KIND_THREAD_SUMMARY,
    KIND_VERIFIED_PROFILE,
};
use buzz_core::refusal::Code;
use buzz_core::StoredEvent;
use buzz_db::channel::{group_members_tags, MemberRecord, MemberRole};

use super::channel_authz::{self, ChannelAuthzError, PutUserDecision, RemoveOtherDecision};
use super::event::dispatch_persistent_event;
use crate::protocol::RelayMessage;
use crate::state::AppState;
use buzz_core::tenant::TenantContext;
use buzz_pubsub::EventTopic;

/// Estiva: a read whose scope is its own query's ([`EventQuery::scope`]), for
/// the fork's queries that read one channel, or the home, by construction.
///
/// [`EventQuery::scope`]: buzz_db::event::EventQuery::scope
async fn query_in_own_scope(
    db: &buzz_db::Db,
    query: &buzz_db::event::EventQuery,
) -> buzz_db::Result<Vec<buzz_core::StoredEvent>> {
    db.query_events(query.scope(), query).await
}

/// [`query_in_own_scope`] on the writer, for a read a write decides on.
async fn query_for_write_in_own_scope(
    db: &buzz_db::Db,
    query: &buzz_db::event::EventQuery,
) -> buzz_db::Result<Vec<buzz_core::StoredEvent>> {
    db.query_events_for_event_write(query.scope(), query).await
}

/// [`query_in_own_scope`], counting.
async fn count_in_own_scope(
    db: &buzz_db::Db,
    query: &buzz_db::event::EventQuery,
) -> buzz_db::Result<i64> {
    db.count_events(query.scope(), query).await
}

/// Check if a kind is an admin kind (9000-9022) that needs pre-storage validation.
pub fn is_admin_kind(kind: u32) -> bool {
    matches!(kind, 9000..=9022)
}

/// Check if a kind triggers side effects after storage.
///
/// NOTE: kind:7 (reaction) is intentionally excluded — dedup and DB writes are
/// handled in `ingest_event()` before storage so we can short-circuit on
/// duplicates without storing the event at all.
pub fn is_side_effect_kind(kind: u32) -> bool {
    matches!(kind, 0 | 5 | 9000..=9022 | KIND_FOLDER_COMMAND | KIND_GIT_REPO_ANNOUNCEMENT | KIND_AGENT_PROFILE | 41001..=41003 | 40099)
}

/// Apply the three live side effects that must follow a successful admin kick:
///
/// 1. `invalidate_membership` — drops the 10 s membership-cache entry on this pod
///    AND publishes a cross-pod `CacheInvalidation::Membership` message so every
///    other relay instance also drops the entry. Subsequent REQ / fan-out
///    `is_member_cached` calls on any pod see the removal immediately.
/// 2. `evict_live_channel_subscriptions` — closes open channel subscriptions for
///    the kicked pubkey **on this pod only**. A session connected to a different
///    pod keeps its inert subscription state, but will not receive messages from
///    this channel: the cross-pod membership invalidation (step 1) ensures that
///    `filter_fanout_by_access` re-checks membership before delivery and denies
///    the removed user on every pod. The same pod-local eviction primitive is
///    used by the remove (kind 9001) and leave (kind 9022) paths; cross-pod
///    remote `CLOSED` frame delivery is not yet implemented (tracked separately).
/// 3. `disable_departed_member_workflows` — durably disables any workflows the
///    kicked user owned in this channel (SEC-006).
///
/// These are identical to what `persist_remove_user` (kind 9001 path) fires after
/// removing a member. Without them a kicked user's live WebSocket session retains
/// full channel access: the `channel_members.removed_at` write is invisible to
/// the running subscription and the membership cache until natural expiry, which
/// is exactly the "kick reported success but user still in channel" symptom.
///
/// # Return value
///
/// Returns `Ok(())` on successful convergence — both after effects committed
/// and after an intentional re-added skip (the kick is still correctly enforced;
/// the membership was legitimately restored). Returns `Err` when fence
/// acquisition, the workflow-disable UPDATE, or the transaction commit fail —
/// the caller must propagate the error rather than finalizing the action as
/// succeeded, so the `mutation_committed` marker remains recoverable for a later
/// retry.
///
/// **Fencing:** eviction and workflow-disable are gated behind a
/// `membership_removal_fence` that acquires the same `pg_advisory_xact_lock` as
/// `add_member` and holds it through both destructive effects. This prevents the
/// window where a concurrent re-add could commit between the `removed_at` check
/// and the effects: any `add_member` either serializes before the fence (the
/// fence then observes `removed_at IS NULL` and skips effects) or waits until
/// after the effects complete (the re-add then succeeds cleanly). Cache
/// invalidation fires unconditionally before the fence — stale-positive is
/// always safe to drop.
///
/// The workflow-disable UPDATE (SEC-006) runs on the fence's own connection
/// via [`buzz_db::channel_members::MembershipRemovalFence::commit_disabling_workflows`]
/// rather than acquiring a second pool connection. This prevents a self-deadlock
/// when N concurrent kicks ≥ pool size: each kick holds one connection while
/// the disable would otherwise wait for a second — a cycle the 3 s acquire
/// timeout would "resolve" by silently skipping the durable revocation.
pub(crate) async fn apply_kick_live_side_effects(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    channel_id: Uuid,
    target_pubkey: &[u8],
) -> Result<(), anyhow::Error> {
    // Cache invalidation is unconditionally safe — drops a stale positive.
    state.invalidate_membership(tenant, channel_id, target_pubkey);

    // Acquire the membership advisory lock and check that the member is still
    // removed. The fence guard keeps the lock alive through eviction and
    // workflow-disable so no concurrent add_member can commit in that window.
    let fence = state
        .db
        .membership_removal_fence(
            Scope::Channel(tenant.community(), channel_id),
            target_pubkey,
        )
        .await
        .map_err(|e| {
            warn!(
                channel = %channel_id,
                target_pubkey = %hex::encode(target_pubkey),
                error = %e,
                "kick live effects: membership_removal_fence failed; \
                 skipping eviction and workflow-disable"
            );
            e
        })?;

    if !fence.still_removed {
        // Member was re-added before this driver acquired the fence.
        // Skip eviction and workflow-disable so the re-add is not undone.
        // This is successful convergence: the kick is enforced; membership was
        // legitimately restored.
        tracing::info!(
            channel = %channel_id,
            target_pubkey = %hex::encode(target_pubkey),
            "kick live effects: member re-added before fence acquired; \
             skipping eviction and workflow-disable"
        );
        return Ok(());
    }

    // Still removed — fire effects while the lock is held.
    // Eviction first (no DB write needed), then commit the fence with the
    // workflow-disable UPDATE on the same connection so no second pool
    // connection is needed (pool-exhaustion deadlock prevention — see module doc).
    evict_live_channel_subscriptions(tenant, state, channel_id, target_pubkey).await;
    match fence
        .commit_disabling_workflows(tenant.community(), channel_id, target_pubkey)
        .await
    {
        Ok(0) => {}
        Ok(n) => {
            tracing::info!(
                channel = %channel_id,
                owner = %hex::encode(target_pubkey),
                disabled = n,
                "Disabled departed member's workflows"
            );
            state
                .workflow_engine
                .invalidate_channel_workflows(tenant.community(), channel_id);
        }
        Err(e) => {
            warn!(
                channel = %channel_id,
                owner = %hex::encode(target_pubkey),
                error = %e,
                "Failed to disable departed member's workflows; \
                 kick live effects returning error so caller can retry"
            );
            // The removal is committed: the agents lose the Folder now, not
            // only once a retry gets past the workflows.
            revoke_owned_agents_channel_access(tenant, state, channel_id, target_pubkey).await;
            return Err(e.into());
        }
    }

    // The removal is committed: refresh the channel's discovery roster, then
    // tell the kicked member, as a kind:9001 removal does. The notice tells a
    // client to re-read that roster, so a failed refresh returns before it and
    // the moderation driver retries the action. A channel deleted since the
    // kick has no roster to refresh: that is convergence, once its discovery
    // is gone. A recovery re-drive repeats both; the refresh is replaceable
    // and a repeated notice is a harmless hint. A failed notice is logged and
    // does not undo the kick.
    if let Err(e) = emit_group_discovery_events(tenant, state, channel_id).await {
        if !matches!(
            e.downcast_ref::<buzz_db::DbError>(),
            Some(buzz_db::DbError::ChannelNotFound(_))
        ) {
            return Err(e);
        }
        state
            .db
            .soft_delete_discovery_events(
                Scope::Channel(tenant.community(), channel_id),
                state.relay_keypair.public_key().as_bytes(),
            )
            .await?;
    }
    if let Err(e) = emit_membership_notification(
        tenant,
        state,
        channel_id,
        target_pubkey,
        state.relay_keypair.public_key().as_bytes(),
        KIND_MEMBER_REMOVED_NOTIFICATION,
    )
    .await
    {
        warn!(channel = %channel_id, error = %e, "membership notification emission failed");
    }
    // After the fence is committed, so its connection is back in the pool.
    revoke_owned_agents_channel_access(tenant, state, channel_id, target_pubkey).await;
    Ok(())
}

/// An agent reaches a Folder through its owner, so when the owner leaves or is
/// removed, each of their agents that is not itself a member loses the Folder
/// at once too: its cached access is dropped on every pod (the owner's own
/// drop leaves the agent's accessible-channels entry for up to 10 s), and its
/// live subscriptions to the Folder are closed (Estiva fd9fd483, security
/// review 3).
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/someone-you-remove-loses-access-at-once.md
async fn revoke_owned_agents_channel_access(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    channel_id: Uuid,
    owner: &[u8],
) {
    let agents = match state
        .db
        .list_agents_for_owner(Scope::Home(tenant.community()), owner)
        .await
    {
        Ok(agents) => agents,
        Err(e) => {
            // Without the list, drop every cached access list in the
            // community: each is re-derived from the database on next use.
            error!(channel = %channel_id, error = %e, "owned-agent lookup failed on removal");
            state.invalidate_all_accessible_channels(tenant);
            return;
        }
    };
    for agent in agents {
        state.invalidate_membership(tenant, channel_id, &agent);
        // A failed check closes the subscriptions anyway: a direct member's
        // client re-subscribes and is let back in. In a team the agent's own
        // row counts for nothing, so it leaves with its person (SPEC §3.3).
        let own_place_counts = matches!(
            state
                .db
                .team_standing(tenant.community(), channel_id, &agent)
                .await,
            Ok(buzz_db::channel_members::TeamStanding::Own)
        );
        let direct_member = own_place_counts
            && state
                .db
                .is_member(Scope::Channel(tenant.community(), channel_id), &agent)
                .await
                .unwrap_or(false);
        if !direct_member {
            evict_live_channel_subscriptions(tenant, state, channel_id, &agent).await;
        }
    }
}

async fn evict_live_channel_subscriptions(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    channel_id: Uuid,
    target_pubkey: &[u8],
) {
    let conn_ids = state
        .conn_manager
        .connection_ids_for_pubkey_in_community(tenant.community(), target_pubkey);

    for conn_id in conn_ids {
        evict_conn_channel_subscriptions(tenant, state, channel_id, conn_id).await;
    }
}

/// Durably disable a departing member's workflows in the channel (SEC-006).
///
/// Used by the inline remove paths (kind 9001 / kind 9022) where the member
/// removal DB write has already committed and the caller does not hold a fence
/// connection. For the fenced kick path (`apply_kick_live_side_effects`) use
/// [`buzz_db::channel_members::MembershipRemovalFence::commit_disabling_workflows`]
/// instead, which runs the UPDATE on the fence's own connection to avoid the
/// pool-exhaustion self-deadlock.
///
/// A workflow runs with its owner's standing authority; once the owner is no
/// longer a member their workflows must stop firing on every path — event
/// triggers, the scheduler, manual triggers, and the webhook endpoint all
/// honor `enabled = FALSE`. The per-fire authority gate in `buzz-workflow` is
/// the fail-closed backstop; this makes the revocation durable and immediately
/// visible.
///
/// Failures are logged, not propagated: membership removal has already been
/// committed, and the per-fire gate still denies a removed owner even if this
/// disable write is lost.
async fn disable_departed_member_workflows(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    channel_id: Uuid,
    target_pubkey: &[u8],
) {
    match state
        .db
        .disable_workflows_for_owner_in_channel(
            Scope::Channel(tenant.community(), channel_id),
            target_pubkey,
        )
        .await
    {
        Ok(0) => {}
        Ok(n) => {
            tracing::info!(
                channel = %channel_id,
                owner = %hex::encode(target_pubkey),
                disabled = n,
                "Disabled departed member's workflows"
            );
            state
                .workflow_engine
                .invalidate_channel_workflows(tenant.community(), channel_id);
        }
        Err(e) => {
            warn!(
                channel = %channel_id,
                owner = %hex::encode(target_pubkey),
                error = %e,
                "Failed to disable departed member's workflows — per-fire authority gate still denies"
            );
        }
    }
}

/// Close every live channel-scoped subscription on `conn_id`, removing them from
/// the connection's local map and sending `CLOSED restricted` for each; a
/// holder that a pending same-ID REQ is replacing is only retired. Runs
/// under the connection's lifecycle lock so a concurrent same-ID claim is
/// either fully before (and revoked) or fully after (and untouched).
pub(crate) async fn evict_conn_channel_subscriptions(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    channel_id: Uuid,
    conn_id: uuid::Uuid,
) {
    // No map means the connection already ran its final cleanup, which
    // removed its registry entries under this same lock.
    let Some(subscriptions) = state.conn_manager.subscriptions_for(conn_id) else {
        return;
    };
    let mut conn_subscriptions = subscriptions.lock().await;
    let removed = state.sub_registry.remove_channel_subscriptions_scoped(
        tenant.community(),
        conn_id,
        channel_id,
    );
    for update in removed {
        // A newer same-ID REQ that has not claimed yet owns the ID and is
        // replacing this holder, so the client already treats the holder as
        // gone (NIP-01): retire it without touching the newer request's token
        // or sending a frame for the ID.
        let replaced = conn_subscriptions
            .get(&update.sub_id)
            .is_some_and(|held| !held.claimed);
        // A multi-channel sub keeps its other channels (and its map token).
        state
            .pubsub
            .release_topic(tenant, buzz_pubsub::EventTopic::Channel(channel_id))
            .await;
        // A sync cannot keep its other channels: its set is no longer exact,
        // so the whole sync ends with a resync (NIP-AR Sync rule 9).
        let sync = state.artifact_syncs.remove(conn_id, &update.sub_id);
        if sync && !update.removed {
            if let Some(rest) = state
                .sub_registry
                .remove_subscription(conn_id, &update.sub_id)
            {
                super::close::release_scope_topics(state, tenant, &rest.scope).await;
            }
        }
        if (update.removed || sync) && !replaced {
            conn_subscriptions.remove(&update.sub_id);
            let reason = if sync {
                "resync: channel access changed"
            } else {
                "restricted: channel access revoked"
            };
            if !state
                .conn_manager
                .send_to(conn_id, RelayMessage::closed(&update.sub_id, reason))
            {
                // Terminal frame lost — cancel so the subscription is not
                // silently orphaned on a congested connection.
                state.conn_manager.cancel_conn(conn_id);
            }
        }
    }
}

/// Revoke live channel subscriptions held by connections whose authenticated
/// pubkey is not a current member. Used when an open channel flips to private:
/// non-members could have subscribed while it was open. Fan-out now re-checks
/// membership per event as the delivery-time safety net; this eviction closes
/// subscriptions promptly so clients stop treating the channel as live.
async fn evict_non_member_channel_subscriptions(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    channel_id: Uuid,
) -> anyhow::Result<()> {
    let members = state
        .db
        .get_members_for_event_write(Scope::Channel(tenant.community(), channel_id))
        .await?;
    let member_pubkeys: std::collections::HashSet<Vec<u8>> =
        members.into_iter().map(|m| m.pubkey).collect();

    for conn_id in state
        .sub_registry
        .channel_subscriber_conns_scoped(tenant.community(), channel_id)
    {
        let is_member = match state.conn_manager.pubkey_for_conn(conn_id) {
            Some(pubkey) => member_pubkeys.contains(&pubkey),
            None => false,
        };
        if !is_member {
            evict_conn_channel_subscriptions(tenant, state, channel_id, conn_id).await;
        }
    }
    Ok(())
}

/// Close every live subscription on a channel, for all subscribers, sending
/// `CLOSED restricted: channel access revoked` to each.
///
/// Used when a channel is archived (e.g. the ephemeral-channel reaper): the
/// channel becomes unusable for everyone, so all live subscriptions must close.
/// The `channel access revoked` reason is in the client's drop-set, so a
/// connected agent drops just that channel and keeps its socket — no reconnect
/// storm. Offline/reconnecting clients are covered by the discovery-time
/// `archived=true` skip in `discover_channels`.
pub async fn evict_all_channel_subscriptions(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    channel_id: Uuid,
) {
    for conn_id in state
        .sub_registry
        .channel_subscriber_conns_scoped(tenant.community(), channel_id)
    {
        evict_conn_channel_subscriptions(tenant, state, channel_id, conn_id).await;
    }
}

/// Dispatch side effects for a stored event.
pub async fn handle_side_effects(
    tenant: &TenantContext,
    kind: u32,
    event: &Event,
    state: &Arc<AppState>,
    repo_reservation: Option<RepoReservation>,
) -> anyhow::Result<()> {
    match kind {
        0 => handle_kind0_profile(tenant, event, state).await,
        5 => handle_standard_deletion_event(tenant, event, state).await,
        // kind:9000 belongs to the atomic put-user path in ingest, which
        // reports each person's result.
        9000 => Err(anyhow::anyhow!("kind:9000 requires persist_put_user")),
        9001 => Err(anyhow::anyhow!("kind:9001 requires persist_remove_user")),
        // kind:9002 belongs to the atomic persistence path in ingest.
        9002 => Err(anyhow::anyhow!("kind:9002 requires atomic persistence")),
        // kind:9005 belongs to the atomic deletion path in ingest.
        9005 => Err(anyhow::anyhow!("kind:9005 requires persist_deletion")),
        9007 => handle_create_group(tenant, event, state).await,
        9008 => handle_delete_group(tenant, event, state).await,
        9009 => {
            warn!(
                kind = kind,
                "NIP-29 kind 9009 handler deferred to future phase"
            );
            Ok(())
        }
        KIND_FOLDER_COMMAND => handle_folder_command(tenant, event, state).await,
        9021 => handle_join_request(tenant, event, state).await,
        9022 => handle_leave_request(tenant, event, state).await,
        KIND_GIT_REPO_ANNOUNCEMENT => {
            let reservation = repo_reservation
                .ok_or_else(|| anyhow::anyhow!("missing committed repo announcement"))?;
            seed_repo_announcement(tenant, event, state, reservation, &Default::default()).await
        }
        KIND_AGENT_PROFILE => handle_agent_profile(tenant, event, state).await,
        // kind:7 (reaction) handled inline in ingest_event() before storage.
        _ => Ok(()),
    }
}

/// Rejection for a deletion whose sender may not delete the target. A missing
/// target gets the same text, so the error never reveals whether, or where,
/// the target exists.
pub(crate) const DELETION_TARGET_DENIED: &str = "deletion target not found or not deletable by you";

/// Kinds that no NIP-09 `kind:5` deletion request may touch, whoever sends it.
/// Denied with [`DELETION_TARGET_DENIED`] before any authority or privacy-tag
/// diagnostic so callers cannot learn whether a target exists or what kind it
/// has.
fn undeletable_by_request(kind: u32) -> bool {
    matches!(
        kind,
        KIND_VERIFIED_PROFILE
            | buzz_core::kind::KIND_SCHEDULE_INSTRUCTION
            | buzz_core::kind::KIND_SCHEDULE_STATUS
    )
}
/// The kind 5 target `target_id`, including a soft-deleted one, when `actor`
/// is its effective author or that author's owning human; `None` when the
/// target is missing or `actor` has no authority over it.
pub(crate) async fn authorized_standard_deletion_target(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    actor: &[u8],
    target_id: &[u8],
) -> anyhow::Result<Option<StoredEvent>> {
    let Some(target) = state
        .db
        .get_event_by_id_including_deleted_for_event_write(
            Scope::Community(tenant.community()),
            target_id,
        )
        .await?
    else {
        return Ok(None);
    };
    // The profile's p tag names its subject, not an author with deletion rights;
    // NIP-09 deletion requests never reach NIP-SL schedule instructions or statuses.
    if undeletable_by_request(event_kind_u32(&target.event)) {
        return Ok(None);
    }
    let author = effective_message_author(&target.event, &state.relay_keypair.public_key());
    let authorized = author == actor
        || state
            .db
            .is_agent_owner(Scope::Home(tenant.community()), &author, actor)
            .await?;
    Ok(authorized.then_some(target))
}

/// Whether `actor` may delete `author`'s event of `target_kind` in
/// `channel_id` with kind 9005: the author while still a member or the channel
/// is open (a removed member of a private channel loses this), a channel
/// owner/admin, or the owning human of the author agent, even when that human
/// is not a channel member.
async fn may_delete_channel_event(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    event: &Event,
    channel_id: Uuid,
    author: &[u8],
    actor: &[u8],
    target_kind: u32,
) -> anyhow::Result<bool> {
    // An author deleting their own event re-passes the channel write gate, so a
    // removed private-channel member cannot mutate old messages after access is
    // revoked, a guest cannot delete either, and a writer may delete only its
    // chat events.
    if author_delete_can_use_self_delete_path(author, actor, event)
        && super::ingest::check_channel_membership(
            tenant.community(),
            state,
            channel_id,
            actor,
            None,
            super::ingest::ChannelWrite::for_own_target_kind(target_kind),
        )
        .await
        .is_ok()
    {
        return Ok(true);
    }
    // Deleting someone else's is a team role, judged where the actor stands:
    // its person's place for a person's own agent in a team (SPEC §3.3).
    let role_key = standing_key(tenant, state, channel_id, actor).await?;
    let members = state
        .db
        .get_members(Scope::Channel(tenant.community(), channel_id))
        .await?;
    Ok(
        role_key.is_some_and(|key| actor_is_channel_owner_or_admin(&members, &key))
            || state
                .db
                .is_agent_owner(Scope::Home(tenant.community()), author, actor)
                .await?,
    )
}

/// Validate a standard NIP-09 deletion event before it is stored.
///
/// Buzz accepts standard deletions for self-authored events, plus the owning
/// human deleting their agent's events (mirrors `validate_edit_ownership`).
/// Channel admin deletions continue to use kind 9005.
pub async fn validate_standard_deletion_event(
    tenant: &TenantContext,
    event: &Event,
    state: &Arc<AppState>,
) -> anyhow::Result<()> {
    let actor_bytes = effective_message_author(event, &state.relay_keypair.public_key());
    let target_ids = extract_target_event_ids(event);

    if !has_e_tag(event) {
        // a-tag deletion: verify author owns the addressable event. Unlike the
        // `e` path below, this does not re-gate the channel by the target's
        // kind: no channel-scoped addressable kind is author-deletable here
        // today (workflow defs have their own path; the pins list is
        // relay-signed). A new channel-scoped addressable kind needs the same
        // `ChannelWrite::for_own_target_kind` gate, or a writer could delete
        // one it wrote as a member.
        let a_tag = event
            .tags
            .iter()
            .find(|t| t.kind().to_string() == "a")
            .and_then(|t| t.content().map(|s| s.to_string()))
            .ok_or_else(|| anyhow::anyhow!("missing e or a tag for target"))?;
        let parts: Vec<&str> = a_tag.splitn(3, ':').collect();
        if parts.len() < 2 {
            return Err(anyhow::anyhow!("invalid a-tag format"));
        }
        if let Ok(target_kind) = parts[0].parse() {
            if undeletable_by_request(target_kind) {
                anyhow::bail!(DELETION_TARGET_DENIED);
            }
            check_deletion_privacy_k_tag(event, target_kind)?;
        }
        let target_pubkey_bytes =
            hex::decode(parts[1]).map_err(|_| anyhow::anyhow!("invalid pubkey in a-tag"))?;
        if target_pubkey_bytes != actor_bytes
            && !state
                .db
                .is_agent_owner(
                    Scope::Home(tenant.community()),
                    &target_pubkey_bytes,
                    &actor_bytes,
                )
                .await?
        {
            return Err(anyhow::anyhow!(DELETION_TARGET_DENIED));
        }
        return Ok(());
    }

    for target_id in target_ids {
        // Authority first: every later error depends on the target's kind,
        // which a sender without authority must not learn.
        let target_event =
            authorized_standard_deletion_target(tenant, state, &actor_bytes, &target_id)
                .await?
                .ok_or_else(|| anyhow::anyhow!(DELETION_TARGET_DENIED))?;
        if matches!(target_event.event.kind.as_u16(), 45010 | 45011) {
            anyhow::bail!(
                "artifacts cannot be deleted with kind 5; use op=delete or kind 9005 redaction"
            );
        }
        // Ingest gated the channel as a chat write. A non-chat target needs the
        // authority to post it again, so a writer cannot delete a forum post
        // it wrote as a member.
        let write =
            super::ingest::ChannelWrite::for_own_target_kind(event_kind_u32(&target_event.event));
        if let (super::ingest::ChannelWrite::Add, Some(channel_id)) =
            (write, target_event.channel_id)
        {
            match super::ingest::check_channel_membership(
                tenant.community(),
                state,
                channel_id,
                &actor_bytes,
                None,
                write,
            )
            .await
            {
                Ok(()) => {}
                Err(super::ingest::IngestError::Internal(msg)) => anyhow::bail!(msg),
                Err(_) => anyhow::bail!(DELETION_TARGET_DENIED),
            }
        }
        // A deletion of a private deletion would be stored publicly and reveal
        // the private one's id and timing; NIP-09 gives it no effect anyway.
        if target_event.event.kind.as_u16() == 5
            && buzz_core::kind::is_author_only_event_kind(&target_event.event)
        {
            anyhow::bail!("cannot delete a private deletion request");
        }
        check_deletion_privacy_k_tag(event, event_kind_u32(&target_event.event))?;
    }

    Ok(())
}

/// A deletion's read privacy follows its `k` tag (see
/// `buzz_core::kind::is_author_only_event_kind`), so the tag must agree with
/// the target: required when the target is author-only, so the deletion cannot
/// leak its existence, and otherwise forbidden, so a public deletion cannot be
/// hidden from the readers who need it.
fn check_deletion_privacy_k_tag(event: &Event, target_kind: u32) -> anyhow::Result<()> {
    let target_is_author_only = AUTHOR_ONLY_KINDS.contains(&target_kind);
    let mut names_target = false;
    for k in buzz_core::kind::k_tag_kinds(event) {
        if k == target_kind {
            names_target = true;
        } else if AUTHOR_ONLY_KINDS.contains(&k) {
            anyhow::bail!("k tag {k} does not match the deletion target's kind {target_kind}");
        }
    }
    if target_is_author_only && !names_target {
        anyhow::bail!("deletion of an author-only kind {target_kind} event requires [\"k\",\"{target_kind}\"]");
    }
    Ok(())
}

/// True when `actor` may change a channel's privileged metadata: a channel
/// owner or admin, or the owning human of an active owner-role agent in the
/// channel, even when that human is not a member (this diverges from
/// kind:9001 intentionally).
async fn actor_has_channel_authority(
    state: &Arc<AppState>,
    community_id: buzz_core::CommunityId,
    channel_id: Uuid,
    actor_bytes: &[u8],
) -> anyhow::Result<bool> {
    let members = state
        .db
        .get_members(Scope::Channel(community_id, channel_id))
        .await?;
    if members
        .iter()
        .any(|m| m.pubkey == actor_bytes && (m.role == "owner" || m.role == "admin"))
    {
        return Ok(true);
    }
    actor_owns_any_owner_agent(state, community_id, &members, actor_bytes).await
}

/// Returns `true` if `actor_bytes` is the NIP-OA owner of **any** active owner-role
/// member in `members`. Used by kind:9002 and kind:9008 to authorize the owning
/// human of a channel's agent-owner(s) even when the human is not a channel member.
///
/// Checking all active owners (not just the first) is correct under co-ownership:
/// an agent may be promoted to owner later, or multiple agents may co-own a channel.
async fn actor_owns_any_owner_agent(
    state: &Arc<AppState>,
    community_id: buzz_core::CommunityId,
    members: &[buzz_db::channel::MemberRecord],
    actor_bytes: &[u8],
) -> anyhow::Result<bool> {
    for owner in members.iter().filter(|m| m.role == "owner") {
        if state
            .db
            .is_agent_owner(Scope::Home(community_id), &owner.pubkey, actor_bytes)
            .await?
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Returns `true` if `actor_bytes` holds the `owner` or `admin` role in the
/// community's `relay_members` roster — the same authority that lets them
/// moderate any channel (`moderation_authz.rs`). Used by kind:9008 so a
/// community steward can delete a Folder they never joined: the relay's rule
/// was channel-owner-only, and a channel whose owner has left, or whose owner
/// is a key nobody holds any more, could not be deleted by anyone.
async fn actor_is_community_steward(
    state: &Arc<AppState>,
    community_id: buzz_core::CommunityId,
    actor_bytes: &[u8],
) -> anyhow::Result<bool> {
    Ok(state
        .db
        .get_relay_member(Scope::Home(community_id), &hex::encode(actor_bytes))
        .await?
        .is_some_and(|m| m.role == "owner" || m.role == "admin"))
}

/// The kinds a Folder *files*, as opposed to the conversation it carries: a
/// NIP-FC file (a Peek topic since peek#194), a project record that names its
/// Folder with an `h`, an issue, a document (Leaf's), and every other type's
/// named first record. These are what a kind:9008 must not hide.
///
/// `KIND_LL_CHANGE` and `KIND_COMMENT` are absent on purpose. They are attached
/// to a file, never filed on their own; a Folder holding only orphaned changes
/// holds nothing a person would miss.
const FOLDER_FILE_KINDS: [u32; 5] = [
    buzz_core::kind::KIND_FILE,
    buzz_core::kind::KIND_DOCUMENT,
    buzz_core::kind::KIND_LL_PROJECT,
    buzz_core::kind::KIND_LL_ISSUE,
    buzz_core::kind::KIND_NAMED_FILE,
];

/// The refusal of anything that would delete, archive or hide the Company
/// Folder (SPEC §3.4).
pub(crate) const COMPANY_FOLDER_KEPT: &str =
    "the Company team is kept for good: it cannot be deleted, archived or made private";

/// Only the relay marks the Company Folder (SPEC §3.4): a client's
/// `kind:9007` or `kind:9002` carrying a `company` tag, with any value, is
/// refused, so no second Folder can be marked and the mark cannot be named.
fn refuse_company_tag(kind: u32, event: &Event) -> anyhow::Result<()> {
    if (kind == 9007 || kind == 9002)
        && event.tags.iter().any(|t| t.kind().to_string() == "company")
    {
        return Err(anyhow::anyhow!(
            "the company mark is set by the relay alone; a client never sends it"
        ));
    }
    Ok(())
}

/// What the relay refuses on the Company Folder whoever asks (SPEC §3.4): a
/// delete, and an edit that archives it, makes it private or gives it a TTL
/// (which would archive it when it runs out). A rename lands.
/// Why nobody still in the company leaves the Company team or is taken off it.
pub(crate) const COMPANY_FOLDER_HOLDS_EVERYONE: &str =
    "everyone in the company stays on the Company team";

/// Why a service key is put on no team (SPEC §3.4).
pub(crate) const SERVICE_ON_NO_TEAM: &str = "a key that only does a job is on no team";

/// Why a person's own agent is not put on a team.
pub(crate) const AGENT_NEVER_ON_A_TEAM: &str =
    "a person's own agent is where its person is and is never added to a team";

/// Why a key not in the company cannot be put on the Company team.
pub(crate) const COMPANY_FOLDER_ONLY_THE_COMPANY: &str =
    "only someone in the company is on the Company team";

/// The Company team's roster is the relay's to keep (SPEC §3.4): a leave
/// (`kind:9022`) by anyone still in the company, and a removal (`kind:9001`)
/// of anyone still in it, are refused. Someone who left the company is taken
/// off by the relay itself.
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/everyone-in-the-company-is-on-the-company-teams-list-and-the-relay-keeps-it.md
async fn refuse_leaving_the_company_folder(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    kind: u32,
    event: &Event,
) -> anyhow::Result<()> {
    let people: Vec<String> = match kind {
        9022 => vec![event.pubkey.to_hex()],
        9001 => event
            .tags
            .iter()
            .filter(|t| t.kind().to_string() == "p")
            .filter_map(|t| t.content().map(str::to_ascii_lowercase))
            .collect(),
        _ => return Ok(()),
    };
    for person in people {
        if state.db.is_in_company(tenant.community(), &person).await? {
            anyhow::bail!(Code::CompanyTeamKept.refuse(COMPANY_FOLDER_HOLDS_EVERYONE));
        }
    }
    Ok(())
}

/// The Company team is never deleted, made private or given a ttl. Archiving
/// it by the groups flag is refused as for any team (`archive-by-field`,
/// after the settings check), and by its field at the `kind:1851`.
fn refuse_unkeeping_company_folder(kind: u32, event: &Event) -> anyhow::Result<()> {
    let unkeeps = match kind {
        9008 => true,
        9002 => event.tags.iter().any(|t| {
            let value = t.content().unwrap_or_default();
            match t.kind().to_string().as_str() {
                "visibility" => value == "private",
                "ttl" => !value.is_empty(),
                _ => false,
            }
        }),
        _ => false,
    };
    if unkeeps {
        anyhow::bail!(Code::CompanyTeamKept.refuse(COMPANY_FOLDER_KEPT));
    }
    Ok(())
}

/// Why a team's groups `archived` flag is refused (SPEC §6.5).
pub(crate) const ARCHIVE_BY_FIELD: &str =
    "a team is archived by its archived field, not by the groups flag";

/// A team is archived only by its `archived` field (SPEC §6.5): a
/// `kind:9002` setting the groups `archived` flag on a team (a group the
/// relay holds a `kind:30890` listing for) is refused. Clearing the flag
/// lands, so a team that carries it can be unfrozen; a conversation space or
/// a DM, which holds no listing, keeps the flag.
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-team-is-archived-only-by-its-field.md
async fn refuse_archive_by_flag(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    kind: u32,
    event: &Event,
    channel_id: Uuid,
) -> anyhow::Result<()> {
    let sets_flag = kind == 9002
        && event
            .tags
            .iter()
            .any(|t| t.kind().to_string() == "archived" && t.content() == Some("true"));
    if sets_flag && holds_folder_state(tenant, state, channel_id).await? {
        anyhow::bail!(Code::ArchiveByField.refuse(ARCHIVE_BY_FIELD));
    }
    Ok(())
}

/// The refusal of a change to a group carrying the groups `archived` flag. A
/// team says so as a team, as `team_archived` does; another group is a
/// channel.
async fn flag_archived(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    channel_id: Uuid,
) -> anyhow::Result<String> {
    Ok(if holds_folder_state(tenant, state, channel_id).await? {
        Code::Archived.refuse(format_args!("team {channel_id} is archived"))
    } else {
        Code::Archived.refuse(super::ingest::CHANNEL_ARCHIVED)
    })
}

/// Refuse what a private team's rooms never take (SPEC §3.3): a member added
/// to or removed from its front (its people are the team's members), the
/// front's own settings changed or the front deleted (it follows its team),
/// and a change of who may read a team (an open team stays open and a private
/// team private, until turning one into the other is shaped). A group that is
/// not found is left to the handler's own check; any other failed read
/// refuses.
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-private-teams-id-is-its-inside-room.md
pub(crate) async fn refuse_private_team_change(
    tenant: &TenantContext,
    kind: u32,
    event: &Event,
    state: &Arc<AppState>,
    channel_id: Uuid,
) -> anyhow::Result<()> {
    let membership = matches!(kind, 9000 | 9001 | 9021 | 9022);
    if !membership && !matches!(kind, 9002 | 9008) {
        return Ok(());
    }
    let channel = match state
        .db
        .get_channel_for_event_write(Scope::Channel(tenant.community(), channel_id))
        .await
    {
        Ok(channel) => channel,
        Err(buzz_db::DbError::ChannelNotFound(_)) => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    if membership && channel.front_of.is_some() {
        anyhow::bail!(Code::FrontOfTeam.refuse("add them to the team itself"));
    }
    if channel.front_of.is_some() {
        anyhow::bail!(Code::FrontOfTeam.refuse("change the team itself"));
    }
    if kind == 9002 {
        // Every `visibility` tag, since the edit keeps the last one.
        let changes = event.tags.iter().any(|t| {
            let t = t.as_slice();
            t.first().map(String::as_str) == Some("visibility")
                && t.get(1).is_some_and(|v| *v != channel.visibility)
        });
        if changes
            && (channel.front.is_some()
                || channel.front_of.is_some()
                || holds_folder_state(tenant, state, channel_id).await?)
        {
            anyhow::bail!(Code::VisibilityKept
                .refuse("an open team stays open and a private team stays private"));
        }
        // A group that is not a team stays open while a team lists one of
        // its files, or a file names it as its team by `buzz-channel`: that
        // list and that file are read by people who would lose the group.
        // Checked when the 9002 arrives; a list change checks the room again
        // when it is applied (`apply_folder_command`).
        // why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-group-whose-file-a-team-lists-stays-open.md
        let to_private = event.tags.iter().any(|t| {
            let t = t.as_slice();
            t.first().map(String::as_str) == Some("visibility")
                && t.get(1).map(String::as_str) == Some("private")
        });
        if to_private
            && channel.visibility == buzz_core::channel::ChannelVisibility::Open.as_str()
            // Boxed, so every 9002's future stays the size it was.
            && Box::pin(
                state
                    .db
                    .group_is_listed_or_placed(tenant.community(), channel_id),
            )
            .await?
        {
            anyhow::bail!(Code::VisibilityKept.refuse(
                "a group a team lists a file from, or a project names as its team, stays open"
            ));
        }
    }
    Ok(())
}

/// Why kind:9000, and kind:9001 for anyone but yourself, your own agent, or
/// (for a person) any agent, are refused on a DM.
const DM_MEMBERSHIP_REFUSAL: &str = "DM members change only through kind:41011";

/// Validate an admin kind event BEFORE storage.
pub async fn validate_admin_event(
    tenant: &TenantContext,
    kind: u32,
    event: &Event,
    state: &Arc<AppState>,
) -> anyhow::Result<()> {
    // Before any other check, so a 9002 carrying only the mark is refused for
    // the mark, not for naming no metadata.
    // why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/every-workspace-has-one-company-folder-the-relay-marks-and-keeps.md
    refuse_company_tag(kind, event)?;
    // CREATE_GROUP doesn't need an existing channel — skip h-tag extraction.
    // Its initial members get the third-party add check a kind:9000 would.
    if kind == 9007 {
        let members = initial_members(event)?;
        let group = create_channel_type(event)? == buzz_db::channel::ChannelType::Group;
        // Ingest confirms a resend of a stored create without writing anything,
        // so a policy changed since then must not refuse it.
        if state
            .db
            .get_event_by_id_for_event_write(
                Scope::Community(tenant.community()),
                event.id.as_bytes(),
            )
            .await?
            .is_some()
        {
            return Ok(());
        }
        // A team a person's own agent creates is its person's.
        let actor_bytes = creator_of(tenant, state, event)
            .await?
            .ok_or_else(|| anyhow::anyhow!(Code::NotInCompany.refuse(AGENTS_PERSON_LEFT)))?;
        // Creating one puts its creator and first members on it, and a service
        // is on none, whatever its type, as for an add or a join (SPEC §3.4).
        // why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-service-key-is-let-in-but-is-not-in-the-company.md
        for key in members.iter().chain([&actor_bytes]) {
            if state
                .db
                .is_service(tenant.community(), &hex::encode(key))
                .await?
            {
                anyhow::bail!(Code::ServiceKey.refuse(SERVICE_ON_NO_TEAM));
            }
        }
        if group {
            // The creator becomes the group's owner, so they must be a
            // person too.
            let mut people = members.clone();
            people.push(actor_bytes.clone());
            super::groups::require_people(state, tenant.community(), &people).await?;
        }
        for member in members {
            if let Some((policy, owner)) = state
                .db
                .get_agent_channel_policy(Scope::Home(tenant.community()), &member)
                .await?
            {
                if owner.is_some() && creates_a_team(event) {
                    anyhow::bail!(Code::AgentNotMember.refuse(AGENT_NEVER_ON_A_TEAM));
                }
                channel_authz::decide_channel_add_policy(&policy, owner.as_deref(), &actor_bytes)?;
            }
        }
        return Ok(());
    }

    // Extract channel from h tag
    let channel_id =
        extract_h_tag_channel(event).ok_or_else(|| anyhow::anyhow!("missing or invalid h tag"))?;

    refuse_private_team_change(tenant, kind, event, state, channel_id).await?;

    // `signer` signed it; `actor_bytes` is whose place in the team answers for
    // it — its person's, when it is a person's own agent (SPEC §3.3). What
    // only a workspace owner or admin may do is judged on the signer alone.
    let signer_bytes = event.pubkey.to_bytes().to_vec();
    let actor_bytes = standing_key_or_refuse(tenant, state, channel_id, &signer_bytes).await?;

    // Reject mutations on archived channels, except a member leaving by
    // themselves (still subject to the last-owner rule). kind:9002 is not
    // checked here: its atomic write decides the archive state under the
    // channel row lock, after its duplicate check, so a resend that races
    // the first commit is a duplicate and not a refusal.
    let channel = state
        .db
        .get_channel_for_event_write(Scope::Channel(tenant.community(), channel_id))
        .await
        .map_err(|_| anyhow::anyhow!("channel not found"))?;
    if channel.company {
        refuse_unkeeping_company_folder(kind, event)?;
        refuse_leaving_the_company_folder(tenant, state, kind, event).await?;
    }
    // A self-join is held to the same rules as an add (SPEC §3.4): a service
    // joins no team, and only someone in the company joins the Company team.
    if kind == 9021 {
        let joiner = hex::encode(&actor_bytes);
        if state.db.is_service(tenant.community(), &joiner).await? {
            anyhow::bail!(Code::ServiceKey.refuse(SERVICE_ON_NO_TEAM));
        }
        if channel.company && !state.db.is_in_company(tenant.community(), &joiner).await? {
            anyhow::bail!(Code::NotInCompany.refuse(COMPANY_FOLDER_ONLY_THE_COMPANY));
        }
    }
    if kind != 9002 && channel.archived_at.is_some() && !is_self_departure(event) {
        anyhow::bail!(flag_archived(tenant, state, channel_id).await?);
    }
    // A DM is identified by its people, so people join it only through
    // kind:41011, which keeps that identity in step. Anyone may leave, an
    // owner may remove their own agent, and any person may remove an agent:
    // every removal releases the DM's identity when its people change
    // (`release_dm_identity`). That the actor is in the DM is checked below.
    if channel.channel_type == "dm" && kind == 9001 {
        let target = extract_p_tag(event).ok_or_else(|| anyhow::anyhow!("missing p tag"))?;
        if target != actor_bytes
            && !state
                .db
                .is_agent_owner(Scope::Home(tenant.community()), &target, &actor_bytes)
                .await?
            && !state
                .db
                .may_remove_agent_from_dm(
                    Scope::Channel(tenant.community(), channel_id),
                    &target,
                    &actor_bytes,
                )
                .await?
        {
            return Err(anyhow::anyhow!(DM_MEMBERSHIP_REFUSAL));
        }
    }

    match kind {
        // Ingest validates kind:9000 with `validate_put_user`, which keeps
        // each person's result for `persist_put_user`.
        9000 => Err(anyhow::anyhow!("kind:9000 requires validate_put_user")),
        9001 => {
            // REMOVE_USER: self-remove as kind:9022; removing others requires
            // owner/admin, or a workspace owner/admin on a team with no owner.
            let target_pubkey =
                extract_p_tag(event).ok_or_else(|| anyhow::anyhow!("missing p tag"))?;
            let members = state
                .db
                .members_that_count(tenant.community(), channel_id)
                .await?;
            if target_pubkey == actor_bytes {
                // Self-removal: must be an active member; the Company team and
                // a group that is not a team keep their last owner.
                let keeps_last_owner = keeps_last_owner(tenant, state, &channel).await?;
                channel_authz::decide_self_departure(&members, &actor_bytes, keeps_last_owner)?;
                Ok(())
            } else if looks_after_ownerless_team(tenant, state, channel_id, &signer_bytes).await? {
                Ok(())
            } else {
                match channel_authz::classify_remove_other(&members, &actor_bytes, &target_pubkey) {
                    RemoveOtherDecision::Allow => Ok(()),
                    RemoveOtherDecision::CheckAgentOwner => {
                        // A DM removal was authorized above.
                        if channel.channel_type == "dm"
                            || state
                                .db
                                .is_agent_owner(
                                    Scope::Home(tenant.community()),
                                    &target_pubkey,
                                    &actor_bytes,
                                )
                                .await?
                        {
                            Ok(())
                        } else {
                            Err(ChannelAuthzError::ActorNotAuthorized.into())
                        }
                    }
                    // Non-members fall here. We intentionally do NOT check
                    // is_agent_owner for non-members — you must be in the channel
                    // to remove anyone, even your own bot.
                    RemoveOtherDecision::Deny => Err(ChannelAuthzError::ActorNotAuthorized.into()),
                }
            }
        }
        9002 => {
            // EDIT_METADATA: require at least one recognized metadata tag.
            let has_recognized = event
                .tags
                .iter()
                .any(|t| is_metadata_tag(&t.kind().to_string()));
            if !has_recognized {
                return Err(anyhow::anyhow!(
                    "kind:9002 must include at least one metadata tag (name, about, archived, topic, purpose, visibility, ttl, t, join_role, unlisted, admin_adds, auto_join)"
                ));
            }

            // Validate archived, unlisted and admin_adds values before
            // storage. All are partial updates, so turning one off must be
            // explicit.
            for t in event.tags.iter() {
                let name = t.kind().to_string();
                if name == "archived" || name == "unlisted" || name == "admin_adds" {
                    match t.content() {
                        Some("true") | Some("false") => {
                            refuse_unshaped_folder_setting(&name, t.content())?
                        }
                        Some(v) => {
                            return Err(anyhow::anyhow!(
                                "invalid {name} value: {v} (must be \"true\" or \"false\")"
                            ));
                        }
                        None => {
                            return Err(anyhow::anyhow!("{name} tag must have a value"));
                        }
                    }
                }
            }

            // Validate channel names before storage. A name made entirely of
            // display-prefix hashes becomes empty after canonicalization, and
            // a name the column cannot hold would fail only after the command
            // is stored, skipping the rest of the update (join_role included).
            for t in event.tags.iter() {
                if t.kind().to_string() == "name" {
                    let error = match t.content() {
                        Some(v) => buzz_core::channel::channel_name_error(v),
                        None => Some("channel name is required"),
                    };
                    if let Some(error) = error {
                        return Err(anyhow::anyhow!(error));
                    }
                }
            }

            // Validate visibility values before storage.
            for t in event.tags.iter() {
                if t.kind().to_string() == "visibility" {
                    match t.content() {
                        Some("open") | Some("private") => {}
                        Some(v) => {
                            return Err(anyhow::anyhow!(
                                "invalid visibility value: {v} (must be \"open\" or \"private\")"
                            ));
                        }
                        None => {
                            return Err(anyhow::anyhow!("visibility tag must have a value"));
                        }
                    }
                }
            }

            // Validate join_role values before storage. NIP-29 9002 is a full
            // replace, but Buzz's is a partial update: an absent tag leaves the
            // setting unchanged, so going back to `member` must be explicit.
            for t in event.tags.iter() {
                if t.kind().to_string() == "join_role" {
                    match t.content() {
                        Some(v) if v.parse::<buzz_db::channel::ChannelJoinRole>().is_ok() => {
                            refuse_unshaped_folder_setting("join_role", Some(v))?
                        }
                        Some(v) => {
                            return Err(anyhow::anyhow!(
                                "invalid join_role value: {v} (must be \"member\" or \"guest\")"
                            ));
                        }
                        None => {
                            return Err(anyhow::anyhow!("join_role tag must have a value"));
                        }
                    }
                }
            }

            // `auto_join` is a community setting, not a channel one: the
            // relay joins every new community member into the channel. So it
            // takes the actor's *relay* role (owner or admin), not a channel
            // role, and the actor need not be a channel member. Only a
            // stream channel can be a default channel; the open-and-
            // unarchived requirement (just open, for `false`) is decided in
            // the write, under the channel row lock, on the state the event
            // leaves behind.
            let mut sets_auto_join = false;
            for t in event.tags.iter() {
                if t.kind().to_string() == "auto_join" {
                    match t.content() {
                        Some("true") | Some("false") => sets_auto_join = true,
                        Some(v) => {
                            return Err(anyhow::anyhow!(
                                "invalid auto_join value: {v} (must be \"true\" or \"false\")"
                            ));
                        }
                        None => {
                            return Err(anyhow::anyhow!("auto_join tag must have a value"));
                        }
                    }
                }
            }
            if sets_auto_join {
                let relay_role = state
                    .db
                    .get_relay_member(Scope::Home(tenant.community()), &event.pubkey.to_hex())
                    .await?
                    .map(|m| m.role);
                if !matches!(relay_role.as_deref(), Some("owner" | "admin")) {
                    return Err(anyhow::anyhow!(
                        "actor not authorized: auto_join requires a relay owner or admin"
                    ));
                }
                if channel.channel_type != buzz_db::channel::ChannelType::Stream.as_str() {
                    return Err(anyhow::anyhow!(
                        "auto_join is only available on stream channels"
                    ));
                }
            }
            // Estiva: a team never takes admin_adds (groups.rs).
            if !cfg!(feature = "admin-adds-on-teams")
                && matches!(channel.channel_type.as_str(), "stream" | "forum")
                && event.tags.iter().any(|t| {
                    t.kind().to_string() == "admin_adds" && t.content() == Some("true")
                })
            {
                return Err(anyhow::anyhow!(super::groups::TEAM_TAKES_NO_ADMIN_ADDS));
            }

            // Validate ttl values before storage. Empty string clears the TTL
            // (channel becomes permanent); any other value must parse as a
            // positive integer number of seconds. A bare tag with no value is
            // rejected so clearing is always explicit (`["ttl", ""]`).
            for t in event.tags.iter() {
                if t.kind().to_string() == "ttl" {
                    match t.content() {
                        Some("") => {}
                        Some(v) => match v.parse::<i32>() {
                            Ok(n) if n > 0 => {}
                            _ => {
                                return Err(anyhow::anyhow!(
                                    "invalid ttl value: {v} (must be a positive integer of seconds, or empty to clear)"
                                ));
                            }
                        },
                        None => {
                            return Err(anyhow::anyhow!(
                                "ttl tag must have a value (seconds, or empty string to clear)"
                            ));
                        }
                    }
                }
            }

            // Validate label (`t`) values before storage.
            if let Some(labels) = channel_labels_from_tags(event) {
                labels.map_err(|e| anyhow::anyhow!("{e}"))?;
            }

            // A group stays open, listed and permanent with admin_adds on.
            // Its type never changes, so this needs no lock.
            if super::groups::is_group(&channel.channel_type) {
                if let Some(error) = super::groups::tag_error(event) {
                    anyhow::bail!(error);
                }
            }

            // name/about/archived/visibility/ttl/labels/join_role/unlisted/
            // admin_adds require owner/admin, judged where the signer stands
            // (a person's own agent as its person; a workspace owner or admin
            // looks after a team with no owner); topic/purpose allow any
            // member who may post; auto_join was decided above by relay role,
            // so an event carrying only that tag needs neither.
            let has_member_tag = event
                .tags
                .iter()
                .any(|t| MEMBER_METADATA_TAGS.contains(&t.kind().to_string().as_str()));
            let has_privileged_tag = event
                .tags
                .iter()
                .any(|t| PRIVILEGED_METADATA_TAGS.contains(&t.kind().to_string().as_str()));
            if has_privileged_tag {
                // A relay operator may rename a listed channel, so that
                // duplicate names can be repaired through this path
                // (scripts/maintenance/rename_duplicate_listed_channel_names.sh).
                // The store checks "listed" again under the row lock
                // (`ChannelMetadataEdit::operator_rename`).
                if !may_change_group_settings(tenant, state, channel_id, &signer_bytes).await?
                    && !operator_may_rename(state, event, &channel).await?
                {
                    return Err(anyhow::anyhow!(
                        "actor not authorized for name/about/archived/visibility/ttl/label/join_role/unlisted/admin_adds changes"
                    ));
                }
                // After authorization, so whoever may not change the settings
                // is told so whether or not the group is a team; and not for
                // a resend of a stored event, which storage answers as the
                // duplicate it is.
                let stored = state
                    .db
                    .get_event_by_id_for_event_write(
                        Scope::Community(tenant.community()),
                        event.id.as_bytes(),
                    )
                    .await?
                    .is_some();
                if !stored {
                    refuse_archive_by_flag(tenant, state, kind, event, channel_id).await?;
                }
                Ok(())
            } else if has_member_tag {
                // topic/purpose: any member whose role may post (never a
                // guest).
                let is_member = state
                    .is_member_cached(tenant.community(), channel_id, &actor_bytes)
                    .await?;
                if !is_member {
                    return Err(anyhow::anyhow!("not a member"));
                }
                let channel = state
                    .db
                    .get_channel_for_event_write(Scope::Channel(tenant.community(), channel_id))
                    .await?;
                if super::ingest::may_post(
                    state,
                    tenant.community(),
                    channel_id,
                    &actor_bytes,
                    &channel,
                    true,
                    super::ingest::ChannelWrite::Post,
                )
                .await?
                {
                    Ok(())
                } else {
                    Err(anyhow::anyhow!("only members can change topic or purpose"))
                }
            } else if sets_auto_join {
                Ok(())
            } else {
                // Every recognized tag must be authorized by one of the arms
                // above; a tag added to `is_metadata_tag` but to no rule
                // is refused rather than accepted with no authorization.
                Err(anyhow::anyhow!(
                    "kind:9002 metadata tag has no authorization rule"
                ))
            }
        }
        9005 => {
            // DELETE_EVENT: event author OR channel owner/admin.
            if let Some(action_id) = extract_tag_value(event, "action_id") {
                Uuid::parse_str(&action_id)
                    .map_err(|_| anyhow::anyhow!("invalid action_id tag"))?;
            }

            // Extract target event from e tag to check authorship.
            let target_id = event
                .tags
                .iter()
                .find_map(|tag| {
                    if tag.kind().to_string() == "e" {
                        tag.content().and_then(|v| hex::decode(v).ok())
                    } else {
                        None
                    }
                })
                .ok_or_else(|| anyhow::anyhow!("missing e tag for target event"))?;

            // Decide authority before any error that depends on the target:
            // a missing target and one the actor may not delete share one
            // rejection. Tombstoned targets read as missing.
            let denied = || anyhow::anyhow!(DELETION_TARGET_DENIED);
            let target_event = state
                .db
                .get_event_by_id_for_event_write(
                    Scope::Channel(tenant.community(), channel_id),
                    &target_id,
                )
                .await
                .map_err(|e| anyhow::anyhow!("db error looking up target: {e}"))?
                .ok_or_else(denied)?;
            // For relay-signed REST messages, the real author is in the p tag.
            let author =
                effective_message_author(&target_event.event, &state.relay_keypair.public_key());

            // A target outside the `h` channel is denied like a missing one:
            // telling where it lives would need every access gate of a second
            // channel. The `h` channel's token and archive gates already ran.
            if target_event.channel_id != Some(channel_id)
                || !may_delete_channel_event(
                    tenant,
                    state,
                    event,
                    channel_id,
                    &author,
                    &signer_bytes,
                    event_kind_u32(&target_event.event),
                )
                .await?
            {
                return Err(denied());
            }
            let target_kind = target_event.event.kind.as_u16();
            // The actor may delete here, so may read the team: it is told why.
            if let Some(reason) =
                file_removal_refusal(state, tenant.community(), &target_id).await?
            {
                return Err(anyhow::anyhow!(reason));
            }
            let actor_is_admin = target_kind == 45010
                && (actor_is_channel_owner_or_admin(
                    &state.db.get_members(Scope::Channel(tenant.community(), channel_id)).await?,
                    &actor_bytes,
                ) || actor_is_community_steward(state, tenant.community(), &signer_bytes)
                    .await?);
            if let Some(reason) = artifact_redaction_refusal(target_kind, actor_is_admin) {
                return Err(anyhow::anyhow!(reason));
            }
            // Deleting the list would clear a channel's pins without a new
            // list for subscribers to replace their copy with.
            if u32::from(target_kind) == buzz_core::kind::KIND_CHANNEL_PINS {
                return Err(anyhow::anyhow!("the pin list cannot be deleted"));
            }
            Ok(())
        }
        9008 => {
            // Nobody deletes a whole DM, not its members and not a relay
            // admin: each person leaves or hides it for themselves (Decided
            // 2026-10-27, Estiva fd9fd483, answer 4).
            if state
                .db
                .channel_type_of(Scope::Channel(tenant.community(), channel_id))
                .await?
                .as_deref()
                == Some(buzz_core::channel::ChannelType::Dm.as_str())
            {
                return Err(anyhow::anyhow!("a DM is never deleted as a whole"));
            }
            // DELETE_GROUP: the channel's owner — a person's own agent standing
            // as its person — or a community owner/admin signing themselves.
            let members = state.db.get_members(Scope::Channel(tenant.community(), channel_id)).await?;
            let actor_member = members.iter().find(|m| m.pubkey == actor_bytes);
            let authorized = match actor_member {
                Some(m) if m.role == "owner" => true,
                _ => actor_is_community_steward(state, tenant.community(), &signer_bytes).await?,
            };
            if !authorized {
                return Err(anyhow::anyhow!(
                    "only the channel owner or a community admin can delete group"
                ));
            }

            /*
                A delete hides every event carrying the channel's `h`, and files
                are filed by that tag: a Ship issue, a Peek topic, a project
                record all live under the Folder they were put in. Deleting
                `Folders` on 2026-09-14 took FOL-1…24 out of Ship until the
                database was edited by hand. So a Folder that holds files is
                not deletable by anyone, owner or admin — empty it first. This
                is deliberately in the validator, so the client reads the reason
                in its OK rather than finding out from the sidebar.

                Messages are not files: a conversation-only channel deletes as
                it always did. Only kinds a Folder *files* count.

                A Folder holds files two ways, and both count. By containment:
                events carrying its `h`. And by placement: the addresses its
                relay-signed state (kind:30890) lists — a team Folder's topics
                and projects are placed there by kind:1852 and carry another
                channel's `h`, or none. The first version of this check read
                only containment, and a probe deleted the Peek team Folder on
                2026-09-15: it held eight topics and its projects, all by
                placement, and the count came back 0.
            */
            let contained = count_in_own_scope(&state.db, &buzz_db::event::EventQuery {
                    channel_id: Some(channel_id),
                    kinds: Some(FOLDER_FILE_KINDS.iter().map(|k| *k as i32).collect()),
                    ..buzz_db::event::EventQuery::for_community(tenant.community())
                })
                .await?;
            let placed = load_folder_state(tenant, state, channel_id)
                .await
                .map(|stored| folder_contents_of(&stored).len())
                .unwrap_or(0);
            // Estiva: an artifact is filed by its home `h` too. A deleted one
            // counts, so a Folder delete never leaves it unrestorable; only an
            // admin's separate action removes a file for good.
            let homed = state
                .db
                .count_artifacts_homed_in(tenant.community(), channel_id)
                .await?;
            let contained = contained + homed;
            let files = contained as usize + placed;
            // A team that ever held a file is archived, never deleted (SPEC
            // §3.3, §9.2 R8): a deleted file can be brought back only while
            // its team is there, and nothing empties a team for good.
            // why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/every-file-type-is-kept-in-order-and-a-delete-only-marks-the-file.md
            if files > 0 {
                return Err(anyhow::anyhow!(
                    "team holds {files} file(s) ({contained} filed in it, {placed} placed by its state), deleted ones included; a team that held a file is archived, not deleted — archive it instead"
                ));
            }
            // A first record removed before its type was kept in order is in
            // no read, and was still filed here: "ever held".
            let ever = state
                .db
                .count_first_records_ever_filed_in(
                    tenant.community(),
                    channel_id,
                    &FOLDER_FILE_KINDS,
                )
                .await?;
            if ever > 0 {
                return Err(anyhow::anyhow!(
                    "team held {ever} file(s), since removed; a team that held a file is archived, not deleted — archive it instead"
                ));
            }
            Ok(())
        }
        9022 => {
            // LEAVE_REQUEST: must be an active member; the Company team and a
            // group that is not a team keep their last owner. Identical rule
            // to kind:9001 self-removal.
            let members = state
                .db
                .members_that_count(tenant.community(), channel_id)
                .await?;
            let keeps_last_owner = keeps_last_owner(tenant, state, &channel).await?;
            channel_authz::decide_self_departure(&members, &actor_bytes, keeps_last_owner)?;
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Emit a system message (kind 40099) signed by the relay keypair.
///
/// `idempotency_ts` is used as the event's `created_at`. Passing a stable
/// timestamp (e.g. from the outbox row's `created_at`) makes re-tries produce
/// the same Nostr event ID — the existing `ON CONFLICT DO NOTHING` in
/// `insert_event` then provides DB-enforced delivery idempotency.
///
/// Returns `Err` if the event could not be durably inserted; fanout remains
/// best-effort.
pub async fn emit_system_message(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    channel_id: Uuid,
    content: serde_json::Value,
    idempotency_ts: chrono::DateTime<chrono::Utc>,
) -> anyhow::Result<()> {
    let event = sign_system_message(state, channel_id, content, idempotency_ts)?;

    // Durable insert is the completion boundary — propagate failure.
    state
        .db
        .insert_event(Scope::Channel(tenant.community(), channel_id), &event)
        .await
        .map_err(|e| anyhow::anyhow!("system message insert failed: {}", e.kind()))?;

    fan_out_system_message(tenant, state, channel_id, &event).await;
    Ok(())
}

/// Emit a kind:40099 notice that someone joined, left or was removed, unless
/// the channel is a group (`group`). A group's roster is its kind:39002, and
/// the kind:9000, 9001 and 9022 events that changed it stay readable by
/// `#h`, so a group's add and removal history is visible either way. A group
/// keeps no member notices; its history holds only the events that manage it.
pub(crate) async fn emit_member_notice(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    channel_id: Uuid,
    group: bool,
    content: serde_json::Value,
    created_at: chrono::DateTime<chrono::Utc>,
) -> anyhow::Result<()> {
    if group {
        return Ok(());
    }
    emit_system_message(tenant, state, channel_id, content, created_at).await
}

/// Whether channel `channel_id` is a group, for a caller without its row.
pub(crate) async fn channel_is_group(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    channel_id: Uuid,
) -> anyhow::Result<bool> {
    Ok(state
        .db
        .channel_type_of(Scope::Channel(tenant.community(), channel_id))
        .await?
        .is_some_and(|t| super::groups::is_group(&t)))
}

/// Sign a kind:40099 system message for `channel_id` with the relay keypair.
pub(super) fn sign_system_message(
    state: &Arc<AppState>,
    channel_id: Uuid,
    content: serde_json::Value,
    created_at: chrono::DateTime<chrono::Utc>,
) -> anyhow::Result<Event> {
    let channel_tag = Tag::parse(["h", &channel_id.to_string()])?;
    let ts = nostr::Timestamp::from(created_at.timestamp() as u64);
    EventBuilder::new(Kind::Custom(40099), content.to_string())
        .tags([channel_tag])
        .custom_created_at(ts)
        .sign_with_keys(&state.relay_keypair)
        .map_err(|e| anyhow::anyhow!("failed to sign system message: {e}"))
}

/// Fan out a stored system message. Best-effort: clients can retrieve the
/// persisted event.
pub(super) async fn fan_out_system_message(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    channel_id: Uuid,
    event: &Event,
) {
    if let Err(e) = state
        .pubsub
        .publish_event(tenant, EventTopic::Channel(channel_id), event)
        .await
    {
        warn!("System message fan-out failed: {e}");
    }
}

/// Sign and fan out a fresh relay-signed `kind:39005` thread-summary overlay
/// for `root_id` after a thread mutation (reply insert or threaded delete).
///
/// Fan-out only — never stored. Channel-window pages recompute summaries from
/// `thread_metadata` on every fetch (`api/bridge.rs`), so a persisted copy
/// would only add staleness; this live emit exists purely so subscribed
/// clients can update badge counts without refetching the head window. The
/// counts are re-read from `thread_metadata` post-commit rather than
/// incremented, so the emitted summary is exact even under concurrent
/// replies/deletes (newest `created_at` wins client-side).
///
/// Coalesced per root through [`AppState::thread_summary_refresh`]: a quiet
/// thread emits at once, while a busy one emits at most once per
/// [`crate::state::THREAD_SUMMARY_REFRESH_INTERVAL`] per pod, with a trailing
/// emit that reads state committed after the last mutation in the burst.
///
/// Spawned: runs after the triggering write committed and must not add
/// latency to the ingest acknowledgement, mirroring
/// `dispatch_persistent_event`.
pub fn emit_live_thread_summary(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    channel_id: Uuid,
    root_id: Vec<u8>,
) {
    let key = (tenant.community(), root_id.clone());
    let tenant = tenant.clone();
    let task_state = Arc::clone(state);
    state.thread_summary_refresh.request(key, move || {
        publish_live_thread_summary(
            tenant.clone(),
            Arc::clone(&task_state),
            channel_id,
            root_id.clone(),
        )
    });
}

async fn publish_live_thread_summary(
    tenant: TenantContext,
    state: Arc<AppState>,
    channel_id: Uuid,
    root_id: Vec<u8>,
) {
    let summary = match state
        .db
        .get_thread_summary(Scope::Channel(tenant.community(), channel_id), &root_id)
        .await
    {
        Ok(Some(summary)) => summary,
        // Root has no thread row — nothing to summarize (e.g., the root
        // itself was just deleted).
        Ok(None) => return,
        Err(e) => {
            warn!(
                root = %hex::encode(&root_id),
                "live thread summary lookup failed: {e}"
            );
            return;
        }
    };

    let root_hex = hex::encode(&root_id);
    // Same tags/content shape as the channel-window page overlay in
    // `api/bridge.rs` — one contract, two delivery doors.
    let content = serde_json::json!({
        "reply_count": summary.reply_count,
        "descendant_count": summary.descendant_count,
        "last_reply_at": summary.last_reply_at.map(|t| t.timestamp()),
        "participants": summary.participants.iter().map(hex::encode).collect::<Vec<_>>(),
    });
    let tags = [
        Tag::parse(["e", &root_hex]),
        Tag::parse(["d", &root_hex]),
        Tag::parse(["h", &channel_id.to_string()]),
    ];
    let mut parsed = Vec::with_capacity(tags.len());
    for tag in tags {
        match tag {
            Ok(tag) => parsed.push(tag),
            Err(e) => {
                warn!(root = %root_hex, "live thread summary tag failed: {e}");
                return;
            }
        }
    }
    let event = match EventBuilder::new(
        Kind::Custom(KIND_THREAD_SUMMARY as u16),
        content.to_string(),
    )
    .tags(parsed)
    .sign_with_keys(&state.relay_keypair)
    {
        Ok(event) => event,
        Err(e) => {
            warn!(root = %root_hex, "live thread summary sign failed: {e}");
            return;
        }
    };

    // Redis before local fan-out so subscribers on other relay pods
    // receive it too, matching `dispatch_persistent_event`.
    state.mark_local_event(tenant.community(), &event.id);
    if let Err(e) = state
        .pubsub
        .publish_event(&tenant, EventTopic::Channel(channel_id), &event)
        .await
    {
        state
            .local_event_ids
            .invalidate(&(tenant.community(), event.id.to_bytes()));
        warn!(root = %root_hex, "live thread summary Redis publish failed: {e}");
    }
    let stored = StoredEvent::new(event, Some(channel_id));
    crate::handlers::event::fan_out_event_to_local_subscribers(&state, tenant.community(), &stored)
        .await;
}

/// Test-only barrier at the point a membership notice is sent: a test parks
/// the producer there, reads what a client would read on receipt, then lets
/// it continue. It can also pin the notices' clock. Keyed by recipient so
/// parallel tests do not interfere. A DM message parks at its fan-out the
/// same way, keyed by its signer, and after its hidden-member read, keyed by
/// its event id.
#[cfg(test)]
pub(crate) mod notice_barrier {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};
    use tokio::sync::{mpsc, oneshot};

    use uuid::Uuid;

    /// A parked notice: its channel, and the handle that lets it continue.
    pub(crate) type Parked = (Uuid, oneshot::Sender<()>);
    type Waiters = Mutex<HashMap<Vec<u8>, mpsc::UnboundedSender<Parked>>>;

    fn waiters() -> &'static Waiters {
        static WAITERS: OnceLock<Waiters> = OnceLock::new();
        WAITERS.get_or_init(Default::default)
    }

    /// Parks every notice to one recipient while held; dropping it removes
    /// the recipient's waiter and clock pin.
    pub(crate) struct Barrier {
        recipient: Vec<u8>,
        parked: mpsc::UnboundedReceiver<Parked>,
    }

    impl Barrier {
        /// The next notice to reach the barrier, with its release handle.
        pub(crate) async fn next(&mut self) -> Option<Parked> {
            self.parked.recv().await
        }

        /// Sign every later notice to the recipient at `created_at`, as if all
        /// were sent in the same second.
        pub(crate) fn pin_created_at(&self, created_at: u64) {
            pins()
                .lock()
                .unwrap()
                .insert(self.recipient.clone(), created_at);
        }
    }

    impl Drop for Barrier {
        fn drop(&mut self) {
            waiters().lock().unwrap().remove(&self.recipient);
            pins().lock().unwrap().remove(&self.recipient);
        }
    }

    /// Park every notice to `recipient` until the returned barrier drops.
    pub(crate) fn install(recipient: &[u8]) -> Barrier {
        let (tx, parked) = mpsc::unbounded_channel();
        waiters().lock().unwrap().insert(recipient.to_vec(), tx);
        Barrier {
            recipient: recipient.to_vec(),
            parked,
        }
    }

    fn pins() -> &'static Mutex<HashMap<Vec<u8>, u64>> {
        static PINS: OnceLock<Mutex<HashMap<Vec<u8>, u64>>> = OnceLock::new();
        PINS.get_or_init(Default::default)
    }

    pub(super) fn pinned_created_at(recipient: &[u8]) -> Option<u64> {
        pins().lock().unwrap().get(recipient).copied()
    }

    pub(crate) async fn reached(channel_id: Uuid, recipient: &[u8]) {
        let waiter = waiters().lock().unwrap().get(recipient).cloned();
        if let Some(waiter) = waiter {
            let (release, released) = oneshot::channel();
            if waiter.send((channel_id, release)).is_ok() {
                let _ = released.await;
            }
        }
    }
}

/// Emit a relay-signed membership notification event stored globally (channel_id = None).
///
/// kind:44100 = member added, kind:44101 = member removed. Every notice
/// carries its channel's type as `["t", <channel_type>]` (NIP-CL). This is
/// the only place that reads the channel type for notices. Every read and live
/// path shows a notice only to a filter that knows its type
/// (`buzz_core::filter::notice_visible`), so a client never sees a notice
/// about a type it does not know, such as a system channel.
/// The p tag addresses the target pubkey; the h tag carries the channel UUID as metadata.
/// Stored with channel_id = None so global subscribers receive it via slow-path fan-out.
pub async fn emit_membership_notification(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    channel_id: Uuid,
    target_pubkey: &[u8],
    actor_pubkey: &[u8],
    notification_kind: u32,
) -> anyhow::Result<()> {
    emit_membership_notification_tagged(
        tenant,
        state,
        channel_id,
        target_pubkey,
        actor_pubkey,
        notification_kind,
        &[],
    )
    .await
}

/// [`emit_membership_notification`] with `extra_tags` after the standard
/// ones. A tag that differs per cause, such as a moderation source, keeps two
/// notices in the same second from sharing one event id.
pub(crate) async fn emit_membership_notification_tagged(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    channel_id: Uuid,
    target_pubkey: &[u8],
    actor_pubkey: &[u8],
    notification_kind: u32,
    extra_tags: &[Tag],
) -> anyhow::Result<()> {
    // No channel row means no type to tag. Send nothing rather than an
    // untagged notice, which every client would treat as a legacy type.
    let Some(channel_type) = state
        .db
        .channel_type_of(Scope::Channel(tenant.community(), channel_id))
        .await?
    else {
        warn!(%channel_id, "membership notice skipped: channel not found");
        return Ok(());
    };
    emit_typed_membership_notification(
        tenant,
        state,
        channel_id,
        &channel_type,
        target_pubkey,
        actor_pubkey,
        notification_kind,
        extra_tags,
    )
    .await
}

/// [`emit_membership_notification`] for a caller that already read the
/// channel's type, such as a kind:9000 notifying several people.
#[allow(clippy::too_many_arguments)]
async fn emit_typed_membership_notification(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    channel_id: Uuid,
    channel_type: &str,
    target_pubkey: &[u8],
    actor_pubkey: &[u8],
    notification_kind: u32,
    extra_tags: &[Tag],
) -> anyhow::Result<()> {
    let target_hex = hex::encode(target_pubkey);
    let actor_hex = hex::encode(actor_pubkey);
    let channel_id_str = channel_id.to_string();

    let p_tag = Tag::parse(["p", &target_hex])
        .map_err(|e| anyhow::anyhow!("failed to build p tag: {e}"))?;
    let h_tag = Tag::parse(["h", &channel_id_str])
        .map_err(|e| anyhow::anyhow!("failed to build h tag: {e}"))?;

    let event_type = match notification_kind {
        KIND_MEMBER_ADDED_NOTIFICATION => "member_added",
        KIND_MEMBER_REMOVED_NOTIFICATION => "member_removed",
        _ => {
            return Err(anyhow::anyhow!(
                "invalid notification kind: {notification_kind}"
            ))
        }
    };

    let content = serde_json::json!({
        "type": event_type,
        "channel_id": channel_id_str,
        "actor": actor_hex,
    })
    .to_string();

    let type_tag = Tag::parse([buzz_core::filter::NOTICE_CHANNEL_TYPE_TAG, channel_type])
        .map_err(|e| anyhow::anyhow!("failed to build channel type tag: {e}"))?;
    #[cfg(test)]
    notice_barrier::reached(channel_id, target_pubkey).await;

    let builder = EventBuilder::new(Kind::Custom(notification_kind as u16), content)
        .tags([p_tag, h_tag, type_tag])
        .tags(extra_tags.iter().cloned());
    #[cfg(test)]
    let builder = match notice_barrier::pinned_created_at(target_pubkey) {
        Some(at) => builder.custom_created_at(nostr::Timestamp::from(at)),
        None => builder,
    };
    let event = builder
        .sign_with_keys(&state.relay_keypair)
        .map_err(|e| anyhow::anyhow!("failed to sign membership notification: {e}"))?;

    // Store with channel_id = None → globally scoped, reachable by global subscribers.
    let (stored, was_inserted) = state
        .db
        .insert_event(Scope::Home(tenant.community()), &event)
        .await
        .map_err(|e| anyhow::anyhow!("membership notification insert failed: {}", e.kind()))?;
    if !was_inserted {
        return Ok(());
    }

    // Fan-out only — skip search indexing and workflow evaluation. Publish through
    // Redis before local fan-out so agents connected to other relay pods receive
    // the global membership notification and can subscribe to the new channel.
    // Use the nil UUID sentinel for globally-scoped events, matching
    // `dispatch_persistent_event` and `fan_out_pubsub_event`.
    state.mark_local_event(tenant.community(), &stored.event.id);
    if let Err(e) = state
        .pubsub
        .publish_event(tenant, EventTopic::Global, &stored.event)
        .await
    {
        state
            .local_event_ids
            .invalidate(&(tenant.community(), stored.event.id.to_bytes()));
        warn!(
            channel = %channel_id,
            target_pubkey = %target_hex,
            kind = notification_kind,
            "membership notification Redis publish failed: {e}"
        );
    }

    // Routed through the guarded send path for uniformity; the access gate no-ops
    // for these globally-scoped (channel_id = None) events.
    crate::handlers::event::fan_out_event_to_local_subscribers(state, tenant.community(), &stored)
        .await;

    info!(
        channel = %channel_id,
        target_pubkey = %target_hex,
        kind = notification_kind,
        "membership notification emitted"
    );
    Ok(())
}

/// kind:9002 tags that only a channel owner or admin may change.
const PRIVILEGED_METADATA_TAGS: &[&str] = &[
    "name",
    "about",
    "archived",
    "visibility",
    "ttl",
    "t",
    "join_role",
    "unlisted",
    "admin_adds",
];

/// kind:9002 tags that any member who may post may change.
const MEMBER_METADATA_TAGS: &[&str] = &["topic", "purpose"];

/// kind:9002 tags that a relay owner or admin may change, whatever their
/// channel role.
const RELAY_ROLE_METADATA_TAGS: &[&str] = &["auto_join"];

/// True when `kind` is a kind:9002 tag that changes channel metadata.
fn is_metadata_tag(kind: &str) -> bool {
    PRIVILEGED_METADATA_TAGS.contains(&kind)
        || MEMBER_METADATA_TAGS.contains(&kind)
        || RELAY_ROLE_METADATA_TAGS.contains(&kind)
}

/// True when a relay operator sends `event` and it only renames `channel`, a
/// listed channel: open, not unlisted, a stream or forum, and not deleted.
/// Those are the channels whose names must be unique, so this is the repair
/// path for a duplicate name and grants nothing else.
async fn operator_may_rename(
    state: &crate::state::AppState,
    event: &Event,
    channel: &buzz_db::channel::ChannelRecord,
) -> anyhow::Result<bool> {
    let listed = channel.visibility == "open"
        && !channel.unlisted
        && matches!(channel.channel_type.as_str(), "stream" | "forum")
        && channel.deleted_at.is_none();
    Ok(listed
        && is_rename_only(event)
        && actor_is_relay_operator(state, event.pubkey.to_bytes()).await?)
}

/// True when the only metadata a kind:9002 changes is the channel name.
fn is_rename_only(event: &Event) -> bool {
    let mut changes = event
        .tags
        .iter()
        .map(|t| t.kind().to_string())
        .filter(|kind| is_metadata_tag(kind));
    changes.all(|kind| kind == "name") && event.tags.iter().any(|t| t.kind().to_string() == "name")
}

/// True when `pubkey` holds the relay operator role. A roster lookup failure
/// is an error, never "not an operator".
async fn actor_is_relay_operator(
    state: &crate::state::AppState,
    pubkey: [u8; 32],
) -> anyhow::Result<bool> {
    crate::api::admin::is_relay_operator(state, pubkey)
        .await
        .map_err(|e| anyhow::anyhow!("relay staff lookup failed: {}", e.message))
}

/// Sign, store (replacing previous), and fan-out one of a channel's
/// relay-signed kind:39000/39001 events, with the tags `build_tags` makes
/// from the channel and its members.
///
/// The inputs, the timestamp and the replacement all sit behind the event's
/// replacement lock (see `LockedGroupStateSnapshot`). Read outside it, an
/// auto-join that read `auto_join` before a racing kind:9002 cleared it
/// stored its snapshot after the edit's, at the same or a later second, and
/// the stale tag stayed live.
async fn emit_addressable_discovery_event(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    channel_id: Uuid,
    kind: u32,
    relay_pubkey_hex: &str,
    build_tags: impl FnOnce(
        &buzz_db::channel::ChannelRecord,
        &[MemberRecord],
    ) -> anyhow::Result<Vec<Tag>>,
) -> anyhow::Result<()> {
    #[cfg(test)]
    crate::nip_fi_test_hooks::before_group_state_lock(tenant.community()).await;
    let snapshot = state
        .db
        .lock_group_state_snapshot(
            Scope::Channel(tenant.community(), channel_id),
            kind as i32,
            &state.relay_keypair.public_key().to_bytes(),
        )
        .await?;
    #[cfg(test)]
    crate::nip_fi_test_hooks::after_group_state_read(tenant.community()).await;
    let tags = build_tags(&snapshot.channel, &snapshot.members)?;
    // One second past the live event, so the replacement never loses a
    // same-second tiebreak (NIP-16: lower event ID wins, which is random).
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let ts = snapshot
        .latest_created_at
        .map(|timestamp| timestamp + 1)
        .unwrap_or(now)
        .max(now);

    let event = EventBuilder::new(Kind::Custom(kind as u16), "")
        .tags(tags)
        .custom_created_at(nostr::Timestamp::from(ts))
        .sign_with_keys(&state.relay_keypair)
        .map_err(|e| anyhow::anyhow!("failed to sign kind:{kind}: {e}"))?;

    let (stored, was_inserted) = snapshot
        .replace(&event)
        .await
        .map_err(|e| anyhow::anyhow!("channel state write failed: {}", e.kind()))?;
    if was_inserted {
        let kind_u32 = event_kind_u32(&stored.event);
        dispatch_persistent_event(tenant, state, &stored, kind_u32, relay_pubkey_hex, None).await;
    }
    Ok(())
}

/// The key whose place in `channel_id` answers for `signer` (SPEC §3.3): in a
/// team, a person's own agent stands where its person stands and its own row
/// counts for nothing; anyone else, and anywhere else, stands as themselves.
/// `None` for an agent whose person has left the workspace: no place counts.
///
/// What only a workspace owner or admin may do (looking after a team with no
/// owner, deleting any team) is never judged through this: it stays the
/// signer's own (Miky, 2026-12-08).
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-persons-agent-is-with-them-wherever-they-are-and-is-never-a-member-beside-them.md
pub(crate) async fn standing_key(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    channel_id: Uuid,
    signer: &[u8],
) -> anyhow::Result<Option<Vec<u8>>> {
    use buzz_db::channel_members::TeamStanding;
    Ok(
        match state
            .db
            .team_standing(tenant.community(), channel_id, signer)
            .await?
        {
            TeamStanding::Own => Some(signer.to_vec()),
            TeamStanding::Person(person) => Some(person),
            TeamStanding::Nobody => None,
        },
    )
}

/// Whether a `kind:9007` creates a team for the twins rule: a stream or forum
/// (its `channel_type`, `stream` when absent), never a DM.
fn creates_a_team(event: &Event) -> bool {
    matches!(
        extract_tag_value(event, "channel_type").as_deref(),
        None | Some("stream") | Some("forum")
    )
}

/// Who a `kind:9007` makes the new group's creator and first owner: its
/// signer, or its person when the signer is a person's own agent creating a
/// team (SPEC §3.3: what the agent creates is its person's). `None` for an
/// agent whose person has left the workspace.
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-persons-agent-is-with-them-wherever-they-are-and-is-never-a-member-beside-them.md
pub(crate) async fn creator_of(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    event: &Event,
) -> anyhow::Result<Option<Vec<u8>>> {
    use buzz_db::channel_members::TeamStanding;
    let signer = event.pubkey.to_bytes().to_vec();
    if !creates_a_team(event) {
        return Ok(Some(signer));
    }
    Ok(
        match state.db.agent_standing(tenant.community(), &signer).await? {
            TeamStanding::Own => Some(signer),
            TeamStanding::Person(person) => Some(person),
            TeamStanding::Nobody => None,
        },
    )
}

/// [`standing_key`], refusing an agent whose person has left the workspace.
async fn standing_key_or_refuse(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    channel_id: Uuid,
    signer: &[u8],
) -> anyhow::Result<Vec<u8>> {
    standing_key(tenant, state, channel_id, signer)
        .await?
        .ok_or_else(|| anyhow::anyhow!(Code::NotInCompany.refuse(AGENTS_PERSON_LEFT)))
}

/// Why a person's own agent changes nothing once its person has left.
const AGENTS_PERSON_LEFT: &str = "the person this agent works for is not in the company";

/// Whether `signer` may change a group's owner/admin settings (a kind:9002
/// name, archive or visibility): an owner or admin of the group, standing as
/// its person when it is a person's own agent, or a workspace owner or admin
/// signing themselves on a team with no owner.
async fn may_change_group_settings(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    channel_id: Uuid,
    signer: &[u8],
) -> anyhow::Result<bool> {
    let members = state.db.get_members(Scope::Channel(tenant.community(), channel_id)).await?;
    if let Some(actor) = standing_key(tenant, state, channel_id, signer).await? {
        if members
            .iter()
            .any(|m| m.pubkey == actor && (m.role == "owner" || m.role == "admin"))
        {
            return Ok(true);
        }
    }
    // why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-team-with-no-owner-is-looked-after-by-the-workspaces-admins.md
    // A person's own agent listed as an owner leaves it with none (SPEC §3.3).
    looks_after_ownerless_team(tenant, state, channel_id, signer).await
}

/// Whether `actor` looks after `channel_id` as a team with no owner (SPEC
/// §3.3): a team — it holds a relay-signed `kind:30890` — with no active
/// owner, and `actor` an owner or admin of the workspace on the relay's
/// roster. A DM or another group that is not a team is never looked after.
///
/// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-team-with-no-owner-is-looked-after-by-the-workspaces-admins.md
pub(crate) async fn looks_after_ownerless_team(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    channel_id: Uuid,
    actor: &[u8],
) -> anyhow::Result<bool> {
    Ok(state
        .db
        .acts_as_owner_of_ownerless(tenant.community(), channel_id, actor)
        .await?
        && holds_folder_state(tenant, state, channel_id).await?)
}

/// Whether a channel keeps its last owner when they leave (SPEC §3.3, §3.4):
/// the Company team does, and so does a group that is not a team, since
/// nobody would look after it. Any other team lets its last owner go.
async fn keeps_last_owner(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    channel: &buzz_db::channel::ChannelRecord,
) -> anyhow::Result<bool> {
    Ok(channel.company || !holds_folder_state(tenant, state, channel.id).await?)
}

/// Refuse a `kind:1852` Folder command before it is stored when it names the
/// Folder (renaming is a 9002 for owners and admins only), targets a group
/// that is never a Folder (a DM, a workflow or system channel), or would start
/// a group's listing without the group's owner or admin (Estiva fd9fd483,
/// security review 4 and 5, answer 3). Once a listing exists, any member who
/// may write in the group organises it.
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/only-owners-and-admins-rename-or-archive-a-folder.md
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-folder-is-a-group-the-relay-lists.md
pub(crate) async fn validate_folder_command(
    tenant: &TenantContext,
    event: &Event,
    state: &Arc<AppState>,
) -> anyhow::Result<()> {
    if event.tags.iter().any(|t| t.kind().to_string() == "name") {
        anyhow::bail!("a team command never carries a name");
    }
    if let Some(reason) = buzz_core::listing::address_refusal(&folder_entries(event)) {
        anyhow::bail!("{reason}");
    }
    let channel_id =
        extract_h_tag_channel(event).ok_or_else(|| anyhow::anyhow!("missing h tag"))?;
    ensure_folder_channel(tenant, state, channel_id).await?;
    if let Some(source) = move_source(event)? {
        for team in [source, channel_id] {
            if room_of(tenant, state, team).await? != Room::Open {
                anyhow::bail!(Code::OtherRoom.refuse("nothing moves into or out of a private team"));
            }
        }
        return validate_move(tenant, event, state, source, channel_id).await;
    }
    let listing = read_folder_state(tenant, state, channel_id).await?;
    if listing.is_none()
        && !may_change_group_settings(tenant, state, channel_id, &event.pubkey.to_bytes()).await?
    {
        anyhow::bail!("only the team's owners and admins start its listing");
    }
    let op = extract_tag_value(event, "op").unwrap_or_default();
    let named = folder_entries(event);
    let current = listing.as_ref().map(folder_contents_of).unwrap_or_default();
    let holders = holders_of_every_id(tenant, state, current.iter().chain(&named)).await?;
    if folder_command_touches_roles(&op, &current, &named, &holders)
        && !is_posting_member(tenant, state, channel_id, &event.pubkey.to_bytes()).await?
    {
        anyhow::bail!(Code::NotMember.refuse(ONLY_MEMBERS_MARK));
    }
    // Only what the command puts on the list: taking a file off is never
    // refused, and one already listed stays as it is.
    let added: Vec<FolderEntry> = if op == "remove" {
        Vec::new()
    } else {
        named
            .iter()
            .filter(|e| !current.iter().any(|c| c.is(e, &holders)))
            .cloned()
            .collect()
    };
    // The access refusal comes before the room's, so `other-room` never tells
    // someone outside a private team that a topic exists inside it: a topic
    // they cannot open answers as one that does not exist.
    // why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-refusal-starts-with-a-reason-code-every-app-reads.md
    // The same holds for anything else a list names, whatever its kind: one
    // the relay does not hold, or one the signer could not read, answers
    // alike.
    let listed: Vec<&FolderEntry> = added.iter().collect();
    if !may_open_topics(tenant, state, event, &listed, true, &holders).await?
        || !may_list(tenant, state, event, &listed, true, &holders).await?
    {
        anyhow::bail!(Code::NotMember.refuse(FILE_YOU_CANNOT_OPEN));
    }
    if let Some(reason) = other_room_refusal(tenant, state, channel_id, &added).await? {
        anyhow::bail!("{reason}");
    }
    if let Some(reason) =
        list_change_refusal(tenant, state, event, channel_id, &current, &holders).await?
    {
        anyhow::bail!("{reason}");
    }
    Ok(())
}

/// Which room of which kind of team a group is (SPEC §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Room {
    /// A team the whole company reads and anyone may join, or any open group.
    Open,
    /// A private team, or a private group that becomes one at its first list.
    Inside,
    /// A private team's front.
    Front,
}

/// The room `channel_id` is.
pub(crate) async fn room_of(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    channel_id: Uuid,
) -> anyhow::Result<Room> {
    let channel = state
        .db
        .get_channel_for_event_write(Scope::Channel(tenant.community(), channel_id))
        .await?;
    Ok(if channel.front_of.is_some() {
        Room::Front
    } else if channel.visibility != buzz_core::channel::ChannelVisibility::Open.as_str() {
        Room::Inside
    } else {
        Room::Open
    })
}

/// Why a highlight filed in `channel_id` may not carry `sources`, or `None`.
///
/// Everyone who can read a highlight can always open its source: it is filed
/// in its source's own team, or its source is read by the whole company (an
/// open team, a private team's front). A private team marking another
/// private team's file is refused even when its people read both today,
/// since anyone in it may add someone later and this is checked only once.
/// A source this relay does not hold gets the same refusal as one in a
/// private team, so the refusal never says a private file exists. Then the
/// pin must be one of the source's saves: its first record or a change of it.
/// No team on this relay has readers outside the company yet (a shared team
/// is not built), so "read by the whole company" is the room alone.
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/an-item-shows-its-source-as-marked-and-the-relay-refuses-one-its-readers-cannot-read.md
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-highlight-points-into-a-document-as-a-comment-does-and-keeps-the-words-it-quotes.md
pub(crate) async fn highlight_source_refusal(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    channel_id: Uuid,
    sources: &buzz_core::fields::HighlightSources,
) -> anyhow::Result<Option<String>> {
    let unreadable = || {
        Some(Code::SourceReaders.refuse(
            "everyone who reads a highlight must read its source: \
             file it in its source's team, or mark a file the whole company reads",
        ))
    };
    let Some(address) = address_holding(tenant, state, &sources.file).await? else {
        return Ok(unreadable());
    };
    let Some((_, home)) = stored_root_of(tenant, state, &address).await? else {
        return Ok(unreadable());
    };
    if !read_from(tenant, state, home, channel_id).await? {
        return Ok(unreadable());
    }
    passages_refusal(tenant, state, &sources.file, channel_id, &sources.passages).await
}

/// Why a suggestion that a file list another is refused (`source-readers`),
/// or `None`: everyone who reads the suggestion's team must read the listed
/// file, as everyone who reads a highlight must read its source, so a
/// signal is never offered where its words would reach people who cannot
/// read its page. The listed file is named by its id (`lists:<d>`); one this
/// relay does not hold is refused the same way, so the refusal never says a
/// private file exists (SPEC §6.16, HIGH-6).
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/an-app-that-uses-a-signal-lists-it-on-its-own-file-and-the-add-counts-for-that-files-readers.md
pub(crate) async fn listed_file_readers_refusal(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    team: Uuid,
    listed: &str,
) -> anyhow::Result<Option<String>> {
    let unreadable = || {
        Some(Code::SourceReaders.refuse(
            "everyone who reads a suggestion must read the file it would list: \
             suggest it in that file's team, or one whose readers all read it",
        ))
    };
    let Some(address) = address_holding(tenant, state, listed).await? else {
        return Ok(unreadable());
    };
    let Some((_, home)) = stored_root_of(tenant, state, &address).await? else {
        return Ok(unreadable());
    };
    if !read_from(tenant, state, home, team).await? {
        return Ok(unreadable());
    }
    Ok(None)
}

/// Why a change of a highlight's sources is refused before it is stored, or
/// `None`: every passage of the new list must be in the file the highlight
/// was made from. That the list only grows is checked with the file locked,
/// where the stored value is read (buzz-db `sources_change_refusal`); its
/// readers were checked when it was made, and its team and file never change.
/// The highlight is found by its file's first form, so a change naming a form
/// it was converted to is checked the same way, and only a change filed in
/// its team is checked: one from elsewhere is refused as naming no file, and
/// learns nothing about it.
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/an-item-shows-its-source-as-marked-and-the-relay-refuses-one-its-readers-cannot-read.md
pub(crate) async fn highlight_sources_change_refusal(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    tags: &[Vec<String>],
) -> anyhow::Result<Option<String>> {
    use buzz_core::fields::{parse_file_address, parse_sources, value_of, Root, SOURCES_FIELD};
    // A change naming the field with no value is refused under the lock.
    let Some(value) = value_of(tags, SOURCES_FIELD) else {
        return Ok(None);
    };
    let first = |name: &str| {
        tags.iter()
            .find(|t| t.first().is_some_and(|n| n == name))
            .and_then(|t| t.get(1))
    };
    let Some(file) = first("a").and_then(|a| parse_file_address(a)) else {
        return Ok(None);
    };
    let forms = state
        .db
        .file_form_addresses(tenant.community(), &file.d)
        .await?;
    let first_form = forms
        .first()
        .cloned()
        .unwrap_or_else(|| file.to_tag_value());
    let Some(root) = stored_root_event(tenant, state, &first_form).await? else {
        return Ok(None);
    };
    let root_tags: Vec<Vec<String>> = root
        .event
        .tags
        .iter()
        .map(|t| t.as_slice().to_vec())
        .collect();
    let team = Root::folder_of(&root_tags);
    if team.is_none() || team.as_deref() != first("h").map(String::as_str) {
        return Ok(None);
    }
    let ids: Vec<&String> = root_tags
        .iter()
        .filter(|t| t.first().is_some_and(|n| n == "o"))
        .filter_map(|t| t.get(1))
        .collect();
    // A highlight made without sources is refused under the lock, in words
    // that name no file.
    let ([source], Some(team)) = (ids.as_slice(), root.channel_id) else {
        return Ok(None);
    };
    let passages = match parse_sources(value) {
        Ok(passages) => passages,
        Err(reason) => return Ok(Some(reason)),
    };
    passages_refusal(tenant, state, source, team, &passages).await
}

/// The address this relay holds a file id at, if it holds it at exactly one.
async fn address_holding(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    file: &str,
) -> anyhow::Result<Option<String>> {
    let holders = buzz_core::listing::Holders::new(
        state
            .db
            .file_addresses_holding(tenant.community(), &[file.to_string()])
            .await?,
    );
    Ok(holders.address_of(file).map(str::to_string))
}

/// Whether everyone who reads `team` reads what is stored in `home`: it is
/// `team` itself, or a room the whole company reads (an open team, a private
/// team's front). A deleted team answers as a private one does, so a refusal
/// never says it existed.
async fn read_from(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    home: Uuid,
    team: Uuid,
) -> anyhow::Result<bool> {
    if home == team {
        return Ok(true);
    }
    match room_of(tenant, state, home).await {
        Ok(room) => Ok(room != Room::Inside),
        Err(e)
            if matches!(
                e.downcast_ref::<buzz_db::DbError>(),
                Some(buzz_db::DbError::ChannelNotFound(_))
            ) =>
        {
            Ok(false)
        }
        Err(e) => Err(e),
    }
}

/// Why a passage is not in the file `file` (`bad-source`), or one a reader of
/// `team` cannot read (`source-readers`), or `None`. A passage of text pins a
/// save of it: a first record of one of its forms, or a change of its text
/// (§6.10) whose `a` names one, since a title change holds no passage. A
/// passage of a comment names a comment on it: a `kind:1111` whose root `A`
/// names one of its forms, filed where `team` reads. A deleted comment or
/// save is still the passage it was, so a highlight that holds one can grow.
async fn passages_refusal(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    file: &str,
    team: Uuid,
    passages: &[buzz_core::fields::SourcePassage],
) -> anyhow::Result<Option<String>> {
    use buzz_core::fields::SourceAt;
    let addresses = state
        .db
        .file_form_addresses(tenant.community(), file)
        .await?;
    let mut roots = Vec::new();
    for address in &addresses {
        if let Some((root_id, _)) = stored_root_of(tenant, state, address).await? {
            roots.push(root_id);
        }
    }
    if roots.is_empty() {
        return Ok(Some(Code::BadSource.refuse(
            "a highlight's passages stay in the file it was made from",
        )));
    }
    for passage in passages {
        let (id, comment) = match &passage.at {
            SourceAt::Text { pin, .. } if roots.contains(pin) => continue,
            SourceAt::Text { pin, .. } => (pin, false),
            SourceAt::Comment { id } => (id, true),
        };
        let stored = match hex::decode(id) {
            Ok(bytes) => {
                state
                    .db
                    .get_event_by_id_including_deleted_for_event_write(Scope::Community(tenant.community()), &bytes)
                    .await?
            }
            Err(_) => None,
        };
        let names_file = |stored: &StoredEvent, name: &str| {
            stored
                .event
                .tags
                .iter()
                .find(|t| t.as_slice().first().is_some_and(|n| n == name))
                .and_then(|t| t.as_slice().get(1))
                .is_some_and(|a| addresses.contains(a))
        };
        let names_field = |stored: &StoredEvent| {
            stored.event.tags.iter().any(|t| {
                let v = t.as_slice();
                matches!(v.first().map(String::as_str), Some("field" | "set"))
                    && v.get(1).is_some_and(|f| f == "description")
            })
        };
        let holds = stored.as_ref().is_some_and(|stored| {
            let kind = u32::from(stored.event.kind.as_u16());
            if comment {
                kind == buzz_core::kind::KIND_COMMENT && names_file(stored, "A")
            } else {
                kind == buzz_core::kind::KIND_LL_CHANGE
                    && names_file(stored, "a")
                    && names_field(stored)
            }
        });
        if !holds {
            return Ok(Some(Code::BadSource.refuse(if comment {
                "a highlight's comment passage names a comment on its file"
            } else {
                "a highlight pins a save of its source: its first record or a change of its text"
            })));
        }
        // A comment is filed in a team of its own, which may not be the file's.
        if let Some(home) = stored.and_then(|s| s.channel_id) {
            if comment && !read_from(tenant, state, home, team).await? {
                return Ok(Some(Code::SourceReaders.refuse(
                    "everyone who reads a highlight must read the comments it marks",
                )));
            }
        }
    }
    Ok(None)
}

/// The first record stored at `address`, if this relay holds one.
async fn stored_root_event(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    address: &str,
) -> anyhow::Result<Option<StoredEvent>> {
    let mut parts = address.splitn(3, ':');
    let (Some(kind), Some(author), Some(d)) = (parts.next(), parts.next(), parts.next()) else {
        return Ok(None);
    };
    let (Ok(kind), Ok(author)) = (kind.parse::<i32>(), hex::decode(author)) else {
        return Ok(None);
    };
    let found = query_for_write_in_own_scope(&state.db, &buzz_db::event::EventQuery {
            kinds: Some(vec![kind]),
            authors: Some(vec![author]),
            d_tags: Some(vec![d.to_string()]),
            limit: Some(1),
            ..buzz_db::event::EventQuery::for_community(tenant.community())
        })
        .await?;
    Ok(found.into_iter().next())
}

/// The id (lowercase hex) of the first record at `address` and the group it is
/// stored in, if this relay holds it in one.
async fn stored_root_of(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    address: &str,
) -> anyhow::Result<Option<(String, Uuid)>> {
    Ok(stored_root_event(tenant, state, address)
        .await?
        .and_then(|stored| Some((stored.event.id.to_hex(), stored.channel_id?))))
}

/// Why `entries` cannot go on `channel_id`'s list: a private team's inside or
/// front lists only the files stored in that room, and no other team lists a
/// file stored in a private team's inside. Until Publish has its own record, a
/// thing is made in one room and stays there, and a list never makes it look
/// readable by people who cannot read it (SPEC §3.1, §3.3).
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-private-team-has-a-front-room-and-an-inside-room.md
async fn other_room_refusal(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    channel_id: Uuid,
    entries: &[FolderEntry],
) -> anyhow::Result<Option<String>> {
    if entries.is_empty() {
        return Ok(None);
    }
    let room = room_of(tenant, state, channel_id).await?;
    let holders = holders_of_every_id(tenant, state, entries.iter()).await?;
    for entry in entries {
        let address = match entry.tag.as_str() {
            "a" => Some(entry.value.as_str()),
            _ => holders.address_of(&entry.value),
        };
        let home = match address {
            Some(address) => stored_home_of(tenant, state, address).await?,
            None => None,
        };
        let Some(home) = home else {
            continue;
        };
        let refused = match room {
            Room::Inside | Room::Front => home != channel_id,
            Room::Open => room_of(tenant, state, home).await? == Room::Inside,
        };
        if refused {
            return Ok(Some(Code::OtherRoom.refuse(
                "a file stays where it was made: inside the team, or shared with everyone",
            )));
        }
    }
    Ok(None)
}

/// Whether the signer of `event` could read everything `entries` name that is
/// not a topic (topics answer to [`may_open_topics`]), whatever its kind: the
/// server holds it, and the signer could fetch it themselves, by the read rule
/// every read path uses ([`super::req::event_visible_to_reader`]: an
/// author-only event answers anyone else as missing) and as a reader of the
/// group it is stored in. An entry the server holds nothing at, by address or
/// by an id held at no address it still serves, is refused when
/// `unheld_refused` (what a command newly lists) and passed otherwise (what
/// the list already shows, so a dead entry can still be taken off or moved).
/// SPEC §3.3.
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-teams-list-names-only-what-the-server-holds-and-you-could-read.md
async fn may_list(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    event: &Event,
    entries: &[&FolderEntry],
    unheld_refused: bool,
    holders: &buzz_core::listing::Holders,
) -> anyhow::Result<bool> {
    let signer = event.pubkey.to_bytes();
    let mut homes = Vec::new();
    for entry in entries {
        if topic_address_of(entry, holders).is_some() {
            continue;
        }
        let address = match entry.tag.as_str() {
            "a" => Some(entry.value.as_str()),
            _ => holders.address_of(&entry.value),
        };
        let held = match address {
            Some(address) => served_at(tenant, state, address).await?,
            None => None,
        };
        let Some(held) = held else {
            if unheld_refused {
                return Ok(false);
            }
            continue;
        };
        if !super::req::event_visible_to_reader(&held.event, &signer) {
            return Ok(false);
        }
        homes.extend(held.channel_id);
    }
    homes.sort_unstable();
    homes.dedup();
    for home in homes {
        match super::ingest::check_channel_membership(
            tenant.community(),
            state,
            home,
            &event.pubkey.to_bytes(),
            None,
            super::ingest::ChannelWrite::Membership,
        )
        .await
        {
            Ok(()) => {}
            Err(super::ingest::IngestError::Internal(reason)) => {
                return Err(StoreUnavailable(reason).into())
            }
            Err(_) => return Ok(false),
        }
    }
    Ok(true)
}

/// The group the file at `address` (`<kind>:<pubkey>:<d>`) is stored in, if
/// this relay holds it in one.
async fn stored_home_of(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    address: &str,
) -> anyhow::Result<Option<Uuid>> {
    Ok(served_at(tenant, state, address)
        .await?
        .and_then(|stored| stored.channel_id))
}

/// The event this relay still serves at `address` (`<kind>:<pubkey>:<d>`):
/// a file deleted by its own field is still served; a row removed for good
/// is not.
async fn served_at(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    address: &str,
) -> anyhow::Result<Option<StoredEvent>> {
    let mut parts = address.splitn(3, ':');
    let (Some(kind), Some(author), Some(d)) = (parts.next(), parts.next(), parts.next()) else {
        return Ok(None);
    };
    let (Ok(kind), Ok(author)) = (kind.parse::<i32>(), hex::decode(author)) else {
        return Ok(None);
    };
    let found = query_for_write_in_own_scope(&state.db, &buzz_db::event::EventQuery {
            kinds: Some(vec![kind]),
            authors: Some(vec![author]),
            d_tags: Some(vec![d.to_string()]),
            limit: Some(1),
            ..buzz_db::event::EventQuery::for_community(tenant.community())
        })
        .await
        .map_err(|e| {
            warn!(error = %e, "reading the file a list names failed");
            StoreUnavailable("error: the relay could not read the file a list names".into())
        })?;
    Ok(found.into_iter().next())
}

/// Refuse a group that is never a Folder: a DM, a workflow or system channel.
async fn ensure_folder_channel(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    channel_id: Uuid,
) -> anyhow::Result<()> {
    use buzz_core::channel::ChannelType;
    let channel_type = state
        .db
        .channel_type_of(Scope::Channel(tenant.community(), channel_id))
        .await?;
    match channel_type.as_deref() {
        Some(t) if t == ChannelType::Stream.as_str() || t == ChannelType::Forum.as_str() => Ok(()),
        Some(t) if t == ChannelType::Dm.as_str() => anyhow::bail!("a DM is not a team"),
        Some(t) => anyhow::bail!("a {t} channel is not a team"),
        None => anyhow::bail!("channel not found"),
    }
}

/// The team a `move` takes its files from, or `None` for any other op. The
/// tag's shape was checked at ingest (`buzz_core::listing::move_source_refusal`).
pub(crate) fn move_source(event: &Event) -> anyhow::Result<Option<Uuid>> {
    if extract_tag_value(event, "op").as_deref() != Some("move") {
        return Ok(None);
    }
    let source = extract_tag_value(event, buzz_core::listing::MOVE_SOURCE)
        .ok_or_else(|| anyhow::anyhow!("a move names the team its files leave in from"))?;
    Uuid::parse_str(&source)
        .map(Some)
        .map_err(|_| anyhow::anyhow!("a move's from is a team's id"))
}

/// Refuse a `move` before it is stored, against the listings held now; the
/// store checks it again under both teams' locks (`persist_folder_move`).
/// Writing in the source at all is the ingest gate's (`check_channel_write`),
/// as the target's is the `h` gate's.
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-topic-always-has-a-team-and-moves-in-one-action.md
async fn validate_move(
    tenant: &TenantContext,
    event: &Event,
    state: &Arc<AppState>,
    source: Uuid,
    target: Uuid,
) -> anyhow::Result<()> {
    if source == target {
        anyhow::bail!("a move's from and h are two different teams");
    }
    ensure_folder_channel(tenant, state, source).await?;
    // A resent move is answered as a duplicate by the store step: checked
    // now, it would be refused for the files it already moved.
    if stored_move(tenant, state, event).await?.is_some() {
        return Ok(());
    }
    plan_move(tenant, state, event, source, target, &folder_entries(event))
        .await?
        .map(|_| ())
        .map_err(|reason| anyhow::anyhow!(reason))
}

/// A move worked out against both listings the relay holds now, or why it is
/// refused: both teams hold a listing, the source lists every named topic and
/// at least one named entry, the mover can open every topic it moves, neither
/// team is archived when a topic moves, and a side whose marks it changes
/// needs the mover on that team's roster (taking a space out of the source,
/// or marking one in the target).
async fn plan_move(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    event: &Event,
    source: Uuid,
    target: Uuid,
    named: &[FolderEntry],
) -> anyhow::Result<Result<buzz_core::listing::Move, String>> {
    let (Some(from), Some(to)) = (
        read_folder_state(tenant, state, source).await?,
        read_folder_state(tenant, state, target).await?,
    ) else {
        return Ok(Err("a move needs both teams' listings".into()));
    };
    let (from, to) = (folder_contents_of(&from), folder_contents_of(&to));
    let holders = holders_of(tenant, state, from.iter().chain(&to).chain(named)).await?;
    // The source's list answers first: it says only what the mover, who
    // writes in the source, can read. A topic is a `30840` address, or an id
    // this relay holds as one.
    let is_topic = |entry: &FolderEntry| topic_address_of(entry, &holders).is_some();
    // But an id is a topic only to someone who could open it: one named by an
    // id the relay holds as a topic the mover cannot open answers as a
    // made-up id would, before `changed` could tell it exists.
    // why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-teams-list-names-only-what-the-server-holds-and-you-could-read.md
    let by_id: Vec<&FolderEntry> = named
        .iter()
        .filter(|n| n.tag != "a" && is_topic(n) && !from.iter().any(|e| e.is(n, &holders)))
        .collect();
    if !may_open_topics(tenant, state, event, &by_id, false, &holders).await? {
        return Ok(Err(Code::NotMember.refuse(FILE_YOU_CANNOT_OPEN)));
    }
    let plan = match buzz_core::listing::moved(&from, &to, named, is_topic, &holders) {
        Ok(plan) => plan,
        Err(reason) => return Ok(Err(reason)),
    };
    // Every topic named is now one the source lists. A move lists it on the
    // target, so the mover must be able to open it, as for an add.
    // why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-refusal-starts-with-a-reason-code-every-app-reads.md
    // So must every other file it names, whatever its kind: one the source
    // lists moves even when the relay no longer holds it, so a page moves
    // with everything listed under it; one the source does not list is put
    // on the target only when the relay holds it.
    // why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-teams-list-names-only-what-the-server-holds-and-you-could-read.md
    let moving: Vec<&FolderEntry> = named.iter().collect();
    let (listed, unlisted): (Vec<&FolderEntry>, Vec<&FolderEntry>) = moving
        .iter()
        .partition(|n| from.iter().any(|e| e.is(n, &holders)));
    if !may_open_topics(tenant, state, event, &moving, false, &holders).await?
        || !may_list(tenant, state, event, &listed, false, &holders).await?
        || !may_list(tenant, state, event, &unlisted, true, &holders).await?
    {
        return Ok(Err(Code::NotMember.refuse(FILE_YOU_CANNOT_OPEN)));
    }
    // Then, as for an add, a file stored in a private team never goes on an
    // open team's list.
    let arriving: Vec<FolderEntry> = named
        .iter()
        .filter(|n| !to.iter().any(|e| e.is(n, &holders)))
        .cloned()
        .collect();
    if let Some(reason) = other_room_refusal(tenant, state, target, &arriving).await? {
        return Ok(Err(reason));
    }
    // An archived team keeps its topics: none moves into or out of it, while
    // a project or an issue still does (§6.5).
    // why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/an-archived-teams-list-is-kept-by-the-server-and-a-topic-made-outside-a-team-is-the-company-teams.md
    if archive_keeps(tenant, state, &moving, &holders).await? {
        for team in [source, target] {
            if team_is_archived(tenant, state, team).await? {
                return Ok(Err(team_archived(team)));
            }
        }
    }
    let actor = event.pubkey.to_bytes();
    for (touches, team) in [
        (plan.source_touches_roles, source),
        (plan.target_touches_roles, target),
    ] {
        if touches && !is_posting_member(tenant, state, team, &actor).await? {
            return Ok(Err(Code::NotMember.refuse(ONLY_MEMBERS_MARK)));
        }
    }
    Ok(Ok(plan))
}

/// Who holds each id the `o` entries name: the full address of the file of
/// the five file kinds whose first record carries it (SPEC §3.3), so an `a`
/// is folded with an `o` only when it is that address, never because its `d`
/// matches. A deleted file still holds its id, so a removal by address after
/// a delete still takes its `o` off. One query for all, every row; no `o`, no
/// query.
async fn holders_of<'e>(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    entries: impl Iterator<Item = &'e FolderEntry>,
) -> anyhow::Result<buzz_core::listing::Holders> {
    let mut ids: Vec<String> = entries
        .filter(|entry| entry.tag == "o")
        .map(|entry| entry.value.clone())
        .collect();
    ids.sort_unstable();
    ids.dedup();
    Ok(buzz_core::listing::Holders::new(
        state
            .db
            .file_addresses_holding(tenant.community(), &ids)
            .await?,
    ))
}

/// The live topics (`kind:30840`, not deleted) `entries` name, each with its
/// full address: an entry names one only at that address (an `a`) or by the
/// id held there (an `o`), never by an `a` that only ends in its id (SPEC
/// §3.3). One query for all, every row, so a command naming more topics than
/// a page holds has each one checked; none when no entry names a topic.
async fn live_topics(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    entries: &[&FolderEntry],
    holders: &buzz_core::listing::Holders,
) -> anyhow::Result<Vec<(StoredEvent, String)>> {
    let addresses: Vec<&str> = entries
        .iter()
        .filter_map(|entry| topic_address_of(entry, holders))
        .collect();
    let mut ids: Vec<String> = addresses
        .iter()
        .filter_map(|address| address.splitn(3, ':').nth(2).map(str::to_string))
        .collect();
    ids.sort_unstable();
    ids.dedup();
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let topics = query_in_own_scope(&state.db, &buzz_db::event::EventQuery {
            kinds: Some(vec![buzz_core::kind::KIND_FILE as i32]),
            d_tags: Some(ids),
            limit: Some(i64::MAX),
            max_limit: Some(i64::MAX),
            ..buzz_db::event::EventQuery::for_community(tenant.community())
        })
        .await?;
    Ok(topics
        .into_iter()
        .filter_map(|topic| {
            let d = extract_tag_value(&topic.event, "d")?;
            let address = format!(
                "{}:{}:{d}",
                buzz_core::kind::KIND_FILE,
                topic.event.pubkey.to_hex()
            );
            let named = addresses.iter().any(|a| *a == address);
            named.then_some((topic, address))
        })
        .collect())
}

/// The refusal of a mark, an unmark, or a move or removal of a space, by
/// somebody who is not a member of the team (SPEC §3.3).
const ONLY_MEMBERS_MARK: &str = "only the team's members mark or unmark its spaces";

/// The refusal of a topic another team lists (SPEC §3.3): it comes by a move
/// from that team. Apps match `listed by one team`.
const ONE_TEAM_PER_TOPIC: &str =
    "a topic is listed by one team: move it from the other team instead";

/// The refusal of a `remove` (or a `set` leaving it out) of a live topic no
/// other team lists (SPEC §3.3 "A topic leaves a team only by moving"): it
/// leaves by a move, or once it is deleted or archived.
const TOPIC_LEAVES_BY_MOVING: &str =
    "a topic leaves a team only by moving: move it to another team instead";

/// The refusal of an `add` or `set` listing a topic no team lists anywhere
/// but its home (SPEC §3.3 "A topic no team lists has a home").
const TOPIC_GOES_HOME_FIRST: &str = "a topic on no team's list goes first to its home: the team it was made in, or the Company team";

/// The refusal of a command that would change an archived team's list (SPEC
/// §6.5 "No relay lock, but for a team's list"), after `team <id> `.
const TEAM_ARCHIVED: &str = "is archived; its list does not change";

/// [`TEAM_ARCHIVED`] for `team`, after its code.
fn team_archived(team: Uuid) -> String {
    Code::Archived.refuse(format_args!("team {team} {TEAM_ARCHIVED}"))
}

/// The refusal of an `add`, `set`, `remove` or `move` naming a file the signer
/// cannot open, of any kind, or one it newly lists that the relay holds
/// nothing at: one answer for both, so it never tells whether a file exists.
const FILE_YOU_CANNOT_OPEN: &str = "you may list only a file you can open";

/// The refusal of a first listing of a topic made outside any team, on a
/// relay with no Company team, by somebody who is not its author.
const AUTHOR_LISTS_FIRST: &str =
    "a topic made outside any team is listed first by its author, as no Company team is marked";

/// Whether a `kind:1852` changes the team's marks, read against the listing
/// the relay holds now (`buzz_core::listing::touches_roles`).
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/anyone-may-join-an-open-team-and-only-its-members-add-or-mark.md
fn folder_command_touches_roles(
    op: &str,
    current: &[FolderEntry],
    named: &[FolderEntry],
    holders: &buzz_core::listing::Holders,
) -> bool {
    buzz_core::listing::next(op, current, named, holders)
        .is_some_and(|next| buzz_core::listing::touches_roles(current, &next, named, holders))
}

/// [`holders_of`] for every id `entries` name, by `o` or as an address's `d`:
/// what the topic rules read, as they ask whether an `a` is the address of the
/// file holding its `d`. One query for all.
async fn holders_of_every_id<'e>(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    entries: impl Iterator<Item = &'e FolderEntry>,
) -> anyhow::Result<buzz_core::listing::Holders> {
    let mut ids: Vec<String> = entries.map(|entry| entry.file().to_string()).collect();
    ids.sort_unstable();
    ids.dedup();
    Ok(buzz_core::listing::Holders::new(
        state
            .db
            .file_addresses_holding(tenant.community(), &ids)
            .await?,
    ))
}

/// The address of the topic (`kind:30840`) an entry names, or `None` when it
/// names anything else: an `a` that is a topic's address, or an `o` of an id
/// a topic holds (SPEC §3.3). An `a` with a topic's id under another kind or
/// author is another file's address, not the topic's.
fn topic_address_of<'e>(
    entry: &'e FolderEntry,
    holders: &'e buzz_core::listing::Holders,
) -> Option<&'e str> {
    let address = match entry.tag.as_str() {
        "a" => entry.value.as_str(),
        _ => holders.address_of(&entry.value)?,
    };
    address
        .starts_with(&format!("{}:", buzz_core::kind::KIND_FILE))
        .then_some(address)
}

/// Every form a listing holds the topics among `entries` in: each topic's
/// address (in `a`), and its id (in `o`) when the file holding the id is at
/// that address, so an `o` and an `a` are one topic exactly where a listing
/// folds them (SPEC §3.3).
fn topics_named(
    entries: &[&FolderEntry],
    holders: &buzz_core::listing::Holders,
) -> (Vec<String>, Vec<String>) {
    let (mut addresses, mut ids) = (Vec::new(), Vec::new());
    for entry in entries {
        let Some(address) = topic_address_of(entry, holders) else {
            continue;
        };
        addresses.push(address.to_string());
        let id = address.splitn(3, ':').nth(2).unwrap_or_default();
        if let Some(held) = holders.address_of(id).filter(|held| *held == address) {
            addresses.push(held.to_string());
            ids.push(id.to_string());
        }
    }
    for values in [&mut addresses, &mut ids] {
        values.sort_unstable();
        values.dedup();
    }
    (addresses, ids)
}

/// Why the relay refuses the `add`, `remove` or `set` `event` on a team's
/// list, read against the listing it holds now, or `None` (SPEC §3.3, §6.5):
/// a topic the signer cannot open is never listed or taken off; an archived
/// team keeps its topics; a topic is listed by one team, leaves it only by
/// moving (or once deleted or archived), and goes first to its home (with no
/// Company team, first by its author). Checked at the gate and again under
/// the team's lock, as another command may have changed a list in between.
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-topic-always-has-a-team-and-moves-in-one-action.md
async fn list_change_refusal(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    event: &Event,
    channel_id: Uuid,
    current: &[FolderEntry],
    holders: &buzz_core::listing::Holders,
) -> anyhow::Result<Option<String>> {
    let op = extract_tag_value(event, "op").unwrap_or_default();
    let named = folder_entries(event);
    let Some(next) = buzz_core::listing::next(&op, current, &named, holders) else {
        return Ok(None);
    };
    let gone: Vec<&FolderEntry> = current
        .iter()
        .filter(|e| !next.iter().any(|n| n.is(e, holders)))
        .collect();
    // An entry the team lists already is not new, so re-marking or
    // unmarking it is never refused for another team's list or its home.
    let new: Vec<&FolderEntry> = match op.as_str() {
        "add" | "set" => named
            .iter()
            .filter(|n| !current.iter().any(|e| e.is(n, holders)))
            .collect(),
        _ => Vec::new(),
    };
    // The access refusal comes first, so no later answer tells the signer
    // anything about a topic they cannot open.
    // why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-refusal-starts-with-a-reason-code-every-app-reads.md
    // What a command lists must be a file the signer can open, and so must
    // what it takes off (a `remove`, or a `set` leaving it out), whatever its
    // kind.
    if !may_open_topics(tenant, state, event, &new, true, holders).await?
        || !may_open_topics(tenant, state, event, &gone, false, holders).await?
        || !may_list(tenant, state, event, &new, true, holders).await?
        || !may_list(tenant, state, event, &gone, false, holders).await?
    {
        return Ok(Some(Code::NotMember.refuse(FILE_YOU_CANNOT_OPEN)));
    }
    let changed: Vec<&FolderEntry> = named.iter().chain(gone.iter().copied()).collect();
    if archive_keeps(tenant, state, &changed, holders).await?
        && team_is_archived(tenant, state, channel_id).await?
    {
        return Ok(Some(team_archived(channel_id)));
    }
    if lists_another_teams_topic(tenant, state, channel_id, &new, holders).await? {
        return Ok(Some(Code::Changed.refuse(ONE_TEAM_PER_TOPIC)));
    }
    if removes_a_staying_topic(tenant, state, channel_id, &gone, holders).await? {
        return Ok(Some(Code::LeavesByMoving.refuse(TOPIC_LEAVES_BY_MOVING)));
    }
    // Past the check above no other team lists a new topic, and this one
    // does not yet: each is on no team's list, so it may come only home.
    for (topic, _) in live_topics(tenant, state, &new, holders).await? {
        match home_of(tenant, state, &topic).await? {
            Some(home) if home != channel_id => {
                return Ok(Some(Code::NotHome.refuse(TOPIC_GOES_HOME_FIRST)));
            }
            // With no Company team, the team that lists it first keeps it,
            // and only its author lists it first: the signer, never an
            // agent acting for its owner.
            // why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/every-server-has-a-company-team-and-without-one-the-first-team-to-list-a-topic-keeps-it.md
            None if topic.event.pubkey != event.pubkey => {
                return Ok(Some(Code::AuthorListsFirst.refuse(AUTHOR_LISTS_FIRST)));
            }
            _ => {}
        }
    }
    Ok(None)
}

/// A check could not read the store: the relay's error, which the client may
/// retry, never a refusal of the event.
#[derive(Debug)]
pub(crate) struct StoreUnavailable(pub(crate) String);

impl std::fmt::Display for StoreUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for StoreUnavailable {}

/// Whether the signer of `event` may open every topic `entries` name: each
/// one's `h` is a team (or group) they read, as a member or because it is
/// open, an agent where its owner does (the write gate's test, with no role
/// needed), each team checked once. A topic with no `h` is the workspace's,
/// open to everyone who got past its gate, and goes on to the home rule.
///
/// When `held_or_refused`, a topic address the relay holds nothing at (or
/// only deleted), and an id it holds no file at, are refused as a topic the
/// signer cannot open, so the answer never says whether one exists;
/// otherwise they are skipped, so a listing can still be cleaned of them.
async fn may_open_topics(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    event: &Event,
    entries: &[&FolderEntry],
    held_or_refused: bool,
    holders: &buzz_core::listing::Holders,
) -> anyhow::Result<bool> {
    let held = live_topics(tenant, state, entries, holders).await?;
    let mut teams = Vec::new();
    for entry in entries {
        if held_or_refused && entry.tag == "o" && holders.address_of(&entry.value).is_none() {
            return Ok(false);
        }
        let Some(address) = topic_address_of(entry, holders) else {
            continue;
        };
        let Some((topic, _)) = held.iter().find(|(_, held)| held == address) else {
            if held_or_refused {
                return Ok(false);
            }
            continue;
        };
        teams.extend(extract_h_tag_channel(&topic.event));
    }
    teams.sort_unstable();
    teams.dedup();
    for h in teams {
        match super::ingest::check_channel_membership(
            tenant.community(),
            state,
            h,
            &event.pubkey.to_bytes(),
            None,
            super::ingest::ChannelWrite::Membership,
        )
        .await
        {
            Ok(()) => {}
            Err(super::ingest::IngestError::Internal(reason)) => {
                return Err(StoreUnavailable(reason).into())
            }
            Err(_) => return Ok(false),
        }
    }
    Ok(true)
}

/// Whether an archived team keeps `changed` as they are: they name one of its
/// topics (SPEC §6.5). A project, an issue or a page, and a deleted file,
/// still come and go. The one place that chooses which entries an archived
/// team keeps: `Ok(!changed.is_empty())` would keep the whole list.
async fn archive_keeps(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    changed: &[&FolderEntry],
    holders: &buzz_core::listing::Holders,
) -> anyhow::Result<bool> {
    Ok(!live_topics(tenant, state, changed, holders)
        .await?
        .is_empty())
}

/// The owner each of `keys` is an agent of, by its newest stored profile
/// (SPEC §6.5; [`profile_owner`]). A key with no profile, or whose newest
/// profile names nobody, is absent.
///
/// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/the-relay-reads-whose-agent-a-key-is-from-its-current-profile.md
async fn profile_owners(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    keys: Vec<Vec<u8>>,
) -> anyhow::Result<std::collections::HashMap<Vec<u8>, Vec<u8>>> {
    let mut owners = std::collections::HashMap::new();
    if keys.is_empty() {
        return Ok(owners);
    }
    let limit = i64::try_from(keys.len().saturating_mul(4)).unwrap_or(i64::MAX);
    let profiles = query_in_own_scope(&state.db, &buzz_db::event::EventQuery {
            kinds: Some(vec![0]),
            authors: Some(keys),
            limit: Some(limit),
            ..buzz_db::event::EventQuery::for_community(tenant.community())
        })
        .await?;
    let mut newest: std::collections::HashMap<Vec<u8>, &Event> = std::collections::HashMap::new();
    for stored in &profiles {
        let event = &stored.event;
        let key = event.pubkey.to_bytes().to_vec();
        let newer = newest.get(&key).is_none_or(|seen| newer_profile(event, seen));
        if newer {
            newest.insert(key, event);
        }
    }
    for (key, event) in newest {
        if let Some(owner) = bot_profile_owner(event) {
            owners.insert(key, owner.to_bytes().to_vec());
        }
    }
    Ok(owners)
}

/// Whether profile `a` replaces profile `b`: the later `created_at`, and on a
/// tie the lower id (NIP-01's rule for replaceable events), as
/// [`profile_owners`] and the apps pick the newest.
pub(crate) fn newer_profile(a: &Event, b: &Event) -> bool {
    (a.created_at, std::cmp::Reverse(a.id)) > (b.created_at, std::cmp::Reverse(b.id))
}

/// The agent's newest stored profile (`kind:0`), by [`newer_profile`], or
/// `None` when the relay holds none.
pub(crate) async fn newest_profile(
    tenant: &TenantContext,
    state: &AppState,
    agent: &nostr::PublicKey,
) -> anyhow::Result<Option<Event>> {
    let profiles = query_in_own_scope(&state.db, &buzz_db::event::EventQuery {
            kinds: Some(vec![0]),
            authors: Some(vec![agent.to_bytes().to_vec()]),
            limit: Some(8),
            ..buzz_db::event::EventQuery::for_community(tenant.community())
        })
        .await?;
    Ok(profiles
        .into_iter()
        .map(|stored| stored.event)
        .reduce(|newest, event| if newer_profile(&event, &newest) { event } else { newest }))
}

/// The most profiles one reconciling pass reads.
const PROFILE_PASS_LIMIT: i64 = 20_000;

/// Bring every recorded owner in line with its key's newest stored profile
/// ([`sync_profile_owner`] for each key whose answer differs): a key whose
/// profile names an owner the relay has not recorded gains it, one whose
/// profile names another owner or nobody, or that has no profile, changes or
/// loses it. Repairs a profile side effect that failed, and, on the first pass
/// after this relay starts, every owner recorded before the profile became the
/// only source. Returns how many keys changed.
pub(crate) async fn reconcile_profile_owners(
    tenant: &TenantContext,
    state: &Arc<AppState>,
) -> anyhow::Result<usize> {
    let profiles = query_in_own_scope(&state.db, &buzz_db::event::EventQuery {
            kinds: Some(vec![0]),
            limit: Some(PROFILE_PASS_LIMIT),
            ..buzz_db::event::EventQuery::for_community(tenant.community())
        })
        .await?;
    if i64::try_from(profiles.len()).unwrap_or(i64::MAX) >= PROFILE_PASS_LIMIT {
        warn!(limit = PROFILE_PASS_LIMIT, "profile pass read its limit; owners past it are left to their profiles' side effects");
    }
    let mut newest: std::collections::HashMap<nostr::PublicKey, &Event> =
        std::collections::HashMap::new();
    for stored in &profiles {
        let event = &stored.event;
        if newest.get(&event.pubkey).is_none_or(|seen| newer_profile(event, seen)) {
            newest.insert(event.pubkey, event);
        }
    }
    let mut wanted: std::collections::HashMap<nostr::PublicKey, Option<Vec<u8>>> = newest
        .into_iter()
        .map(|(key, event)| (key, bot_profile_owner(event).map(|o| o.to_bytes().to_vec())))
        .collect();
    let recorded: std::collections::HashMap<Vec<u8>, Vec<u8>> = state
        .db
        .list_agent_owners(Scope::Home(tenant.community()))
        .await?
        .into_iter()
        .collect();
    for agent in recorded.keys() {
        if let Ok(key) = nostr::PublicKey::from_slice(agent) {
            wanted.entry(key).or_insert(None);
        }
    }
    let mut changed = 0;
    for (agent, owner) in wanted {
        if recorded.get(agent.as_bytes().as_slice()) == owner.as_ref() {
            continue;
        }
        match sync_profile_owner(tenant, state, &agent).await {
            Ok(true) => changed += 1,
            Ok(false) => {}
            Err(e) => warn!(agent = %agent, error = %e, "agent's owner not brought in line with its profile; retried by the next pass"),
        }
    }
    Ok(changed)
}

/// Make the relay's recorded owner of `agent` the one its newest stored profile
/// names (SPEC §6.5), after a profile was stored or deleted. Read from storage,
/// never from the event in hand, so a re-sent older profile changes nothing
/// and a deleted profile leaves whatever profile is still stored, usually
/// none (a newer profile replaces the older), to answer. A key that gains
/// an owner comes off the teams' lists (SPEC §3.3). Returns whether the
/// recorded owner changed.
///
/// Writes only when the recorded owner differs, so a profile that changes no
/// owner (a person's own, most often) takes no lock. A sync that read an
/// older profile can commit after one that read the newer, so each write is
/// followed by a fresh read, and the late writer puts the newest answer back.
///
/// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/the-relay-reads-whose-agent-a-key-is-from-its-current-profile.md
pub(crate) async fn sync_profile_owner(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    agent: &nostr::PublicKey,
) -> anyhow::Result<bool> {
    let mut changed_any = false;
    for _ in 0..PROFILE_SYNC_ROUNDS {
        let owner = newest_profile(tenant, state, agent)
            .await?
            .as_ref()
            .and_then(bot_profile_owner);
        let recorded = state
            .db
            .get_agent_channel_policy(Scope::Home(tenant.community()), agent.as_bytes())
            .await?
            .and_then(|(_, owner)| owner);
        if recorded.as_deref() == owner.as_ref().map(|o| o.as_bytes().as_slice()) {
            return Ok(changed_any);
        }
        let changed =
            crate::api::relay_members::record_profile_owner(state, tenant, agent, owner.as_ref())
                .await?;
        if changed && owner.is_some() {
            // A key listed on a team before the relay knew whose agent it is
            // comes off the list now. A group that fails here is taken by the
            // relay's periodic pass.
            let key = agent.to_bytes();
            if let Err(e) =
                crate::handlers::agent_rows::drop_agent_seats(tenant, state, Some(&key)).await
            {
                warn!(agent = %agent, error = %e, "agent's own seat not taken off the company roster; retried by the periodic pass");
            }
            if let Err(e) =
                crate::handlers::agent_rows::drop_agent_rows(tenant, state, Some(&key)).await
            {
                warn!(agent = %agent, error = %e, "agent's rows not taken off the teams' lists; retried by the periodic pass");
            }
        }
        changed_any |= changed;
    }
    // Still moving after every round: the periodic pass settles it.
    Ok(changed_any)
}

/// How many read-then-write rounds one [`sync_profile_owner`] makes.
const PROFILE_SYNC_ROUNDS: usize = 3;

/// Whether the team is archived (SPEC §3.2 `archived`, §3.3, §6.5): its
/// `kind:9002` archived it, or the newest `archived` change on its address that
/// carries its own `h` is `true`, counting only a change by one of the people
/// among its owners and admins, by a person's own agent whose person is one of
/// them and is in the workspace, or, on a team none of whose owners is a
/// person, by the workspace's owners and admins (signer alone). An agent's own
/// row counts for nothing. Whose agent a key is comes from its newest profile,
/// the answer every app reads. A private team's front is archived exactly when
/// its team is (SPEC §3).
///
/// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/the-relay-reads-whose-agent-a-key-is-from-its-current-profile.md
pub(crate) async fn team_is_archived(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    team: Uuid,
) -> anyhow::Result<bool> {
    let channel = state
        .db
        .get_channel_for_event_write(Scope::Channel(tenant.community(), team))
        .await?;
    if let Some(of) = channel.front_of {
        return Box::pin(team_is_archived(tenant, state, of)).await;
    }
    if channel.archived_at.is_some() {
        return Ok(true);
    }
    let address = format!(
        "{}:{}:{team}",
        buzz_core::kind::KIND_NIP29_GROUP_METADATA,
        state.relay_keypair.public_key().to_hex()
    );
    let authors = team_archive_authors(tenant, state, team, None).await?;
    archived_by(tenant, state, address, authors, Some(team)).await
}

/// The keys whose `archived` change on `team` counts (SPEC §3.3), as
/// [`team_is_archived`] counts them; `also` is one more key whose profile is
/// read, such as the signer of a change not yet stored.
pub(crate) async fn team_archive_authors(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    team: Uuid,
    also: Option<Vec<u8>>,
) -> anyhow::Result<Vec<Vec<u8>>> {
    let address = format!(
        "{}:{}:{team}",
        buzz_core::kind::KIND_NIP29_GROUP_METADATA,
        state.relay_keypair.public_key().to_hex()
    );
    let members = state.db.get_members(Scope::Channel(tenant.community(), team)).await?;
    let rows: Vec<(Vec<u8>, bool)> = members
        .into_iter()
        .filter(|m| m.role == "owner" || m.role == "admin")
        .map(|m| (m.pubkey, m.role == "owner"))
        .collect();
    // Whose profiles decide it: the listed keys, and each key that signed an
    // archive change on the team (an agent that may archive for its person),
    // as every reader reads them.
    let mut keys: Vec<Vec<u8>> = rows.iter().map(|(key, _)| key.clone()).collect();
    keys.extend(archive_authors(tenant, state, &address, team).await?);
    keys.extend(also);
    keys.sort();
    keys.dedup();
    let owner_of = profile_owners(tenant, state, keys).await?;
    let people: Vec<Vec<u8>> = rows
        .iter()
        .filter(|(key, _)| !owner_of.contains_key(key))
        .map(|(key, _)| key.clone())
        .collect();
    let person_owner = rows
        .iter()
        .any(|(key, owner)| *owner && !owner_of.contains_key(key));
    let mut authors = people.clone();
    // A person's own agent counts as its person, while its person is in the
    // workspace; its own row on the list counts for nothing (SPEC §3.3).
    for (agent, owner) in &owner_of {
        if people.contains(owner)
            && state
                .db
                .is_relay_member(Scope::Home(tenant.community()), &hex::encode(owner))
                .await?
        {
            authors.push(agent.clone());
        }
    }
    // A team with no owner is looked after by the workspace's owners and
    // admins, whose archive counts as its own owners' would, judged on the
    // signer alone: their agents do not count, and neither does an agent the
    // roster still names, since an agent holds no workspace role.
    // why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-team-with-no-owner-is-looked-after-by-the-workspaces-admins.md
    // why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-persons-agent-is-in-the-company-through-its-person-and-holds-no-workspace-role.md
    if !person_owner && holds_folder_state(tenant, state, team).await? {
        let workspace = state.db.list_relay_members(Scope::Home(tenant.community())).await?;
        let stewards: Vec<Vec<u8>> = workspace
            .iter()
            .filter(|m| m.role == "owner" || m.role == "admin")
            .filter_map(|m| hex::decode(&m.pubkey).ok())
            .collect();
        let agents = profile_owners(tenant, state, stewards.clone()).await?;
        authors.extend(stewards.into_iter().filter(|key| !agents.contains_key(key)));
    }
    Ok(authors)
}

/// The keys that signed a `kind:1851` changing `archived` on `address` in the
/// team's own channel, in either form: those whose profiles may make them a
/// listed person's agent. Read as the readers read them, by the change.
async fn archive_authors(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    address: &str,
    team: Uuid,
) -> anyhow::Result<Vec<Vec<u8>>> {
    let mut authors = Vec::new();
    for form in ["field", "set"] {
        let found = query_in_own_scope(&state.db, &buzz_db::event::EventQuery {
                kinds: Some(vec![buzz_core::kind::KIND_LL_CHANGE as i32]),
                // A private team's archive is stored globally (ingest's `is_private_team_archive`).
                channel_ids: Some(vec![team]),
                channel_ids_include_global: true,
                tag_values: vec![("a".into(), vec![address.to_owned()])],
                custom_tag: Some((form.into(), "archived".into())),
                limit: Some(500),
                ..buzz_db::event::EventQuery::for_community(tenant.community())
            })
            .await?;
        authors.extend(found.iter().map(|c| c.event.pubkey.to_bytes().to_vec()));
    }
    Ok(authors)
}

/// Whether the newest `kind:1851` naming `address` in its `a` that changes
/// `archived` (as `field`/`value` or as a `set`), from one of `authors` and in
/// `channel` when given, sets it to `true`; an empty value restores (§6.5).
async fn archived_by(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    address: String,
    authors: Vec<Vec<u8>>,
    channel: Option<Uuid>,
) -> anyhow::Result<bool> {
    if authors.is_empty() {
        return Ok(false);
    }
    let mut newest: Option<StoredEvent> = None;
    for form in ["field", "set"] {
        let found = query_in_own_scope(&state.db, &buzz_db::event::EventQuery {
                kinds: Some(vec![buzz_core::kind::KIND_LL_CHANGE as i32]),
                // A team's: its own channel, and globally, where a private
                // team's archive is stored (SPEC §3). Only that ingest path
                // stores a `kind:1851` globally, so a global row naming the
                // team's own address is the team's.
                // why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/whether-a-private-team-is-archived-is-read-by-the-whole-company.md
                channel_ids: channel.map(|team| vec![team]),
                channel_ids_include_global: true,
                authors: Some(authors.clone()),
                tag_values: vec![("a".into(), vec![address.clone()])],
                custom_tag: Some((form.into(), "archived".into())),
                limit: Some(1),
                ..buzz_db::event::EventQuery::for_community(tenant.community())
            })
            .await?;
        for change in found {
            // The store's order: newest first, then the smaller id.
            let key = |c: &StoredEvent| (c.event.created_at, std::cmp::Reverse(c.event.id));
            if newest.as_ref().is_none_or(|n| key(&change) > key(n)) {
                newest = Some(change);
            }
        }
    }
    Ok(newest.is_some_and(|change| archived_value(&change.event).as_deref() == Some("true")))
}

/// The value a change gives `archived`, in either form.
fn archived_value(event: &Event) -> Option<String> {
    let tags: Vec<&[String]> = event.tags.iter().map(|t| t.as_slice()).collect();
    if let Some(set) = tags
        .iter()
        .find(|t| t.len() >= 2 && t[0] == "set" && t[1] == "archived")
    {
        return Some(set.get(2).cloned().unwrap_or_default());
    }
    let first = |name: &str| tags.iter().find(|t| t.first().is_some_and(|n| n == name));
    first("field")
        .filter(|t| t.get(1).is_some_and(|f| f == "archived"))
        .map(|_| {
            first("value")
                .and_then(|t| t.get(1).cloned())
                .unwrap_or_default()
        })
}

/// Whether `gone` takes off the team's list a live topic that stays: not
/// archived by its author, and listed by no other team (SPEC §3.3 "A topic
/// leaves a team only by moving"). A topic deleted by its `deleted` field is
/// live here: it stays on its team's list, so a restore finds it in its place
/// (§9.2 R9). One removed by a `kind:5` before topics were kept in order is in
/// no read, can never be restored, and its entry may be taken off.
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/every-file-type-is-kept-in-order-and-a-delete-only-marks-the-file.md
async fn removes_a_staying_topic(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    channel_id: Uuid,
    gone: &[&FolderEntry],
    holders: &buzz_core::listing::Holders,
) -> anyhow::Result<bool> {
    for (topic, address) in live_topics(tenant, state, gone, holders).await? {
        let author = topic.event.pubkey.to_bytes().to_vec();
        if archived_by(tenant, state, address.clone(), vec![author], None).await? {
            continue;
        }
        // The forms it leaves in, and its own address: another team lists it
        // in any form a listing folds with it.
        let forms: Vec<&FolderEntry> = gone
            .iter()
            .copied()
            .filter(|e| topic_address_of(e, holders).is_some_and(|a| a == address))
            .collect();
        let (mut addresses, ids) = topics_named(&forms, holders);
        addresses.push(address);
        if !another_team_lists(tenant, state, channel_id, addresses, ids).await? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// A topic's home (SPEC §3.3 "A topic no team lists has a home"): the team
/// its `h` names, or the Company team (§3.4) when its `h` is not a team. With
/// no Company team marked, a relay that does not conform to §3.4, `None`:
/// any team is home, so the topic is never stranded off every list.
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/an-archived-teams-list-is-kept-by-the-server-and-a-topic-made-outside-a-team-is-the-company-teams.md
async fn home_of(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    topic: &StoredEvent,
) -> anyhow::Result<Option<Uuid>> {
    if let Some(h) = extract_h_tag_channel(&topic.event) {
        if holds_folder_state(tenant, state, h).await? {
            return Ok(Some(h));
        }
    }
    Ok(state.db.company_folder(tenant.community()).await?)
}

/// Whether `new` puts on the team's list a topic another team's `kind:30890`
/// lists, in either form.
async fn lists_another_teams_topic(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    channel_id: Uuid,
    new: &[&FolderEntry],
    holders: &buzz_core::listing::Holders,
) -> anyhow::Result<bool> {
    let (addresses, ids) = topics_named(new, holders);
    another_team_lists(tenant, state, channel_id, addresses, ids).await
}

/// Whether a team other than `channel_id` lists any of `addresses` (in `a`)
/// or `ids` (in `o`).
async fn another_team_lists(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    channel_id: Uuid,
    addresses: Vec<String>,
    ids: Vec<String>,
) -> anyhow::Result<bool> {
    let team = channel_id.to_string();
    for (tag, values) in [("a", addresses), ("o", ids)] {
        if values.is_empty() {
            continue;
        }
        // At most one is this team's own (an entry it lists in the other
        // form under another author), so two find any other team's.
        let listings = query_in_own_scope(&state.db, &buzz_db::event::EventQuery {
                kinds: Some(vec![KIND_FOLDER_STATE as i32]),
                pubkey: Some(state.relay_keypair.public_key().to_bytes().to_vec()),
                tag_values: vec![(tag.to_string(), values)],
                limit: Some(2),
                ..buzz_db::event::EventQuery::for_community(tenant.community())
            })
            .await?;
        if listings
            .iter()
            .any(|l| extract_tag_value(&l.event, "d").as_deref() != Some(team.as_str()))
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether `actor` is on the team's roster with a role that may write, the
/// same test `decide_member_put` applies to adding someone. A private team's
/// front has no roster of its own: its owners are the team's members (SPEC
/// §3), so the team's roster answers for it.
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-private-teams-id-is-its-inside-room.md
async fn is_posting_member(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    channel_id: Uuid,
    actor: &[u8],
) -> anyhow::Result<bool> {
    let roster = state
        .db
        .get_channel_for_event_write(Scope::Channel(tenant.community(), channel_id))
        .await?
        .front_of
        .unwrap_or(channel_id);
    // A person's own agent marks where its person may (SPEC §3.3).
    let Some(actor) = standing_key(tenant, state, roster, actor).await? else {
        return Ok(false);
    };
    let members = state.db.get_members(Scope::Channel(tenant.community(), roster)).await?;
    Ok(members.iter().any(|m| {
        m.pubkey == actor
            && m.role
                .parse::<MemberRole>()
                .is_ok_and(|role| role.can_post())
    }))
}

/// One lock per Folder, held while a command reads the listing and writes the
/// next one, so two commands never build on the same listing and lose one —
/// a mark included. Process-local: commands that reach two relay processes
/// at once can still race, as every command did before.
static FOLDER_COMMAND_LOCKS: std::sync::LazyLock<
    dashmap::DashMap<Uuid, Arc<tokio::sync::Mutex<()>>>,
> = std::sync::LazyLock::new(dashmap::DashMap::new);

/// Apply a `kind:1852` Folder command and emit the new `kind:30890` state.
///
/// RFC 0.4 §4.1: clients send commands, the relay validates authorization at
/// write time and emits the state as an addressable event it signs itself. The
/// authorization has already happened by the time this runs — the command
/// carries an `h`, so `requires_h_channel_scope` routed it through the same
/// membership check as any other channel-scoped write.
///
/// ## Three operations, and why `set` is not enough on its own
///
/// `add` and `remove` name the addresses they act on and leave the rest of the
/// list alone; `set` replaces it wholesale. Only the first two are safe when
/// two people are organising at once, which is the entire reason folder state
/// is relay-maintained rather than a user-signed addressable event: two `set`s
/// racing lose one person's work exactly the way two authors racing on one
/// `(pubkey, kind, d)` would. `set` is kept because a client reconciling a
/// whole list needs it, and because "empty this folder" has no other spelling.
///
/// An unrecognised `op` is refused rather than defaulted. A default would make
/// a typo look like a successful edit that did something else.
async fn handle_folder_command(
    tenant: &TenantContext,
    event: &Event,
    state: &Arc<AppState>,
) -> anyhow::Result<()> {
    let channel_id =
        extract_h_tag_channel(event).ok_or_else(|| anyhow::anyhow!("missing h tag"))?;
    let op = extract_tag_value(event, "op")
        .ok_or_else(|| anyhow::anyhow!("team command needs an op tag: add, remove, set or move"))?;

    // Entries the command acts on, in the order given. A folder's order is
    // the folder's, so it is preserved rather than sorted.
    let named = folder_entries(event);

    if move_source(event)?.is_some() {
        anyhow::bail!("a move is applied as it is stored (persist_folder_move)");
    }
    with_folder_locks(&[channel_id], || {
        apply_folder_command(tenant, event, state, channel_id, &op, &named)
    })
    .await
}

/// Run `apply` holding the lock of every Folder in `channels`, taken in id
/// order so two moves between the same teams in opposite directions never
/// wait on each other.
async fn with_folder_locks<T, F, Fut>(channels: &[Uuid], apply: F) -> anyhow::Result<T>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = anyhow::Result<T>>,
{
    let mut ids = channels.to_vec();
    ids.sort_unstable();
    ids.dedup();
    let locks: Vec<_> = ids
        .iter()
        .map(|id| FOLDER_COMMAND_LOCKS.entry(*id).or_default().clone())
        .collect();
    let applied = {
        let mut held = Vec::with_capacity(locks.len());
        for lock in &locks {
            held.push(lock.lock().await);
        }
        apply().await
    };
    drop(locks);
    // Forget each Folder's lock once nobody holds or waits on it.
    for id in &ids {
        FOLDER_COMMAND_LOCKS.remove_if(id, |_, lock| Arc::strong_count(lock) == 1);
    }
    applied
}

/// Store a `move` and apply it in one commit, under both teams' locks: it is
/// worked out again against the listings held now, so a refusal reaches the
/// mover as `AccessDenied` and nothing is stored, and the command and both
/// teams' states are written together or not at all. Returns the stored
/// command and whether it was new; a resent move changes nothing.
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-topic-always-has-a-team-and-moves-in-one-action.md
pub(crate) async fn persist_folder_move(
    tenant: &TenantContext,
    event: &Event,
    state: &Arc<AppState>,
    source: Uuid,
    target: Uuid,
) -> anyhow::Result<(buzz_core::StoredEvent, bool)> {
    let named = folder_entries(event);
    with_folder_locks(&[source, target], || async {
        if let Some(stored) = stored_move(tenant, state, event).await? {
            return Ok((stored, false));
        }
        let plan = plan_move(tenant, state, event, source, target, &named)
            .await?
            .map_err(buzz_db::DbError::AccessDenied)?;
        let mut states = Vec::with_capacity(2);
        for (channel_id, contents) in [(source, &plan.source), (target, &plan.target)] {
            let name = read_folder_state(tenant, state, channel_id)
                .await?
                .as_ref()
                .and_then(folder_name_of);
            states.push(
                signed_folder_state(tenant, state, channel_id, contents, name.as_deref()).await?,
            );
        }
        let mut tx = state
            .db
            .begin_event_write_transaction(buzz_db::WriteScope::Community(tenant.community()))
            .await?;
        let (stored, inserted) =
            buzz_db::event::insert_event_in_transaction(&mut tx, event, Some(target)).await?;
        if !inserted {
            tx.rollback().await?;
            return Ok((stored, false));
        }
        let written = replace_folder_states_in(&mut tx, state, &states).await?;
        tx.commit().await?;
        for folder_state in &written {
            dispatch_folder_state(tenant, state, folder_state).await;
        }
        info!(%source, %target, moved = named.len(), "folder move processed");
        Ok((stored, true))
    })
    .await
}

/// Build a Folder's next listing from the one it holds and write it, under
/// the Folder's lock.
async fn apply_folder_command(
    tenant: &TenantContext,
    event: &Event,
    state: &Arc<AppState>,
    channel_id: Uuid,
    op: &str,
    named: &[FolderEntry],
) -> anyhow::Result<()> {
    // One read of the existing state, used for both the contents and the name.
    let existing = read_folder_state(tenant, state, channel_id).await?;
    let current: Vec<FolderEntry> = existing
        .as_ref()
        .map(folder_contents_of)
        .unwrap_or_default();
    let holders = holders_of_every_id(tenant, state, current.iter().chain(named)).await?;
    let next = buzz_core::listing::next(op, &current, named, &holders)
        .ok_or_else(|| anyhow::anyhow!("unknown team op {op:?}: expected add, remove or set"))?;
    // Validated before it was stored, against the listing then; a member's
    // mark may have landed since. Applying it now would undo that mark.
    if buzz_core::listing::touches_roles(&current, &next, named, &holders)
        && !is_posting_member(tenant, state, channel_id, &event.pubkey.to_bytes()).await?
    {
        anyhow::bail!("{}: not applied", Code::NotMember.refuse(ONLY_MEMBERS_MARK));
    }
    // Another team may have listed the topic since, under its own lock, or
    // the team been archived.
    if let Some(reason) =
        list_change_refusal(tenant, state, event, channel_id, &current, &holders).await?
    {
        anyhow::bail!("{reason}: not applied");
    }
    // Or a group a new entry is stored in turned private since.
    // why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-group-whose-file-a-team-lists-stays-open.md
    let added: Vec<FolderEntry> = next
        .iter()
        .filter(|e| !current.iter().any(|c| c.is(e, &holders)))
        .cloned()
        .collect();
    if let Some(reason) = Box::pin(other_room_refusal(tenant, state, channel_id, &added)).await? {
        anyhow::bail!("{reason}: not applied");
    }

    // A command never names the Folder (`validate_folder_command`), so the
    // state keeps the name it has: moving a file must not blank it.
    let name = existing.as_ref().and_then(folder_name_of);

    // The list that makes a private group a team also makes its front, before
    // the team's own list is stored, so that list is stored where only its
    // members read it (SPEC §3). A private team listed before fronts existed
    // is paired by its next list change the same way.
    let channel = state
        .db
        .get_channel_for_event_write(Scope::Channel(tenant.community(), channel_id))
        .await?;
    if channel.front.is_none() && room_of(tenant, state, channel_id).await? == Room::Inside {
        pair_front(tenant, state, channel_id).await?;
    }
    emit_folder_state(tenant, state, channel_id, &next, name.as_deref()).await?;
    info!(channel = %channel_id, op = %op, contents = next.len(), "folder command processed");
    Ok(())
}

/// Give the private team `team_id` its front (or find the one it has), then
/// publish both: the team's name, admins and members move to where the whole
/// company reads them, each pointing at the other, and the front gets an empty
/// list of its own.
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-private-teams-id-is-its-inside-room.md
pub(crate) async fn pair_front(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    team_id: Uuid,
) -> anyhow::Result<Uuid> {
    let front = state
        .db
        .pair_private_team_front(tenant.community(), team_id)
        .await?;
    emit_group_discovery_events(tenant, state, front.id).await?;
    emit_group_discovery_events(tenant, state, team_id).await?;
    if read_folder_state(tenant, state, front.id).await?.is_none() {
        emit_folder_state(tenant, state, front.id, &[], None).await?;
    }
    info!(team = %team_id, front = %front.id, "private team paired with its front");
    Ok(front.id)
}

/// One entry of a Folder's listing: `a` names an old-shape file by its
/// address, `o` a file by its id (Estiva, record
/// a-file-is-named-by-its-id-in-a-capital-and-small-tag), either with the role
/// the team gave it. Both kinds share one order, and an entry is kept as its
/// tag, so the state reads back as written.
pub(crate) use buzz_core::listing::Entry as FolderEntry;

/// The `a` and `o` entries an event names, in order, empty values skipped.
fn folder_entries(event: &Event) -> Vec<FolderEntry> {
    let tags: Vec<Vec<String>> = event.tags.iter().map(|t| t.as_slice().to_vec()).collect();
    buzz_core::listing::entries(&tags)
}

#[cfg(test)]
mod folder_entry_tests {
    use super::folder_entries;
    use nostr::{EventBuilder, Keys, Kind, Tag};

    #[test]
    fn a_listing_keeps_addresses_and_ids_in_one_order() {
        let event = EventBuilder::new(Kind::Custom(1852), "")
            .tags(
                [
                    ["h", "f"],
                    ["op", "add"],
                    ["a", "30851:aa:x"],
                    ["o", "5f0c"],
                    ["o", ""],
                    ["O", "9b1d"],
                    ["a", "30840:aa:y"],
                ]
                .map(|t| Tag::parse(t).unwrap()),
            )
            .sign_with_keys(&Keys::generate())
            .unwrap();
        let entries = folder_entries(&event);
        let tags: Vec<Vec<&str>> = entries.iter().map(|e| e.to_tag()).collect();
        assert_eq!(
            tags,
            vec![
                vec!["a", "30851:aa:x"],
                vec!["o", "5f0c"],
                vec!["a", "30840:aa:y"]
            ]
        );
    }
}

/// The `30890` this relay currently holds for a Folder, if any.
///
/// Queried globally (`channel_id: None`) because that is where folder state
/// lives — asking with the channel would find nothing and silently report every
/// folder as empty, which is the failure this comment exists to prevent.
pub(crate) async fn load_folder_state(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    channel_id: Uuid,
) -> Option<buzz_core::StoredEvent> {
    read_folder_state(tenant, state, channel_id)
        .await
        .ok()
        .flatten()
}

/// The `30890` this relay holds for a Folder. Unlike [`load_folder_state`],
/// a failed read is an error, never "none": a rule that reads the listing
/// must not decide on an empty one it never read.
async fn read_folder_state(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    channel_id: Uuid,
) -> anyhow::Result<Option<buzz_core::StoredEvent>> {
    Ok(query_in_own_scope(&state.db, &folder_state_query(tenant, channel_id))
        .await?
        .into_iter()
        .next())
}

/// Whether this relay holds a `30890` for the Folder. Unlike
/// [`load_folder_state`], a failed read is an error, never "none".
pub(crate) async fn holds_folder_state(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    channel_id: Uuid,
) -> anyhow::Result<bool> {
    Ok(read_folder_state(tenant, state, channel_id)
        .await?
        .is_some())
}

/// The relay-signed `kind:30890` listing of `channel_id`, if any.
fn folder_state_query(tenant: &TenantContext, channel_id: Uuid) -> buzz_db::event::EventQuery {
    buzz_db::event::EventQuery {
        kinds: Some(vec![KIND_FOLDER_STATE as i32]),
        channel_id: None,
        d_tags: Some(vec![channel_id.to_string()]),
        limit: Some(1),
        ..buzz_db::event::EventQuery::for_community(tenant.community())
    }
}

fn folder_contents_of(stored: &buzz_core::StoredEvent) -> Vec<FolderEntry> {
    folder_entries(&stored.event)
}

fn folder_name_of(stored: &buzz_core::StoredEvent) -> Option<String> {
    stored
        .event
        .tags
        .iter()
        .find(|t| t.kind().to_string() == "name")
        .and_then(|t| t.content().map(|v| v.to_string()))
}

/// Sign and store the Folder's state.
///
/// **Stored globally** — `replace_addressable_event(.., None)`. See
/// `KIND_FOLDER_STATE` for why; the one-word difference between `None` and
/// `Some(channel_id)` here is the whole of RFC 0.4 §4.2.
pub(crate) async fn emit_folder_state(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    channel_id: Uuid,
    contents: &[FolderEntry],
    name: Option<&str>,
) -> anyhow::Result<()> {
    let event = signed_folder_state(tenant, state, channel_id, contents, name).await?;
    // A private team's list of files is its members' alone: stored in the
    // team, and the global copy it had before it was paired is removed. Every
    // other team's list stays global (SPEC §3.1).
    // why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-private-teams-id-is-its-inside-room.md
    let inside = state
        .db
        .get_channel_for_event_write(Scope::Channel(tenant.community(), channel_id))
        .await?
        .front
        .is_some();
    let (stored, was_inserted) = state
        .db
        .replace_addressable_event(
            Scope::channel_or_home(tenant.community(), inside.then_some(channel_id)),
            &event,
        )
        .await?;
    if inside {
        state
            .db
            .soft_delete_group_state_copy(
                tenant.community(),
                KIND_FOLDER_STATE,
                channel_id,
                &state.relay_keypair.public_key().to_bytes(),
                false,
            )
            .await?;
    }
    if was_inserted {
        dispatch_folder_state(tenant, state, &stored).await;
    }
    Ok(())
}

/// The move as stored, when this relay already applied it.
async fn stored_move(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    event: &Event,
) -> anyhow::Result<Option<buzz_core::StoredEvent>> {
    Ok(state
        .db
        .get_event_by_id(Scope::Community(tenant.community()), event.id.as_bytes())
        .await?)
}

/// Replace several Folders' states in the caller's transaction (a move's two
/// teams), stored globally as `emit_folder_state` stores one. Any state that
/// does not replace its Folder's fails the whole write; the caller fans out
/// the returned states after it commits.
async fn replace_folder_states_in(
    tx: &mut buzz_db::CommunityTx,
    state: &Arc<AppState>,
    events: &[Event],
) -> anyhow::Result<Vec<buzz_core::StoredEvent>> {
    use buzz_db::replaceable::{ParameterizedReplacePrecondition, ParameterizedReplaceStatus};
    let mut stored = Vec::with_capacity(events.len());
    for event in events {
        let d = extract_tag_value(event, "d").unwrap_or_default();
        let result = state
            .db
            .replace_parameterized_event_in_transaction(
                Scope::Home(tx.community()),
                tx,
                event,
                &d,
                ParameterizedReplacePrecondition::Unconditional,
            )
            .await?;
        if result.status != ParameterizedReplaceStatus::Inserted {
            anyhow::bail!("folder {d} state not replaced ({:?})", result.status);
        }
        stored.push(result.event);
    }
    Ok(stored)
}

/// Fan out a Folder state the relay just stored.
async fn dispatch_folder_state(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    stored: &buzz_core::StoredEvent,
) {
    let relay_pubkey_hex = hex::encode(state.relay_keypair.public_key().to_bytes());
    dispatch_persistent_event(
        tenant,
        state,
        stored,
        KIND_FOLDER_STATE,
        &relay_pubkey_hex,
        None,
    )
    .await;
}

/// The Folder's next state, signed by the relay, never older than the one it
/// replaces.
async fn signed_folder_state(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    channel_id: Uuid,
    contents: &[FolderEntry],
    name: Option<&str>,
) -> anyhow::Result<Event> {
    let folder_id = channel_id.to_string();
    let mut tags: Vec<Tag> = vec![Tag::parse(["d", &folder_id])?];
    if let Some(name) = name {
        tags.push(Tag::parse(["name", name])?);
    }
    for entry in contents {
        tags.push(Tag::parse(entry.to_tag())?);
    }

    // An addressable replacement must not go backwards in time, and two
    // commands inside one second would otherwise tie on `created_at` and be
    // broken by event id, which is random. Same guard the discovery events use.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let min_ts = load_folder_state(tenant, state, channel_id)
        .await
        .map(|e| e.event.created_at.as_secs() + 1)
        .unwrap_or(now);
    let ts = now.max(min_ts);

    EventBuilder::new(Kind::Custom(KIND_FOLDER_STATE as u16), "")
        .tags(tags)
        .custom_created_at(nostr::Timestamp::from(ts))
        .sign_with_keys(&state.relay_keypair)
        .map_err(|e| anyhow::anyhow!("failed to sign kind:{KIND_FOLDER_STATE}: {e}"))
}

async fn store_group_members_event(
    state: &Arc<AppState>,
    member_snapshot: &mut buzz_db::channel::LockedMemberSnapshot,
    global: bool,
) -> anyhow::Result<Option<buzz_core::StoredEvent>> {
    let group_id = member_snapshot.channel_id().to_string();
    let tags = group_members_tags(
        &group_id,
        member_snapshot.identity.as_ref(),
        &member_snapshot.members,
    )?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let ts = member_snapshot
        .latest_member_event_timestamp()
        .await?
        .map(|timestamp| timestamp + 1)
        .unwrap_or(now)
        .max(now);
    // A relay-signed roster of a channel the relay is itself a member of (the
    // relay's moderation-DM key participates in the {relay, recipient} DM used
    // for moderation notices) MUST retain the relay's own `p` tag. nostr's
    // default `build_with_ctx` strips any `p` tag matching the signer, which
    // would drop the relay from the snapshot and fail the roster
    // fence against the canonical two-member DM. `allow_self_tagging` keeps the
    // snapshot faithful to `channel_members`.
    let event = EventBuilder::new(Kind::Custom(KIND_NIP29_GROUP_MEMBERS as u16), "")
        .tags(tags)
        .allow_self_tagging()
        .custom_created_at(nostr::Timestamp::from(ts))
        .sign_with_keys(&state.relay_keypair)
        .map_err(|error| anyhow::anyhow!("failed to sign member snapshot: {error}"))?;
    let (stored, inserted) = member_snapshot
        .replace_member_event_stored(&event, global)
        .await?;
    Ok(inserted.then_some(stored))
}

async fn dispatch_group_members_event(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    stored: Option<buzz_core::StoredEvent>,
    relay_pubkey_hex: &str,
) {
    if let Some(stored) = stored {
        dispatch_persistent_event(
            tenant,
            state,
            &stored,
            KIND_NIP29_GROUP_MEMBERS,
            relay_pubkey_hex,
            None,
        )
        .await;
    }
}

/// Emit NIP-29 group discovery events (39000, 39001, 39002) signed by the relay keypair.
/// Called after group creation, metadata changes, or membership changes.
/// Events are stored channel-scoped (`channel_id = Some(...)`) so that existing
/// access control applies — private channel member lists are only visible to members.
///
/// NOTE: Channel-scoped storage means live global subscriptions (e.g. `{kinds:[39000]}`)
/// won't receive these events via fan-out. Clients discover groups via historical REQ
/// queries. Live push for open-channel discovery is a future enhancement.
pub async fn emit_group_discovery_events(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    channel_id: Uuid,
) -> anyhow::Result<()> {
    let relay_pubkey_hex = hex::encode(state.relay_keypair.public_key().to_bytes());
    let group_id = channel_id.to_string();
    // A private team's name, lock, admins and members are read by the whole
    // company; what is stored in it, by its members (SPEC §3). The name and
    // admins' snapshot decides the same under its own lock
    // (`LockedGroupStateSnapshot::replace`); a team's front is set once, at
    // creation, so this read agrees with it.
    // why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-private-teams-id-is-its-inside-room.md
    let channel = state
        .db
        .get_channel_for_event_write(Scope::Channel(tenant.community(), channel_id))
        .await?;
    let global = channel.front.is_some();

    emit_addressable_discovery_event(
        tenant,
        state,
        channel_id,
        KIND_NIP29_GROUP_METADATA,
        &relay_pubkey_hex,
        |channel, members| {
            Ok(buzz_db::channel::group_metadata_tags(channel, members)
                .into_iter()
                .map(Tag::parse)
                .collect::<Result<Vec<_>, _>>()?)
        },
    )
    .await?;

    emit_addressable_discovery_event(
        tenant,
        state,
        channel_id,
        KIND_NIP29_GROUP_ADMINS,
        &relay_pubkey_hex,
        |channel, members| {
            Ok(buzz_db::channel::group_admins_tags(
                &group_id,
                &channel.identity(),
                members,
            )?)
        },
    )
    .await?;

    // The roster takes the same fence behind the channel's membership lock,
    // which its replacement also validates against.
    let relay_pubkey = state.relay_keypair.public_key().to_bytes();
    let mut member_snapshot = state
        .db
        .lock_member_snapshot(
            Scope::Channel(tenant.community(), channel_id),
            &relay_pubkey,
        )
        .await?;
    let stored_members = store_group_members_event(state, &mut member_snapshot, global).await?;
    member_snapshot.release().await?;
    dispatch_group_members_event(tenant, state, stored_members, &relay_pubkey_hex).await;

    // A private team's rename or archive is its front's too (SPEC §3.3).
    if let Some(front) = channel.front {
        let (changed, refused) = state
            .db
            .follow_team_on_front(tenant.community(), front)
            .await?;
        // An archive that committed is announced even when the name was refused.
        if changed {
            Box::pin(emit_group_discovery_events(tenant, state, front)).await?;
        }
        if let Some(refused) = refused {
            return Err(refused.into());
        }
    }

    Ok(())
}

async fn handle_agent_profile(
    tenant: &TenantContext,
    event: &Event,
    state: &Arc<AppState>,
) -> anyhow::Result<()> {
    let content: serde_json::Value = serde_json::from_str(&event.content)
        .map_err(|e| anyhow::anyhow!("kind:10100 content parse error: {e}"))?;

    let policy = content
        .get("channel_add_policy")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow::anyhow!("kind:10100 missing channel_add_policy field"))?;

    let pubkey_bytes = event.pubkey.to_bytes().to_vec();
    if state
        .db
        .ensure_user(Scope::Home(tenant.community()), &pubkey_bytes)
        .await?
    {
        metrics::counter!(
            "buzz_users_created_total",
            "community" => tenant.host().to_owned()
        )
        .increment(1);
    }
    state
        .db
        .set_channel_add_policy(Scope::Home(tenant.community()), &pubkey_bytes, policy)
        .await?;

    info!(pubkey = %hex::encode(&pubkey_bytes), policy, "kind:10100 channel_add_policy updated");
    Ok(())
}

/// The owner a profile's NIP-OA `auth` tags prove, read as the apps read it
/// (estiva-foundation `protocol/src/owner.ts` `ownerOf`): the first
/// `["auth", owner, "", sig, …]` with no conditions whose signature by the
/// owner over this key verifies; elements past the fourth are ignored. A key
/// cannot be its own owner. Anything else names nobody.
fn profile_owner(event: &Event) -> Option<nostr::PublicKey> {
    event
        .tags
        .iter()
        .map(|tag| tag.as_slice())
        .filter(|tag| tag.len() >= 4 && tag[0] == "auth" && tag[2].is_empty())
        .find_map(|tag| {
            let json = serde_json::to_string(&tag[..4]).ok()?;
            buzz_sdk::nip_oa::verify_auth_tag(&json, &event.pubkey).ok()
        })
}

/// The owner a profile names as the apps' `parseProfile` reads it (SPEC §6.5):
/// only a profile marked `"bot": true` names one, by [`profile_owner`]. The
/// relay's one answer to whose agent a key is, for every rule.
pub(crate) fn bot_profile_owner(event: &Event) -> Option<nostr::PublicKey> {
    let bot = serde_json::from_str::<serde_json::Value>(&event.content)
        .ok()
        .and_then(|content| content.get("bot").and_then(serde_json::Value::as_bool))
        == Some(true);
    if bot {
        profile_owner(event)
    } else {
        None
    }
}

/// Kind:0 (NIP-01 profile metadata) side effect — sync profile fields to users table.
async fn handle_kind0_profile(
    tenant: &TenantContext,
    event: &Event,
    state: &Arc<AppState>,
) -> anyhow::Result<()> {
    let content: serde_json::Value = serde_json::from_str(&event.content)
        .map_err(|e| anyhow::anyhow!("kind:0 content parse error: {e}"))?;

    // Kind:0 is absolute state (NIP-01 replaceable event). Fields present in the
    // event are set; fields absent are cleared. We use Some("") to clear absent
    // fields, since update_user_profile only writes Some values.
    let display_name = content
        .get("display_name")
        .or_else(|| content.get("name"))
        .and_then(|v| v.as_str())
        .unwrap_or("");

    let avatar_url = content
        .get("picture")
        .or_else(|| content.get("image"))
        .and_then(|v| v.as_str())
        .unwrap_or("");

    let about = content.get("about").and_then(|v| v.as_str()).unwrap_or("");

    // Validate NIP-05 handle: must be user@domain where domain matches the
    // bound tenant host. Invalid or off-domain handles are silently cleared
    // (treated as absent) rather than stored, since the event is already
    // persisted and can't be rejected.
    let nip05_owned = content
        .get("nip05")
        .and_then(|v| v.as_str())
        .and_then(|raw| crate::api::nip05::canonicalize_nip05(raw, tenant.host()).ok());
    let nip05_handle = nip05_owned.as_deref().unwrap_or("");

    let pubkey_bytes = event.pubkey.to_bytes().to_vec();

    if state
        .db
        .ensure_user(Scope::Home(tenant.community()), &pubkey_bytes)
        .await?
    {
        metrics::counter!(
            "buzz_users_created_total",
            "community" => tenant.host().to_owned()
        )
        .increment(1);
    }

    // A profile's owner line (NIP-OA `auth`, signed by the owner over the
    // agent's key, on a `bot` profile) is the public answer to whose agent this
    // is, which every app reads and every relay rule goes by. The relay records
    // the newest stored profile's answer: a newer profile naming another owner
    // replaces it, and one naming nobody clears it. A write that fails is an
    // error, not a warning: the profile is stored, and only a newer one retries.
    // why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/the-relay-reads-whose-agent-a-key-is-from-its-current-profile.md
    sync_profile_owner(tenant, state, &event.pubkey).await?;

    // Pass all fields as Some — empty string clears the field in the DB.
    // This ensures kind:0 is treated as absolute state, not a partial update.
    // If the NIP-05 handle collides with another user's UNIQUE constraint, retry
    // without it so display_name/about/avatar_url are still written.
    let result = state
        .db
        .update_user_profile(
            Scope::Home(tenant.community()),
            &pubkey_bytes,
            Some(display_name),
            Some(avatar_url),
            Some(about),
            Some(nip05_handle),
        )
        .await;

    if let Err(ref e) = result {
        let msg = format!("{e}");
        if msg.contains("duplicate key value") || msg.contains("23505") {
            warn!(pubkey = %hex::encode(&pubkey_bytes),
                "kind:0 NIP-05 handle contested, syncing profile without it");
            state
                .db
                .update_user_profile(
                    Scope::Home(tenant.community()),
                    &pubkey_bytes,
                    Some(display_name),
                    Some(avatar_url),
                    Some(about),
                    None, // skip contested NIP-05
                )
                .await?;
        } else {
            result?;
        }
    }

    info!(pubkey = %hex::encode(&pubkey_bytes), "kind:0 profile synced to users table");
    Ok(())
}

/// Most people one kind:9000 may name.
pub(crate) const MAX_PUT_USER_TARGETS: usize = 100;

/// One person a kind:9000 names.
struct PutUserTarget {
    pubkey: Vec<u8>,
    /// `None` asks for no role change: an active member keeps their role, and
    /// a new member gets the channel's `join_role`. Defaulting to Member made a
    /// bare self-targeted PUT_USER silently demote an owner.
    role: Option<MemberRole>,
}

/// The people a kind:9000 names, in tag order without repeats. As in NIP-29,
/// each `["p", pubkey, role]` may carry its own role; the event's `role` tag
/// is the fallback.
fn put_user_targets(event: &Event) -> anyhow::Result<Vec<PutUserTarget>> {
    let parse_role = |value: &str| {
        value
            .parse::<MemberRole>()
            .map_err(|_| anyhow::anyhow!("invalid role: {value}"))
    };
    let event_role = extract_tag_value(event, "role")
        .map(|value| parse_role(&value))
        .transpose()?;
    let mut targets: Vec<PutUserTarget> = Vec::new();
    for tag in event
        .tags
        .iter()
        .filter(|tag| tag.kind().to_string() == "p")
    {
        let values = tag.as_slice();
        let pubkey = values
            .get(1)
            .and_then(|value| hex::decode(value).ok())
            .filter(|bytes| bytes.len() == 32)
            .ok_or_else(|| anyhow::anyhow!("p tag must be a 32-byte hex pubkey"))?;
        let role = match values.get(2).filter(|value| !value.is_empty()) {
            Some(value) => Some(parse_role(value)?),
            None => event_role,
        };
        if !targets.iter().any(|target| target.pubkey == pubkey) {
            targets.push(PutUserTarget { pubkey, role });
        }
    }
    if targets.is_empty() {
        anyhow::bail!("missing p tag");
    }
    if targets.len() > MAX_PUT_USER_TARGETS {
        anyhow::bail!("a put-user may name at most {MAX_PUT_USER_TARGETS} people");
    }
    Ok(targets)
}

/// A validated kind:9000: each person it names, with the reason they were
/// refused, if they were. At least one was not.
pub(crate) struct PutUserPlan {
    channel_id: Uuid,
    /// Whose place in the team the add is decided by: the signer's, or its
    /// person's when the signer is a person's own agent (SPEC §3.3).
    actor: Vec<u8>,
    /// Who signed it, named as the one who acted in what the relay writes
    /// about it: apps draw a person's own agent as its person with an agent
    /// mark, so the record says which twin acted.
    signer: Vec<u8>,
    targets: Vec<(PutUserTarget, Option<String>)>,
}

/// The start of a `kind:9000` refusal naming several people, all refused for
/// reasons with no one code, before the JSON report of each person's reason.
/// Its first word is not followed by `: `, so no app reads it as a code.
const NOBODY_ADDED: &str = "nobody is added";

/// Validate a kind:9000 before storage, person by person, so one refused
/// person does not refuse the others. Refuses the event only when the event
/// itself is bad or nobody it names may be added.
pub(crate) async fn validate_put_user(
    tenant: &TenantContext,
    event: &Event,
    state: &Arc<AppState>,
) -> anyhow::Result<PutUserPlan> {
    let channel_id =
        extract_h_tag_channel(event).ok_or_else(|| anyhow::anyhow!("missing or invalid h tag"))?;
    let channel = state
        .db
        .get_channel_for_event_write(Scope::Channel(tenant.community(), channel_id))
        .await
        .map_err(|_| anyhow::anyhow!("channel not found"))?;
    if channel.archived_at.is_some() {
        anyhow::bail!(flag_archived(tenant, state, channel_id).await?);
    }
    // Estiva: an add goes into a team only — a stream or forum holding its
    // relay-signed listing (SPEC §3.3) — never a DM or another group, so an
    // app allowed to add people to a team cannot add them anywhere else.
    // Decided by Miky, 2026-11-02 (TEA-3).
    use buzz_core::channel::ChannelType;
    let is_team = (channel.channel_type == ChannelType::Stream.as_str()
        || channel.channel_type == ChannelType::Forum.as_str())
        && holds_folder_state(tenant, state, channel_id).await?;
    if !is_team {
        anyhow::bail!(
            "only a team takes an add: this {} is not a team",
            channel.channel_type
        );
    }
    if channel.channel_type == "dm" {
        anyhow::bail!(DM_MEMBERSHIP_REFUSAL);
    }
    let targets = put_user_targets(event)?;

    // A person's own agent adds as its person, and its add naming its person
    // is the person's own join (SPEC §3.3). The ownerless arm stays the
    // signer's own.
    let signer_bytes = event.pubkey.to_bytes().to_vec();
    let actor_bytes = standing_key_or_refuse(tenant, state, channel_id, &signer_bytes).await?;
    // An agent's old row in a team is no member here, so the last-owner rule
    // matches `put_members`'s and a refused step-down is answered refused.
    let mut members = state
        .db
        .members_that_count(tenant.community(), channel_id)
        .await?;
    let join_role = buzz_db::channel::ChannelJoinRole::parse_fail_closed(&channel.join_role);
    let admin_adds = channel.admin_adds;
    let group = super::groups::is_group(&channel.channel_type);

    // A third-party add also checks the target's channel_add_policy. Read
    // every third party's policy in one query, before deciding anyone. A
    // group also reads everyone's, since nobody in it may be an agent.
    let policy_keys: Vec<Vec<u8>> = targets
        .iter()
        .filter(|target| group || target.pubkey != actor_bytes)
        .map(|target| target.pubkey.clone())
        .collect();
    let policies = state
        .db
        .get_agent_channel_policies(Scope::Home(tenant.community()), &policy_keys)
        .await?;

    // Authorization policy — visibility gate, elevated-grant gate,
    // active-member role-change gate, and last-owner demotion — lives in
    // `channel_authz`, which is pure and table-tested. People are decided in
    // tag order against a roster that each allowed person is applied to, the
    // order `put_members` writes them in: an heir named first lets the sole
    // owner step down after, and an owner who steps down can't then grant an
    // elevated role.
    //
    // On a team with no owner, a workspace owner or admin acts as its owner
    // for the whole event, decided once as `put_members` decides it.
    // why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-team-with-no-owner-is-looked-after-by-the-workspaces-admins.md
    // (`is_team` above: this group holds its listing.)
    // A person's own agent listed as an owner leaves it with none (SPEC §3.3).
    let actor_looks_after = state
        .db
        .acts_as_owner_of_ownerless(tenant.community(), channel_id, &signer_bytes)
        .await?;
    let mut checked = Vec::with_capacity(targets.len());
    for target in targets {
        if group {
            let owner = policies
                .get(&target.pubkey)
                .and_then(|(_, owner)| owner.as_deref());
            if let Some(error) = super::groups::put_error(target.role, owner) {
                checked.push((target, Some(error.to_owned())));
                continue;
            }
        }
        let actor_role: Option<MemberRole> = if actor_looks_after {
            Some(MemberRole::Owner)
        } else {
            members
                .iter()
                .find(|m| m.pubkey == actor_bytes)
                .and_then(|m| m.role.parse().ok())
        };
        let decision = channel_authz::decide_put_user(
            &channel.visibility,
            join_role,
            admin_adds,
            actor_role,
            target.role,
            &members,
            &target.pubkey,
            &actor_bytes,
        );
        // The Company team holds the company and nobody else (SPEC §3.4); a
        // role change for someone in it still lands.
        // why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-service-key-is-let-in-but-is-not-in-the-company.md
        let target_hex = hex::encode(&target.pubkey);
        let service = state.db.is_service(tenant.community(), &target_hex).await?;
        let outsider = channel.company
            && !state
                .db
                .is_in_company(tenant.community(), &target_hex)
                .await?;
        // A person's own agent is never a member beside its person.
        // why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-persons-agent-is-with-them-wherever-they-are-and-is-never-a-member-beside-them.md
        let owned_agent = policies
            .get(&target.pubkey)
            .is_some_and(|(_, owner)| owner.is_some());
        let outcome = if owned_agent {
            Err(Code::AgentNotMember.refuse(AGENT_NEVER_ON_A_TEAM))
        } else if service {
            Err(Code::ServiceKey.refuse(SERVICE_ON_NO_TEAM))
        } else if outsider {
            Err(Code::NotInCompany.refuse(COMPANY_FOLDER_ONLY_THE_COMPANY))
        } else {
            match decision {
                Err(denied) => Err(denied.to_string()),
                // Self-add: always allowed regardless of policy.
                Ok((PutUserDecision::Allow, role)) => Ok(role),
                Ok((PutUserDecision::CheckAddPolicy, role)) => match policies.get(&target.pubkey) {
                    Some((policy, owner)) => channel_authz::decide_channel_add_policy(
                        policy,
                        owner.as_deref(),
                        &actor_bytes,
                    )
                    .map(|()| role)
                    .map_err(|denied| denied.to_string()),
                    None => Ok(role),
                },
            }
        };
        let refusal = match outcome {
            Ok(role) => {
                match members.iter_mut().find(|m| m.pubkey == target.pubkey) {
                    Some(member) => member.role = role.as_str().to_owned(),
                    None => members.push(MemberRecord {
                        channel_id,
                        pubkey: target.pubkey.clone(),
                        role: role.as_str().to_owned(),
                        joined_at: chrono::Utc::now(),
                        invited_by: Some(actor_bytes.clone()),
                        removed_at: None,
                    }),
                }
                None
            }
            Err(reason) => Some(reason),
        };
        checked.push((target, refusal));
    }

    if checked.iter().all(|(_, refusal)| refusal.is_some()) {
        // One person keeps the single-add error text.
        if let [(_, Some(reason))] = checked.as_slice() {
            anyhow::bail!("{reason}");
        }
        // Everyone refused for one code: the refusal carries it, before the
        // report. Otherwise it is uncoded, and says so in words.
        let codes: Vec<Option<Code>> = checked
            .iter()
            .map(|(_, refusal)| refusal.as_deref().and_then(Code::of))
            .collect();
        let mut report = PutUserReport::default();
        for (target, refusal) in checked {
            report.reject(&target.pubkey, refusal.unwrap_or_default());
        }
        match codes.first().copied().flatten() {
            Some(code) if codes.iter().all(|c| *c == Some(code)) => {
                anyhow::bail!(code.refuse(report.json()))
            }
            _ => anyhow::bail!("{NOBODY_ADDED} {}", report.json()),
        }
    }
    Ok(PutUserPlan {
        channel_id,
        actor: actor_bytes,
        signer: signer_bytes,
        targets: checked,
    })
}

/// What a kind:9000 did for each person it named, as hex pubkeys.
#[derive(Default)]
struct PutUserReport {
    added: Vec<String>,
    /// Already active members whose role changed.
    updated: Vec<String>,
    /// Already active members at the requested role: nothing changed.
    already_member: Vec<String>,
    /// Refused people, grouped by reason in first-seen order.
    rejected: Vec<(String, Vec<String>)>,
}

impl PutUserReport {
    fn reject(&mut self, pubkey: &[u8], reason: String) {
        let pubkey = hex::encode(pubkey);
        match self.rejected.iter_mut().find(|(seen, _)| *seen == reason) {
            Some((_, pubkeys)) => pubkeys.push(pubkey),
            None => self.rejected.push((reason, vec![pubkey])),
        }
    }

    /// The OK message: `members: ` and the report.
    fn message(&self) -> String {
        format!("members: {}", self.json())
    }

    /// A JSON object of the non-empty lists. Grouping refusals by reason
    /// keeps 100 people well under a client's receipt size limit.
    fn json(&self) -> serde_json::Value {
        let mut report = serde_json::Map::new();
        for (key, pubkeys) in [
            ("added", &self.added),
            ("updated", &self.updated),
            ("already_member", &self.already_member),
        ] {
            if !pubkeys.is_empty() {
                report.insert(key.into(), serde_json::json!(pubkeys));
            }
        }
        if !self.rejected.is_empty() {
            let rejected: Vec<_> = self
                .rejected
                .iter()
                .map(
                    |(reason, pubkeys)| serde_json::json!({ "reason": reason, "pubkeys": pubkeys }),
                )
                .collect();
            report.insert("rejected".into(), rejected.into());
        }
        serde_json::Value::Object(report)
    }
}

/// Store a validated kind:9000 and apply it, returning the stored event,
/// whether it was new, and its OK message.
///
/// One transaction stores the event and writes every allowed person. If it
/// fails, nothing is stored and the client is told, so it can resend the same
/// event. `put_members_with_event` decides every admission rule again under
/// the channel's membership lock, so a person validation allowed can still be
/// refused there; when everyone is refused, nothing is stored and the error is
/// a [`buzz_db::DbError::AccessDenied`] with the same text validation gives.
///
/// An event naming several people reports each person's result; one naming a
/// single person keeps the empty message a single add has always had. Live
/// effects (cache invalidation, notices, discovery events) run only after the
/// commit.
pub(crate) async fn persist_put_user(
    tenant: &TenantContext,
    event: &Event,
    state: &Arc<AppState>,
    plan: PutUserPlan,
    thread_meta: Option<buzz_db::event::ThreadMetadataParams<'_>>,
) -> anyhow::Result<(buzz_core::StoredEvent, bool, String)> {
    let channel_id = plan.channel_id;
    let batch = plan.targets.len() > 1;
    // `actor` is whose place in the team allows the add; `signer` is who
    // acted, named in the system message and the notification.
    let actor_bytes = plan.actor;
    let signer_bytes = plan.signer;
    let signer_hex = hex::encode(&signer_bytes);
    let mut report = PutUserReport::default();
    let mut allowed = Vec::with_capacity(plan.targets.len());
    for (target, refusal) in plan.targets {
        match refusal {
            Some(reason) => report.reject(&target.pubkey, reason),
            None => allowed.push(target),
        }
    }
    let puts: Vec<_> = allowed
        .iter()
        .map(|target| buzz_db::channel_members::MemberPut {
            pubkey: &target.pubkey,
            requested: target.role,
        })
        .collect();
    let (stored, results) = match state
        .db
        .put_members_with_event(
            Scope::Channel(tenant.community(), channel_id),
            event,
            &actor_bytes,
            &puts,
            thread_meta,
        )
        .await?
    {
        buzz_db::channel_members::MemberPutEventWrite::Applied { stored, results } => {
            (stored, results)
        }
        buzz_db::channel_members::MemberPutEventWrite::Duplicate(stored) => {
            return Ok((stored, false, String::new()));
        }
        buzz_db::channel_members::MemberPutEventWrite::Refused(errors) => {
            for (target, error) in allowed.iter().zip(errors) {
                report.reject(&target.pubkey, put_refusal_reason(error));
            }
            let message = match report.rejected.as_slice() {
                // One person keeps the single-add error text.
                [(reason, _)] if !batch => reason.clone(),
                _ => report.message(),
            };
            return Err(buzz_db::DbError::AccessDenied(message).into());
        }
    };

    // Every person's notification is tagged with the channel's type: read it
    // once. No channel row means no type to tag, so no notifications.
    let channel_type = if results.iter().any(Result::is_ok) {
        match state
            .db
            .channel_type_of(Scope::Channel(tenant.community(), channel_id))
            .await
        {
            Ok(None) => {
                warn!(%channel_id, "membership notice skipped: channel not found");
                None
            }
            Ok(channel_type) => channel_type,
            Err(e) => {
                warn!(channel = %channel_id, error = %e, "membership notification emission failed");
                None
            }
        }
    } else {
        None
    };

    // A group gets no "joined" notices. An unknown type skips them too.
    let group = channel_type.as_deref().is_none_or(super::groups::is_group);
    for (target, result) in allowed.iter().zip(results) {
        let put = match result {
            Ok(put) => put,
            Err(error) => {
                report.reject(&target.pubkey, put_refusal_reason(error));
                continue;
            }
        };
        state.invalidate_membership(tenant, channel_id, &target.pubkey);
        // A member demoted to writer loses read authority: close this pod's
        // open subscriptions for the channel. Other pods deny delivery through
        // the membership invalidation above, as for a removal.
        if put.member.role == "writer" {
            evict_live_channel_subscriptions(tenant, state, channel_id, &target.pubkey).await;
        }
        // A workflow runs with its owner's standing authority. A member whose
        // new role cannot write the channel (a writer or a guest) must not
        // keep firing, or resume an in-flight run waiting on approval, as it
        // would not after a removal or a leave. An unknown role fails closed.
        if !put
            .member
            .role
            .parse::<buzz_db::channel::MemberRole>()
            .is_ok_and(|role| role.can_write_channel())
        {
            disable_departed_member_workflows(tenant, state, channel_id, &target.pubkey).await;
        }
        let target_hex = hex::encode(&target.pubkey);
        match put.prior_role {
            // A no-op re-add posts no second "joined" notice, but still sends
            // the member-added notification, which re-signals an agent that
            // missed the first one.
            Some(prior) if prior == put.member.role => report.already_member.push(target_hex),
            prior => {
                if let Err(e) = emit_member_notice(
                    tenant,
                    state,
                    channel_id,
                    group,
                    serde_json::json!({
                        "type": "member_joined",
                        "actor": signer_hex,
                        "target": target_hex,
                    }),
                    chrono::Utc::now(),
                )
                .await
                {
                    warn!(channel = %channel_id, error = %e, "member_joined system message failed");
                }
                match prior {
                    Some(_) => report.updated.push(target_hex),
                    None => report.added.push(target_hex),
                }
            }
        }

        if let Some(channel_type) = &channel_type {
            if let Err(e) = emit_typed_membership_notification(
                tenant,
                state,
                channel_id,
                channel_type,
                &target.pubkey,
                &signer_bytes,
                KIND_MEMBER_ADDED_NOTIFICATION,
                &[],
            )
            .await
            {
                warn!(channel = %channel_id, error = %e, "membership notification emission failed");
            }
        }
    }

    if !report.added.is_empty() || !report.updated.is_empty() || !report.already_member.is_empty() {
        if let Err(e) = emit_group_discovery_events(tenant, state, channel_id).await {
            warn!(channel = %channel_id, error = %e, "NIP-29 group discovery emission failed");
        }
    }

    info!(
        channel = %channel_id,
        added = report.added.len(),
        updated = report.updated.len(),
        already_member = report.already_member.len(),
        rejected = report.rejected.iter().map(|(_, pubkeys)| pubkeys.len()).sum::<usize>(),
        "NIP-29 PUT_USER processed"
    );
    let message = if batch {
        report.message()
    } else {
        String::new()
    };
    Ok((stored, true, message))
}

/// The reported reason a person was refused under the membership lock.
fn put_refusal_reason(error: buzz_db::DbError) -> String {
    match error {
        buzz_db::DbError::AccessDenied(reason) => reason,
        other => other.to_string(),
    }
}

/// Commit a kind:9001 and its removal before running live effects. A locked
/// refusal stores nothing; a duplicate runs no removal or notifications.
pub(crate) async fn persist_remove_user(
    tenant: &TenantContext,
    event: &Event,
    state: &Arc<AppState>,
    thread_meta: Option<buzz_db::event::ThreadMetadataParams<'_>>,
) -> anyhow::Result<(buzz_core::StoredEvent, bool)> {
    let channel_id =
        extract_h_tag_channel(event).ok_or_else(|| anyhow::anyhow!("missing h tag"))?;
    let target_pubkey = extract_p_tag(event).ok_or_else(|| anyhow::anyhow!("missing p tag"))?;
    // A person's own agent joins, leaves or removes as its person (SPEC §3.3).
    let actor_bytes =
        standing_key_or_refuse(tenant, state, channel_id, &event.pubkey.to_bytes()).await?;

    // A team's last owner may leave it; `remove_member_on` keeps the Company
    // team's last owner and refuses removing anyone else's last owner.
    let (stored, inserted) = state
        .db
        .remove_member_with_event(
            Scope::Channel(tenant.community(), channel_id),
            &target_pubkey,
            &actor_bytes,
            event,
            thread_meta,
        )
        .await?;
    if !inserted {
        return Ok((stored, false));
    }
    state.invalidate_membership(tenant, channel_id, &target_pubkey);
    evict_live_channel_subscriptions(tenant, state, channel_id, &target_pubkey).await;
    disable_departed_member_workflows(tenant, state, channel_id, &target_pubkey).await;
    revoke_owned_agents_channel_access(tenant, state, channel_id, &target_pubkey).await;

    // Who acted is who signed: apps draw a person's own agent as its person
    // with an agent mark.
    let signer_bytes = event.pubkey.to_bytes().to_vec();
    let actor_hex = hex::encode(&signer_bytes);
    let target_hex = hex::encode(&target_pubkey);
    let msg_type = if target_pubkey == actor_bytes {
        "member_left"
    } else {
        "member_removed"
    };
    let group = channel_is_group(tenant, state, channel_id).await;
    if let Err(e) = match group {
        Ok(group) => {
            emit_member_notice(
                tenant,
                state,
                channel_id,
                group,
                serde_json::json!({
                    "type": msg_type,
                    "actor": actor_hex,
                    "target": target_hex,
                }),
                chrono::Utc::now(),
            )
            .await
        }
        Err(e) => Err(e),
    } {
        warn!(channel = %channel_id, error = %e, "removal system message failed");
    }

    if let Err(e) = emit_group_discovery_events(tenant, state, channel_id).await {
        warn!(channel = %channel_id, error = %e, "NIP-29 group discovery emission failed");
    }

    if let Err(e) = emit_membership_notification(
        tenant,
        state,
        channel_id,
        &target_pubkey,
        &signer_bytes,
        KIND_MEMBER_REMOVED_NOTIFICATION,
    )
    .await
    {
        warn!(channel = %channel_id, error = %e, "membership notification emission failed");
    }

    Ok((stored, true))
}

/// Persist an authorized kind:9002 event and the channel changes it names.
///
/// One transaction stores the event, applies every change and stores the
/// system messages that announce them. If it fails, nothing is stored and the
/// client is told so, so it can resend the same event. Live effects (cache
/// invalidation, subscription eviction, fan-out, discovery events) run only
/// after the commit.
pub(crate) async fn persist_edit_metadata(
    tenant: &TenantContext,
    event: &Event,
    state: &Arc<AppState>,
) -> anyhow::Result<(buzz_core::StoredEvent, bool)> {
    let channel_id =
        extract_h_tag_channel(event).ok_or_else(|| anyhow::anyhow!("missing h tag"))?;
    let actor_bytes = event.pubkey.to_bytes().to_vec();
    let actor_hex = hex::encode(&actor_bytes);

    // kind:9002 is a partial update: a missing tag means "no change". If a
    // tag repeats, its last value wins.
    let mut edit = buzz_db::channel::ChannelMetadataEdit::default();
    for tag in event.tags.iter() {
        let Some(val) = tag.content() else { continue };
        match tag.kind().to_string().as_str() {
            "name" => edit.columns.name = Some(val.to_string()),
            "about" => edit.columns.description = Some(val.to_string()),
            "topic" => edit.topic = Some(val.to_string()),
            "purpose" => edit.purpose = Some(val.to_string()),
            "visibility" => edit.columns.visibility = Some(val.to_string()),
            "join_role" => {
                // Validated during authorization; parse again so a bad
                // value can never reach the column.
                let join_role: buzz_db::channel::ChannelJoinRole =
                    val.parse().map_err(|e: String| anyhow::anyhow!(e))?;
                edit.columns.join_role = Some(join_role.as_str().to_string());
            }
            "auto_join" => {
                // Validated during authorization; fail closed on a resend
                // that somehow carries another value.
                edit.columns.auto_join = Some(match val {
                    "true" => true,
                    "false" => false,
                    _ => return Err(anyhow::anyhow!("invalid auto_join value: {val}")),
                });
            }
            "ttl" => {
                // Empty string clears the TTL (permanent); otherwise it is a
                // positive integer of seconds, validated during authorization.
                // Fail closed: a parse failure must reject, never silently
                // clear the TTL to permanent.
                edit.columns.ttl_seconds = Some(if val.is_empty() {
                    None
                } else {
                    Some(val.parse::<i32>().map_err(|_| {
                        anyhow::anyhow!("invalid ttl value: {val} (must be a positive integer)")
                    })?)
                });
            }
            "archived" => match val {
                "true" => edit.archived = Some(true),
                "false" => edit.archived = Some(false),
                _ => {} // refused during authorization
            },
            "unlisted" => {
                // Validated during authorization; fail closed so a bad value
                // can never reach the column.
                edit.columns.unlisted = Some(match val {
                    "true" => true,
                    "false" => false,
                    _ => return Err(anyhow::anyhow!("invalid unlisted value: {val}")),
                });
            }
            "admin_adds" => {
                // Validated during authorization; fail closed so a bad value
                // can never reach the column.
                edit.columns.admin_adds = Some(match val {
                    "true" => true,
                    "false" => false,
                    _ => return Err(anyhow::anyhow!("invalid admin_adds value: {val}")),
                });
            }
            _ => {}
        }
    }
    // All `t` tags together form the new label set. `["t", ""]` alone clears it.
    if let Some(labels) = channel_labels_from_tags(event) {
        edit.columns.labels = Some(labels.map_err(|e| anyhow::anyhow!("{e}"))?);
    }
    // A relay operator may rename a listed channel, archived ones included,
    // whatever the operator's channel role, so that duplicate names can be
    // repaired. Without channel authority the rename applies only to a
    // listed channel. The store decides both under the channel row lock, so
    // an owner who makes the channel private or unlisted meanwhile is seen.
    // Channel authority is looked up only for an operator's rename.
    edit.operator_rename =
        is_rename_only(event) && actor_is_relay_operator(state, event.pubkey.to_bytes()).await?;
    edit.channel_authority = edit.operator_rename
        && actor_has_channel_authority(state, tenant.community(), channel_id, &actor_bytes).await?;

    let now = chrono::Utc::now();
    let mut notices = Vec::new();
    if let Some(topic) = &edit.topic {
        notices.push(serde_json::json!({
            "type": "topic_changed", "actor": actor_hex, "topic": topic
        }));
    }
    if let Some(purpose) = &edit.purpose {
        notices.push(serde_json::json!({
            "type": "purpose_changed", "actor": actor_hex, "purpose": purpose
        }));
    }
    if let Some(visibility) = &edit.columns.visibility {
        notices.push(serde_json::json!({
            "type": "visibility_changed", "actor": actor_hex, "visibility": visibility
        }));
    }
    if let Some(join_role) = &edit.columns.join_role {
        notices.push(serde_json::json!({
            "type": "join_role_changed", "actor": actor_hex, "join_role": join_role
        }));
    }
    if let Some(unlisted) = edit.columns.unlisted {
        notices.push(serde_json::json!({
            "type": "unlisted_changed", "actor": actor_hex, "unlisted": unlisted
        }));
    }
    if let Some(admin_adds) = edit.columns.admin_adds {
        notices.push(serde_json::json!({
            "type": "admin_adds_changed", "actor": actor_hex, "admin_adds": admin_adds
        }));
    }
    if let Some(auto_join) = edit.columns.auto_join {
        notices.push(serde_json::json!({
            "type": "auto_join_changed", "actor": actor_hex, "auto_join": auto_join
        }));
    }
    if let Some(ttl_seconds) = edit.columns.ttl_seconds {
        notices.push(serde_json::json!({
            "type": "ttl_changed", "actor": actor_hex, "ttl_seconds": ttl_seconds
        }));
    }
    match edit.archived {
        Some(true) => notices.push(serde_json::json!({
            "type": "channel_archived", "actor": actor_hex
        })),
        Some(false) => notices.push(serde_json::json!({
            "type": "channel_unarchived", "actor": actor_hex
        })),
        None => {}
    }
    let system_messages = notices
        .into_iter()
        .map(|content| sign_system_message(state, channel_id, content, now))
        .collect::<anyhow::Result<Vec<_>>>()?;

    let new_visibility = edit.columns.visibility.clone();
    let unlisted_changed = edit.columns.unlisted.is_some();
    let unarchived = edit.archived == Some(false);
    let write = state
        .db
        .apply_channel_metadata_event(
            Scope::Channel(tenant.community(), channel_id),
            event,
            edit,
            &system_messages,
        )
        .await?;
    if !write.inserted {
        return Ok((write.stored, false));
    }

    // The changes are committed. What follows only updates live state, so a
    // failure is logged; the next read sees the committed channel.
    if unlisted_changed && new_visibility.is_none() {
        // Unlisting changes which channels a read that names none can see;
        // nobody loses access, so no subscription is evicted.
        state.invalidate_all_accessible_channels(tenant);
    }
    if let Some(visibility) = new_visibility.as_deref() {
        // A visibility flip changes who can see the channel, so the
        // accessible-channels and visibility caches must be cleared
        // before any later event for this channel fans out.
        state.invalidate_all_accessible_channels(tenant);
        state.invalidate_channel_visibility(tenant, channel_id);
        // On open -> private, eagerly close non-members' live subs
        // for an immediate CLOSED on this node. The fan-out access
        // filter is the cluster-wide correctness backstop.
        if write.previous_visibility == "open" && visibility == "private" {
            if let Err(e) = evict_non_member_channel_subscriptions(tenant, state, channel_id).await
            {
                warn!(channel = %channel_id, error = %e, "non-member subscription eviction failed");
            }
        }
    }
    for message in &system_messages {
        fan_out_system_message(tenant, state, channel_id, message).await;
    }
    if unarchived {
        resubscribe_members_after_unarchive(tenant, state, channel_id, &actor_bytes).await;
    }
    if let Err(e) = emit_group_discovery_events(tenant, state, channel_id).await {
        warn!(channel = %channel_id, error = %e, "NIP-29 group discovery emission failed");
    }

    Ok((write.stored, true))
}

/// Resubscribe connected agents after restore: archiving evicts their
/// live subscriptions (CLOSED "channel access revoked") and unarchive
/// otherwise emits no signal that makes a connected agent resubscribe.
/// We reuse the member_added notification (44100) purely as a resubscribe
/// trigger — no membership actually changed here — because it flows on the
/// agent's always-live global membership subscription, the same path
/// remove/re-add uses to recover. Humans self-heal via the re-emitted
/// kind:39000 discovery, so this is intentionally agent-scoped.
///
/// Known limitation: emit_membership_notification builds a created_at=now
/// event with no nonce, and insert_event skips fan-out on a duplicate id.
/// Four sub-second toggles (archive->unarchive->archive->unarchive) on the
/// same channel by the same actor could collide ids and skip a fan-out.
/// Not reachable in practice — unarchive has a single human-driven caller;
/// the reaper only auto-archives — so we don't engineer around it.
async fn resubscribe_members_after_unarchive(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    channel_id: Uuid,
    actor_bytes: &[u8],
) {
    let members = match state
        .db
        .get_members_for_event_write(Scope::Channel(tenant.community(), channel_id))
        .await
    {
        Ok(members) => members,
        Err(e) => {
            warn!(channel = %channel_id, error = %e, "post-unarchive member read failed");
            return;
        }
    };
    for member in members {
        if let Err(e) = emit_membership_notification(
            tenant,
            state,
            channel_id,
            &member.pubkey,
            actor_bytes,
            KIND_MEMBER_ADDED_NOTIFICATION,
        )
        .await
        {
            warn!(
                channel = %channel_id,
                error = %e,
                "post-unarchive resubscribe notification failed"
            );
        }
    }
}

/// The channel label set named by an event's `["t", <label>]` tags, or
/// `None` when the event has no `t` tag. kind:9007 uses it for the initial
/// labels and kind:9002 for a replacement set. A `t` tag without a value is
/// refused.
pub(crate) fn channel_labels_from_tags(
    event: &Event,
) -> Option<Result<Vec<String>, buzz_core::channel::ChannelLabelError>> {
    let mut values = Vec::new();
    for tag in event.tags.iter() {
        if tag.kind() == nostr::TagKind::t() {
            match tag.content() {
                Some(value) => values.push(value),
                None => {
                    return Some(Err(buzz_core::channel::ChannelLabelError::Invalid(
                        String::new(),
                    )))
                }
            }
        }
    }
    if values.is_empty() {
        None
    } else {
        Some(buzz_core::channel::parse_channel_labels(values))
    }
}

/// The channel type a kind:9007 asks for: `stream` without a `channel_type`
/// tag. Ingest, the pre-storage checks and the create all read the type
/// here, so they cannot disagree about it; a bare or repeated `channel_type`
/// tag is refused rather than read one way in one place and another way in
/// the next (a group create that one check took for a stream would skip the
/// group rules).
pub(crate) fn create_channel_type(event: &Event) -> anyhow::Result<buzz_db::channel::ChannelType> {
    let mut tags = event
        .tags
        .iter()
        .filter(|tag| tag.kind().to_string() == "channel_type");
    let Some(tag) = tags.next() else {
        return Ok(buzz_db::channel::ChannelType::Stream);
    };
    if tags.next().is_some() {
        anyhow::bail!("a channel create may carry only one channel_type tag");
    }
    let value = tag
        .content()
        .ok_or_else(|| anyhow::anyhow!("channel_type tag must have a value"))?;
    value
        .parse()
        .map_err(|_| anyhow::anyhow!("unknown channel_type: {value}"))
}

/// A kind:9007 `["<name>", "true"|"false"]` setting, such as `unlisted`
/// (whether a new channel starts out of channel listings for non-members) or
/// `admin_adds` (whether only owners and admins may add people). A missing
/// tag means `false`. Any other value is refused, as kind:9002 refuses it;
/// the last tag wins, as in kind:9002.
pub(crate) fn create_flag_from_tags(event: &Event, name: &str) -> anyhow::Result<bool> {
    let mut value = false;
    for tag in event
        .tags
        .iter()
        .filter(|tag| tag.kind().to_string() == name)
    {
        value = match tag.content() {
            Some("true") => true,
            Some("false") => false,
            Some(v) => anyhow::bail!("invalid {name} value: {v} (must be \"true\" or \"false\")"),
            None => anyhow::bail!("{name} tag must have a value"),
        };
    }
    // Estiva: a Folder that looks private and is not, refused unless shaped.
    if name == "unlisted" {
        refuse_unshaped_folder_setting("unlisted", value.then_some("true"))?;
    }
    Ok(value)
}

/// Estiva: a Folder that looks private and isn't (`unlisted`), or one whose
/// joiners only read (`join_role` guest), waits for Folder access to be shaped
/// in its own project, so the relay refuses both unless the
/// `guest-and-unlisted` feature is on (Miky, 2026-10-27, fd9fd483). Turning
/// either off (`unlisted` false, `join_role` member) stays accepted.
pub(crate) fn refuse_unshaped_folder_setting(tag: &str, value: Option<&str>) -> anyhow::Result<()> {
    if cfg!(feature = "guest-and-unlisted") {
        return Ok(());
    }
    match (tag, value) {
        ("unlisted", Some("true")) => anyhow::bail!("unlisted is not accepted on this relay"),
        ("join_role", Some("guest")) => {
            anyhow::bail!("join_role guest is not accepted on this relay")
        }
        _ => Ok(()),
    }
}

/// The kind 9005 target, when it exists. Ingest has already checked authority
/// and that the target lives in the `h` channel; the channel check is repeated
/// here because the soft-delete must never cross channels.
async fn plan_group_deletion_target(
    tenant: &TenantContext,
    event: &Event,
    state: &Arc<AppState>,
) -> anyhow::Result<Vec<PlannedDeletionTarget>> {
    let channel_id =
        extract_h_tag_channel(event).ok_or_else(|| anyhow::anyhow!("missing h tag"))?;

    // Extract target event ID from e tag
    let target_id = event
        .tags
        .iter()
        .find_map(|tag| {
            if tag.kind().to_string() == "e" {
                tag.content().and_then(|v| {
                    let bytes = hex::decode(v).ok()?;
                    if bytes.len() == 32 {
                        Some(bytes)
                    } else {
                        None
                    }
                })
            } else {
                None
            }
        })
        .ok_or_else(|| anyhow::anyhow!("missing e tag for target event"))?;

    // Verify the target event belongs to the same channel as the h-tag.
    // Without this check, an admin of channel A could delete events in channel B
    // by sending h=A, e=<event-in-B>.
    let Some(target) = state
        .db
        .get_event_by_id_including_deleted_for_event_write(
            Scope::Channel(tenant.community(), channel_id),
            &target_id,
        )
        .await
        .map_err(|e| anyhow::anyhow!("get_event_by_id failed: {e}"))?
    else {
        return Ok(Vec::new());
    };
    match target.channel_id {
        Some(target_ch) if target_ch != channel_id => {
            return Err(anyhow::anyhow!(
                "target event belongs to a different channel"
            ));
        }
        None => {
            return Err(anyhow::anyhow!("target event has no channel"));
        }
        _ => {} // Same channel — OK
    }
    // Asked again where the removal is applied, so no caller of this
    // function steps past it (R6).
    if let Some(reason) = file_removal_refusal(state, tenant.community(), &target_id).await? {
        return Err(anyhow::anyhow!(reason));
    }
    Ok(vec![
        PlannedDeletionTarget::load(tenant, state, target_id, target).await?,
    ])
}

/// Post the kind 9005 `message_deleted` system message for a deleted target.
async fn emit_group_deletion_tombstone(
    tenant: &TenantContext,
    event: &Event,
    state: &Arc<AppState>,
    planned: &PlannedDeletionTarget,
) -> anyhow::Result<()> {
    let channel_id = planned
        .target
        .channel_id
        .ok_or_else(|| anyhow::anyhow!("target event has no channel"))?;
    let actor_hex = hex::encode(event.pubkey.to_bytes());
    let mut tombstone = serde_json::json!({
        "type": "message_deleted",
        "actor": actor_hex,
        "target_event_id": hex::encode(&planned.id),
    });
    copy_optional_string_field(event, &mut tombstone, "action_id");
    copy_optional_string_field(event, &mut tombstone, "reason_code");
    copy_optional_string_field(event, &mut tombstone, "public_reason");

    emit_system_message(tenant, state, channel_id, tombstone, chrono::Utc::now()).await?;
    Ok(())
}

async fn handle_create_group(
    tenant: &TenantContext,
    event: &Event,
    state: &Arc<AppState>,
) -> anyhow::Result<()> {
    let name =
        extract_tag_value(event, "name").ok_or_else(|| anyhow::anyhow!("missing name tag"))?;
    let channel_type = create_channel_type(event)?;
    let visibility: buzz_db::channel::ChannelVisibility =
        match extract_tag_value(event, "visibility") {
            Some(visibility_str) => visibility_str
                .parse()
                .map_err(|_| anyhow::anyhow!("invalid visibility: {visibility_str}"))?,
            None => channel_type.default_visibility(),
        };

    // A team a person's own agent creates is its person's (validated before
    // it was stored).
    let actor_bytes = creator_of(tenant, state, event)
        .await?
        .ok_or_else(|| anyhow::anyhow!(Code::NotInCompany.refuse(AGENTS_PERSON_LEFT)))?;
    let description = extract_tag_value(event, "about");
    let ttl_seconds = super::resolve_ttl(event, state.config.ephemeral_ttl_override);
    let labels = channel_labels_from_tags(event)
        .transpose()
        .map_err(|e| anyhow::anyhow!("{e}"))?
        .unwrap_or_default();
    let unlisted = create_flag_from_tags(event, "unlisted")?;
    let admin_adds = super::groups::create_admin_adds(
        channel_type,
        event,
        create_flag_from_tags(event, "admin_adds")?,
    )
    .map_err(|e| anyhow::anyhow!(e))?;

    // Ingest already created the channel named by the h tag, in the same
    // commit as this event. Fetch it rather than creating a duplicate.
    //
    // Double-count analysis (C5): the counter increment below does NOT
    // double-count vs. ingest.rs. Ingest increments on was_created=true and
    // this handler only reaches create_channel() on a DB lookup Err — an
    // error recovery path where ingest's channel is inaccessible, so the
    // counter correctly records a new creation.
    // `members_added`: ingest's create also added the event's `p` tags.
    let (channel, members_added) = if let Some(client_uuid) = extract_h_tag_channel(event) {
        match state
            .db
            .get_channel_for_event_write(Scope::Channel(tenant.community(), client_uuid))
            .await
        {
            Ok(ch) => (ch, true),
            Err(_) => {
                // Channel not found — shouldn't happen (ingest_event pre-created it),
                // but fall back to creation to stay resilient. This path
                // cannot store `admin_adds`, and a channel created without it
                // would admit people the creator meant to keep out.
                if admin_adds {
                    anyhow::bail!("channel not found");
                }
                let ch = state
                    .db
                    .create_labeled_channel(
                        Scope::Home(tenant.community()),
                        &name,
                        channel_type,
                        visibility,
                        description.as_deref(),
                        &actor_bytes,
                        ttl_seconds,
                        &labels,
                        unlisted,
                    )
                    .await?;
                metrics::counter!(
                    "buzz_channels_created_total",
                    "community" => tenant.host().to_owned(),
                    "type" => channel_type.to_string()
                )
                .increment(1);
                (ch, false)
            }
        }
    } else {
        // Ingest refuses a kind:9007 without an `h` tag before storing it.
        anyhow::bail!("missing or invalid h tag");
    };

    // Creator becomes owner — evict any stale negative membership lookup.
    state.invalidate_membership(tenant, channel.id, &actor_bytes);
    // Open channels appear in everyone's accessible set; a private channel only
    // affects its initial members, whose entries the invalidations here drop.
    if visibility == buzz_db::channel::ChannelVisibility::Open {
        state.invalidate_all_accessible_channels(tenant);
    }

    // Who acted is who signed; the team is its person's (SPEC §3.3).
    let signer_bytes = event.pubkey.to_bytes().to_vec();
    let actor_hex = hex::encode(&signer_bytes);
    emit_system_message(
        tenant,
        state,
        channel.id,
        serde_json::json!({
            "type": "channel_created", "actor": actor_hex
        }),
        chrono::Utc::now(),
    )
    .await?;

    if let Err(e) = emit_group_discovery_events(tenant, state, channel.id).await {
        warn!(channel = %channel.id, error = %e, "NIP-29 group discovery emission failed");
    }

    if let Err(e) = emit_membership_notification(
        tenant,
        state,
        channel.id,
        &actor_bytes,
        &signer_bytes,
        KIND_MEMBER_ADDED_NOTIFICATION,
    )
    .await
    {
        warn!(channel = %channel.id, error = %e, "membership notification emission failed");
    }

    // Ingest added these in the create's transaction; announce them as a
    // kind:9000 would. A failed announcement for one member must not cost the
    // rest theirs: a resend writes nothing, so nothing would retry them.
    let members = if members_added {
        initial_members(event)?
    } else {
        Vec::new()
    };
    let group = channel_type == buzz_core::channel::ChannelType::Group;
    for member in members {
        state.invalidate_membership(tenant, channel.id, &member);
        if let Err(e) = emit_member_notice(
            tenant,
            state,
            channel.id,
            group,
            serde_json::json!({
                "type": "member_joined",
                "actor": actor_hex,
                "target": hex::encode(&member),
            }),
            chrono::Utc::now(),
        )
        .await
        {
            error!(channel = %channel.id, error = %e, "member_joined system message failed");
        }
        if let Err(e) = emit_membership_notification(
            tenant,
            state,
            channel.id,
            &member,
            &signer_bytes,
            KIND_MEMBER_ADDED_NOTIFICATION,
        )
        .await
        {
            warn!(channel = %channel.id, error = %e, "membership notification emission failed");
        }
    }

    info!(channel_id = %channel.id, name = %name, "NIP-29 CREATE_GROUP processed");
    Ok(())
}

/// Concurrent 44101 notices a channel delete sends to its members.
const DELETE_NOTICE_CONCURRENCY: usize = 8;

async fn handle_delete_group(
    tenant: &TenantContext,
    event: &Event,
    state: &Arc<AppState>,
) -> anyhow::Result<()> {
    let channel_id =
        extract_h_tag_channel(event).ok_or_else(|| anyhow::anyhow!("missing h tag"))?;
    let actor_bytes = event.pubkey.to_bytes().to_vec();

    // A private team's front goes with it, and so do its name, admins and
    // members, which are stored where the whole company reads them and which
    // the per-channel sweep below cannot reach (SPEC §3.3).
    let front = match state
        .db
        .get_channel_for_event_write(Scope::Channel(tenant.community(), channel_id))
        .await
    {
        Ok(channel) => channel.front,
        Err(buzz_db::DbError::ChannelNotFound(_)) => None,
        Err(e) => return Err(e.into()),
    };

    // Soft-delete the channel, capturing its members under the same lock so a
    // concurrent join is either included or refused (and cancelling any pending
    // NIP-SL scheduled sends for this channel).
    let deleted = state
        .db
        .soft_delete_channel_capturing_members(Scope::Channel(tenant.community(), channel_id))
        .await
        .map_err(|e| anyhow::anyhow!("soft_delete_channel failed: {e}"))?;

    // The team is already deleted: a failure here is logged and the sweep
    // and cache flush below still run, as they do for their own failures.
    if let Some(front) = front {
        let relay = state.relay_keypair.public_key().to_bytes();
        let cleanup = async {
            for kind in [
                KIND_NIP29_GROUP_METADATA,
                KIND_NIP29_GROUP_ADMINS,
                KIND_NIP29_GROUP_MEMBERS,
            ] {
                state
                    .db
                    .soft_delete_group_state_copy(
                        tenant.community(),
                        kind,
                        channel_id,
                        &relay,
                        false,
                    )
                    .await?;
            }
            state
                .db
                .soft_delete_channel(Scope::Channel(tenant.community(), front))
                .await?;
            state
                .db
                .soft_delete_discovery_events(Scope::Channel(tenant.community(), front), &relay)
                .await?;
            state
                .db
                .soft_delete_folder_state(tenant.community(), front, &relay)
                .await?;
            Ok::<(), buzz_db::DbError>(())
        };
        if let Err(e) = cleanup.await {
            warn!(channel = %channel_id, front = %front, "removing a private team's front failed: {e}");
        }
    }

    if deleted.is_none() {
        warn!(channel = %channel_id, "channel already deleted or not found");
    }

    // Clean up NIP-29 discovery events for the deleted group.
    if let Err(e) = state
        .db
        .soft_delete_discovery_events(
            Scope::Channel(tenant.community(), channel_id),
            state.relay_keypair.public_key().as_bytes(),
        )
        .await
    {
        warn!(channel = %channel_id, error = %e, "failed to clean up NIP-29 discovery events");
    }

    /*
        And the Folder state, which the sweep above cannot reach.

        `soft_delete_discovery_events` filters on `channel_id`, and the Folder
        state is stored globally with `channel_id = NULL` so that its contents
        stay readable without channel membership (RFC 0.4 §4.2). Its only link
        to this channel is its `d` tag. Left behind, the Folder keeps appearing
        in any listing that reads state as well as channels.
    */
    if let Err(e) = state
        .db
        .soft_delete_folder_state(
            tenant.community(),
            channel_id,
            state.relay_keypair.public_key().as_bytes(),
        )
        .await
    {
        warn!(channel = %channel_id, error = %e, "failed to clean up the folder state");
    }

    // Deleted channel: clear both membership and accessible-channels caches.
    // Stale is_member=true entries would bypass the DB's deleted_at guard.
    state.invalidate_channel_deleted(tenant);
    if deleted.is_some() {
        state.notify_scheduled_send_wake();
    }

    // Notify every member only after the delete and discovery cleanup, so a
    // client that re-reads on the notice no longer sees the channel. The
    // notices run off the request path, bounded like `handle_req`'s filter
    // reads, so a large channel neither holds the OK nor depends on the
    // system message below.
    if let Some(deleted) = deleted {
        let (tenant, state, actor_bytes) = (tenant.clone(), state.clone(), actor_bytes.clone());
        tokio::spawn(async move {
            use futures_util::stream::{self, StreamExt};
            stream::iter(&deleted.members)
                .for_each_concurrent(DELETE_NOTICE_CONCURRENCY, |member| async {
                    if let Err(e) = emit_typed_membership_notification(
                        &tenant,
                        &state,
                        channel_id,
                        &deleted.channel_type,
                        member,
                        &actor_bytes,
                        KIND_MEMBER_REMOVED_NOTIFICATION,
                        &[],
                    )
                    .await
                    {
                        warn!(channel = %channel_id, error = %e, "membership notification emission failed");
                    }
                })
                .await;
        });
    }

    let actor_hex = hex::encode(&actor_bytes);
    emit_system_message(
        tenant,
        state,
        channel_id,
        serde_json::json!({
            "type": "channel_deleted", "actor": actor_hex
        }),
        chrono::Utc::now(),
    )
    .await?;

    info!(channel = %channel_id, "NIP-29 DELETE_GROUP processed");
    Ok(())
}

/// What [`join_channel_as_self`] did for the member.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SelfJoinOutcome {
    /// The member was added and every join side effect was emitted.
    Joined,
    /// The member was already active in the channel; nothing changed.
    AlreadyMember,
}

/// Join `pubkey` to an open, unarchived channel as a self-join: no inviter,
/// the channel's `join_role`, and the kind:40099, 39000/39002 and 44100
/// side effects of a kind:9021. Shared by the kind:9021 handler and the
/// default-channel auto-join on new community memberships.
#[cfg(test)]
pub(crate) async fn join_channel_as_self(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    channel_id: Uuid,
    pubkey: &[u8],
) -> anyhow::Result<SelfJoinOutcome> {
    join_channel_signed_by(tenant, state, channel_id, pubkey, pubkey).await
}

/// [`join_channel_as_self`], signed by `signer`: `pubkey` itself, or a
/// person's own agent joining as its person (SPEC §3.3). The system message
/// names who acted and who joined.
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-persons-agent-is-with-them-wherever-they-are-and-is-never-a-member-beside-them.md
async fn join_channel_signed_by(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    channel_id: Uuid,
    pubkey: &[u8],
    signer: &[u8],
) -> anyhow::Result<SelfJoinOutcome> {
    // Only open channels allow self-join via kind:9021.
    let channel = state
        .db
        .get_channel_for_event_write(Scope::Channel(tenant.community(), channel_id))
        .await
        .map_err(|_| anyhow::anyhow!("channel not found"))?;
    if channel.visibility != "open" {
        return Err(anyhow::anyhow!(
            "channel is private — request an invitation"
        ));
    }
    if channel.archived_at.is_some() {
        return Err(anyhow::anyhow!("channel is archived"));
    }

    // Skip if already an active member — prevents duplicate join notifications.
    // Fail closed on DB errors rather than falling through to add_member.
    // This runs before the `admin_adds` refusal, so an active member's join
    // changes nothing and succeeds whatever the setting.
    if state
        .is_member_cached(tenant.community(), channel_id, pubkey)
        .await?
    {
        return Ok(SelfJoinOutcome::AlreadyMember);
    }
    // A writer is not a reader, so the check above is false for it, but it
    // already holds an active row: joining would only repeat the join notice,
    // group state and membership notification, and `put_member` keeps its role.
    if state
        .db
        .get_member_role(Scope::Channel(tenant.community(), channel_id), pubkey)
        .await?
        .as_deref()
        == Some(buzz_db::channel::MemberRole::Writer.as_str())
    {
        return Ok(SelfJoinOutcome::AlreadyMember);
    }
    if channel.admin_adds {
        return Err(anyhow::anyhow!(
            "only owners and admins can add people to this channel"
        ));
    }

    // A self-join gets the channel's `join_role`, read by `put_member` under
    // the membership lock: member in a normal channel, guest in an announce
    // channel, where a member must then make them a member. `put_member`
    // also decides visibility and archive state again under its locks, so a
    // channel made private or archived since the checks above is refused
    // here, with no side effects.
    state
        .db
        .put_member(
            Scope::Channel(tenant.community(), channel_id),
            pubkey,
            None,
            None,
        )
        .await?;
    announce_self_join(tenant, state, channel_id, pubkey, signer).await?;
    Ok(SelfJoinOutcome::Joined)
}

/// The side effects of a committed self-join: the membership cache, the
/// `member_joined` kind:40099, kind:39000/39002 and kind:44100. Only the
/// system message is fatal, as for kind:9021.
async fn announce_self_join(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    channel_id: Uuid,
    pubkey: &[u8],
    signer: &[u8],
) -> anyhow::Result<()> {
    state.invalidate_membership(tenant, channel_id, pubkey);

    // Who acted is who signed; who joined is the person (SPEC §3.3).
    emit_system_message(
        tenant,
        state,
        channel_id,
        serde_json::json!({
            "type": "member_joined",
            "actor": hex::encode(signer),
            "target": hex::encode(pubkey),
        }),
        chrono::Utc::now(),
    )
    .await?;

    if let Err(e) = emit_group_discovery_events(tenant, state, channel_id).await {
        warn!(channel = %channel_id, error = %e, "NIP-29 group discovery emission failed");
    }

    if let Err(e) = emit_membership_notification(
        tenant,
        state,
        channel_id,
        pubkey,
        signer,
        buzz_core::kind::KIND_MEMBER_ADDED_NOTIFICATION,
    )
    .await
    {
        warn!("membership notification for join failed: {e}");
    }

    Ok(())
}

/// Process the durable default-channel work of this roster admission.
/// Failed reads or writes retain the token for a later claim or admission.
/// Leaves made during this admission are preserved.
pub(crate) async fn auto_join_default_channels(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    pubkey_hex: &str,
    gate: Option<&Arc<crate::nip_fi_gate::SessionAdmissionGate>>,
) {
    if let Err(e) = finish_default_channel_joins(tenant, state, pubkey_hex, gate).await {
        warn!(member = %pubkey_hex, error = %e, "default-channel joins remain pending");
        metrics::counter!("buzz_auto_join_failures_total").increment(1);
    }
}

async fn finish_default_channel_joins(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    pubkey_hex: &str,
    gate: Option<&Arc<crate::nip_fi_gate::SessionAdmissionGate>>,
) -> anyhow::Result<()> {
    // A socket's AUTH retry runs on every admission, so it reads the replica
    // and keeps the writer pool free. A roster write (no gate) reads the
    // writer, where it has just committed the token.
    let pending = match gate {
        Some(_) => {
            state
                .db
                .pending_default_channel_join_routed(Scope::Home(tenant.community()), pubkey_hex)
                .await?
        }
        None => {
            state
                .db
                .pending_default_channel_join(Scope::Home(tenant.community()), pubkey_hex)
                .await?
        }
    };
    let Some(admission) = pending else {
        return Ok(());
    };
    let pubkey = hex::decode(pubkey_hex)?;
    // Use the persisted original actor even when a retry comes from the member.
    let actor = admission
        .added_by
        .as_deref()
        .filter(|actor| *actor != "invite")
        .map(hex::decode)
        .transpose()?;
    if let Some(actor) = actor.as_deref().filter(|actor| *actor != pubkey.as_slice()) {
        if let Some((policy, owner)) = state
            .db
            .get_agent_channel_policy(Scope::Home(tenant.community()), &pubkey)
            .await?
        {
            if let Err(denied) =
                channel_authz::decide_channel_add_policy(&policy, owner.as_deref(), actor)
            {
                info!(member = %pubkey_hex, error = %denied, "default-channel add refused by member policy");
                state
                    .db
                    .finish_default_channel_join(
                        Scope::Home(tenant.community()),
                        pubkey_hex,
                        admission.token,
                    )
                    .await?;
                return Ok(());
            }
        }
    }
    let channels = state
        .db
        .list_auto_join_channels(Scope::Home(tenant.community()))
        .await?;
    let mut failure = None;
    for channel in channels {
        #[cfg(test)]
        if gate.is_some() {
            crate::nip_fi_test_hooks::before_auto_join_channel(tenant.community()).await;
        }
        let _permit = match gate {
            Some(gate) => match gate.acquire_effect().await {
                Ok(permit) => Some(permit),
                Err(_) => return Ok(()), // Pending work belongs to the next admission.
            },
            None => None,
        };
        if let Err(error) =
            finish_default_channel_join(tenant, state, channel.id, &pubkey, &admission).await
        {
            warn!(channel = %channel.id, member = %pubkey_hex, error = %error,
                "default-channel join remains pending; continuing other channels");
            failure = Some(error);
        }
    }
    if let Some(error) = failure {
        return Err(error);
    }
    state
        .db
        .finish_default_channel_join(Scope::Home(tenant.community()), pubkey_hex, admission.token)
        .await?;
    Ok(())
}

async fn finish_default_channel_join(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    channel: Uuid,
    pubkey: &[u8],
    admission: &buzz_db::relay_members::PendingDefaultChannelJoin,
) -> anyhow::Result<()> {
    match state
        .db
        .put_pending_default_member(
            Scope::Channel(tenant.community(), channel),
            pubkey,
            admission.token,
        )
        .await
    {
        Ok(Some(_)) => {
            // Membership is durable now. Announcements keep their existing
            // failure handling; retries must not replay them for active members.
            if let Err(error) = announce_self_join(tenant, state, channel, pubkey, pubkey).await {
                warn!(channel = %channel, error = %error, "default-channel announcement failed");
                metrics::counter!("buzz_auto_join_failures_total").increment(1);
            }
            metrics::counter!("buzz_auto_join_channels_total").increment(1);
        }
        Ok(None) => {}
        Err(buzz_db::DbError::ChannelNotFound(_)) => {}
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

/// Join a person admitted to a community that keeps no membership roster
/// (`require_relay_membership = false`) to every effective `auto_join`
/// channel they have never been a member of, as kind:9021 self-joins.
///
/// Runs after every human WebSocket admission there, because such a
/// community has no roster insert to run [`auto_join_default_channels`] at.
/// "Never a member" is the channel's own membership history: a kind:9022
/// leave or a kind:9001 removal keeps a removed row, so the person is not
/// joined back, and a channel flagged later is joined on their next
/// admission.
///
/// Each channel's write and announcement hold an effect permit from the
/// admitting socket's `gate`, as every other session effect does, so nothing
/// is written once the session has expired or the socket is cancelled; the
/// task stops at the first refusal. A channel it stops before, or whose
/// membership write fails, has no row, so the next admission tries it again.
/// Failures are logged and counted (`buzz_auto_join_failures_total`).
pub(crate) async fn auto_join_never_joined_channels(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    pubkey: &[u8],
    gate: &Arc<crate::nip_fi_gate::SessionAdmissionGate>,
) {
    join_never_joined_channels(tenant, state, pubkey, gate).await;
    #[cfg(test)]
    crate::nip_fi_test_hooks::after_auto_join(tenant.community()).await;
}

async fn join_never_joined_channels(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    pubkey: &[u8],
    gate: &Arc<crate::nip_fi_gate::SessionAdmissionGate>,
) {
    let member = hex::encode(pubkey);
    let channels = match async {
        state
            .db
            .list_never_joined_auto_join_channels(crate::state::user_scope(
                tenant.community(),
                pubkey,
            )?)
            .await
    }
    .await
    {
        Ok(channels) => channels,
        Err(e) => {
            warn!(%member, error = %e, "auto-join skipped: listing default channels failed");
            metrics::counter!("buzz_auto_join_failures_total").increment(1);
            return;
        }
    };
    for channel_id in channels {
        #[cfg(test)]
        crate::nip_fi_test_hooks::before_auto_join_channel(tenant.community()).await;
        let Ok(_permit) = gate.acquire_effect().await else {
            info!(channel = %channel_id, %member, "auto-join stopped: the session ended");
            return;
        };
        let joined = match state
            .db
            .put_first_member(Scope::Channel(tenant.community(), channel_id), pubkey)
            .await
        {
            Ok(None) => continue,
            Ok(Some(_)) => announce_self_join(tenant, state, channel_id, pubkey, pubkey).await,
            Err(e) => Err(e.into()),
        };
        match joined {
            Ok(()) => {
                metrics::counter!("buzz_auto_join_channels_total").increment(1);
                info!(channel = %channel_id, %member, "auto-joined default channel on admission");
            }
            Err(e) => {
                metrics::counter!("buzz_auto_join_failures_total").increment(1);
                warn!(channel = %channel_id, %member, error = %e, "auto-join of default channel on admission failed");
            }
        }
    }
}

async fn handle_join_request(
    tenant: &TenantContext,
    event: &Event,
    state: &Arc<AppState>,
) -> anyhow::Result<()> {
    let channel_id =
        extract_h_tag_channel(event).ok_or_else(|| anyhow::anyhow!("missing h tag"))?;
    // A person's own agent joins, leaves or removes as its person (SPEC §3.3).
    let signer_bytes = event.pubkey.to_bytes().to_vec();
    let actor_bytes = standing_key_or_refuse(tenant, state, channel_id, &signer_bytes).await?;
    match join_channel_signed_by(tenant, state, channel_id, &actor_bytes, &signer_bytes).await? {
        SelfJoinOutcome::AlreadyMember => {
            info!(channel = %channel_id, "kind:9021 join — already a member, skipping");
        }
        SelfJoinOutcome::Joined => {
            info!(channel = %channel_id, "kind:9021 join processed");
        }
    }
    Ok(())
}

async fn handle_leave_request(
    tenant: &TenantContext,
    event: &Event,
    state: &Arc<AppState>,
) -> anyhow::Result<()> {
    // Kind 9022: functionally identical to self-remove via kind 9001
    let channel_id =
        extract_h_tag_channel(event).ok_or_else(|| anyhow::anyhow!("missing h tag"))?;
    // A person's own agent joins, leaves or removes as its person (SPEC §3.3).
    let actor_bytes =
        standing_key_or_refuse(tenant, state, channel_id, &event.pubkey.to_bytes()).await?;

    // A team's last owner may leave it; `remove_member` keeps the Company
    // team's last owner.
    state
        .db
        .remove_member(
            Scope::Channel(tenant.community(), channel_id),
            &actor_bytes,
            &actor_bytes,
        )
        .await?;
    state.invalidate_membership(tenant, channel_id, &actor_bytes);
    evict_live_channel_subscriptions(tenant, state, channel_id, &actor_bytes).await;
    disable_departed_member_workflows(tenant, state, channel_id, &actor_bytes).await;
    revoke_owned_agents_channel_access(tenant, state, channel_id, &actor_bytes).await;

    // Who acted is who signed; who left is the person (SPEC §3.3). A person
    // leaving themselves is named once, as before.
    let signer_bytes = event.pubkey.to_bytes().to_vec();
    let left = if signer_bytes == actor_bytes {
        serde_json::json!({ "type": "member_left", "actor": hex::encode(&actor_bytes) })
    } else {
        serde_json::json!({
            "type": "member_left",
            "actor": hex::encode(&signer_bytes),
            "target": hex::encode(&actor_bytes),
        })
    };
    let group = channel_is_group(tenant, state, channel_id).await?;
    emit_member_notice(tenant, state, channel_id, group, left, chrono::Utc::now()).await?;

    if let Err(e) = emit_group_discovery_events(tenant, state, channel_id).await {
        warn!(channel = %channel_id, error = %e, "NIP-29 group discovery emission failed");
    }

    if let Err(e) = emit_membership_notification(
        tenant,
        state,
        channel_id,
        &actor_bytes,
        &signer_bytes,
        KIND_MEMBER_REMOVED_NOTIFICATION,
    )
    .await
    {
        warn!(channel = %channel_id, error = %e, "membership notification emission failed");
    }

    Ok(())
}

// handle_reaction() removed — kind:7 reaction dedup and DB writes are now
// handled inline in ingest_event() before storage (see ingest.rs step 20a).

/// Whether the standard deletion handler will process a workflow coordinate.
pub(crate) fn is_workflow_deletion(event: &Event) -> bool {
    // Match authorization and dispatch: e-tags take precedence, otherwise only
    // the first a-tag is authorized and processed.
    event.kind == Kind::EventDeletion
        && !has_e_tag(event)
        && event
            .tags
            .iter()
            .find(|tag| tag.kind().to_string() == "a")
            .and_then(|tag| tag.content())
            .is_some_and(|value| {
                value
                    .split(':')
                    .next()
                    .and_then(|kind| kind.parse::<u32>().ok())
                    == Some(buzz_core::kind::KIND_WORKFLOW_DEF)
            })
}

/// Persist an already-authorized workflow deletion and its domain changes atomically.
pub(crate) async fn persist_workflow_deletion(
    tenant: &TenantContext,
    event: &Event,
    state: &Arc<AppState>,
) -> anyhow::Result<(buzz_core::StoredEvent, bool)> {
    let coordinate = event
        .tags
        .iter()
        .find(|tag| tag.kind().to_string() == "a")
        .and_then(|tag| tag.content())
        .ok_or_else(|| anyhow::anyhow!("missing workflow coordinate"))?;
    let mut parts = coordinate.splitn(3, ':');
    let _kind = parts.next();
    let owner = hex::decode(parts.next().unwrap_or_default())
        .map_err(|_| anyhow::anyhow!("invalid workflow coordinate"))?;
    let d_tag = parts
        .next()
        .ok_or_else(|| anyhow::anyhow!("invalid workflow coordinate"))?;
    let (stored, dispatch, channel_id) = state
        .db
        .insert_workflow_deletion(Scope::Community(tenant.community()), event, &owner, d_tag)
        .await
        .map_err(|e| {
            // The write carries the whole event: log only a fixed kind.
            anyhow::anyhow!("workflow deletion write failed: {}", e.kind())
        })?;
    if let Some(channel_id) = channel_id {
        state
            .workflow_engine
            .invalidate_channel_workflows(tenant.community(), channel_id);
    }
    Ok((stored, dispatch))
}

/// Handle NIP-09 deletion via `a` tag (addressable/parameterized-replaceable events).
/// Parses "kind:pubkey:d-tag" and deletes the corresponding DB record.
async fn handle_a_tag_deletion(
    tenant: &TenantContext,
    event: &Event,
    state: &Arc<AppState>,
) -> anyhow::Result<()> {
    let a_value = event
        .tags
        .iter()
        .find(|t| t.kind().to_string() == "a")
        .and_then(|t| t.content().map(|s| s.to_string()))
        .ok_or_else(|| anyhow::anyhow!("missing a tag for addressable deletion"))?;

    let parts: Vec<&str> = a_value.splitn(3, ':').collect();
    if parts.len() < 3 {
        return Err(anyhow::anyhow!("invalid a-tag format: {a_value}"));
    }
    let kind_num: u32 = parts[0]
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid kind in a-tag"))?;
    let pubkey_hex = parts[1];
    let d_tag = parts[2];

    match kind_num {
        // kind:30350 revocation is exclusively a higher-generation inactive replacement.
        super::push_lease::KIND_PUSH_LEASE => {
            tracing::debug!(d_tag, "NIP-09 deletion ignored for push lease");
        }
        // NIP-SL: kind:5 never deletes or modifies schedule instructions or statuses.
        buzz_core::kind::KIND_SCHEDULE_INSTRUCTION | buzz_core::kind::KIND_SCHEDULE_STATUS => {
            tracing::debug!(d_tag, kind = kind_num, "NIP-09 deletion ignored for NIP-SL");
        }
        buzz_core::kind::KIND_WORKFLOW_DEF => {
            // Workflow deletion belongs to the atomic persistence path in ingest.
            return Err(anyhow::anyhow!(
                "workflow deletion requires atomic persistence"
            ));
        }
        // Other NIP-33 events have no executable workflow projection.
        k if is_parameterized_replaceable(k) => {
            let pubkey_bytes = match hex::decode(pubkey_hex) {
                Ok(b) => b,
                Err(e) => {
                    return Err(anyhow::anyhow!(
                        "invalid pubkey hex in a-tag {pubkey_hex}: {e}"
                    ));
                }
            };
            // Safe cast: NIP-33 kinds are 30000–39999, well within i32.
            let kind_i32 = k as i32;
            // NIP-09 scopes an a-tag deletion to versions at or before the
            // deletion's own created_at, so a stale/replayed tombstone can never
            // erase a newer replacement head.
            let deleted = state
                .db
                .soft_delete_by_coordinate(
                    Scope::Community(tenant.community()),
                    kind_i32,
                    &pubkey_bytes,
                    d_tag,
                    event.created_at.as_secs() as i64,
                )
                .await
                .map_err(|e| {
                    anyhow::anyhow!(
                        "failed to soft-delete by coordinate {kind_i32}:{pubkey_hex}:{d_tag}: {e}"
                    )
                })?;
            if deleted {
                tracing::info!(
                    kind = k,
                    d_tag = d_tag,
                    "NIP-09 a-tag deletion: soft-deleted addressable event by coordinate"
                );
            } else {
                tracing::debug!(
                    kind = k,
                    d_tag = d_tag,
                    "NIP-09 a-tag deletion: no live row matched coordinate"
                );
            }
        }
        _ => {
            tracing::debug!(
                kind = kind_num,
                d_tag = d_tag,
                "NIP-09 a-tag deletion for non-NIP-33 kind — no side effect"
            );
        }
    }

    Ok(())
}

/// Kind 5 with no `e` tag: the NIP-09 `a`-coordinate path. A kind 5 that names
/// `e` targets is persisted atomically by [`persist_deletion`] instead.
async fn handle_standard_deletion_event(
    tenant: &TenantContext,
    event: &Event,
    state: &Arc<AppState>,
) -> anyhow::Result<()> {
    if has_e_tag(event) {
        // Keyed on the presence of *any* e tag (not just valid e-ids): a
        // malformed e + a must not route to the a path and silently
        // soft-delete the coordinate.
        anyhow::bail!("kind:5 with e tags requires persist_deletion");
    }
    handle_a_tag_deletion(tenant, event, state).await
}

/// A target a deletion soft-deletes inside its own insert transaction.
struct PlannedDeletionTarget {
    id: Vec<u8>,
    target: StoredEvent,
    parent_id: Option<Vec<u8>>,
    root_id: Option<Vec<u8>>,
}

impl PlannedDeletionTarget {
    async fn load(
        tenant: &TenantContext,
        state: &Arc<AppState>,
        id: Vec<u8>,
        target: StoredEvent,
    ) -> anyhow::Result<Self> {
        let meta = state
            .db
            .get_thread_metadata_by_event(
                Scope::channel_or_home(tenant.community(), target.channel_id),
                &id,
            )
            .await?;
        Ok(Self {
            parent_id: meta.as_ref().and_then(|m| m.parent_event_id.clone()),
            root_id: meta.and_then(|m| m.root_event_id),
            id,
            target,
        })
    }
}

/// Whether `event` is a deletion whose targets are soft-deleted in the same
/// transaction that stores it ([`persist_deletion`]): every kind 9005, and a
/// kind 5 that names `e` targets. A kind 5 naming only an `a` coordinate stays
/// a side effect.
pub(crate) fn is_atomic_deletion(kind: u32, event: &Event) -> bool {
    kind == 9005 || (kind == 5 && has_e_tag(event))
}

/// Store a kind 5 / 9005 deletion and soft-delete its targets in one commit.
///
/// A failure stores nothing, so the client is told and can resend. A resend of
/// a stored deletion soft-deletes any target still live and then reports
/// itself as inserted, like a workflow deletion that repairs its target. That
/// repair reaches only a deletion still inside the ingest timestamp window:
/// rows torn by the earlier, non-atomic write stay torn, and the bridge aux
/// closure's deletion-of-aux hop is what still cancels their targets.
///
/// Projections of a deleted target (live thread counts, the reaction table and
/// the 9005 system message) run after the commit and stay best-effort.
pub(crate) async fn persist_deletion(
    tenant: &TenantContext,
    event: &Event,
    state: &Arc<AppState>,
    channel_id: Option<Uuid>,
    thread_meta: Option<buzz_db::event::ThreadMetadataParams<'_>>,
) -> anyhow::Result<(StoredEvent, bool)> {
    let is_group_deletion = event_kind_u32(event) == 9005;
    let planned = if is_group_deletion {
        plan_group_deletion_target(tenant, event, state).await?
    } else {
        plan_standard_deletion_targets(tenant, event, state).await?
    };
    let targets: Vec<buzz_db::DeletionTarget<'_>> = planned
        .iter()
        .map(|p| {
            Ok(buzz_db::DeletionTarget {
                event_id: &p.id,
                created_at: chrono::DateTime::from_timestamp(
                    p.target.event.created_at.as_secs() as i64,
                    0,
                )
                .ok_or_else(|| anyhow::anyhow!("invalid deletion target timestamp"))?,
                parent_event_id: p.parent_id.as_deref(),
                root_event_id: p.root_id.as_deref(),
            })
        })
        .collect::<anyhow::Result<_>>()?;
    let (stored, inserted, deleted, pin_lists) = state
        .db
        .insert_deletion_event(
            Scope::channel_or_home(tenant.community(), channel_id),
            event,
            thread_meta,
            &targets,
            &state.relay_keypair,
        )
        .await?;
    for list in &pin_lists {
        super::pins::dispatch_list(tenant, state, list).await;
    }

    let mut repaired = false;
    for (planned, deleted) in planned.iter().zip(deleted) {
        if !deleted {
            continue;
        }
        repaired = true;
        // Thread counters were decremented in the same transaction — push a
        // fresh relay-signed 39005 so live badge counts also count *down*.
        if let (Some(root_id), Some(channel_id)) = (&planned.root_id, planned.target.channel_id) {
            emit_live_thread_summary(tenant, state, channel_id, root_id.clone());
        }
        if is_group_deletion {
            if let Err(e) = emit_group_deletion_tombstone(tenant, event, state, planned).await {
                error!(target_event = %hex::encode(&planned.id), "NIP-29 DELETE_EVENT tombstone failed: {e}");
            }
            info!(target_event = %hex::encode(&planned.id), "NIP-29 DELETE_EVENT processed");
        } else if u32::from(planned.target.event.kind.as_u16()) == KIND_REACTION {
            remove_deleted_reaction(tenant, state, &planned.id, &planned.target).await;
        } else if planned.target.event.kind == nostr::Kind::Metadata {
            // Whatever profile is still stored answers whose agent this is now (SPEC
            // §6.5). A failure is retried by the relay's periodic pass.
            let agent = planned.target.event.pubkey;
            if let Err(e) = sync_profile_owner(tenant, state, &agent).await {
                warn!(agent = %agent, error = %e, "agent's owner not re-read after its profile was deleted; retried by the periodic pass");
            }
        }
    }
    Ok((stored, inserted || repaired))
}

/// The kind 5 `e` targets that exist. Ingest has already checked authority over
/// every one of them.
async fn plan_standard_deletion_targets(
    tenant: &TenantContext,
    event: &Event,
    state: &Arc<AppState>,
) -> anyhow::Result<Vec<PlannedDeletionTarget>> {
    let mut planned = Vec::new();
    for target_id in extract_target_event_ids(event) {
        let Some(target) = state
            .db
            .get_event_by_id_including_deleted_for_event_write(
                Scope::Community(tenant.community()),
                &target_id,
            )
            .await?
        else {
            continue;
        };
        let target_kind = u32::from(target.event.kind.as_u16());
        if target_kind == super::push_lease::KIND_PUSH_LEASE || undeletable_by_request(target_kind)
        {
            tracing::debug!(
                target_id = %hex::encode(&target_id),
                kind = target_kind,
                "NIP-09 deletion ignored for protected kind"
            );
            continue;
        }
        planned.push(PlannedDeletionTarget::load(tenant, state, target_id, target).await?);
    }
    Ok(planned)
}

/// The scope of a reaction row: the event's channel, or the home when it has none.
fn reaction_scope(tenant: &TenantContext, channel_id: Option<Uuid>) -> buzz_db::Scope {
    channel_id.map_or_else(
        || buzz_db::Scope::Home(tenant.community()),
        |channel| buzz_db::Scope::Channel(tenant.community(), channel),
    )
}

/// Drop a deleted reaction from the reaction table.
async fn remove_deleted_reaction(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    target_id: &[u8],
    target_event: &StoredEvent,
) {
    // Try by reaction_event_id first; fall back to tuple-based removal
    // if the backfill was missed (set_reaction_event_id is best-effort).
    let removed = state
        .db
        .remove_reaction_by_source_event_id(
            reaction_scope(tenant, target_event.channel_id),
            target_id,
        )
        .await
        .unwrap_or(false);
    if removed {
        return;
    }
    // Derive (target, actor, emoji) from the reaction event itself.
    // Use effective_message_author to handle legacy relay-signed
    // reactions where event.pubkey is the relay key, not the user.
    let actor = super::ingest::effective_message_author(
        &target_event.event,
        &state.relay_keypair.public_key(),
    );
    let emoji = if target_event.event.content.is_empty() {
        "+"
    } else {
        &target_event.event.content
    };
    let Some(react_target_hex) = target_event.event.tags.iter().rev().find_map(|t| {
        if t.kind().to_string() == "e" {
            t.content().and_then(|v| {
                if v.len() == 64 && v.chars().all(|c| c.is_ascii_hexdigit()) {
                    Some(v.to_string())
                } else {
                    None
                }
            })
        } else {
            None
        }
    }) else {
        return;
    };
    let Ok(react_target_id) = hex::decode(&react_target_hex) else {
        return;
    };
    if let Ok(Some(react_target_event)) = state
        .db
        .get_event_by_id_for_event_write(Scope::Community(tenant.community()), &react_target_id)
        .await
    {
        let react_target_ts = chrono::DateTime::from_timestamp(
            react_target_event.event.created_at.as_secs() as i64,
            0,
        )
        .unwrap_or_else(chrono::Utc::now);
        if let Err(e) = state
            .db
            .remove_reaction(
                reaction_scope(tenant, react_target_event.channel_id),
                &react_target_id,
                react_target_ts,
                &actor,
                emoji,
            )
            .await
        {
            tracing::warn!(
                error = %e,
                "failed to remove reaction from DB during NIP-09 deletion"
            );
        }
    }
}

/// Most members a kind:9007 may add besides its creator.
pub(crate) const MAX_INITIAL_MEMBERS: usize = 32;

/// The members a kind:9007 adds besides its creator: its `p` tags, deduplicated.
/// They need the client-chosen channel UUID (`h`), so a retry of the same
/// create names the same channel.
pub(crate) fn initial_members(event: &Event) -> anyhow::Result<Vec<Vec<u8>>> {
    let creator = event.pubkey.to_bytes();
    let mut members: Vec<Vec<u8>> = Vec::new();
    for tag in event
        .tags
        .iter()
        .filter(|tag| tag.kind().to_string() == "p")
    {
        let member = tag
            .content()
            .and_then(|value| hex::decode(value).ok())
            .filter(|bytes| bytes.len() == 32)
            .ok_or_else(|| anyhow::anyhow!("p tag must be a 32-byte hex pubkey"))?;
        if member != creator && !members.contains(&member) {
            members.push(member);
        }
    }
    if members.len() > MAX_INITIAL_MEMBERS {
        anyhow::bail!("a channel may start with at most {MAX_INITIAL_MEMBERS} members");
    }
    if !members.is_empty() && extract_h_tag_channel(event).is_none() {
        anyhow::bail!("initial members need an h tag");
    }
    Ok(members)
}

/// Extract channel UUID from `h` tag (NIP-29 group ID).
fn extract_h_tag_channel(event: &Event) -> Option<Uuid> {
    for tag in event.tags.iter() {
        if tag.kind().to_string() == "h" {
            if let Some(val) = tag.content() {
                if let Ok(id) = val.parse::<Uuid>() {
                    return Some(id);
                }
            }
        }
    }
    None
}

/// Extract target pubkey from first `p` tag.
/// A member leaving a channel by themselves: kind:9022, or kind:9001 naming
/// its own author. An archived channel still allows this, so nobody is held
/// in a channel they cannot write in. The last-owner rule still applies.
pub(crate) fn is_self_departure(event: &Event) -> bool {
    match event.kind.as_u16() {
        9022 => true,
        9001 => extract_p_tag(event).is_some_and(|p| p == event.pubkey.to_bytes()),
        _ => false,
    }
}

fn extract_p_tag(event: &Event) -> Option<Vec<u8>> {
    for tag in event.tags.iter() {
        if tag.kind().to_string() == "p" {
            if let Some(val) = tag.content() {
                if let Ok(bytes) = hex::decode(val) {
                    if bytes.len() == 32 {
                        return Some(bytes);
                    }
                }
            }
        }
    }
    None
}

/// Extract the effective message author from a stored event.
///
/// REST-created messages are signed by the relay keypair and attribute the real
/// sender via a `p` tag. For user-signed events (WebSocket), `event.pubkey` is
/// the author. Returns the correct author bytes in both cases.
fn effective_message_author(event: &Event, relay_pubkey: &nostr::PublicKey) -> Vec<u8> {
    if event.pubkey == *relay_pubkey {
        if let Some(actor_hex) = extract_tag_value(event, "actor") {
            if let Ok(bytes) = hex::decode(actor_hex) {
                if bytes.len() == 32 {
                    return bytes;
                }
            }
        }
        for tag in event.tags.iter() {
            if tag.kind().to_string() == "p" {
                if let Some(hex) = tag.content() {
                    if let Ok(bytes) = hex::decode(hex) {
                        if bytes.len() == 32 {
                            return bytes;
                        }
                    }
                }
            }
        }
    }
    event.pubkey.to_bytes().to_vec()
}

/// True if the event carries any `e` tag at all, regardless of whether its
/// value decodes to a valid 32-byte id. NIP-09 treats `e`/`a` as target
/// classes: a malformed `e` makes the deletion ambiguous, not addressable-only.
/// Routing keys on this rather than on decoded-target count so a malformed `e`
/// alongside an `a` never silently soft-deletes a coordinate.
fn has_e_tag(event: &Event) -> bool {
    event.tags.iter().any(|t| t.kind().to_string() == "e")
}

pub(crate) fn extract_target_event_ids(event: &Event) -> Vec<Vec<u8>> {
    event
        .tags
        .iter()
        .filter_map(|tag| {
            if tag.kind().to_string() != "e" {
                return None;
            }

            tag.content().and_then(|value| {
                if value.len() == 64 && value.chars().all(|c| c.is_ascii_hexdigit()) {
                    hex::decode(value).ok().filter(|bytes| bytes.len() == 32)
                } else {
                    None
                }
            })
        })
        .collect()
}

/// Extract value of a named tag.
fn extract_tag_value(event: &Event, tag_name: &str) -> Option<String> {
    for tag in event.tags.iter() {
        if tag.kind().to_string() == tag_name {
            return tag.content().map(|s| s.to_string());
        }
    }
    None
}

fn copy_optional_string_field(event: &Event, object: &mut serde_json::Value, tag_name: &str) {
    let Some(value) = extract_tag_value(event, tag_name) else {
        return;
    };
    copy_optional_string_value(object, tag_name, value);
}

fn copy_optional_string_value(object: &mut serde_json::Value, field_name: &str, value: String) {
    if let Some(map) = object.as_object_mut() {
        map.insert(field_name.to_string(), serde_json::Value::String(value));
    }
}

fn has_moderation_delete_metadata(event: &Event) -> bool {
    ["action_id", "reason_code", "public_reason"]
        .iter()
        .any(|tag_name| extract_tag_value(event, tag_name).is_some())
}

fn author_delete_can_use_self_delete_path(author: &[u8], actor: &[u8], event: &Event) -> bool {
    author == actor && !has_moderation_delete_metadata(event)
}

/// Refusal for a kind 9005 on an artifact save by anyone but an admin.
pub(crate) const ARTIFACT_REDACTION_ADMIN_ONLY: &str =
    "only an admin removes a file's save for good; to hide the file, save it as deleted";

/// Why removing the event `target_id` is refused whoever asks (SPEC §9.2 R6,
/// §6.5): it is a file's first record, or the current change of one of its
/// fields, and its type is kept in order on its team. Every way a removal is
/// applied asks this: a `kind:9005`, a report's resolution, an operator's
/// action. `None` for anything else, a message and a replaced change included.
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/every-file-type-is-kept-in-order-and-a-delete-only-marks-the-file.md
pub(crate) async fn file_removal_refusal(
    state: &AppState,
    community: buzz_core::CommunityId,
    target_id: &[u8],
) -> anyhow::Result<Option<String>> {
    let named = state
        .db
        .file_a_removal_names(community, target_id)
        .await
        .map_err(|e| anyhow::anyhow!("db error looking up the removal's file: {e}"))?;
    Ok(named
        .filter(|(kind, _, _)| buzz_core::fields::keeps_in_order(*kind))
        .map(|(kind, _, first_record)| {
            let noun = buzz_core::fields::file_noun(kind);
            if first_record {
                format!(
                    "invalid: {noun} is never removed for good; \
                     delete it instead, so it can be restored"
                )
            } else {
                format!(
                    "invalid: the current value of {noun}'s field is never removed; \
                     change the field again first"
                )
            }
        }))
}

/// Why a kind 9005 may not remove an event of `target_kind`, if it may not:
/// an artifact removal marker never, and an artifact save only by the home's
/// owner or admin or a community steward (`actor_is_admin`). Upstream lets the
/// save's author redact it too, and redacting the current save retires the
/// file: nobody could restore it and a Folder delete would stop counting it.
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/every-file-is-an-artifact-the-relay-keeps-in-order.md
fn artifact_redaction_refusal(target_kind: u16, actor_is_admin: bool) -> Option<&'static str> {
    match target_kind {
        45011 => Some("artifact removal markers cannot be deleted"),
        45010 if !actor_is_admin => Some(ARTIFACT_REDACTION_ADMIN_ONLY),
        _ => None,
    }
}

fn actor_is_channel_owner_or_admin(members: &[MemberRecord], actor: &[u8]) -> bool {
    members
        .iter()
        .any(|m| m.pubkey == actor && (m.role == "owner" || m.role == "admin"))
}

#[cfg(test)]
fn delete_tombstone_content(
    actor_hex: String,
    target_event_id: String,
    action_id: Option<String>,
    reason_code: Option<String>,
    public_reason: Option<String>,
) -> serde_json::Value {
    let mut tombstone = serde_json::json!({
        "type": "message_deleted",
        "actor": actor_hex,
        "target_event_id": target_event_id,
    });
    if let Some(action_id) = action_id {
        copy_optional_string_value(&mut tombstone, "action_id", action_id);
    }
    if let Some(reason_code) = reason_code {
        copy_optional_string_value(&mut tombstone, "reason_code", reason_code);
    }
    if let Some(public_reason) = public_reason {
        copy_optional_string_value(&mut tombstone, "public_reason", public_reason);
    }
    tombstone
}

/// Validate a git repo identifier (d-tag value from kind:30617).
///
/// Rules: `[a-zA-Z0-9._-]{1,64}`, no leading dots, no `..`, no `.git` suffix:
/// the Git routes strip one `.git`, so a name ending in it could never be
/// reached as itself.
pub(super) fn validate_repo_id(repo_id: &str) -> bool {
    !repo_id.is_empty()
        && repo_id.len() <= 64
        && !repo_id.starts_with('.')
        && !repo_id.contains("..")
        && !repo_id.ends_with(".git")
        && repo_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
}

#[derive(Default)]
pub(crate) struct GitRepoAnnouncementHooks {
    #[cfg(test)]
    pub(crate) post_lease_gate: Option<Arc<GitRepoAnnouncementGate>>,
}

#[cfg(test)]
#[derive(Default)]
pub(crate) struct GitRepoAnnouncementGate {
    pub(crate) reached: tokio::sync::Notify,
    pub(crate) resume: tokio::sync::Notify,
}

/// What a committed kind:30617 reserved: whether it took the name, and the
/// empty kind:30618 that committed with the reservation.
pub struct RepoReservation {
    reserved: bool,
    ref_state: Option<buzz_core::StoredEvent>,
}

impl From<&buzz_db::git_repo::Announced> for RepoReservation {
    fn from(announced: &buzz_db::git_repo::Announced) -> Self {
        Self {
            reserved: announced.reserved,
            ref_state: announced.ref_state.clone(),
        }
    }
}

/// The kind:30618 a reservation of `repo_id` commits: the empty ref state,
/// relay-signed, crediting the announcer, at the `created_at` it is given.
pub(crate) fn initial_ref_state<'a>(
    state: &'a AppState,
    tenant: &'a TenantContext,
    owner: &'a nostr::PublicKey,
    repo_id: &'a str,
) -> impl Fn(u64) -> Result<Event, String> + 'a {
    move |at| {
        use crate::api::git::manifest_event::{build_ref_state_event, RefStateInputs};
        #[cfg(not(test))]
        let _ = tenant;
        #[cfg(test)]
        if crate::api::git::manifest_event::notice_hooks::failing(tenant.community()) {
            return Err("injected kind:30618 insert failure".into());
        }
        build_ref_state_event(
            &RefStateInputs {
                repo_id,
                head: DEFAULT_HEAD,
                refs: &Default::default(),
                actor_pubkey_hex: &owner.to_hex(),
                published_at: Some(at),
            },
            &state.relay_keypair,
        )
        .map_err(|e| format!("build kind:30618: {e}"))
    }
}

pub(crate) async fn seed_repo_announcement(
    tenant: &TenantContext,
    event: &Event,
    state: &Arc<AppState>,
    reservation: RepoReservation,
    hooks: &GitRepoAnnouncementHooks,
) -> anyhow::Result<()> {
    let reserved_by_this_attempt = reservation.reserved;
    #[cfg(not(test))]
    let _ = hooks;
    let repo_id = buzz_db::event::extract_d_tag(event).unwrap_or_default();
    let owner_hex = hex::encode(event.pubkey.to_bytes());
    let community = tenant.community();

    // The event row and name registry are ordinary database state: if deletion
    // quiescing wins before they commit, the DB write fence rejects them; if
    // they committed first, the destructive DB stage purges them. The manifest
    // and pointer below are external S3 effects, so acquire the durable
    // serving-write lease immediately before that sequence. Once acquired,
    // deletion must drain this lease before it can freeze the final object list.
    let serving_write = buzz_deletion::acquire_serving_write(
        &state.db,
        tenant.community(),
        "git_repo_announcement",
    )
    .await
    .map_err(|e| anyhow::anyhow!("repo announcement rejected by community deletion fence: {e}"))?;

    #[cfg(test)]
    if let Some(gate) = &hooks.post_lease_gate {
        gate.reached.notify_one();
        gate.resume.notified().await;
    }

    if let Err(error) = serving_write.verify().await {
        return Err(anyhow::anyhow!(
            "repo announcement lost community serving lease: {error}"
        ));
    }

    // Establish/confirm the manifest pointer, keeping the invariant
    // "repo announced ⟺ pointer exists" so the read path can rely on
    // pointer-absent meaning never-announced (keeping `info_refs`'s fail-closed
    // `Ok(None) → 404` unambiguous). Two distinct cases:
    //
    // - Fresh `Reserved` claim → `seed_manifest_pointer` (strict). This creates
    //   the empty pointer, and correctly *fails* if a non-empty pointer already
    //   exists for a name we just reserved — that would be a suspicious stale
    //   pointer from a prior repo lifecycle, not a legitimate re-announce.
    // - Same-owner `AlreadyOwned` (re-announce) → `ensure_manifest_pointer`
    //   (tolerant). A non-empty pointer is the *normal* post-push state, so
    //   re-announce must accept it untouched; only an absent pointer is
    //   repaired by seeding. Using the strict seed here would wrongly reject
    //   every re-announce after the first push.
    let pointer_operation = async {
        if reserved_by_this_attempt {
            seed_manifest_pointer(state, tenant, &owner_hex, &repo_id).await
        } else {
            ensure_manifest_pointer(state, tenant, &owner_hex, &repo_id).await
        }
    };
    let pointer_result = match serving_write.protect(pointer_operation).await {
        Ok(result) => result,
        Err(error) => Err(error),
    };
    if let Err(pointer_err) = pointer_result {
        // A reserved name without a clone-able pointer is exactly the broken
        // state this step exists to prevent — but ONLY roll back the
        // reservation if this attempt is the one that freshly created it. A
        // genuine failure from a fresh `Reserved` attempt means the pointer
        // truly could not be established, so releasing our own just-inserted
        // row is safe and correct (all-or-nothing). For an `AlreadyOwned`
        // attempt we release nothing: the row belongs to another attempt that
        // may have seeded (or pushed) successfully.
        if reserved_by_this_attempt {
            if let Err(release_err) = state
                .db
                .release_repo_name(Scope::Home(community), &repo_id, &owner_hex)
                .await
            {
                warn!(
                    repo_id = %repo_id,
                    error = %release_err,
                    "failed to release repo name reservation after seed failure"
                );
            }
        }
        return Err(anyhow::anyhow!(
            "failed to ensure manifest pointer: {pointer_err}"
        ));
    }

    info!(
        repo_id = %repo_id,
        owner = %owner_hex,
        reserved = reserved_by_this_attempt,
        "kind:30617 repo announced (name reserved, manifest pointer ensured)"
    );

    // The reservation committed the empty kind:30618 with the name, so a
    // first push that lands before this point always sorts after it. Announce
    // it live once the pointer exists to clone.
    #[cfg(test)]
    crate::api::git::manifest_event::notice_hooks::after_seed(community).await;
    if let Some(ref_state) = &reservation.ref_state {
        crate::handlers::event::deliver_relay_event(state, tenant, ref_state).await;
    }

    serving_write.finish().await.map_err(|e| {
        anyhow::anyhow!("repo announcement lost community serving lease on release: {e}")
    })?;
    Ok(())
}

/// Default symbolic HEAD for a freshly-announced (empty) repo. Matches
/// `init.defaultBranch=main` (git ≥ 2.28) and the seed used by
/// `live_hydrate_empty_repo`. Pinned in one place so the seeded manifest
/// and the initial kind:30618 emission can't drift.
///
/// The first push's `cas_publish` overwrites this with the real symbolic
/// HEAD observed in the receive-pack workspace via standard CAS, so the
/// default is a stand-in, not a permanent commitment.
const DEFAULT_HEAD: &str = crate::api::git::manifest::SEED_HEAD;

/// Seed the manifest-pointer for a newly-announced repo with an empty manifest.
///
/// Idempotent: a `CasOutcome::LostRace` is treated as success **only if** the
/// existing pointer names the same empty manifest digest. Any other pre-existing
/// pointer body (e.g. a non-empty manifest from a previous announce/push pair
/// for the same `(owner, repo)`) surfaces as an error rather than silently
/// succeeding — that would mask a real misconfiguration.
async fn seed_manifest_pointer(
    state: &Arc<AppState>,
    tenant: &TenantContext,
    owner_hex: &str,
    repo_id: &str,
) -> anyhow::Result<()> {
    use crate::api::git::manifest::{pointer_key, Manifest};
    use crate::api::git::store::{CasOutcome, Precond};

    // The empty manifest. All empty manifests across all repos share canonical
    // bytes — by design — so `put_manifest` is idempotent at the store level
    // too.
    let empty = Manifest::seed();
    empty
        .validate()
        .map_err(|e| anyhow::anyhow!("empty manifest failed validation: {e}"))?;
    let bytes = empty
        .canonical_bytes()
        .map_err(|e| anyhow::anyhow!("empty manifest serialize: {e}"))?;
    let manifest_key = state
        .git_store
        .put_manifest(&bytes)
        .await
        .map_err(|e| anyhow::anyhow!("put_manifest: {e}"))?;
    let digest = manifest_key
        .strip_prefix("manifests/")
        .ok_or_else(|| anyhow::anyhow!("put_manifest returned non-standard key: {manifest_key}"))?;

    let pkey = pointer_key(tenant.community(), owner_hex, repo_id);
    let outcome = state
        .git_store
        .put_pointer(&pkey, digest.as_bytes(), Precond::IfNoneMatchStar)
        .await
        .map_err(|e| anyhow::anyhow!("put_pointer: {e}"))?;
    match outcome {
        CasOutcome::Won(_) => Ok(()),
        CasOutcome::LostRace => {
            // Pointer already exists. Idempotency check: only treat as success
            // if it names the same empty manifest digest. Any other value is
            // either a stale pointer from a prior repo lifecycle for the same
            // (owner, repo) or a real misconfiguration — surface, don't swallow.
            let (_etag, body) = state
                .git_store
                .get_pointer(&pkey)
                .await
                .map_err(|e| anyhow::anyhow!("re-read pointer after LostRace: {e}"))?
                .ok_or_else(|| anyhow::anyhow!("pointer vanished after LostRace race"))?;
            let existing = std::str::from_utf8(&body)
                .map_err(|e| anyhow::anyhow!("pointer body not utf-8: {e}"))?
                .trim();
            if existing != digest {
                return Err(anyhow::anyhow!(
                    "repo '{repo_id}' for owner {owner_hex} already has a non-empty pointer \
                     ({existing}); refusing to overwrite via announce"
                ));
            }
            Ok(())
        }
    }
}

/// Ensure a manifest pointer exists for an already-owned repo (same-owner
/// re-announce path). Unlike [`seed_manifest_pointer`], which is strict for
/// *creation* (it refuses when a non-empty pointer already exists, since a
/// freshly-reserved name with a populated pointer is suspicious), this is the
/// tolerant *idempotent* path for a name this owner already holds:
///
/// - **pointer present** (empty *or* non-empty) → success, left untouched. A
///   non-empty pointer is the normal state after the owner has pushed; a
///   re-announce must not fail just because the repo has commits, and must
///   never overwrite real ref state.
/// - **pointer absent** → seed the empty pointer (repair the "row exists but
///   pointer missing" window, e.g. a prior announce whose seed failed after
///   the row was inserted by a sibling attempt). This restores the
///   "announced ⟺ pointer exists" invariant.
///
/// The read-then-conditional-seed is race-safe: the repair uses
/// `seed_manifest_pointer`'s create-only `put_pointer(IfNoneMatchStar)`, so a
/// concurrent seeder that wins is resolved by that function's `LostRace`
/// handling (same empty digest → Ok), and a concurrent *pusher* that populates
/// the pointer between our read and our seed loses the create race and is
/// likewise treated as an already-present pointer, not an overwrite.
async fn ensure_manifest_pointer(
    state: &Arc<AppState>,
    tenant: &TenantContext,
    owner_hex: &str,
    repo_id: &str,
) -> anyhow::Result<()> {
    use crate::api::git::manifest::pointer_key;

    let pkey = pointer_key(tenant.community(), owner_hex, repo_id);
    let existing = state
        .git_store
        .get_pointer(&pkey)
        .await
        .map_err(|e| anyhow::anyhow!("get_pointer: {e}"))?;
    match existing {
        // Any existing pointer (empty or non-empty) is valid for a same-owner
        // re-announce — leave it exactly as-is.
        Some(_) => Ok(()),
        // No pointer yet: repair by seeding the empty pointer. `LostRace` to a
        // concurrent seeder/pusher is handled by `seed_manifest_pointer`.
        None => seed_manifest_pointer(state, tenant, owner_hex, repo_id).await,
    }
}

/// Per-item counts from one snapshot reconciliation sweep.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ReconcileSummary {
    /// Snapshots rebuilt and republished.
    pub repaired: usize,
    /// Items whose reconciliation failed; each was logged and counted.
    pub failed: usize,
}

/// Fan a committed NIP-43 membership list (kind:13534) out to live subscribers.
///
/// Membership mutations write the list in their own transaction (see
/// `buzz_db::relay_members::MembershipWrite`), so this only delivers it; a
/// missed delivery delays live updates and the next fetch is still correct.
pub async fn fan_out_nip43_membership_list(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    snapshot: Option<buzz_core::StoredEvent>,
    company: Vec<buzz_core::StoredEvent>,
) {
    fan_out_company_roster(tenant, state, company).await;
    let Some(stored) = snapshot else {
        return;
    };
    let relay_pubkey_hex = state.relay_keypair.public_key().to_hex();
    dispatch_persistent_event(
        tenant,
        state,
        &stored,
        KIND_NIP43_MEMBERSHIP_LIST,
        &relay_pubkey_hex,
        None,
    )
    .await;
}

/// Deliver the relay's own commits to the Company team's roster (SPEC §3.4):
/// each stored `kind:9000` / `kind:9001` goes to live subscribers, the cached
/// membership of each person it names is dropped, and the team's `kind:39002`
/// is republished once. A failed republish is logged; the next roster change
/// or the startup reconcile republishes it.
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/everyone-in-the-company-is-on-the-company-teams-list-and-the-relay-keeps-it.md
pub async fn fan_out_company_roster(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    company: Vec<buzz_core::StoredEvent>,
) {
    let mut channel = None;
    let relay_pubkey_hex = state.relay_keypair.public_key().to_hex();
    for stored in &company {
        let Some(team) = stored.channel_id else {
            continue;
        };
        channel = Some(team);
        for tag in stored.event.tags.iter() {
            let parts = tag.as_slice();
            if parts.first().map(String::as_str) == Some("p") {
                if let Some(Ok(pubkey)) = parts.get(1).map(hex::decode) {
                    state.invalidate_membership(tenant, team, &pubkey);
                }
            }
        }
        dispatch_persistent_event(
            tenant,
            state,
            stored,
            stored.event.kind.as_u16() as u32,
            &relay_pubkey_hex,
            None,
        )
        .await;
    }
    if let Some(team) = channel {
        if let Err(error) = emit_group_discovery_events(tenant, state, team).await {
            tracing::warn!(channel = %team, %error, "company folder roster republish failed");
        }
    }
}

/// Shared helper: publish a NIP-43 membership delta event (kind 8000 or 8001).
///
/// Signs a relay event with `["-"]` (NIP-70) + `["p", target]` tags, stores it
/// globally, and fans out to matching subscribers.
async fn publish_nip43_delta(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    kind: u16,
    target_pubkey_hex: &str,
    label: &str,
) -> anyhow::Result<()> {
    let relay_pubkey_hex = state.relay_keypair.public_key().to_hex();

    let tags = vec![
        Tag::parse(["-"]).map_err(|e| anyhow::anyhow!("failed to build '-' tag: {e}"))?,
        Tag::parse(["p", target_pubkey_hex])
            .map_err(|e| anyhow::anyhow!("failed to build p tag: {e}"))?,
    ];

    let event = EventBuilder::new(Kind::Custom(kind), "")
        .tags(tags)
        .sign_with_keys(&state.relay_keypair)
        .map_err(|e| anyhow::anyhow!("failed to sign kind:{kind}: {e}"))?;

    let (stored, was_inserted) = state
        .db
        .insert_event(Scope::Home(tenant.community()), &event)
        .await?;
    if !was_inserted {
        return Ok(());
    }

    // Routed through the guarded send path for uniformity; the access gate
    // no-ops for this globally-scoped (channel_id = None) NIP-43 event.
    crate::handlers::event::fan_out_event_to_local_subscribers(state, tenant.community(), &stored)
        .await;

    info!(
        target_pubkey = %target_pubkey_hex,
        relay = %relay_pubkey_hex,
        "NIP-43 {label} event published"
    );
    Ok(())
}

/// Publish a kind:8000 relay member-added announcement event (NIP-43).
pub async fn publish_nip43_member_added(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    target_pubkey_hex: &str,
) -> anyhow::Result<()> {
    publish_nip43_delta(tenant, state, 8000, target_pubkey_hex, "member-added").await
}

/// Publish a kind:8001 relay member-removed announcement event (NIP-43).
pub async fn publish_nip43_member_removed(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    target_pubkey_hex: &str,
) -> anyhow::Result<()> {
    publish_nip43_delta(tenant, state, 8001, target_pubkey_hex, "member-removed").await
}

/// Repair legacy kind:39002 snapshots truncated by the former 1,000-member
/// database cap.
///
/// The scan is deliberately limited to canonical rosters above that boundary,
/// so normal-sized channels and already-correct large snapshots incur no
/// rewrites. Community identity travels with every candidate; a shared relay
/// never resolves a channel against a neighboring tenant.
pub async fn reconcile_large_channel_member_snapshots(
    state: &Arc<AppState>,
) -> anyhow::Result<ReconcileSummary> {
    const LEGACY_ROSTER_LIMIT: i64 = 1_000;

    let relay_pubkey = state.relay_keypair.public_key();
    let candidates = state
        .db
        .list_large_channel_rosters_needing_reconciliation(
            Scope::Fleet,
            LEGACY_ROSTER_LIMIT,
            &relay_pubkey.to_bytes(),
        )
        .await?;
    let relay_pubkey_hex = relay_pubkey.to_hex();
    let mut reconciled = 0usize;
    let mut failed = 0usize;

    for candidate in candidates {
        let result = async {
            let channel_id = candidate.channel_id;
            // A private team's roster is stored where the whole company reads it.
            let global = state
                .db
                .get_channel_for_event_write(Scope::Channel(candidate.community_id, channel_id))
                .await?
                .front
                .is_some();
            // Hold the membership-writer lock from roster capture through
            // replacement. Otherwise a rolling deployment can publish stale
            // roster A after another relay commits and publishes roster B.
            let mut member_snapshot = state
                .db
                .lock_member_snapshot(
                    Scope::Channel(candidate.community_id, channel_id),
                    &relay_pubkey.to_bytes(),
                )
                .await?;
            let tenant = TenantContext::resolved(candidate.community_id, candidate.host.clone());
            let stored_members =
                store_group_members_event(state, &mut member_snapshot, global).await?;
            member_snapshot.release().await?;
            dispatch_group_members_event(&tenant, state, stored_members, &relay_pubkey_hex).await;
            Ok::<bool, anyhow::Error>(true)
        }
        .await;

        match result {
            Ok(true) => reconciled += 1,
            Ok(false) => {}
            Err(error) => {
                failed += 1;
                metrics::counter!("buzz_channel_roster_reconciliation_failures_total").increment(1);
                warn!(
                    community_id = %candidate.community_id,
                    host = %candidate.host,
                    channel_id = %candidate.channel_id,
                    %error,
                    "large channel roster reconciliation failed"
                );
            }
        }
    }

    metrics::counter!("buzz_channel_roster_reconciliations_total").increment(reconciled as u64);
    Ok(ReconcileSummary {
        repaired: reconciled,
        failed,
    })
}

/// Reconcile channels that exist in the DB but lack any of their
/// relay-signed discovery events (kinds 39000, 39001 and 39002).
///
/// This handles the case where channels were created via direct SQL inserts
/// (e.g. test seed scripts) rather than through the Nostr event pipeline.
/// Production relays repair recent channels with
/// [`super::discovery_repair::reconcile_missing_channel_discovery`] instead.
///
/// Idempotent: checks for the live discovery events before emitting.
pub async fn reconcile_channel_events(
    tenant: &TenantContext,
    state: &Arc<AppState>,
) -> anyhow::Result<()> {
    let channels = state
        .db
        .list_channels_for_bootstrap(Scope::Home(tenant.community()), None)
        .await?;
    if channels.is_empty() {
        return Ok(());
    }

    let mut reconciled = 0u32;
    for channel in &channels {
        match super::discovery_repair::republish_missing_discovery(
            tenant,
            state,
            channel.id,
            "bootstrap",
        )
        .await
        {
            Ok(true) => reconciled += 1,
            Ok(false) => {}
            Err(e) => {
                tracing::warn!(
                    channel_id = %channel.id,
                    error = %e,
                    "reconcile: failed to repair discovery events"
                );
            }
        }
    }

    if reconciled > 0 {
        tracing::info!(count = reconciled, "reconciled channel discovery events");
    }
    Ok(())
}

/// Test-only barrier hooks for [`publish_nipia_archival_list`]. Lets a test
/// hold one publisher after it has read canonical archive state and before it
/// replaces the head, making the stale-read/late-write race deterministic.
/// Compiled only under `cfg(test)`; the production call site is `#[cfg(test)]`.
///
/// The gate is scoped to a `CommunityId`: only a publisher whose tenant matches
/// the armed community is held. Publishers from other tenants — the rapid
/// archive/unarchive or owner-archive regressions running in parallel under the
/// Rust test runner — pass straight through and never consume the gate armed
/// for the concurrent-publisher test's unique tenant.
#[cfg(test)]
pub(crate) mod publish_test_hooks {
    use buzz_core::tenant::CommunityId;
    use std::sync::{Arc, Mutex};
    use tokio::sync::{oneshot, Notify};

    struct Gate {
        community: CommunityId,
        arrived: oneshot::Sender<()>,
        release: Arc<Notify>,
    }

    /// One armed gate per community, so tests running in parallel never
    /// replace each other's gate.
    static GATES: Mutex<Vec<Gate>> = Mutex::new(Vec::new());

    /// Arm a one-shot barrier for `community`. Await the returned receiver to
    /// learn when the held publisher has reached the hook (i.e. has read
    /// canonical state); call `notify_one` on the returned handle to let it
    /// proceed. Only the first publisher of the matching community to reach the
    /// hook after arming is held; every other publisher passes.
    pub(crate) fn arm(community: CommunityId) -> (oneshot::Receiver<()>, Arc<Notify>) {
        let (tx, rx) = oneshot::channel();
        let release = Arc::new(Notify::new());
        let mut gates = GATES.lock().unwrap();
        gates.retain(|gate| gate.community != community);
        gates.push(Gate {
            community,
            arrived: tx,
            release: release.clone(),
        });
        (rx, release)
    }

    pub(super) async fn after_list_archived(community: CommunityId) {
        let gate = {
            let mut gates = GATES.lock().unwrap();
            gates
                .iter()
                .position(|gate| gate.community == community)
                .map(|index| gates.swap_remove(index))
        };
        if let Some(gate) = gate {
            let _ = gate.arrived.send(());
            gate.release.notified().await;
        }
    }
}

/// Republish the kind:13535 list when its newest event does not match the
/// archive (NIP-IA).
///
/// An archive change commits before its list is published, so a failed
/// publish leaves the list behind. A repeat request changes nothing; this lets
/// it repair the list, and publishes nothing when the list is current.
pub async fn repair_nipia_archival_list(
    tenant: &TenantContext,
    state: &Arc<AppState>,
) -> anyhow::Result<()> {
    let listed = |pubkey: &str, replacement: Option<&str>| {
        (pubkey.to_string(), replacement.map(str::to_string))
    };
    // Read the list before the archive: a change that commits in between
    // publishes its own list, so a difference here means the list is behind.
    let head = state
        .db
        .get_latest_global_replaceable(
            Scope::Home(tenant.community()),
            KIND_IA_ARCHIVED_LIST as i32,
            &state.relay_keypair.public_key().to_bytes(),
        )
        .await?;
    let mut archived: Vec<_> = state
        .db
        .list_archived(Scope::Home(tenant.community()))
        .await?
        .iter()
        .map(|identity| listed(&identity.pubkey, identity.replaced_by.as_deref()))
        .collect();
    archived.sort();
    if let Some(head) = head {
        let mut published: Vec<_> = head
            .event
            .tags
            .iter()
            .filter_map(|tag| match tag.as_slice() {
                [name, pubkey] if name == "p" => Some(listed(pubkey, None)),
                [name, pubkey, replacement] if name == "p" => {
                    Some(listed(pubkey, Some(replacement)))
                }
                _ => None,
            })
            .collect();
        published.sort();
        if published == archived {
            return Ok(());
        }
    } else if archived.is_empty() {
        return Ok(());
    }
    publish_nipia_archival_list(tenant, state).await
}

/// Publish a kind:13535 archived identities list event (NIP-IA).
///
/// Queries all current archived identities and emits a relay-signed,
/// NIP-70-protected replaceable-by-convention snapshot with one `p` tag per
/// archived identity, carrying its replacement as a third element when it has
/// one.
pub async fn publish_nipia_archival_list(
    tenant: &TenantContext,
    state: &Arc<AppState>,
) -> anyhow::Result<()> {
    const MAX_REPLACEMENT_ATTEMPTS: usize = 8;
    let relay_pubkey = state.relay_keypair.public_key();
    let relay_pubkey_hex = relay_pubkey.to_hex();

    // A concurrent archive mutation can race between reading the current head and
    // replacing it. Rebuild from canonical state on rejection so an older snapshot
    // can never strand the final archive set.
    for _ in 0..MAX_REPLACEMENT_ATTEMPTS {
        let archived = state
            .db
            .list_archived(Scope::Home(tenant.community()))
            .await?;
        // Test-only barrier: lets a test hold a stale publisher here — after it
        // has read canonical state, before it replaces the head — so the
        // stale-read/late-write ordering the drift check must catch is
        // deterministic, not scheduler-dependent. Inert in production.
        #[cfg(test)]
        publish_test_hooks::after_list_archived(tenant.community()).await;
        let mut tags: Vec<Tag> = Vec::with_capacity(archived.len() + 1);
        tags.push(Tag::parse(["-"]).map_err(|e| anyhow::anyhow!("failed to build '-' tag: {e}"))?);

        for identity in &archived {
            let tag = match &identity.replaced_by {
                Some(replacement) => Tag::parse(["p", &identity.pubkey, replacement]),
                None => Tag::parse(["p", &identity.pubkey]),
            };
            tags.push(tag.map_err(|e| anyhow::anyhow!("failed to build p tag: {e}"))?);
        }

        // NIP-IA: each snapshot's created_at is strictly past the previous
        // one's, so clients can ask only for a newer list. The head is read
        // behind the replacement lock: two publishers racing on one head would
        // otherwise both stamp head + 1 and let a same-second replacement win
        // by event id.
        let (stored, was_inserted) = state
            .db
            .replace_addressable_event_after_head(
                Scope::Home(tenant.community()),
                KIND_IA_ARCHIVED_LIST as i32,
                &relay_pubkey.to_bytes(),
                |previous| {
                    let now = nostr::Timestamp::now().as_secs();
                    let created_at = previous.map_or(now, |previous| (previous + 1).max(now));
                    EventBuilder::new(Kind::Custom(KIND_IA_ARCHIVED_LIST as u16), "")
                        .tags(tags)
                        .custom_created_at(nostr::Timestamp::from(created_at))
                        .sign_with_keys(&state.relay_keypair)
                        .map_err(|e| {
                            buzz_db::DbError::InvalidData(format!(
                                "failed to sign kind:{KIND_IA_ARCHIVED_LIST}: {e}"
                            ))
                        })
                },
            )
            .await
            .map_err(|e| anyhow::anyhow!("archive snapshot write failed: {}", e.kind()))?;
        if !was_inserted {
            continue;
        }

        let current_archived = state
            .db
            .list_archived(Scope::Home(tenant.community()))
            .await?;
        // A replacement added while this list was built changes the state too.
        let listed = |identity: &buzz_db::archived_identities::ArchivedIdentity| {
            (identity.pubkey.clone(), identity.replaced_by.clone())
        };
        let snapshot_is_current = archived
            .iter()
            .map(listed)
            .eq(current_archived.iter().map(listed));
        if !snapshot_is_current {
            continue;
        }

        dispatch_persistent_event(
            tenant,
            state,
            &stored,
            KIND_IA_ARCHIVED_LIST,
            &relay_pubkey_hex,
            None,
        )
        .await;
        info!(
            archived_count = archived.len(),
            "NIP-IA archived identities list published"
        );
        return Ok(());
    }

    anyhow::bail!(
        "failed to publish kind:{KIND_IA_ARCHIVED_LIST} after {MAX_REPLACEMENT_ATTEMPTS} concurrent replacements"
    )
}

/// Store message `event` in DM `channel_id` and, when it is new and not
/// addressed only to agents, resurface the DM for every member who hid it
/// except its author, as a re-open does. The
/// message, the cleared hides and each viewer's replaced NIP-DV snapshot
/// commit together, so a reader who sees the message also sees the DM, and a
/// hide made after the message is left alone. Returns the stored message,
/// whether it was new, and the snapshots to dispatch before the message.
pub async fn persist_dm_message(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    event: &Event,
    channel_id: Uuid,
    thread_meta: Option<buzz_db::event::ThreadMetadataParams<'_>>,
) -> anyhow::Result<(StoredEvent, bool, Vec<StoredEvent>)> {
    let mut tx = state
        .db
        .begin_event_write_transaction(buzz_db::WriteScope::Channel(tenant.community(), channel_id))
        .await?;
    let stored =
        persist_dm_message_in_transaction(&mut tx, state, event, channel_id, thread_meta).await?;
    tx.commit().await?;
    Ok(stored)
}

/// The body of [`persist_dm_message`] on a caller-owned transaction, for a
/// caller that commits related writes with the message. The caller owns
/// commit or rollback.
pub(crate) async fn persist_dm_message_in_transaction(
    tx: &mut buzz_db::CommunityTx,
    state: &Arc<AppState>,
    event: &Event,
    channel_id: Uuid,
    thread_meta: Option<buzz_db::event::ThreadMetadataParams<'_>>,
) -> anyhow::Result<(StoredEvent, bool, Vec<StoredEvent>)> {
    let author = effective_message_author(event, &state.relay_keypair.public_key());
    // Agent-only coordination (`audience: agents`) does not resurface a DM.
    let agents_only = event.tags.iter().any(|tag| {
        let tag = tag.as_slice();
        tag.first().map(String::as_str) == Some("audience")
            && tag.get(1).map(String::as_str) == Some("agents")
    });
    let hidden = !agents_only && buzz_db::dm::lock_dm_for_unhide(tx, channel_id, &author).await?;
    #[cfg(test)]
    notice_barrier::reached(channel_id, event.id.as_bytes()).await;
    let (stored, inserted) = buzz_db::event::insert_event_with_thread_metadata_in_transaction(
        tx,
        event,
        Some(channel_id),
        thread_meta,
    )
    .await?;
    let mut snapshots = Vec::new();
    if hidden && inserted {
        for viewer in buzz_db::dm::unhide_dm_for_recipients(tx, channel_id, &author).await? {
            snapshots.push(write_dm_visibility_snapshot(tx, state, &viewer).await?);
        }
    }
    Ok((stored, inserted, snapshots))
}

/// NIP-DV: publish the relay-signed, per-viewer DM visibility snapshot for
/// `viewer`. Called after any hide (41012) or unhide (41010 that clears
/// `hidden_at`); the latest event is always the authoritative hidden set, so
/// no client-side delta merge is needed.
pub async fn publish_dm_visibility_snapshot(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    viewer: &[u8],
) -> anyhow::Result<()> {
    let mut tx = state
        .db
        .begin_event_write_transaction(buzz_db::WriteScope::Home(tenant.community()))
        .await?;
    let stored = write_dm_visibility_snapshot(&mut tx, state, viewer).await?;
    tx.commit().await?;
    dispatch_dm_visibility_snapshot(tenant, state, &stored).await;
    Ok(())
}

/// In `tx`, replace `viewer`'s snapshot (`d` = viewer pubkey, one `h` tag per
/// hidden DM) with one built from the state read under its replacement lock.
/// Returns the stored snapshot, for dispatch once `tx` commits. The snapshot
/// is dated past the last one under its lock, so it always replaces it.
async fn write_dm_visibility_snapshot(
    tx: &mut buzz_db::CommunityTx,
    state: &Arc<AppState>,
    viewer: &[u8],
) -> anyhow::Result<StoredEvent> {
    use buzz_db::replaceable::{ParameterizedReplacePrecondition, ParameterizedReplaceStatus};

    let viewer_hex = hex::encode(viewer);
    let relay_pubkey = state.relay_keypair.public_key();
    let visibility = buzz_db::dm::lock_dm_visibility(tx, &relay_pubkey.to_bytes(), viewer).await?;

    let mut tags: Vec<Tag> = Vec::with_capacity(visibility.hidden.len() + 2);
    tags.push(
        Tag::parse(["d", &viewer_hex])
            .map_err(|e| anyhow::anyhow!("failed to build d tag: {e}"))?,
    );
    // `p` = viewer so the relay's `#p`-gated read path scopes the snapshot to
    // its owner; no one else may query another viewer's hidden-DM set.
    tags.push(
        Tag::parse(["p", &viewer_hex])
            .map_err(|e| anyhow::anyhow!("failed to build p tag: {e}"))?,
    );
    for channel_id in &visibility.hidden {
        tags.push(
            Tag::parse(["h", &channel_id.to_string()])
                .map_err(|e| anyhow::anyhow!("failed to build h tag: {e}"))?,
        );
    }

    // Force created_at strictly past any prior snapshot for this viewer: a same-second
    // replacement whose random event id sorts higher is rejected by stale-write
    // protection, so a hide→re-open within one second could otherwise strand the stale
    // snapshot. Same guard as emit_addressable_discovery_event.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let ts = visibility
        .latest_snapshot_at
        .map(|at| (u64::try_from(at).unwrap_or_default() + 1).max(now))
        .unwrap_or(now);

    let event = EventBuilder::new(Kind::Custom(KIND_DM_VISIBILITY as u16), "")
        .tags(tags)
        .custom_created_at(nostr::Timestamp::from(ts))
        .sign_with_keys(&state.relay_keypair)
        .map_err(|e| anyhow::anyhow!("failed to sign kind:{KIND_DM_VISIBILITY}: {e}"))?;

    let result = state
        .db
        .replace_parameterized_event_in_transaction(
            Scope::Home(tx.community()),
            tx,
            &event,
            &viewer_hex,
            ParameterizedReplacePrecondition::Unconditional,
        )
        .await
        .map_err(|e| anyhow::anyhow!("DM visibility write failed: {}", e.kind()))?;
    // Anything else left the previous snapshot in place, which would still
    // hide what this transaction unhid, so the caller must roll back.
    if result.status != ParameterizedReplaceStatus::Inserted {
        anyhow::bail!("DM visibility snapshot for {viewer_hex} was not inserted");
    }
    info!(
        viewer = %viewer_hex,
        hidden_count = visibility.hidden.len(),
        "NIP-DV DM visibility snapshot written"
    );
    Ok(result.event)
}

/// Fan out a snapshot from [`persist_dm_message`] once its transaction commits.
pub async fn dispatch_dm_visibility_snapshot(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    stored: &StoredEvent,
) {
    let relay_pubkey_hex = state.relay_keypair.public_key().to_hex();
    dispatch_persistent_event(
        tenant,
        state,
        stored,
        KIND_DM_VISIBILITY,
        &relay_pubkey_hex,
        None,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn publish_nipia_delta(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    kind: u32,
    target_pubkey_hex: &str,
    consent_path: &str,
    actor_pubkey_hex: &str,
    request_event_id: &str,
    content: &str,
    reason: Option<&str>,
    replaced_by: Option<&str>,
) -> anyhow::Result<()> {
    let relay_pubkey_hex = state.relay_keypair.public_key().to_hex();

    let mut tags = vec![
        Tag::parse(["-"]).map_err(|e| anyhow::anyhow!("failed to build '-' tag: {e}"))?,
        Tag::parse(["p", target_pubkey_hex])
            .map_err(|e| anyhow::anyhow!("failed to build p tag: {e}"))?,
        Tag::parse(["consent", consent_path, actor_pubkey_hex])
            .map_err(|e| anyhow::anyhow!("failed to build consent tag: {e}"))?,
        Tag::parse(["e", request_event_id])
            .map_err(|e| anyhow::anyhow!("failed to build e tag: {e}"))?,
    ];

    if let Some(reason) = reason {
        tags.push(
            Tag::parse(["reason", reason])
                .map_err(|e| anyhow::anyhow!("failed to build reason tag: {e}"))?,
        );
    }
    if let Some(replaced_by) = replaced_by {
        tags.push(
            Tag::parse(["replaced-by", replaced_by])
                .map_err(|e| anyhow::anyhow!("failed to build replaced-by tag: {e}"))?,
        );
    }

    let event = EventBuilder::new(Kind::Custom(kind as u16), content)
        .tags(tags)
        .sign_with_keys(&state.relay_keypair)
        .map_err(|e| anyhow::anyhow!("failed to sign kind:{kind}: {e}"))?;

    let (stored, was_inserted) = state
        .db
        .insert_event(Scope::Home(tenant.community()), &event)
        .await?;
    if !was_inserted {
        return Ok(());
    }

    dispatch_persistent_event(tenant, state, &stored, kind, &relay_pubkey_hex, None).await;

    info!(
        target_pubkey = %target_pubkey_hex,
        relay = %relay_pubkey_hex,
        kind,
        consent = %consent_path,
        "NIP-IA delta event published"
    );
    Ok(())
}

/// Publish a kind:8002 archived-identity delta event (NIP-IA).
#[allow(clippy::too_many_arguments)]
pub async fn publish_nipia_archived(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    target_pubkey_hex: &str,
    consent_path: &str,
    actor_pubkey_hex: &str,
    request_event_id: &str,
    content: &str,
    reason: Option<&str>,
    replaced_by: Option<&str>,
) -> anyhow::Result<()> {
    publish_nipia_delta(
        tenant,
        state,
        KIND_IA_ARCHIVED,
        target_pubkey_hex,
        consent_path,
        actor_pubkey_hex,
        request_event_id,
        content,
        reason,
        replaced_by,
    )
    .await
}

/// Publish a kind:8003 unarchived-identity delta event (NIP-IA).
#[allow(clippy::too_many_arguments)]
pub async fn publish_nipia_unarchived(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    target_pubkey_hex: &str,
    consent_path: &str,
    actor_pubkey_hex: &str,
    request_event_id: &str,
    content: &str,
    reason: Option<&str>,
) -> anyhow::Result<()> {
    publish_nipia_delta(
        tenant,
        state,
        KIND_IA_UNARCHIVED,
        target_pubkey_hex,
        consent_path,
        actor_pubkey_hex,
        request_event_id,
        content,
        reason,
        None,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create_with(creator: &nostr::Keys, tags: Vec<Vec<String>>) -> Event {
        nostr::EventBuilder::new(nostr::Kind::Custom(9007), "")
            .tags(
                tags.into_iter()
                    .map(|tag| nostr::Tag::parse(tag).expect("tag")),
            )
            .sign_with_keys(creator)
            .expect("sign")
    }

    fn tag(name: &str, value: &str) -> Vec<String> {
        vec![name.to_string(), value.to_string()]
    }

    /// An announced name the Git routes could only reach by stripping it is
    /// refused: `x.git` would be served as `x`.
    #[test]
    fn a_repo_name_ending_in_dot_git_is_refused() {
        for name in ["x", "x.gitx", "x.git-1", "a.b"] {
            assert!(validate_repo_id(name), "{name}");
        }
        for name in ["x.git", ".git", "x.git.git"] {
            assert!(!validate_repo_id(name), "{name}");
        }
    }

    #[test]
    fn initial_members_dedupes_and_leaves_out_the_creator() {
        let (creator, agent) = (nostr::Keys::generate(), nostr::Keys::generate());
        let h = tag("h", &Uuid::new_v4().to_string());
        let event = create_with(
            &creator,
            vec![
                h,
                tag("p", &agent.public_key().to_hex()),
                tag("p", &agent.public_key().to_hex()),
                tag("p", &creator.public_key().to_hex()),
            ],
        );
        assert_eq!(
            initial_members(&event).expect("members"),
            vec![agent.public_key().to_bytes().to_vec()]
        );
    }

    #[test]
    fn initial_members_rejects_bad_pubkeys_too_many_members_and_no_h_tag() {
        let creator = nostr::Keys::generate();
        let h = tag("h", &Uuid::new_v4().to_string());
        let bad = create_with(&creator, vec![h.clone(), tag("p", "not-hex")]);
        assert!(initial_members(&bad).is_err());

        let mut crowd = vec![h];
        for _ in 0..=MAX_INITIAL_MEMBERS {
            crowd.push(tag("p", &nostr::Keys::generate().public_key().to_hex()));
        }
        assert!(initial_members(&create_with(&creator, crowd)).is_err());

        let member = nostr::Keys::generate().public_key().to_hex();
        let headless = create_with(&creator, vec![tag("p", &member)]);
        assert!(initial_members(&headless).is_err());
    }

    #[test]
    fn workflow_deletion_retry_matches_authorized_dispatch() {
        let keys = nostr::Keys::generate();
        let workflow = format!("30620:{}:workflow", keys.public_key());
        let other = format!("30023:{}:article", keys.public_key());
        for (kind, tags, expected) in [
            (
                Kind::EventDeletion,
                vec![vec!["a", workflow.as_str()]],
                true,
            ),
            (
                Kind::EventDeletion,
                vec![vec!["a", workflow.as_str()], vec!["e", "malformed"]],
                false,
            ),
            (
                Kind::EventDeletion,
                vec![vec!["a", other.as_str()], vec!["a", workflow.as_str()]],
                false,
            ),
            (
                Kind::EventDeletion,
                vec![vec!["a", workflow.as_str()], vec!["a", other.as_str()]],
                true,
            ),
            (
                Kind::EventDeletion,
                vec![vec!["a", "306200:owner:id"]],
                false,
            ),
            (
                Kind::EventDeletion,
                vec![vec!["a", "30620abc:owner:id"]],
                false,
            ),
            (Kind::EventDeletion, vec![], false),
            (Kind::TextNote, vec![vec!["a", workflow.as_str()]], false),
        ] {
            let event = EventBuilder::new(kind, "")
                .tags(tags.into_iter().map(|tag| Tag::parse(tag).expect("tag")))
                .sign_with_keys(&keys)
                .expect("sign");
            assert_eq!(is_workflow_deletion(&event), expected, "{:?}", event.tags);
        }
    }

    /// SPEC §3.4: a client never sends the mark, and the Company Folder is
    /// never deleted, archived, made private or given a TTL; a rename lands.
    #[test]
    fn the_company_folder_is_kept_and_its_mark_is_the_relays() {
        let keys = nostr::Keys::generate();
        let event = |kind: u16, tags: &[&[&str]]| {
            EventBuilder::new(Kind::Custom(kind), "")
                .tags(
                    tags.iter()
                        .map(|t| Tag::parse(t.iter().copied()).expect("tag")),
                )
                .sign_with_keys(&keys)
                .expect("sign")
        };
        let h: &[&str] = &["h", "05bebd5b-b699-4bd4-af50-f5377df0fd67"];
        for kind in [9007, 9002] {
            for mark in [&["company"][..], &["company", "true"], &["company", ""]] {
                let e = event(kind, &[h, mark, &["name", "x"]]);
                let err = refuse_company_tag(kind as u32, &e).expect_err("refused");
                assert!(err.to_string().contains("company mark"), "{kind} {mark:?}");
            }
            refuse_company_tag(kind as u32, &event(kind, &[h, &["name", "x"]])).expect("lands");
        }
        refuse_company_tag(9000, &event(9000, &[h, &["company"]])).expect("not a 9007/9002");

        for (kind, tags, refused) in [
            (9008, vec![h], true),
            // The flag is `archive-by-field`'s, as on any team.
            (9002, vec![h, &["archived", "true"][..]], false),
            (9002, vec![h, &["visibility", "private"]], true),
            (9002, vec![h, &["ttl", "3600"]], true),
            (9002, vec![h, &["name", "Estiva HQ"]], false),
            (9002, vec![h, &["archived", "false"]], false),
            (9002, vec![h, &["visibility", "open"]], false),
            (9002, vec![h, &["ttl", ""]], false),
        ] {
            let result = refuse_unkeeping_company_folder(kind as u32, &event(kind, &tags));
            assert_eq!(result.is_err(), refused, "{kind} {tags:?}");
            if let Err(e) = result {
                assert!(e.to_string().contains("Company team"), "{e}");
            }
        }
    }

    #[test]
    fn a_folder_holding_a_document_counts_as_holding_a_file() {
        // A kind:9008 hides every event carrying the Folder's `h`, so it is
        // refused while the Folder holds a file. A Leaf document is a file.
        for kind in [
            buzz_core::kind::KIND_FILE,
            buzz_core::kind::KIND_DOCUMENT,
            buzz_core::kind::KIND_LL_PROJECT,
            buzz_core::kind::KIND_LL_ISSUE,
            buzz_core::kind::KIND_NAMED_FILE,
        ] {
            assert!(
                FOLDER_FILE_KINDS.contains(&kind),
                "kind {kind} must block a Folder delete"
            );
        }
    }

    #[test]
    fn group_members_snapshot_keeps_members_past_one_thousand() {
        let channel_id = Uuid::new_v4();
        let members: Vec<MemberRecord> = (0_u16..1_501)
            .map(|index| MemberRecord {
                channel_id,
                pubkey: vec![(index >> 8) as u8, index as u8],
                role: if index == 1_500 { "owner" } else { "member" }.to_string(),
                joined_at: chrono::Utc::now(),
                invited_by: None,
                removed_at: None,
            })
            .collect();

        let identity = buzz_db::channel::ChannelIdentity {
            channel_type: "forum".to_string(),
            labels: Vec::new(),
            created_by: vec![0xab; 32],
        };
        let tags = group_members_tags(&channel_id.to_string(), Some(&identity), &members)
            .expect("build tags");
        assert_eq!(
            tags.len(),
            1_504,
            "d, type and creator tags plus every member p tag"
        );
        assert_eq!(tags[1].as_slice(), ["t", "forum"]);
        assert_eq!(tags[2].as_slice(), ["P".to_string(), "ab".repeat(32)]);

        let late_pubkey = hex::encode(&members[1_500].pubkey);
        assert!(tags.iter().any(|tag| {
            let fields = tag.as_slice();
            fields.len() == 4
                && fields[0] == "p"
                && fields[1] == late_pubkey
                && fields[3] == "owner"
        }));
    }

    #[test]
    fn delete_tombstone_omits_absent_moderation_metadata() {
        let content =
            delete_tombstone_content("actor".to_string(), "target".to_string(), None, None, None);

        assert_eq!(content["type"], "message_deleted");
        assert_eq!(content["actor"], "actor");
        assert_eq!(content["target_event_id"], "target");
        assert!(content.get("action_id").is_none());
        assert!(content.get("reason_code").is_none());
        assert!(content.get("public_reason").is_none());
    }

    #[test]
    fn delete_tombstone_carries_optional_moderation_metadata() {
        let content = delete_tombstone_content(
            "actor".to_string(),
            "target".to_string(),
            Some("550e8400-e29b-41d4-a716-446655440000".to_string()),
            Some("spam".to_string()),
            Some("Removed for spam.".to_string()),
        );

        assert_eq!(content["type"], "message_deleted");
        assert_eq!(content["actor"], "actor");
        assert_eq!(content["target_event_id"], "target");
        assert_eq!(content["action_id"], "550e8400-e29b-41d4-a716-446655440000");
        assert_eq!(content["reason_code"], "spam");
        assert_eq!(content["public_reason"], "Removed for spam.");
        assert!(!content.to_string().contains("reporter"));
    }

    #[test]
    fn author_self_delete_with_moderation_metadata_skips_self_delete_path() {
        let keys = nostr::Keys::generate();
        let actor = keys.public_key().to_bytes();
        let event = EventBuilder::new(Kind::Custom(9005), "")
            .tags([Tag::parse(["public_reason", "Removed for spam."]).unwrap()])
            .sign_with_keys(&keys)
            .expect("sign");

        assert!(!author_delete_can_use_self_delete_path(
            &actor, &actor, &event
        ));
    }

    #[test]
    fn member_role_is_not_owner_or_admin_for_moderation_metadata() {
        let channel_id = Uuid::new_v4();
        let actor = vec![7_u8; 32];
        let members = vec![MemberRecord {
            channel_id,
            pubkey: actor.clone(),
            role: "member".to_string(),
            joined_at: chrono::Utc::now(),
            invited_by: None,
            removed_at: None,
        }];

        assert!(!actor_is_channel_owner_or_admin(&members, &actor));
    }

    #[test]
    fn admin_role_is_owner_or_admin_for_moderation_metadata() {
        let channel_id = Uuid::new_v4();
        let actor = vec![7_u8; 32];
        let members = vec![MemberRecord {
            channel_id,
            pubkey: actor.clone(),
            role: "admin".to_string(),
            joined_at: chrono::Utc::now(),
            invited_by: None,
            removed_at: None,
        }];

        assert!(actor_is_channel_owner_or_admin(&members, &actor));
    }

    /// Estiva: a save's author may not redact it; only an admin removes a
    /// save for good, and a removal marker never goes.
    #[test]
    fn only_an_admin_redacts_an_artifact_save() {
        for (kind, admin, refused) in [
            (45010, false, Some(ARTIFACT_REDACTION_ADMIN_ONLY)),
            (45010, true, None),
            (
                45011,
                true,
                Some("artifact removal markers cannot be deleted"),
            ),
            (9, false, None),
        ] {
            assert_eq!(
                artifact_redaction_refusal(kind, admin),
                refused,
                "{kind} {admin}"
            );
        }
    }
}

/// `profile_owner` reads a profile's owner line exactly as the apps' `ownerOf`
/// does: each row is a tag set and the owner it must name, if any.
#[cfg(test)]
mod profile_owner_tests {
    use super::{bot_profile_owner, profile_owner};
    use nostr::{EventBuilder, Keys, Kind, Tag};

    #[test]
    fn reads_the_owner_line_as_the_apps_do() {
        let (person, agent, other) = (Keys::generate(), Keys::generate(), Keys::generate());
        let line = |owner: &Keys, of: &Keys, conditions: &str| -> Vec<String> {
            let json = buzz_sdk::nip_oa::compute_auth_tag(owner, &of.public_key(), conditions)
                .expect("sign NIP-OA line");
            serde_json::from_str(&json).expect("tag JSON")
        };
        let valid = line(&person, &agent, "");
        let mut extra = valid.clone();
        extra.push("x".into());
        let mut short = valid.clone();
        short.truncate(3);
        let mut forged = valid.clone();
        forged[1] = other.public_key().to_hex();
        let person_pk = Some(person.public_key());
        type Row = (&'static str, Vec<Vec<String>>, Option<nostr::PublicKey>);
        let rows: Vec<Row> = vec![
            ("no tag", vec![], None),
            ("the line", vec![valid.clone()], person_pk),
            ("elements past the fourth ignored", vec![extra], person_pk),
            ("three elements", vec![short], None),
            (
                "with conditions",
                vec![line(&person, &agent, "kind=1")],
                None,
            ),
            (
                "another key's line, copied",
                vec![line(&person, &other, "")],
                None,
            ),
            ("owner swapped, signature kept", vec![forged], None),
            (
                "a conditioned line, then a valid one",
                vec![line(&person, &agent, "kind=1"), valid.clone()],
                person_pk,
            ),
            (
                "a copied line, then a valid one",
                vec![line(&other, &person, ""), valid.clone()],
                person_pk,
            ),
            (
                "not called auth",
                vec![{
                    let mut t = valid.clone();
                    t[0] = "authx".into();
                    t
                }],
                None,
            ),
        ];
        let profile = |content: &str, tags: &[Vec<String>]| {
            EventBuilder::new(Kind::Metadata, content)
                .tags(
                    tags.iter()
                        .map(|t| Tag::parse(t.iter().map(String::as_str)).expect("tag")),
                )
                .sign_with_keys(&agent)
                .expect("sign profile")
        };
        for (what, tags, want) in rows {
            assert_eq!(
                profile_owner(&profile(r#"{"bot":true}"#, &tags)),
                want,
                "{what}"
            );
        }
        // SPEC §6.5: for the archive count only a profile marked bot names an
        // owner, as the apps read it; linking at sign-in still reads the line.
        for content in ["{}", r#"{"bot":false}"#, r#"{"bot":"true"}"#, "not json"] {
            let unmarked = profile(content, std::slice::from_ref(&valid));
            assert_eq!(bot_profile_owner(&unmarked), None, "{content}");
            assert!(profile_owner(&unmarked).is_some(), "{content}");
        }
        assert!(
            bot_profile_owner(&profile(r#"{"bot":true}"#, std::slice::from_ref(&valid))).is_some()
        );
    }
}
