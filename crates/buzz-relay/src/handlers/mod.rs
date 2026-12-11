/// NIP-42 authentication handler.
pub mod admin_action_worker;
pub mod admin_outbox_worker;
/// A person's own agent is never on a team's list (SPEC §3.3).
pub mod agent_rows;
#[cfg(test)]
mod agent_rows_postgres_tests;
pub mod auth;
/// Pure NIP-29 channel membership-authority decisions (kinds 9000/9001/9022).
pub mod channel_authz;
/// Subscription close (CLOSE) handler.
pub mod close;
/// Command executor — transactional processing for command kinds.
pub mod command_executor;
/// Relay-operator community provisioning HTTP support.
pub mod community_provisioning;
/// Estiva: the workspace's Company Folder, marked and announced.
pub mod company_folder;
/// NIP-45 COUNT handler.
pub mod count;
#[cfg(test)]
mod create_with_members_postgres_tests;
#[cfg(test)]
mod edit_metadata_postgres_tests;
/// EVENT handler — WS dispatcher → ingest pipeline → fan-out.
pub mod event;
#[cfg(test)]
mod folder_move_postgres_tests;
#[cfg(test)]
pub(crate) mod group_state_postgres_tests;
#[cfg(test)]
mod highlight_source_postgres_tests;
/// NIP-IA identity archive request handler (kinds 9035–9036).
pub mod identity_archive;
/// imeta tag validation helpers.
pub mod imeta;
/// Transport-neutral event ingestion pipeline.
pub mod ingest;
#[cfg(test)]
mod live_scope_postgres_tests;
/// Community moderation authorization seam (capability helper).
pub mod moderation_authz;
/// Community moderation command handler (kinds 9040–9044).
pub mod moderation_commands;
/// Relay-signed moderation notice DMs.
pub mod moderation_notices;
/// NIP-77 set reconciliation: a copy learns what it is missing and what is gone.
pub(crate) mod neg;
#[cfg(test)]
mod neg_postgres_tests;
/// Product-feedback validation + deployment sidecar persistence.
pub mod product_feedback;
#[allow(dead_code, missing_docs)]
pub mod push_lease;
#[cfg(test)]
mod put_user_postgres_tests;
/// Who can read what, for one reader and one request — the one place every read answer uses.
pub(crate) mod read_scope;
#[cfg(test)]
mod read_scope_postgres_tests;
/// NIP-43 relay membership admin command handler (kinds 9030–9032).
pub mod relay_admin;
/// NIP-56 report (kind:1984) validation + moderation queue persistence.
pub mod report;
/// HTTP report-resolution orchestrations for the deployment admin API (Phase 2).
pub mod report_resolution;
/// REQ handler — subscribe, deliver historical events, then EOSE.
pub mod req;
/// NIP-29 and NIP-25 side-effect handlers.
pub mod side_effects;
#[cfg(test)]
mod signal_suggestion_postgres_tests;
#[cfg(test)]
mod system_channel_postgres_tests;
/// Per-filter query scope for system channels.
pub(crate) mod system_channels;
#[cfg(test)]
pub(crate) mod team_rules_postgres_tests;

/// Extract an optional TTL (in seconds) from a Nostr event's `ttl` tag,
/// applying the server-side override when configured.
///
/// Returns `None` when the event carries no `ttl` tag — the channel is permanent.
pub fn resolve_ttl(event: &nostr::Event, ephemeral_ttl_override: Option<i32>) -> Option<i32> {
    let from_tag: Option<i32> = event.tags.iter().find_map(|t| {
        if t.kind().to_string() == "ttl" {
            t.content().and_then(|s| s.parse::<i32>().ok())
        } else {
            None
        }
    });

    match (from_tag, ephemeral_ttl_override) {
        (Some(original), Some(ovr)) => {
            tracing::debug!(
                original,
                override_val = ovr,
                "Applying BUZZ_EPHEMERAL_TTL_OVERRIDE"
            );
            Some(ovr)
        }
        (ttl, _) => ttl,
    }
}

/// NIP-AR artifact lifecycle.
pub mod artifact;
