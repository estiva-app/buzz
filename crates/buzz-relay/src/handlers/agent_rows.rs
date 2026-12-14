//! A person's own agent is never on a team's list (SPEC §3.2, §3.3).
//!
//! The relay takes every agent's own row off the stored list of every team and
//! conversation space (a stream or forum, never a DM) at start and every few
//! minutes after, and an agent's rows as soon as its profile names its owner,
//! then
//! republishes those groups' `kind:39001` and `kind:39002`. No `kind:9001` is
//! written and nobody is told: the agent stands where its person stands, so
//! its row never granted anything, and no removal goes into a team's history.
//!
//! why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-persons-agent-is-with-them-wherever-they-are-and-is-never-a-member-beside-them.md

use std::sync::Arc;

use buzz_core::tenant::TenantContext;
use tracing::{info, warn};

use crate::state::AppState;

/// Take people's own agents off the teams' stored lists, or only `agent`'s
/// rows when one is named, and republish each group, one group at a time.
/// Each row taken off is logged with its group and role, which is what
/// clearing its `removed_at` would put back. A group that fails is logged and
/// left for the next pass, which finds it again: by its row still listed, or
/// by its newest list still naming a row the relay took off. Returns how many
/// rows were taken off in groups whose lists were republished; fails only when
/// the groups cannot be read.
pub async fn drop_agent_rows(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    agent: Option<&[u8]>,
) -> anyhow::Result<usize> {
    let relay = state.relay_keypair.public_key().to_bytes();
    let groups = state
        .db
        .agent_row_groups(tenant.community(), agent, &relay)
        .await?;
    let mut published = 0;
    for group in groups {
        let rows = match state
            .db
            .drop_agent_rows_in_group(tenant.community(), group, agent, &relay)
            .await
        {
            Ok(rows) => rows,
            Err(e) => {
                warn!(group = %group, error = %e, "agent rows not taken off a team's list; retried at the next pass");
                continue;
            }
        };
        for (key, role) in &rows {
            info!(group = %group, agent = %hex::encode(key), %role, "agent's own row taken off a team's list");
            state.invalidate_membership(tenant, group, key);
        }
        match crate::handlers::side_effects::emit_group_discovery_events(tenant, state, group).await
        {
            Ok(()) => published += rows.len(),
            // The list still names the rows taken off, which is how the next
            // pass finds this group again.
            Err(e) => {
                warn!(group = %group, error = %e, "team list not republished; retried at the next pass")
            }
        }
    }
    Ok(published)
}

/// Take a person's own agent's seat of its own off the company's roster, or
/// only `agent`'s when one is named (SPEC §2.1: an agent is in the company
/// because its person is, with no entry of its own). A key whose seat came
/// before the relay knew whose agent it is would otherwise keep it, and could
/// drop its profile's owner line to stay when its person is removed. The
/// community owner's seat is kept, as no removal takes it. A seat that fails
/// is logged and taken by the next pass. Returns how many seats were taken off.
///
/// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/the-relay-reads-whose-agent-a-key-is-from-its-current-profile.md
pub async fn drop_agent_seats(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    agent: Option<&[u8]>,
) -> anyhow::Result<usize> {
    use buzz_db::relay_members::RemoveResult;
    let scope = || buzz_db::Scope::Home(tenant.community());
    let agents: std::collections::HashSet<Vec<u8>> = state
        .db
        .list_agent_owners(scope())
        .await?
        .into_iter()
        .map(|(key, _)| key)
        .collect();
    let relay = state.relay_keypair.public_key().to_hex();
    let cause = "0".repeat(64);
    let mut dropped = 0;
    for seat in state.db.list_relay_members(scope()).await? {
        let Ok(key) = hex::decode(&seat.pubkey) else {
            continue;
        };
        if seat.role == "owner"
            || !agents.contains(&key)
            || agent.is_some_and(|named| named != key.as_slice())
        {
            continue;
        }
        match crate::handlers::relay_admin::remove_member(
            tenant,
            state,
            &seat.pubkey,
            crate::handlers::relay_admin::RemoveAs::Owner,
            &relay,
            &cause,
            false,
        )
        .await
        {
            Ok(RemoveResult::Removed) => {
                info!(agent = %seat.pubkey, role = %seat.role, "agent's own seat taken off the company roster");
                dropped += 1;
            }
            Ok(_) => {}
            Err(e) => {
                warn!(agent = %seat.pubkey, error = ?e, "agent's own seat not taken off the company roster; retried at the next pass")
            }
        }
    }
    Ok(dropped)
}

/// How often [`keep_agent_rows_off`] passes over the deployment's workspace.
pub const AGENT_ROWS_PASS: std::time::Duration = std::time::Duration::from_secs(300);

/// At start and then every [`AGENT_ROWS_PASS`]: brings every agent's recorded
/// owner in line with its newest profile, then [`drop_agent_rows`] for every
/// agent of the deployment's workspace. A pass repairs a profile side effect
/// that failed, and retries a group an earlier pass could not change or
/// republish. A failed pass is logged; the next one retries it. Runs for as
/// long as the relay does.
pub async fn keep_agent_rows_off(state: &Arc<AppState>) {
    let mut every = tokio::time::interval(AGENT_ROWS_PASS);
    every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        every.tick().await;
        let tenant = match crate::tenant::bind_deployment_community(
            &state.db,
            &state.config.relay_url,
        )
        .await
        {
            Ok(tenant) => tenant,
            Err(e) => {
                warn!(error = ?e, "agent rows not taken off the teams' lists: relay host is not mapped to a community");
                continue;
            }
        };
        // Owners first, so a key that gains one comes off the lists this pass.
        match crate::handlers::side_effects::reconcile_profile_owners(&tenant, state).await {
            Ok(0) => {}
            Ok(count) => info!(
                count,
                "agents' recorded owners brought in line with their profiles"
            ),
            Err(e) => {
                warn!(error = %e, "agents' owners not read from their profiles; retried by the next pass")
            }
        }
        match drop_agent_seats(&tenant, state, None).await {
            Ok(0) => {}
            Ok(count) => info!(count, "agents' own seats taken off the company roster"),
            Err(e) => {
                warn!(error = %e, "agents' own seats not read; retried by the next pass")
            }
        }
        match drop_agent_rows(&tenant, state, None).await {
            Ok(0) => {}
            Ok(count) => info!(count, "agents' own rows taken off the teams' lists"),
            Err(e) => {
                warn!(error = %e, "agent rows not taken off the teams' lists; retried by the next pass")
            }
        }
    }
}
