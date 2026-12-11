//! A person's own agent is never on a team's list (SPEC §3.2, §3.3).
//!
//! The relay takes every agent's own row off the stored list of every team and
//! conversation space (a stream or forum, never a DM) at start, and an agent's
//! rows as soon as the relay learns whose agent it is from its profile, then
//! republishes those groups' `kind:39001` and `kind:39002`. No `kind:9001` is
//! written and nobody is told: the agent stands where its person stands, so
//! its row never granted anything, and no removal goes into a team's history.
//!
//! why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-persons-agent-is-with-them-wherever-they-are-and-is-never-a-member-beside-them.md

use std::collections::BTreeMap;
use std::sync::Arc;

use buzz_core::tenant::TenantContext;
use tracing::{info, warn};

use crate::state::AppState;

/// Take people's own agents off the teams' stored lists, or only `agent`'s
/// rows when one is named, and republish every group that changed. Each row
/// taken off is logged with its group and role, which is what clearing its
/// `removed_at` would put back. Returns how many rows were taken off.
pub async fn drop_agent_rows(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    agent: Option<&[u8]>,
) -> anyhow::Result<usize> {
    let relay = state.relay_keypair.public_key().to_bytes();
    let dropped = state
        .db
        .drop_agent_rows(tenant.community(), agent, &relay)
        .await?;
    let mut groups: BTreeMap<uuid::Uuid, Vec<Vec<u8>>> = BTreeMap::new();
    for (group, key, role) in &dropped {
        info!(group = %group, agent = %hex::encode(key), %role, "agent's own row taken off a team's list");
        state.invalidate_membership(tenant, *group, key);
        groups.entry(*group).or_default().push(key.clone());
    }
    let mut kept = dropped.len();
    for (group, agents) in groups {
        if let Err(e) =
            crate::handlers::side_effects::emit_group_discovery_events(tenant, state, group).await
        {
            // A list left naming rows that are gone would stay so: nothing
            // else republishes it. Put the rows back, so the next start takes
            // them off again and publishes.
            warn!(group = %group, error = %e, "team list not republished; its agent rows are put back for the next start");
            let restored = state
                .db
                .restore_agent_rows(tenant.community(), group, &agents, &relay)
                .await?;
            for key in &agents {
                state.invalidate_membership(tenant, group, key);
            }
            kept = kept.saturating_sub(usize::try_from(restored).unwrap_or(usize::MAX));
        }
    }
    Ok(kept)
}

/// [`drop_agent_rows`] for every agent of the deployment's workspace, run once
/// at start. A failure is logged and retried at the next start.
pub async fn drop_agent_rows_at_start(state: &Arc<AppState>) {
    let tenant = match crate::tenant::bind_deployment_community(&state.db, &state.config.relay_url)
        .await
    {
        Ok(tenant) => tenant,
        Err(e) => {
            warn!(error = ?e, "agent rows not taken off the teams' lists: relay host is not mapped to a community");
            return;
        }
    };
    match drop_agent_rows(&tenant, state, None).await {
        Ok(0) => {}
        Ok(count) => info!(count, "agents' own rows taken off the teams' lists"),
        Err(e) => {
            warn!(error = %e, "agent rows not taken off the teams' lists; retried at the next start")
        }
    }
}
