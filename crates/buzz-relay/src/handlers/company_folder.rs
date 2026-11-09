//! Estiva: the workspace's Company Folder (SPEC §3.4). Made marked when a
//! workspace is set up; on a workspace that predates the mark, the operator
//! names it once with `BUZZ_COMPANY_FOLDER`. Either way the relay then signs
//! its `kind:39000`, which carries the bare `["company"]` tag. The refusals that
//! keep it live with the commands they refuse (`side_effects`, `ingest`).
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/every-workspace-has-one-company-folder-the-relay-marks-and-keeps.md

use std::sync::Arc;

use tracing::{info, warn};
use uuid::Uuid;

use crate::state::AppState;
use buzz_core::tenant::TenantContext;
use buzz_db::company_folder::CompanyMark;

/// Warn at startup while the deployment's workspace has no Company Folder and
/// `BUZZ_COMPANY_FOLDER` names none: the relay does not conform to SPEC §3.4
/// until its operator names one.
pub async fn warn_without_company_folder(state: &Arc<AppState>) {
    let Ok(tenant) =
        crate::tenant::bind_deployment_community(&state.db, &state.config.relay_url).await
    else {
        return;
    };
    if let Ok(None) = state.db.company_folder(tenant.community()).await {
        warn!("this workspace has no Company Folder (SPEC §3.4): set BUZZ_COMPANY_FOLDER to the Folder that is its company's");
    }
}

/// Put everyone in the company on the Company team and take off whoever left
/// (SPEC §3.4), then republish its roster. Run at every start, after the mark:
/// on the first start of a relay with this rule it is the upgrade's backfill,
/// and later it catches a member the operator CLI added with no relay running.
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/everyone-in-the-company-is-on-the-company-teams-list-and-the-relay-keeps-it.md
pub async fn reconcile_company_folder_roster(state: &Arc<AppState>) {
    let Ok(tenant) =
        crate::tenant::bind_deployment_community(&state.db, &state.config.relay_url).await
    else {
        return;
    };
    let Ok(Some(folder)) = state.db.company_folder(tenant.community()).await else {
        return;
    };
    // Services first, all in one write, so none of them is ever put on it.
    if !state.config.service_keys.is_empty() {
        match state
            .db
            .mark_relay_services(
                tenant.community(),
                &state.config.service_keys,
                &state.relay_keypair,
            )
            .await
        {
            Ok(write) => {
                if write.outcome > 0 {
                    info!(
                        marked = write.outcome,
                        "BUZZ_SERVICE_KEYS marked as services"
                    );
                }
                crate::handlers::side_effects::fan_out_nip43_membership_list(
                    &tenant,
                    state,
                    write.snapshot,
                    write.company,
                )
                .await;
            }
            Err(e) => {
                // Keeping the roster now would put the unmarked services on it.
                warn!(error = %e, "BUZZ_SERVICE_KEYS not marked; Company Folder roster not kept; retried at the next start");
                return;
            }
        }
    }
    match state
        .db
        .reconcile_company_roster(tenant.community(), &state.relay_keypair)
        .await
    {
        Ok(changes) => {
            if !changes.is_empty() {
                info!(%folder, changes = changes.len(), "Company Folder roster kept in step with the workspace");
            }
            crate::handlers::side_effects::fan_out_company_roster(&tenant, state, changes).await;
            // Republish even when nothing changed, so a republish that failed
            // after an earlier change is not left stale.
            if let Err(e) =
                crate::handlers::side_effects::emit_group_discovery_events(&tenant, state, folder)
                    .await
            {
                warn!(%folder, error = %e, "Company Folder roster republish failed; retried at the next start");
            }
        }
        Err(e) => {
            warn!(%folder, error = %e, "Company Folder roster not kept; retried at the next start");
        }
    }
}

/// Mark `BUZZ_COMPANY_FOLDER` in the deployment's workspace, then sign its
/// `kind:39000` with the mark (see [`mark_company_folder`]). Anything it does
/// not mark is logged and left as it is. Run at every start, so a sign that
/// failed last time is retried.
pub async fn mark_configured_company_folder(state: &Arc<AppState>, folder: Uuid) {
    let tenant = match crate::tenant::bind_deployment_community(&state.db, &state.config.relay_url)
        .await
    {
        Ok(tenant) => tenant,
        Err(e) => {
            warn!(error = ?e, "BUZZ_COMPANY_FOLDER ignored: relay host is not mapped to a community");
            return;
        }
    };
    match mark_company_folder(state, &tenant, folder).await {
        Ok(CompanyMark::Marked) => info!(%folder, "Company Folder marked"),
        Ok(CompanyMark::Kept) => {}
        Ok(CompanyMark::Elsewhere(marked)) => {
            warn!(%folder, %marked, "BUZZ_COMPANY_FOLDER ignored: another Folder is the Company Folder, and the mark never moves");
        }
        Ok(CompanyMark::Ineligible) => {
            warn!(%folder, "BUZZ_COMPANY_FOLDER ignored: not an open stream Folder with its kind:30890, neither archived nor deleted");
        }
        Err(e) => {
            warn!(%folder, error = %e, "BUZZ_COMPANY_FOLDER: not marked or not signed; retried at the next start");
        }
    }
}

/// Mark `folder` as `tenant`'s Company Folder and sign its `kind:39000`. Only
/// an open stream with its relay-signed `kind:30890` is marked, and only while
/// no Folder is. When it already is the Company Folder its metadata is signed
/// again, and its `kind:30890` too if it has none.
pub(crate) async fn mark_company_folder(
    state: &Arc<AppState>,
    tenant: &TenantContext,
    folder: Uuid,
) -> anyhow::Result<CompanyMark> {
    if state.db.company_folder(tenant.community()).await? == Some(folder) {
        announce_company_folder(state, tenant, folder).await?;
        return Ok(CompanyMark::Kept);
    }
    if !crate::handlers::side_effects::holds_folder_state(tenant, state, folder).await? {
        return Ok(CompanyMark::Ineligible);
    }
    let mark = state
        .db
        .mark_company_folder(tenant.community(), folder)
        .await?;
    if matches!(mark, CompanyMark::Marked | CompanyMark::Kept) {
        crate::handlers::side_effects::emit_group_discovery_events(tenant, state, folder).await?;
    }
    Ok(mark)
}

/// Sign the state of a new workspace's Company Folder, made in the
/// workspace's own transaction: its NIP-29 metadata (carrying the mark) and an
/// empty `kind:30890`, so it has state from birth like any Folder (§3.3).
/// Safe to repeat: a retried set-up keeps the listing the Folder already has.
pub async fn announce_new_company_folder(
    state: &Arc<AppState>,
    tenant: &TenantContext,
) -> anyhow::Result<()> {
    let Some(folder) = state.db.company_folder(tenant.community()).await? else {
        return Ok(());
    };
    announce_company_folder(state, tenant, folder).await
}

/// Sign the Company Folder's metadata, and an empty `kind:30890` only when the
/// relay holds none: re-signing one would wipe its listing.
async fn announce_company_folder(
    state: &Arc<AppState>,
    tenant: &TenantContext,
    folder: Uuid,
) -> anyhow::Result<()> {
    if !crate::handlers::side_effects::holds_folder_state(tenant, state, folder).await? {
        crate::handlers::side_effects::emit_folder_state(tenant, state, folder, &[], None).await?;
    }
    crate::handlers::side_effects::emit_group_discovery_events(tenant, state, folder).await
}
