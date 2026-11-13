//! Estiva: keep every file field's current change at startup, then read lists
//! from it (ALO-25; docs/database.md: expand, deploy, backfill, switch).
//!
//! Each write that stores or deletes a change keeps its file's rows in the same
//! transaction, so the rows only need filling once for changes stored before
//! the table existed, or by a relay that predates it. The backfill folds every
//! file again, idempotently, one admitted transaction per file, then compares the
//! table with a fold of the stored changes in one snapshot. It runs on every
//! start, so a row an older relay left stale (a revert) is rewritten before
//! anything reads it. Until no community shows a difference, lists and checks
//! fold the stored changes, as before.
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-file-is-its-fields-each-kept-in-order-by-the-relay.md

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use tracing::{info, warn};

use crate::state::AppState;

/// Wait between attempts after a failed or incomplete backfill.
const RETRY_AFTER: Duration = Duration::from_secs(60);

/// Run the backfill until it finds no difference, then read the kept rows.
pub async fn run(state: Arc<AppState>) {
    loop {
        match backfill_once(&state).await {
            Ok(true) => {
                state.field_heads_ready.store(true, Ordering::Release);
                info!("file field heads backfill complete; lists read the kept heads");
                return;
            }
            Ok(false) => warn!("file field heads differ from the fold; retrying"),
            Err(error) => warn!(%error, "file field heads backfill failed; retrying"),
        }
        tokio::time::sleep(RETRY_AFTER).await;
    }
}

/// One pass over every active community; `true` when none differs.
async fn backfill_once(state: &AppState) -> buzz_db::Result<bool> {
    let mut complete = true;
    for community in state.db.active_community_ids().await? {
        let count = state.db.backfill_field_heads(community).await?;
        info!(
            community_id = %community.as_uuid(),
            files = count.files,
            rows = count.rows,
            differences = count.differences,
            "file field heads backfill"
        );
        complete &= count.differences == 0;
    }
    // A community being deleted is skipped above; if its deletion is aborted
    // it is active again with no rows, so wait until none is mid-deletion.
    let mid_deletion = state.db.communities_mid_deletion().await?;
    if mid_deletion > 0 {
        info!(
            mid_deletion,
            "file field heads wait for community deletions to finish"
        );
    }
    Ok(complete && mid_deletion == 0)
}
