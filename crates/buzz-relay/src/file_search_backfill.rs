//! Estiva: index every file of each searched type at startup, then advertise
//! NIP-11 `file_search` (SPEC §6.13: a type is advertised only once every file
//! of it is indexed).
//!
//! Each write that changes a file's words rewrites its row in the same
//! transaction, so the rows only need filling once for files written before
//! the index existed, or by a relay that predates it. The backfill rewrites
//! every file from what is stored, idempotently, in bounded admitted batches,
//! and counts before and after; it runs on every start, so a row an older
//! relay left stale (a revert, a rolling deploy) is rewritten by the next
//! start. Until it has found no file missing in any community, `file_search`
//! stays unadvertised, the list read refuses `search` with a 503, and apps
//! search by title (§5.2).
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/search-finds-a-file-by-the-words-of-its-current-fields.md

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use tracing::{info, warn};

use crate::state::AppState;

/// Wait between attempts after a failed or incomplete backfill.
const RETRY_AFTER: Duration = Duration::from_secs(60);

/// Run the backfill until it completes, then mark `file_search` ready.
pub async fn run(state: Arc<AppState>) {
    loop {
        match backfill_once(&state).await {
            Ok(true) => {
                state.file_search_ready.store(true, Ordering::Release);
                info!("file search backfill complete; NIP-11 advertises file_search");
                return;
            }
            Ok(false) => warn!("file search backfill left files unindexed; retrying"),
            Err(error) => warn!(%error, "file search backfill failed; retrying"),
        }
        tokio::time::sleep(RETRY_AFTER).await;
    }
}

/// One pass over every active community; `true` when no file is missing.
async fn backfill_once(state: &AppState) -> buzz_db::Result<bool> {
    let mut complete = true;
    for community in state.db.active_community_ids().await? {
        let count = state.db.backfill_file_search(community).await?;
        info!(
            community_id = %community.as_uuid(),
            rows_before = count.rows_before,
            files = count.files,
            rows_after = count.rows_after,
            missing = count.missing,
            "file search backfill"
        );
        complete &= count.missing == 0;
    }
    Ok(complete)
}
