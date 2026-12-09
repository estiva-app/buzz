//! Postgres-backed tests for a highlight's source (SPEC §3.3, §6.1; record
//! an-item-shows-its-source-as-marked-and-the-relay-refuses-one-its-readers-cannot-read,
//! amended 2026-12-09): a highlight is accepted only in its source's own team,
//! or from a source the whole company reads, and it pins one of the source's
//! saves. Each goes through `ingest_event`, the path a client's event takes.

use std::sync::Arc;

use buzz_core::TenantContext;
use nostr::Keys;
use uuid::Uuid;

use crate::handlers::group_state_postgres_tests::{community, create_team, state};
use crate::handlers::ingest::{IngestError, IngestResult};
use crate::handlers::team_rules_postgres_tests::{accepted, coded, send};
use crate::state::AppState;

const READERS: &str = "restricted: source-readers: ";

/// A page in `team`, with one save: (its id, its first record's id, the save's id).
async fn page(
    state: &Arc<AppState>,
    tenant: &TenantContext,
    keys: &Keys,
    team: Uuid,
) -> (String, String, String) {
    let (d, h) = (Uuid::new_v4().to_string(), team.to_string());
    let root = send(
        state,
        tenant,
        keys,
        30842,
        &[
            &["d", &d],
            &["title", "page"],
            &["h", &h],
            &["content-format", "estiva-blocks-1"],
        ],
    )
    .await;
    accepted(&root);
    let root_id = root.expect("stored").event_id;
    let address = format!("30842:{}:{d}", keys.public_key().to_hex());
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_millis()
        .to_string();
    let body = r#"{"type":"doc","content":[{"type":"paragraph","id":"b1","content":[{"type":"text","text":"kind of lost"}]}]}"#;
    let save = send(
        state,
        tenant,
        keys,
        1851,
        &[
            &["a", &address],
            &["field", "description"],
            &["value", body],
            &["h", &h],
            &["content-format", "estiva-blocks-1"],
            &["ts", &ts],
            &["prev", &root_id],
        ],
    )
    .await;
    accepted(&save);
    (d, root_id, save.expect("stored").event_id)
}

/// A highlight filed in `team` marked from `source`, pinned to `pin`.
async fn mark(
    state: &Arc<AppState>,
    tenant: &TenantContext,
    keys: &Keys,
    team: Uuid,
    source: &str,
    pin: &str,
) -> Result<IngestResult, IngestError> {
    let (d, h) = (Uuid::new_v4().to_string(), team.to_string());
    send(
        state,
        tenant,
        keys,
        30852,
        &[
            &["d", &d],
            &["k", "osnova.highlight"],
            &["h", &h],
            &["set", "title", "a concern"],
            &["o", source],
            &["part", source, "b1"],
            &["quote", "kind of lost"],
            &["e", pin, "", "marked"],
        ],
    )
    .await
}

/// Done-when leg 2. One person in three teams: an open one and two private.
/// A private page is marked only from its own team; an open page from any;
/// a page the relay does not hold answers exactly as a private one does.
/// Mutation: drop the room check in `highlight_source_refusal` → the open
/// team's highlight of the private page lands → RED. Mutation: accept any
/// `Room::Inside` home whose team the signer is in → `other private` lands → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_highlight_is_read_by_no_one_who_cannot_open_its_source() {
    let state = state().await;
    let tenant = community(&state, "highlight-source-readers").await;
    let owner = Keys::generate();
    let open = create_team(&state, &tenant, &owner, &[]).await;
    let hiring = create_team(&state, &tenant, &owner, &[&["visibility", "private"]]).await;
    let leadership = create_team(&state, &tenant, &owner, &[&["visibility", "private"]]).await;
    let (private_page, _, private_save) = page(&state, &tenant, &owner, hiring).await;
    let (open_page, open_root, _) = page(&state, &tenant, &owner, open).await;

    let from_open = mark(&state, &tenant, &owner, open, &private_page, &private_save).await;
    coded(&from_open, READERS);
    coded(
        &mark(
            &state,
            &tenant,
            &owner,
            leadership,
            &private_page,
            &private_save,
        )
        .await,
        READERS,
    );
    // The control: the same highlight filed in the page's own team.
    accepted(
        &mark(
            &state,
            &tenant,
            &owner,
            hiring,
            &private_page,
            &private_save,
        )
        .await,
    );
    // An open page is marked from any team, pinned to its first record.
    accepted(&mark(&state, &tenant, &owner, leadership, &open_page, &open_root).await);
    accepted(&mark(&state, &tenant, &owner, open, &open_page, &open_root).await);
    // Nothing at the id: word for word the private page's refusal.
    let unknown = Uuid::new_v4().to_string();
    let missing = mark(&state, &tenant, &owner, open, &unknown, &private_save).await;
    let reason = |r: &Result<IngestResult, IngestError>| match r {
        Ok(ok) => ok.message.clone(),
        Err(e) => format!("{e:?}"),
    };
    assert_eq!(reason(&missing), reason(&from_open));
}

/// A highlight pins one of its source's saves: another page's save, or an
/// id the relay holds nothing at, is refused `bad-source`.
/// Mutation: skip the pin check → both land → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_highlight_pins_a_save_of_its_own_source() {
    let state = state().await;
    let tenant = community(&state, "highlight-source-pin").await;
    let owner = Keys::generate();
    let open = create_team(&state, &tenant, &owner, &[]).await;
    let (page_a, _, save_a) = page(&state, &tenant, &owner, open).await;
    let (page_b, _, _) = page(&state, &tenant, &owner, open).await;
    accepted(&mark(&state, &tenant, &owner, open, &page_a, &save_a).await);
    coded(
        &mark(&state, &tenant, &owner, open, &page_b, &save_a).await,
        "invalid: bad-source: a highlight pins a save of its source",
    );
    coded(
        &mark(&state, &tenant, &owner, open, &page_a, &"ab".repeat(32)).await,
        "invalid: bad-source: a highlight pins a save of its source",
    );
}
