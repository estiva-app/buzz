//! Postgres-backed tests for a highlight's sources (SPEC §3.3, §6.1; records
//! an-item-shows-its-source-as-marked-and-the-relay-refuses-one-its-readers-cannot-read,
//! amended 2026-12-09, and a-highlight-holds-its-sources-as-a-list-that-only-grows):
//! a highlight is accepted only in its file's own team, or from a file the
//! whole company reads; each passage pins a save of that file or names a
//! comment on it; and its list of passages only grows. Each goes through
//! `ingest_event`, the path a client's event takes.

use std::sync::Arc;

use buzz_core::TenantContext;
use nostr::Keys;
use uuid::Uuid;

use crate::handlers::group_state_postgres_tests::{community, create_team, state};
use crate::handlers::ingest::{IngestError, IngestResult};
use crate::handlers::team_rules_postgres_tests::{accepted, coded, send};
use crate::state::AppState;

const READERS: &str = "restricted: source-readers: ";
const BAD: &str = "invalid: bad-source: ";

/// A page in `team`: its id, its address, its first record's id and one save's id.
struct Page {
    d: String,
    address: String,
    root: String,
    save: String,
    team: Uuid,
}

/// Now in ms, late in the second and one later at each call, so a change
/// sorts after its first record and after the change before it.
fn ms() -> String {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed) % 90;
    nostr::Timestamp::now()
        .as_secs()
        .saturating_mul(1000)
        .saturating_add(900 + n)
        .to_string()
}

fn event_id(result: Result<IngestResult, IngestError>) -> String {
    accepted(&result);
    result.expect("stored").event_id
}

async fn page(state: &Arc<AppState>, tenant: &TenantContext, keys: &Keys, team: Uuid) -> Page {
    let (d, h) = (Uuid::new_v4().to_string(), team.to_string());
    let root = event_id(
        send(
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
        .await,
    );
    let address = format!("30842:{}:{d}", keys.public_key().to_hex());
    let body = r#"{"type":"doc","content":[{"type":"paragraph","id":"b1","content":[{"type":"text","text":"kind of lost"}]}]}"#;
    let save = event_id(
        send(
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
                &["ts", &ms()],
                &["prev", &root],
            ],
        )
        .await,
    );
    Page {
        d,
        address,
        root,
        save,
        team,
    }
}

fn text(pin: &str) -> String {
    format!(r#"{{"part":["b1"],"pin":"{pin}","quote":{{"start":"kind of lost"}}}}"#)
}

/// A highlight filed in `team`, made from the file `file` with `sources`.
async fn mark(
    state: &Arc<AppState>,
    tenant: &TenantContext,
    keys: &Keys,
    team: Uuid,
    file: &str,
    sources: &[String],
) -> (Result<IngestResult, IngestError>, String) {
    let d = Uuid::new_v4().to_string();
    let value = format!("[{}]", sources.join(","));
    let result = send(
        state,
        tenant,
        keys,
        30852,
        &[
            &["d", &d],
            &["k", "osnova.highlight"],
            &["h", &team.to_string()],
            &["set", "title", "a concern"],
            &["o", file],
            &["set", "sources", &value],
        ],
    )
    .await;
    (result, format!("30852:{}:{d}", keys.public_key().to_hex()))
}

/// Done-when leg 2. One person in three teams: an open one and two private.
/// A private page is marked only from its own team; an open page from any;
/// a page the relay does not hold, or one whose team was deleted, answers
/// exactly as a private one does.
/// Mutation: drop the room check in `highlight_source_refusal` → the open
/// team's highlight of the private page lands → RED. Mutation: let
/// `room_of`'s ChannelNotFound through → "channel not found" → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_highlight_is_read_by_no_one_who_cannot_open_its_source() {
    let state = state().await;
    let tenant = community(&state, "highlight-source-readers").await;
    let owner = Keys::generate();
    let open = create_team(&state, &tenant, &owner, &[]).await;
    let hiring = create_team(&state, &tenant, &owner, &[&["visibility", "private"]]).await;
    let leadership = create_team(&state, &tenant, &owner, &[&["visibility", "private"]]).await;
    let private = page(&state, &tenant, &owner, hiring).await;
    let public = page(&state, &tenant, &owner, open).await;
    let from = |p: &Page| vec![text(&p.save)];

    let (from_open, _) = mark(&state, &tenant, &owner, open, &private.d, &from(&private)).await;
    coded(&from_open, READERS);
    coded(
        &mark(
            &state,
            &tenant,
            &owner,
            leadership,
            &private.d,
            &from(&private),
        )
        .await
        .0,
        READERS,
    );
    // The control: the same highlight filed in the page's own team.
    accepted(
        &mark(
            &state,
            &tenant,
            &owner,
            private.team,
            &private.d,
            &from(&private),
        )
        .await
        .0,
    );
    // An open page is marked from any team, pinned to its first record.
    accepted(
        &mark(
            &state,
            &tenant,
            &owner,
            leadership,
            &public.d,
            &[text(&public.root)],
        )
        .await
        .0,
    );
    // A page on a private team's front is read by the whole company too.
    // Mutation: treat a front as an inside (`room != Room::Open`) → RED.
    let front = crate::handlers::side_effects::pair_front(&tenant, &state, hiring)
        .await
        .expect("front");
    let shown = page(&state, &tenant, &owner, front).await;
    accepted(
        &mark(
            &state,
            &tenant,
            &owner,
            leadership,
            &shown.d,
            &[text(&shown.save)],
        )
        .await
        .0,
    );
    let reason = |r: &Result<IngestResult, IngestError>| match r {
        Ok(ok) => ok.message.clone(),
        Err(e) => format!("{e:?}"),
    };
    // Nothing at the id: word for word the private page's refusal.
    let unknown = Uuid::new_v4().to_string();
    let (missing, _) = mark(&state, &tenant, &owner, open, &unknown, &from(&private)).await;
    assert_eq!(reason(&missing), reason(&from_open));
    // A page whose team was deleted answers the same: no team id, no existence.
    let gone_team = create_team(&state, &tenant, &owner, &[]).await;
    let gone = page(&state, &tenant, &owner, gone_team).await;
    assert!(state
        .db
        .soft_delete_channel(buzz_db::Scope::Channel(tenant.community(), gone_team))
        .await
        .expect("delete team"));
    let (deleted, _) = mark(&state, &tenant, &owner, open, &gone.d, &from(&gone)).await;
    assert_eq!(reason(&deleted), reason(&from_open));
}

/// Each passage is in the highlight's file: a text passage pins one of its
/// saves (its first record or a change of its text, never its title or
/// another page's save), a comment passage names a comment on it.
/// Mutation: skip the pin check → the other page's save lands → RED.
/// Mutation: drop the `description` test → the title change lands → RED.
/// Mutation: drop the comment's root test → the other page's comment lands → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn every_passage_is_in_the_highlights_file() {
    let state = state().await;
    let tenant = community(&state, "highlight-source-pin").await;
    let owner = Keys::generate();
    let open = create_team(&state, &tenant, &owner, &[]).await;
    let a = page(&state, &tenant, &owner, open).await;
    let b = page(&state, &tenant, &owner, open).await;
    let h = open.to_string();
    let renamed = event_id(
        send(
            &state,
            &tenant,
            &owner,
            1851,
            &[
                &["a", &a.address],
                &["field", "title"],
                &["value", "renamed"],
                &["h", &h],
                &["ts", &ms()],
                &["prev", &a.root],
            ],
        )
        .await,
    );
    let comment_on = |p: &Page| {
        let address = p.address.clone();
        let h = h.clone();
        let owner = owner.clone();
        let (state, tenant) = (state.clone(), tenant.clone());
        async move {
            event_id(
                send(
                    &state,
                    &tenant,
                    &owner,
                    1111,
                    &[
                        &["A", &address],
                        &["K", "30842"],
                        &["a", &address],
                        &["k", "30842"],
                        &["h", &h],
                    ],
                )
                .await,
            )
        }
    };
    let note_a = comment_on(&a).await;
    let note_b = comment_on(&b).await;
    let comment = |id: &str| format!(r#"{{"comment":"{id}","quote":{{"start":"agreed"}}}}"#);
    // A reply whose root is page B and whose parent is page A is not a
    // comment on A. Mutation: accept the lowercase `a` → RED.
    let parent_only = event_id(
        send(
            &state,
            &tenant,
            &owner,
            1111,
            &[
                &["A", &b.address],
                &["K", "30842"],
                &["a", &a.address],
                &["k", "30842"],
                &["h", &h],
            ],
        )
        .await,
    );
    // A comment on page A filed in a private team: the open team's readers
    // cannot read it. Mutation: drop the comment's readers check → RED.
    let private = create_team(&state, &tenant, &owner, &[&["visibility", "private"]]).await;
    let hidden = event_id(
        send(
            &state,
            &tenant,
            &owner,
            1111,
            &[
                &["A", &a.address],
                &["K", "30842"],
                &["a", &a.address],
                &["k", "30842"],
                &["h", &private.to_string()],
            ],
        )
        .await,
    );
    coded(
        &mark(&state, &tenant, &owner, open, &a.d, &[comment(&hidden)])
            .await
            .0,
        "restricted: source-readers: ",
    );
    // A highlight holding a comment its author later deletes still grows.
    // Mutation: look the passages up without deleted rows → RED.
    let gone = comment_on(&a).await;
    let (kept, kept_at) = mark(&state, &tenant, &owner, open, &a.d, &[comment(&gone)]).await;
    let kept = event_id(kept);
    accepted(
        &send(
            &state,
            &tenant,
            &owner,
            5,
            &[&["e", &gone], &["k", "1111"], &["h", &h]],
        )
        .await,
    );
    let value = format!("[{},{}]", comment(&gone), text(&a.save));
    accepted(
        &send(
            &state,
            &tenant,
            &owner,
            1851,
            &[
                &["a", &kept_at],
                &["field", "sources"],
                &["value", &value],
                &["h", &h],
                &["ts", &ms()],
                &["prev", &kept],
            ],
        )
        .await,
    );

    // The page's text and a comment on it, in one highlight.
    accepted(
        &mark(
            &state,
            &tenant,
            &owner,
            open,
            &a.d,
            &[text(&a.save), comment(&note_a)],
        )
        .await
        .0,
    );
    for (name, sources) in [
        ("another page's save", vec![text(&b.save)]),
        ("a title change", vec![text(&renamed)]),
        ("nothing at the id", vec![text(&"ab".repeat(32))]),
        // Mutation: drop the kind test on a text passage's pin → RED.
        ("a comment pinned as a save", vec![text(&note_a)]),
        (
            "a reply whose root is another page",
            vec![comment(&parent_only)],
        ),
        (
            "another page's comment",
            vec![text(&a.save), comment(&note_b)],
        ),
    ] {
        let (result, _) = mark(&state, &tenant, &owner, open, &a.d, &sources).await;
        let said = match &result {
            Ok(ok) => format!("accepted={} {}", ok.accepted, ok.message),
            Err(e) => format!("{e:?}"),
        };
        assert!(
            matches!(&result, Err(IngestError::Rejected(r)) if r.starts_with(BAD)),
            "{name}: {said}"
        );
    }
}

/// A passage is added by writing the list again with it at the end; a
/// change that drops one, or adds one from another page, is refused, and a
/// highlight made without sources never gains them.
/// Mutation: skip `sources_change_refusal` in buzz-db → the dropped list lands
/// → RED. Mutation: skip the relay's change check → the other page's passage
/// lands → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_highlights_passages_only_grow() {
    let state = state().await;
    let tenant = community(&state, "highlight-source-grow").await;
    let owner = Keys::generate();
    let open = create_team(&state, &tenant, &owner, &[]).await;
    let a = page(&state, &tenant, &owner, open).await;
    let b = page(&state, &tenant, &owner, open).await;
    let h = open.to_string();
    let (made, highlight) = mark(&state, &tenant, &owner, open, &a.d, &[text(&a.save)]).await;
    let first = event_id(made);
    let set = |prev: String, sources: Vec<String>| {
        let (state, tenant, owner) = (state.clone(), tenant.clone(), owner.clone());
        let (highlight, h) = (highlight.clone(), h.clone());
        async move {
            let value = format!("[{}]", sources.join(","));
            send(
                &state,
                &tenant,
                &owner,
                1851,
                &[
                    &["a", &highlight],
                    &["field", "sources"],
                    &["value", &value],
                    &["h", &h],
                    &["ts", &ms()],
                    &["prev", &prev],
                ],
            )
            .await
        }
    };
    let grown = event_id(set(first.clone(), vec![text(&a.save), text(&a.root)]).await);
    coded(&set(grown.clone(), vec![text(&a.root)]).await, BAD);
    coded(
        &set(
            grown.clone(),
            vec![text(&a.save), text(&a.root), text(&b.save)],
        )
        .await,
        BAD,
    );
    let grew = vec![text(&a.save), text(&a.root), text(&a.save)];
    let last = event_id(set(grown, grew.clone()).await);
    let (pk, d) = (
        owner.public_key().to_hex(),
        highlight.rsplit(':').next().unwrap_or_default().to_string(),
    );
    let more = format!(
        "[{}]",
        [grew.clone(), vec![text(&a.root)]].concat().join(",")
    );

    // A change naming the field with no value would empty the list.
    coded(
        &send(
            &state,
            &tenant,
            &owner,
            1851,
            &[
                &["a", &highlight],
                &["field", "sources"],
                &["h", &h],
                &["ts", &ms()],
                &["prev", &last],
            ],
        )
        .await,
        BAD,
    );
    // Without its `prev`, a change could not tell it lost a race (§6.2).
    assert!(
        send(
            &state,
            &tenant,
            &owner,
            1851,
            &[
                &["a", &highlight],
                &["field", "sources"],
                &["value", &more],
                &["h", &h],
                &["ts", &ms()]
            ]
        )
        .await
        .is_err(),
        "a sources change with no prev"
    );
    // A change filed in another team names no file it can see, and is told
    // nothing about its passages. Mutation: drop the team test in the
    // relay's change check → bad-source → RED.
    let elsewhere = create_team(&state, &tenant, &owner, &[]).await.to_string();
    let wrong_pin = format!(
        "[{}]",
        [grew.clone(), vec![text(&"ab".repeat(32))]]
            .concat()
            .join(",")
    );
    let refused = send(
        &state,
        &tenant,
        &owner,
        1851,
        &[
            &["a", &highlight],
            &["field", "sources"],
            &["value", &wrong_pin],
            &["h", &elsewhere],
            &["ts", &ms()],
            &["prev", &last],
        ],
    )
    .await;
    assert!(
        matches!(&refused, Err(IngestError::Rejected(r)) if !r.starts_with(BAD)),
        "another team's change: {:?}",
        refused.as_ref().err()
    );

    // Converted to an issue, its sources still only grow, in the same file.
    // Mutation: decide the checks by the address a change names → RED.
    accepted(&send(&state, &tenant, &owner, 30851, &[&["d", &d], &["h", &h]]).await);
    let issue = format!("30851:{pk}:{d}");
    accepted(
        &send(
            &state,
            &tenant,
            &owner,
            1851,
            &[
                &["a", &highlight],
                &["field", "form"],
                &["value", &issue],
                &["h", &h],
                &["ts", &ms()],
                &["prev", &first],
            ],
        )
        .await,
    );
    let dropped = format!("[{}]", text(&a.root));
    let foreign = format!(
        "[{}]",
        [grew.clone(), vec![text(&b.save)]].concat().join(",")
    );
    for value in [&dropped, &foreign] {
        coded(
            &send(
                &state,
                &tenant,
                &owner,
                1851,
                &[
                    &["a", &issue],
                    &["field", "sources"],
                    &["value", value],
                    &["h", &h],
                    &["ts", &ms()],
                    &["prev", &last],
                ],
            )
            .await,
            BAD,
        );
    }
    accepted(
        &send(
            &state,
            &tenant,
            &owner,
            1851,
            &[
                &["a", &issue],
                &["field", "sources"],
                &["value", &more],
                &["h", &h],
                &["ts", &ms()],
                &["prev", &last],
            ],
        )
        .await,
    );

    // A highlight made without sources never gains them.
    let d = Uuid::new_v4().to_string();
    let plain = event_id(
        send(
            &state,
            &tenant,
            &owner,
            30852,
            &[
                &["d", &d],
                &["k", "osnova.highlight"],
                &["h", &h],
                &["set", "title", "plain"],
            ],
        )
        .await,
    );
    let plain_address = format!("30852:{}:{d}", owner.public_key().to_hex());
    let value = format!("[{}]", text(&a.save));
    coded(
        &send(
            &state,
            &tenant,
            &owner,
            1851,
            &[
                &["a", &plain_address],
                &["field", "sources"],
                &["value", &value],
                &["h", &h],
                &["ts", &ms()],
                &["prev", &plain],
            ],
        )
        .await,
        BAD,
    );
}
