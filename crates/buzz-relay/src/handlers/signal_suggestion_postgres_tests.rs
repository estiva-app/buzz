//! Postgres-backed tests for a suggestion that a project list a signal (SPEC
//! §6.14, §6.16; record
//! an-app-that-uses-a-signal-lists-it-on-its-own-file-and-the-add-counts-for-that-files-readers):
//! it is accepted only where everyone who reads the project reads the signal,
//! and the person who said "not for this project" can take it back by
//! deleting their own answer. Each goes through `ingest_event`, the path a
//! client's event takes.

use std::sync::Arc;

use buzz_core::TenantContext;
use nostr::Keys;
use uuid::Uuid;

use crate::handlers::group_state_postgres_tests::{community, create_team, state};
use crate::handlers::ingest::{IngestError, IngestResult};
use crate::handlers::team_rules_postgres_tests::{accepted, coded, send};
use crate::state::AppState;

const READERS: &str = "restricted: source-readers: ";

fn event_id(result: Result<IngestResult, IngestError>) -> String {
    accepted(&result);
    result.expect("stored").event_id
}

/// A file of `kind` filed in `team`; its id and address.
async fn file(
    state: &Arc<AppState>,
    tenant: &TenantContext,
    keys: &Keys,
    kind: u16,
    team: Uuid,
    extra: &[&[&str]],
) -> (String, String) {
    let (d, h) = (Uuid::new_v4().to_string(), team.to_string());
    let (d_tag, h_tag) = (["d", d.as_str()], ["h", h.as_str()]);
    let mut tags: Vec<&[&str]> = vec![&d_tag, &h_tag];
    tags.extend_from_slice(extra);
    accepted(&send(state, tenant, keys, kind, &tags).await);
    let address = format!("{kind}:{}:{d}", keys.public_key().to_hex());
    (d, address)
}

async fn signal(state: &Arc<AppState>, tenant: &TenantContext, keys: &Keys, team: Uuid) -> String {
    file(
        state,
        tenant,
        keys,
        30852,
        team,
        &[&["k", "osnova.highlight"], &["set", "title", "a concern"]],
    )
    .await
    .0
}

/// Claude's suggestion that the project at `project` (`d` `id`, in `team`)
/// list the signal `listed`.
async fn suggest(
    state: &Arc<AppState>,
    tenant: &TenantContext,
    keys: &Keys,
    (id, project, team): (&str, &str, Uuid),
    listed: &str,
) -> Result<IngestResult, IngestError> {
    let field = format!("lists:{listed}");
    send(
        state,
        tenant,
        keys,
        1853,
        &[
            &["a", project],
            &["O", id],
            &["K", "osnova.project"],
            &["h", &team.to_string()],
            &["set", &field, "true"],
            &["o", listed],
        ],
    )
    .await
}

/// Done-when leg 4 (Miky, 10 Dec kickoff): a signal is suggested to a project
/// only when everyone who reads the project can read the signal's page.
/// Mutation: drop the call to `listed_file_readers_refusal` → the open
/// project's suggestion of the private signal lands → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_signal_is_suggested_only_where_every_reader_of_the_project_reads_it() {
    let state = state().await;
    let tenant = community(&state, "signal-suggestion-readers").await;
    let owner = Keys::generate();
    let open = create_team(&state, &tenant, &owner, &[]).await;
    let hiring = create_team(&state, &tenant, &owner, &[&["visibility", "private"]]).await;
    let leadership = create_team(&state, &tenant, &owner, &[&["visibility", "private"]]).await;
    let project = |team| file(&state, &tenant, &owner, 30850, team, &[&["name", "Launch"]]);
    let (open_id, open_project) = project(open).await;
    let (hiring_id, hiring_project) = project(hiring).await;
    let (lead_id, lead_project) = project(leadership).await;
    let private_signal = signal(&state, &tenant, &owner, hiring).await;
    let open_signal = signal(&state, &tenant, &owner, open).await;

    // A private team's signal offered to an open project, or to another
    // private team's, would show its words to people who cannot read it.
    let refused = suggest(
        &state,
        &tenant,
        &owner,
        (&open_id, &open_project, open),
        &private_signal,
    )
    .await;
    coded(&refused, READERS);
    coded(
        &suggest(
            &state,
            &tenant,
            &owner,
            (&lead_id, &lead_project, leadership),
            &private_signal,
        )
        .await,
        READERS,
    );
    // The controls: the same signal to its own team's project, and an open
    // team's signal to a private project.
    accepted(
        &suggest(
            &state,
            &tenant,
            &owner,
            (&hiring_id, &hiring_project, hiring),
            &private_signal,
        )
        .await,
    );
    accepted(
        &suggest(
            &state,
            &tenant,
            &owner,
            (&lead_id, &lead_project, leadership),
            &open_signal,
        )
        .await,
    );
    // Every `lists:` answer is checked, not only the first: an open signal
    // first and the private one second is refused as the private one alone.
    // Mutation (/land of buzz#91): check only the first `set lists:` tag →
    // this suggestion lands → RED.
    let (open_field, private_field) = (
        format!("lists:{open_signal}"),
        format!("lists:{private_signal}"),
    );
    let open_h = open.to_string();
    coded(
        &send(
            &state,
            &tenant,
            &owner,
            1853,
            &[
                &["a", &open_project],
                &["O", &open_id],
                &["K", "osnova.project"],
                &["h", &open_h],
                &["set", &open_field, "true"],
                &["set", &private_field, "true"],
                &["o", &open_signal],
            ],
        )
        .await,
        READERS,
    );
    // A signal the relay does not hold answers word for word as a private one.
    let unknown = Uuid::new_v4().to_string();
    let missing = suggest(
        &state,
        &tenant,
        &owner,
        (&open_id, &open_project, open),
        &unknown,
    )
    .await;
    let reason = |r: &Result<IngestResult, IngestError>| match r {
        Ok(ok) => ok.message.clone(),
        Err(e) => format!("{e:?}"),
    };
    assert_eq!(reason(&missing), reason(&refused));
}

/// A person's Add is checked as Claude's suggestion is (Miky, 10 Dec, /land
/// of HIGH-6): a project lists only a signal everyone who reads it can read.
/// Taking one off (`value false`) is never refused, so a list can always be
/// emptied. Mutation: drop `project_add` from the rule → the open project's
/// Add of the private signal lands → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_project_adds_only_a_signal_every_reader_of_it_reads() {
    let state = state().await;
    let tenant = community(&state, "signal-add-readers").await;
    let owner = Keys::generate();
    let open = create_team(&state, &tenant, &owner, &[]).await;
    let hiring = create_team(&state, &tenant, &owner, &[&["visibility", "private"]]).await;
    let (d, h) = (Uuid::new_v4().to_string(), open.to_string());
    let root = event_id(
        send(
            &state,
            &tenant,
            &owner,
            30850,
            &[&["d", &d], &["h", &h], &["name", "Launch"]],
        )
        .await,
    );
    let project = format!("30850:{}:{d}", owner.public_key().to_hex());
    let private_signal = signal(&state, &tenant, &owner, hiring).await;
    let open_signal = signal(&state, &tenant, &owner, open).await;
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_millis()
        .to_string();
    // The last row leaves out `K`, which a change may: the project is the file
    // it names, so the check still holds. Its own signal, so it follows no
    // entry and only the readers check can refuse it.
    let other_private = signal(&state, &tenant, &owner, hiring).await;
    for (listed, value, refused, said_type) in [
        (&private_signal, "true", true, true),
        (&open_signal, "true", false, true),
        (&private_signal, "false", false, true),
        (&other_private, "true", true, false),
    ] {
        let field = format!("lists:{listed}");
        let owned: Vec<[&str; 2]> = [
            ["a", project.as_str()],
            ["O", d.as_str()],
            ["h", h.as_str()],
            ["field", field.as_str()],
            ["value", value],
            ["o", listed.as_str()],
            ["ts", ts.as_str()],
            ["prev", root.as_str()],
            ["K", "osnova.project"],
        ]
        .into_iter()
        .filter(|t| said_type || t[0] != "K")
        .collect();
        let tags: Vec<&[&str]> = owned.iter().map(|t| t.as_slice()).collect();
        let result = send(&state, &tenant, &owner, 1851, &tags).await;
        if refused {
            coded(&result, READERS);
        } else {
            accepted(&result);
        }
    }
}

/// An issue made from a To-do lists it, as a project does (HIGH-7; record
/// a-file-made-from-a-signal-lists-it-and-the-using-file-keeps-its-answer-beside-its-add):
/// the issue's entry is checked for readers as a project's is, before its
/// title carries the To-do's words. Mutation: check only `30850:` → the open
/// issue's entry listing the private To-do lands → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn an_issue_lists_only_a_signal_every_reader_of_it_reads() {
    let state = state().await;
    let tenant = community(&state, "signal-issue-readers").await;
    let owner = Keys::generate();
    let open = create_team(&state, &tenant, &owner, &[]).await;
    let hiring = create_team(&state, &tenant, &owner, &[&["visibility", "private"]]).await;
    let (d, h) = (Uuid::new_v4().to_string(), open.to_string());
    // Its first record has no words yet: the title comes after the entry.
    let root = event_id(
        send(
            &state,
            &tenant,
            &owner,
            30851,
            &[&["d", &d], &["title", ""], &["h", &h]],
        )
        .await,
    );
    let issue = format!("30851:{}:{d}", owner.public_key().to_hex());
    let private_todo = signal(&state, &tenant, &owner, hiring).await;
    let open_todo = signal(&state, &tenant, &owner, open).await;
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_millis()
        .to_string();
    for (listed, value, refused) in [
        (&private_todo, "true", true),
        (&open_todo, "true", false),
        (&private_todo, "false", false),
    ] {
        let field = format!("lists:{listed}");
        let tags: [&[&str]; 8] = [
            &["a", issue.as_str()],
            &["O", d.as_str()],
            &["h", h.as_str()],
            &["field", field.as_str()],
            &["value", value],
            &["o", listed.as_str()],
            &["ts", ts.as_str()],
            &["prev", root.as_str()],
        ];
        let result = send(&state, &tenant, &owner, 1851, &tags).await;
        if refused {
            coded(&result, READERS);
        } else {
            accepted(&result);
        }
    }
    // The same add is checked when an empty `a` comes before the issue's,
    // and when it sets `lists:<d>` rather than naming it in `field`.
    let field = format!("lists:{private_todo}");
    let empty_a_first: [&[&str]; 9] = [
        &["a", ""],
        &["a", issue.as_str()],
        &["O", d.as_str()],
        &["h", h.as_str()],
        &["field", field.as_str()],
        &["value", "true"],
        &["o", private_todo.as_str()],
        &["ts", ts.as_str()],
        &["prev", root.as_str()],
    ];
    coded(
        &send(&state, &tenant, &owner, 1851, &empty_a_first).await,
        READERS,
    );
    let by_set: [&[&str]; 5] = [
        &["a", issue.as_str()],
        &["O", d.as_str()],
        &["h", h.as_str()],
        &["set", field.as_str(), "true", root.as_str()],
        &["ts", ts.as_str()],
    ];
    coded(&send(&state, &tenant, &owner, 1851, &by_set).await, READERS);
}

/// Undo after ✕ (Miky, 10 Dec kickoff): the person deletes their own
/// "not for this project", and the relay takes it.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_no_to_a_suggestion_is_taken_back_by_deleting_it() {
    let state = state().await;
    let tenant = community(&state, "signal-suggestion-undo").await;
    let owner = Keys::generate();
    let open = create_team(&state, &tenant, &owner, &[]).await;
    let (id, project) = file(&state, &tenant, &owner, 30850, open, &[&["name", "Launch"]]).await;
    let listed = signal(&state, &tenant, &owner, open).await;
    let offer = event_id(suggest(&state, &tenant, &owner, (&id, &project, open), &listed).await);
    let h = open.to_string();
    let no = event_id(
        send(
            &state,
            &tenant,
            &owner,
            9101,
            &[
                &["t", "suggestion"],
                &["action", "declined"],
                &["e", &offer],
                &["h", &h],
            ],
        )
        .await,
    );
    accepted(
        &send(
            &state,
            &tenant,
            &owner,
            5,
            &[&["e", &no], &["k", "9101"], &["h", &h]],
        )
        .await,
    );
}
