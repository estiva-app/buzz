//! Postgres-backed tests for a `kind:1852` `op: move` (Estiva, SPEC §3.3): one
//! command takes files off one team's listing and puts them on another's,
//! both or neither, and a move refused under the teams' locks reaches the
//! mover and stores nothing.
//!
//! Each goes through `ingest_event`, the path a client's event takes, except
//! where a test needs the store step on its own.

use std::sync::Arc;

use buzz_core::TenantContext;
use nostr::{Event, EventBuilder, Keys, Kind, Tag};
use uuid::Uuid;

use crate::handlers::group_state_postgres_tests::{
    community, create_team, group_state_tags, state,
};
use crate::handlers::team_rules_postgres_tests::{accepted, new_file, refused, send};
use crate::state::AppState;

/// A signed event no other in the test shares an id with: one key signing
/// the same tags in the same second would otherwise sign one event twice.
fn signed(keys: &Keys, kind: u16, tags: &[&[&str]]) -> Event {
    EventBuilder::new(Kind::Custom(kind), Uuid::new_v4().to_string())
        .tags(tags.iter().map(|t| Tag::parse(t.iter().copied()).unwrap()))
        .sign_with_keys(keys)
        .expect("sign")
}

/// The `a` and `o` entries of a team's current listing.
async fn entries(state: &AppState, tenant: &TenantContext, team: Uuid) -> Vec<Vec<String>> {
    group_state_tags(state, tenant, team, 30890)
        .await
        .into_iter()
        .filter(|t| t[0] == "a" || t[0] == "o")
        .collect()
}

fn entry(tag: &str, value: &str) -> Vec<String> {
    vec![tag.to_string(), value.to_string()]
}

fn space(value: &str) -> Vec<String> {
    vec!["a".into(), value.into(), String::new(), "space".into()]
}

/// Whether the relay stored the event.
async fn stored(state: &AppState, tenant: &TenantContext, event: &nostr::Event) -> bool {
    state
        .db
        .get_event_by_id(buzz_db::Scope::Community(tenant.community()), event.id.as_bytes())
        .await
        .expect("read event")
        .is_some()
}

/// Two teams of one owner, and a topic, a space and a project on the first.
struct Teams {
    state: Arc<AppState>,
    tenant: TenantContext,
    owner: Keys,
    from: Uuid,
    to: Uuid,
    topic: String,
    space: String,
    project: String,
}

async fn teams(label: &str) -> Teams {
    let state = state().await;
    let tenant = community(&state, label).await;
    let owner = Keys::generate();
    let from = create_team(&state, &tenant, &owner, &[]).await;
    let to = create_team(&state, &tenant, &owner, &[]).await;
    let pk = owner.public_key().to_hex();
    let h = from.to_string();
    // Topics the relay holds, made in the source: a listing names only a
    // topic the relay holds (TEA-9).
    let mut topics = Vec::new();
    for title in ["topic", "space"] {
        let d = Uuid::new_v4().to_string();
        accepted(
            &send(
                &state,
                &tenant,
                &owner,
                30840,
                &[&["d", &d], &["h", &h], &["title", title]],
            )
            .await,
        );
        topics.push(format!("30840:{pk}:{d}"));
    }
    let (topic, space) = (topics[0].clone(), topics[1].clone());
    let project = new_file(&state, &tenant, &owner, 30850, &h).await;
    accepted(
        &send(
            &state,
            &tenant,
            &owner,
            1852,
            &[
                &["h", &h],
                &["op", "add"],
                &["a", &topic],
                &["a", &space, "", "space"],
                &["a", &project],
            ],
        )
        .await,
    );
    Teams {
        state,
        tenant,
        owner,
        from,
        to,
        topic,
        space,
        project,
    }
}

/// A move takes the named entries off the source and puts them on the
/// target in one command; a resend changes nothing; a move of a topic the
/// source does not list, of nothing the source lists, or of a space by
/// somebody off the team's roster is refused, stores nothing, and leaves
/// both listings as they were.
/// Mutations: drop `moved`'s topic check, its "lists none" check, or the
/// marks check → a refused move lands → RED; write only the target's state →
/// the source still lists the topic → RED; store a move as any other 1852 →
/// neither listing changes → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_move_changes_both_listings_in_one_command() {
    let Teams {
        state,
        tenant,
        owner,
        from,
        to,
        topic,
        space: marked,
        project,
    } = teams("folder-move").await;
    let (h, source) = (to.to_string(), from.to_string());
    let issue = new_file(&state, &tenant, &owner, 30851, &source).await;
    let issue = issue.rsplit(':').next().unwrap_or_default().to_string();

    let moving = signed(
        &owner,
        1852,
        &[
            &["h", &h],
            &["op", "move"],
            &["from", &source],
            &["a", &topic],
        ],
    );
    let result = crate::handlers::ingest::ingest_event(
        &state,
        &tenant,
        moving.clone(),
        crate::handlers::group_state_postgres_tests::http_auth(&owner),
    )
    .await;
    accepted(&result);
    assert!(stored(&state, &tenant, &moving).await);
    assert_eq!(
        entries(&state, &tenant, from).await,
        vec![space(&marked), entry("a", &project)]
    );
    assert_eq!(entries(&state, &tenant, to).await, vec![entry("a", &topic)]);

    // The same move again is a duplicate and changes nothing.
    let again = crate::handlers::ingest::ingest_event(
        &state,
        &tenant,
        moving,
        crate::handlers::group_state_postgres_tests::http_auth(&owner),
    )
    .await;
    assert!(again
        .as_ref()
        .is_ok_and(|r| r.accepted && r.message.starts_with("duplicate")));
    assert_eq!(entries(&state, &tenant, to).await, vec![entry("a", &topic)]);

    // A project and its issue: the issue is listed by being inside the
    // project, so only the target gains it.
    accepted(
        &send(
            &state,
            &tenant,
            &owner,
            1852,
            &[
                &["h", &h],
                &["op", "move"],
                &["from", &source],
                &["a", &project],
                &["o", &issue],
            ],
        )
        .await,
    );
    assert_eq!(entries(&state, &tenant, from).await, vec![space(&marked)]);
    let moved_in = vec![entry("a", &topic), entry("a", &project), entry("o", &issue)];
    assert_eq!(entries(&state, &tenant, to).await, moved_in);

    // Refused, each storing nothing: a topic the source no longer lists,
    // nothing the source lists, a space taken out by an outsider.
    let outsider = Keys::generate();
    for (keys, named, why) in [
        (&owner, ["a", topic.as_str()], "does not list"),
        (&owner, ["o", issue.as_str()], "lists none"),
        (&outsider, ["a", marked.as_str()], "only the team's members"),
    ] {
        let event = signed(
            keys,
            1852,
            &[&["h", &h], &["op", "move"], &["from", &source], &named],
        );
        let result = crate::handlers::ingest::ingest_event(
            &state,
            &tenant,
            event.clone(),
            crate::handlers::group_state_postgres_tests::http_auth(keys),
        )
        .await;
        refused(&result, why);
        assert!(!stored(&state, &tenant, &event).await, "{why}");
    }
    // A topic the source does not list, beside one it does: refused whole.
    let stray = signed(
        &owner,
        1852,
        &[
            &["h", &h],
            &["op", "move"],
            &["from", &source],
            &["a", &marked],
            &["a", &topic],
        ],
    );
    let result = crate::handlers::ingest::ingest_event(
        &state,
        &tenant,
        stray.clone(),
        crate::handlers::group_state_postgres_tests::http_auth(&owner),
    )
    .await;
    refused(&result, "does not list");
    assert!(!stored(&state, &tenant, &stray).await);
    assert_eq!(entries(&state, &tenant, from).await, vec![space(&marked)]);
    assert_eq!(entries(&state, &tenant, to).await, moved_in);
}

/// Two moves of one topic out of one team at once: exactly one lands, the
/// other is refused to its sender wherever it is caught (before it is stored
/// or under the teams' locks), and the topic ends on one list. A move whose
/// source changed after validation is refused by the store step itself and
/// stores nothing.
/// Mutation: drop the plan check in `persist_folder_move` → the stale move is
/// stored and both targets list the topic → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_move_refused_under_the_lock_reaches_the_mover_and_stores_nothing() {
    let Teams {
        state,
        tenant,
        owner,
        from,
        to,
        topic,
        ..
    } = teams("folder-move-race").await;
    let third = create_team(&state, &tenant, &owner, &[]).await;
    let source = from.to_string();
    let move_to = |team: Uuid| {
        signed(
            &owner,
            1852,
            &[
                &["h", &team.to_string()],
                &["op", "move"],
                &["from", &source],
                &["a", &topic],
            ],
        )
    };
    let (first, second) = (move_to(to), move_to(third));
    let auth = crate::handlers::group_state_postgres_tests::http_auth(&owner);
    let (a, b) = tokio::join!(
        crate::handlers::ingest::ingest_event(&state, &tenant, first.clone(), auth.clone()),
        crate::handlers::ingest::ingest_event(&state, &tenant, second.clone(), auth),
    );
    let landed = [&a, &b]
        .iter()
        .filter(|r| r.as_ref().is_ok_and(|r| r.accepted))
        .count();
    assert_eq!(landed, 1, "{:?} {:?}", a.is_ok(), b.is_ok());
    let (lost, lost_event) = if a.as_ref().is_ok_and(|r| r.accepted) {
        (&b, &second)
    } else {
        (&a, &first)
    };
    refused(lost, "does not list");
    assert!(!stored(&state, &tenant, lost_event).await);
    assert_eq!(listed_by(&state, &tenant, &[to, third], &topic).await, 1);
    assert!(!entries(&state, &tenant, from)
        .await
        .contains(&entry("a", &topic)));

    // The store step on its own: the source no longer lists the topic.
    let stale = signed(
        &owner,
        1852,
        &[
            &["h", &third.to_string()],
            &["op", "move"],
            &["from", &source],
            &["a", &topic],
        ],
    );
    let applied =
        crate::handlers::side_effects::persist_folder_move(&tenant, &stale, &state, from, third)
            .await;
    assert!(
        applied.as_ref().is_err_and(|e| matches!(
            e.downcast_ref::<buzz_db::DbError>(),
            Some(buzz_db::DbError::AccessDenied(reason)) if reason.contains("does not list")
        )),
        "{:?}",
        applied.map(|(_, inserted)| inserted)
    );
    assert!(!stored(&state, &tenant, &stale).await);
    assert_eq!(listed_by(&state, &tenant, &[to, third], &topic).await, 1);
}

/// A move names two different teams however its `from` is spelled, and a
/// topic named by its id must be listed by the source at its own address: an
/// address there with the id and another kind is not the topic, so it cannot
/// carry another team's topic onto a second list. Each is refused and stores
/// nothing.
/// Mutations: drop the `source == target` check → the move to itself is
/// accepted → RED; let a list name an address the relay holds nothing at →
/// the planted address is listed → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_move_names_two_teams_and_a_planted_address_of_a_topic() {
    let Teams {
        state,
        tenant,
        owner,
        from,
        to,
        project,
        ..
    } = teams("folder-move-alias").await;
    let (h, source) = (to.to_string(), from.to_string());
    let pk = owner.public_key().to_hex();
    // A topic this relay holds, listed by a third team.
    let elsewhere = create_team(&state, &tenant, &owner, &[]).await.to_string();
    let d = Uuid::new_v4().to_string();
    let theirs = format!("30840:{pk}:{d}");
    accepted(
        &send(
            &state,
            &tenant,
            &owner,
            30840,
            &[&["d", &d], &["h", &elsewhere], &["title", "bug"]],
        )
        .await,
    );
    accepted(
        &send(
            &state,
            &tenant,
            &owner,
            1852,
            &[&["h", &elsewhere], &["op", "add"], &["a", &theirs]],
        )
        .await,
    );
    // An address with the topic's id and another kind names no file the
    // relay holds, so it is not listed at all (PRI-10); the source does not
    // list the topic named by its id.
    let planted = format!("30851:{pk}:{d}");
    refused(
        &send(
            &state,
            &tenant,
            &owner,
            1852,
            &[&["h", &source], &["op", "add"], &["a", &planted]],
        )
        .await,
        "you may list only a file you can open",
    );

    // Out of the team that lists the project and back into it, `from`
    // upper-cased; then the project with the topic by its id, to the other
    // team.
    let (to_itself, carried) = (source.to_uppercase(), project.as_str());
    for (target, from_tag, named, why) in [
        (
            &source,
            to_itself.as_str(),
            vec![["a", carried]],
            "two different teams",
        ),
        (
            &h,
            source.as_str(),
            vec![["a", carried], ["o", d.as_str()]],
            "does not list",
        ),
    ] {
        let head = [["h", target.as_str()], ["op", "move"], ["from", from_tag]];
        let tags: Vec<&[&str]> = head.iter().chain(&named).map(|t| t.as_slice()).collect();
        let event = signed(&owner, 1852, &tags);
        let result = crate::handlers::ingest::ingest_event(
            &state,
            &tenant,
            event.clone(),
            crate::handlers::group_state_postgres_tests::http_auth(&owner),
        )
        .await;
        refused(&result, why);
        assert!(!stored(&state, &tenant, &event).await, "{why}");
    }
    assert_eq!(
        entries(&state, &tenant, to).await,
        Vec::<Vec<String>>::new()
    );
    assert!(entries(&state, &tenant, from)
        .await
        .contains(&entry("a", &project)));
}

/// How many of `teams` list `topic`.
async fn listed_by(state: &AppState, tenant: &TenantContext, teams: &[Uuid], topic: &str) -> usize {
    let mut count = 0;
    for team in teams {
        if entries(state, tenant, *team)
            .await
            .contains(&entry("a", topic))
        {
            count += 1;
        }
    }
    count
}
