//! Postgres-backed tests for a team's rules (Estiva, SPEC §3.3, §11.8): only
//! `P` sets `follow:<P>`, only a team's members add someone to it, and only
//! its members give, change or take away the `space` role on its listing,
//! which the relay copies onto the `kind:30890`.
//!
//! Each goes through `ingest_event`, the path a client's event takes.

use std::sync::Arc;

use buzz_core::TenantContext;
use nostr::{Event, EventBuilder, Keys, Kind, Tag};
use uuid::Uuid;

use crate::handlers::group_state_postgres_tests::{
    community, create_channel, create_team, group_state_tags, http_auth, start_listing, state,
};
use crate::handlers::ingest::{ingest_event, IngestError, IngestResult};
use crate::state::AppState;

pub(crate) fn signed(keys: &Keys, kind: u16, tags: &[&[&str]]) -> Event {
    EventBuilder::new(Kind::Custom(kind), "")
        .tags(tags.iter().map(|t| Tag::parse(t.iter().copied()).unwrap()))
        .allow_self_tagging()
        .sign_with_keys(keys)
        .expect("sign")
}

pub(crate) async fn send(
    state: &Arc<AppState>,
    tenant: &TenantContext,
    keys: &Keys,
    kind: u16,
    tags: &[&[&str]],
) -> Result<IngestResult, IngestError> {
    ingest_event(state, tenant, signed(keys, kind, tags), http_auth(keys)).await
}

pub(crate) fn refused(result: &Result<IngestResult, IngestError>, want: &str) {
    match result {
        Ok(ok) => assert!(!ok.accepted && ok.message.contains(want), "{}", ok.message),
        Err(error) => assert!(format!("{error:?}").contains(want), "{error:?}"),
    }
}

pub(crate) fn accepted(result: &Result<IngestResult, IngestError>) {
    match result {
        Ok(ok) => assert!(ok.accepted, "{}", ok.message),
        Err(error) => panic!("refused: {error:?}"),
    }
}

/// A team, its owner, and a person on nobody's roster.
async fn team(label: &str) -> (Arc<AppState>, TenantContext, Keys, Keys, Uuid) {
    let state = state().await;
    let tenant = community(&state, label).await;
    let (owner, outsider) = (Keys::generate(), Keys::generate());
    let team = create_team(&state, &tenant, &owner, &[]).await;
    (state, tenant, owner, outsider, team)
}

/// An add goes into a team only: its own owner adding someone to a DM or to
/// a group with no listing is refused, and the same add is accepted once the
/// group holds its listing.
/// Mutation: drop the team check in `validate_put_user` → the DM and the
/// plain group take the add → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn an_add_goes_into_a_team_only() {
    let state = state().await;
    let tenant = community(&state, "team-only-add").await;
    let owner = Keys::generate();
    let person = Keys::generate().public_key().to_hex();
    let (group, dm) = (
        create_channel(&state, &tenant, &owner, &[]).await,
        create_channel(&state, &tenant, &owner, &[]).await,
    );
    sqlx::query("UPDATE channels SET channel_type = 'dm' WHERE id = $1")
        .bind(dm)
        .execute(state.db.pool())
        .await
        .expect("retype as a DM");
    let add = |channel: Uuid| {
        let h = channel.to_string();
        let owner = &owner;
        let (state, tenant, person) = (&state, &tenant, &person);
        async move { send(state, tenant, owner, 9000, &[&["h", &h], &["p", person]]).await }
    };

    refused(&add(dm).await, "not a team");
    refused(&add(group).await, "not a team");
    start_listing(&state, &tenant, &owner, group).await;
    accepted(&add(group).await);
}

/// QA-2 cannot set QA-1's level on a topic or on a team's chat, and QA-1 sets
/// its own; a value other than all, important or empty is refused.
/// Mutations: drop the ingest check → the other person's level lands → RED;
/// compare against `p` instead of the signer → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn only_p_sets_follow_p() {
    let (state, tenant, owner, outsider, team) = team("follow-own").await;
    let h = team.to_string();
    let topic = format!("30840:{}:{}", owner.public_key().to_hex(), Uuid::new_v4());
    let chat = format!("39000:{}:{h}", owner.public_key().to_hex());
    let me = outsider.public_key().to_hex();
    let other = owner.public_key().to_hex();
    // (place, whose level, value, the refusal or None)
    for (place, who, value, refusal) in [
        (&topic, &other, "important", Some("only the person")),
        (&chat, &other, "all", Some("only the person")),
        (&topic, &me, "none", Some("all, important or empty")),
        (&topic, &me, "important", None),
        (&chat, &me, "all", None),
        (&topic, &me, "", None),
    ] {
        let field = format!("follow:{who}");
        let tags: [&[&str]; 5] = [
            &["a", place],
            &["field", &field],
            &["value", value],
            &["h", &h],
            &["p", who],
        ];
        let result = send(&state, &tenant, &outsider, 1851, &tags).await;
        match refusal {
            Some(want) => refused(&result, want),
            None => accepted(&result),
        }
    }
}

/// Somebody not in a team cannot add anyone to it; once they join, they can.
/// Mutation: let a non-member add where joining gives `member` (Buzz) → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn only_a_member_adds_someone() {
    let (state, tenant, _owner, outsider, team) = team("member-adds").await;
    let h = team.to_string();
    let person = Keys::generate().public_key().to_hex();
    let add = [["h", h.as_str()], ["p", person.as_str()]];
    let add: Vec<&[&str]> = add.iter().map(|t| t.as_slice()).collect();

    refused(
        &send(&state, &tenant, &outsider, 9000, &add).await,
        "only members",
    );
    accepted(&send(&state, &tenant, &outsider, 9021, &[&["h", &h]]).await);
    accepted(&send(&state, &tenant, &outsider, 9000, &add).await);
    let roster = group_state_tags(&state, &tenant, team, 39002).await;
    assert!(
        roster.iter().any(|t| t[0] == "p" && t[1] == person),
        "{roster:?}"
    );
}

/// Marking, unmarking and removing a space take a member; filing a plain entry
/// does not. The listing keeps the role in its fourth element, an `add`
/// without it unmarks, and the `o` form of a listed `a` is the same entry.
/// Mutations: skip the member check → the outsider's mark lands → RED; drop
/// the role when copying → no `space` on the 30890 → RED; treat `o` and `a`
/// as two entries → two entries → RED; fold an `a` with an `o` by its `d`
/// alone → the planted addresses absorb the add and go with the remove → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn only_members_mark_and_the_listing_keeps_the_mark() {
    let (state, tenant, owner, outsider, team) = team("space-mark").await;
    let h = team.to_string();
    let d = Uuid::new_v4().to_string();
    let topic = format!("30840:{}:{d}", owner.public_key().to_hex());
    let other = format!("30840:{}:{}", owner.public_key().to_hex(), Uuid::new_v4());
    let listing = || async { group_state_tags(&state, &tenant, team, 30890).await };
    let entries = |tags: Vec<Vec<String>>| -> Vec<Vec<String>> {
        tags.into_iter()
            .filter(|t| t[0] == "a" || t[0] == "o")
            .collect()
    };

    // The topic exists, so its id is held at its address; the owner starts
    // the listing, as a Folder's owner does.
    accepted(
        &send(
            &state,
            &tenant,
            &owner,
            30840,
            &[&["d", &d], &["h", &h], &["title", "spec"]],
        )
        .await,
    );
    accepted(
        &send(
            &state,
            &tenant,
            &owner,
            1852,
            &[&["h", &h], &["op", "add"], &["a", &topic]],
        )
        .await,
    );

    // An outsider files a plain entry, but cannot mark one.
    accepted(
        &send(
            &state,
            &tenant,
            &outsider,
            1852,
            &[&["h", &h], &["op", "add"], &["a", &other]],
        )
        .await,
    );
    refused(
        &send(
            &state,
            &tenant,
            &outsider,
            1852,
            &[&["h", &h], &["op", "add"], &["a", &topic, "", "space"]],
        )
        .await,
        "only the team's members",
    );
    refused(
        &send(
            &state,
            &tenant,
            &owner,
            1852,
            &[&["h", &h], &["op", "add"], &["a", &topic, "", "pinned"]],
        )
        .await,
        "only role is space",
    );

    // The owner marks it; the listing keeps the role.
    accepted(
        &send(
            &state,
            &tenant,
            &owner,
            1852,
            &[&["h", &h], &["op", "add"], &["a", &topic, "", "space"]],
        )
        .await,
    );
    assert_eq!(
        entries(listing().await),
        vec![
            vec![
                "a".to_string(),
                topic.clone(),
                String::new(),
                "space".into()
            ],
            vec!["a".to_string(), other.clone()],
        ]
    );

    // An outsider cannot unmark it, by either form, nor take it off the list.
    let h_tag = ["h", h.as_str()];
    for tags in [
        vec![vec!["op", "add"], vec!["a", &topic]],
        vec![vec!["op", "add"], vec!["o", &d]],
        vec![vec!["op", "remove"], vec!["o", &d]],
        vec![vec!["op", "set"], vec!["a", &other]],
    ] {
        let mut all: Vec<&[&str]> = vec![&h_tag];
        all.extend(tags.iter().map(Vec::as_slice));
        refused(
            &send(&state, &tenant, &outsider, 1852, &all).await,
            "only the team's members",
        );
    }

    // A member's add by id unmarks it, and is the same entry.
    accepted(
        &send(
            &state,
            &tenant,
            &owner,
            1852,
            &[&["h", &h], &["op", "add"], &["o", &d]],
        )
        .await,
    );
    assert_eq!(
        entries(listing().await),
        vec![
            vec!["a".to_string(), topic.clone()],
            vec!["a".to_string(), other.clone()]
        ]
    );

    // An address with the topic's id but another kind, or another author,
    // is another entry: it absorbs no add by id, and a remove by id takes
    // the topic off and leaves it.
    let planted = format!("30851:{}:{d}", owner.public_key().to_hex());
    let stranger = format!("30840:{}:{d}", outsider.public_key().to_hex());
    for (op, entry) in [
        ("add", ["a", planted.as_str()]),
        ("add", ["a", stranger.as_str()]),
        ("add", ["o", d.as_str()]),
        ("remove", ["o", d.as_str()]),
    ] {
        accepted(
            &send(
                &state,
                &tenant,
                &outsider,
                1852,
                &[&["h", &h], &["op", op], &entry],
            )
            .await,
        );
    }
    assert_eq!(
        entries(listing().await),
        vec![
            vec!["a".to_string(), other.clone()],
            vec!["a".to_string(), planted.clone()],
            vec!["a".to_string(), stranger.clone()],
        ]
    );
}

/// A deleted topic still holds its id: removing it by its address after the
/// `kind:5` takes its `o` entry off the listing (SPEC §3.3, §6.1).
/// Mutation: read the holders without deleted files → the `o` stays → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_remove_by_address_after_a_delete_takes_the_id_off() {
    let (state, tenant, owner, _, team) = team("space-deleted").await;
    let h = team.to_string();
    let d = Uuid::new_v4().to_string();
    let topic = format!("30840:{}:{d}", owner.public_key().to_hex());
    for (kind, tags) in [
        (
            30840,
            vec![vec!["d", &d], vec!["h", &h], vec!["title", "gone"]],
        ),
        (1852, vec![vec!["h", &h], vec!["op", "add"], vec!["o", &d]]),
        (5, vec![vec!["h", &h], vec!["a", &topic]]),
        (
            1852,
            vec![vec!["h", &h], vec!["op", "remove"], vec!["a", &topic]],
        ),
    ] {
        let tags: Vec<&[&str]> = tags.iter().map(Vec::as_slice).collect();
        accepted(&send(&state, &tenant, &owner, kind, &tags).await);
    }
    let listing = group_state_tags(&state, &tenant, team, 30890).await;
    assert!(
        !listing.iter().any(|t| t[0] == "o" || t[0] == "a"),
        "{listing:?}"
    );
}

/// Every `o` on a listing past one page of the relay's reads is still held
/// at its address: removing 101 topics by address takes every `o` off.
/// Mutation: read the holders through a capped page (100) → one `o` stays → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_listing_past_one_page_folds_every_id() {
    let (state, tenant, owner, _, team) = team("space-many").await;
    let h = team.to_string();
    let ids: Vec<String> = (0..101).map(|_| Uuid::new_v4().to_string()).collect();
    for d in &ids {
        accepted(
            &send(
                &state,
                &tenant,
                &owner,
                30840,
                &[&["d", d], &["h", &h], &["title", "t"]],
            )
            .await,
        );
    }
    let addresses: Vec<String> = ids
        .iter()
        .map(|d| format!("30840:{}:{d}", owner.public_key().to_hex()))
        .collect();
    for (op, tag, values) in [("add", "o", &ids), ("remove", "a", &addresses)] {
        let mut tags: Vec<Vec<&str>> = vec![vec!["h", &h], vec!["op", op]];
        tags.extend(values.iter().map(|v| vec![tag, v.as_str()]));
        let tags: Vec<&[&str]> = tags.iter().map(Vec::as_slice).collect();
        accepted(&send(&state, &tenant, &owner, 1852, &tags).await);
    }
    let listing = group_state_tags(&state, &tenant, team, 30890).await;
    let left: Vec<_> = listing
        .iter()
        .filter(|t| t[0] == "o" || t[0] == "a")
        .collect();
    assert!(left.is_empty(), "{} left: {left:?}", left.len());
}

/// A topic is listed by one team: a second team's add of it is refused in
/// either form, also where it is applied, until the first team takes it off
/// its list; the first team re-marks it freely, and an issue is not a topic.
/// Mutations: drop the check → the second team lists it → RED; skip the `o`
/// form → the add by id lands → RED; drop the apply step's check → RED; count
/// the team's own listing → the re-mark is refused → RED; fold an address
/// with the topic by its `d` alone → the borrowed address is refused → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_topic_is_listed_by_one_team() {
    let (state, tenant, owner, other_owner, first) = team("one-team-topic").await;
    let second = create_team(&state, &tenant, &other_owner, &[]).await;
    let (h1, h2) = (first.to_string(), second.to_string());
    let d = Uuid::new_v4().to_string();
    let topic = format!("30840:{}:{d}", owner.public_key().to_hex());
    let issue = format!("30851:{}:{}", owner.public_key().to_hex(), Uuid::new_v4());
    accepted(
        &send(
            &state,
            &tenant,
            &owner,
            30840,
            &[&["d", &d], &["h", &h1], &["title", "bug"]],
        )
        .await,
    );
    let list = |keys: &Keys, h: &str, op: &str, entry: &[&str]| {
        signed(keys, 1852, &[&["h", h], &["op", op], entry])
    };
    let ingest = |event: Event| ingest_event(&state, &tenant, event, http_auth(&owner));

    accepted(&ingest(list(&owner, &h1, "add", &["a", &topic, "", "space"])).await);
    accepted(&ingest(list(&owner, &h1, "add", &["a", &issue])).await);

    // The second team cannot list it, by address or by id, nor in a set. An
    // address under another author that ends in its id is another file's
    // (SPEC §3.3): it lands, and lists nothing the first team does.
    let other = |event: Event| ingest_event(&state, &tenant, event, http_auth(&other_owner));
    let borrowed = format!("30840:{}:{d}", other_owner.public_key().to_hex());
    accepted(&other(list(&other_owner, &h2, "add", &["a", &borrowed])).await);
    for (op, entry) in [
        ("add", vec!["a", topic.as_str()]),
        ("add", vec!["o", d.as_str()]),
        ("set", vec!["o", d.as_str()]),
    ] {
        refused(
            &other(list(&other_owner, &h2, op, &entry)).await,
            "listed by one team",
        );
    }
    // Nor where the add is applied, when it got past validation.
    let late = list(&other_owner, &h2, "add", &["o", &d]);
    let applied =
        crate::handlers::side_effects::handle_side_effects(&tenant, 1852, &late, &state).await;
    assert!(
        applied
            .as_ref()
            .is_err_and(|e| e.to_string().contains("not applied")),
        "{applied:?}"
    );
    // An issue is not a topic: two teams may list it.
    accepted(&other(list(&other_owner, &h2, "add", &["a", &issue])).await);
    // The first team unmarks and re-marks its own topic.
    accepted(&ingest(list(&owner, &h1, "add", &["o", &d])).await);
    accepted(&ingest(list(&owner, &h1, "add", &["a", &topic, "", "space"])).await);

    // A move: off the first team's list, then onto the second's.
    accepted(&ingest(list(&owner, &h1, "remove", &["a", &topic])).await);
    accepted(&other(list(&other_owner, &h2, "add", &["o", &d])).await);
    let listing = group_state_tags(&state, &tenant, second, 30890).await;
    assert!(
        listing.iter().any(|t| t.as_slice() == ["o", d.as_str()]),
        "{listing:?}"
    );
    // And now the first team is the second one.
    refused(
        &ingest(list(&owner, &h1, "add", &["a", &topic])).await,
        "listed by one team",
    );
}

/// An outsider's mark that reaches the apply step, as one does when the
/// listing or the roster changed after it was validated, is not applied.
/// Mutation: drop the apply step's member check → the mark lands → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn an_outsiders_mark_is_not_applied_after_validation() {
    let (state, tenant, owner, outsider, team) = team("space-apply").await;
    let h = team.to_string();
    let topic = format!("30840:{}:{}", owner.public_key().to_hex(), Uuid::new_v4());
    accepted(
        &send(
            &state,
            &tenant,
            &owner,
            1852,
            &[&["h", &h], &["op", "add"], &["a", &topic]],
        )
        .await,
    );

    let mark = signed(
        &outsider,
        1852,
        &[&["h", &h], &["op", "add"], &["a", &topic, "", "space"]],
    );
    let applied =
        crate::handlers::side_effects::handle_side_effects(&tenant, 1852, &mark, &state).await;
    assert!(
        applied
            .as_ref()
            .is_err_and(|e| e.to_string().contains("not applied")),
        "{applied:?}"
    );
    let listing = group_state_tags(&state, &tenant, team, 30890).await;
    assert!(
        listing
            .iter()
            .any(|t| t.as_slice() == ["a", topic.as_str()]),
        "{listing:?}"
    );
}
