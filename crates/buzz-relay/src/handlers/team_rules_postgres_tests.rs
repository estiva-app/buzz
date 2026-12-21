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
    // Boxed, so a test of many steps keeps each step's future off its stack.
    Box::pin(ingest_event(
        state,
        tenant,
        signed(keys, kind, tags),
        http_auth(keys),
    ))
    .await
}

pub(crate) fn refused(result: &Result<IngestResult, IngestError>, want: &str) {
    match result {
        Ok(ok) => assert!(!ok.accepted && ok.message.contains(want), "{}", ok.message),
        Err(error) => assert!(format!("{error:?}").contains(want), "{error:?}"),
    }
}

/// Refused with a reason that starts exactly with `want`: the NIP-01 prefix,
/// the code and the start of the sentence (TEA-9).
pub(crate) fn coded(result: &Result<IngestResult, IngestError>, want: &str) {
    match result {
        Ok(ok) => assert!(
            !ok.accepted && ok.message.starts_with(want),
            "{}",
            ok.message
        ),
        Err(IngestError::Rejected(reason)) => assert!(reason.starts_with(want), "{reason}"),
        Err(error) => panic!("not a refusal: {error:?}"),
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
    let (_, topic) = new_topic(&state, &tenant, &owner, &h).await;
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

/// ALO-21 (Miky, 2026-11-10): a `member:<P>` or `follow:<P>` change names
/// its person in `["p", P]`, so a `#p` read finds it; the relay refuses one
/// without it, and takes the same change with it.
/// Mutation: drop the `p` check in `membership_change_refusal` → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_membership_change_names_its_person() {
    let (state, tenant, owner, outsider, team) = team("member-p").await;
    let h = team.to_string();
    let (_, topic) = new_topic(&state, &tenant, &owner, &h).await;
    let person = Keys::generate().public_key().to_hex();
    let me = outsider.public_key().to_hex();
    let (member, follow) = (format!("member:{person}"), format!("follow:{me}"));
    let want = "invalid: person-not-named: a membership change names its person in a p tag";
    // (signer, field, value, p, the refusal or None)
    for (keys, field, value, p, refusal) in [
        (&owner, &member, "true", None, Some(want)),
        (&owner, &member, "true", Some(&me), Some(want)),
        (&outsider, &follow, "all", None, Some(want)),
        (&owner, &member, "true", Some(&person), None),
        (&outsider, &follow, "all", Some(&me), None),
    ] {
        let mut tags: Vec<&[&str]> = vec![];
        let (a, f, v, hh) = (["a", &topic], ["field", field], ["value", value], ["h", &h]);
        tags.extend([&a[..], &f[..], &v[..], &hh[..]]);
        let pt;
        if let Some(p) = p {
            pt = ["p", p.as_str()];
            tags.push(&pt[..]);
        }
        let result = send(&state, &tenant, keys, 1851, &tags).await;
        match refusal {
            Some(want) => refused(&result, want),
            None => accepted(&result),
        }
    }
}

/// SAPOCW-9: a change names one file, in one `a` (SPEC §6.2's tag table), so
/// a read of a file's changes through their file index misses none. The
/// relay refuses a change with a second `a`, and takes the same change with
/// one.
/// Mutation: drop the `second_file_refusal` arm in ingest → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_change_naming_a_second_file_is_refused() {
    let (state, tenant, owner, _outsider, team) = team("second-file").await;
    let h = team.to_string();
    let (_, topic) = new_topic(&state, &tenant, &owner, &h).await;
    let (_, other) = new_topic(&state, &tenant, &owner, &h).await;
    let person = Keys::generate().public_key().to_hex();
    let member = format!("member:{person}");
    let (a, f, v, hh, p) = (
        ["a", topic.as_str()],
        ["field", member.as_str()],
        ["value", "true"],
        ["h", h.as_str()],
        ["p", person.as_str()],
    );
    let second = ["a", other.as_str()];
    refused(
        &send(
            &state,
            &tenant,
            &owner,
            1851,
            &[&a, &f, &v, &hh, &p, &second],
        )
        .await,
        "invalid: a change names one file, in one a",
    );
    accepted(&send(&state, &tenant, &owner, 1851, &[&a, &f, &v, &hh, &p]).await);
}

/// CLAU-7 (Miky, 2026-12-09): a person's own agent is never added to a file;
/// naming one adds its person. An Add of the agent is refused
/// `agent-not-member`, the same Add of its person is taken, and the agent's
/// own leave still is.
/// Mutation: drop the agent arm after `membership_change_refusal` in ingest →
/// the agent's Add lands → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_persons_agent_is_never_added_to_a_file() {
    let (state, tenant, owner, _outsider, team) = team("agent-file-add").await;
    let h = team.to_string();
    let (_, topic) = new_topic(&state, &tenant, &owner, &h).await;
    let (person, agent) = (Keys::generate(), Keys::generate());
    for keys in [&person, &agent] {
        state
            .db
            .ensure_user(buzz_db::Scope::Home(tenant.community()), keys.public_key().as_bytes())
            .await
            .expect("ensure user");
    }
    assert!(state
        .db
        .set_agent_owner(buzz_db::Scope::Home(tenant.community()),
            agent.public_key().as_bytes(),
            person.public_key().as_bytes(),
        )
        .await
        .expect("set agent owner"));
    let change = |keys: &Keys, who: String, value: &'static str| {
        let (state, tenant, topic, h) = (state.clone(), tenant.clone(), topic.clone(), h.clone());
        let keys = keys.clone();
        async move {
            let field = format!("member:{who}");
            let tags: [&[&str]; 5] = [
                &["a", &topic],
                &["field", &field],
                &["value", value],
                &["h", &h],
                &["p", &who],
            ];
            send(&state, &tenant, &keys, 1851, &tags).await
        }
    };
    let (person_hex, agent_hex) = (person.public_key().to_hex(), agent.public_key().to_hex());

    coded(
        &change(&owner, agent_hex.clone(), "true").await,
        "invalid: agent-not-member: a person's own agent is where its person is and is never added as a member",
    );
    coded(
        &change(&agent, agent_hex.clone(), "true").await,
        "invalid: agent-not-member:",
    );
    accepted(&change(&owner, person_hex, "true").await);
    accepted(&change(&agent, agent_hex, "false").await);
}

/// An agent that never signed in with its owner header is a person's agent once
/// its bot profile carries their owner line, as every app reads it: its Add to
/// a file is refused. A line copied from another agent's profile proves nothing.
/// Mutation: drop the kind:0 owner record (or skip its signature check) → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_bot_profiles_owner_line_makes_it_its_persons_agent() {
    let (state, tenant, owner, _outsider, team) = team("agent-profile-owner").await;
    let h = team.to_string();
    let (_, topic) = new_topic(&state, &tenant, &owner, &h).await;
    let (person, agent, copier) = (Keys::generate(), Keys::generate(), Keys::generate());
    let line = |agent: &Keys| -> Vec<String> {
        let json = buzz_sdk::nip_oa::compute_auth_tag(&person, &agent.public_key(), "")
            .expect("sign NIP-OA line");
        serde_json::from_str(&json).expect("tag JSON")
    };
    let profile = |keys: &Keys, auth: Vec<String>| {
        EventBuilder::new(Kind::Metadata, r#"{"name":"Claude","bot":true}"#)
            .tags([Tag::parse(auth.iter().map(String::as_str)).expect("auth tag")])
            .sign_with_keys(keys)
            .expect("sign profile")
    };
    let profile_auth = |keys: &Keys| crate::handlers::ingest::IngestAuth::Http {
        pubkey: keys.public_key(),
        scopes: vec![buzz_auth::scope::Scope::UsersWrite],
        auth_method: crate::handlers::ingest::HttpAuthMethod::Nip98,
        issuer: None,
    };
    accepted(
        &ingest_event(
            &state,
            &tenant,
            profile(&agent, line(&agent)),
            profile_auth(&agent),
        )
        .await,
    );
    // The agent's own line, on another key's profile.
    accepted(
        &ingest_event(
            &state,
            &tenant,
            profile(&copier, line(&agent)),
            profile_auth(&copier),
        )
        .await,
    );
    let add = |who: String| {
        let (state, tenant, topic, h, owner) = (
            state.clone(),
            tenant.clone(),
            topic.clone(),
            h.clone(),
            owner.clone(),
        );
        async move {
            let field = format!("member:{who}");
            let tags: [&[&str]; 5] = [
                &["a", &topic],
                &["field", &field],
                &["value", "true"],
                &["h", &h],
                &["p", &who],
            ];
            send(&state, &tenant, &owner, 1851, &tags).await
        }
    };
    coded(
        &add(agent.public_key().to_hex()).await,
        "invalid: agent-not-member:",
    );
    accepted(&add(copier.public_key().to_hex()).await);
}

/// NOA-9 (Miky, 2026-12-10): whose agent a key is follows its newest profile.
/// Named by the team's owner, the agent posts in the team; a newer profile
/// naming someone outside it takes that away, and one naming nobody leaves it
/// standing nowhere. An older profile sent again changes nothing; deleting the
/// profile leaves the key nobody's agent.
/// Mutations: keep the first owner (`set_agent_owner_from_profile` only when
/// unset) → the second profile's refusal is accepted → RED; read the event in
/// hand instead of storage → the re-sent profile flips it back → RED; skip the
/// re-read after a delete → the last refusal stays → RED; skip
/// `drop_agent_seats` in `sync_profile_owner` → the key keeps its own seat →
/// RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn an_agents_owner_follows_its_newest_profile() {
    let (state, tenant, owner, outsider, team) = team("agent-owner-follows-profile").await;
    let h = team.to_string();
    let agent = Keys::generate();
    // Both people are in the company; an agent is in it through its person.
    for person in [&owner, &outsider] {
        buzz_db::relay_members::add_relay_member(
            state.db.pool(),
            tenant.community(),
            &person.public_key().to_hex(),
            "member",
            None,
            &Keys::generate(),
        )
        .await
        .map(|write| write.outcome)
        .expect("add to the company");
    }
    let now = nostr::Timestamp::now().as_secs();
    let profile = |by: Option<&Keys>, ago: u64| {
        let tags = by.map(|person| {
            let json = buzz_sdk::nip_oa::compute_auth_tag(person, &agent.public_key(), "")
                .expect("sign NIP-OA line");
            let auth: Vec<String> = serde_json::from_str(&json).expect("tag JSON");
            Tag::parse(auth.iter().map(String::as_str)).expect("auth tag")
        });
        EventBuilder::new(Kind::Metadata, r#"{"name":"Claude","bot":true}"#)
            .tags(tags)
            .custom_created_at(nostr::Timestamp::from(now - ago))
            .sign_with_keys(&agent)
            .expect("sign profile")
    };
    let publish = |event: Event| {
        let (state, tenant, agent) = (state.clone(), tenant.clone(), agent.clone());
        async move {
            let auth = crate::handlers::ingest::IngestAuth::Http {
                pubkey: agent.public_key(),
                scopes: vec![buzz_auth::scope::Scope::UsersWrite],
                auth_method: crate::handlers::ingest::HttpAuthMethod::Nip98,
                issuer: None,
            };
            accepted(&ingest_event(&state, &tenant, event, auth).await);
        }
    };
    let recorded = || {
        let (state, tenant, agent) = (state.clone(), tenant.clone(), agent.clone());
        async move {
            state
                .db
                .get_agent_channel_policy(
                    buzz_db::Scope::Home(tenant.community()),
                    agent.public_key().as_bytes(),
                )
                .await
                .expect("read owner")
                .and_then(|(_, owner)| owner)
        }
    };
    // Renaming a team takes one of its owners or admins (SPEC §3.3), so it
    // shows where the agent stands.
    let post_as = |keys: Keys, name: &'static str| {
        let (state, tenant, h) = (state.clone(), tenant.clone(), h.clone());
        async move { send(&state, &tenant, &keys, 9002, &[&["h", &h], &["name", name]]).await }
    };
    let post = |name: &'static str| post_as(agent.clone(), name);
    let owner_key = owner.public_key().to_bytes().to_vec();

    // Control: the team refuses a key that is nobody's agent and not on it.
    assert!(
        !matches!(post_as(Keys::generate(), "a stranger").await, Ok(ok) if ok.accepted),
        "only the team's owners and admins rename it"
    );

    // A seat of its own on the company, from before the relay knew whose
    // agent the key is (SPEC §2.1: an agent has none).
    buzz_db::relay_members::add_relay_member(
        state.db.pool(),
        tenant.community(),
        &agent.public_key().to_hex(),
        "member",
        None,
        &Keys::generate(),
    )
    .await
    .map(|write| write.outcome)
    .expect("seat the key");

    let named_by_owner = profile(Some(&owner), 40);
    publish(named_by_owner.clone()).await;
    assert_eq!(recorded().await, Some(owner_key.clone()));
    assert!(
        !state
            .db
            .is_relay_member(
                buzz_db::Scope::Home(tenant.community()),
                &agent.public_key().to_hex()
            )
            .await
            .expect("read the roster"),
        "a person's agent keeps no seat of its own, so it cannot outlast its person"
    );
    accepted(&post("as the team's owner's agent").await);

    let named_by_outsider = profile(Some(&outsider), 30);
    publish(named_by_outsider.clone()).await;
    assert_eq!(
        recorded().await,
        Some(outsider.public_key().to_bytes().to_vec()),
        "a newer profile names a new owner"
    );
    assert!(
        !matches!(post("as an outsider's agent").await, Ok(ok) if ok.accepted),
        "its former person's team no longer takes it"
    );
    // It stands where its new person stands.
    let outsider_hex = outsider.public_key().to_hex();
    accepted(
        &send(
            &state,
            &tenant,
            &owner,
            9000,
            &[&["h", &h], &["p", &outsider_hex, "admin"]],
        )
        .await,
    );
    accepted(&post("as a member's agent").await);

    // The first profile, sent again, is older than the stored one.
    let _ = ingest_event(&state, &tenant, named_by_owner, http_auth(&agent)).await;
    assert_eq!(
        recorded().await,
        Some(outsider.public_key().to_bytes().to_vec()),
        "a re-sent older profile changes nothing"
    );

    let named_by_nobody = profile(None, 20);
    publish(named_by_nobody.clone()).await;
    assert_eq!(recorded().await, None, "a profile naming nobody clears it");
    assert!(
        !matches!(post("as nobody's agent").await, Ok(ok) if ok.accepted),
        "nobody's agent stands nowhere"
    );

    // A profile kept as the only one (a newer replaces it), then deleted:
    // the key has no profile, so it is nobody's agent.
    let named_again = profile(Some(&outsider), 10);
    publish(named_again.clone()).await;
    assert_eq!(
        recorded().await,
        Some(outsider.public_key().to_bytes().to_vec())
    );
    let delete = EventBuilder::new(Kind::Custom(5), "")
        .tags([Tag::parse(["e", &named_again.id.to_hex()]).expect("e tag")])
        .sign_with_keys(&agent)
        .expect("sign delete");
    accepted(&Box::pin(ingest_event(&state, &tenant, delete, http_auth(&agent))).await);
    assert_eq!(
        recorded().await,
        None,
        "a deleted profile leaves the key nobody's agent"
    );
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
    // A topic the relay holds, as a listing names only one it holds (TEA-9).
    let (_, other) = new_topic(&state, &tenant, &owner, &h).await;
    let listing = || async { group_state_tags(&state, &tenant, team, 30890).await };
    let entries = |tags: Vec<Vec<String>>| -> Vec<Vec<String>> {
        tags.into_iter()
            .filter(|t| t[0] == "a" || t[0] == "o")
            .collect()
    };

    // The topic exists, so its id is held at its address; the owner starts
    // the listing, as a Folder's owner does.
    let made = send(
        &state,
        &tenant,
        &owner,
        30840,
        &[&["d", &d], &["h", &h], &["title", "spec"]],
    )
    .await;
    accepted(&made);
    let root = made.expect("made").event_id;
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
    coded(
        &send(
            &state,
            &tenant,
            &outsider,
            1852,
            &[&["h", &h], &["op", "add"], &["a", &topic, "", "space"]],
        )
        .await,
        "restricted: not-member: only the team's members mark or unmark its spaces",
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
        coded(
            &send(&state, &tenant, &outsider, 1852, &all).await,
            "restricted: not-member: only the team's members",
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
    // names no file the relay can hold (one id, one file), so it is not
    // listed at all (PRI-10); once the topic is deleted (a live one leaves
    // only by moving), a remove by id takes the topic off.
    let planted = format!("30851:{}:{d}", owner.public_key().to_hex());
    coded(
        &send(
            &state,
            &tenant,
            &outsider,
            1852,
            &[&["h", &h], &["op", "add"], &["a", &planted]],
        )
        .await,
        "restricted: not-member: you may list only a file you can open",
    );
    // A topic address under another author that the relay holds nothing at
    // is not listed at all (TEA-9).
    let stranger = format!("30840:{}:{d}", outsider.public_key().to_hex());
    coded(
        &send(
            &state,
            &tenant,
            &outsider,
            1852,
            &[&["h", &h], &["op", "add"], &["a", &stranger]],
        )
        .await,
        "restricted: not-member: you may list only a file you can open",
    );
    for (keys, kind, tags) in [
        (&outsider, 1852, vec![vec!["op", "add"], vec!["o", &d]]),
        (&outsider, 1852, vec![vec!["op", "remove"], vec!["o", &d]]),
    ] {
        if tags[0][1] == "remove" {
            removed_before_the_close(&state, &tenant, &root).await;
        }
        let team = ["h", h.as_str()];
        let tags: Vec<&[&str]> = std::iter::once(&team[..])
            .chain(tags.iter().map(Vec::as_slice))
            .collect();
        accepted(&send(&state, &tenant, keys, kind, &tags).await);
    }
    assert_eq!(
        entries(listing().await),
        vec![vec!["a".to_string(), other.clone()]]
    );
}

/// A topic removed for good still holds its id: removing it by its address
/// after its old `kind:5` takes its `o` entry off the listing (SPEC §3.3,
/// §6.1).
/// Mutation: read the holders without deleted files → the `o` stays → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_remove_by_address_after_a_delete_takes_the_id_off() {
    let (state, tenant, owner, _, team) = team("space-deleted").await;
    let h = team.to_string();
    let (d, topic, root) = new_topic_with_root(&state, &tenant, &owner, &h).await;
    let add: [&[&str]; 3] = [&["h", &h], &["op", "add"], &["o", &d]];
    accepted(&send(&state, &tenant, &owner, 1852, &add).await);
    removed_before_the_close(&state, &tenant, &root).await;
    let remove: [&[&str]; 3] = [&["h", &h], &["op", "remove"], &["a", &topic]];
    accepted(&send(&state, &tenant, &owner, 1852, &remove).await);
    let listing = group_state_tags(&state, &tenant, team, 30890).await;
    assert!(
        !listing.iter().any(|t| t[0] == "o" || t[0] == "a"),
        "{listing:?}"
    );
}

/// Every `o` on a listing past one page of the relay's reads is still held
/// at its address: removing 101 deleted topics by address takes every `o`
/// off (a live one leaves only by moving).
/// Mutation: read the holders through a capped page (100) → one `o` stays → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_listing_past_one_page_folds_every_id() {
    let (state, tenant, owner, _, team) = team("space-many").await;
    let h = team.to_string();
    let (mut ids, mut addresses, mut roots) = (vec![], vec![], vec![]);
    for _ in 0..101 {
        let (d, address, root) = new_topic_with_root(&state, &tenant, &owner, &h).await;
        ids.push(d);
        addresses.push(address);
        roots.push(root);
    }
    for (op, tag, values) in [("add", "o", &ids), ("remove", "a", &addresses)] {
        if op == "remove" {
            for root in &roots {
                removed_before_the_close(&state, &tenant, root).await;
            }
        }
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
/// the team's own listing → the re-mark is refused → RED. (A borrowed address
/// is now refused before the one-team check, as the relay holds nothing at
/// it; folding by `d` alone stays caught by the planted-address move test.)
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_topic_is_listed_by_one_team() {
    let (state, tenant, owner, other_owner, first) = team("one-team-topic").await;
    let second = create_team(&state, &tenant, &other_owner, &[]).await;
    let (h1, h2) = (first.to_string(), second.to_string());
    let d = Uuid::new_v4().to_string();
    let topic = format!("30840:{}:{d}", owner.public_key().to_hex());
    let issue = new_file(&state, &tenant, &owner, 30851, &h1).await;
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
    // (SPEC §3.3), one the relay holds nothing at: refused as a topic the
    // signer cannot open (TEA-9), not as the first team's.
    let other = |event: Event| ingest_event(&state, &tenant, event, http_auth(&other_owner));
    let borrowed = format!("30840:{}:{d}", other_owner.public_key().to_hex());
    coded(
        &other(list(&other_owner, &h2, "add", &["a", &borrowed])).await,
        "restricted: not-member: ",
    );
    for (op, entry) in [
        ("add", vec!["a", topic.as_str()]),
        ("add", vec!["o", d.as_str()]),
        ("set", vec!["o", d.as_str()]),
    ] {
        coded(
            &other(list(&other_owner, &h2, op, &entry)).await,
            "invalid: changed: a topic is listed by one team",
        );
    }
    // Nor where the add is applied, when it got past validation.
    let late = list(&other_owner, &h2, "add", &["o", &d]);
    let applied =
        crate::handlers::side_effects::handle_side_effects(&tenant, 1852, &late, &state, None).await;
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

    // A move: off the first team's list and onto the second's, in one write.
    accepted(
        &ingest(signed(
            &owner,
            1852,
            &[&["h", &h2], &["op", "move"], &["from", &h1], &["o", &d]],
        ))
        .await,
    );
    let listing = group_state_tags(&state, &tenant, second, 30890).await;
    assert!(
        listing.iter().any(|t| t.as_slice() == ["o", d.as_str()]),
        "{listing:?}"
    );
    // And now the first team is the second one.
    coded(
        &ingest(list(&owner, &h1, "add", &["a", &topic])).await,
        "invalid: changed: a topic is listed by one team",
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
    let (_, topic) = new_topic(&state, &tenant, &owner, &h).await;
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
        crate::handlers::side_effects::handle_side_effects(&tenant, 1852, &mark, &state, None).await;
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

/// A signed event of its own id, made `ago` seconds back, so two changes to
/// one field in a test are ordered.
/// Each topic a command names is checked, past one page of the relay's reads:
/// an add of 101 topics whose oldest was made in another team is refused for
/// that one and changes no list; without it, the 100 made here land.
/// Mutation: read the named topics through a capped page (100) → the oldest
/// is never read and the add lands → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn every_topic_a_command_names_is_checked() {
    let (state, tenant, owner, other_owner, here) = team("topic-many").await;
    let away = create_team(&state, &tenant, &other_owner, &[]).await;
    let (h, h_away) = (here.to_string(), away.to_string());
    // The oldest, so a newest-first page of 100 would leave it out.
    let d = Uuid::new_v4().to_string();
    let tags: [&[&str]; 3] = [&["d", &d], &["h", &h_away], &["title", "away"]];
    // A first record carries no text (§6.13).
    let made_away = EventBuilder::new(Kind::Custom(30840), "")
        .tags(tags.iter().map(|t| Tag::parse(t.iter().copied()).unwrap()))
        .custom_created_at(nostr::Timestamp::from(
            nostr::Timestamp::now().as_secs() - 60,
        ))
        .sign_with_keys(&other_owner)
        .expect("sign");
    accepted(&ingest_event(&state, &tenant, made_away, http_auth(&other_owner)).await);
    let mut topics = vec![format!("30840:{}:{d}", other_owner.public_key().to_hex())];
    for _ in 0..100 {
        topics.push(new_topic(&state, &tenant, &owner, &h).await.1);
    }
    let named: Vec<[&str; 2]> = topics.iter().map(|t| ["a", t.as_str()]).collect();
    let named: Vec<&[&str]> = named.iter().map(|n| &n[..]).collect();

    coded(
        &command(&state, &tenant, &owner, &h, "add", &named).await,
        "invalid: not-home: a topic on no team's list goes first to its home",
    );
    assert!(entries(&state, &tenant, here).await.is_empty());
    accepted(&command(&state, &tenant, &owner, &h, "add", &named[1..]).await);
    assert_eq!(entries(&state, &tenant, here).await.len(), 100);
}

fn signed_ago(keys: &Keys, kind: u16, tags: &[&[&str]], ago: u64) -> Event {
    EventBuilder::new(Kind::Custom(kind), Uuid::new_v4().to_string())
        .tags(tags.iter().map(|t| Tag::parse(t.iter().copied()).unwrap()))
        .custom_created_at(nostr::Timestamp::from(
            nostr::Timestamp::now().as_secs() - ago,
        ))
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

/// A new topic made in `h`, and its id and address.
async fn new_topic(
    state: &Arc<AppState>,
    tenant: &TenantContext,
    keys: &Keys,
    h: &str,
) -> (String, String) {
    let (d, address, _) = new_topic_with_root(state, tenant, keys, h).await;
    (d, address)
}

/// [`new_topic`], with its first record's id (hex) as well.
async fn new_topic_with_root(
    state: &Arc<AppState>,
    tenant: &TenantContext,
    keys: &Keys,
    h: &str,
) -> (String, String, String) {
    let d = Uuid::new_v4().to_string();
    let tags: [&[&str]; 3] = [&["d", &d], &["h", h], &["title", "topic"]];
    // A second old, so a change made now sorts after it by time, never by
    // which id happens to be larger (§6.2).
    let root = EventBuilder::new(Kind::Custom(30840), "")
        .tags(tags.iter().map(|t| Tag::parse(t.iter().copied()).unwrap()))
        .custom_created_at(nostr::Timestamp::from(
            nostr::Timestamp::now().as_secs() - 1,
        ))
        .sign_with_keys(keys)
        .expect("sign");
    let made = ingest_event(state, tenant, root, http_auth(keys)).await;
    accepted(&made);
    let address = format!("30840:{}:{d}", keys.public_key().to_hex());
    (d, address, made.expect("made").event_id)
}

/// A new file of `kind` (a project, an issue, a page) made in `h`, and its
/// address: a list names only a file the relay holds (PRI-10), so a test lists
/// one it has made.
pub(crate) async fn new_file(
    state: &Arc<AppState>,
    tenant: &TenantContext,
    keys: &Keys,
    kind: u16,
    h: &str,
) -> String {
    let d = Uuid::new_v4().to_string();
    let tags: [&[&str]; 3] = [&["d", &d], &["h", h], &["title", "file"]];
    accepted(&send(state, tenant, keys, kind, &tags).await);
    format!("{kind}:{}:{d}", keys.public_key().to_hex())
}

/// The topic whose first record is `id` (hex), removed for good the old way,
/// by a `kind:5` from before every file was kept in order: the relay soft
/// deleted its first record. A `kind:5` naming a topic is refused since
/// (§6.13), so this plants what such a removal left.
async fn removed_before_the_close(state: &AppState, tenant: &TenantContext, id: &str) {
    let id = hex::decode(id).expect("event id");
    assert!(state
        .db
        .soft_delete_event_and_update_thread(buzz_db::Scope::Community(tenant.community()), &id, None, None)
        .await
        .expect("soft delete"));
}

/// A `kind:1852` of `op` on team `h` naming `named`.
async fn command(
    state: &Arc<AppState>,
    tenant: &TenantContext,
    keys: &Keys,
    h: &str,
    op: &str,
    named: &[&[&str]],
) -> Result<IngestResult, IngestError> {
    let head: [&[&str]; 2] = [&["h", h], &["op", op]];
    let tags: Vec<&[&str]> = head.iter().chain(named).copied().collect();
    Box::pin(ingest_event(
        state,
        tenant,
        signed_ago(keys, 1852, &tags, 0),
        http_auth(keys),
    ))
    .await
}

/// A topic leaves a team only by moving: a remove of a live topic no other
/// team lists, by address or by id, or a set leaving it out, is refused and
/// changes no list. Beside it, a project comes off freely, and a topic comes
/// off once it is deleted or archived by its author, or moves away.
/// Mutation: drop the remove check in `list_change_refusal` → the remove
/// lands → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_topic_leaves_a_team_only_by_moving() {
    let (state, tenant, owner, _, team) = team("topic-leaves-by-moving").await;
    let other = create_team(&state, &tenant, &owner, &[]).await;
    let h = team.to_string();
    let (d, topic, root) = new_topic_with_root(&state, &tenant, &owner, &h).await;
    let project = new_file(&state, &tenant, &owner, 30850, &h).await;
    for entry in [["a", topic.as_str()], ["a", project.as_str()]] {
        accepted(&command(&state, &tenant, &owner, &h, "add", &[&entry]).await);
    }
    let lists = || async {
        (
            entries(&state, &tenant, team).await,
            entries(&state, &tenant, other).await,
        )
    };
    let before = lists().await;
    for (op, entry) in [
        ("remove", ["a", topic.as_str()]),
        ("remove", ["o", d.as_str()]),
        ("set", ["a", project.as_str()]),
    ] {
        coded(
            &command(&state, &tenant, &owner, &h, op, &[&entry]).await,
            "invalid: leaves-by-moving: a topic leaves a team only by moving: move it to another team instead",
        );
    }
    assert_eq!(before, lists().await);

    // A project is not a topic: it comes off.
    accepted(&command(&state, &tenant, &owner, &h, "remove", &[&["a", &project]]).await);
    // A topic removed for good by its old kind:5 is unlisted.
    removed_before_the_close(&state, &tenant, &root).await;
    accepted(&command(&state, &tenant, &owner, &h, "remove", &[&["a", &topic]]).await);
    // A topic deleted by its `deleted` field stays on the list, so a restore
    // finds it in its place (SPEC §9.2 R9, C71): only one removed for good
    // before topics were kept in order, as above, comes off.
    let (_, marked, marked_root) = new_topic_with_root(&state, &tenant, &owner, &h).await;
    accepted(&command(&state, &tenant, &owner, &h, "add", &[&["a", &marked]]).await);
    let delete: [&[&str]; 5] = [
        &["a", &marked],
        &["field", "deleted"],
        &["value", "true"],
        &["prev", &marked_root],
        &["h", &h],
    ];
    accepted(&send(&state, &tenant, &owner, 1851, &delete).await);
    coded(
        &command(&state, &tenant, &owner, &h, "remove", &[&["a", &marked]]).await,
        "invalid: leaves-by-moving: a topic leaves a team only by moving: move it to another team instead",
    );
    // A topic its author archived comes off (pending Miky).
    let (_, archived, archived_root) = new_topic_with_root(&state, &tenant, &owner, &h).await;
    accepted(&command(&state, &tenant, &owner, &h, "add", &[&["a", &archived]]).await);
    let archive: [&[&str]; 5] = [
        &["a", &archived],
        &["field", "archived"],
        &["value", "true"],
        &["prev", &archived_root],
        &["h", &h],
    ];
    accepted(&send(&state, &tenant, &owner, 1851, &archive).await);
    accepted(&command(&state, &tenant, &owner, &h, "remove", &[&["a", &archived]]).await);
    // A live topic moves to another team.
    let (moving, _) = new_topic(&state, &tenant, &owner, &h).await;
    accepted(&command(&state, &tenant, &owner, &h, "add", &[&["o", &moving]]).await);
    let tags: [&[&str]; 2] = [&["from", &h], &["o", &moving]];
    accepted(&command(&state, &tenant, &owner, &other.to_string(), "move", &tags).await);
    assert_eq!(
        lists().await,
        (
            vec![vec!["a".to_string(), marked]],
            vec![vec!["o".to_string(), moving]]
        )
    );
}

/// An address names a topic only in NIP-01's one spelling: another spelling
/// apps read as the topic (an author in upper case, `030840:`, `nostr:`) is
/// refused, and an id in upper case names no file at all. So none puts a
/// topic on a second team's list (move it off home in upper case, add it back
/// by id; or add it to the other team as `030840:`).
/// Mutation: drop the author check in `is_canonical_address` → the move lands
/// → RED; drop the kind check → the `030840:` add lands → RED; take an
/// upper-case id in `file_id_refusal` → the move answers `changed` → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn an_address_names_a_topic_only_as_written() {
    let (state, tenant, owner, _, home) = team("address-as-written").await;
    let away = create_team(&state, &tenant, &owner, &[]).await;
    let (h, there) = (home.to_string(), away.to_string());
    let (d, _) = new_topic(&state, &tenant, &owner, &h).await;
    accepted(&command(&state, &tenant, &owner, &h, "add", &[&["o", &d]]).await);
    let lists = || async {
        (
            entries(&state, &tenant, home).await,
            entries(&state, &tenant, away).await,
        )
    };
    let before = lists().await;
    let author = owner.public_key().to_hex();
    let upper_author = format!("30840:{}:{d}", author.to_uppercase());
    let upper_id = format!("30840:{author}:{}", d.to_uppercase());
    let tags: [&[&str]; 2] = [&["from", &h], &["a", &upper_author]];
    refused(
        &command(&state, &tenant, &owner, &there, "move", &tags).await,
        "lower-case",
    );
    let topic = format!("30840:{author}:{d}");
    for spelling in [
        upper_author.clone(),
        format!("0{topic}"),
        format!("nostr:{topic}"),
    ] {
        refused(
            &command(&state, &tenant, &owner, &there, "add", &[&["a", &spelling]]).await,
            "lower-case",
        );
    }
    // An id in upper case is one no file can have (record
    // every-server-refuses-a-file-whose-id-is-not-a-random-uuid), refused
    // before the move is planned.
    let tags: [&[&str]; 2] = [&["from", &h], &["a", &upper_id]];
    coded(
        &command(&state, &tenant, &owner, &there, "move", &tags).await,
        "invalid: bad-file-id: ",
    );
    assert_eq!(before, lists().await);
}

/// A topic on no team's list goes first to its home: the team it was made
/// in, or the Company team when its `h` is not a team. Anywhere else an add
/// or a set is refused and changes no list; at home it lands, and from there
/// it moves.
/// Mutation: drop the home check in `list_change_refusal` → the add away
/// from home lands → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_topic_on_no_list_goes_first_to_its_home() {
    let (state, tenant, owner, other_owner, home) = team("topic-home").await;
    let away = create_team(&state, &tenant, &other_owner, &[]).await;
    let company = create_team(&state, &tenant, &owner, &[]).await;
    crate::handlers::company_folder::mark_company_folder(&state, &tenant, company)
        .await
        .expect("mark the Company Folder");
    let (h, h_away, h_company) = (home.to_string(), away.to_string(), company.to_string());
    let (d, topic) = new_topic(&state, &tenant, &owner, &h).await;
    let lists = || async {
        (
            entries(&state, &tenant, home).await,
            entries(&state, &tenant, away).await,
            entries(&state, &tenant, company).await,
        )
    };
    let before = lists().await;
    let want = "invalid: not-home: a topic on no team's list goes first to its home: the team it was made in, or the Company team";
    for (keys, h, op, entry) in [
        (&other_owner, &h_away, "add", ["o", d.as_str()]),
        (&other_owner, &h_away, "set", ["a", topic.as_str()]),
        (&owner, &h_company, "add", ["a", topic.as_str()]),
    ] {
        coded(
            &command(&state, &tenant, keys, h, op, &[&entry]).await,
            want,
        );
    }
    assert_eq!(before, lists().await);

    // At home it lands, and from there it moves.
    accepted(&command(&state, &tenant, &owner, &h, "add", &[&["o", &d]]).await);
    let tags: [&[&str]; 2] = [&["from", &h], &["o", &d]];
    accepted(&command(&state, &tenant, &owner, &h_away, "move", &tags).await);

    // A topic made in a group that is not a team (it holds no listing): its
    // home is the Company team.
    let nowhere = create_channel(&state, &tenant, &owner, &[])
        .await
        .to_string();
    let (loose, _) = new_topic(&state, &tenant, &owner, &nowhere).await;
    coded(
        &command(&state, &tenant, &owner, &h, "add", &[&["o", &loose]]).await,
        want,
    );
    accepted(
        &command(
            &state,
            &tenant,
            &owner,
            &h_company,
            "add",
            &[&["o", &loose]],
        )
        .await,
    );
}

/// An archived team keeps its topics: an add, remove or set of a topic in
/// it, and a move of a topic into or out of it, are refused with the code
/// `archived` and change neither list, also where an add is applied. A
/// project still goes in, and moves out and back in; an archive from
/// somebody who is not the team's owner or admin is ignored; restored, it
/// takes adds and moves again. A team that carries the groups flag from
/// before (TEA-9 refuses setting it) lets nothing move out of it.
/// Mutations: drop the archive check in `list_change_refusal` or in
/// `plan_move` → the add or the topic's move lands → RED; check every move in
/// `plan_move` (drop its `archive_keeps`) → the project's move is refused →
/// RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn an_archived_team_keeps_its_topics() {
    let (state, tenant, owner, outsider, team) = team("archived-team").await;
    let other = create_team(&state, &tenant, &owner, &[]).await;
    let (h, h_other) = (team.to_string(), other.to_string());
    let (d, topic) = new_topic(&state, &tenant, &owner, &h).await;
    let (waiting, _) = new_topic(&state, &tenant, &owner, &h).await;
    let (theirs, _) = new_topic(&state, &tenant, &owner, &h_other).await;
    accepted(&command(&state, &tenant, &owner, &h, "add", &[&["a", &topic]]).await);
    accepted(&command(&state, &tenant, &owner, &h_other, "add", &[&["o", &theirs]]).await);
    let relay = state.relay_keypair.public_key().to_hex();
    let archive = |keys: &Keys, folder: &str, value: &str, ago: u64| {
        let address = format!("39000:{relay}:{folder}");
        let event = signed_ago(
            keys,
            1851,
            &[
                &["a", &address],
                &["field", "archived"],
                &["value", value],
                &["h", folder],
            ],
            ago,
        );
        ingest_event(&state, &tenant, event, http_auth(keys))
    };
    // Somebody who is not the other team's owner or admin archives it: a
    // reader ignores that, and so does the relay.
    accepted(&archive(&outsider, &h_other, "true", 10).await);
    accepted(&archive(&owner, &h, "true", 10).await);

    let lists = || async {
        (
            entries(&state, &tenant, team).await,
            entries(&state, &tenant, other).await,
        )
    };
    let before = lists().await;
    let want = format!("invalid: archived: team {team} is archived; its list does not change");
    for (target, op, named) in [
        (&h, "add", vec![["o", waiting.as_str()]]),
        (&h, "remove", vec![["a", topic.as_str()]]),
        (&h, "set", vec![]),
        (&h, "add", vec![["a", topic.as_str()]]),
        (
            &h_other,
            "move",
            vec![["from", h.as_str()], ["o", d.as_str()]],
        ),
        (
            &h,
            "move",
            vec![["from", h_other.as_str()], ["o", theirs.as_str()]],
        ),
    ] {
        let named: Vec<&[&str]> = named.iter().map(|t| t.as_slice()).collect();
        coded(
            &command(&state, &tenant, &owner, target, op, &named).await,
            &want,
        );
    }
    assert_eq!(before, lists().await);
    // Nor where an add is applied, when it got past validation.
    let late = signed_ago(
        &owner,
        1852,
        &[&["h", &h], &["op", "add"], &["o", &waiting]],
        0,
    );
    let applied =
        crate::handlers::side_effects::handle_side_effects(&tenant, 1852, &late, &state, None).await;
    assert!(
        applied
            .as_ref()
            .is_err_and(|e| e.to_string().contains(&format!("{want}: not applied"))),
        "{applied:?}"
    );
    assert_eq!(before, lists().await);

    // A project still goes into it (pending Miky), and moves out of it and
    // back in (§6.5: an archived team keeps only its topics).
    let project = new_file(&state, &tenant, &owner, 30850, &h).await;
    accepted(&command(&state, &tenant, &owner, &h, "add", &[&["a", &project]]).await);
    let out: [&[&str]; 2] = [&["from", &h], &["a", &project]];
    accepted(&command(&state, &tenant, &owner, &h_other, "move", &out).await);
    let back: [&[&str]; 2] = [&["from", &h_other], &["a", &project]];
    accepted(&command(&state, &tenant, &owner, &h, "move", &back).await);
    assert!(entries(&state, &tenant, team)
        .await
        .contains(&vec!["a".to_string(), project.clone()]));

    // Restored, it takes adds and moves again.
    accepted(&archive(&owner, &h, "", 0).await);
    accepted(&command(&state, &tenant, &owner, &h, "add", &[&["o", &waiting]]).await);
    let tags: [&[&str]; 2] = [&["from", &h], &["o", &d]];
    accepted(&command(&state, &tenant, &owner, &h_other, "move", &tags).await);
    assert!(entries(&state, &tenant, other)
        .await
        .contains(&vec!["o".to_string(), d.clone()]));

    // Carrying the groups flag from before it was refused on a team, nothing
    // moves out of it either: the write gate refuses the source first.
    flag_archived(&state, team).await;
    let before = lists().await;
    let tags: [&[&str]; 2] = [&["from", &h], &["o", &waiting]];
    coded(
        &command(&state, &tenant, &owner, &h_other, "move", &tags).await,
        "invalid: archived: channel is archived",
    );
    assert_eq!(before, lists().await);
}

/// Set the groups `archived` flag on `channel` behind the relay's back, as
/// it stands on a team archived by a `kind:9002` before TEA-9.
async fn flag_archived(state: &AppState, channel: Uuid) {
    sqlx::query("UPDATE channels SET archived_at = NOW() WHERE id = $1")
        .bind(channel)
        .execute(state.db.pool())
        .await
        .expect("flag the channel archived");
}

/// A team is archived only by its `archived` field (TEA-9): a `kind:9002`
/// setting the groups flag on a team is refused with `archive-by-field`, the
/// Company team's included (before its own `company-team-kept`), and changes
/// nothing; on a conversation space, which holds no listing, it lands.
/// Somebody who may not change the settings gets the same answer on a team
/// as on a conversation space. A team carrying the flag refuses a roster
/// change as a team, and clearing the flag lands. A flag set before the group
/// became a team, sent again, is a duplicate.
/// Mutations: drop `refuse_archive_by_flag` → the team's flag lands → RED;
/// count `archived` again in the Company team's check → the Company team
/// answers `company-team-kept` → RED; check the flag before authorization →
/// the outsider is told `archive-by-field` on the team → RED; check it before
/// the duplicate → the resend is refused → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_team_is_archived_only_by_its_field() {
    let (state, tenant, owner, outsider, team) = team("archive-by-field").await;
    let space = create_channel(&state, &tenant, &owner, &[]).await;
    let company = create_team(&state, &tenant, &owner, &[]).await;
    crate::handlers::company_folder::mark_company_folder(&state, &tenant, company)
        .await
        .expect("mark the Company team");
    let flag = |channel: Uuid, value: &'static str| {
        let h = channel.to_string();
        let owner = owner.clone();
        let (state, tenant) = (state.clone(), tenant.clone());
        async move {
            let tags: [&[&str]; 2] = [&["h", &h], &["archived", value]];
            send(&state, &tenant, &owner, 9002, &tags).await
        }
    };
    let archived = |channel: Uuid| {
        let state = state.clone();
        let tenant = tenant.clone();
        async move {
            state
                .db
                .get_channel(buzz_db::Scope::Channel(tenant.community(), channel))
                .await
                .expect("channel")
                .archived_at
                .is_some()
        }
    };
    let want = "invalid: archive-by-field: a team is archived by its archived field, not by the groups flag";
    coded(&flag(team, "true").await, want);
    coded(&flag(company, "true").await, want);
    assert!(!archived(team).await && !archived(company).await);

    // A conversation space keeps the flag.
    accepted(&flag(space, "true").await);
    assert!(archived(space).await);

    // Somebody who may not change the settings is told so, team or not.
    let other_space = create_channel(&state, &tenant, &owner, &[]).await;
    for channel in [team, other_space] {
        let tags: [&[&str]; 2] = [&["h", &channel.to_string()], &["archived", "true"]];
        refused(
            &send(&state, &tenant, &outsider, 9002, &tags).await,
            "invalid: actor not authorized",
        );
    }

    // A team that carries the flag says so as a team, and can be unfrozen.
    flag_archived(&state, team).await;
    let h = team.to_string();
    let outsider_hex = outsider.public_key().to_hex();
    let want = format!("invalid: archived: team {team} is archived");
    for kind in [9000, 9001] {
        coded(
            &send(
                &state,
                &tenant,
                &owner,
                kind,
                &[&["h", &h], &["p", &outsider_hex]],
            )
            .await,
            &want,
        );
    }
    accepted(&flag(team, "false").await);
    assert!(!archived(team).await);

    // A `kind:9002` stored before its group became a team is answered as the
    // duplicate it is when sent again.
    let became = create_channel(&state, &tenant, &owner, &[]).await;
    let first = signed(
        &owner,
        9002,
        &[&["h", &became.to_string()], &["archived", "true"]],
    );
    let resend = || ingest_event(&state, &tenant, first.clone(), http_auth(&owner));
    accepted(&resend().await);
    accepted(&flag(became, "false").await);
    start_listing(&state, &tenant, &owner, became).await;
    match resend().await {
        Ok(ok) => assert!(
            ok.accepted && ok.message.starts_with("duplicate:"),
            "{}",
            ok.message
        ),
        Err(error) => panic!("a resend is a duplicate: {error:?}"),
    }
}

/// A topic the signer cannot open is never listed (TEA-9, decided at
/// kickoff): an add or a set of a topic in a private team the signer is not
/// on, by address or by id, is refused `not-member` with the same reason as
/// an address the relay holds nothing at, and changes no list; so is a remove
/// of a listed topic the remover cannot open. The access answer comes before
/// every other, the archive's included, so none tells whether a topic exists.
/// An add or set of an id the relay holds no file at answers the same. A
/// topic in an open team passes on to the home rule, and a remove of an
/// address or id the relay holds nothing at lands (clean-up).
/// Mutations: drop the `may_open_topics` check in `list_change_refusal` → the
/// private topic's add is refused `not-home` instead, and the missing one
/// lands → RED; take an unheld `o` as a plain entry → its add lands → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_topic_you_cannot_open_is_never_listed() {
    let (state, tenant, owner, stranger, team) = team("topic-access").await;
    let h = team.to_string();
    let private = create_team(&state, &tenant, &stranger, &[&["visibility", "private"]]).await;
    let open = create_team(&state, &tenant, &stranger, &[]).await;
    let (hidden_d, hidden) = new_topic(&state, &tenant, &stranger, &private.to_string()).await;
    let (_, visible) = new_topic(&state, &tenant, &stranger, &open.to_string()).await;
    let nothing = format!(
        "30840:{}:{}",
        stranger.public_key().to_hex(),
        Uuid::new_v4()
    );
    // An id the relay holds no file at answers as a hidden topic's id does.
    let unknown = Uuid::new_v4().to_string();
    let want = "restricted: not-member: you may list only a file you can open";
    for (op, entry) in [
        ("add", ["a", hidden.as_str()]),
        ("add", ["o", hidden_d.as_str()]),
        ("set", ["a", hidden.as_str()]),
        ("add", ["a", nothing.as_str()]),
        ("set", ["a", nothing.as_str()]),
        ("add", ["o", unknown.as_str()]),
        ("set", ["o", unknown.as_str()]),
    ] {
        coded(
            &command(&state, &tenant, &owner, &h, op, &[&entry]).await,
            want,
        );
    }
    assert!(entries(&state, &tenant, team).await.is_empty());
    // A topic the signer can open passes the access check, to the next rule.
    coded(
        &command(&state, &tenant, &owner, &h, "add", &[&["a", &visible]]).await,
        "invalid: not-home: ",
    );
    // A listing is cleaned of an address or an id the relay holds nothing at.
    accepted(&command(&state, &tenant, &owner, &h, "remove", &[&["a", &nothing]]).await);
    accepted(&command(&state, &tenant, &owner, &h, "remove", &[&["o", &unknown]]).await);
    // The write gate's own refusal carries the same code.
    coded(
        &command(
            &state,
            &tenant,
            &owner,
            &private.to_string(),
            "add",
            &[&["a", &visible]],
        )
        .await,
        "restricted: not-member: not a channel member",
    );

    // Listed here by its author, it is not taken off by the owner, who cannot
    // open it.
    let listed_d = list_a_hidden_topic(&state, &tenant, &owner, &stranger, team).await;
    let listed = entries(&state, &tenant, team).await;
    coded(
        &command(&state, &tenant, &owner, &h, "remove", &[&["o", &listed_d]]).await,
        want,
    );
    assert_eq!(listed, entries(&state, &tenant, team).await);

    // Archived, the team still answers `not-member` first for a topic the
    // signer cannot open, or one that does not exist.
    let relay = state.relay_keypair.public_key().to_hex();
    let address = format!("39000:{relay}:{h}");
    let archive: [&[&str]; 4] = [
        &["a", &address],
        &["field", "archived"],
        &["value", "true"],
        &["h", &h],
    ];
    accepted(&send(&state, &tenant, &owner, 1851, &archive).await);
    let (other_d, _) = new_topic(&state, &tenant, &stranger, &private.to_string()).await;
    for entry in [["o", other_d.as_str()], ["a", nothing.as_str()]] {
        coded(
            &command(&state, &tenant, &owner, &h, "add", &[&entry]).await,
            want,
        );
    }
}

/// A project inside a private team, named by its id, answers someone outside
/// the team as an id the relay holds nothing at does (`not-member`); only a
/// member is told `other-room` (record
/// a-refusal-starts-with-a-reason-code-every-app-reads: an access refusal
/// comes first).
/// Mutation: drop `may_list` in `validate_folder_command` → the
/// outsider is told `other-room` → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_file_inside_a_private_team_is_unknown_to_someone_outside() {
    let (state, tenant, owner, stranger, team) = team("inside-file-by-id").await;
    let private = create_team(&state, &tenant, &stranger, &[&["visibility", "private"]]).await;
    let open = create_team(&state, &tenant, &stranger, &[]).await;
    let d = Uuid::new_v4().to_string();
    let project: [&[&str]; 3] = [
        &["d", &d],
        &["name", "project"],
        &["h", &private.to_string()],
    ];
    accepted(&send(&state, &tenant, &stranger, 30850, &project).await);
    let (h, unknown) = (team.to_string(), Uuid::new_v4().to_string());
    for id in [&d, &unknown] {
        coded(
            &command(&state, &tenant, &owner, &h, "add", &[&["o", id]]).await,
            "restricted: not-member: you may list only a file you can open",
        );
    }
    coded(
        &command(
            &state,
            &tenant,
            &stranger,
            &open.to_string(),
            "add",
            &[&["o", &d]],
        )
        .await,
        "invalid: other-room: ",
    );
}

/// A list names only what the relay holds and the signer could read, whatever
/// its kind (PRI-10; record
/// a-teams-list-names-only-what-the-server-holds-and-you-could-read): a made-up
/// project, page or other address, a project inside a private team, and
/// somebody's author-only reminder all get the one `not-member` answer, in an
/// `add` or a `set`, and the list stays empty. A project the signer can read
/// lands, and a made-up address can still be removed.
/// Mutation: pass an unheld entry in `may_list` → the made-up project lands →
/// RED; drop the `event_visible_to_reader` check → the reminder lands → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn what_the_relay_does_not_hold_or_you_could_not_read_is_never_listed() {
    let (state, tenant, owner, stranger, team) = team("list-holds").await;
    let h = team.to_string();
    let them = stranger.public_key().to_hex();
    let private = create_team(&state, &tenant, &stranger, &[&["visibility", "private"]]).await;
    let open = create_team(&state, &tenant, &stranger, &[]).await;
    let project_in = |group: Uuid| {
        let d = Uuid::new_v4().to_string();
        (d.clone(), format!("30850:{them}:{d}"), group.to_string())
    };
    let (hidden_d, hidden, private_h) = project_in(private);
    let (seen_d, seen, open_h) = project_in(open);
    for (d, h) in [(&hidden_d, &private_h), (&seen_d, &open_h)] {
        let tags: [&[&str]; 3] = [&["d", d], &["name", "project"], &["h", h]];
        accepted(&send(&state, &tenant, &stranger, 30850, &tags).await);
    }
    let reminder = signed(&stranger, 30300, &[&["d", "r1"]]);
    let mut auth = http_auth(&stranger);
    if let crate::handlers::ingest::IngestAuth::Http { scopes, .. } = &mut auth {
        scopes.push(buzz_auth::Scope::UsersWrite);
    }
    accepted(&ingest_event(&state, &tenant, reminder, auth).await);

    let made_up = |kind: &str| format!("{kind}:{them}:{}", Uuid::new_v4());
    let (project, page, other) = (made_up("30850"), made_up("30842"), made_up("30023"));
    let reminder = format!("30300:{them}:r1");
    let want = "restricted: not-member: you may list only a file you can open";
    for (op, address) in [
        ("add", &project),
        ("set", &project),
        ("add", &page),
        ("add", &other),
        ("add", &hidden),
        ("set", &hidden),
        ("add", &reminder),
    ] {
        coded(
            &command(&state, &tenant, &owner, &h, op, &[&["a", address]]).await,
            want,
        );
    }
    assert!(entries(&state, &tenant, team).await.is_empty());
    accepted(&command(&state, &tenant, &owner, &h, "remove", &[&["a", &project]]).await);
    accepted(&command(&state, &tenant, &owner, &h, "add", &[&["a", &seen]]).await);
    assert_eq!(entries(&state, &tenant, team).await.len(), 1);
}

/// A listed project the signer cannot read is never taken off, by a `remove`
/// or by a `set` leaving it out, as for a topic (PRI-10): the list does not
/// change.
/// Mutation: drop the `gone` check of `may_list` in `list_change_refusal` →
/// the remove lands → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_listed_file_you_cannot_read_is_never_taken_off() {
    let (state, tenant, owner, stranger, team) = team("take-off-hidden").await;
    let h = team.to_string();
    // A group with no list, listed while open, then made private behind the
    // relay's back (as `list_a_hidden_topic` does): a project inside it is
    // on the team's list.
    let group = create_channel(&state, &tenant, &stranger, &[])
        .await
        .to_string();
    let d = Uuid::new_v4().to_string();
    let project: [&[&str]; 3] = [&["d", &d], &["name", "project"], &["h", &group]];
    accepted(&send(&state, &tenant, &stranger, 30850, &project).await);
    let stranger_hex = stranger.public_key().to_hex();
    let add: [&[&str]; 2] = [&["h", &h], &["p", &stranger_hex]];
    accepted(&send(&state, &tenant, &owner, 9000, &add).await);
    let address = format!("30850:{stranger_hex}:{d}");
    accepted(&command(&state, &tenant, &stranger, &h, "add", &[&["a", &address]]).await);
    made_private_behind_the_relays_back(&state, &tenant, &group).await;

    let listed = entries(&state, &tenant, team).await;
    let want = "restricted: not-member: you may list only a file you can open";
    coded(
        &command(&state, &tenant, &owner, &h, "remove", &[&["a", &address]]).await,
        want,
    );
    coded(
        &command(&state, &tenant, &owner, &h, "set", &[]).await,
        want,
    );
    assert_eq!(listed, entries(&state, &tenant, team).await);
}

/// A group whose file a team lists stays open (PRI-11): a `kind:9002` making
/// private a group that is not a team is refused `visibility-kept` while a
/// team lists one of its files, by address or by id, or a project names it by
/// `buzz-channel`, also when a later tag sets it open again. A group nobody
/// lists turns private, and so does a listed one once its file comes off.
/// A list change validated before its group turned private is not applied.
/// Mutations: drop the new check in `refuse_private_team_change` → the
/// listed group turns private → RED; drop the `o` arm of
/// `group_is_listed_or_placed` → the group listed by id turns private → RED;
/// drop its `buzz-channel` arm → the placed group turns private → RED; drop
/// the room check in `apply_folder_command` → the stale add lands → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_group_whose_file_a_team_lists_stays_open() {
    let (state, tenant, owner, _, team) = team("listed-stays-open").await;
    let h = team.to_string();
    let group = || async {
        create_channel(&state, &tenant, &owner, &[])
            .await
            .to_string()
    };
    let private = |g: &str| {
        let g = g.to_string();
        let (state, tenant, owner) = (&state, &tenant, &owner);
        async move {
            let tags: [&[&str]; 2] = [&["h", &g], &["visibility", "private"]];
            send(state, tenant, owner, 9002, &tags).await
        }
    };
    let kept = "invalid: visibility-kept: a group a team lists a file from, or a project names as its team, stays open";

    // Listed by address: a topic its author lists first.
    let by_address = group().await;
    let (_, topic) = new_topic(&state, &tenant, &owner, &by_address).await;
    accepted(&command(&state, &tenant, &owner, &h, "add", &[&["a", &topic]]).await);
    coded(&private(&by_address).await, kept);
    let and_back: [&[&str]; 3] = [
        &["h", &by_address],
        &["visibility", "private"],
        &["visibility", "open"],
    ];
    coded(&send(&state, &tenant, &owner, 9002, &and_back).await, kept);

    // Listed by id: a project, which comes off freely.
    let by_id = group().await;
    let project = new_file(&state, &tenant, &owner, 30850, &by_id).await;
    let id = project.rsplit(':').next().expect("d").to_string();
    accepted(&command(&state, &tenant, &owner, &h, "add", &[&["o", &id]]).await);
    coded(&private(&by_id).await, kept);
    accepted(&command(&state, &tenant, &owner, &h, "remove", &[&["o", &id]]).await);
    accepted(&private(&by_id).await);

    // Named as a project's team by `buzz-channel`, stored nowhere in it, in
    // each spelling ingest reads as the group's id.
    let spellings: [fn(&str) -> String; 3] = [
        |g| g.to_string(),
        |g| g.replace('-', "").to_uppercase(),
        |g| format!("urn:uuid:{g}"),
    ];
    for spell in spellings {
        let placed = group().await;
        let d = Uuid::new_v4().to_string();
        let named = spell(&placed);
        let project: [&[&str]; 3] = [&["d", &d], &["name", "placed"], &["buzz-channel", &named]];
        accepted(&send(&state, &tenant, &owner, 30850, &project).await);
        coded(&private(&placed).await, kept);
    }
    // A git project's `buzz-channel` says who reads the repository; it
    // keeps no group open.
    let bound = group().await;
    let d = Uuid::new_v4().to_string();
    let git: [&[&str]; 3] = [&["d", &d], &["name", "git"], &["buzz-channel", &bound]];
    let auth = crate::handlers::ingest::IngestAuth::Http {
        pubkey: owner.public_key(),
        scopes: vec![buzz_auth::Scope::ReposWrite],
        auth_method: crate::handlers::ingest::HttpAuthMethod::Nip98,
        issuer: None,
    };
    accepted(
        &Box::pin(ingest_event(
            &state,
            &tenant,
            signed(&owner, 30621, &git),
            auth,
        ))
        .await,
    );
    accepted(&private(&bound).await);

    // Control: a group nobody lists.
    accepted(&private(&group().await).await);

    // An add validated while its group was open, applied after it turned
    // private, is not applied.
    let stale = group().await;
    let file = new_file(&state, &tenant, &owner, 30850, &stale).await;
    let add = signed(&owner, 1852, &[&["h", &h], &["op", "add"], &["a", &file]]);
    accepted(&private(&stale).await);
    let applied = Box::pin(crate::handlers::side_effects::handle_side_effects(
        &tenant, 1852, &add, &state, None,
    ))
    .await;
    assert!(
        applied
            .as_ref()
            .is_err_and(|e| e.to_string().contains("not applied")),
        "{applied:?}"
    );
    assert!(!entries(&state, &tenant, team)
        .await
        .iter()
        .any(|t| t[1] == file));
}

/// A move puts on the target only what the mover could read (PRI-10, found at
/// the review of estiva-docs#552): naming a listed topic plus a private
/// team's project (by address or id), or a made-up issue, is refused
/// `not-member` and changes neither list. A project the source lists that the
/// relay no longer serves still moves with the topic, so a page moves with
/// everything listed under it.
/// Mutation: drop the `may_list` checks in `plan_move` → the private project
/// lands on the target → RED; pass `true` for the listed entries → the dead
/// project's move is refused → RED; drop the `by_id` check → a private
/// team's topic named by id answers `changed` → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_move_puts_on_the_target_only_what_the_mover_could_read() {
    let (state, tenant, owner, stranger, source) = team("move-holds").await;
    let target = create_team(&state, &tenant, &owner, &[]).await;
    let (from, to) = (source.to_string(), target.to_string());
    let me = owner.public_key().to_hex();
    let (_, topic) = new_topic(&state, &tenant, &owner, &from).await;
    let dead_d = Uuid::new_v4().to_string();
    let dead: [&[&str]; 3] = [&["d", &dead_d], &["name", "project"], &["h", &from]];
    let made = send(&state, &tenant, &owner, 30850, &dead).await;
    accepted(&made);
    let dead = format!("30850:{me}:{dead_d}");
    accepted(
        &command(
            &state,
            &tenant,
            &owner,
            &from,
            "add",
            &[&["a", &topic], &["a", &dead]],
        )
        .await,
    );

    let private = create_team(&state, &tenant, &stranger, &[&["visibility", "private"]]).await;
    let hidden_d = Uuid::new_v4().to_string();
    let hidden: [&[&str]; 3] = [
        &["d", &hidden_d],
        &["name", "project"],
        &["h", &private.to_string()],
    ];
    accepted(&send(&state, &tenant, &stranger, 30850, &hidden).await);
    let hidden = format!("30850:{}:{hidden_d}", stranger.public_key().to_hex());
    let issue = format!("30851:{me}:{}", Uuid::new_v4());
    // A topic inside the private team, named by its id from an old link: it
    // answers as the made-up issue does, never `changed` (Miky, 9 Dec).
    let (secret_d, _) = new_topic(&state, &tenant, &stranger, &private.to_string()).await;
    // One the mover can open, not listed by the source: `changed`, as before.
    let (seen_d, _) = new_topic(&state, &tenant, &owner, &to).await;

    let lists = || async {
        (
            entries(&state, &tenant, source).await,
            entries(&state, &tenant, target).await,
        )
    };
    let before = lists().await;
    for extra in [
        ["a", hidden.as_str()],
        ["o", hidden_d.as_str()],
        ["a", issue.as_str()],
        ["o", secret_d.as_str()],
    ] {
        let tags: [&[&str]; 3] = [&["from", &from], &["a", &topic], &extra];
        coded(
            &command(&state, &tenant, &owner, &to, "move", &tags).await,
            "restricted: not-member: you may list only a file you can open",
        );
        assert_eq!(before, lists().await);
    }
    let tags: [&[&str]; 3] = [&["from", &from], &["a", &topic], &["o", &seen_d]];
    refused(
        &command(&state, &tenant, &owner, &to, "move", &tags).await,
        "invalid: changed: the team a move leaves does not list",
    );
    assert_eq!(before, lists().await);

    removed_before_the_close(&state, &tenant, &made.expect("made").event_id).await;
    let tags: [&[&str]; 3] = [&["from", &from], &["a", &topic], &["a", &dead]];
    accepted(&command(&state, &tenant, &owner, &to, "move", &tags).await);
    let (left, arrived) = lists().await;
    assert!(left.is_empty(), "{left:?}");
    for address in [&topic, &dead] {
        assert!(arrived.iter().any(|t| &t[1] == address), "{arrived:?}");
    }
}

/// With no Company team marked, a topic made outside any team is listed
/// first only by its author (TEA-9 Done-when leg 4; record
/// every-server-has-a-company-team-and-without-one-the-first-team-to-list-a-topic-keeps-it):
/// QA-2 listing QA-1's topic, in either form or in a set, is refused
/// `author-lists-first` and changes no list; QA-1 listing it in the same team
/// is accepted, and that team keeps it.
/// Mutation: drop the `None` arm of the home check in `list_change_refusal`
/// → QA-2's add lands → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn with_no_company_team_only_the_author_lists_a_topic_first() {
    let state = state().await;
    let tenant = community(&state, "author-lists-first").await;
    let (qa1, qa2) = (Keys::generate(), Keys::generate());
    assert_eq!(
        state.db.company_folder(tenant.community()).await.unwrap(),
        None,
        "a workspace with no Company team"
    );
    let team = create_team(&state, &tenant, &qa2, &[]).await;
    let other = create_team(&state, &tenant, &qa2, &[]).await;
    let h = team.to_string();
    let outside = create_channel(&state, &tenant, &qa1, &[]).await.to_string();
    let (d, topic) = new_topic(&state, &tenant, &qa1, &outside).await;
    let want =
        "invalid: author-lists-first: a topic made outside any team is listed first by its author";
    for (op, entry) in [
        ("add", ["a", topic.as_str()]),
        ("add", ["o", d.as_str()]),
        ("set", ["a", topic.as_str()]),
    ] {
        coded(
            &command(&state, &tenant, &qa2, &h, op, &[&entry]).await,
            want,
        );
    }
    assert!(entries(&state, &tenant, team).await.is_empty());

    accepted(&command(&state, &tenant, &qa1, &h, "add", &[&["o", &d]]).await);
    assert_eq!(
        entries(&state, &tenant, team).await,
        vec![vec!["o".to_string(), d.clone()]]
    );
    // That team keeps it: it leaves only by moving.
    coded(
        &command(
            &state,
            &tenant,
            &qa1,
            &other.to_string(),
            "add",
            &[&["a", &topic]],
        )
        .await,
        "invalid: changed: a topic is listed by one team",
    );
}

/// Each Company team refusal carries its code (TEA-7's rules, TEA-9's
/// codes): a ttl on the Company team is `company-team-kept`, someone not in
/// the company put on it is `not-in-company`, and a service key put on any
/// team is `service-key`, also when a `kind:9000` names several and all are
/// refused for it.
/// Mutation: answer an all-refused `kind:9000` with an uncoded report → the
/// two service keys answer without `service-key` → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn each_company_team_refusal_carries_its_code() {
    let (state, tenant, owner, outsider, team) = team("company-codes").await;
    let company = create_team(&state, &tenant, &owner, &[]).await;
    crate::handlers::company_folder::mark_company_folder(&state, &tenant, company)
        .await
        .expect("mark the Company team");
    let c = company.to_string();
    coded(
        &send(
            &state,
            &tenant,
            &owner,
            9002,
            &[&["h", &c], &["ttl", "3600"]],
        )
        .await,
        "invalid: company-team-kept: the Company team is kept for good",
    );
    let outsider_hex = outsider.public_key().to_hex();
    coded(
        &send(
            &state,
            &tenant,
            &owner,
            9000,
            &[&["h", &c], &["p", &outsider_hex]],
        )
        .await,
        "invalid: not-in-company: only someone in the company is on the Company team",
    );
    let mut services = Vec::new();
    for _ in 0..2 {
        let service = Keys::generate().public_key().to_hex();
        let admitted = state
            .db
            .admit_relay_member(
                tenant.community(),
                &service,
                "member",
                true,
                None,
                &state.relay_keypair,
            )
            .await
            .expect("admit a service key");
        assert!(admitted.outcome, "the service key is admitted");
        services.push(service);
    }
    let h = team.to_string();
    coded(
        &send(
            &state,
            &tenant,
            &owner,
            9000,
            &[&["h", &h], &["p", &services[0]]],
        )
        .await,
        "invalid: service-key: a key that only does a job is on no team",
    );
    // Several people all refused for one code: the report carries it.
    let both: [&[&str]; 3] = [&["h", &h], &["p", &services[0]], &["p", &services[1]]];
    coded(
        &send(&state, &tenant, &owner, 9000, &both).await,
        "invalid: service-key: {",
    );
}

/// The id of a topic `stranger` lists on `owner`'s `team` that `owner` cannot
/// open. Nothing moves out of a private team and nothing inside one is listed
/// outside it (PRI-2), and a group whose file a team lists stays open
/// (PRI-11), so no event reaches this state any more; it stands for what such
/// a group was left as before PRI-11. The stranger, added to the team for it,
/// makes the topic in a group of theirs with no list, lists it here (with no
/// Company team its author lists it first), and the group is then made
/// private behind the relay's back.
async fn list_a_hidden_topic(
    state: &Arc<AppState>,
    tenant: &TenantContext,
    owner: &Keys,
    stranger: &Keys,
    team: Uuid,
) -> String {
    let h = team.to_string();
    let group = create_channel(state, tenant, stranger, &[])
        .await
        .to_string();
    let (hidden_d, _) = new_topic(state, tenant, stranger, &group).await;
    let stranger_hex = stranger.public_key().to_hex();
    let add: [&[&str]; 2] = [&["h", &h], &["p", &stranger_hex]];
    accepted(&send(state, tenant, owner, 9000, &add).await);
    let listed: [&[&str]; 1] = [&["o", &hidden_d]];
    accepted(&command(state, tenant, stranger, &h, "add", &listed).await);
    made_private_behind_the_relays_back(state, tenant, &group).await;
    hidden_d
}

/// Make `group` private in the store, as a `kind:9002` did before PRI-11
/// refused it for a group a team lists from, and forget what the relay
/// cached of who may read it.
async fn made_private_behind_the_relays_back(
    state: &Arc<AppState>,
    tenant: &TenantContext,
    group: &str,
) {
    let group = Uuid::parse_str(group).expect("group id");
    sqlx::query("UPDATE channels SET visibility = 'private' WHERE id = $1")
        .bind(group)
        .execute(state.db.pool())
        .await
        .expect("make the group private");
    state.invalidate_all_accessible_channels(tenant);
    state.invalidate_channel_visibility(tenant, group);
}

/// The owner's team and the id of a topic it lists that the owner cannot
/// open ([`list_a_hidden_topic`]).
async fn a_hidden_topic_on_the_team(
    label: &str,
) -> (Arc<AppState>, TenantContext, Keys, Uuid, String) {
    let (state, tenant, owner, stranger, team) = team(label).await;
    let hidden_d = list_a_hidden_topic(&state, &tenant, &owner, &stranger, team).await;
    (state, tenant, owner, team, hidden_d)
}

/// A move into an archived team gives the same answer for a topic the signer
/// cannot open as for one that does not exist (TEA-9 security review): the
/// source's list decides `changed` first, and the archive answers only for
/// what moves.
/// Mutation: run `archive_keeps` over every named entry before `moved()` in
/// `plan_move` → the private topic answers `archived`, the missing one
/// `changed` → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_move_into_an_archived_team_says_nothing_of_a_topic_you_cannot_open() {
    let (state, tenant, owner, stranger, archived) = team("move-oracle").await;
    let source = create_team(&state, &tenant, &owner, &[]).await;
    let private = create_team(&state, &tenant, &stranger, &[&["visibility", "private"]]).await;
    let (_, hidden) = new_topic(&state, &tenant, &stranger, &private.to_string()).await;
    let nothing = format!(
        "30840:{}:{}",
        stranger.public_key().to_hex(),
        Uuid::new_v4()
    );
    let (h, from) = (archived.to_string(), source.to_string());
    let relay = state.relay_keypair.public_key().to_hex();
    let address = format!("39000:{relay}:{h}");
    let archive: [&[&str]; 4] = [
        &["a", &address],
        &["field", "archived"],
        &["value", "true"],
        &["h", &h],
    ];
    accepted(&send(&state, &tenant, &owner, 1851, &archive).await);
    for topic in [&hidden, &nothing] {
        let tags: [&[&str]; 2] = [&["from", &from], &["a", topic]];
        coded(
            &command(&state, &tenant, &owner, &h, "move", &tags).await,
            "invalid: changed: the team a move leaves does not list ",
        );
    }
}

/// 85a28cac: a person's own agent, not on the team's list, archives a team its
/// person owns, and the relay refuses what an archived team refuses, as every
/// app shows it archived; its restore counts too. On a team where the agent's
/// own old owner row stands beside a person who is not its own, its archive
/// counts for nothing. Whose agent it is comes from its profile.
/// Mutations: drop the agents loop in `team_is_archived` → the add lands in
/// the archived team → RED; count listed keys without reading their profiles →
/// the agent row's archive counts and the second team refuses → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_team_a_persons_agent_archived_is_archived_for_its_person() {
    let (state, tenant, person, other, team) = team("agent-archive").await;
    let agent = Keys::generate();
    for keys in [&person, &other] {
        sqlx::query(
            "INSERT INTO relay_members (community_id, pubkey, role) VALUES ($1, $2, 'member') \
             ON CONFLICT DO NOTHING",
        )
        .bind(tenant.community().as_uuid())
        .bind(keys.public_key().to_hex())
        .execute(state.db.pool())
        .await
        .expect("seat the person in the workspace");
    }
    let line =
        buzz_sdk::nip_oa::compute_auth_tag(&person, &agent.public_key(), "").expect("owner line");
    let profile = EventBuilder::new(Kind::Metadata, r#"{"name":"Claude","bot":true}"#)
        .tags([buzz_sdk::nip_oa::parse_auth_tag(&line).expect("auth tag")])
        .sign_with_keys(&agent)
        .expect("sign profile");
    let mut auth = http_auth(&agent);
    if let crate::handlers::ingest::IngestAuth::Http { scopes, .. } = &mut auth {
        scopes.push(buzz_auth::Scope::UsersWrite);
    }
    accepted(&ingest_event(&state, &tenant, profile, auth).await);

    let relay = state.relay_keypair.public_key().to_hex();
    let archive = |team: Uuid, value: &'static str| {
        let (state, tenant, agent) = (state.clone(), tenant.clone(), agent.clone());
        let relay = relay.clone();
        async move {
            let (h, address) = (team.to_string(), format!("39000:{relay}:{team}"));
            let tags: [&[&str]; 4] = [
                &["a", &address],
                &["field", "archived"],
                &["value", value],
                &["h", &h],
            ];
            // An archive a little before its restore, so the two never tie on
            // the second and the newest is the one the step means.
            let ago = if value == "true" { 30 } else { 0 };
            let change = EventBuilder::new(Kind::Custom(1851), "")
                .tags(tags.iter().map(|t| Tag::parse(t.iter().copied()).unwrap()))
                .custom_created_at(nostr::Timestamp::from(
                    nostr::Timestamp::now().as_secs() - ago,
                ))
                .sign_with_keys(&agent)
                .expect("sign");
            Box::pin(ingest_event(&state, &tenant, change, http_auth(&agent))).await
        }
    };
    let h = team.to_string();
    let (first, _) = new_topic(&state, &tenant, &person, &h).await;
    accepted(&archive(team, "true").await);
    coded(
        &command(&state, &tenant, &person, &h, "add", &[&["o", &first]]).await,
        &format!("invalid: archived: team {team} is archived"),
    );
    accepted(&archive(team, "").await);
    accepted(&command(&state, &tenant, &person, &h, "add", &[&["o", &first]]).await);

    // Its own owner row, beside a person who is not its own: its archive is nobody's.
    let theirs = create_team(&state, &tenant, &other, &[]).await;
    state
        .db
        .add_member(buzz_db::Scope::Channel(tenant.community(), theirs),
            agent.public_key().as_bytes(),
            buzz_db::channel::MemberRole::Owner,
            Some(other.public_key().as_bytes()),
        )
        .await
        .expect("the agent's old owner row");
    accepted(&archive(theirs, "true").await);
    let (third, _) = new_topic(&state, &tenant, &other, &theirs.to_string()).await;
    accepted(
        &command(
            &state,
            &tenant,
            &other,
            &theirs.to_string(),
            "add",
            &[&["o", &third]],
        )
        .await,
    );

    // A team with no owner: the workspace's admins look after it, and an agent
    // the roster still names as an admin is not one of them (it holds no
    // workspace role), so its archive is nobody's.
    let steward = workspace_admin(&state, &tenant).await;
    let _ = state
        .db
        .add_relay_member(buzz_db::Scope::Home(tenant.community()),
            &agent.public_key().to_hex(),
            "admin",
            None,
            &state.relay_keypair,
        )
        .await
        .expect("a stale admin row for the agent");
    let ownerless = create_team(&state, &tenant, &other, &[]).await;
    let o = ownerless.to_string();
    accepted(&send(&state, &tenant, &other, 9022, &[&["h", &o]]).await);
    let (fourth, _) = new_topic(&state, &tenant, &steward, &o).await;
    accepted(&archive(ownerless, "true").await);
    accepted(&command(&state, &tenant, &steward, &o, "add", &[&["o", &fourth]]).await);

    // A person not in the workspace: their agent's archive counts for nothing.
    let loner = Keys::generate();
    let lonely = create_team(&state, &tenant, &loner, &[]).await;
    let theirs_agent = Keys::generate();
    let line = buzz_sdk::nip_oa::compute_auth_tag(&loner, &theirs_agent.public_key(), "")
        .expect("owner line");
    let profile = EventBuilder::new(Kind::Metadata, r#"{"name":"Claude","bot":true}"#)
        .tags([buzz_sdk::nip_oa::parse_auth_tag(&line).expect("auth tag")])
        .sign_with_keys(&theirs_agent)
        .expect("sign profile");
    let mut auth = http_auth(&theirs_agent);
    if let crate::handlers::ingest::IngestAuth::Http { scopes, .. } = &mut auth {
        scopes.push(buzz_auth::Scope::UsersWrite);
    }
    accepted(&ingest_event(&state, &tenant, profile, auth).await);
    let l = lonely.to_string();
    let address = format!("39000:{relay}:{lonely}");
    let tags: [&[&str]; 4] = [
        &["a", &address],
        &["field", "archived"],
        &["value", "true"],
        &["h", &l],
    ];
    accepted(&send(&state, &tenant, &theirs_agent, 1851, &tags).await);
    let (fifth, _) = new_topic(&state, &tenant, &loner, &l).await;
    accepted(&command(&state, &tenant, &loner, &l, "add", &[&["o", &fifth]]).await);
}

/// A `set` that leaves out a listed topic the signer cannot open is refused
/// `not-member`, as a `remove` of it is, and changes no list (TEA-9 security
/// review).
/// Mutation: check only the entries a `set` adds in `list_change_refusal` →
/// the set answers `leaves-by-moving` → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_set_never_takes_off_a_topic_you_cannot_open() {
    let (state, tenant, owner, team, _) = a_hidden_topic_on_the_team("set-hidden").await;
    let listed = entries(&state, &tenant, team).await;
    coded(
        &command(&state, &tenant, &owner, &team.to_string(), "set", &[]).await,
        "restricted: not-member: you may list only a file you can open",
    );
    assert_eq!(listed, entries(&state, &tenant, team).await);
}

/// A move lists its topics on the target, so a topic the signer cannot open
/// does not move, and nothing changes (TEA-9 security review).
/// Mutation: drop the `may_open_topics` check in `plan_move` → the move lands
/// → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_topic_you_cannot_open_never_moves() {
    let (state, tenant, owner, team, hidden_d) = a_hidden_topic_on_the_team("move-hidden").await;
    let other = create_team(&state, &tenant, &owner, &[]).await;
    let lists = || async {
        (
            entries(&state, &tenant, team).await,
            entries(&state, &tenant, other).await,
        )
    };
    let before = lists().await;
    let tags: [&[&str]; 2] = [&["from", &team.to_string()], &["o", &hidden_d]];
    coded(
        &command(&state, &tenant, &owner, &other.to_string(), "move", &tags).await,
        "restricted: not-member: you may list only a file you can open",
    );
    assert_eq!(before, lists().await);
}

/// A topic made with no `h` is anyone's to open in the workspace, and goes
/// through the home rule like any topic made outside a team (TEA-9 security
/// review): with no Company team, its author lists it first and another
/// member is refused `author-lists-first`; with one, it goes home there.
/// Mutation: refuse a topic with no `h` in `may_open_topics` → every add
/// answers `not-member` → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_topic_with_no_team_is_listed_by_the_home_rule() {
    let state = state().await;
    let unteamed = |tenant: TenantContext, keys: Keys| {
        let state = state.clone();
        async move {
            let d = Uuid::new_v4().to_string();
            let tags: [&[&str]; 2] = [&["d", &d], &["title", "topic"]];
            accepted(&send(&state, &tenant, &keys, 30840, &tags).await);
            d
        }
    };
    let (qa1, qa2) = (Keys::generate(), Keys::generate());

    let tenant = community(&state, "unteamed-no-company").await;
    let h = create_team(&state, &tenant, &qa2, &[]).await.to_string();
    let d = unteamed(tenant.clone(), qa1.clone()).await;
    coded(
        &command(&state, &tenant, &qa2, &h, "add", &[&["o", &d]]).await,
        "invalid: author-lists-first: ",
    );
    accepted(&command(&state, &tenant, &qa1, &h, "add", &[&["o", &d]]).await);

    let tenant = community(&state, "unteamed-company").await;
    let team = create_team(&state, &tenant, &qa1, &[]).await.to_string();
    let company = create_team(&state, &tenant, &qa1, &[]).await;
    crate::handlers::company_folder::mark_company_folder(&state, &tenant, company)
        .await
        .expect("mark the Company team");
    let d = unteamed(tenant.clone(), qa1.clone()).await;
    coded(
        &command(&state, &tenant, &qa1, &team, "add", &[&["o", &d]]).await,
        "invalid: not-home: ",
    );
    let home = company.to_string();
    accepted(&command(&state, &tenant, &qa1, &home, "add", &[&["o", &d]]).await);
}

/// A team's last owner leaves it, and the workspace's owners and admins look
/// after the team: they rename it, give its roles, archive it and remove its
/// members without being on it. Nobody else does, they do not while the team
/// has an owner, and the Company team still keeps its last owner (TEA-10).
/// Mutations: put back the last-owner check in `decide_self_departure` or
/// `remove_member` → the leave is refused → RED; drop the ownerless check in
/// `may_change_group_settings`, `validate_put_user`/`put_members`,
/// `team_is_archived` or the 9001 arm → the steward's step is refused or its
/// archive is ignored → RED; drop the "no owner" condition → the steward
/// renames a team that has an owner → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_teams_last_owner_leaves_and_the_workspaces_admins_look_after_it() {
    let (state, tenant, owner, outsider, team) = team("last-owner-leaves").await;
    let (steward, person) = (workspace_admin(&state, &tenant).await, Keys::generate());
    let h = team.to_string();
    let person_hex = person.public_key().to_hex();
    accepted(
        &send(
            &state,
            &tenant,
            &owner,
            9000,
            &[&["h", &h], &["p", &person_hex]],
        )
        .await,
    );
    let rename = |keys: &Keys, name: &'static str| {
        let (state, tenant, keys, h) = (state.clone(), tenant.clone(), keys.clone(), h.clone());
        async move {
            let tags: [&[&str]; 2] = [&["h", &h], &["name", name]];
            send(&state, &tenant, &keys, 9002, &tags).await
        }
    };
    let roles = || async {
        let mut roles: Vec<(String, String)> = state
            .db
            .get_members(buzz_db::Scope::Channel(tenant.community(), team))
            .await
            .expect("members")
            .into_iter()
            .map(|m| (hex::encode(m.pubkey), m.role))
            .collect();
        roles.sort();
        roles
    };

    // While the team has an owner, a workspace admin is nobody special on it.
    refused(
        &rename(&steward, "taken over").await,
        "actor not authorized",
    );

    // Its only owner leaves; the team stays, with nobody as owner.
    accepted(&send(&state, &tenant, &owner, 9022, &[&["h", &h]]).await);
    assert_eq!(
        roles().await,
        vec![(person_hex.clone(), "member".to_string())]
    );

    // Somebody who is not a workspace admin still may not act on it.
    refused(&rename(&outsider, "outsider").await, "actor not authorized");
    let outsider_hex = outsider.public_key().to_hex();
    refused(
        &send(
            &state,
            &tenant,
            &person,
            9000,
            &[&["h", &h], &["p", &outsider_hex, "admin"]],
        )
        .await,
        "only owners/admins may grant elevated roles",
    );

    // The workspace admin renames it and gives its roles, without joining it.
    accepted(&rename(&steward, "looked after").await);
    accepted(
        &send(
            &state,
            &tenant,
            &steward,
            9000,
            &[&["h", &h], &["p", &person_hex, "admin"]],
        )
        .await,
    );
    assert_eq!(
        roles().await,
        vec![(person_hex.clone(), "admin".to_string())]
    );

    // And removes its members.
    let other = Keys::generate();
    let other_hex = other.public_key().to_hex();
    accepted(
        &send(
            &state,
            &tenant,
            &steward,
            9000,
            &[&["h", &h], &["p", &other_hex]],
        )
        .await,
    );
    accepted(
        &send(
            &state,
            &tenant,
            &steward,
            9001,
            &[&["h", &h], &["p", &other_hex]],
        )
        .await,
    );
    assert_eq!(
        roles().await,
        vec![(person_hex.clone(), "admin".to_string())]
    );

    // Their archive counts, as its owners' would; an outsider's never does.
    let relay = state.relay_keypair.public_key().to_hex();
    let address = format!("39000:{relay}:{h}");
    let archive = |keys: &Keys| {
        let event = signed_ago(
            keys,
            1851,
            &[
                &["a", &address],
                &["field", "archived"],
                &["value", "true"],
                &["h", &h],
            ],
            0,
        );
        ingest_event(&state, &tenant, event, http_auth(keys))
    };
    let (first, _) = new_topic(&state, &tenant, &person, &h).await;
    let (second, _) = new_topic(&state, &tenant, &person, &h).await;
    accepted(&archive(&outsider).await);
    accepted(&command(&state, &tenant, &person, &h, "add", &[&["o", &first]]).await);
    accepted(&archive(&steward).await);
    coded(
        &command(&state, &tenant, &person, &h, "add", &[&["o", &second]]).await,
        &format!("invalid: archived: team {team} is archived"),
    );

    // The Company team still keeps its last owner.
    let company = create_team(&state, &tenant, &owner, &[]).await;
    crate::handlers::company_folder::mark_company_folder(&state, &tenant, company)
        .await
        .expect("mark the Company team");
    refused(
        &send(
            &state,
            &tenant,
            &owner,
            9022,
            &[&["h", &company.to_string()]],
        )
        .await,
        "cannot remove the last owner",
    );
}

/// A workspace owner or admin, for the TEA-10 tests.
async fn workspace_admin(state: &Arc<AppState>, tenant: &TenantContext) -> Keys {
    let steward = Keys::generate();
    let _ = state
        .db
        .add_relay_member(buzz_db::Scope::Home(tenant.community()),
            &steward.public_key().to_hex(),
            "admin",
            None,
            &state.relay_keypair,
        )
        .await
        .expect("a workspace admin");
    steward
}

/// Only a team is looked after: a group that is not a team (no listing) keeps
/// its last owner, and a workspace admin is nobody special on one with no
/// owner. A private team is looked after like an open one, by a workspace
/// admin who is not on it (TEA-10).
/// Mutations: drop `holds_folder_state` from `keeps_last_owner` → the group's
/// last owner leaves → RED; from `looks_after_ownerless_team` → the steward
/// renames the group → RED; drop the steward exception in ingest's membership
/// check → the private team's add is refused → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn only_a_team_is_looked_after_a_private_one_too() {
    let (state, tenant, owner, outsider, _) = team("only-teams-looked-after").await;
    let steward = workspace_admin(&state, &tenant).await;
    let other_hex = Keys::generate().public_key().to_hex();

    let group = create_channel(&state, &tenant, &owner, &[]).await;
    let g = group.to_string();
    refused(
        &send(&state, &tenant, &owner, 9022, &[&["h", &g]]).await,
        "cannot remove the last owner",
    );
    sqlx::query("UPDATE channel_members SET role = 'member' WHERE channel_id = $1")
        .bind(group)
        .execute(state.db.pool())
        .await
        .expect("leave the group with no owner");
    refused(
        &send(
            &state,
            &tenant,
            &steward,
            9002,
            &[&["h", &g], &["name", "taken"]],
        )
        .await,
        "actor not authorized",
    );

    // A private team its last owner left is looked after too: the workspace
    // admin, not on it, adds someone and removes them.
    let private = create_team(
        &state,
        &tenant,
        &owner,
        &[&["channel_type", "forum"], &["visibility", "private"]],
    )
    .await;
    let p = private.to_string();
    accepted(&send(&state, &tenant, &owner, 9022, &[&["h", &p]]).await);
    accepted(
        &send(
            &state,
            &tenant,
            &steward,
            9000,
            &[&["h", &p], &["p", &other_hex]],
        )
        .await,
    );
    accepted(
        &send(
            &state,
            &tenant,
            &steward,
            9001,
            &[&["h", &p], &["p", &other_hex]],
        )
        .await,
    );
    // Somebody who is not a workspace admin is not let in by this.
    refused(
        &send(
            &state,
            &tenant,
            &outsider,
            9000,
            &[&["h", &p], &["p", &other_hex]],
        )
        .await,
        "not-member",
    );
}

/// A person's own agent listed as a team's owner is no owner: once its
/// person, the last real owner, leaves, the team has none and the
/// workspace's admins look after it (SPEC §3.3). Its row is one from before
/// the twins rule, which no add can make now.
/// Mutation: drop the agent-row exclusion from `ACTS_AS_OWNER_OF_OWNERLESS`
/// → the steward's rename is refused → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn an_agent_listed_as_owner_leaves_a_team_with_none() {
    let (state, tenant, owner, _, team) = team("agent-owner-is-no-owner").await;
    let steward = workspace_admin(&state, &tenant).await;
    let agent = Keys::generate();
    for keys in [&owner, &agent] {
        state
            .db
            .ensure_user(buzz_db::Scope::Home(tenant.community()), keys.public_key().as_bytes())
            .await
            .expect("user");
    }
    assert!(state
        .db
        .set_agent_owner(buzz_db::Scope::Home(tenant.community()),
            agent.public_key().as_bytes(),
            owner.public_key().as_bytes(),
        )
        .await
        .expect("set agent owner"));
    state
        .db
        .add_member(buzz_db::Scope::Channel(tenant.community(), team),
            agent.public_key().as_bytes(),
            buzz_db::channel::MemberRole::Owner,
            Some(owner.public_key().as_bytes()),
        )
        .await
        .expect("the agent's owner row");
    let t = team.to_string();
    accepted(&send(&state, &tenant, &owner, 9022, &[&["h", &t]]).await);
    accepted(
        &send(
            &state,
            &tenant,
            &steward,
            9002,
            &[&["h", &t], &["name", "looked after"]],
        )
        .await,
    );
}

/// NOA-1: a team-local moderation action by a person's own agent is judged by
/// its person's role in the team, never by its own row (SPEC §3.3): accepted
/// in its person's team with no row of its own, refused in a team where only
/// its own old owner row stands.
/// Mutation: reading the agent's own role in `authorize_moderation_action`
/// refuses the first and accepts the second → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_moderators_agent_moderates_where_its_person_does() {
    use crate::handlers::moderation_authz::{
        authorize_moderation_action, ModerationAction, ModerationTarget,
    };
    let (state, tenant, person, outsider, theirs) = team("agent-moderation").await;
    let elsewhere = create_team(&state, &tenant, &outsider, &[]).await;
    let agent = Keys::generate();
    for keys in [&person, &agent] {
        state
            .db
            .ensure_user(buzz_db::Scope::Home(tenant.community()), keys.public_key().as_bytes())
            .await
            .expect("ensure user");
    }
    assert!(state
        .db
        .set_agent_owner(buzz_db::Scope::Home(tenant.community()),
            agent.public_key().as_bytes(),
            person.public_key().as_bytes(),
        )
        .await
        .expect("set agent owner"));
    let pool = state.db.pool().clone();
    sqlx::query(
        "INSERT INTO relay_members (community_id, pubkey, role) VALUES ($1, $2, 'member') \
         ON CONFLICT DO NOTHING",
    )
    .bind(tenant.community().as_uuid())
    .bind(person.public_key().to_hex())
    .execute(&pool)
    .await
    .expect("seat the person on the relay");
    sqlx::query(
        "INSERT INTO channel_members (community_id, channel_id, pubkey, role) \
         VALUES ($1, $2, $3, 'owner')",
    )
    .bind(tenant.community().as_uuid())
    .bind(elsewhere)
    .bind(agent.public_key().as_bytes().as_slice())
    .execute(&pool)
    .await
    .expect("seat the agent's old owner row");

    let target = [7u8; 32];
    let actor = agent.public_key().to_bytes();
    let moderate = |team: Uuid| {
        authorize_moderation_action(
            &tenant,
            &state,
            &actor,
            Some(team),
            ModerationTarget::Event(&target),
            ModerationAction::DeleteMessage,
        )
    };
    moderate(theirs)
        .await
        .expect("the agent moderates where its person owns the team");
    assert!(
        moderate(elsewhere).await.is_err(),
        "the agent's own owner row grants nothing"
    );
}

/// Where `event_id` is stored: `Some(channel)` in a channel, `None` globally.
async fn stored_in(state: &AppState, tenant: &TenantContext, event_id: &str) -> Option<Uuid> {
    let query = buzz_db::event::EventQuery {
        ids: Some(vec![hex::decode(event_id).expect("hex id")]),
        ..buzz_db::event::EventQuery::for_community(tenant.community())
    };
    let found = state
        .db
        .query_events(query.scope(), &query)
        .await
        .expect("query");
    let row = found.into_iter().next().expect("stored");
    row.channel_id.filter(|ch| *ch != buzz_db::HOME_CHANNEL_ID)
}

/// A private team's own archive is stored where its name and members are,
/// so everyone in the workspace reads it, and the relay still reads the
/// team as archived from it; an open team's archive stays in the team; a
/// front is never archived on its own (SPEC §3).
/// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/whether-a-private-team-is-archived-is-read-by-the-whole-company.md
/// Mutation: store it in the team (drop `is_private_team_archive`) → the
/// archive is stored in the team → RED; read only the team's channel in
/// `archived_by` → the team reads as not archived → RED; drop the front
/// refusal → the front's archive lands → RED; drop the signer test → the
/// member's archive is stored globally → RED; drop the only-archived test →
/// the bundled change is stored globally → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_private_teams_archive_is_read_by_everyone_and_its_front_is_archived_only_with_it() {
    let (state, tenant, owner, member, open) = team("private-archive").await;
    let private = create_team(&state, &tenant, &owner, &[&["visibility", "private"]]).await;
    let front = state
        .db
        .get_channel(buzz_db::Scope::Channel(tenant.community(), private))
        .await
        .expect("team")
        .front
        .expect("a private team has a front");
    let relay = state.relay_keypair.public_key().to_hex();
    let archive = |team: Uuid, value: &'static str| {
        let (state, tenant, owner) = (state.clone(), tenant.clone(), owner.clone());
        let (h, address) = (team.to_string(), format!("39000:{relay}:{team}"));
        async move {
            let tags: [&[&str]; 5] = [
                &["a", &address],
                &["O", &h],
                &["field", "archived"],
                &["value", value],
                &["h", &h],
            ];
            // An archive is dated ten seconds back, so the restore after it is
            // newer rather than tied on the second (ties go by id).
            let ago = if value.is_empty() { 0 } else { 10 };
            let event = signed_ago(&owner, 1851, &tags, ago);
            Box::pin(ingest_event(&state, &tenant, event, http_auth(&owner))).await
        }
    };
    let id = |result: Result<IngestResult, IngestError>| {
        accepted(&result);
        result.expect("accepted").event_id
    };
    let is_archived = |team: Uuid| {
        let (state, tenant) = (state.clone(), tenant.clone());
        async move {
            crate::handlers::side_effects::team_is_archived(&tenant, &state, team)
                .await
                .expect("read")
        }
    };

    let archived = id(archive(private, "true").await);
    assert_eq!(
        stored_in(&state, &tenant, &archived).await,
        None,
        "stored where everyone reads it"
    );
    assert!(
        is_archived(private).await,
        "the relay reads the team as archived"
    );
    assert!(is_archived(front).await, "and its front with it");
    let restored = id(archive(private, "").await);
    assert_eq!(stored_in(&state, &tenant, &restored).await, None);
    assert!(!is_archived(private).await, "restored");

    // An open team's archive stays in the team, where everyone already reads it.
    let open_archive = id(archive(open, "true").await);
    assert_eq!(stored_in(&state, &tenant, &open_archive).await, Some(open));

    // A plain member's archive does not count, so its note stays with the
    // members; so does a change that bundles another field with archived.
    let h = private.to_string();
    let address = format!("39000:{relay}:{private}");
    let person = member.public_key().to_hex();
    accepted(&send(&state, &tenant, &owner, 9000, &[&["h", &h], &["p", &person]]).await);
    let tags: [&[&str]; 5] = [
        &["a", &address],
        &["O", &h],
        &["field", "archived"],
        &["value", "true"],
        &["h", &h],
    ];
    let by_member = id(send(&state, &tenant, &member, 1851, &tags).await);
    assert_eq!(
        stored_in(&state, &tenant, &by_member).await,
        Some(private),
        "a member's archive stays inside"
    );
    assert!(!is_archived(private).await, "and does not archive the team");
    let bundled: [&[&str]; 5] = [
        &["a", &address],
        &["O", &h],
        &["set", "archived", "true"],
        &["set", "name", "Renamed"],
        &["h", &h],
    ];
    let bundled = id(send(&state, &tenant, &owner, 1851, &bundled).await);
    assert_eq!(
        stored_in(&state, &tenant, &bundled).await,
        Some(private),
        "a bundled change stays inside"
    );

    // The front is archived only with its team, even by the team's owner.
    coded(
        &archive(front, "true").await,
        "invalid: front-of-team: a private team's public side is archived with the team",
    );
}

const PRIVATE_TEAM_ARCHIVE_GLOBAL: &str =
    include_str!("../../../../scripts/maintenance/private_team_archive_global.sql");

/// Run scripts/maintenance/private_team_archive_global.sql as psql would,
/// naming this relay's key; returns how many rows it moved.
async fn move_private_team_archives(state: &AppState) -> i64 {
    let (_, query) = PRIVATE_TEAM_ARCHIVE_GLOBAL
        .split_once("\nWITH")
        .expect("move query");
    sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
        "WITH{}",
        query.trim_end().trim_end_matches(';').replace(":'relay'", "$1")
    )))
        .bind(state.relay_keypair.public_key().to_hex())
        .fetch_one(state.db.pool())
        .await
        .expect("move")
}

/// An archive stored inside a private team before the relay stored them
/// globally is moved by the maintenance script to where everyone reads it;
/// the team's other changes and an open team's archive stay where they are,
/// and a second run moves nothing.
/// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/whether-a-private-team-is-archived-is-read-by-the-whole-company.md
/// Mutation: drop the `front IS NOT NULL` test → the open team's archive
/// moves → RED; drop the `archived` test → the rename moves → RED; drop the
/// signer test → the member's archive moves → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn the_move_puts_a_private_teams_old_archive_where_everyone_reads_it() {
    let (state, tenant, owner, member, open) = team("private-archive-move").await;
    let private = create_team(&state, &tenant, &owner, &[&["visibility", "private"]]).await;
    let relay = state.relay_keypair.public_key().to_hex();
    let person = member.public_key().to_hex();
    let h = private.to_string();
    accepted(&send(&state, &tenant, &owner, 9000, &[&["h", &h], &["p", &person]]).await);
    // Stored inside, as the relay did before: straight into the team's channel.
    let stored_inside = |by: &Keys, team: Uuid, field: &'static str, value: &'static str| {
        let (state, tenant, owner) = (state.clone(), tenant.clone(), by.clone());
        let (h, address) = (team.to_string(), format!("39000:{relay}:{team}"));
        async move {
            let tags: [&[&str]; 5] = [
                &["a", &address],
                &["O", &h],
                &["field", field],
                &["value", value],
                &["h", &h],
            ];
            let event = signed_ago(&owner, 1851, &tags, 0);
            buzz_db::event::insert_event(state.db.pool(), tenant.community(), &event, Some(team))
                .await
                .expect("insert");
            event.id.to_hex()
        }
    };

    let archive = stored_inside(&owner, private, "archived", "true").await;
    let rename = stored_inside(&owner, private, "name", "Renamed").await;
    let open_archive = stored_inside(&owner, open, "archived", "true").await;
    let by_member = stored_inside(&member, private, "archived", "true").await;

    assert_eq!(move_private_team_archives(&state).await, 1, "one row moved");
    assert_eq!(
        stored_in(&state, &tenant, &by_member).await,
        Some(private),
        "a member's archive, which does not count, stays inside"
    );
    assert_eq!(
        stored_in(&state, &tenant, &archive).await,
        None,
        "the archive is where everyone reads it"
    );
    assert_eq!(stored_in(&state, &tenant, &rename).await, Some(private));
    assert_eq!(stored_in(&state, &tenant, &open_archive).await, Some(open));
    assert_eq!(move_private_team_archives(&state).await, 0, "a rerun moves nothing");
}
