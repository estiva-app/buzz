//! NOA-3: a person's own agent is on no team's list (SPEC §3.2, §3.3).
//!
//! Run serially: `cargo test -p buzz-relay --lib agent_rows_postgres -- --ignored --test-threads=1`.

use std::sync::Arc;

use buzz_core::TenantContext;
use nostr::{EventBuilder, Keys, Kind, Tag};
use uuid::Uuid;

use crate::handlers::agent_rows::drop_agent_rows;
use crate::handlers::group_state_postgres_tests::{
    community, create_channel, create_team, group_state_tags, state,
};
use crate::handlers::ingest::{ingest_event, IngestResult};
use crate::state::AppState;

/// A team whose owner is a person on the relay, and that person's agent.
async fn person_and_agent(label: &str) -> (Arc<AppState>, TenantContext, Keys, Keys, Uuid) {
    let state = state().await;
    let tenant = community(&state, label).await;
    let (person, agent) = (Keys::generate(), Keys::generate());
    let team = create_team(&state, &tenant, &person, &[]).await;
    for keys in [&person, &agent] {
        state
            .db
            .ensure_user(buzz_db::Scope::Home(tenant.community()), keys.public_key().as_bytes())
            .await
            .expect("ensure user");
    }
    sqlx::query(
        "INSERT INTO relay_members (community_id, pubkey, role) VALUES ($1, $2, 'member') \
         ON CONFLICT DO NOTHING",
    )
    .bind(tenant.community().as_uuid())
    .bind(person.public_key().to_hex())
    .execute(state.db.pool())
    .await
    .expect("seat the person on the relay");
    (state, tenant, person, agent, team)
}

/// An old row of `keys` on `group`, as rows were before 2026-12-08, and the
/// group's lists republished so they name it.
async fn old_row(
    state: &Arc<AppState>,
    tenant: &TenantContext,
    group: Uuid,
    keys: &Keys,
    role: &str,
) {
    sqlx::query(
        "INSERT INTO channel_members (community_id, channel_id, pubkey, role) \
         VALUES ($1, $2, $3, $4::member_role)",
    )
    .bind(tenant.community().as_uuid())
    .bind(group)
    .bind(keys.public_key().as_bytes().as_slice())
    .bind(role)
    .execute(state.db.pool())
    .await
    .expect("seat an old row");
    crate::handlers::side_effects::emit_group_discovery_events(tenant, state, group)
        .await
        .expect("republish the group");
}

fn names(tags: &[Vec<String>], keys: &Keys) -> bool {
    let hex = keys.public_key().to_hex();
    tags.iter()
        .any(|t| t.first().map(String::as_str) == Some("p") && t.get(1) == Some(&hex))
}

/// At start the relay takes a person's agent off every team's member and
/// admin lists, with no removal in the team's history, and the agent still
/// acts with its person's role there; a DM keeps the agent as a party.
/// Mutation: drop the team test from `drop_agent_rows` → the DM loses its
/// party → RED; skip the republish → the team's lists still name it → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn an_agent_comes_off_every_teams_list_and_keeps_its_dms() {
    let (state, tenant, person, agent, team) = person_and_agent("noa3-drop").await;
    state
        .db
        .set_agent_owner(buzz_db::Scope::Home(tenant.community()),
            agent.public_key().as_bytes(),
            person.public_key().as_bytes(),
        )
        .await
        .expect("set agent owner");
    let dm = create_channel(&state, &tenant, &person, &[]).await;
    sqlx::query("UPDATE channels SET channel_type = 'dm' WHERE id = $1")
        .bind(dm)
        .execute(state.db.pool())
        .await
        .expect("make it a DM");
    old_row(&state, &tenant, team, &agent, "owner").await;
    old_row(&state, &tenant, dm, &agent, "member").await;
    let deleted = create_team(&state, &tenant, &person, &[]).await;
    old_row(&state, &tenant, deleted, &agent, "member").await;
    assert!(state
        .db
        .soft_delete_channel(buzz_db::Scope::Channel(tenant.community(), deleted))
        .await
        .expect("delete the team"));
    assert!(names(
        &group_state_tags(&state, &tenant, team, 39002).await,
        &agent
    ));
    assert!(names(
        &group_state_tags(&state, &tenant, team, 39001).await,
        &agent
    ));

    let dropped = drop_agent_rows(&tenant, &state, None).await.expect("drop");
    assert_eq!(dropped, 1, "the team's row only");

    for kind in [39001, 39002] {
        let tags = group_state_tags(&state, &tenant, team, kind).await;
        assert!(!names(&tags, &agent), "kind:{kind} still names the agent");
        assert!(names(&tags, &person), "kind:{kind} lost the person");
    }
    assert!(
        state
            .db
            .is_member(buzz_db::Scope::Channel(tenant.community(), dm), agent.public_key().as_bytes())
            .await
            .expect("dm row"),
        "a DM keeps its parties"
    );
    assert_eq!(
        state
            .db
            .standing_role(tenant.community(), team, agent.public_key().as_bytes())
            .await
            .expect("standing role")
            .as_deref(),
        Some("owner"),
        "the agent acts with its person's role"
    );
    // With its row gone, the agent still sets the team's topic where its
    // person may; a key with no person and no row may not.
    let topic = |keys: &Keys| {
        EventBuilder::new(Kind::Custom(9002), "")
            .tags([
                Tag::parse(["h", &team.to_string()]).expect("h"),
                Tag::parse(["topic", "Q4 plan"]).expect("topic"),
            ])
            .sign_with_keys(keys)
            .expect("sign 9002")
    };
    crate::handlers::side_effects::validate_admin_event(&tenant, 9002, &topic(&agent), &state)
        .await
        .unwrap_or_else(|e| panic!("the agent's topic change was refused: {e}"));
    assert!(
        crate::handlers::side_effects::validate_admin_event(
            &tenant,
            9002,
            &topic(&Keys::generate()),
            &state
        )
        .await
        .is_err(),
        "a stranger changed the topic"
    );
    let removals: i64 =
        sqlx::query_scalar("SELECT count(*) FROM events WHERE community_id = $1 AND kind = 9001")
            .bind(tenant.community().as_uuid())
            .fetch_one(state.db.pool())
            .await
            .expect("count removals");
    assert_eq!(removals, 0, "no removal is written into a team's history");
    assert_eq!(
        drop_agent_rows(&tenant, &state, None).await.expect("again"),
        0,
        "nothing is left to take off"
    );
    // A deleted team is never picked: its lists cannot be republished, so a
    // pick would fail and be retried on every pass.
    let relay = state.relay_keypair.public_key().to_bytes();
    assert_eq!(
        state
            .db
            .agent_row_groups(tenant.community(), None, &relay)
            .await
            .expect("groups"),
        Vec::<Uuid>::new(),
        "a group is still picked"
    );
}

/// A key listed on a team as a person comes off the list once its bot profile
/// says whose agent it is.
/// Mutation: drop the `drop_agent_rows` call on the kind:0 owner link → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_key_learnt_to_be_an_agent_comes_off_the_list() {
    let (state, tenant, person, agent, team) = person_and_agent("noa3-profile").await;
    old_row(&state, &tenant, team, &agent, "member").await;
    assert!(names(
        &group_state_tags(&state, &tenant, team, 39002).await,
        &agent
    ));

    let line: Vec<String> = serde_json::from_str(
        &buzz_sdk::nip_oa::compute_auth_tag(&person, &agent.public_key(), "")
            .expect("sign NIP-OA line"),
    )
    .expect("tag JSON");
    let profile = EventBuilder::new(Kind::Metadata, r#"{"name":"Claude","bot":true}"#)
        .tags([Tag::parse(line.iter().map(String::as_str)).expect("auth tag")])
        .sign_with_keys(&agent)
        .expect("sign profile");
    let result = ingest_event(
        &state,
        &tenant,
        profile,
        crate::handlers::ingest::IngestAuth::Http {
            pubkey: agent.public_key(),
            scopes: vec![buzz_auth::scope::Scope::UsersWrite],
            auth_method: crate::handlers::ingest::HttpAuthMethod::Nip98,
            issuer: None,
        },
    )
    .await;
    match result {
        Ok(IngestResult { accepted: true, .. }) => {}
        Ok(IngestResult { message, .. }) => panic!("profile refused: {message}"),
        Err(_) => panic!("profile not ingested"),
    }

    let tags = group_state_tags(&state, &tenant, team, 39002).await;
    assert!(!names(&tags, &agent), "the agent is still listed");
    assert!(names(&tags, &person));
}

/// A list left naming a row the relay took off, because its republish failed,
/// is republished by the next pass: the row taken off is the retry record.
/// Mutation: drop the stale-list clause from `agent_row_groups` → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_list_left_naming_a_dropped_agent_is_republished_by_the_next_pass() {
    let (state, tenant, person, agent, team) = person_and_agent("noa3-retry").await;
    state
        .db
        .set_agent_owner(buzz_db::Scope::Home(tenant.community()),
            agent.public_key().as_bytes(),
            person.public_key().as_bytes(),
        )
        .await
        .expect("set agent owner");
    old_row(&state, &tenant, team, &agent, "member").await;
    let relay = state.relay_keypair.public_key().to_bytes();
    // The row comes off and the republish never happens, as when it fails.
    let rows = state
        .db
        .drop_agent_rows_in_group(tenant.community(), team, None, &relay)
        .await
        .expect("take the row off");
    assert_eq!(rows.len(), 1);
    assert!(names(
        &group_state_tags(&state, &tenant, team, 39002).await,
        &agent
    ));

    drop_agent_rows(&tenant, &state, None)
        .await
        .expect("next pass");

    let tags = group_state_tags(&state, &tenant, team, 39002).await;
    assert!(!names(&tags, &agent), "the stale list was not republished");
    assert!(names(&tags, &person));
    assert_eq!(
        state
            .db
            .agent_row_groups(tenant.community(), None, &relay)
            .await
            .expect("groups"),
        Vec::<Uuid>::new(),
        "a republished group is picked again"
    );
}
