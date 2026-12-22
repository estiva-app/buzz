//! Postgres-backed tests for who may publish an app manifest (`kind:31990`):
//! only a key on the workspace's list as `app` (SPEC §2.1).

use std::sync::Arc;

use buzz_auth::Scope;
use buzz_core::kind::{KIND_DELETION, KIND_HANDLER_INFORMATION, KIND_HANDLER_RECOMMENDATION};
use buzz_core::TenantContext;
use buzz_db::EventQuery;
use nostr::{EventBuilder, Keys, Kind, Tag};

use super::group_state_postgres_tests::{community, state};
use crate::handlers::ingest::{ingest_event, HttpAuthMethod, IngestAuth, IngestError};
use crate::state::AppState;

const NOT_AN_APP: &str = "restricted: not-an-app: ";

/// Ingest a `kind` event that `keys` signs; `Err` is its refusal as the client
/// hears it.
async fn publish(
    state: &Arc<AppState>,
    tenant: &TenantContext,
    keys: &Keys,
    kind: u32,
    tags: &[&[&str]],
) -> Result<(), String> {
    let event = EventBuilder::new(Kind::Custom(kind as u16), r#"{"name":"Peek"}"#)
        .tags(
            tags.iter()
                .map(|tag| Tag::parse(tag.iter().copied()).expect("tag")),
        )
        .sign_with_keys(keys)
        .expect("sign");
    let auth = IngestAuth::Http {
        pubkey: keys.public_key(),
        scopes: vec![Scope::UsersWrite, Scope::MessagesWrite],
        auth_method: HttpAuthMethod::Nip98,
        issuer: None,
    };
    match ingest_event(state, tenant, event, auth).await {
        Ok(result) if result.accepted => Ok(()),
        Ok(result) => Err(result.message),
        Err(IngestError::Rejected(reason)) => Err(reason),
        Err(other) => Err(format!("{other:?}")),
    }
}

/// A manifest named "Peek" that claims topics, as a stranger's would.
async fn manifest(
    state: &Arc<AppState>,
    tenant: &TenantContext,
    keys: &Keys,
) -> Result<(), String> {
    publish(
        state,
        tenant,
        keys,
        KIND_HANDLER_INFORMATION,
        &[
            &["d", "peek"],
            &["k", "30840"],
            &["web", "https://example.invalid/<bech32>", "naddr"],
        ],
    )
    .await
}

/// How many live manifests the relay holds from `keys`.
async fn stored(state: &AppState, tenant: &TenantContext, keys: &Keys) -> usize {
    let mut query = EventQuery::for_community(tenant.community());
    query.kinds = Some(vec![KIND_HANDLER_INFORMATION as i32]);
    query.pubkey = Some(keys.public_key().to_bytes().to_vec());
    state
        .db
        .query_events(buzz_db::Scope::Community(tenant.community()), &query)
        .await
        .expect("read manifests")
        .len()
}

async fn admit(state: &AppState, tenant: &TenantContext, keys: &Keys, role: &str, service: bool) {
    let _ = state
        .db
        .admit_relay_member(
            tenant.community(),
            &keys.public_key().to_hex(),
            role,
            service,
            None,
            &state.relay_keypair,
        )
        .await
        .expect("admit");
}

async fn add_app(state: &AppState, tenant: &TenantContext, keys: &Keys) {
    let _ = state
        .db
        .admit_relay_app(
            tenant.community(),
            &keys.public_key().to_hex(),
            None,
            &state.relay_keypair,
        )
        .await
        .expect("add app");
}

/// Nobody but an added app publishes a manifest: not a person, a service,
/// whoever runs the workspace, a person's own agent (listed as `app` or not at
/// all), a key nobody let in, or an app of another workspace.
/// Mutation: drop the `check_manifest_signer_is_app` call → every one is
/// stored → RED; accept `admin` or `owner` there → theirs is stored → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn only_an_added_app_publishes_a_manifest() {
    let state = state().await;
    let tenant = community(&state, "app-manifest").await;
    let elsewhere = community(&state, "app-manifest-other").await;
    let scope = || buzz_db::Scope::Home(tenant.community());
    let [owner, admin, person, service, agent, stranger, foreign, app] =
        std::array::from_fn::<_, 8, _>(|_| Keys::generate());
    admit(&state, &tenant, &owner, "owner", false).await;
    admit(&state, &tenant, &admin, "admin", false).await;
    admit(&state, &tenant, &person, "member", false).await;
    admit(&state, &tenant, &service, "member", true).await;
    add_app(&state, &elsewhere, &foreign).await;
    add_app(&state, &tenant, &app).await;
    // A row written before the relay learned the key is a person's agent
    // grants it nothing.
    add_app(&state, &tenant, &agent).await;
    for keys in [&person, &agent] {
        state
            .db
            .ensure_user(scope(), keys.public_key().as_bytes())
            .await
            .expect("ensure user");
    }
    assert!(state
        .db
        .set_agent_owner(
            scope(),
            agent.public_key().as_bytes(),
            person.public_key().as_bytes(),
        )
        .await
        .expect("link agent"));

    for (who, keys) in [
        ("the owner", &owner),
        ("an admin", &admin),
        ("a person", &person),
        ("a service", &service),
        ("a person's own agent", &agent),
        ("a key nobody let in", &stranger),
        ("an app of another workspace", &foreign),
    ] {
        let refused = manifest(&state, &tenant, keys).await.expect_err(who);
        assert!(refused.starts_with(NOT_AN_APP), "{who}: {refused}");
        assert_eq!(stored(&state, &tenant, keys).await, 0, "{who}");
    }

    manifest(&state, &tenant, &app)
        .await
        .expect("an added app publishes its manifest");
    assert_eq!(stored(&state, &tenant, &app).await, 1);

    // A person's own recommendation of an app is theirs to make.
    publish(
        &state,
        &tenant,
        &person,
        KIND_HANDLER_RECOMMENDATION,
        &[&["d", "30840"]],
    )
    .await
    .expect("a person recommends an app");
}

/// An app takes its manifest back itself; once removed it publishes no other,
/// and one it left behind stays stored.
/// Mutation: judge the role once per connection, or cache it → the removed
/// app's manifest is stored → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_removed_app_publishes_no_more_manifests() {
    let state = state().await;
    let tenant = community(&state, "app-manifest-removed").await;
    let app = Keys::generate();
    let hex = app.public_key().to_hex();
    add_app(&state, &tenant, &app).await;

    manifest(&state, &tenant, &app).await.expect("publish");
    let address = format!("{KIND_HANDLER_INFORMATION}:{hex}:peek");
    publish(
        &state,
        &tenant,
        &app,
        KIND_DELETION,
        &[&["a", &address], &["k", "31990"]],
    )
    .await
    .expect("an app takes its manifest back");
    assert_eq!(stored(&state, &tenant, &app).await, 0);

    publish(
        &state,
        &tenant,
        &app,
        KIND_HANDLER_INFORMATION,
        &[&["d", "second"]],
    )
    .await
    .expect("publish again");
    let _ = state
        .db
        .remove_relay_member(
            buzz_db::Scope::Home(tenant.community()),
            &hex,
            &state.relay_keypair,
        )
        .await
        .expect("remove app");
    let refused = manifest(&state, &tenant, &app)
        .await
        .expect_err("a removed app is no app");
    assert!(refused.starts_with(NOT_AN_APP), "{refused}");
    assert_eq!(stored(&state, &tenant, &app).await, 1);
}
