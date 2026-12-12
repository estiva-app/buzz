//! Postgres-backed tests: a request kept open hears what asking again would
//! return. A channel-less live REQ gets a channel event only when a stored
//! read of the same request would return it, for the same reader.
//!
//! why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-request-kept-open-hears-what-asking-again-would-return.md

use std::sync::Arc;
use std::time::Duration;

use buzz_core::TenantContext;
use nostr::{EventBuilder, Keys, Kind, Tag};
use tokio::sync::mpsc::Receiver;
use uuid::Uuid;

use super::group_state_postgres_tests::{community, create_team, http_auth, state};
use crate::handlers::ingest::ingest_event;
use crate::state::AppState;

type Frames = Receiver<axum::extract::ws::Message>;

/// Open a live `{kinds:[9]}` REQ with no `#h` as `reader`, signed in with
/// `channel_ids` (a scoped sign-in when `Some`), and return its frames.
async fn listen(
    state: &Arc<AppState>,
    tenant: &TenantContext,
    reader: &Keys,
    channel_ids: Option<Vec<Uuid>>,
) -> Frames {
    let (send_tx, mut send_rx) = tokio::sync::mpsc::channel(256);
    let (ctrl_tx, _ctrl_rx) = tokio::sync::mpsc::channel(4);
    let cancel = tokio_util::sync::CancellationToken::new();
    let conn = Arc::new(crate::connection::ConnectionState {
        conn_id: Uuid::new_v4(),
        tenant: tenant.clone(),
        remote_addr: "127.0.0.1:1234".parse().expect("addr"),
        auth_state: std::sync::Mutex::new(crate::connection::AuthState::Authenticated(
            buzz_auth::AuthContext {
                pubkey: reader.public_key(),
                scopes: Vec::new(),
                channel_ids,
                auth_method: buzz_auth::AuthMethod::Nip42,
                agent_owner_pubkey: None,
            },
        )),
        subscriptions: Arc::new(tokio::sync::Mutex::new(Default::default())),
        send_tx: send_tx.clone(),
        ctrl_tx: ctrl_tx.clone(),
        terminal_ctrl_tx: tokio::sync::mpsc::channel(1).0,
        cancel: cancel.clone(),
        backpressure_count: Arc::new(std::sync::atomic::AtomicU8::new(0)),
        grace_limit: 3,
        nip_fi_assertion: None,
        session_deadline: None,
        nip_fi_gate: crate::nip_fi_gate::SessionAdmissionGate::off_mode(cancel.clone()),
        community_control: crate::state::CommunityConnectionControl::new(cancel.clone()),
        refusal_budget: Default::default(),
    });
    state.conn_manager.register(
        conn.conn_id,
        send_tx,
        ctrl_tx,
        tokio::sync::mpsc::channel(1).0,
        None,
        cancel.clone(),
        tenant.community(),
        Arc::new(std::sync::atomic::AtomicU8::new(0)),
        conn.subscriptions.clone(),
        3,
        crate::state::CommunityConnectionControl::new(cancel),
    );
    state
        .conn_manager
        .set_authenticated_pubkey(conn.conn_id, reader.public_key().to_bytes().to_vec());
    let filter = nostr::Filter::new().kind(Kind::Custom(9));
    crate::handlers::req::handle_req("live".into(), vec![filter], vec![None], conn, state.clone())
        .await;
    // Drain the stored part up to EOSE.
    loop {
        let frame = send_rx.try_recv().expect("REQ answered up to EOSE");
        if let axum::extract::ws::Message::Text(text) = frame {
            if text.starts_with("[\"EOSE\"") {
                return send_rx;
            }
        }
    }
}

/// The live event IDs `frames` hears within `wait`.
async fn heard(frames: &mut Frames, wait: Duration) -> Vec<String> {
    let mut ids = Vec::new();
    while let Ok(Some(frame)) = tokio::time::timeout(wait, frames.recv()).await {
        let axum::extract::ws::Message::Text(text) = frame else {
            continue;
        };
        let message: serde_json::Value = serde_json::from_str(&text).expect("relay frame");
        if message[0] == "EVENT" {
            ids.push(message[2]["id"].as_str().expect("id").to_owned());
        }
    }
    ids
}

async fn publish(
    state: &Arc<AppState>,
    tenant: &TenantContext,
    keys: &Keys,
    kind: u16,
    tags: &[&[&str]],
) -> String {
    let tags: Vec<Tag> = tags
        .iter()
        .map(|tag| Tag::parse(tag.iter().copied()).unwrap())
        .collect();
    let event = EventBuilder::new(Kind::Custom(kind), "hello")
        .tags(tags)
        .sign_with_keys(keys)
        .expect("sign");
    let id = event.id.to_hex();
    let result = ingest_event(state, tenant, event, http_auth(keys))
        .await
        .unwrap_or_else(|error| panic!("ingest kind:{kind}: {error:?}"));
    assert!(result.accepted, "kind:{kind} refused: {}", result.message);
    id
}

#[tokio::test]
#[ignore = "requires Postgres and Redis"]
async fn a_channel_less_request_hears_what_asking_again_would_return() {
    let state = state().await;
    let tenant = community(&state, "live-scope").await;
    let owner = Keys::generate();
    let member = Keys::generate();
    let agent = Keys::generate();
    let outsider = Keys::generate();

    let private = create_team(&state, &tenant, &owner, &[&["visibility", "private"]]).await;
    let open = create_team(&state, &tenant, &owner, &[&["visibility", "open"]]).await;
    // Setting unlisted is refused unless the `guest-and-unlisted` feature is
    // on, so mark the row directly, as an existing unlisted team is stored.
    let unlisted = create_team(&state, &tenant, &owner, &[&["visibility", "open"]]).await;
    let pool = sqlx::PgPool::connect(&crate::test_support::database_url())
        .await
        .expect("connect");
    sqlx::query("UPDATE channels SET unlisted = true WHERE community_id = $1 AND id = $2")
        .bind(tenant.community().as_uuid())
        .bind(unlisted)
        .execute(&pool)
        .await
        .expect("mark unlisted");
    state.invalidate_all_accessible_channels(&tenant);
    let private_h = private.to_string();
    publish(
        &state,
        &tenant,
        &owner,
        9000,
        &[&["h", &private_h], &["p", &member.public_key().to_hex()]],
    )
    .await;

    // The member's agent reads what its owner reads (the accessible set's
    // owner arm), which needs the owner to be a relay member.
    let _ = state
        .db
        .add_relay_member(buzz_db::Scope::Home(tenant.community()),
            &member.public_key().to_hex(),
            "member",
            None,
            &Keys::generate(),
        )
        .await
        .expect("relay member");
    let agent_bytes = agent.public_key().to_bytes();
    for user in [agent_bytes, member.public_key().to_bytes()] {
        state
            .db
            .ensure_user(buzz_db::Scope::Home(tenant.community()), &user)
            .await
            .expect("user row");
    }
    assert!(state
        .db
        .set_agent_owner(buzz_db::Scope::Home(tenant.community()),
            &agent_bytes,
            &member.public_key().to_bytes()
        )
        .await
        .expect("agent owner"));

    let mut member_rx = listen(&state, &tenant, &member, None).await;
    let mut agent_rx = listen(&state, &tenant, &agent, None).await;
    let mut outsider_rx = listen(&state, &tenant, &outsider, None).await;
    let mut scoped_rx = listen(&state, &tenant, &member, Some(vec![private])).await;
    let wait = Duration::from_millis(1500);

    // Open listed team: every reader hears it, except a sign-in scoped to
    // another team (positive control for the negatives below).
    let id = publish(&state, &tenant, &owner, 9, &[&["h", &open.to_string()]]).await;
    for (who, rx) in [
        ("member", &mut member_rx),
        ("agent", &mut agent_rx),
        ("outsider", &mut outsider_rx),
    ] {
        assert_eq!(
            heard(rx, wait).await,
            vec![id.clone()],
            "{who} hears the open team"
        );
    }
    assert!(
        heard(&mut scoped_rx, Duration::from_millis(300))
            .await
            .is_empty(),
        "a sign-in scoped to the private team hears nothing from the open team"
    );

    // Private team: its member, the member's agent and the scoped sign-in
    // hear it; the outsider does not.
    let id = publish(&state, &tenant, &owner, 9, &[&["h", &private_h]]).await;
    for (who, rx) in [
        ("member", &mut member_rx),
        ("agent", &mut agent_rx),
        ("scoped", &mut scoped_rx),
    ] {
        assert_eq!(
            heard(rx, wait).await,
            vec![id.clone()],
            "{who} hears the private team"
        );
    }
    assert!(
        heard(&mut outsider_rx, Duration::from_millis(300))
            .await
            .is_empty(),
        "outsider hears nothing from a private team"
    );

    // Unlisted open team none of them is in: nobody hears it.
    publish(&state, &tenant, &owner, 9, &[&["h", &unlisted.to_string()]]).await;
    for (who, rx) in [
        ("member", &mut member_rx),
        ("agent", &mut agent_rx),
        ("outsider", &mut outsider_rx),
    ] {
        assert!(
            heard(rx, wait).await.is_empty(),
            "{who} hears nothing from an unlisted team"
        );
    }

    // The member is removed: the member and the agent (through its owner)
    // stop hearing the private team at once, on the same open request.
    publish(
        &state,
        &tenant,
        &owner,
        9001,
        &[&["h", &private_h], &["p", &member.public_key().to_hex()]],
    )
    .await;
    publish(&state, &tenant, &owner, 9, &[&["h", &private_h]]).await;
    for (who, rx) in [
        ("member", &mut member_rx),
        ("agent", &mut agent_rx),
        ("scoped", &mut scoped_rx),
    ] {
        assert!(
            heard(rx, wait).await.is_empty(),
            "{who} stops hearing the private team"
        );
    }
}

/// An open team turned private stops reaching an outsider's channel-less
/// request with the next post, even while this pod still caches the
/// outsider's accessible set from when the team was open (the cross-pod
/// invalidation is fire-and-forget and may arrive late or not at all).
#[tokio::test]
#[ignore = "requires Postgres and Redis"]
async fn an_open_team_turned_private_stops_reaching_an_outsider_at_once() {
    let state = state().await;
    let tenant = community(&state, "live-scope-flip").await;
    let owner = Keys::generate();
    let outsider = Keys::generate();
    let team = create_team(&state, &tenant, &owner, &[&["visibility", "open"]]).await;
    let team_h = team.to_string();

    let mut owner_rx = listen(&state, &tenant, &owner, None).await;
    let mut outsider_rx = listen(&state, &tenant, &outsider, None).await;
    let wait = Duration::from_millis(1500);

    // While open, both hear it, and the outsider's accessible set (with the
    // team in it) is now cached on this pod.
    let id = publish(&state, &tenant, &owner, 9, &[&["h", &team_h]]).await;
    for (who, rx) in [("owner", &mut owner_rx), ("outsider", &mut outsider_rx)] {
        assert_eq!(
            heard(rx, wait).await,
            vec![id.clone()],
            "{who} hears the open team"
        );
    }

    // Flip it to private the way another pod would: the row changes and no
    // invalidation reaches this pod's caches.
    let pool = sqlx::PgPool::connect(&crate::test_support::database_url())
        .await
        .expect("connect");
    sqlx::query("UPDATE channels SET visibility = 'private' WHERE community_id = $1 AND id = $2")
        .bind(tenant.community().as_uuid())
        .bind(team)
        .execute(&pool)
        .await
        .expect("flip to private");

    let id = publish(&state, &tenant, &owner, 9, &[&["h", &team_h]]).await;
    assert_eq!(
        heard(&mut owner_rx, wait).await,
        vec![id],
        "the owner, a member, still hears the team"
    );
    assert!(
        heard(&mut outsider_rx, Duration::from_millis(300))
            .await
            .is_empty(),
        "the outsider stops hearing the team as soon as it is private"
    );
}
