//! Postgres-backed tests: a NIP-77 reconciliation tells a copy exactly what
//! it is missing and what is gone, over the whole set, for everything its
//! reader may read and nothing else. Each drives a real `NEG-OPEN` frame
//! through the parser and the handler, with the negentropy crate as client.

use std::sync::Arc;
use std::time::Duration;

use axum::extract::ws::Message;
use negentropy::{Id, Negentropy, NegentropyStorageVector};
use nostr::{EventBuilder, Keys, Kind, Tag, Timestamp};
use serde_json::{json, Value};
use tokio::sync::mpsc::Receiver;

use super::group_state_postgres_tests::{create_channel, http_auth, test_conn};
use super::neg;
use super::read_scope::{ReadScope, ReadableError};
use super::system_channel_postgres_tests::{fixture, publish, req_all, sorted, Fixture};
use crate::connection::ConnectionState;
use crate::handlers::ingest::ingest_event;
use crate::protocol::ClientMessage;

/// What one reconciliation told the client: ids it holds that the relay
/// lacks (gone), and ids the relay has that it lacks (missing).
#[derive(Debug)]
struct Outcome {
    gone: Vec<String>,
    missing: Vec<String>,
}

/// Dispatches one client frame the way the socket's frame loop does.
fn dispatch(raw: &str, conn: &Arc<ConnectionState>, f: &Fixture) {
    match ClientMessage::parse(raw).expect("frame parses") {
        ClientMessage::NegOpen {
            sub_id,
            filter,
            message,
        } => neg::open(sub_id, filter, message, conn.clone(), f.state.clone()),
        ClientMessage::NegMsg { sub_id, message } => neg::round(&sub_id, &message, conn, &f.state),
        ClientMessage::NegClose(sub_id) => neg::close(&sub_id, conn, &f.state),
        ClientMessage::NegInvalid { sub_id, reason } => {
            neg::close(&sub_id, conn, &f.state);
            conn.send(crate::protocol::RelayMessage::neg_err(&sub_id, &reason));
        }
        other => panic!("not a NIP-77 frame: {other:?}"),
    }
}

async fn next_frame(rx: &mut Receiver<Message>) -> Value {
    let frame = tokio::time::timeout(Duration::from_secs(20), rx.recv())
        .await
        .expect("a frame within 20 s")
        .expect("connection open");
    let Message::Text(text) = frame else {
        panic!("not text: {frame:?}")
    };
    serde_json::from_str(&text).expect("json frame")
}

/// Reconciles `held` against `filter` on `conn`. `Err` carries the `NEG-ERR`.
async fn reconcile(
    f: &Fixture,
    conn: &Arc<ConnectionState>,
    rx: &mut Receiver<Message>,
    filter: Value,
    held: &[(u64, String)],
) -> Result<Outcome, Value> {
    let mut storage = NegentropyStorageVector::new();
    for (created_at, id) in held {
        let bytes: [u8; 32] = hex::decode(id).expect("hex").try_into().expect("32 bytes");
        storage
            .insert(*created_at, Id::from_byte_array(bytes))
            .expect("insert");
    }
    storage.seal().expect("seal");
    let mut client = Negentropy::owned(storage, 0).expect("client");
    let initial = client.initiate().expect("initiate");
    dispatch(
        &json!(["NEG-OPEN", "n", filter, hex::encode(initial)]).to_string(),
        conn,
        f,
    );
    let (mut have, mut need) = (Vec::new(), Vec::new());
    loop {
        let frame = next_frame(rx).await;
        assert_eq!(
            frame[1], "n",
            "answered on the reconciliation's id: {frame}"
        );
        match frame[0].as_str() {
            Some("NEG-MSG") => {
                let msg = hex::decode(frame[2].as_str().expect("hex")).expect("hex");
                match client
                    .reconcile_with_ids(&msg, &mut have, &mut need)
                    .expect("reconcile")
                {
                    Some(next) => dispatch(
                        &json!(["NEG-MSG", "n", hex::encode(next)]).to_string(),
                        conn,
                        f,
                    ),
                    None => {
                        dispatch(r#"["NEG-CLOSE","n"]"#, conn, f);
                        let hex_ids = |ids: Vec<Id>| {
                            sorted(ids.iter().map(|id| hex::encode(id.as_bytes())).collect())
                        };
                        return Ok(Outcome {
                            gone: hex_ids(have),
                            missing: hex_ids(need),
                        });
                    }
                }
            }
            Some("NEG-ERR") => return Err(frame),
            _ => panic!("unexpected frame {frame}"),
        }
    }
}

/// Ingests a kind:9 in `team` signed by `keys` at `created_at`.
async fn message_at(f: &Fixture, keys: &Keys, team: &str, created_at: u64, n: usize) -> String {
    let event = EventBuilder::new(Kind::Custom(9), format!("m{n}"))
        .tags([Tag::parse(["h", team]).expect("tag")])
        .custom_created_at(Timestamp::from(created_at))
        .sign_with_keys(keys)
        .expect("sign");
    let id = event.id.to_hex();
    let result = ingest_event(&f.state, &f.tenant, event, http_auth(keys))
        .await
        .expect("ingest");
    assert!(result.accepted, "refused: {}", result.message);
    id
}

fn now() -> u64 {
    Timestamp::now().as_secs()
}

/// A member holding yesterday's copy learns exactly the messages written
/// since and the one deleted since, and an id that never existed is gone.
/// Mutation: make `close` a no-op → RED (NEG-CLOSE released nothing).
#[tokio::test]
#[ignore = "requires Postgres and Redis"]
async fn a_member_learns_what_was_written_and_deleted_since() {
    let f = fixture().await;
    let owner = Keys::generate();
    let team = create_channel(&f.state, &f.tenant, &owner, &[&["visibility", "private"]]).await;
    let team = team.to_string();
    // Inside the relay's ±15-minute window for a new event.
    let t = now() - 600;
    let mut held = Vec::new();
    for n in 0..4 {
        held.push((
            t + n as u64,
            message_at(&f, &owner, &team, t + n as u64, n).await,
        ));
    }
    let deleted = held[1].1.clone();
    publish(&f, &owner, 5, "", &[&["e", &deleted], &["h", &team]]).await;
    let written = vec![
        message_at(&f, &owner, &team, t + 10, 10).await,
        message_at(&f, &owner, &team, t + 11, 11).await,
    ];
    let never = "ab".repeat(32);
    held.push((t + 2, never.clone()));

    let (conn, mut rx) = test_conn(&f.tenant, &owner);
    let filter = json!({"kinds": [9], "#h": [team]});
    let outcome = reconcile(&f, &conn, &mut rx, filter.clone(), &held)
        .await
        .expect("reconciles");
    assert_eq!(outcome.missing, sorted(written), "missing = written since");
    assert_eq!(
        outcome.gone,
        sorted(vec![deleted, never]),
        "gone = deleted + never existed"
    );

    // Holding what it held, minus gone, plus missing, equals asking again.
    let mut after: Vec<String> = held
        .iter()
        .map(|(_, id)| id.clone())
        .filter(|id| !outcome.gone.contains(id))
        .chain(outcome.missing.iter().cloned())
        .collect();
    after = sorted(after);
    assert_eq!(after, sorted(req_all(&f, &owner, json!([filter])).await));
    assert_eq!(
        f.state.reconciliations.open_count(conn.conn_id),
        0,
        "NEG-CLOSE released it"
    );
    // Its share of the relay's held-ids budget came back with it.
    assert_eq!(f.state.reconciliations.held_ids(), 0, "budget given back");

    // A tag filter (`#t`) narrows the set as it narrows a REQ.
    let event = EventBuilder::new(Kind::Custom(9), "tagged")
        .tags([
            Tag::parse(["h", team.as_str()]).expect("tag"),
            Tag::parse(["t", "x"]).expect("tag"),
        ])
        .sign_with_keys(&owner)
        .expect("sign");
    let tagged = event.id.to_hex();
    ingest_event(&f.state, &f.tenant, event, http_auth(&owner))
        .await
        .expect("ingest");
    let by_tag = json!({"kinds": [9], "#h": [team], "#t": ["x"]});
    let only = reconcile(&f, &conn, &mut rx, by_tag.clone(), &[])
        .await
        .expect("reconciles");
    assert_eq!(only.missing, vec![tagged], "only the tagged message");
    assert_eq!(
        only.missing,
        sorted(req_all(&f, &owner, json!([by_tag])).await)
    );
}

/// The set is whole, past the relay's page of 1,000, and paged by
/// `(created_at, id)`: 1,205 messages in one second straddle every page
/// edge. Mutation: page by `until` alone (drop `before_id`) → RED (the loop
/// stops at the first page, or repeats it); honour the page limit → RED.
#[tokio::test]
#[ignore = "requires Postgres and Redis"]
async fn the_set_is_whole_past_a_page_even_within_one_second() {
    let f = fixture().await;
    let owner = Keys::generate();
    let team = create_channel(&f.state, &f.tenant, &owner, &[])
        .await
        .to_string();
    let second = now() - 60;
    let mut all = Vec::new();
    for n in 0..1205 {
        all.push(message_at(&f, &owner, &team, second, n).await);
    }
    let (conn, mut rx) = test_conn(&f.tenant, &owner);
    let outcome = reconcile(&f, &conn, &mut rx, json!({"kinds": [9], "#h": [team]}), &[])
        .await
        .expect("reconciles");
    assert_eq!(outcome.missing, sorted(all.clone()), "every one of 1,205");

    // Holding all but three, the relay names exactly those three.
    let held: Vec<(u64, String)> = all[3..].iter().map(|id| (second, id.clone())).collect();
    let outcome = reconcile(
        &f,
        &conn,
        &mut rx,
        json!({"kinds": [9], "#h": [team]}),
        &held,
    )
    .await
    .expect("reconciles");
    assert_eq!(outcome.missing, sorted(all[..3].to_vec()));
    assert!(outcome.gone.is_empty());

    // Past the caller's maximum the set is refused, never cut.
    let filter: nostr::Filter =
        serde_json::from_value(json!({"kinds": [9], "#h": [team]})).expect("filter");
    let scope = ReadScope::resolve(
        &f.state,
        f.tenant.community(),
        &owner.public_key().to_bytes(),
        None,
        std::slice::from_ref(&filter),
    )
    .await
    .expect("scope");
    let answer = scope
        .readable(&f.state, &filter, f.tenant.community(), 1204)
        .await;
    assert!(
        matches!(answer, Err(ReadableError::TooBig(1204))),
        "{answer:?}"
    );
}

/// Someone outside a private team is refused in a REQ's words when they name
/// it, and when they do not, nothing in it is counted or named: ids from it
/// that they hold are only ever "gone". Mutation: skip the `authorized`
/// check in `build` → RED (an empty set, not a refusal); build the set
/// without `admits` → RED (the owner's reminder, which the store does not
/// narrow by reader, is named).
#[tokio::test]
#[ignore = "requires Postgres and Redis"]
async fn an_outsider_learns_nothing_about_a_private_team() {
    let f = fixture().await;
    let owner = Keys::generate();
    let outsider = Keys::generate();
    let private = create_channel(&f.state, &f.tenant, &owner, &[&["visibility", "private"]])
        .await
        .to_string();
    let open = create_channel(&f.state, &f.tenant, &owner, &[])
        .await
        .to_string();
    let t = now() - 120;
    let secret = vec![
        message_at(&f, &owner, &private, t, 0).await,
        message_at(&f, &owner, &private, t + 1, 1).await,
    ];
    let public = message_at(&f, &owner, &open, t + 2, 2).await;

    let (conn, mut rx) = test_conn(&f.tenant, &outsider);
    let named = reconcile(
        &f,
        &conn,
        &mut rx,
        json!({"kinds": [9], "#h": [private]}),
        &[],
    )
    .await;
    let refused = named.expect_err("refused");
    let req = {
        let (c, mut r) = test_conn(&f.tenant, &outsider);
        let filter: nostr::Filter =
            serde_json::from_value(json!({"kinds": [9], "#h": [private]})).expect("filter");
        crate::handlers::req::handle_req("q".into(), vec![filter], vec![None], c, f.state.clone())
            .await;
        next_frame(&mut r).await
    };
    assert_eq!(req[0], "CLOSED");
    assert_eq!(refused[2], req[2], "the words a question gets");

    // A reminder is readable by its author only (kind:30300); the store
    // returns it to anyone, and only `admits` keeps it out.
    let reminder = EventBuilder::new(Kind::Custom(30300), "")
        .tags([Tag::parse(["d", "r1"]).expect("tag")])
        .sign_with_keys(&owner)
        .expect("sign");
    let mut auth = http_auth(&owner);
    if let crate::handlers::ingest::IngestAuth::Http { scopes, .. } = &mut auth {
        scopes.push(buzz_auth::Scope::UsersWrite);
    }
    let result = ingest_event(&f.state, &f.tenant, reminder, auth)
        .await
        .expect("ingest reminder");
    assert!(result.accepted, "reminder refused: {}", result.message);

    let held: Vec<(u64, String)> = secret.iter().map(|id| (t, id.clone())).collect();
    let wide_filter = json!({"kinds": [9, 30300]});
    let wide = reconcile(&f, &conn, &mut rx, wide_filter.clone(), &held)
        .await
        .expect("reconciles");
    assert_eq!(wide.gone, sorted(secret), "held private ids are only gone");
    assert_eq!(
        wide.missing,
        vec![public],
        "names only what the outsider reads"
    );
    assert_eq!(
        wide.missing,
        sorted(req_all(&f, &outsider, json!([wide_filter])).await)
    );
}

/// Not signed in: refused with `auth-required:`. A refused key, `limit`
/// included, is `invalid:` on the reconciliation's id. Past the open cap a
/// reconciliation is `rate-limited:`; a round with no open one is `closed:`.
#[tokio::test]
#[ignore = "requires Postgres and Redis"]
async fn refusals_are_neg_err_on_the_reconciliations_id() {
    let f = fixture().await;
    let reader = Keys::generate();
    let initial = {
        let mut storage = NegentropyStorageVector::new();
        storage.seal().expect("seal");
        hex::encode(
            Negentropy::owned(storage, 0)
                .expect("c")
                .initiate()
                .expect("i"),
        )
    };

    let (conn, mut rx) = test_conn(&f.tenant, &reader);
    *conn.auth_state.lock().expect("lock") = crate::connection::AuthState::Failed;
    dispatch(
        &json!(["NEG-OPEN", "a", {"kinds": [9]}, initial]).to_string(),
        &conn,
        &f,
    );
    let frame = next_frame(&mut rx).await;
    assert_eq!(frame[0], "NEG-ERR");
    assert!(
        frame[2]
            .as_str()
            .expect("reason")
            .starts_with("auth-required:"),
        "{frame}"
    );

    // A sign-in limited to other scopes may not read messages, so it may not
    // learn which exist either.
    let (conn, mut rx) = test_conn(&f.tenant, &reader);
    *conn.auth_state.lock().expect("lock") =
        crate::connection::AuthState::Authenticated(buzz_auth::AuthContext {
            pubkey: reader.public_key(),
            scopes: vec![buzz_auth::Scope::UsersWrite],
            channel_ids: None,
            auth_method: buzz_auth::AuthMethod::Nip42,
            agent_owner_pubkey: None,
        });
    dispatch(
        &json!(["NEG-OPEN", "s", {"kinds": [9]}, initial]).to_string(),
        &conn,
        &f,
    );
    assert_eq!(
        next_frame(&mut rx).await,
        json!(["NEG-ERR", "s", "restricted: insufficient scope"])
    );
    assert_eq!(f.state.reconciliations.open_count(conn.conn_id), 0);

    // Closed while its set is still being read, a reconciliation stops
    // reading and gives its request slot back before the read could finish
    // (the runtime has not polled the database yet). Mutation: drop the
    // `stop` branch of the build's select → RED.
    let (conn, mut rx) = test_conn(&f.tenant, &reader);
    let slots = f.state.handler_semaphore.available_permits();
    dispatch(
        &json!(["NEG-OPEN", "c", {"kinds": [9]}, initial]).to_string(),
        &conn,
        &f,
    );
    dispatch(r#"["NEG-CLOSE","c"]"#, &conn, &f);
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        f.state.handler_semaphore.available_permits(),
        slots,
        "the abandoned read gave its slot back"
    );
    assert!(rx.try_recv().is_err(), "nothing is answered after a close");

    let (conn, mut rx) = test_conn(&f.tenant, &reader);
    for filter in [
        json!({"kinds": [9], "limit": 5}),
        json!({"kinds": [9], "search": "x"}),
    ] {
        dispatch(
            &json!(["NEG-OPEN", "b", filter, initial]).to_string(),
            &conn,
            &f,
        );
        let frame = next_frame(&mut rx).await;
        assert_eq!(
            (frame[0].as_str(), frame[1].as_str()),
            (Some("NEG-ERR"), Some("b"))
        );
        assert!(
            frame[2].as_str().expect("reason").starts_with("invalid:"),
            "{frame}"
        );
    }

    dispatch(&json!(["NEG-MSG", "c", "61"]).to_string(), &conn, &f);
    let frame = next_frame(&mut rx).await;
    assert_eq!(
        frame,
        json!(["NEG-ERR", "c", "closed: no such reconciliation"])
    );

    // Eight open at once, answered; the ninth is refused until one closes.
    for n in 0..neg::MAX_OPEN_PER_CONNECTION {
        dispatch(
            &json!(["NEG-OPEN", format!("o{n}"), {"kinds": [9]}, initial]).to_string(),
            &conn,
            &f,
        );
        assert_eq!(next_frame(&mut rx).await[0], "NEG-MSG");
    }
    dispatch(
        &json!(["NEG-OPEN", "o9", {"kinds": [9]}, initial]).to_string(),
        &conn,
        &f,
    );
    let frame = next_frame(&mut rx).await;
    assert_eq!(frame[0], "NEG-ERR");
    assert!(
        frame[2]
            .as_str()
            .expect("reason")
            .starts_with("rate-limited:"),
        "{frame}"
    );
    dispatch(r#"["NEG-CLOSE","o0"]"#, &conn, &f);
    dispatch(
        &json!(["NEG-OPEN", "o9", {"kinds": [9]}, initial]).to_string(),
        &conn,
        &f,
    );
    assert_eq!(next_frame(&mut rx).await[0], "NEG-MSG");

    // Disconnecting releases them all.
    f.state.reconciliations.release(conn.conn_id);
    assert_eq!(f.state.reconciliations.open_count(conn.conn_id), 0);
}
