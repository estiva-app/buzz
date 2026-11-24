//! Postgres-backed test: every read answer applies who can read the same way.
//! A REQ, a COUNT, `POST /query`, `POST /count` and [`ReadScope::readable`]
//! answer the same questions with the same events, for a member and for
//! someone outside the team.

use nostr::Keys;
use serde_json::{json, Value};

use super::group_state_postgres_tests::{create_channel, edit_channel};
use super::read_scope::ReadScope;
use super::system_channel_postgres_tests::{
    bridge, bridge_count, bridge_ids, count_all, count_on, fixture, publish, req_all, req_on,
    sorted, Fixture,
};

/// The ids every path returns for `filters` as `reader`, and both counts.
async fn every_path(f: &Fixture, reader: &Keys, filters: &Value) -> (Vec<String>, [u64; 2]) {
    let req = sorted(req_all(f, reader, filters.clone()).await);
    let query = sorted(bridge_ids(
        bridge(f, reader, "/query", filters.clone()).await,
    ));
    let parsed: Vec<nostr::Filter> = serde_json::from_value(filters.clone()).expect("filters");
    let reader_bytes = reader.public_key().to_bytes();
    let scope = ReadScope::resolve(&f.state, f.tenant.community(), &reader_bytes, None, &parsed)
        .await
        .expect("scope");
    let mut readable = Vec::new();
    for filter in &parsed {
        for (_, id) in scope
            .readable(&f.state, filter, f.tenant.community(), usize::MAX)
            .await
            .expect("readable")
        {
            readable.push(id.to_hex());
        }
    }
    readable.sort();
    readable.dedup();
    assert_eq!(query, req, "{filters}: /query returns what a REQ does");
    assert_eq!(
        readable, req,
        "{filters}: the readable set is what a REQ returns"
    );
    let counts = [
        count_all(f, reader, filters.clone()).await,
        bridge_count(bridge(f, reader, "/count", filters.clone()).await),
    ];
    (req, counts)
}

/// Mutation: in `ReadScope::read`, build the query without the one channel a
/// filter names (`filter_to_query_params(filter, None, …)`) → RED (a filter
/// naming a team and a malformed value counts every team's messages). Drop
/// `admits`' channel check → RED on readable/query vs REQ only if SQL scope is
/// also dropped; drop the `None` return for an unreadable filter → RED
/// (the outsider's private-team questions answer).
#[tokio::test]
#[ignore = "requires Postgres and Redis"]
async fn every_read_answer_applies_who_can_read_the_same_way() {
    let f = fixture().await;
    let owner = Keys::generate();
    let outsider = Keys::generate();

    let private = create_channel(&f.state, &f.tenant, &owner, &[&["visibility", "private"]]).await;
    let open = create_channel(&f.state, &f.tenant, &owner, &[]).await;
    edit_channel(
        &f.state,
        &f.tenant,
        &owner,
        open,
        &[&["visibility", "open"]],
    )
    .await
    .expect("open the team");
    let (p, o) = (private.to_string(), open.to_string());
    let mut in_private = Vec::new();
    let mut in_open = Vec::new();
    for n in 0..2 {
        in_private.push(publish(&f, &owner, 9, &format!("private {n}"), &[&["h", &p]]).await);
        in_open.push(publish(&f, &owner, 9, &format!("open {n}"), &[&["h", &o]]).await);
    }
    let both = sorted([in_private.clone(), in_open.clone()].concat());
    let (in_private, in_open) = (sorted(in_private), sorted(in_open));

    let none = Vec::new();
    // (question, filters, what the member reads, what the outsider reads)
    let questions = [
        (
            "private team",
            json!([{"kinds": [9], "#h": [p]}]),
            &in_private,
            &none,
        ),
        (
            "open team",
            json!([{"kinds": [9], "#h": [o]}]),
            &in_open,
            &in_open,
        ),
        (
            "both teams",
            json!([{"kinds": [9], "#h": [p, o]}]),
            &both,
            &in_open,
        ),
        (
            "private team and a malformed value",
            json!([{"kinds": [9], "#h": [p, "not-a-team"]}]),
            &in_private,
            &none,
        ),
        (
            "two filters",
            json!([{"kinds": [9], "#h": [p]}, {"kinds": [9], "#h": [o]}]),
            &both,
            &in_open,
        ),
        (
            "every team I read",
            json!([{"kinds": [9]}]),
            &both,
            &in_open,
        ),
    ];
    for (name, filters, member_reads, outsider_reads) in &questions {
        for (who, reader, expected) in [
            ("member", &owner, member_reads),
            ("outsider", &outsider, outsider_reads),
        ] {
            let (ids, counts) = every_path(&f, reader, filters).await;
            assert_eq!(&ids, *expected, "{name} as {who}");
            let n = ids.len() as u64;
            assert_eq!(
                counts,
                [n, n],
                "{name} as {who}: COUNT and /count match the events"
            );
        }
    }

    // A sign-in limited to the open team reads only it, though its owner is a
    // member of both: over a REQ, a COUNT and the readable set. (An HTTP
    // sign-in is never limited to some teams.)
    let limited_to_open = [
        ("private team", json!([{"kinds": [9], "#h": [p]}]), &none),
        (
            "both teams",
            json!([{"kinds": [9], "#h": [p, o]}]),
            &in_open,
        ),
        ("every team I read", json!([{"kinds": [9]}]), &in_open),
    ];
    for (name, filters, expected) in &limited_to_open {
        let (conn, rx) = limited_conn(&f, &owner, open);
        let req = sorted(req_on(&f, conn, rx, filters.clone()).await);
        assert_eq!(&req, *expected, "{name}, signed in to the open team only");
        let (conn, rx) = limited_conn(&f, &owner, open);
        let counted = count_on(&f, conn, rx, filters.clone()).await;
        assert_eq!(counted, req.len() as u64, "{name}: COUNT, limited sign-in");
        let parsed: Vec<nostr::Filter> = serde_json::from_value(filters.clone()).expect("filters");
        let scope = ReadScope::resolve(
            &f.state,
            f.tenant.community(),
            &owner.public_key().to_bytes(),
            Some(vec![open]),
            &parsed,
        )
        .await
        .expect("scope");
        let mut readable = Vec::new();
        for filter in &parsed {
            for (_, id) in scope
                .readable(&f.state, filter, f.tenant.community(), usize::MAX)
                .await
                .expect("readable")
            {
                readable.push(id.to_hex());
            }
        }
        assert_eq!(sorted(readable), req, "{name}: readable, limited sign-in");
    }
}

/// The readable set applies the filter-level gates a REQ applies: gift
/// wraps addressed to someone else are refused, not listed. Mutation: drop
/// the `refusal` check in `readable` → RED (the set is empty, not refused).
#[tokio::test]
#[ignore = "requires Postgres and Redis"]
async fn a_readable_set_refuses_what_a_req_refuses() {
    let f = fixture().await;
    let reader = Keys::generate();
    let filter: nostr::Filter = serde_json::from_value(json!({"kinds": [1059]})).expect("filter");
    let scope = ReadScope::resolve(
        &f.state,
        f.tenant.community(),
        &reader.public_key().to_bytes(),
        None,
        std::slice::from_ref(&filter),
    )
    .await
    .expect("scope");
    let answer = scope
        .readable(&f.state, &filter, f.tenant.community(), usize::MAX)
        .await;
    assert!(
        matches!(
            answer,
            Err(super::read_scope::ReadableError::Refused(
                super::read_scope::ReadRefusal::PGated
            ))
        ),
        "gift wraps without #p=self are refused: {answer:?}"
    );
}

type Conn = (
    std::sync::Arc<crate::connection::ConnectionState>,
    tokio::sync::mpsc::Receiver<axum::extract::ws::Message>,
);

/// A socket signed in as `reader` with a sign-in limited to `channel`.
fn limited_conn(f: &Fixture, reader: &Keys, channel: uuid::Uuid) -> Conn {
    let (conn, rx) = super::group_state_postgres_tests::test_conn(&f.tenant, reader);
    *conn.auth_state.lock().expect("auth state") =
        crate::connection::AuthState::Authenticated(buzz_auth::AuthContext {
            pubkey: reader.public_key(),
            scopes: Vec::new(),
            channel_ids: Some(vec![channel]),
            auth_method: buzz_auth::AuthMethod::Nip42,
            agent_owner_pubkey: None,
        });
    (conn, rx)
}
