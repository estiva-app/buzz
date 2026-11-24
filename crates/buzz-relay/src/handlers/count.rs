//! NIP-45 COUNT handler — aggregate queries with channel access enforcement.

use std::sync::Arc;

use nostr::Filter;
use tracing::warn;

use crate::connection::{AuthState, ConnectionState};
use crate::handlers::read_scope::{refusal, CountError, CountRoute, ReadRefusal, ReadScope};
use crate::protocol::RelayMessage;
use crate::state::AppState;

/// Handle a COUNT message: require auth, enforce channel access, execute filters,
/// and return the aggregate count.
pub async fn handle_count(
    sub_id: String,
    filters: Vec<Filter>,
    conn: Arc<ConnectionState>,
    state: Arc<AppState>,
) {
    // Require auth
    let (pubkey_bytes, token_channel_ids) = {
        match conn.auth_state_snapshot() {
            AuthState::Authenticated(ctx) => {
                (ctx.pubkey.to_bytes().to_vec(), ctx.channel_ids.clone())
            }
            _ => {
                conn.send(RelayMessage::closed(
                    &sub_id,
                    "auth-required: not authenticated",
                ));
                return;
            }
        }
    };

    // P-gated, agent-engram and author-only kinds — the same gates as every read.
    if let Some(refused) = refusal(&filters, &hex::encode(&pubkey_bytes)) {
        conn.send(RelayMessage::closed(
            &sub_id,
            match refused {
                ReadRefusal::PGated => {
                    "restricted: p-gated kinds require #p tag matching your pubkey"
                }
                ReadRefusal::Engram => {
                    "restricted: agent-engram reads require authors=[self] or #p=[self]"
                }
                ReadRefusal::AuthorOnly => "restricted: author-only kinds require authors=[self]",
            },
        ));
        return;
    }

    if super::req::extract_channel_ids_from_filters_limited(&filters).is_err() {
        conn.send(RelayMessage::closed(
            &sub_id,
            "restricted: too many explicit channels",
        ));
        return;
    }

    // Who can read what, as for a REQ: a scoped sign-in's narrowing, named-only
    // channels, and an uncached confirmation of every channel a filter names.
    let scope = match ReadScope::resolve(
        &state,
        conn.tenant.community(),
        &pubkey_bytes,
        token_channel_ids,
        &filters,
    )
    .await
    {
        Ok(scope) => scope,
        Err(e) => {
            warn!(sub_id = %sub_id, step = ?e.step, "Failed to resolve read scope: {}", e.error);
            conn.send(RelayMessage::closed(
                &sub_id,
                super::req::db_error_closed_reason(&e.error),
            ));
            return;
        }
    };

    // B2: acquire effect permit immediately before the first DB count query.
    // The permit is held through all count queries and the COUNT response.
    // Off-mode: proceed unconditionally.
    // [FI-TRACE-LEASE-BOUND, B2 seam: COUNT query]
    //
    // Test hook: fires immediately before acquire_effect.
    // [nip_fi_test_hooks::count_query_hook]
    #[cfg(test)]
    crate::nip_fi_test_hooks::before_count_query(conn.tenant.community()).await;
    let _count_permit = match conn.nip_fi_gate.acquire_effect().await {
        Ok(permit) => permit,
        Err(crate::nip_fi_gate::SessionExpired) => {
            // Fix 4: [FI-TRACE-DENIAL-ORACLE] gate is off_mode when no assertion
            // exists, so SessionExpired here always implies an active FI session.
            conn.send(RelayMessage::closed(
                &sub_id,
                "restricted: authorization denied",
            ));
            return;
        }
    };

    // Each filter counts what a REQ with it would hand over; a filter naming
    // only channels the reader may not read counts nothing.
    let route = CountRoute {
        exact: "count_req",
        fallback: "count_req_fallback",
    };
    let mut total: u64 = 0;
    for filter in &filters {
        let Some(read) = scope.read(filter, conn.tenant.community()) else {
            continue;
        };
        match scope.count(&state, filter, &read, route).await {
            Ok(n) => total += n,
            Err(CountError::TooBroad) => {
                conn.send(RelayMessage::closed(
                    &sub_id,
                    "restricted: count filter requires narrower constraints",
                ));
                return;
            }
            Err(CountError::Db(e)) => {
                conn.send(RelayMessage::closed(
                    &sub_id,
                    super::req::db_read_closed_reason(&e),
                ));
                return;
            }
        }
    }
    conn.send(RelayMessage::count(&sub_id, total));
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── W4: B2 COUNT gate — barrier expiry mid-flight blocks count query ────────
    //
    // Arms `before_count_query` — the hook immediately before `acquire_effect()`
    // in the COUNT query path. Dispatches `handle_count` with a live (not-yet-
    // cancelled) gate, waits for the hook to signal the handler reached the permit
    // boundary, fires expiry (cancel), then releases the hook. The handler tries
    // `acquire_effect()` and gets `SessionExpired`, sends CLOSED without issuing
    // any DB query or modifying any state.
    //
    // Hook location: `handlers/count.rs`, immediately before `acquire_effect()`.
    //
    // Mutation evidence:
    //   A) Delete `#[cfg(test)] before_count_query(...)` from count.rs →
    //      hook never fires → `arrived_rx` times out → test panics.
    //   B) Remove `acquire_effect()` from count.rs → handler falls through to the
    //      DB path. With a lazy pool the query errors out, but the gate boundary is
    //      gone — the CLOSED message changes from "authorization denied" → assertion panics.
    //   C) Change gate to `off_mode` → `acquire_effect()` succeeds after cancel
    //      → handler proceeds, no CLOSED sent at all → `try_recv()` returns `Err`
    //      → assertion panics.

    async fn w4_b2_count_barrier_expiry_mid_flight_blocks_count_query_body() {
        use nostr::Keys;
        use std::collections::HashMap;
        use std::sync::Arc;
        use tokio::sync::mpsc;
        use tokio_util::sync::CancellationToken;
        use uuid::Uuid;

        let keys = Keys::generate();
        let deadline = chrono::Utc::now() + chrono::Duration::hours(1);

        // Live gate — NOT pre-cancelled. acquire_effect succeeds unless we fire expiry.
        let cancel = CancellationToken::new();
        let gate = crate::nip_fi_gate::SessionAdmissionGate::new(deadline, cancel.clone());

        let community = buzz_core::tenant::CommunityId::from_uuid(Uuid::nil());

        let (send_tx, mut send_rx) = mpsc::channel::<axum::extract::ws::Message>(8);
        let (ctrl_tx, _ctrl_rx) = mpsc::channel::<axum::extract::ws::Message>(8);
        let (terminal_ctrl_tx, _terminal_ctrl_rx) = mpsc::channel::<axum::extract::ws::Message>(1);

        let conn = Arc::new(crate::connection::ConnectionState {
            conn_id: Uuid::new_v4(),
            tenant: buzz_core::tenant::TenantContext::resolved(community, "test.local".to_string()),
            remote_addr: "127.0.0.1:1234".parse().unwrap(),
            auth_state: std::sync::Mutex::new(crate::connection::AuthState::Authenticated(
                buzz_auth::AuthContext {
                    pubkey: keys.public_key(),
                    scopes: vec![],
                    channel_ids: None,
                    auth_method: buzz_auth::AuthMethod::Nip42,
                    agent_owner_pubkey: None,
                },
            )),
            subscriptions: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            send_tx,
            ctrl_tx,
            terminal_ctrl_tx,
            cancel: cancel.clone(),
            backpressure_count: Arc::new(std::sync::atomic::AtomicU8::new(0)),
            grace_limit: 3,
            nip_fi_assertion: None,
            session_deadline: Some(deadline),
            nip_fi_gate: gate,
            community_control: crate::state::CommunityConnectionControl::new(cancel.clone()),
        });

        let state = crate::state::tests::test_state().await;
        let sub_id = "w4-barrier-test".to_string();
        // Kind:1 (TextNote) — not p-gated — so the filter clears all pre-gate
        // authorization checks and reaches the `before_count_query` hook.
        let filters = vec![nostr::Filter::new().kind(nostr::Kind::TextNote).limit(1)];

        // Arm the barrier: fires when handle_count reaches before_count_query.
        let (arrived_rx, release) = crate::nip_fi_test_hooks::count_query_hook::arm(community);

        let conn2 = Arc::clone(&conn);
        let state2 = Arc::clone(&state);
        let handle =
            tokio::spawn(async move { handle_count(sub_id, filters, conn2, state2).await });

        // Wait for the handler to reach the permit boundary.
        tokio::time::timeout(std::time::Duration::from_secs(5), arrived_rx)
            .await
            .expect("W4: handler must reach before_count_query within 5s")
            .expect("arrived channel closed");

        // Fire expiry: cancel so acquire_effect returns SessionExpired.
        cancel.cancel();

        // Release — handler resumes, calls acquire_effect(), gets SessionExpired.
        release.notify_one();

        tokio::time::timeout(std::time::Duration::from_secs(5), handle)
            .await
            .expect("W4: handle_count must return within 5s after hook release")
            .expect("handle_count task must not panic");

        // A CLOSED frame must have been sent with the authorization denied message —
        // no DB query was issued.
        let frame = send_rx
            .try_recv()
            .expect("W4: handler must send CLOSED on expired gate");
        match frame {
            axum::extract::ws::Message::Text(t) => {
                assert!(
                    t.contains("authorization denied"),
                    "W4: CLOSED message must contain 'authorization denied'; got: {t}"
                );
            }
            other => panic!("W4: expected Text CLOSED frame, got {other:?}"),
        }
    }

    mod postgres_tests {
        #[tokio::test]
        #[ignore = "requires Postgres"]
        async fn w4_b2_count_barrier_expiry_mid_flight_blocks_count_query() {
            super::w4_b2_count_barrier_expiry_mid_flight_blocks_count_query_body().await;
        }
    }
}
