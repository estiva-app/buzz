//! Reading relay membership over HTTP (PEEK-94).
//!
//! Membership could be *written* long before it could be read: kinds 9030–9032
//! add, remove and re-role a member, they are reachable through the `/events`
//! bridge, and `handlers/relay_admin.rs` enforces the authorization. What no
//! surface answered was the simpler question — **is this pubkey admitted?**
//!
//! The only reader was `buzz-admin list-members`, a CLI that opens this
//! relay's Postgres directly. That left an outside service two options: connect
//! to another system's database, or not know. Estiva ID chose not to know, and
//! displayed "Relay: Not known" against every person in its console — so the
//! one screen built to show the mismatch between an identity being offboarded
//! *here* and still admitted *there* could only warn that such a mismatch was
//! possible.
//!
//! ## Why reading is worth more than writing here
//!
//! A half-onboarded person complains on their first day. A **half-offboarded**
//! one does not complain at all: they are removed from the identity service and
//! still hold a key the relay accepts. That failure is silent by construction,
//! and the only thing that makes it visible is being able to ask.
//!
//! ## This does not touch the admission fence
//!
//! `Inv_AdmissionFence` is unchanged. These are reads of the same
//! `relay_members` rows the gate already consults, behind the same NIP-98 auth
//! every other bridge endpoint uses, restricted to owners and admins — the same
//! bar `POST /api/invites` sets, and for the same reason: a roster is a list of
//! who is in the building.

// The handlers refuse with the admission's own `Response`, as
// `nip_fi_http::admit_nip_fi_http` does; boxing it buys nothing.
#![allow(clippy::result_large_err)]

use std::sync::Arc;

use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Json, Response},
};
use buzz_core::TenantContext;
use serde_json::{json, Value};

use crate::nip_fi_http::admit_nip_fi_http_on_state;
use crate::state::AppState;

use super::{api_error, bridge, internal_error};

/// Bind the tenant, verify NIP-98 for a GET, and require owner or admin.
///
/// Mirrors `mint_invite`'s authorization exactly, because it answers the same
/// question about the same table — and two privileged surfaces over one roster
/// disagreeing about who may look would be a bug nobody notices until it
/// matters.
async fn authorize_member_read(
    state: &Arc<AppState>,
    headers: &HeaderMap,
    path: &str,
) -> Result<TenantContext, Response> {
    let Some(tenant) = crate::nip_fi_shadow::bind_tenant(state, headers).await else {
        return Err(refuse(api_error(
            StatusCode::NOT_FOUND,
            "relay: no community is configured for this host",
        )));
    };

    let url = bridge::nip98_expected_url(&state.config.relay_url, &tenant, path);
    // NIP-98 extraction runs inside upstream's NIP-FI admission, as on every
    // other NIP-98 route; the proven pubkey comes only from its result.
    let admission = admit_nip_fi_http_on_state(
        state,
        headers,
        bridge::make_nip98_closure_for_admission(
            headers.clone(),
            "GET",
            url,
            None,
            state.config.require_auth_token,
            false,
        ),
    )
    .await?;
    let pubkey = *admission.proven_pubkey();
    let (event_id_bytes, _signed_created_at) = admission.into_extra();
    // A NIP-98 auth event is single-use. Without this, a roster read captured
    // once could be replayed indefinitely by anyone who saw the header.
    bridge::check_nip98_replay(state, &tenant, event_id_bytes)
        .await
        .map_err(refuse)?;

    let sender_hex = pubkey.to_hex();
    let member = state
        .db
        .get_relay_member(tenant.community(), &sender_hex)
        .await
        .map_err(|e| refuse(internal_error(&format!("member read role lookup: {e}"))))?;
    let role = member.map(|m| m.role).unwrap_or_default();
    if role != "owner" && role != "admin" {
        return Err(refuse(api_error(
            StatusCode::FORBIDDEN,
            "only relay owners and admins can read membership",
        )));
    }

    Ok(tenant)
}

fn refuse(error: (StatusCode, Json<Value>)) -> Response {
    error.into_response()
}

/// `GET /api/members/{pubkey}` — is this pubkey admitted, and as what?
///
/// **A non-member is a `200` with `admitted: false`, not a `404`.** "Not a
/// member" is an answer; 404 would mean "no such route" or "cannot say", and a
/// caller that cannot tell those apart has to guess — which is exactly the
/// ambiguity that left the admission column reading "Not known".
pub async fn get_member(
    State(state): State<Arc<AppState>>,
    Path(pubkey): Path<String>,
    headers: HeaderMap,
) -> Result<Json<Value>, Response> {
    let normalised = pubkey.trim().to_ascii_lowercase();
    if normalised.len() != 64 || !normalised.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(refuse(api_error(
            StatusCode::BAD_REQUEST,
            "pubkey must be 64 lowercase hex characters",
        )));
    }

    let tenant =
        authorize_member_read(&state, &headers, &format!("/api/members/{normalised}")).await?;

    let member = state
        .db
        .get_relay_member(tenant.community(), &normalised)
        .await
        .map_err(|e| refuse(internal_error(&format!("member lookup: {e}"))))?;

    Ok(Json(match member {
        Some(m) => json!({
            "pubkey": normalised,
            "admitted": true,
            "role": m.role,
            "addedBy": m.added_by,
            "createdAt": m.created_at.to_rfc3339(),
        }),
        None => json!({ "pubkey": normalised, "admitted": false, "role": null }),
    }))
}

/// `GET /api/members` — the whole roster, for reconciliation.
///
/// Unpaginated, like the console it feeds. A workspace is a company rather than
/// a social network, and a page control that never triggers is a control nobody
/// has tested. It gains one when a roster is big enough to need it.
pub async fn list_members(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, Response> {
    let tenant = authorize_member_read(&state, &headers, "/api/members").await?;

    let members = state
        .db
        .list_relay_members(tenant.community())
        .await
        .map_err(|e| refuse(internal_error(&format!("member list: {e}"))))?;

    let rows: Vec<Value> = members
        .into_iter()
        .map(|m| {
            json!({
                "pubkey": m.pubkey,
                "role": m.role,
                "addedBy": m.added_by,
                "createdAt": m.created_at.to_rfc3339(),
            })
        })
        .collect();

    Ok(Json(json!({ "members": rows, "count": rows.len() })))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::{
        body::{to_bytes, Body},
        http::{header, Request, StatusCode},
    };
    use base64::Engine;
    use nostr::{EventBuilder, Keys, Kind, Tag};
    use serde_json::Value;

    use tower::ServiceExt;
    use uuid::Uuid;

    use crate::router::build_router;
    use crate::state::AppState;

    struct AlwaysFreshReplayGuard;

    impl buzz_auth::Nip98ReplayGuard for AlwaysFreshReplayGuard {
        fn try_mark_in_scope<'a>(
            &'a self,
            _scope: &'a str,
            _event_id: &'a nostr::EventId,
            _ttl_secs: u64,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<bool, buzz_auth::AuthError>> + Send + 'a>,
        > {
            Box::pin(async { Ok(true) })
        }
    }

    const TEST_DB_URL: &str = "postgres://buzz:buzz_dev@localhost:5432/buzz"; // sadscan:disable np.postgres.1

    fn nip98_get_header(keys: &Keys, url: &str) -> String {
        // No `payload` tag: a GET has no body, and NIP-98 only requires the
        // hash when one exists.
        let tags = vec![
            Tag::parse(["u", url]).expect("u tag"),
            Tag::parse(["method", "GET"]).expect("method tag"),
        ];
        let event = EventBuilder::new(Kind::HttpAuth, "")
            .tags(tags)
            .sign_with_keys(keys)
            .expect("sign NIP-98 event");
        let event_json = serde_json::to_string(&event).expect("serialize NIP-98 event");
        let encoded = base64::engine::general_purpose::STANDARD.encode(event_json.as_bytes());
        format!("Nostr {encoded}")
    }

    async fn member_test_state(host: &str) -> Option<Arc<AppState>> {
        let mut config = crate::config::Config::from_env().ok()?;
        let database_url = std::env::var("BUZZ_TEST_DATABASE_URL")
            .or_else(|_| std::env::var("DATABASE_URL"))
            .unwrap_or_else(|_| TEST_DB_URL.to_string());
        config.database_url = database_url.clone();
        config.redis_url = "redis://127.0.0.1:1".to_string();
        config.relay_url = format!("wss://{host}");
        config.require_relay_membership = true;

        let pool = sqlx::PgPool::connect(&database_url).await.ok()?;
        let db = buzz_db::Db::from_pool(pool.clone());
        db.ensure_configured_community(host).await.ok()?;

        let redis_pool = deadpool_redis::Config::from_url(&config.redis_url)
            .create_pool(Some(deadpool_redis::Runtime::Tokio1))
            .ok()?;
        let pubsub = Arc::new(
            buzz_pubsub::PubSubManager::new(&config.redis_url, redis_pool.clone())
                .await
                .ok()?,
        );
        let audit = buzz_audit::AuditService::new(pool.clone());
        let auth = buzz_auth::AuthService::new(config.auth.clone());
        let search = buzz_search::SearchService::new(pool.clone());
        let workflow_engine = Arc::new(buzz_workflow::WorkflowEngine::new(
            db.clone(),
            buzz_workflow::WorkflowConfig::default(),
        ));
        let media_storage = buzz_media::MediaStorage::new(&config.media).ok()?;
        let (mut state, _audit_shutdown) = AppState::new(
            config,
            db,
            redis_pool,
            audit,
            pubsub,
            auth,
            search,
            workflow_engine,
            Keys::generate(),
            media_storage,
        );
        state.nip98_replay = Arc::new(AlwaysFreshReplayGuard);
        Some(Arc::new(state))
    }

    async fn get(
        state: Arc<AppState>,
        host: &str,
        path: &str,
        keys: &Keys,
    ) -> axum::response::Response {
        let url = format!("https://{host}{path}");
        build_router(state)
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(path)
                    .header(header::HOST, host)
                    .header(header::AUTHORIZATION, nip98_get_header(keys, &url))
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response")
    }

    async fn read_json(response: axum::response::Response) -> Value {
        let bytes = to_bytes(response.into_body(), 1024 * 1024)
            .await
            .expect("read response body");
        serde_json::from_slice(&bytes).expect("response JSON")
    }

    /// The question that had no answer before: is this pubkey admitted?
    #[tokio::test]
    #[ignore = "requires Postgres"]
    async fn admin_reads_a_member_and_a_stranger() {
        let host = format!("members-{}.example", Uuid::new_v4().simple());
        let admin = Keys::generate();
        let member = Keys::generate();
        let stranger = Keys::generate();

        let Some(state) = member_test_state(&host).await else {
            eprintln!("skipping: Postgres unavailable");
            return;
        };
        let community = crate::tenant::bind_community(&state.db, &host)
            .await
            .expect("bind community");

        let _ = state
            .db
            .add_relay_member(
                community.community(),
                &admin.public_key().to_hex(),
                "admin",
                None,
                &state.relay_keypair,
            )
            .await
            .expect("seed admin");
        let _ = state
            .db
            .add_relay_member(
                community.community(),
                &member.public_key().to_hex(),
                "member",
                None,
                &state.relay_keypair,
            )
            .await
            .expect("seed member");

        let admitted = get(
            state.clone(),
            &host,
            &format!("/api/members/{}", member.public_key().to_hex()),
            &admin,
        )
        .await;
        assert_eq!(admitted.status(), StatusCode::OK);
        let body = read_json(admitted).await;
        assert_eq!(body["admitted"], Value::Bool(true));
        assert_eq!(body["role"], Value::String("member".into()));

        // A non-member is a 200 saying so, not a 404. "Not a member" is an
        // answer; 404 would be indistinguishable from "no such route", which is
        // exactly the ambiguity that left the caller's column reading "unknown".
        let absent = get(
            state.clone(),
            &host,
            &format!("/api/members/{}", stranger.public_key().to_hex()),
            &admin,
        )
        .await;
        assert_eq!(absent.status(), StatusCode::OK);
        let body = read_json(absent).await;
        assert_eq!(body["admitted"], Value::Bool(false));
        assert_eq!(body["role"], Value::Null);
    }

    #[tokio::test]
    #[ignore = "requires Postgres"]
    async fn admin_reads_the_roster() {
        let host = format!("members-{}.example", Uuid::new_v4().simple());
        let admin = Keys::generate();
        let member = Keys::generate();

        let Some(state) = member_test_state(&host).await else {
            eprintln!("skipping: Postgres unavailable");
            return;
        };
        let community = crate::tenant::bind_community(&state.db, &host)
            .await
            .expect("bind community");
        for (keys, role) in [(&admin, "admin"), (&member, "member")] {
            let _ = state
                .db
                .add_relay_member(
                    community.community(),
                    &keys.public_key().to_hex(),
                    role,
                    None,
                    &state.relay_keypair,
                )
                .await
                .expect("seed");
        }

        let response = get(state.clone(), &host, "/api/members", &admin).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = read_json(response).await;
        assert_eq!(body["count"], Value::from(2));
    }

    /// A roster is a list of who is in the building. An ordinary member reading
    /// it is the same class of disclosure the invite mint endpoint refuses.
    #[tokio::test]
    #[ignore = "requires Postgres"]
    async fn an_ordinary_member_may_not_read_membership() {
        let host = format!("members-{}.example", Uuid::new_v4().simple());
        let member = Keys::generate();

        let Some(state) = member_test_state(&host).await else {
            eprintln!("skipping: Postgres unavailable");
            return;
        };
        let community = crate::tenant::bind_community(&state.db, &host)
            .await
            .expect("bind community");
        let _ = state
            .db
            .add_relay_member(
                community.community(),
                &member.public_key().to_hex(),
                "member",
                None,
                &state.relay_keypair,
            )
            .await
            .expect("seed member");

        let response = get(state.clone(), &host, "/api/members", &member).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    /// A pubkey nobody admitted has no standing to enumerate the roster either.
    #[tokio::test]
    #[ignore = "requires Postgres"]
    async fn a_stranger_may_not_read_membership() {
        let host = format!("members-{}.example", Uuid::new_v4().simple());
        let stranger = Keys::generate();

        let Some(state) = member_test_state(&host).await else {
            eprintln!("skipping: Postgres unavailable");
            return;
        };

        let response = get(state.clone(), &host, "/api/members", &stranger).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    #[ignore = "requires Postgres"]
    async fn a_malformed_pubkey_is_refused_before_any_lookup() {
        let host = format!("members-{}.example", Uuid::new_v4().simple());
        let admin = Keys::generate();

        let Some(state) = member_test_state(&host).await else {
            eprintln!("skipping: Postgres unavailable");
            return;
        };

        let response = get(state.clone(), &host, "/api/members/not-a-pubkey", &admin).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }
}
