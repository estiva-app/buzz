//! `POST /_estiva/error-on-purpose/{what}` — makes a fault on purpose, so a
//! check after a deploy can see the relay's report arrive in Sentry (Estiva,
//! PROD-7). Not a product flow.
//!
//! - 404 unless the deployment lists who may (`BUZZ_ERROR_TEST_PUBKEYS`, QA
//!   accounts), and for any `what` but the three below.
//! - NIP-98 signed, single use: 401 unsigned, 403 for anyone not listed.
//! - `error`: one `error!` line. `flood`: the same line 1,000 times, which the
//!   reporter's ceilings turn into a handful of reports. `panic`: a task that
//!   panics; the relay stays up.
//!
//! why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/error-reports-go-to-hosted-sentry-built-from-an-allowed-list.md

#![allow(clippy::result_large_err)]

use std::sync::Arc;

use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Json, Response},
};
use serde_json::json;

use crate::error_reports;
use crate::nip_fi_http::admit_nip_fi_http_on_state;
use crate::state::AppState;

use super::{api_error, bridge};

/// The route, as the router and the NIP-98 `u` tag name it.
pub const PATH: &str = "/_estiva/error-on-purpose/{what}";

const FLOOD: usize = 1000;

/// Handles `POST /_estiva/error-on-purpose/{what}`.
pub async fn error_on_purpose(
    State(state): State<Arc<AppState>>,
    slot: crate::access::AccessSlot,
    Path(what): Path<String>,
    headers: HeaderMap,
) -> Response {
    if !error_reports::test_route_enabled() || !matches!(what.as_str(), "error" | "flood" | "panic")
    {
        return StatusCode::NOT_FOUND.into_response();
    }
    let tenant = match crate::nip_fi_shadow::bind_tenant(&state, &headers).await {
        Ok(tenant) => tenant,
        Err(rejection) => return rejection.api_response(super::no_community),
    };
    let path = format!("/_estiva/error-on-purpose/{what}");
    let url = bridge::nip98_expected_url(&state.config.relay_url, &tenant, &path);
    let admission = match admit_nip_fi_http_on_state(
        &state,
        &headers,
        &slot,
        bridge::make_nip98_closure_for_admission(
            slot.clone(),
            headers.clone(),
            "POST",
            url,
            None,
            state.config.require_auth_token,
            false,
        ),
    )
    .await
    {
        Ok(admission) => admission,
        Err(response) => return response,
    };
    let pubkey = admission.proven_pubkey().to_hex();
    let (event_id_bytes, _signed_created_at) = admission.into_extra();
    if let Err(error) = bridge::check_nip98_replay(&state, &tenant, event_id_bytes).await {
        return error.into_response();
    }
    if !error_reports::is_test_pubkey(&pubkey) {
        return api_error(
            StatusCode::FORBIDDEN,
            "only a listed test account can make an error on purpose",
        )
        .into_response();
    }

    match what.as_str() {
        "error" => error_line(),
        "flood" => (0..FLOOD).for_each(|_| error_line()),
        _ => {
            tokio::spawn(async { panic!("panic on purpose") });
        }
    }
    Json(json!({ "made": what })).into_response()
}

/// One place in the code, so `flood` repeats the same error.
fn error_line() {
    tracing::error!("error on purpose");
}
