//! What an app's own key may do: a key on the workspace's list as `app`
//! publishes the app's description and takes it back, and reads descriptions
//! and its own events. Everything else it asks for is refused with one reason,
//! before any other check (SPEC §2.1).
//!
//! Sign-in decides that a key is an app's (`MembershipDecision::App`), and
//! every way in refuses it unless the way in names what is asked
//! ([`Asked`], or a frame on a socket) and this module allows it. On a
//! workspace open to any key the list admits nobody, so it limits nobody
//! either (`MembershipDecision::OpenRelay`).
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/an-apps-own-key-may-only-publish-its-description.md

use buzz_core::kind::{event_kind_u32, KIND_DELETION, KIND_HANDLER_INFORMATION};
use buzz_core::CommunityId;
use nostr::{Event, Filter, PublicKey};
use serde_json::Value;

use crate::protocol::ClientMessage;
use crate::state::AppState;

/// The kinds that describe an app: what its key publishes, takes back and
/// reads.
const DESCRIPTIONS: &[u32] = &[KIND_HANDLER_INFORMATION];

/// The refusal an app's key gets for anything else, on every way in.
pub(crate) const REFUSAL: &str =
    "restricted: app-key: an app's own key may only publish the app's description";

/// Why a key's open sessions close when it becomes an app's.
pub(crate) const BECAME_AN_APP: &str =
    "restricted: app-key: this key is now an app's own; sign in again to publish the app's description";

/// What an HTTP request asks for, as far as an app's key is concerned.
#[derive(Clone, Copy)]
pub(crate) enum Asked<'a> {
    /// The events or counts its body's filters name.
    Read(&'a [u8]),
    /// To publish this event.
    Publish(&'a Event),
    /// Anything else, which an app's key never gets.
    Other,
}

/// Whether `app` may have what an HTTP request asks. `Err` is a failed lookup.
pub(crate) async fn may_ask(
    state: &AppState,
    community: CommunityId,
    app: &PublicKey,
    asked: Asked<'_>,
) -> Result<bool, String> {
    match asked {
        Asked::Read(body) => Ok(may_read_raw(app, body)),
        Asked::Publish(event) => may_publish(state, community, app, event).await,
        Asked::Other => Ok(false),
    }
}

/// Whether `app` may have what a socket frame asks. Frames that ask nothing
/// (a close, a later round of an admitted reconciliation) pass.
pub(crate) async fn may_send(
    state: &AppState,
    community: CommunityId,
    app: &PublicKey,
    msg: &ClientMessage,
) -> Result<bool, String> {
    match msg {
        ClientMessage::Event(event) => may_publish(state, community, app, event).await,
        ClientMessage::Req { filters, .. } | ClientMessage::Count { filters, .. } => {
            Ok(may_read(app, filters))
        }
        ClientMessage::NegOpen { filter, list, .. } => {
            Ok(!list && may_read(app, std::slice::from_ref(filter)))
        }
        ClientMessage::ArtifactSync { .. } => Ok(false),
        ClientMessage::Auth(_)
        | ClientMessage::Close(_)
        | ClientMessage::NegMsg { .. }
        | ClientMessage::NegClose(_)
        | ClientMessage::NegInvalid { .. } => Ok(true),
    }
}

/// Every filter asks only for descriptions, or only for `app`'s own events.
/// One that asks for more refuses the whole request.
fn may_read(app: &PublicKey, filters: &[Filter]) -> bool {
    !filters.is_empty()
        && filters.iter().all(|filter| {
            let descriptions = filter.kinds.as_ref().is_some_and(|kinds| {
                !kinds.is_empty()
                    && kinds
                        .iter()
                        .all(|kind| DESCRIPTIONS.contains(&u32::from(kind.as_u16())))
            });
            let own = filter
                .authors
                .as_ref()
                .is_some_and(|authors| !authors.is_empty() && authors.iter().all(|a| a == app));
            filter.search.is_none() && (descriptions || own)
        })
}

/// [`may_read`] over an HTTP body, whose filters may also carry this relay's
/// own fields. Those ask for other shapes than events (a file's fields, a
/// thread, a member list), so a filter with any field but NIP-01's is refused.
fn may_read_raw(app: &PublicKey, body: &[u8]) -> bool {
    let nip01 = |field: &String| {
        matches!(
            field.as_str(),
            "ids" | "kinds" | "authors" | "since" | "until" | "limit"
        ) || matches!(field.as_bytes(), [b'#', letter] if letter.is_ascii_alphabetic())
    };
    let Ok(raw) = serde_json::from_slice::<Vec<Value>>(body) else {
        return false;
    };
    raw.iter().all(|filter| {
        filter
            .as_object()
            .is_some_and(|fields| fields.keys().all(nip01))
    }) && serde_json::from_value::<Vec<Filter>>(Value::Array(raw))
        .is_ok_and(|filters| may_read(app, &filters))
}

/// `app` signs a description, or a deletion that names only descriptions of
/// its own: by address, or by the id of one this relay has held. Whether an
/// id is unknown or somebody else's gets the same answer.
async fn may_publish(
    state: &AppState,
    community: CommunityId,
    app: &PublicKey,
    event: &Event,
) -> Result<bool, String> {
    if event.pubkey != *app {
        return Ok(false);
    }
    let kind = event_kind_u32(event);
    if kind != KIND_DELETION {
        return Ok(DESCRIPTIONS.contains(&kind));
    }
    let mut named = false;
    for tag in event.tags.iter() {
        let (name, value) = match tag.as_slice() {
            [name, value, ..] => (name.as_str(), value.as_str()),
            [name] => (name.as_str(), ""),
            [] => continue,
        };
        let own = match name {
            "a" => is_own_description_address(app, value),
            "e" => is_own_description_id(state, community, app, value).await?,
            // Its descriptions are in no team, and neither is taking one back.
            "h" => false,
            _ => continue,
        };
        if !own {
            return Ok(false);
        }
        named = true;
    }
    Ok(named)
}

fn is_own_description_address(app: &PublicKey, address: &str) -> bool {
    let mut parts = address.splitn(3, ':');
    let kind = parts.next().and_then(|kind| kind.parse::<u32>().ok());
    kind.is_some_and(|kind| DESCRIPTIONS.contains(&kind))
        && parts.next() == Some(app.to_hex().as_str())
        && parts.next().is_some()
}

async fn is_own_description_id(
    state: &AppState,
    community: CommunityId,
    app: &PublicKey,
    id: &str,
) -> Result<bool, String> {
    let Ok(id) = nostr::EventId::from_hex(id) else {
        return Ok(false);
    };
    // One already taken back still counts, so a resent deletion is answered as
    // the first was.
    let held = state
        .db
        .get_event_by_id_including_deleted(buzz_db::Scope::Community(community), id.as_bytes())
        .await
        .map_err(|e| format!("reading what an app takes back: {e}"))?;
    Ok(held.is_some_and(|held| {
        held.event.pubkey == *app && DESCRIPTIONS.contains(&event_kind_u32(&held.event))
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use buzz_core::refusal::Code;
    use nostr::Keys;

    fn reads(app: &PublicKey, filters: Value) -> (bool, bool) {
        let body = filters.to_string();
        let parsed: Vec<Filter> = serde_json::from_str(&body).expect("filters");
        (may_read(app, &parsed), may_read_raw(app, body.as_bytes()))
    }

    #[test]
    fn an_app_reads_descriptions_and_its_own_events_and_nothing_wider() {
        let app = Keys::generate().public_key();
        let (me, other) = (app.to_hex(), Keys::generate().public_key().to_hex());
        for allowed in [
            serde_json::json!([{"kinds": [31990]}]),
            serde_json::json!([{"kinds": [31990], "#k": ["30851"], "limit": 50}]),
            serde_json::json!([{"kinds": [31990], "authors": [other]}]),
            serde_json::json!([{"authors": [me]}, {"kinds": [31990], "since": 1}]),
        ] {
            assert_eq!(reads(&app, allowed.clone()), (true, true), "{allowed}");
        }
        for refused in [
            serde_json::json!([]),
            serde_json::json!([{}]),
            serde_json::json!([{"kinds": []}]),
            serde_json::json!([{"authors": []}]),
            serde_json::json!([{"kinds": [9]}]),
            serde_json::json!([{"kinds": [13534]}]),
            serde_json::json!([{"kinds": [31990, 9]}]),
            serde_json::json!([{"authors": [me, other]}]),
            serde_json::json!([{"ids": ["00".repeat(32)]}]),
            serde_json::json!([{"kinds": [31990]}, {"kinds": [9]}]),
            serde_json::json!([{"kinds": [31990], "search": "plan"}]),
        ] {
            assert_eq!(reads(&app, refused.clone()), (false, false), "{refused}");
        }
    }

    #[test]
    fn the_refusals_carry_the_code_every_app_reads() {
        for reason in [REFUSAL, BECAME_AN_APP] {
            assert_eq!(Code::of(reason), Some(Code::AppKey), "{reason}");
        }
    }

    #[test]
    fn a_filter_with_a_field_of_this_relays_own_is_refused_over_http() {
        let app = Keys::generate().public_key();
        for field in [
            "fields",
            "feed_types",
            "before_id",
            "thread_window",
            "artifact",
        ] {
            let body = serde_json::json!([{"kinds": [31990], field: "x"}]).to_string();
            assert!(!may_read_raw(&app, body.as_bytes()), "{field}");
        }
        assert!(!may_read_raw(&app, b"not json"));
    }
}
