//! NIP-01 client/relay message parsing and formatting.

use nostr::{Event, Filter};
use serde_json::Value;

use crate::error::{RelayError, Result};

/// NIP-11 advertised limit: subscription IDs longer than this are rejected.
const MAX_SUB_ID_LENGTH: usize = 256;

/// NIP-11 advertised limit: REQ messages with more filters than this are rejected.
const MAX_FILTERS_PER_REQ: usize = 10;

/// A message sent by a NIP-01 client to the relay.
#[derive(Debug, Clone)]
pub enum ClientMessage {
    /// An EVENT message submitting a signed Nostr event.
    Event(Event),
    /// A REQ message opening a subscription with one or more filters.
    Req {
        /// The client-assigned subscription identifier.
        sub_id: String,
        /// The filters that determine which events are delivered.
        filters: Vec<Filter>,
        /// Optional per-filter composite cursor tiebreaks from raw extension fields.
        before_ids: Vec<Option<Vec<u8>>>,
    },
    /// A REQ whose single filter is a NIP-AR sync (`"artifact":"current"`).
    /// An invalid sync filter is answered with `CLOSED`, so the parse error
    /// travels to the handler.
    ArtifactSync {
        /// The client-assigned subscription identifier.
        sub_id: String,
        /// The parsed sync filter, or the reason it is invalid.
        filter: std::result::Result<buzz_core::artifact_sync::ArtifactSyncFilter, &'static str>,
    },
    /// A CLOSE message cancelling an active subscription.
    Close(String),
    /// A COUNT message requesting aggregate counts (NIP-45).
    Count {
        /// The client-assigned subscription identifier.
        sub_id: String,
        /// The filters to count against.
        filters: Vec<Filter>,
    },
    /// An AUTH message responding to a NIP-42 challenge.
    Auth(Event),
    /// NIP-77 `NEG-OPEN`: reconcile what the client holds for one filter.
    NegOpen {
        /// The reconciliation's id, in its own namespace (not REQ's).
        sub_id: String,
        /// The one question whose answer is reconciled.
        filter: Filter,
        /// Whether it is a list read (`"fields": "newest"`, SPEC §6.13): its
        /// set is the list's first records and their fields' current changes.
        list: bool,
        /// The client's initial Negentropy message, hex-decoded.
        message: Vec<u8>,
    },
    /// NIP-77 `NEG-MSG`: the client's next round of a reconciliation.
    NegMsg {
        /// The reconciliation's id.
        sub_id: String,
        /// The client's Negentropy message, hex-decoded.
        message: Vec<u8>,
    },
    /// NIP-77 `NEG-CLOSE`: the client is done with a reconciliation.
    NegClose(String),
    /// A NIP-77 frame whose reconciliation id is readable but whose body is
    /// refused: answered with `NEG-ERR` on that id, never a NOTICE.
    NegInvalid {
        /// The reconciliation's id.
        sub_id: String,
        /// The `NEG-ERR` reason.
        reason: String,
    },
}

/// The filter keys a `NEG-OPEN` takes: those whose answer is a whole set, and
/// `fields`, which makes it a list read's (checked in [`parse_neg_open`]).
/// `limit`, `search`, `text` and every other extension key are refused, not
/// ignored, so a reconciliation never reports what is merely outside a window
/// as gone. Checked on the raw JSON: `Filter`'s deserializer drops unknown keys.
fn neg_filter_key_allowed(key: &str) -> bool {
    matches!(
        key,
        "ids" | "authors" | "kinds" | "since" | "until" | "fields"
    ) || (key.len() == 2 && key.starts_with('#') && key.as_bytes()[1].is_ascii_alphabetic())
}

/// A NIP-77 message: non-empty hex.
fn neg_message(value: &Value) -> std::result::Result<Vec<u8>, String> {
    value
        .as_str()
        .filter(|s| !s.is_empty())
        .and_then(|s| hex::decode(s).ok())
        .ok_or_else(|| "invalid: the message must be non-empty hex".to_string())
}

/// Parses a `NEG-*` frame. Without a usable reconciliation id the frame is a
/// connection-level error; with one, every other fault is a `NegInvalid` so it
/// is answered on that id.
fn parse_neg(msg_type: &str, arr: &[Value]) -> Result<ClientMessage> {
    let sub_id = arr
        .get(1)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && s.len() <= MAX_SUB_ID_LENGTH)
        .ok_or_else(|| {
            RelayError::InvalidMessage(format!(
                "{msg_type} requires a non-empty id of at most {MAX_SUB_ID_LENGTH} bytes"
            ))
        })?
        .to_string();
    let parsed = match msg_type {
        "NEG-OPEN" => parse_neg_open(sub_id.clone(), arr),
        "NEG-MSG" => match arr {
            [_, _, message] => neg_message(message).map(|message| ClientMessage::NegMsg {
                sub_id: sub_id.clone(),
                message,
            }),
            _ => Err("invalid: NEG-MSG takes an id and a message".to_string()),
        },
        _ => Ok(ClientMessage::NegClose(sub_id.clone())),
    };
    Ok(parsed.unwrap_or_else(|reason| ClientMessage::NegInvalid { sub_id, reason }))
}

/// A `NEG-OPEN`'s filter and initial message.
fn parse_neg_open(sub_id: String, arr: &[Value]) -> std::result::Result<ClientMessage, String> {
    let [_, _, filter, message] = arr else {
        return Err("invalid: NEG-OPEN takes an id, one filter and a message".to_string());
    };
    let keys = filter
        .as_object()
        .ok_or_else(|| "invalid: NEG-OPEN's filter must be an object".to_string())?;
    if let Some(key) = keys.keys().find(|key| !neg_filter_key_allowed(key)) {
        return Err(format!(
            "invalid: a reconciliation does not take the filter key {key:?}"
        ));
    }
    let list = keys.contains_key("fields");
    if list {
        if let Some(reason) = crate::api::bridge::fields::catch_up_refusal(filter) {
            return Err(format!("invalid: {reason}"));
        }
    }
    let filter: Filter =
        serde_json::from_value(filter.clone()).map_err(|e| format!("invalid: bad filter: {e}"))?;
    Ok(ClientMessage::NegOpen {
        sub_id,
        filter,
        list,
        message: neg_message(message)?,
    })
}

/// Artifact views other than `current` (a sync on `REQ`) are HTTP-only;
/// reject rather than silently drop their predicates on the generic path.
fn reject_artifact_query_filters(filters: &[serde_json::Value]) -> Result<()> {
    use buzz_core::artifact::{route_filter, FilterRoute};
    for filter in filters {
        match route_filter(filter) {
            FilterRoute::Generic => {}
            FilterRoute::Artifact => {
                return Err(RelayError::InvalidMessage(
                    "only artifact \"current\" has a REQ form; other views require HTTP /query or /count".into(),
                ))
            }
            FilterRoute::Rejected(reason) => return Err(RelayError::InvalidMessage(reason.into())),
        }
    }
    Ok(())
}

impl ClientMessage {
    /// Parse a raw JSON WebSocket frame into a [`ClientMessage`].
    pub fn parse(raw: &str) -> Result<Self> {
        let value: Value = serde_json::from_str(raw)
            .map_err(|e| RelayError::InvalidMessage(format!("JSON parse error: {e}")))?;

        let arr = value
            .as_array()
            .ok_or_else(|| RelayError::InvalidMessage("expected JSON array".to_string()))?;

        if arr.is_empty() {
            return Err(RelayError::InvalidMessage("empty array".to_string()));
        }

        let msg_type = arr[0].as_str().ok_or_else(|| {
            RelayError::InvalidMessage("first element must be a string".to_string())
        })?;

        match msg_type {
            "EVENT" => {
                if arr.len() < 2 {
                    return Err(RelayError::InvalidMessage(
                        "EVENT requires event object".to_string(),
                    ));
                }
                let event: Event = serde_json::from_value(arr[1].clone())
                    .map_err(|e| RelayError::InvalidMessage(format!("invalid event: {e}")))?;
                Ok(ClientMessage::Event(event))
            }
            "REQ" => {
                if arr.len() < 2 {
                    return Err(RelayError::InvalidMessage(
                        "REQ requires sub_id".to_string(),
                    ));
                }
                let sub_id = arr[1]
                    .as_str()
                    .ok_or_else(|| {
                        RelayError::InvalidMessage("REQ sub_id must be a string".to_string())
                    })?
                    .to_string();
                if sub_id.is_empty() {
                    return Err(RelayError::InvalidMessage(
                        "REQ sub_id must not be empty".to_string(),
                    ));
                }
                // Enforce NIP-11 advertised max_subid_length: 256
                if sub_id.len() > MAX_SUB_ID_LENGTH {
                    return Err(RelayError::InvalidMessage(format!(
                        "REQ sub_id exceeds maximum length of {MAX_SUB_ID_LENGTH} bytes"
                    )));
                }
                let filter_values = &arr[2..];
                if filter_values
                    .iter()
                    .any(buzz_core::artifact_sync::is_sync_filter)
                {
                    let filter = match filter_values {
                        [filter] => buzz_core::artifact_sync::parse_sync(filter),
                        _ => Err("sync requires exactly one filter"),
                    };
                    return Ok(ClientMessage::ArtifactSync { sub_id, filter });
                }
                reject_artifact_query_filters(filter_values)?;

                // Enforce NIP-11 advertised max_filters: 10
                if filter_values.len() > MAX_FILTERS_PER_REQ {
                    return Err(RelayError::InvalidMessage(format!(
                        "REQ contains {} filters, maximum is {MAX_FILTERS_PER_REQ}",
                        filter_values.len()
                    )));
                }
                let filters: Vec<Filter> = filter_values
                    .iter()
                    .map(|v| {
                        serde_json::from_value(v.clone())
                            .map_err(|e| RelayError::InvalidMessage(format!("invalid filter: {e}")))
                    })
                    .collect::<Result<Vec<_>>>()?;
                let before_ids = filter_values
                    .iter()
                    .map(|value| {
                        let Some(raw) = value.get("before_id") else {
                            return Ok(None);
                        };
                        if value.get("until").is_none() {
                            return Err(RelayError::InvalidMessage(
                                "before_id requires until to be set".to_string(),
                            ));
                        }
                        let Some(hex) = raw.as_str() else {
                            return Err(RelayError::InvalidMessage(
                                "before_id must be a 64-char hex event id".to_string(),
                            ));
                        };
                        let bytes = hex::decode(hex).map_err(|_| {
                            RelayError::InvalidMessage(
                                "before_id must be a 64-char hex event id".to_string(),
                            )
                        })?;
                        if bytes.len() != 32 {
                            return Err(RelayError::InvalidMessage(
                                "before_id must be a 64-char hex event id".to_string(),
                            ));
                        }
                        Ok(Some(bytes))
                    })
                    .collect::<Result<Vec<_>>>()?;
                Ok(ClientMessage::Req {
                    sub_id,
                    filters,
                    before_ids,
                })
            }
            "COUNT" => {
                if arr.len() < 2 {
                    return Err(RelayError::InvalidMessage(
                        "COUNT requires sub_id".to_string(),
                    ));
                }
                let sub_id = arr[1]
                    .as_str()
                    .ok_or_else(|| {
                        RelayError::InvalidMessage("COUNT sub_id must be a string".to_string())
                    })?
                    .to_string();
                if sub_id.is_empty() {
                    return Err(RelayError::InvalidMessage(
                        "COUNT sub_id must not be empty".to_string(),
                    ));
                }
                if sub_id.len() > MAX_SUB_ID_LENGTH {
                    return Err(RelayError::InvalidMessage(format!(
                        "COUNT sub_id exceeds maximum length of {MAX_SUB_ID_LENGTH} bytes"
                    )));
                }
                let filter_values = &arr[2..];
                reject_artifact_query_filters(filter_values)?;

                if filter_values.len() > MAX_FILTERS_PER_REQ {
                    return Err(RelayError::InvalidMessage(format!(
                        "COUNT contains {} filters, maximum is {MAX_FILTERS_PER_REQ}",
                        filter_values.len()
                    )));
                }
                let filters: Vec<Filter> = filter_values
                    .iter()
                    .map(|v| {
                        serde_json::from_value(v.clone())
                            .map_err(|e| RelayError::InvalidMessage(format!("invalid filter: {e}")))
                    })
                    .collect::<Result<Vec<_>>>()?;
                Ok(ClientMessage::Count { sub_id, filters })
            }
            "CLOSE" => {
                if arr.len() < 2 {
                    return Err(RelayError::InvalidMessage(
                        "CLOSE requires sub_id".to_string(),
                    ));
                }
                let sub_id = arr[1]
                    .as_str()
                    .ok_or_else(|| {
                        RelayError::InvalidMessage("CLOSE sub_id must be a string".to_string())
                    })?
                    .to_string();
                Ok(ClientMessage::Close(sub_id))
            }
            "AUTH" => {
                if arr.len() < 2 {
                    return Err(RelayError::InvalidMessage(
                        "AUTH requires event object".to_string(),
                    ));
                }
                let event: Event = serde_json::from_value(arr[1].clone())
                    .map_err(|e| RelayError::InvalidMessage(format!("invalid auth event: {e}")))?;
                Ok(ClientMessage::Auth(event))
            }
            "NEG-OPEN" | "NEG-MSG" | "NEG-CLOSE" => parse_neg(msg_type, arr),
            other => Err(RelayError::InvalidMessage(format!(
                "unknown message type: {other}"
            ))),
        }
    }
}

/// Helpers for formatting NIP-01 relay-to-client messages as JSON strings.
pub struct RelayMessage;

impl RelayMessage {
    /// Format an AUTH challenge message.
    pub fn auth_challenge(challenge: &str) -> String {
        serde_json::json!(["AUTH", challenge]).to_string()
    }

    /// Format an EVENT message delivering an event to a subscriber.
    pub fn event(sub_id: &str, event: &Event) -> String {
        let event_json = serde_json::to_value(event)
            .expect("SAFETY: nostr::Event serialization is infallible for well-formed events");
        serde_json::json!(["EVENT", sub_id, event_json]).to_string()
    }

    /// Format a NOTICE message with a human-readable string.
    pub fn notice(message: &str) -> String {
        serde_json::json!(["NOTICE", message]).to_string()
    }

    /// Format an EOSE (End of Stored Events) message for a subscription.
    pub fn eose(sub_id: &str) -> String {
        serde_json::json!(["EOSE", sub_id]).to_string()
    }

    /// Format an OK message acknowledging an EVENT submission.
    pub fn ok(event_id: &str, accepted: bool, message: &str) -> String {
        serde_json::json!(["OK", event_id, accepted, message]).to_string()
    }

    /// Format a CLOSED message indicating a subscription was terminated by the relay.
    pub fn closed(sub_id: &str, message: &str) -> String {
        serde_json::json!(["CLOSED", sub_id, message]).to_string()
    }

    /// Format a COUNT response (NIP-45).
    pub fn count(sub_id: &str, count: u64) -> String {
        serde_json::json!(["COUNT", sub_id, {"count": count}]).to_string()
    }

    /// Format a NIP-77 `NEG-MSG`: the relay's round of a reconciliation.
    pub fn neg_msg(sub_id: &str, message: &[u8]) -> String {
        serde_json::json!(["NEG-MSG", sub_id, hex::encode(message)]).to_string()
    }

    /// Format a NIP-77 `NEG-ERR`; the reconciliation is closed by it.
    pub fn neg_err(sub_id: &str, reason: &str) -> String {
        serde_json::json!(["NEG-ERR", sub_id, reason]).to_string()
    }

    /// Format a NIP-77 `blocked:` `NEG-ERR` carrying the most records the relay
    /// reconciles, as NIP-77's fourth element.
    pub fn neg_err_too_big(sub_id: &str, max: usize) -> String {
        serde_json::json!([
            "NEG-ERR",
            sub_id,
            format!("blocked: this question matches more than {max} events; split it with since and until"),
            max
        ])
        .to_string()
    }
}

#[cfg(test)]
mod tests {
    /// NIP-77 frames: a whole-set filter parses; a refused key, a bad message
    /// or a missing part is answered on the reconciliation's id; only a frame
    /// with no usable id is a connection-level error. Mutation: deserialize
    /// the filter without the raw key check → RED (`limit` parses).
    #[test]
    fn nip77_frames_parse_or_are_refused_on_their_id() {
        use super::ClientMessage;
        let parsed = ClientMessage::parse(
            r##"["NEG-OPEN","n",{"kinds":[9],"#h":["t"],"authors":[],"since":1,"until":2},"6100"]"##,
        );
        assert!(
            matches!(&parsed, Ok(ClientMessage::NegOpen { sub_id, message, list: false, .. }) if sub_id == "n" && message == &[0x61, 0]),
            "{parsed:?}"
        );
        let list = ClientMessage::parse(
            r##"["NEG-OPEN","n",{"kinds":[30851],"#h":["t"],"fields":"newest"},"61"]"##,
        );
        assert!(
            matches!(&list, Ok(ClientMessage::NegOpen { list: true, .. })),
            "{list:?}"
        );
        for (frame, starts) in [
            (
                r#"["NEG-OPEN","n",{"kinds":[9],"limit":5},"61"]"#,
                "invalid: a reconciliation does not take the filter key \"limit\"",
            ),
            (
                r#"["NEG-OPEN","n",{"kinds":[9],"search":"x"},"61"]"#,
                "invalid: a reconciliation does not take",
            ),
            // A list read is taken only as `/query` would take it (THE-9).
            (
                r#"["NEG-OPEN","n",{"kinds":[9],"fields":"newest"},"61"]"#,
                "invalid: fields: kinds must be file kinds",
            ),
            (
                r#"["NEG-OPEN","n",{"kinds":[30851],"fields":"times"},"61"]"#,
                "invalid: fields: a catch-up takes only \"newest\"",
            ),
            (
                r#"["NEG-OPEN","n",{"kinds":[30851],"fields":true},"61"]"#,
                "invalid: fields: a catch-up takes only \"newest\"",
            ),
            (
                r##"["NEG-OPEN","n",{"kinds":[30851],"#d":["x"],"fields":"newest","text":false},"61"]"##,
                "invalid: a reconciliation does not take the filter key \"text\"",
            ),
            (
                r##"["NEG-OPEN","n",{"kinds":[30851],"fields":"newest","#buzz-channel":["x"]},"61"]"##,
                "invalid: a reconciliation does not take",
            ),
            (
                r#"["NEG-OPEN","n",{"kinds":[9],"before_id":"00"},"61"]"#,
                "invalid: a reconciliation does not take",
            ),
            (
                r##"["NEG-OPEN","n",{"#hh":["x"]},"61"]"##,
                "invalid: a reconciliation does not take",
            ),
            (
                r#"["NEG-OPEN","n",{"kinds":[9]},"zz"]"#,
                "invalid: the message must be non-empty hex",
            ),
            (
                r#"["NEG-OPEN","n",{"kinds":[9]},""]"#,
                "invalid: the message must be non-empty hex",
            ),
            (
                r#"["NEG-OPEN","n",{"kinds":[9]}]"#,
                "invalid: NEG-OPEN takes",
            ),
            (
                r#"["NEG-OPEN","n",[],"61"]"#,
                "invalid: NEG-OPEN's filter must be an object",
            ),
            (r#"["NEG-MSG","n"]"#, "invalid: NEG-MSG takes"),
        ] {
            match ClientMessage::parse(frame) {
                Ok(ClientMessage::NegInvalid { sub_id, reason }) => {
                    assert_eq!(sub_id, "n", "{frame}");
                    assert!(reason.starts_with(starts), "{frame}: {reason}");
                }
                other => panic!("{frame}: {other:?}"),
            }
        }
        assert!(
            matches!(ClientMessage::parse(r#"["NEG-CLOSE","n"]"#), Ok(ClientMessage::NegClose(id)) if id == "n")
        );
        for frame in [r#"["NEG-OPEN"]"#, r#"["NEG-MSG",""]"#, r#"["NEG-CLOSE",5]"#] {
            assert!(ClientMessage::parse(frame).is_err(), "{frame}");
        }
    }

    #[test]
    fn non_artifact_extensions_keep_existing_ws_behavior() {
        for command in ["REQ", "COUNT"] {
            let request = serde_json::json!([command, "projects", {"kinds":[30621],"#buzz-channel":["channel"]}]);
            assert!(super::ClientMessage::parse(&request.to_string()).is_ok());
        }
    }

    #[test]
    fn artifact_live_filters_preserved_extensions_rejected() {
        let id = "f".repeat(64);
        for request in [
            r##"["REQ","ar",{"kinds":[45010,45011],"#h":["channel"]}]"##.to_owned(),
            format!(r##"["REQ","ar",{{"ids":["{id}"],"#h":["channel"]}}]"##),
        ] {
            assert!(super::ClientMessage::parse(&request).is_ok(), "{request}");
        }
        for request in [
            r##"["REQ","ar",{"artifact":"history","#d":["artifact"]}]"##.to_owned(),
            r##"["REQ","ar",{"kinds":[45010],"#project":["project"]}]"##.to_owned(),
            r##"["COUNT","ar",{"artifact":"current"}]"##.to_owned(),
            // No `kinds` may match artifacts, so the predicate cannot be dropped.
            format!(r##"["REQ","ar",{{"ids":["{id}"],"#project":["P"]}}]"##),
            format!(r##"["COUNT","ar",{{"ids":["{id}"],"#project":["P"]}}]"##),
        ] {
            assert!(super::ClientMessage::parse(&request).is_err(), "{request}");
        }
    }

    /// A sync filter becomes its own message, even when invalid, so the
    /// handler can answer with `CLOSED`. COUNT has no sync mode.
    #[test]
    fn sync_filters_route_to_artifact_sync() {
        let h = uuid::Uuid::new_v4();
        let sync = format!(r##"{{"artifact":"current","#h":["{h}"]}}"##);
        let parsed = super::ClientMessage::parse(&format!(r#"["REQ","s",{sync}]"#)).unwrap();
        assert!(matches!(
            parsed,
            super::ClientMessage::ArtifactSync { ref sub_id, filter: Ok(ref f) } if sub_id == "s" && f.channels == [h]
        ));
        for request in [
            format!(r#"["REQ","s",{sync},{{"kinds":[1]}}]"#),
            r#"["REQ","s",{"artifact":"current"}]"#.to_owned(),
        ] {
            assert!(
                matches!(
                    super::ClientMessage::parse(&request).unwrap(),
                    super::ClientMessage::ArtifactSync { filter: Err(_), .. }
                ),
                "{request}"
            );
        }
        assert!(super::ClientMessage::parse(&format!(r#"["COUNT","c",{sync}]"#)).is_err());
    }

    use super::*;
    use buzz_core::test_helpers::make_event;
    use nostr::{EventBuilder, Keys, Kind};

    fn make_auth_event(keys: &Keys, challenge: &str, relay: &str) -> Event {
        let url: nostr::RelayUrl = relay.parse().expect("url");
        EventBuilder::auth(challenge, url)
            .sign_with_keys(keys)
            .expect("sign")
    }

    // Type alias to avoid clippy::type_complexity warning on the test case table.
    // The tuple holds: raw JSON string + a boxed checker closure.
    type ParseCase<'a> = (&'a str, Box<dyn Fn(ClientMessage)>);

    #[test]
    fn parse_valid_messages() {
        let keys = Keys::generate();
        let event = make_event(Kind::TextNote);
        let auth_event = make_auth_event(&keys, "challenge", "wss://relay.example.com");
        let filter = Filter::new().kind(Kind::TextNote);

        let cases: &[ParseCase<'_>] = &[
            (
                &serde_json::json!(["EVENT", serde_json::to_value(&event).unwrap()]).to_string(),
                Box::new(move |m| match m {
                    ClientMessage::Event(e) => assert_eq!(e.id, event.id),
                    _ => panic!("expected Event"),
                }),
            ),
            (
                &serde_json::json!(["REQ", "sub1", serde_json::to_value(&filter).unwrap()])
                    .to_string(),
                Box::new(|m| match m {
                    ClientMessage::Req {
                        sub_id, filters, ..
                    } => {
                        assert_eq!(sub_id, "sub1");
                        assert_eq!(filters.len(), 1);
                    }
                    _ => panic!("expected Req"),
                }),
            ),
            (
                r#"["CLOSE", "sub1"]"#,
                Box::new(|m| match m {
                    ClientMessage::Close(id) => assert_eq!(id, "sub1"),
                    _ => panic!("expected Close"),
                }),
            ),
            (
                &serde_json::json!(["AUTH", serde_json::to_value(&auth_event).unwrap()])
                    .to_string(),
                Box::new(move |m| match m {
                    ClientMessage::Auth(e) => assert_eq!(e.id, auth_event.id),
                    _ => panic!("expected Auth"),
                }),
            ),
        ];

        for (raw, check) in cases {
            let msg = ClientMessage::parse(raw).expect("parse");
            check(msg);
        }
    }

    #[test]
    fn parse_req_multiple_filters() {
        let f1 = Filter::new().kind(Kind::TextNote);
        let f2 = Filter::new().kind(Kind::Metadata);
        let raw = serde_json::json!([
            "REQ",
            "sub2",
            serde_json::to_value(&f1).unwrap(),
            serde_json::to_value(&f2).unwrap()
        ])
        .to_string();
        match ClientMessage::parse(&raw).unwrap() {
            ClientMessage::Req {
                sub_id, filters, ..
            } => {
                assert_eq!(sub_id, "sub2");
                assert_eq!(filters.len(), 2);
            }
            _ => panic!("expected Req"),
        }
    }

    #[test]
    fn parse_req_composite_cursor_preserves_filter_alignment() {
        let raw = serde_json::json!([
            "REQ",
            "sub-cursor",
            { "kinds": [9] },
            {
                "kinds": [48100],
                "until": 1_000,
                "before_id": "ab".repeat(32),
            }
        ])
        .to_string();

        match ClientMessage::parse(&raw).unwrap() {
            ClientMessage::Req {
                filters,
                before_ids,
                ..
            } => {
                assert_eq!(filters.len(), 2);
                assert_eq!(before_ids, vec![None, Some(vec![0xab; 32])]);
            }
            _ => panic!("expected Req"),
        }
    }

    #[test]
    fn parse_req_composite_cursor_rejects_invalid_pairs() {
        for raw in [
            serde_json::json!(["REQ", "sub", { "before_id": "ab".repeat(32) }]),
            serde_json::json!(["REQ", "sub", {
                "until": 1_000,
                "before_id": "short",
            }]),
        ] {
            assert!(matches!(
                ClientMessage::parse(&raw.to_string()),
                Err(RelayError::InvalidMessage(_))
            ));
        }
    }

    #[test]
    fn parse_invalid_messages() {
        let cases = [
            ("not json", "JSON"),
            ("[]", "empty"),
            (r#"["UNKNOWN", "data"]"#, "unknown"),
            (r#"["EVENT"]"#, "EVENT requires"),
            (r#"["REQ"]"#, "REQ requires"),
            (r#"["REQ", ""]"#, "must not be empty"),
        ];

        for (raw, hint) in cases {
            let err = ClientMessage::parse(raw).unwrap_err();
            assert!(
                matches!(err, RelayError::InvalidMessage(_)),
                "expected InvalidMessage for {raw:?}, got {err:?}"
            );
            let _ = hint; // used for readability only
        }
    }

    #[test]
    fn parse_req_sub_id_too_long_is_rejected() {
        let long_id = "x".repeat(MAX_SUB_ID_LENGTH + 1);
        let raw = serde_json::json!(["REQ", long_id]).to_string();
        let err = ClientMessage::parse(&raw).unwrap_err();
        assert!(
            matches!(err, RelayError::InvalidMessage(_)),
            "expected InvalidMessage for oversized sub_id, got {err:?}"
        );
    }

    #[test]
    fn parse_req_too_many_filters_is_rejected() {
        let filter = Filter::new().kind(Kind::TextNote);
        let filter_val = serde_json::to_value(&filter).unwrap();
        let mut arr: Vec<serde_json::Value> = vec![
            serde_json::Value::String("REQ".to_string()),
            serde_json::Value::String("sub3".to_string()),
        ];
        for _ in 0..=MAX_FILTERS_PER_REQ {
            arr.push(filter_val.clone());
        }
        let raw = serde_json::Value::Array(arr).to_string();
        let err = ClientMessage::parse(&raw).unwrap_err();
        assert!(
            matches!(err, RelayError::InvalidMessage(_)),
            "expected InvalidMessage for too many filters, got {err:?}"
        );
    }

    #[test]
    fn parse_req_exactly_max_filters_is_accepted() {
        let filter = Filter::new().kind(Kind::TextNote);
        let filter_val = serde_json::to_value(&filter).unwrap();
        let mut arr: Vec<serde_json::Value> = vec![
            serde_json::Value::String("REQ".to_string()),
            serde_json::Value::String("sub4".to_string()),
        ];
        for _ in 0..MAX_FILTERS_PER_REQ {
            arr.push(filter_val.clone());
        }
        let raw = serde_json::Value::Array(arr).to_string();
        assert!(
            ClientMessage::parse(&raw).is_ok(),
            "exactly {MAX_FILTERS_PER_REQ} filters should be accepted"
        );
    }

    // Type alias to avoid clippy::type_complexity warning on the format test table.
    type FormatCase<'a> = (&'a str, Box<dyn Fn()>);

    #[test]
    fn format_relay_messages() {
        let event = make_event(Kind::TextNote);

        let cases: &[FormatCase<'_>] = &[
            (
                "auth_challenge",
                Box::new(|| {
                    let msg = RelayMessage::auth_challenge("abc123");
                    let v: Value = serde_json::from_str(&msg).unwrap();
                    assert_eq!(v[0], "AUTH");
                    assert_eq!(v[1], "abc123");
                }),
            ),
            (
                "event",
                Box::new({
                    let event = event.clone();
                    move || {
                        let msg = RelayMessage::event("sub1", &event);
                        let v: Value = serde_json::from_str(&msg).unwrap();
                        assert_eq!(v[0], "EVENT");
                        assert_eq!(v[1], "sub1");
                        assert_eq!(v[2]["id"], event.id.to_hex());
                    }
                }),
            ),
            (
                "notice",
                Box::new(|| {
                    let msg = RelayMessage::notice("hello");
                    let v: Value = serde_json::from_str(&msg).unwrap();
                    assert_eq!(v[0], "NOTICE");
                    assert_eq!(v[1], "hello");
                }),
            ),
            (
                "eose",
                Box::new(|| {
                    let msg = RelayMessage::eose("sub1");
                    let v: Value = serde_json::from_str(&msg).unwrap();
                    assert_eq!(v[0], "EOSE");
                    assert_eq!(v[1], "sub1");
                }),
            ),
            (
                "ok_accepted",
                Box::new(|| {
                    let msg = RelayMessage::ok("eid", true, "");
                    let v: Value = serde_json::from_str(&msg).unwrap();
                    assert_eq!(v[0], "OK");
                    assert_eq!(v[2], true);
                    assert_eq!(v[3], "");
                }),
            ),
            (
                "ok_rejected",
                Box::new(|| {
                    let msg = RelayMessage::ok("eid", false, "auth-required");
                    let v: Value = serde_json::from_str(&msg).unwrap();
                    assert_eq!(v[2], false);
                    assert_eq!(v[3], "auth-required");
                }),
            ),
            (
                "closed",
                Box::new(|| {
                    let msg = RelayMessage::closed("sub1", "auth-required: not authenticated");
                    let v: Value = serde_json::from_str(&msg).unwrap();
                    assert_eq!(v[0], "CLOSED");
                    assert_eq!(v[1], "sub1");
                    assert_eq!(v[2], "auth-required: not authenticated");
                }),
            ),
        ];

        for (name, check) in cases {
            let _ = name;
            check();
        }
    }
}
