use std::collections::HashMap;

use nostr::EventId;

use crate::client::{normalize_write_response, BuzzClient};
use crate::error::CliError;
use crate::validate::validate_hex64;

pub async fn cmd_add_reaction(
    client: &BuzzClient,
    event_id: &str,
    emoji: &str,
    emoji_url: Option<&str>,
) -> Result<(), CliError> {
    validate_hex64(event_id)?;
    let target_eid =
        EventId::parse(event_id).map_err(|e| CliError::Usage(format!("invalid event ID: {e}")))?;
    let target_author = fetch_target_author(client, target_eid).await?;

    let builder = if let Some(url) = emoji_url {
        buzz_sdk::build_custom_emoji_reaction(target_eid, &target_author, emoji, url)
            .map_err(|e| CliError::Other(format!("build_custom_emoji_reaction failed: {e}")))?
    } else {
        buzz_sdk::build_reaction(target_eid, &target_author, emoji)
            .map_err(|e| CliError::Other(format!("build_reaction failed: {e}")))?
    };

    let event = client.sign_event(builder).await?;

    let resp = client.submit_event(event).await?;
    println!("{}", normalize_write_response(&resp));
    Ok(())
}

/// Who wrote the message a reaction targets, so the reaction can name them
/// (its `p`). Fetches the target by id and checks it is the event asked for;
/// a message the relay signed on someone's behalf is attributed through the
/// relay's NIP-11 `self` key, fetched only when the target carries an
/// attribution tag at all.
/// Why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-reaction-names-whose-message-it-reacts-to.md
async fn fetch_target_author(
    client: &BuzzClient,
    target_eid: EventId,
) -> Result<nostr::PublicKey, CliError> {
    let raw = crate::commands::messages::fetch_event(client, &target_eid.to_hex()).await?;
    let target: nostr::Event = serde_json::from_value(raw)
        .map_err(|e| CliError::Other(format!("malformed target event: {e}")))?;
    if target.id != target_eid || target.verify().is_err() {
        return Err(CliError::Other(format!(
            "relay returned an event that is not {target_eid}"
        )));
    }
    // An unreadable NIP-11 document must not stop the reaction: without the
    // relay key the message's signer is named, as for an unknown relay.
    let relay_pubkey = if buzz_sdk::relay_attributed_author(&target).is_some() {
        fetch_relay_pubkey(client).await.unwrap_or_else(|e| {
            eprintln!("warning: relay self lookup failed, naming the signer: {e}");
            None
        })
    } else {
        None
    };
    Ok(buzz_sdk::effective_message_author(
        &target,
        relay_pubkey.as_ref(),
    ))
}

/// The relay's signing key from its NIP-11 `self` field; `None` when the
/// relay does not publish one (it then signs no attributed messages).
async fn fetch_relay_pubkey(client: &BuzzClient) -> Result<Option<nostr::PublicKey>, CliError> {
    let raw = client.get_public("/").await?;
    let info: serde_json::Value = serde_json::from_str(&raw)
        .map_err(|e| CliError::Other(format!("relay info document is not valid JSON: {e}")))?;
    info.get("self")
        .and_then(|v| v.as_str())
        .map(|hex| {
            nostr::PublicKey::from_hex(hex)
                .map_err(|e| CliError::Other(format!("relay 'self' is not a valid pubkey: {e}")))
        })
        .transpose()
}

pub async fn cmd_remove_reaction(
    client: &BuzzClient,
    event_id: &str,
    emoji: &str,
) -> Result<(), CliError> {
    validate_hex64(event_id)?;
    // Find our reaction event by querying kind:7 reactions on this event from us
    let my_pk = client.public_key().to_hex();
    let filter = serde_json::json!({
        "kinds": [7],
        "#e": [event_id],
        "authors": [my_pk]
    });
    let raw = client.query(&filter).await?;
    let events: serde_json::Value = serde_json::from_str(&raw)
        .map_err(|e| CliError::Other(format!("failed to parse reactions query: {e}")))?;
    let arr = events
        .as_array()
        .ok_or_else(|| CliError::Other("reactions query response is not an array".into()))?;

    // Find the reaction event matching the emoji
    let reaction_event_id = arr
        .iter()
        .find(|ev| ev.get("content").and_then(|c| c.as_str()) == Some(emoji))
        .and_then(|ev| ev.get("id").and_then(|id| id.as_str()))
        .ok_or_else(|| {
            CliError::Other(format!(
                "no reaction with emoji '{emoji}' found for your pubkey on event {event_id}"
            ))
        })?;

    let reaction_eid = EventId::parse(reaction_event_id)
        .map_err(|e| CliError::Other(format!("invalid reaction event ID: {e}")))?;

    let builder = buzz_sdk::build_remove_reaction(reaction_eid)
        .map_err(|e| CliError::Other(format!("build_remove_reaction failed: {e}")))?;

    let event = client.sign_event(builder).await?;

    let resp = client.submit_event(event).await?;
    println!("{}", normalize_write_response(&resp));
    Ok(())
}

pub async fn cmd_get_reactions(client: &BuzzClient, event_id: &str) -> Result<(), CliError> {
    validate_hex64(event_id)?;
    let filter = serde_json::json!({
        "kinds": [7],
        "#e": [event_id]
    });
    let resp = client.query(&filter).await?;
    let events: Vec<serde_json::Value> = serde_json::from_str(&resp).unwrap_or_default();

    let mut groups: HashMap<String, Vec<String>> = HashMap::new();
    for e in &events {
        let emoji = e
            .get("content")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("+")
            .to_string();
        let pubkey = e
            .get("pubkey")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        groups.entry(emoji).or_default().push(pubkey);
    }

    let mut reactions: Vec<serde_json::Value> = groups
        .into_iter()
        .map(|(emoji, pubkeys)| {
            serde_json::json!({
                "emoji": emoji,
                "count": pubkeys.len(),
                "pubkeys": pubkeys,
            })
        })
        .collect();
    reactions.sort_by(|a, b| {
        a.get("emoji")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .cmp(b.get("emoji").and_then(|v| v.as_str()).unwrap_or(""))
    });

    let output = serde_json::json!({ "reactions": reactions });
    println!("{}", serde_json::to_string(&output).unwrap_or_default());
    Ok(())
}

pub async fn dispatch(cmd: crate::ReactionsCmd, client: &BuzzClient) -> Result<(), CliError> {
    use crate::ReactionsCmd;
    match cmd {
        ReactionsCmd::Add {
            event,
            emoji,
            emoji_url,
        } => cmd_add_reaction(client, &event, &emoji, emoji_url.as_deref()).await,
        ReactionsCmd::Remove { event, emoji } => cmd_remove_reaction(client, &event, &emoji).await,
        ReactionsCmd::Get { event } => cmd_get_reactions(client, &event).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{routing::get, routing::post, Router};
    use nostr::{EventBuilder, JsonUtil, Keys, Kind, Tag};
    use tokio::net::TcpListener;

    /// A fake relay: NIP-11 at `/` names `relay_self`, and `/query` returns
    /// `served` whatever the filter.
    async fn fake_relay(relay_self: String, served: nostr::Event) -> BuzzClient {
        let nip11 = serde_json::json!({ "self": relay_self }).to_string();
        let events = format!("[{}]", served.as_json());
        let app = Router::new()
            .route("/", get(move || async move { nip11 }))
            .route("/query", post(move || async move { events }));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        BuzzClient::new(
            format!("http://{addr}"),
            crate::credentials::Credentials::from_keys(Keys::generate()),
        )
        .unwrap()
    }

    fn message(signer: &Keys, tags: &[[&str; 2]]) -> nostr::Event {
        EventBuilder::new(Kind::Custom(9), "hi")
            .tags(tags.iter().map(|t| Tag::parse(*t).unwrap()))
            .sign_with_keys(signer)
            .unwrap()
    }

    /// The reaction's `p` is whoever the relay says wrote the target: the
    /// signer of an ordinary message, the attributed owner of one the relay
    /// signed, and nothing at all when the relay serves a different event.
    #[tokio::test]
    async fn target_author_is_the_messages_effective_author() {
        let relay = Keys::generate();
        let owner = Keys::generate().public_key();
        let person = Keys::generate();

        let own = message(&person, &[["p", &owner.to_hex()]]);
        let client = fake_relay(relay.public_key().to_hex(), own.clone()).await;
        assert_eq!(
            fetch_target_author(&client, own.id).await.unwrap(),
            person.public_key()
        );

        let workflow = message(&relay, &[["p", &owner.to_hex()], ["buzz:workflow", "true"]]);
        let client = fake_relay(relay.public_key().to_hex(), workflow.clone()).await;
        assert_eq!(
            fetch_target_author(&client, workflow.id).await.unwrap(),
            owner
        );

        let other = message(&person, &[]);
        let client = fake_relay(relay.public_key().to_hex(), other).await;
        assert!(fetch_target_author(&client, own.id).await.is_err());
    }
}
