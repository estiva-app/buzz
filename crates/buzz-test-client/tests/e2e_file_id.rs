//! End-to-end: a file's id is a random (version 4) lowercase uuid (Estiva
//! SPEC §6.1, §9.2 R10). Every file kind saved with any other `d`, and a
//! change or a move aimed at a file by such an id, is refused
//! `invalid: bad-file-id: …` over the relay's real ingest path, after
//! membership; the same saves with a random lowercase uuid are accepted.
//!
//! # Running
//!
//! Start the relay, then run:
//!
//! ```text
//! RELAY_URL=ws://localhost:3001 cargo test -p buzz-test-client --test e2e_file_id -- --ignored
//! ```
#![allow(clippy::disallowed_methods, clippy::disallowed_macros)]

use std::time::Duration;

use nostr::{EventBuilder, Keys, Kind, Tag};
use reqwest::Client;
use serde_json::Value;

const FILE_KINDS: [u16; 5] = [30840, 30842, 30850, 30851, 30852];
const ODD: [&str; 6] = [
    "PROJ-1",
    "9F1C4E8A-2B7D-4C31-9E05-6A8F2D3B1C47",
    "6ba7b810-9dad-11d1-80b4-00c04fd430c8",
    "01936b2e-8a3c-7c4d-9e5f-0a1b2c3d4e5f",
    "00000000-0000-0000-0000-000000000000",
    "{9f1c4e8a-2b7d-4c31-9e05-6a8f2d3b1c47}",
];
const CODE: &str = "invalid: bad-file-id: ";

fn relay_http_url() -> String {
    std::env::var("RELAY_URL")
        .unwrap_or_else(|_| "ws://localhost:3001".to_string())
        .replace("wss://", "https://")
        .replace("ws://", "http://")
        .trim_end_matches('/')
        .to_string()
}

fn tag(parts: &[&str]) -> Tag {
    Tag::parse(parts.to_vec()).expect("valid tag")
}

fn sign(keys: &Keys, kind: u16, tags: Vec<Tag>) -> nostr::Event {
    EventBuilder::new(Kind::Custom(kind), "")
        .tags(tags)
        .sign_with_keys(keys)
        .unwrap()
}

/// `(accepted, message)` as the relay answers `POST /events`.
async fn submit(client: &Client, keys: &Keys, event: &nostr::Event) -> (bool, String) {
    let resp = client
        .post(format!("{}/events", relay_http_url()))
        .header("X-Pubkey", keys.public_key().to_hex())
        .json(event)
        .send()
        .await
        .expect("submit event");
    let ok = resp.status().is_success();
    let body: Value = resp.json().await.expect("parse response");
    if ok {
        (
            body["accepted"].as_bool().unwrap_or(false),
            body["message"].as_str().unwrap_or("").to_string(),
        )
    } else {
        (false, body["error"].as_str().unwrap_or("").to_string())
    }
}

/// An open team the owner may write in.
async fn create_team(client: &Client, owner: &Keys) -> String {
    let id = uuid::Uuid::new_v4().to_string();
    let create = sign(
        owner,
        9007,
        vec![
            tag(&["h", &id]),
            tag(&["name", &format!("file-id-{id}")]),
            tag(&["channel_type", "stream"]),
            tag(&["visibility", "open"]),
        ],
    );
    let (ok, msg) = submit(client, owner, &create).await;
    assert!(ok, "team create rejected: {msg}");
    tokio::time::sleep(Duration::from_millis(500)).await;
    id
}

/// A file's first record of `kind` with `d`, in `team`.
fn first_record(keys: &Keys, kind: u16, d: &str, team: &str) -> nostr::Event {
    let mut tags = vec![tag(&["d", d])];
    match kind {
        30850 => tags.push(tag(&["name", "File id e2e"])),
        30852 => tags.push(tag(&["k", "e2e.thing"])),
        _ => tags.push(tag(&["title", "File id e2e"])),
    }
    tags.push(tag(&["h", team]));
    sign(keys, kind, tags)
}

#[tokio::test]
#[ignore]
async fn a_file_id_is_a_random_lowercase_uuid() {
    let client = Client::new();
    let owner = Keys::generate();
    let team = create_team(&client, &owner).await;
    let me = owner.public_key().to_hex();
    let mut wrong = Vec::new();
    let mut expect = |case: String, got: (bool, String), refused: bool| {
        let fine = if refused {
            !got.0 && got.1.starts_with(CODE)
        } else {
            got.0
        };
        if !fine {
            wrong.push(format!("{case}: {got:?}"));
        }
    };

    for kind in FILE_KINDS {
        for d in ODD {
            let save = first_record(&owner, kind, d, &team);
            expect(
                format!("{kind} save {d}"),
                submit(&client, &owner, &save).await,
                true,
            );
            let at = format!("{kind}:{me}:{d}");
            let change = sign(
                &owner,
                1851,
                vec![
                    tag(&["a", &at]),
                    tag(&["O", d]),
                    tag(&["field", "summary"]),
                    tag(&["value", "x"]),
                    tag(&["h", &team]),
                ],
            );
            expect(
                format!("1851 at {at}"),
                submit(&client, &owner, &change).await,
                true,
            );
            let add = sign(
                &owner,
                1852,
                vec![tag(&["h", &team]), tag(&["op", "add"]), tag(&["a", &at])],
            );
            expect(
                format!("1852 add {at}"),
                submit(&client, &owner, &add).await,
                true,
            );
        }
        // Two `d` tags, the second a good one.
        let v4 = uuid::Uuid::new_v4().to_string();
        let mut two = first_record(&owner, kind, &v4, &team).tags.to_vec();
        two.insert(1, tag(&["d", &v4]));
        let two = sign(&owner, kind, two);
        expect(
            format!("{kind} two d"),
            submit(&client, &owner, &two).await,
            true,
        );
        // The control: a random lowercase uuid is accepted, and so is a later
        // save of it where the kind takes one.
        let save = first_record(&owner, kind, &v4, &team);
        expect(
            format!("{kind} control"),
            submit(&client, &owner, &save).await,
            false,
        );
    }

    // Membership comes first: a key not in a private team is told so, not
    // about the id.
    let private = uuid::Uuid::new_v4().to_string();
    let create = sign(
        &owner,
        9007,
        vec![
            tag(&["h", &private]),
            tag(&["name", "file-id-private"]),
            tag(&["channel_type", "stream"]),
            tag(&["visibility", "private"]),
        ],
    );
    assert!(submit(&client, &owner, &create).await.0);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let stranger = Keys::generate();
    let save = first_record(&stranger, 30851, "PROJ-1", &private);
    let (ok, msg) = submit(&client, &stranger, &save).await;
    assert!(!ok && !msg.contains("bad-file-id"), "stranger: {msg}");

    // An app setting keeps its own `d`.
    let settings = sign(&owner, 30078, vec![tag(&["d", "e2e-settings"])]);
    expect(
        "30078 own d".into(),
        submit(&client, &owner, &settings).await,
        false,
    );

    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
