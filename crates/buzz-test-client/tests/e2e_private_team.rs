//! A private team is two rooms (PRI-2, SPEC §3): its inside, which is the
//! team (its id, chat and member list) and only its members read, and its
//! front, an open group the whole company reads. The relay makes the front
//! when a private group becomes a team, shows the team's name, lock and
//! members to everyone, and keeps everything stored inside, its list of files
//! included, from anyone outside.
//!
//! Requires a running relay and its Postgres. Ignored by default:
//!   REPRO_RELAY_HTTP=http://localhost:3999 REPRO_HOST=localhost:3999 \
//!   DATABASE_URL=postgres://buzz:buzz_dev@localhost:5432/buzz \
//!   cargo test -p buzz-test-client --test e2e_private_team -- --ignored --nocapture

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use nostr::{EventBuilder, Keys, Kind, Tag};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

fn http_base() -> String {
    std::env::var("REPRO_RELAY_HTTP").unwrap_or_else(|_| "http://localhost:3999".into())
}
fn host() -> String {
    std::env::var("REPRO_HOST").unwrap_or_else(|_| "localhost:3999".into())
}
fn db_url() -> String {
    std::env::var("DATABASE_URL").expect("DATABASE_URL required")
}

fn nip98(keys: &Keys, url: &str, body: &str) -> String {
    let ev = EventBuilder::new(Kind::Custom(27_235), "")
        .tags(vec![
            Tag::parse(["u", url]).unwrap(),
            Tag::parse(["method", "POST"]).unwrap(),
            Tag::parse(["payload", &hex::encode(Sha256::digest(body.as_bytes()))]).unwrap(),
            Tag::parse(["nonce", &Uuid::new_v4().to_string()]).unwrap(),
        ])
        .sign_with_keys(keys)
        .unwrap();
    format!(
        "Nostr {}",
        BASE64.encode(serde_json::to_string(&ev).unwrap())
    )
}

async fn post(keys: &Keys, path: &str, body: String) -> (u16, String) {
    let signed_url = format!("http://{}{path}", host());
    let r = reqwest::Client::new()
        .post(format!("{}{path}", http_base()))
        .header("Host", host())
        .header("Content-Type", "application/json")
        .header("Authorization", nip98(keys, &signed_url, &body))
        .body(body)
        .send()
        .await
        .expect("POST");
    let status = r.status().as_u16();
    (status, r.text().await.unwrap_or_default())
}

/// `POST /events` as `keys`: the status and the body, whose text carries a
/// refusal's reason.
async fn publish(keys: &Keys, kind: u16, tags: &[&[&str]], content: &str) -> (u16, String) {
    let event = EventBuilder::new(Kind::Custom(kind), content)
        .tags(tags.iter().map(|t| Tag::parse(t.iter().copied()).unwrap()))
        .sign_with_keys(keys)
        .unwrap();
    post(keys, "/events", serde_json::to_string(&event).unwrap()).await
}

async fn accepted(keys: &Keys, kind: u16, tags: &[&[&str]]) {
    let (status, body) = publish(keys, kind, tags, "").await;
    assert_eq!(status, 200, "kind:{kind} should be accepted: {body}");
}

async fn refused_with(keys: &Keys, kind: u16, tags: &[&[&str]], code: &str) {
    let (status, body) = publish(keys, kind, tags, "").await;
    assert_ne!(status, 200, "kind:{kind} should be refused: {body}");
    assert!(
        body.contains(code),
        "kind:{kind} refused without {code}: {body}"
    );
}

/// `POST /query` as `keys`.
async fn query(keys: &Keys, filter: Value) -> Vec<Value> {
    let (status, body) = post(keys, "/query", json!([filter]).to_string()).await;
    assert_eq!(status, 200, "query {filter}: {body}");
    serde_json::from_str(&body).expect("events")
}

fn has_tag(event: &Value, name: &str) -> Option<String> {
    event["tags"].as_array()?.iter().find_map(|t| {
        (t[0] == name).then(|| t.get(1).and_then(Value::as_str).unwrap_or("").to_string())
    })
}

async fn seed_relay_member(p: &sqlx::Pool<sqlx::Postgres>, cid: Uuid, keys: &Keys) {
    sqlx::query("INSERT INTO users (community_id, pubkey) VALUES ($1, $2) ON CONFLICT DO NOTHING")
        .bind(cid)
        .bind(keys.public_key().to_bytes().to_vec())
        .execute(p)
        .await
        .ok();
    sqlx::query(
        "INSERT INTO relay_members (community_id, pubkey, role, added_by) VALUES ($1,$2,'member',NULL) \
         ON CONFLICT (community_id, pubkey) DO NOTHING",
    )
    .bind(cid)
    .bind(keys.public_key().to_hex())
    .execute(p)
    .await
    .unwrap();
}

/// A member and someone outside, both in the company.
async fn two_people() -> (Keys, Keys) {
    let p = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&db_url())
        .await
        .expect("connect Postgres");
    sqlx::query(
        "INSERT INTO communities (id, host) VALUES ($1, $2) ON CONFLICT (lower(host)) DO NOTHING",
    )
    .bind(Uuid::new_v4())
    .bind(host())
    .execute(&p)
    .await
    .unwrap();
    let cid: Uuid = sqlx::query_scalar("SELECT id FROM communities WHERE lower(host) = lower($1)")
        .bind(host())
        .fetch_one(&p)
        .await
        .unwrap();
    let (member, outsider) = (Keys::generate(), Keys::generate());
    seed_relay_member(&p, cid, &member).await;
    seed_relay_member(&p, cid, &outsider).await;
    (member, outsider)
}

/// A team `member` makes, private or open, and starts its list; returns its id.
async fn team(member: &Keys, visibility: &str) -> String {
    let id = Uuid::new_v4().to_string();
    accepted(
        member,
        9007,
        &[
            &["h", &id],
            &["name", &format!("pri2-{}", &id[..8])],
            &["visibility", visibility],
        ],
    )
    .await;
    accepted(member, 1852, &[&["h", &id], &["op", "add"]]).await;
    id
}

async fn one(keys: &Keys, kind: u64, d: &str) -> Option<Value> {
    query(keys, json!({"kinds": [kind], "#d": [d]}))
        .await
        .into_iter()
        .next()
}

#[tokio::test]
#[ignore]
async fn someone_outside_reads_a_private_teams_name_lock_and_members_and_nothing_inside() {
    let (member, outsider) = two_people().await;
    let t = team(&member, "private").await;
    let topic = Uuid::new_v4().to_string();
    let project = Uuid::new_v4().to_string();
    accepted(
        &member,
        30840,
        &[&["d", &topic], &["h", &t], &["title", "Inside topic"]],
    )
    .await;
    accepted(
        &member,
        30850,
        &[&["d", &project], &["name", "Inside project"], &["h", &t]],
    )
    .await;
    let topic_addr = format!("30840:{}:{topic}", member.public_key().to_hex());
    accepted(
        &member,
        1852,
        &[&["h", &t], &["op", "add"], &["a", &topic_addr]],
    )
    .await;

    // The team, as someone outside reads it: its name, its lock, its
    // members, and the front it points at.
    let meta = one(&outsider, 39000, &t)
        .await
        .expect("the outsider reads the team's 39000");
    assert_eq!(
        has_tag(&meta, "name").as_deref(),
        Some(&*format!("pri2-{}", &t[..8]))
    );
    assert!(has_tag(&meta, "private").is_some(), "the lock: {meta}");
    assert!(
        has_tag(&meta, "hidden").is_none(),
        "a private team is not hidden: {meta}"
    );
    let front = has_tag(&meta, "front").expect("the team names its front");
    let roster = one(&outsider, 39002, &t)
        .await
        .expect("the outsider reads the members");
    assert!(
        roster.to_string().contains(&member.public_key().to_hex()),
        "{roster}"
    );

    // The front: open, closed to joins, pointing back at its team.
    let front_meta = one(&outsider, 39000, &front)
        .await
        .expect("the front's 39000");
    assert_eq!(
        has_tag(&front_meta, "front-of").as_deref(),
        Some(t.as_str())
    );
    assert!(has_tag(&front_meta, "closed").is_some(), "{front_meta}");
    assert!(
        one(&outsider, 30890, &front).await.is_some(),
        "the front has its own list"
    );

    // Nothing inside: the list, the topic, the project, anything by `h`.
    assert!(
        one(&outsider, 30890, &t).await.is_none(),
        "the inside's list is members-only"
    );
    assert!(one(&outsider, 30840, &topic).await.is_none());
    assert!(one(&outsider, 30850, &project).await.is_none());
    assert!(
        query(&outsider, json!({"kinds": [30840, 30850, 1852], "#h": [t]}))
            .await
            .is_empty()
    );

    // The member reads all of it, the list from inside the team.
    let list = one(&member, 30890, &t)
        .await
        .expect("the member reads the list");
    assert!(list.to_string().contains(&topic_addr), "{list}");
    assert!(one(&member, 30840, &topic).await.is_some());
}

#[tokio::test]
#[ignore]
async fn a_private_teams_rooms_refuse_what_would_show_inside_outside() {
    let (member, outsider) = two_people().await;
    let t = team(&member, "private").await;
    let open = team(&member, "open").await;
    let front = has_tag(&one(&member, 39000, &t).await.expect("team"), "front").expect("front");
    let topic = Uuid::new_v4().to_string();
    accepted(
        &member,
        30840,
        &[&["d", &topic], &["h", &t], &["title", "Inside topic"]],
    )
    .await;
    let inside = format!("30840:{}:{topic}", member.public_key().to_hex());

    // An inside file on the front or on an open team.
    refused_with(
        &member,
        1852,
        &[&["h", &front], &["op", "add"], &["a", &inside]],
        "other-room",
    )
    .await;
    refused_with(
        &member,
        1852,
        &[&["h", &open], &["op", "add"], &["a", &inside]],
        "other-room",
    )
    .await;
    // The same file named by its id rather than its address.
    for room in [&front, &open] {
        refused_with(
            &member,
            1852,
            &[&["h", room], &["op", "add"], &["o", &topic]],
            "other-room",
        )
        .await;
    }
    // A private group with no list yet, and so no front, is not open either.
    let unlisted = Uuid::new_v4().to_string();
    accepted(
        &member,
        9007,
        &[
            &["h", &unlisted],
            &["name", "pri2-unlisted"],
            &["visibility", "private"],
        ],
    )
    .await;
    let q = Uuid::new_v4().to_string();
    refused_with(
        &member,
        30850,
        &[&["d", &q], &["name", "x"], &["buzz-channel", &unlisted]],
        "other-room",
    )
    .await;
    // A project placed by `buzz-channel` on the private team.
    let p = Uuid::new_v4().to_string();
    refused_with(
        &member,
        30850,
        &[&["d", &p], &["name", "x"], &["buzz-channel", &t]],
        "other-room",
    )
    .await;
    // Nobody joins a front or is added to it.
    refused_with(&outsider, 9021, &[&["h", &front]], "front-of-team").await;
    refused_with(
        &member,
        9000,
        &[&["h", &front], &["p", &outsider.public_key().to_hex()]],
        "front-of-team",
    )
    .await;
    for kind in [9001, 9022] {
        refused_with(
            &member,
            kind,
            &[&["h", &front], &["p", &member.public_key().to_hex()]],
            "front-of-team",
        )
        .await;
    }
    // The front follows its team: nobody renames or deletes it on its own.
    refused_with(
        &member,
        9002,
        &[&["h", &front], &["name", "elsewhere"]],
        "front-of-team",
    )
    .await;
    refused_with(&member, 9008, &[&["h", &front]], "front-of-team").await;
    // A project placed by `buzz-channel` on a private team, wherever the tag
    // sits among others (an issue always carries `h`).
    let i = Uuid::new_v4().to_string();
    refused_with(
        &member,
        30850,
        &[
            &["d", &i],
            &["name", "x"],
            &["buzz-channel", &open],
            &["buzz-channel", &t],
        ],
        "other-room",
    )
    .await;
    // Someone outside writes nothing on the front.
    let theirs = Uuid::new_v4().to_string();
    refused_with(
        &outsider,
        30840,
        &[&["d", &theirs], &["h", &front], &["title", "Not theirs"]],
        "not-member",
    )
    .await;
    refused_with(
        &outsider,
        1852,
        &[&["h", &front], &["op", "set"]],
        "not-member",
    )
    .await;
    // The front's owners are the team's members: a member marks a topic on
    // the front, and someone outside may not.
    let shared = Uuid::new_v4().to_string();
    accepted(
        &member,
        30840,
        &[&["d", &shared], &["h", &front], &["title", "Shared topic"]],
    )
    .await;
    let shared = format!("30840:{}:{shared}", member.public_key().to_hex());
    refused_with(
        &outsider,
        1852,
        &[&["h", &front], &["op", "add"], &["a", &shared, "", "space"]],
        "not-member",
    )
    .await;
    accepted(
        &member,
        1852,
        &[&["h", &front], &["op", "add"], &["a", &shared, "", "space"]],
    )
    .await;
    // An open team stays open, a private team private.
    refused_with(
        &member,
        9002,
        &[&["h", &t], &["visibility", "open"]],
        "visibility-kept",
    )
    .await;
    // The edit keeps the last tag, so every one is read.
    refused_with(
        &member,
        9002,
        &[
            &["h", &t],
            &["visibility", "private"],
            &["visibility", "open"],
        ],
        "visibility-kept",
    )
    .await;
    refused_with(
        &member,
        9002,
        &[&["h", &open], &["visibility", "private"]],
        "visibility-kept",
    )
    .await;
    // Control: a rename of the private team is taken, and its front follows.
    accepted(&member, 9002, &[&["h", &t], &["name", "pri2-renamed"]]).await;
    let front_meta = one(&outsider, 39000, &front).await.expect("front");
    assert_eq!(
        has_tag(&front_meta, "name").as_deref(),
        Some("pri2-renamed")
    );
    // And someone outside still cannot join the team itself.
    let (status, body) = publish(&outsider, 9021, &[&["h", &t]], "").await;
    assert_ne!(status, 200, "{body}");
    // Deleting a team that never held a file takes its front, name and
    // members with it.
    let empty = team(&member, "private").await;
    let its_front =
        has_tag(&one(&member, 39000, &empty).await.expect("team"), "front").expect("front");
    accepted(&member, 9008, &[&["h", &empty]]).await;
    assert!(
        one(&outsider, 39000, &its_front).await.is_none(),
        "the front is gone"
    );
    assert!(
        one(&outsider, 39000, &empty).await.is_none(),
        "the team's name is gone"
    );
    assert!(
        one(&outsider, 39002, &empty).await.is_none(),
        "its members are gone"
    );
}
