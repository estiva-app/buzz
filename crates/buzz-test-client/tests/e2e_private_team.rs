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
#![allow(clippy::disallowed_methods, clippy::disallowed_macros)]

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
    assert_eq!(
        status, 200,
        "kind:{kind} {tags:?} should be accepted: {body}"
    );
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
    // Someone outside starts nothing and lists nothing on the front (PRI-3).
    let theirs = Uuid::new_v4().to_string();
    refused_with(
        &outsider,
        30840,
        &[&["d", &theirs], &["h", &front], &["title", "Not theirs"]],
        "members-only",
    )
    .await;
    refused_with(
        &outsider,
        1852,
        &[&["h", &front], &["op", "set"]],
        "members-only",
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
        "members-only",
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

/// `POST /events` as `keys`: whether it was accepted, the body and the id.
async fn send(keys: &Keys, kind: u16, tags: &[&[&str]], content: &str) -> (bool, String, String) {
    let event = EventBuilder::new(Kind::Custom(kind), content)
        .tags(tags.iter().map(|t| Tag::parse(t.iter().copied()).unwrap()))
        .allow_self_tagging()
        .sign_with_keys(keys)
        .unwrap();
    let id = event.id.to_hex();
    let (status, body) = post(keys, "/events", serde_json::to_string(&event).unwrap()).await;
    (status == 200, body, id)
}

/// A change setting `field` on `file` (`kind:pubkey:d`, of type `ty`) in `h`,
/// after `prev`.
fn change(
    h: &str,
    file: &str,
    d: &str,
    ty: &str,
    field: &str,
    value: &str,
    prev: &str,
) -> Vec<Vec<String>> {
    [
        ["a", file],
        ["O", d],
        ["K", ty],
        ["h", h],
        ["field", field],
        ["value", value],
        ["prev", prev],
    ]
    .iter()
    .map(|t| t.iter().map(|s| s.to_string()).collect())
    .collect()
}

/// Owned tags as the helpers take them.
fn slices(tags: &[Vec<String>]) -> Vec<Vec<&str>> {
    tags.iter()
        .map(|t| t.iter().map(String::as_str).collect())
        .collect()
}

async fn accepted_owned(keys: &Keys, kind: u16, tags: &[Vec<String>]) {
    let tags = slices(tags);
    let tags: Vec<&[&str]> = tags.iter().map(Vec::as_slice).collect();
    accepted(keys, kind, &tags).await;
}

async fn refused_owned(keys: &Keys, kind: u16, tags: &[Vec<String>], code: &str) {
    let tags = slices(tags);
    let tags: Vec<&[&str]> = tags.iter().map(Vec::as_slice).collect();
    refused_with(keys, kind, &tags, code).await;
}

/// On a private team's front, somebody outside it adds (a comment, a reaction,
/// a resolve, a suggestion, an issue) and changes only their own words; a
/// member does everything; and nobody chats there (SPEC §3; PRI-3).
#[tokio::test]
#[ignore]
async fn on_a_private_teams_front_someone_outside_adds_and_only_a_member_changes() {
    let (member, outsider) = two_people().await;
    let t = team(&member, "private").await;
    let front = has_tag(&one(&member, 39000, &t).await.expect("team"), "front").expect("front");
    let m = member.public_key().to_hex();
    let o = outsider.public_key().to_hex();
    let [topic, project, page, issue, filed] = std::array::from_fn(|_| Uuid::new_v4().to_string());
    let topic_a = format!("30840:{m}:{topic}");
    let project_a = format!("30850:{m}:{project}");
    let page_a = format!("30842:{m}:{page}");
    let issue_a = format!("30851:{m}:{issue}");
    let filed_a = format!("30851:{o}:{filed}");
    accepted(
        &member,
        30840,
        &[&["d", &topic], &["h", &front], &["title", "Ask"]],
    )
    .await;
    accepted(
        &member,
        30850,
        &[&["d", &project], &["h", &front], &["name", "Public"]],
    )
    .await;
    accepted(
        &member,
        30842,
        &[&["d", &page], &["h", &front], &["title", "Guidelines"]],
    )
    .await;
    accepted(
        &member,
        30851,
        &[
            &["d", &issue],
            &["h", &front],
            &["title", "Theirs"],
            &["a", &project_a],
        ],
    )
    .await;
    let on_topic: [[&str; 2]; 9] = [
        ["h", &front],
        ["A", &topic_a],
        ["a", &topic_a],
        ["K", "30840"],
        ["k", "30840"],
        ["P", &m],
        ["p", &m],
        ["O", &topic],
        ["o", &topic],
    ];
    let on_topic: Vec<&[&str]> = on_topic.iter().map(|t| t.as_slice()).collect();
    let (ok, body, theirs) = send(&member, 1111, &on_topic, "A member's comment").await;
    assert!(ok, "the member's comment: {body}");

    // Adding, as somebody outside.
    let (ok, body, mine) = send(&outsider, 1111, &on_topic, "A question").await;
    assert!(ok, "a comment: {body}");
    let (ok, body, reaction) = send(
        &outsider,
        7,
        &[&["e", &theirs], &["p", &m], &["k", "1111"]],
        "+",
    )
    .await;
    assert!(ok, "a reaction: {body}");
    accepted(
        &outsider,
        9101,
        &[&["h", &front], &["e", &theirs], &["t", "resolution"]],
    )
    .await;
    // A resolve that is also something else is not only a resolve.
    refused_with(
        &outsider,
        9101,
        &[
            &["h", &front],
            &["e", &theirs],
            &["t", "resolution"],
            &["t", "suggestion"],
        ],
        "members-only",
    )
    .await;
    accepted(
        &outsider,
        1853,
        &[
            &["a", &page_a],
            &["O", &page],
            &["K", "osnova.document"],
            &["h", &front],
            &["set", "title", "Better"],
        ],
    )
    .await;
    let (ok, body, filed_root) = send(
        &outsider,
        30851,
        &[
            &["d", &filed],
            &["h", &front],
            &["title", "Mine"],
            &["a", &project_a],
        ],
        "",
    )
    .await;
    assert!(ok, "an issue: {body}");
    // An issue's first record never carries what the members sort.
    let sorted = Uuid::new_v4().to_string();
    refused_with(
        &outsider,
        30851,
        &[
            &["d", &sorted],
            &["h", &front],
            &["title", "x"],
            &["status", "done"],
        ],
        "members-only",
    )
    .await;
    // Their own words: edit and delete.
    accepted(&outsider, 40003, &[&["h", &front], &["e", &mine]]).await;
    accepted(&outsider, 5, &[&["e", &reaction], &["k", "7"]]).await;
    // Deleting a comment of theirs is changing their own words too, with
    // either delete.
    for (delete, tags) in [(5u16, vec!["k", "1111"]), (9005, vec!["h", front.as_str()])] {
        let (ok, body, gone) = send(&outsider, 1111, &on_topic, "Asked by mistake").await;
        assert!(ok, "a comment to delete: {body}");
        accepted(&outsider, delete, &[&["e", &gone], &tags]).await;
    }
    // Their place on a file is theirs.
    let follow = format!("follow:{o}");
    let (ok, body, _) = send(
        &outsider,
        1851,
        &[
            &["a", &topic_a],
            &["O", &topic],
            &["K", "osnova.topic"],
            &["h", &front],
            &["field", &follow],
            &["value", "all"],
            &["p", &o],
        ],
        "",
    )
    .await;
    assert!(ok, "following the topic: {body}");
    // A chat message is nobody's, on a front.
    refused_with(&outsider, 9, &[&["h", &front]], "front-of-team").await;
    refused_with(&member, 9, &[&["h", &front]], "front-of-team").await;
    refused_with(&outsider, 40002, &[&["h", &front]], "front-of-team").await;
    refused_with(&member, 40002, &[&["h", &front]], "front-of-team").await;
    // Their own place only: adding someone else to a member's file, or
    // taking the member off it, is the members' to do.
    let third = Keys::generate().public_key().to_hex();
    for (who, value) in [(&third, "member"), (&m, "")] {
        let field = format!("member:{who}");
        refused_with(
            &outsider,
            1851,
            &[
                &["a", &project_a],
                &["O", &project],
                &["K", "osnova.project"],
                &["h", &front],
                &["field", &field],
                &["value", value],
                &["p", who],
            ],
            "members-only",
        )
        .await;
    }

    // A change sorts after the record it follows: a later second.
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let mut roots = Vec::new();
    for (kind, d) in [
        (30840, &topic),
        (30850, &project),
        (30842, &page),
        (30851, &issue),
    ] {
        let root = one(&member, kind, d).await.expect("root");
        roots.push(root["id"].as_str().expect("id").to_string());
    }
    let [topic_root, project_root, page_root, issue_root] =
        <[String; 4]>::try_from(roots).expect("four");
    // Their own issue: its words yes, its sorting no, and a change setting
    // both is refused whole.
    accepted_owned(
        &outsider,
        1851,
        &change(
            &front,
            &filed_a,
            &filed,
            "osnova.issue",
            "description",
            "Its text",
            &filed_root,
        ),
    )
    .await;
    let status = change(
        &front,
        &filed_a,
        &filed,
        "osnova.issue",
        "status",
        "in_progress",
        &filed_root,
    );
    refused_owned(&outsider, 1851, &status, "members-only").await;
    let both: Vec<Vec<String>> = [
        vec!["a", &filed_a],
        vec!["O", &filed],
        vec!["K", "osnova.issue"],
        vec!["h", &front],
        vec!["set", "title", "Mine, again"],
        vec!["set", "status", "done"],
    ]
    .iter()
    .map(|t| t.iter().map(|s| s.to_string()).collect())
    .collect();
    refused_owned(&outsider, 1851, &both, "members-only").await;
    // A member's page never becomes their issue: a first record with only
    // its id (a new form) is the members' to write.
    refused_with(
        &outsider,
        30851,
        &[&["d", &page], &["h", &front]],
        "members-only",
    )
    .await;
    // A change naming their issue and a member's is not their own.
    refused_with(
        &outsider,
        1851,
        &[
            &["a", &filed_a],
            &["a", &issue_a],
            &["O", &filed],
            &["K", "osnova.issue"],
            &["h", &front],
            &["field", &follow],
            &["value", "all"],
            &["p", &o],
        ],
        "members-only",
    )
    .await;
    // Anything of somebody else's.
    let theirs_changes = [
        change(
            &front,
            &issue_a,
            &issue,
            "osnova.issue",
            "title",
            "Taken",
            &issue_root,
        ),
        change(
            &front,
            &topic_a,
            &topic,
            "osnova.topic",
            "title",
            "Renamed",
            &topic_root,
        ),
        change(
            &front,
            &project_a,
            &project,
            "osnova.project",
            "archived",
            "true",
            &project_root,
        ),
        change(
            &front,
            &page_a,
            &page,
            "osnova.document",
            "description",
            "Rewritten",
            &page_root,
        ),
    ];
    for tags in &theirs_changes {
        refused_owned(&outsider, 1851, tags, "members-only").await;
    }
    // Starting a topic or listing a file is the members'.
    let started = Uuid::new_v4().to_string();
    refused_with(
        &outsider,
        30840,
        &[&["d", &started], &["h", &front], &["title", "x"]],
        "members-only",
    )
    .await;
    refused_with(
        &outsider,
        1852,
        &[&["h", &front], &["op", "add"], &["a", &filed_a]],
        "members-only",
    )
    .await;
    // Somebody else's words stay theirs.
    let (ok, body, _) = send(
        &outsider,
        40003,
        &[&["h", &front], &["e", &theirs]],
        "Edited",
    )
    .await;
    assert!(!ok, "editing the member's comment: {body}");

    // What a person's agent files is that person's, and theirs is the
    // agent's: each changes the other's words.
    let agent = Keys::generate();
    let p = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect(&db_url())
        .await
        .expect("connect Postgres");
    let cid: Uuid = sqlx::query_scalar("SELECT id FROM communities WHERE lower(host) = lower($1)")
        .bind(host())
        .fetch_one(&p)
        .await
        .unwrap();
    seed_relay_member(&p, cid, &agent).await;
    sqlx::query("UPDATE users SET agent_owner_pubkey = $3 WHERE community_id = $1 AND pubkey = $2")
        .bind(cid)
        .bind(agent.public_key().to_bytes().to_vec())
        .bind(outsider.public_key().to_bytes().to_vec())
        .execute(&p)
        .await
        .unwrap();
    let by_agent = Uuid::new_v4().to_string();
    let by_agent_a = format!("30851:{}:{by_agent}", agent.public_key().to_hex());
    let (ok, body, by_agent_root) = send(
        &agent,
        30851,
        &[
            &["d", &by_agent],
            &["h", &front],
            &["title", "Filed by my agent"],
        ],
        "",
    )
    .await;
    assert!(ok, "the agent's issue: {body}");
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    accepted_owned(
        &outsider,
        1851,
        &change(
            &front,
            &by_agent_a,
            &by_agent,
            "osnova.issue",
            "title",
            "Mine via my agent",
            &by_agent_root,
        ),
    )
    .await;
    accepted_owned(
        &agent,
        1851,
        &change(
            &front,
            &filed_a,
            &filed,
            "osnova.issue",
            "title",
            "Retitled by my agent",
            &filed_root,
        ),
    )
    .await;

    // Elsewhere an edit of one's own words is still a post: where somebody
    // may only read (an open team joined as a guest), they edit nothing.
    let open = team(&member, "open").await;
    let (ok, body, said) = send(
        &outsider,
        1111,
        &[&["h", &open], &["A", &topic_a], &["K", "30840"]],
        "Said",
    )
    .await;
    assert!(ok, "a comment in the open team: {body}");
    sqlx::query("UPDATE channels SET join_role = 'guest' WHERE id = $1")
        .bind(Uuid::parse_str(&open).expect("uuid"))
        .execute(&p)
        .await
        .unwrap();
    let (ok, body, _) = send(&outsider, 40003, &[&["h", &open], &["e", &said]], "Edited").await;
    assert!(!ok, "a guest's edit of their own comment: {body}");

    // The member changes what somebody outside may not.
    accepted_owned(&member, 1851, &status).await;
    for tags in &theirs_changes[1..] {
        accepted_owned(&member, 1851, tags).await;
    }
}
