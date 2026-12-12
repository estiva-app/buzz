//! Who may delete a Folder, and which Folders nobody may (FOL-11).
//!
//! kind:9008 used to admit only the channel's own `owner` member (plus the
//! human behind an owner-role agent). A channel whose owner had left, or whose
//! owner was a key nobody holds any more, could then never be deleted — 130 of
//! them on production by 2026-09-15. A community steward — `owner` or `admin`
//! in `relay_members`, the same roster that lets them moderate any channel —
//! may now delete a channel they never joined.
//!
//! And a delete hides every event carrying the channel's `h`, files included:
//! deleting `Folders` on 2026-09-14 took FOL-1…24 out of Ship until the
//! database was edited by hand. So a Folder that holds a file is refused, for
//! the steward and the owner alike.
//!
//! Requires a running relay and its Postgres. Ignored by default:
//!   REPRO_RELAY_HTTP=http://localhost:3999 REPRO_HOST=localhost:3999 \
//!   DATABASE_URL=postgres://buzz:buzz_dev@localhost:5432/buzz \
//!   cargo test -p buzz-test-client --test e2e_folder_delete -- --ignored --nocapture
#![allow(clippy::disallowed_methods, clippy::disallowed_macros)]

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use nostr::{EventBuilder, Keys, Kind, Tag};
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

/// `POST /events` as `keys`; returns the status and body. A validator refusal
/// is a 400 whose body carries the reason, exactly what a client reads.
async fn post_event(keys: &Keys, event: &nostr::Event) -> (u16, String) {
    let body = serde_json::to_string(event).unwrap();
    let signed_url = format!("http://{}/events", host());
    let r = reqwest::Client::new()
        .post(format!("{}/events", http_base()))
        .header("Host", host())
        .header("Content-Type", "application/json")
        .header("Authorization", nip98(keys, &signed_url, &body))
        .body(body)
        .send()
        .await
        .expect("POST /events");
    let status = r.status().as_u16();
    (status, r.text().await.unwrap_or_default())
}

fn signed(keys: &Keys, kind: u16, tags: Vec<Tag>) -> nostr::Event {
    EventBuilder::new(Kind::Custom(kind), "")
        .tags(tags)
        .sign_with_keys(keys)
        .unwrap()
}

async fn pool() -> sqlx::Pool<sqlx::Postgres> {
    sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&db_url())
        .await
        .expect("connect Postgres")
}

async fn community_id(p: &sqlx::Pool<sqlx::Postgres>) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO communities (id, host) VALUES ($1, $2) ON CONFLICT (lower(host)) DO NOTHING",
    )
    .bind(id)
    .bind(host())
    .execute(p)
    .await
    .unwrap();
    sqlx::query_scalar("SELECT id FROM communities WHERE lower(host) = lower($1)")
        .bind(host())
        .fetch_one(p)
        .await
        .unwrap()
}

async fn seed_relay_member(p: &sqlx::Pool<sqlx::Postgres>, cid: Uuid, keys: &Keys, role: &str) {
    sqlx::query("INSERT INTO users (community_id, pubkey) VALUES ($1, $2) ON CONFLICT DO NOTHING")
        .bind(cid)
        .bind(keys.public_key().to_bytes().to_vec())
        .execute(p)
        .await
        .ok();
    sqlx::query(
        "INSERT INTO relay_members (community_id, pubkey, role, added_by) VALUES ($1,$2,$3,NULL) \
         ON CONFLICT (community_id, pubkey) DO UPDATE SET role = $3, updated_at = now()",
    )
    .bind(cid)
    .bind(keys.public_key().to_hex())
    .bind(role)
    .execute(p)
    .await
    .unwrap();
}

/// kind:9007 as `creator`; returns the new channel's uuid.
async fn create_channel(creator: &Keys) -> String {
    let id = Uuid::new_v4().to_string();
    let (s, body) = post_event(
        creator,
        &signed(
            creator,
            9007,
            vec![
                Tag::parse(["h", &id]).unwrap(),
                Tag::parse(["name", &format!("fol11-{}", &id[..8])]).unwrap(),
                Tag::parse(["visibility", "private"]).unwrap(),
            ],
        ),
    )
    .await;
    assert_eq!(s, 200, "create channel: {body}");
    id
}

fn delete_channel(keys: &Keys, id: &str) -> nostr::Event {
    signed(keys, 9008, vec![Tag::parse(["h", id]).unwrap()])
}

/// A community admin deletes a channel they never joined; a plain relay
/// member still cannot.
#[tokio::test]
#[ignore]
async fn a_community_steward_can_delete_a_channel_they_never_joined() {
    let p = pool().await;
    let cid = community_id(&p).await;
    let creator = Keys::generate();
    let admin = Keys::generate();
    let bystander = Keys::generate();
    seed_relay_member(&p, cid, &creator, "member").await;
    seed_relay_member(&p, cid, &admin, "admin").await;
    seed_relay_member(&p, cid, &bystander, "member").await;

    let channel = create_channel(&creator).await;

    // Negative control first, so an "accepted" below is the role and not a
    // relay that admits every 9008.
    let (s, body) = post_event(&bystander, &delete_channel(&bystander, &channel)).await;
    assert_eq!(
        s, 400,
        "a plain member must not delete a channel they are not in: {body}"
    );
    assert!(
        body.contains("community admin"),
        "the refusal should say who may: {body}"
    );

    let (s, body) = post_event(&admin, &delete_channel(&admin, &channel)).await;
    assert_eq!(
        s, 200,
        "community admin delete of a channel they never joined: {body}"
    );
}

/// A channel holding an issue is not deletable by its owner or by an admin
/// until the issue is gone — the delete would hide it.
#[tokio::test]
#[ignore]
async fn a_folder_that_holds_a_file_is_refused_for_owner_and_admin_alike() {
    let p = pool().await;
    let cid = community_id(&p).await;
    let creator = Keys::generate();
    let admin = Keys::generate();
    seed_relay_member(&p, cid, &creator, "member").await;
    seed_relay_member(&p, cid, &admin, "admin").await;

    let channel = create_channel(&creator).await;

    // File an issue (kind:30851) into it — the kind whose disappearance was
    // the 2026-09-14 incident.
    let issue_d = Uuid::new_v4().to_string();
    let (s, body) = post_event(
        &creator,
        &signed(
            &creator,
            30851,
            vec![
                Tag::parse(["d", &issue_d]).unwrap(),
                Tag::parse(["h", &channel]).unwrap(),
                Tag::parse(["title", "fol11 probe"]).unwrap(),
            ],
        ),
    )
    .await;
    assert_eq!(s, 200, "file an issue: {body}");

    for (who, keys) in [("owner", &creator), ("admin", &admin)] {
        let (s, body) = post_event(keys, &delete_channel(keys, &channel)).await;
        assert_eq!(
            s, 400,
            "{who} must be refused while the folder holds a file: {body}"
        );
        assert!(
            body.contains("holds 1 file"),
            "{who}: the refusal should count the files: {body}"
        );
    }

    // Once the issue is deleted, the same 9008 goes through.
    let (s, body) = post_event(
        &creator,
        &signed(
            &creator,
            5,
            vec![Tag::parse([
                "a",
                &format!("30851:{}:{issue_d}", creator.public_key().to_hex()),
            ])
            .unwrap()],
        ),
    )
    .await;
    assert_eq!(s, 200, "delete the issue: {body}");

    let (s, body) = post_event(&creator, &delete_channel(&creator, &channel)).await;
    assert_eq!(s, 200, "owner delete of an emptied folder: {body}");
}

/// A Folder holds files by placement as well as by containment: an address
/// its kind:30890 state lists carries another channel's `h`, or none, so a
/// count of contained events sees nothing. The Peek team Folder was deleted
/// by a probe on 2026-09-15 for exactly that reason.
#[tokio::test]
#[ignore]
async fn a_folder_that_places_a_file_by_state_is_refused_too() {
    let p = pool().await;
    let cid = community_id(&p).await;
    let creator = Keys::generate();
    seed_relay_member(&p, cid, &creator, "member").await;

    let channel = create_channel(&creator).await;
    let placed = format!("39000:{}:{}", creator.public_key().to_hex(), Uuid::new_v4());
    let command = |op: &str| {
        signed(
            &creator,
            1852,
            vec![
                Tag::parse(["h", &channel]).unwrap(),
                Tag::parse(["op", op]).unwrap(),
                Tag::parse(["a", &placed]).unwrap(),
            ],
        )
    };

    let (s, body) = post_event(&creator, &command("add")).await;
    assert_eq!(s, 200, "place an address: {body}");

    let (s, body) = post_event(&creator, &delete_channel(&creator, &channel)).await;
    assert_eq!(
        s, 400,
        "must be refused while the state lists a file: {body}"
    );
    assert!(
        body.contains("1 placed by its state"),
        "the refusal should count the placed file: {body}"
    );

    let (s, body) = post_event(&creator, &command("remove")).await;
    assert_eq!(s, 200, "remove the address: {body}");

    let (s, body) = post_event(&creator, &delete_channel(&creator, &channel)).await;
    assert_eq!(s, 200, "owner delete once the state lists nothing: {body}");
}

/// A Leaf document (kind:30842) is a file: a member writes one into a Folder,
/// one without an `h` is refused rather than stored globally, and the Folder
/// cannot be deleted while it holds one.
#[tokio::test]
#[ignore]
async fn a_document_needs_a_folder_and_keeps_it_from_being_deleted() {
    let p = pool().await;
    let cid = community_id(&p).await;
    let creator = Keys::generate();
    seed_relay_member(&p, cid, &creator, "member").await;

    let channel = create_channel(&creator).await;
    let doc_d = Uuid::new_v4().to_string();
    let document = |tags: Vec<Tag>| {
        let mut all = vec![
            Tag::parse(["d", &doc_d]).unwrap(),
            Tag::parse(["title", "leaf doc probe"]).unwrap(),
        ];
        all.extend(tags);
        signed(&creator, 30842, all)
    };

    // Refused without an `h`: a document always lives in a Folder.
    let (s, body) = post_event(&creator, &document(vec![])).await;
    assert_eq!(s, 400, "a document without an h must be refused: {body}");
    assert!(
        body.contains("must include an h tag"),
        "the refusal should say the h is missing: {body}"
    );

    // Accepted from a member, with the Folder's `h`.
    let (s, body) = post_event(
        &creator,
        &document(vec![Tag::parse(["h", &channel]).unwrap()]),
    )
    .await;
    assert_eq!(s, 200, "a member's document in their Folder: {body}");

    let (s, body) = post_event(&creator, &delete_channel(&creator, &channel)).await;
    assert_eq!(
        s, 400,
        "must be refused while the folder holds a document: {body}"
    );
    assert!(
        body.contains("holds 1 file"),
        "the refusal should count the document: {body}"
    );

    let (s, body) = post_event(
        &creator,
        &signed(
            &creator,
            5,
            vec![Tag::parse([
                "a",
                &format!("30842:{}:{doc_d}", creator.public_key().to_hex()),
            ])
            .unwrap()],
        ),
    )
    .await;
    assert_eq!(s, 200, "delete the document: {body}");

    let (s, body) = post_event(&creator, &delete_channel(&creator, &channel)).await;
    assert_eq!(s, 200, "owner delete of an emptied folder: {body}");
}
