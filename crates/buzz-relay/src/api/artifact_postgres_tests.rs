// Exercises the production HTTP router and ingest gates for artifacts.
use super::postgres_tests::bridge_handler_test_state;
use super::*;
use nostr::{Event, EventBuilder, Keys, Kind, Tag};
use serde_json::{json, Value};
use uuid::Uuid;

struct Fixture {
    state: Arc<crate::state::AppState>,
    pool: sqlx::PgPool,
    host: String,
    community: buzz_core::CommunityId,
    home: Uuid,
    private: Uuid,
    owner: Keys,
    peer: Keys,
}
impl Fixture {
    async fn new() -> Self {
        let state = bridge_handler_test_state()
            .await
            .expect("Postgres and Redis");
        let pool = sqlx::PgPool::connect(&crate::test_support::database_url())
            .await
            .unwrap();
        let host = format!("artifact-review-{}.local", Uuid::new_v4());
        state.db.ensure_configured_community(&host).await.unwrap();
        state
            .db
            .maintain_partitions(
                1,
                buzz_db::partition::PartitionMaintenancePolicy {
                    create_enabled: true,
                    advance_enabled: false,
                },
            )
            .await
            .unwrap();
        let tenant = crate::tenant::bind_community(&state.db, &host)
            .await
            .unwrap();
        let community = tenant.community();
        let home = Uuid::new_v4();
        let private = Uuid::new_v4();
        let owner = Keys::generate();
        for (id, visibility) in [(home, "open"), (private, "private")] {
            sqlx::query("INSERT INTO channels(community_id,id,name,visibility,channel_type,created_by) VALUES($1,$2,$2::text,$3::channel_visibility,'stream',$4)")
                .bind(community.as_uuid()).bind(id).bind(visibility).bind(owner.public_key().as_bytes().as_slice()).execute(&pool).await.unwrap();
            sqlx::query("INSERT INTO channel_members(community_id,channel_id,pubkey,role) VALUES($1,$2,$3,'owner')")
                .bind(community.as_uuid()).bind(id).bind(owner.public_key().as_bytes().as_slice()).execute(&pool).await.unwrap();
        }
        Self {
            state,
            pool,
            host,
            community,
            home,
            private,
            owner,
            peer: Keys::generate(),
        }
    }
    fn revision(&self, id: Uuid, op: &str, prev: Option<&Event>) -> Event {
        self.revision_as(&self.owner, self.home, id, op, prev)
    }
    fn revision_as(
        &self,
        key: &Keys,
        home: Uuid,
        id: Uuid,
        op: &str,
        prev: Option<&Event>,
    ) -> Event {
        let mut tags = vec![
            vec!["ar".into(), "1".into()],
            vec!["d".into(), id.to_string()],
            vec!["h".into(), home.to_string()],
            vec!["type".into(), "buzz.task".into()],
            vec!["op".into(), op.into()],
        ];
        if op != "delete" {
            tags.push(vec!["title".into(), "Review task".into()]);
        }
        if let Some(prev) = prev {
            tags.push(vec!["prev".into(), prev.id.to_hex()]);
        }
        EventBuilder::new(
            Kind::Custom(45010),
            if op == "delete" {
                ""
            } else {
                "review searchable"
            },
        )
        .tags(tags.into_iter().map(|t| Tag::parse(t).unwrap()))
        .sign_with_keys(key)
        .unwrap()
    }
    async fn request(&self, path: &str, body: Value) -> (axum::http::StatusCode, Value) {
        self.request_as(&self.owner, path, body).await
    }
    async fn request_as(
        &self,
        key: &Keys,
        path: &str,
        body: Value,
    ) -> (axum::http::StatusCode, Value) {
        use tower::ServiceExt;
        let response = crate::router::build_router(self.state.clone())
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri(path)
                    .header("host", &self.host)
                    .header("content-type", "application/json")
                    .header("x-pubkey", key.public_key().to_hex())
                    .body(axum::body::Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        (status, serde_json::from_slice(&bytes).unwrap())
    }
    async fn publish(&self, event: &Event) {
        let (status, body) = self.try_publish(event).await;
        assert!(status.is_success(), "{status}: {body}");
        assert_eq!(body["accepted"], true, "{body}");
    }
    async fn try_publish(&self, event: &Event) -> (axum::http::StatusCode, Value) {
        let key = if event.pubkey == self.peer.public_key() {
            &self.peer
        } else {
            &self.owner
        };
        self.request_as(key, "/events", json!(event)).await
    }
}

#[tokio::test]
#[ignore = "requires Postgres"]
async fn project_filter_survives_artifact_query_hook() {
    let f = Fixture::new().await;
    let home = f.home.to_string();
    // 30621 projects and 30617 repositories bind a channel via `buzz-channel`.
    for kind in [30621u16, 30617] {
        let event = |tag: &[&str], at: u64| {
            EventBuilder::new(Kind::Custom(kind), "")
                .tags([
                    Tag::parse(["d", &Uuid::new_v4().to_string()]).unwrap(),
                    Tag::parse(tag.iter().copied()).unwrap(),
                ])
                .custom_created_at(nostr::Timestamp::from(at))
                .sign_with_keys(&f.owner)
                .unwrap()
        };
        let now = nostr::Timestamp::now().as_secs();
        let bound = event(&["buzz-channel", &home], now - 10);
        // Newer, unbound: `buzz-channel` and the wanted id sit in an unrelated tag.
        let decoy = event(&["x", "buzz-channel", &home], now);
        for e in [&bound, &decoy] {
            f.state.db.insert_event(f.community, e, None).await.unwrap();
        }
        let filter = json!([{"kinds":[kind],"#buzz-channel":[f.home],"limit":1}]);
        let (status, body) = f.request("/query", filter.clone()).await;
        assert!(status.is_success(), "{kind} {status}: {body}");
        assert_eq!(body.as_array().unwrap().len(), 1, "{kind}: {body}");
        assert_eq!(body[0]["id"], bound.id.to_hex(), "{kind}: {body}");
        let (status, body) = f.request("/count", filter).await;
        assert!(status.is_success(), "{kind} {status}: {body}");
        assert_eq!(body["count"], 1, "{kind}: {body}");
    }
}

#[tokio::test]
#[ignore = "requires Postgres"]
async fn count_honors_buzz_channel_filter() {
    let f = Fixture::new().await;
    // Two projects bound to `home`, one bound to `private`, all stored in
    // `home` so the explicit `#h` scope alone would count all three.
    for channel in [f.home, f.home, f.private] {
        let event = EventBuilder::new(Kind::Custom(30621), "")
            .tags([
                Tag::parse(["d", &Uuid::new_v4().to_string()]).unwrap(),
                Tag::parse(["buzz-channel", &channel.to_string()]).unwrap(),
                Tag::parse(["t", "proj"]).unwrap(),
            ])
            .sign_with_keys(&f.owner)
            .unwrap();
        f.state
            .db
            .insert_event(f.community, &event, Some(f.home))
            .await
            .unwrap();
    }
    for filter in [
        // Fast COUNT over the reader's accessible channels.
        json!([{"kinds":[30621],"#buzz-channel":[f.home]}]),
        // Fast COUNT on the explicit-channel path.
        json!([{"kinds":[30621],"#h":[f.home],"#buzz-channel":[f.home]}]),
        // `#t` is not fully pushable, forcing the per-event fallback on both paths.
        json!([{"kinds":[30621],"#t":["proj"],"#buzz-channel":[f.home]}]),
        json!([{"kinds":[30621],"#h":[f.home],"#t":["proj"],"#buzz-channel":[f.home]}]),
    ] {
        let (status, body) = f.request("/query", filter.clone()).await;
        assert!(status.is_success(), "{filter} {status}: {body}");
        assert_eq!(body.as_array().unwrap().len(), 2, "{filter}: {body}");
        let (status, body) = f.request("/count", filter.clone()).await;
        assert!(status.is_success(), "{filter} {status}: {body}");
        assert_eq!(body["count"], 2, "{filter}: {body}");
    }
}

#[tokio::test]
#[ignore = "requires Postgres"]
async fn unsupported_predicates_fail_explicitly() {
    let f = Fixture::new().await;
    let create = f.revision(Uuid::new_v4(), "create", None);
    f.publish(&create).await;
    let (status, body) = f.request("/query", json!([{"ids":[create.id]}])).await;
    assert!(status.is_success(), "{status}: {body}");
    assert_eq!(body[0]["id"], create.id.to_hex());
    // A readable artifact must not match a predicate it does not carry.
    for path in ["/query", "/count"] {
        for filter in [
            json!({"ids":[create.id],"#project":["P"]}),
            json!({"artifact":"current","#assignee":[]}),
        ] {
            let (status, body) = f.request(path, json!([filter])).await;
            assert_eq!(
                status,
                axum::http::StatusCode::BAD_REQUEST,
                "{filter}: {body}"
            );
        }
    }
}

#[tokio::test]
#[ignore = "requires Postgres"]
async fn lifecycle_routes_duplicate_replay_delete_and_redaction() {
    let f = Fixture::new().await;
    let d = Uuid::new_v4();
    let create = f.revision(d, "create", None);
    f.publish(&create).await;
    let update = f.revision(d, "update", Some(&create));
    f.publish(&update).await;
    f.publish(&create).await;
    // The production ingest duplicate path must precede timestamp freshness.
    let old = EventBuilder::new(Kind::Custom(45010), "old")
        .tags(create.tags.iter().cloned())
        .custom_created_at(nostr::Timestamp::from(1))
        .sign_with_keys(&f.owner)
        .unwrap();
    sqlx::query(
        "INSERT INTO artifact_revisions(community_id,event_id,artifact_id) VALUES($1,$2,$3)",
    )
    .bind(f.community.as_uuid())
    .bind(old.id.as_bytes().as_slice())
    .bind(Uuid::new_v4())
    .execute(&f.pool)
    .await
    .unwrap();
    f.publish(&old).await;
    let delete = f.revision(d, "delete", Some(&update));
    f.publish(&delete).await;
    // WebSocket replay's production filter-to-query and store seams.
    let filter = serde_json::from_value(json!({"kinds":[45010],"#h":[f.home],"since":0})).unwrap();
    let query = crate::handlers::req::build_event_query_from_filter(
        &filter,
        f.owner.public_key().as_bytes(),
        &f.state,
        f.community,
    )
    .await;
    let replay = f.state.db.query_events(&query).await.unwrap();
    assert_eq!(replay.len(), 1);
    assert_eq!(replay[0].event.id, delete.id);
    for path in ["/query", "/count"] {
        let (status, body) = f
            .request(path, json!([{"artifact":"current","#d":[d]}]))
            .await;
        assert!(status.is_success(), "{body}");
        if path == "/query" {
            assert_eq!(body, json!([]));
        } else {
            assert_eq!(body["count"], 0);
        }
    }
    // Multi-character predicates are never silently dropped on the generic path.
    let (status, _) = f
        .request("/query", json!([{"kinds":[45010],"#project":["p"]}]))
        .await;
    assert_eq!(status, axum::http::StatusCode::BAD_REQUEST);
    let (_, search) = f
        .request(
            "/query",
            json!([{"kinds":[9],"search":"review searchable","#h":[f.home]}]),
        )
        .await;
    assert_eq!(search, json!([]));
    let restore = f.revision(d, "restore", Some(&delete));
    f.publish(&restore).await;
    let command = |kind| {
        EventBuilder::new(Kind::Custom(kind), "")
            .tags([
                Tag::parse(["e", &restore.id.to_hex()]).unwrap(),
                Tag::parse(["h", &f.home.to_string()]).unwrap(),
            ])
            .sign_with_keys(&f.owner)
            .unwrap()
    };
    let (status, body) = f.request("/events", json!(command(5))).await;
    assert!(!status.is_success(), "{body}");
    assert!(
        body.to_string()
            .contains("artifacts cannot be deleted with kind 5"),
        "{body}"
    );
    // Redaction is the ordinary 9005 removal; the head stays editable.
    f.publish(&command(9005)).await;
    let current = json!([{"artifact":"current","#d":[d]}]);
    let (_, body) = f.request("/query", current.clone()).await;
    assert_eq!(body, json!([]));
    let (_, body) = f
        .request("/count", json!([{"artifact":"history","#d":[d]}]))
        .await;
    assert_eq!(body["count"], 3);
    let edit = f.revision(d, "update", Some(&restore));
    f.publish(&edit).await;
    let (_, body) = f.request("/query", current).await;
    assert_eq!(body[0]["id"], edit.id.to_hex());
}

#[tokio::test]
#[ignore = "requires Postgres"]
async fn writes_use_channel_gates_for_home_and_move_source() {
    let f = Fixture::new().await;
    let d = Uuid::new_v4();
    let create = f.revision(d, "create", None);
    f.publish(&create).await;
    // Open-channel nonmembers may edit, as they may post kind 9.
    let peer_edit = f.revision_as(&f.peer, f.home, d, "update", Some(&create));
    f.publish(&peer_edit).await;
    // ...but not remove a save for good, not even their own: only an admin.
    let redaction = EventBuilder::new(Kind::Custom(9005), "")
        .tags([
            Tag::parse(["e", &peer_edit.id.to_hex()]).unwrap(),
            Tag::parse(["h", &f.home.to_string()]).unwrap(),
        ])
        .sign_with_keys(&f.peer)
        .unwrap();
    let (status, body) = f.try_publish(&redaction).await;
    assert!(
        body.to_string()
            .contains(crate::handlers::side_effects::ARTIFACT_REDACTION_ADMIN_ONLY),
        "{status}: {body}"
    );
    let other = f.revision_as(&f.peer, f.private, Uuid::new_v4(), "create", None);
    let (status, body) = f.try_publish(&other).await;
    assert!(!status.is_success() || body["accepted"] == false, "{body}");
    // Estiva refuses every move, even by someone who may write both Folders,
    // and writes nothing: no removal marker, the file still current at home.
    let moved = f.revision_as(&f.owner, f.private, d, "move", Some(&peer_edit));
    let (status, body) = f.try_publish(&moved).await;
    assert_ne!(body["accepted"], true, "{status}: {body}");
    assert!(
        body.to_string()
            .contains(crate::handlers::artifact::MOVE_REFUSED),
        "{body}"
    );
    let (_, removals) = f
        .request("/query", json!([{"kinds":[45011],"#h":[f.home]}]))
        .await;
    assert_eq!(removals, json!([]));
    let (_, current) = f
        .request("/query", json!([{"artifact":"current","#d":[d]}]))
        .await;
    assert_eq!(current[0]["id"], peer_edit.id.to_hex(), "{current}");
}

/// A list without text: rows keep their tags and id, drop `content` and
/// `sig`, say so, and stay the same size as the text grows.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_list_without_text_stays_the_same_size() {
    let f = Fixture::new().await;
    let d = Uuid::new_v4();
    let mut head = f.revision(d, "create", None);
    f.publish(&head).await;
    let list = json!([{"artifact":"current","#d":[d],"omit":["content"]}]);
    let (status, before) = f.request("/query", list.clone()).await;
    assert!(status.is_success(), "{before}");
    assert_eq!(before[0]["id"], head.id.to_hex());
    assert_eq!(before[0]["omitted"], json!(["content", "sig"]));
    assert!(before[0].get("content").is_none() && before[0].get("sig").is_none());
    // Every save after the first names a `prev`, so sizes compare from there.
    let mut sizes = vec![];
    for size in [1_000, 50_000] {
        let next = EventBuilder::new(Kind::Custom(45010), "x".repeat(size))
            .tags(f.revision(d, "update", Some(&head)).tags.iter().cloned())
            .sign_with_keys(&f.owner)
            .unwrap();
        f.publish(&next).await;
        head = next;
        let (_, after) = f.request("/query", list.clone()).await;
        assert_eq!(after[0]["id"], head.id.to_hex());
        sizes.push(after.to_string().len());
    }
    assert_eq!(sizes[0], sizes[1], "{sizes:?}");
}

/// Estiva: one id names one thing. A new artifact cannot take a channel's id
/// or an old-shape file's `d`, and a new channel cannot take an artifact's.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_file_id_is_never_shared_with_a_channel_or_an_old_file() {
    let f = Fixture::new().await;
    let on_channel = f.revision(f.private, "create", None);
    let (_, body) = f.try_publish(&on_channel).await;
    assert!(
        body.to_string().contains("artifact identity is taken"),
        "{body}"
    );
    let old = Uuid::new_v4();
    let project = EventBuilder::new(Kind::Custom(30850), "")
        .tags([Tag::parse(["d", &old.to_string()]).unwrap()])
        .sign_with_keys(&f.peer)
        .unwrap();
    f.publish(&project).await;
    let (_, body) = f.try_publish(&f.revision(old, "create", None)).await;
    assert!(
        body.to_string().contains("artifact identity is taken"),
        "{body}"
    );
    let d = Uuid::new_v4();
    f.publish(&f.revision(d, "create", None)).await;
    let folder = EventBuilder::new(Kind::Custom(9007), "")
        .tags([
            Tag::parse(["h", &d.to_string()]).unwrap(),
            Tag::parse(["name", "Taken"]).unwrap(),
        ])
        .sign_with_keys(&f.owner)
        .unwrap();
    let (_, body) = f.try_publish(&folder).await;
    assert!(
        body.to_string()
            .contains(buzz_db::channel::CHANNEL_ID_HELD_BY_FILE),
        "{body}"
    );
}

/// Re-sign an artifact revision with extra tags and an explicit timestamp.
fn resign(event: &Event, key: &Keys, extra: &[[&str; 2]], created_at: u64) -> Event {
    EventBuilder::new(event.kind, event.content.clone())
        .tags(
            event
                .tags
                .iter()
                .cloned()
                .chain(extra.iter().map(|t| Tag::parse(*t).unwrap())),
        )
        .custom_created_at(nostr::Timestamp::from(created_at))
        .sign_with_keys(key)
        .unwrap()
}

#[tokio::test]
#[ignore = "requires Postgres"]
async fn generic_p_reads_find_mentioned_artifacts() {
    let f = Fixture::new().await;
    let tagged = f.peer.public_key().to_hex();
    let create = f.revision(Uuid::new_v4(), "create", None);
    let create = resign(
        &create,
        &f.owner,
        &[["p", &tagged]],
        create.created_at.as_secs(),
    );
    f.publish(&create).await;
    let filter = json!([{"kinds":[45010],"#h":[f.home],"#p":[tagged]}]);
    let (status, body) = f.request("/query", filter.clone()).await;
    assert!(status.is_success(), "{status}: {body}");
    assert_eq!(body.as_array().unwrap().len(), 1, "{body}");
    assert_eq!(body[0]["id"], create.id.to_hex());
    let (status, body) = f.request("/count", filter).await;
    assert!(status.is_success(), "{status}: {body}");
    assert_eq!(body["count"], 1, "{body}");
}

#[tokio::test]
#[ignore = "requires Postgres"]
async fn generic_d_lookup_matches_before_limit() {
    let f = Fixture::new().await;
    let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
    let now = nostr::Timestamp::now().as_secs();
    // Kindless reads are p-gated to the reader, so every row tags the peer.
    let reader = f.peer.public_key().to_hex();
    let tag_reader = [["p", reader.as_str()]];
    let older = resign(
        &f.revision(a, "create", None),
        &f.owner,
        &tag_reader,
        now - 60,
    );
    f.publish(&older).await;
    let newer = resign(&f.revision(b, "create", None), &f.owner, &tag_reader, now);
    f.publish(&newer).await;
    for filter in [
        json!([{"kinds":[45010],"#h":[f.home],"#d":[a],"limit":1}]),
        json!([{"kinds":[45010,45011],"#h":[f.home],"#d":[a],"limit":1}]),
        json!([{"#h":[f.home],"#p":[reader],"#d":[a],"limit":1}]),
    ] {
        let (status, body) = f.request_as(&f.peer, "/query", filter.clone()).await;
        assert!(status.is_success(), "{status}: {body}");
        assert_eq!(body.as_array().unwrap().len(), 1, "{filter}: {body}");
        assert_eq!(body[0]["id"], older.id.to_hex(), "{filter}");
        let (status, body) = f.request_as(&f.peer, "/count", filter.clone()).await;
        assert!(status.is_success(), "{status}: {body}");
        assert_eq!(body["count"], 1, "{filter}: {body}");
    }

    // Non-artifact rows still reach the generic `#d` post-filter.
    let message = EventBuilder::new(Kind::Custom(9), "d-tagged chat")
        .tags([
            Tag::parse(["h", &f.home.to_string()]).unwrap(),
            Tag::parse(["d", &a.to_string()]).unwrap(),
            Tag::parse(["p", &reader]).unwrap(),
        ])
        .sign_with_keys(&f.owner)
        .unwrap();
    f.publish(&message).await;
    let filter = json!([{"#h":[f.home],"#p":[reader],"#d":[a]}]);
    let (status, body) = f.request_as(&f.peer, "/query", filter).await;
    assert!(status.is_success(), "{status}: {body}");
    let mut ids: Vec<_> = body
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["id"].as_str().unwrap().to_owned())
        .collect();
    ids.sort();
    let mut expected = vec![older.id.to_hex(), message.id.to_hex()];
    expected.sort();
    assert_eq!(ids, expected, "{body}");
}

/// Estiva: a change to a file goes through ingest with its field's current
/// change as `prev`; a stale `prev` answers `409 conflict:` naming the current
/// one, a resend is a duplicate, and a first record on an id another author
/// or kind already holds is refused `invalid:` instead of acknowledged. A
/// change filed in another Folder learns nothing about a file in a private
/// Folder: right and stale `prev` get the same answer, naming no change.
/// Mutation: map a `conflict:` refusal to `Rejected` → RED (400, not 409);
/// treat `IdHeld` as a duplicate → RED (accepted); check a change from
/// another Folder against the file's changes → RED (409 naming one).
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_file_change_goes_through_ingest_in_order() {
    let f = Fixture::new().await;
    let d = Uuid::new_v4().to_string();
    let home = f.private.to_string();
    let now = nostr::Timestamp::now().as_secs();
    let sign = |key: &Keys, kind: u16, tags: Vec<Vec<String>>, at: u64| {
        EventBuilder::new(Kind::Custom(kind), "")
            .tags(tags.into_iter().map(|t| Tag::parse(t).unwrap()))
            .custom_created_at(nostr::Timestamp::from(at))
            .sign_with_keys(key)
            .unwrap()
    };
    let root = sign(
        &f.owner,
        30850,
        vec![
            vec!["d".into(), d.clone()],
            vec!["title".into(), "P".into()],
            vec!["h".into(), home.clone()],
        ],
        now - 10,
    );
    f.publish(&root).await;
    let change_as = |key: &Keys, h: &str, value: &str, prev: Option<&Event>, at: u64| {
        let mut tags = vec![
            vec![
                "a".into(),
                format!("30850:{}:{d}", f.owner.public_key().to_hex()),
            ],
            vec!["O".into(), d.clone()],
            vec!["h".into(), h.into()],
            vec!["field".into(), "title".into()],
            vec!["value".into(), value.into()],
        ];
        if let Some(prev) = prev {
            tags.push(vec!["prev".into(), prev.id.to_hex()]);
        }
        sign(key, 1851, tags, at)
    };
    let change =
        |value: &str, prev: Option<&Event>, at: u64| change_as(&f.owner, &home, value, prev, at);

    let first = change("A", None, now - 3);
    f.publish(&first).await;
    let second = change("B", Some(&first), now - 2);
    f.publish(&second).await;

    let stale = change("C", Some(&first), now - 1);
    let (status, body) = f.try_publish(&stale).await;
    assert_eq!(status, axum::http::StatusCode::CONFLICT, "{body}");
    let expected = format!("conflict: title follows {}", second.id.to_hex());
    assert!(body.to_string().contains(&expected), "{body}");

    let (status, body) = f.try_publish(&second).await;
    assert!(status.is_success(), "{status}: {body}");
    assert!(body.to_string().contains("duplicate:"), "{body}");

    // The peer is in an open Folder, not in the private one the file is in.
    sqlx::query("INSERT INTO channel_members(community_id,channel_id,pubkey,role) VALUES($1,$2,$3,'member')")
        .bind(f.community.as_uuid())
        .bind(f.home)
        .bind(f.peer.public_key().as_bytes().as_slice())
        .execute(&f.pool)
        .await
        .unwrap();
    let outside = f.home.to_string();
    let answers: Vec<_> = [&second, &first]
        .into_iter()
        .map(|prev| change_as(&f.peer, &outside, "X", Some(prev), now))
        .collect();
    let mut seen = Vec::new();
    for probe in &answers {
        let (status, body) = f.try_publish(probe).await;
        assert!(!body.to_string().contains("conflict"), "{body}");
        assert!(!body.to_string().contains(&second.id.to_hex()), "{body}");
        seen.push((status, body["accepted"].clone()));
    }
    assert_eq!(seen[0], seen[1], "right and stale prev answer alike");

    for held in [
        sign(&f.peer, 30850, vec![vec!["d".into(), d.clone()]], now),
        sign(
            &f.owner,
            30851,
            vec![vec!["d".into(), d.clone()], vec!["h".into(), home.clone()]],
            now,
        ),
    ] {
        let (status, body) = f.try_publish(&held).await;
        assert_eq!(status, axum::http::StatusCode::BAD_REQUEST, "{body}");
        assert_ne!(body["accepted"], true, "{body}");
        let expected = format!("invalid: {}", buzz_db::channel::CHANNEL_ID_HELD_BY_FILE);
        assert!(body.to_string().contains(&expected), "{body}");
    }
}

/// Estiva: the list read (`"fields": "newest"`) answers a file's first record
/// and each field's current change, never a text-only change; a deleted file
/// is left out, still readable by id, and listed again after Restore; someone
/// outside the file's private Folder gets none of its changes.
/// Mutation: drop the `deleted` check in the bridge → RED (listed while
/// deleted); read the changes without re-entering `/query` → RED (the peer
/// gets a change).
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_list_answers_newest_changes_as_a_plain_read() {
    let f = Fixture::new().await;
    let d = Uuid::new_v4().to_string();
    let folder = f.private.to_string();
    let now = nostr::Timestamp::now().as_secs();
    let sign = |kind: u16, tags: Vec<Vec<String>>, at: u64| {
        EventBuilder::new(Kind::Custom(kind), "")
            .tags(tags.into_iter().map(|t| Tag::parse(t).unwrap()))
            .custom_created_at(nostr::Timestamp::from(at))
            .sign_with_keys(&f.owner)
            .unwrap()
    };
    let root = sign(
        30850,
        vec![
            vec!["d".into(), d.clone()],
            vec!["title".into(), "P".into()],
            vec!["h".into(), folder.clone()],
        ],
        now - 10,
    );
    f.publish(&root).await;
    let change = |field: &str, value: &str, prev: &Event, at: u64| {
        let a = format!("30850:{}:{d}", f.owner.public_key().to_hex());
        sign(
            1851,
            vec![
                vec!["a".into(), a],
                vec!["O".into(), d.clone()],
                vec!["h".into(), folder.clone()],
                vec!["field".into(), field.into()],
                vec!["value".into(), value.into()],
                vec!["prev".into(), prev.id.to_hex()],
            ],
            at,
        )
    };
    let title = change("title", "Q", &root, now - 5);
    let text = change(buzz_core::fields::TEXT_FIELD, "words", &root, now - 4);
    let deleted = change(buzz_core::fields::DELETED_FIELD, "true", &root, now - 3);
    for event in [&title, &text, &deleted] {
        f.publish(event).await;
    }
    let list = json!([{"fields": "newest", "kinds": [30850], "#d": [d]}]);
    let ids = |body: &Value| -> Vec<String> {
        let mut ids: Vec<String> = body
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["id"].as_str().unwrap().to_owned())
            .collect();
        ids.sort();
        ids
    };

    let (status, body) = f.request("/query", list.clone()).await;
    assert!(status.is_success(), "{body}");
    assert_eq!(ids(&body), Vec::<String>::new(), "deleted is left out");
    let (_, body) = f
        .request("/query", json!([{"kinds": [30850], "ids": [root.id]}]))
        .await;
    assert_eq!(ids(&body), vec![root.id.to_hex()], "still readable by id");

    let restore = change(buzz_core::fields::DELETED_FIELD, "false", &deleted, now - 2);
    f.publish(&restore).await;
    let (_, body) = f.request("/query", list.clone()).await;
    let mut expected = vec![root.id.to_hex(), title.id.to_hex(), restore.id.to_hex()];
    expected.sort();
    assert_eq!(ids(&body), expected, "listed again, no text-only change");

    let (status, body) = f.request_as(&f.peer, "/query", list).await;
    assert!(status.is_success(), "{body}");
    assert!(
        body.as_array().unwrap().iter().all(|e| e["kind"] != 1851),
        "no change reaches someone outside the Folder: {body}"
    );
}
