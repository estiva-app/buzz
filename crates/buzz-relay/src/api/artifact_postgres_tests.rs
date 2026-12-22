// Exercises the production HTTP router and ingest gates for artifacts.
use super::postgres_tests::bridge_handler_test_state;
use super::*;
use buzz_db::Scope;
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
        // A fresh community has no change written before the kept heads, so
        // checks and lists read them, as on a relay whose backfill is done.
        state
            .field_heads_ready
            .store(true, std::sync::atomic::Ordering::Release);
        let pool = sqlx::PgPool::connect(&crate::test_support::database_url())
            .await
            .unwrap();
        let host = format!("artifact-review-{}.local", Uuid::new_v4());
        state
            .db
            .ensure_configured_community(Scope::Fleet, &host)
            .await
            .unwrap();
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
        self.request_through(self.state.clone(), key, path, body)
            .await
    }
    /// A request to another relay on the same database (its own pool).
    async fn request_through(
        &self,
        state: Arc<crate::state::AppState>,
        key: &Keys,
        path: &str,
        body: Value,
    ) -> (axum::http::StatusCode, Value) {
        use tower::ServiceExt;
        let response = crate::router::build_router(state)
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
        let bytes = axum::body::to_bytes(response.into_body(), 8 * 1024 * 1024)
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
    /// A first record stored workspace-wide while it names a private team by
    /// `buzz-channel`: ingest refuses that since PRI-2 (`other-room`), so a
    /// relay holds one only from before the rule, and the home check still
    /// has to keep it from people outside the team. Stored the one way left,
    /// past ingest, with no `h`.
    async fn store_from_before_the_rule(&self, event: &Event) {
        let d = event
            .tags
            .iter()
            .find(|t| t.kind().to_string() == "d")
            .and_then(|t| t.content())
            .expect("a d tag")
            .to_owned();
        let stored = self
            .state
            .db
            .replace_parameterized_event_with_status(
                buzz_db::Scope::channel_or_home(self.community, None),
                event,
                &d,
            )
            .await
            .unwrap();
        assert_eq!(
            stored.status,
            buzz_db::replaceable::ParameterizedReplaceStatus::Inserted,
            "{:?}",
            stored.refusal
        );
    }
}

#[tokio::test]
#[ignore = "requires Postgres"]
async fn artifact_summaries_use_current_revisions_and_channel_access() {
    let f = Fixture::new().await;
    let task_id = Uuid::new_v4();
    let doc_id = Uuid::new_v4();
    let task = f.revision(task_id, "create", None);
    let doc = EventBuilder::new(Kind::Custom(45010), "a private document body")
        .tags([
            Tag::parse(["ar", "1"]).unwrap(),
            Tag::parse(["d", &doc_id.to_string()]).unwrap(),
            Tag::parse(["h", &f.private.to_string()]).unwrap(),
            Tag::parse(["type", "sample.doc"]).unwrap(),
            Tag::parse(["op", "create"]).unwrap(),
            Tag::parse(["title", "A document"]).unwrap(),
            Tag::parse(["preview", "A short excerpt", ""]).unwrap(),
            Tag::parse(["annotation", "op", "delete"]).unwrap(),
        ])
        .sign_with_keys(&f.owner)
        .unwrap();
    f.publish(&task).await;
    f.publish(&doc).await;

    let query = json!({"artifact":"head","#h":[f.home,f.private],"#d":[task_id,doc_id],"limit":2});
    let filter = json!([{"artifact":"summary","query":query}]);
    let (status, body) = f.request("/query", filter.clone()).await;
    assert!(status.is_success(), "{status}: {body}");
    let rows = body["summaries"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    let row = rows
        .iter()
        .find(|row| row["artifactId"] == doc_id.to_string())
        .unwrap();
    assert_eq!(row["artifactType"], "sample.doc");
    assert_eq!(row["revision"], doc.id.to_hex());
    assert_eq!(row["editor"], f.owner.public_key().to_hex());
    assert_eq!(row["title"], "A document");
    assert_eq!(row["preview"], "A short excerpt");
    assert!(row.get("content").is_none() && row.get("sig").is_none());
    let (status, body) = f.request_as(&f.peer, "/query", filter.clone()).await;
    assert!(status.is_success(), "{status}: {body}");
    assert_eq!(body["summaries"].as_array().unwrap().len(), 1);
    assert_eq!(body["summaries"][0]["artifactId"], task_id.to_string());

    let search = json!([{"artifact":"summary","query":query,"bodyContains":"PRIVATE DOC"}]);
    let (status, body) = f.request_as(&f.peer, "/query", search.clone()).await;
    assert!(status.is_success(), "{status}: {body}");
    assert_eq!(body["summaries"], json!([]));
    let (status, body) = f.request("/query", search).await;
    assert!(status.is_success(), "{status}: {body}");
    assert_eq!(body["summaries"].as_array().unwrap().len(), 1);
    assert_eq!(body["summaries"][0]["artifactId"], doc_id.to_string());

    let deletion = f.revision(task_id, "delete", Some(&task));
    f.publish(&deletion).await;
    let (status, body) = f.request("/query", filter).await;
    assert!(status.is_success(), "{status}: {body}");
    let deleted = body["summaries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["artifactId"] == task_id.to_string())
        .unwrap();
    assert_eq!(deleted["deleted"], true);
    assert_eq!(deleted["revision"], deletion.id.to_hex());
    assert_eq!(deleted["previousRevision"], task.id.to_hex());
    assert_eq!(deleted["title"], Value::Null);
    assert_eq!(deleted["preview"], Value::Null);
    let current = json!([{"artifact":"summary","query":{"artifact":"current","#d":[task_id]}}]);
    let (status, body) = f.request("/query", current).await;
    assert!(status.is_success(), "{status}: {body}");
    assert_eq!(body["summaries"], json!([]));

    let history = json!({"artifact":"history","#h":[f.home],"#d":[task_id],"limit":1});
    let list = json!([{"artifact":"summary","query":history}]);
    let (status, body) = f.request("/query", list).await;
    assert!(status.is_success(), "{status}: {body}");
    let newest = &body["summaries"][0];
    assert_eq!(newest["revision"], deletion.id.to_hex());
    assert_eq!(newest["deleted"], true);
    assert_eq!(newest["title"], Value::Null);
    assert!(newest.get("content").is_none());
    let restored = f.revision(task_id, "restore", Some(&deletion));
    f.publish(&restored).await;
    let page = json!([{"artifact":"summary","query":history,"cursor":newest["cursor"]}]);
    let (status, body) = f.request("/query", page).await;
    assert!(status.is_success(), "{status}: {body}");
    assert_eq!(body["summaries"][0]["revision"], task.id.to_hex());
    assert_eq!(body["summaries"][0]["deleted"], false);
    assert_eq!(body["summaries"][0]["title"], "Review task");

    let private_history = json!([{"artifact":"summary","query":{
        "artifact":"history","#h":[f.private],"#d":[doc_id]}}]);
    let (status, body) = f.request("/query", private_history.clone()).await;
    assert!(status.is_success(), "{status}: {body}");
    let live = &body["summaries"][0];
    assert_eq!(live["revision"], doc.id.to_hex());
    assert_eq!(live["deleted"], false);
    assert_eq!(live["title"], "A document");
    assert_eq!(live["preview"], Value::Null);
    let (status, body) = f.request_as(&f.peer, "/query", private_history).await;
    assert!(status.is_success(), "{status}: {body}");
    assert_eq!(body["summaries"], json!([]));
    let selected = json!([{"kinds":[45010],"#h":[f.private],"ids":[doc.id.to_hex()],"limit":1}]);
    let (status, body) = f.request("/query", selected.clone()).await;
    assert!(status.is_success(), "{status}: {body}");
    assert_eq!(body[0]["content"], "a private document body");
    let (status, body) = f.request_as(&f.peer, "/query", selected).await;
    assert!(status.is_success(), "{status}: {body}");
    assert_eq!(body, json!([]));
}

#[tokio::test]
#[ignore = "requires Postgres"]
async fn artifact_summary_rejects_invalid_requests() {
    let f = Fixture::new().await;
    let id = Uuid::new_v4();
    let home = f.home;
    let current = json!({"artifact":"current","#h":[home],"#d":[id]});
    let history = json!({"artifact":"history","#h":[home],"#d":[id]});
    let invalid = [
        ("/count", json!({"artifact":"summary","query":current})),
        (
            "/query",
            json!({"artifact":"summary","query":{"artifact":"current","limit":101}}),
        ),
        (
            "/query",
            json!({"artifact":"summary","query":current,"extra":true}),
        ),
        (
            "/query",
            json!({"artifact":"summary","query":{"artifact":"history","#d":[id]}}),
        ),
        (
            "/query",
            json!({"artifact":"summary","query":{"artifact":"history","#h":[home,f.private],"#d":[id]}}),
        ),
        (
            "/query",
            json!({"artifact":"summary","query":{"artifact":"history","#h":[home],"#d":[id.simple().to_string()]}}),
        ),
        (
            "/query",
            json!({"artifact":"summary","query":{"artifact":"history","#h":[home],"#d":[id],"offset":1}}),
        ),
        (
            "/query",
            json!({"artifact":"summary","query":current,"cursor":"invalid"}),
        ),
        (
            "/query",
            json!({"artifact":"summary","query":history,"cursor":"invalid"}),
        ),
        (
            "/query",
            json!({"artifact":"summary","query":history,"cursor":format!("-1:{}", "0".repeat(64))}),
        ),
        (
            "/query",
            json!({"artifact":"summary","query":history,"bodyContains":"text"}),
        ),
        (
            "/query",
            json!({"artifact":"summary","query":{"artifact":"current","#d":[id]},"bodyContains":"text"}),
        ),
    ];
    for (path, filter) in invalid {
        let (status, body) = f.request(path, json!([&filter])).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path} {filter}: {body}");
    }
}

#[tokio::test]
#[ignore = "requires Postgres"]
async fn artifact_summary_requires_one_nonempty_bounded_preview() {
    let f = Fixture::new().await;
    let bounded = "é".repeat(256);
    let oversized = "é".repeat(257);
    let cases = [
        (vec![vec!["preview", bounded.as_str(), ""]], json!(bounded)),
        (vec![vec!["preview", "", ""]], Value::Null),
        (vec![vec!["preview", oversized.as_str(), ""]], Value::Null),
        (
            vec![vec!["preview", "First", ""], vec!["preview", "Second", ""]],
            Value::Null,
        ),
        (vec![vec!["preview", "Text"]], Value::Null),
        (vec![vec!["preview", "Text", "", "extra"]], Value::Null),
    ];
    for (preview_tags, expected) in cases {
        let id = Uuid::new_v4();
        let tags = [
            Tag::parse(["ar", "1"]).unwrap(),
            Tag::parse(["d", &id.to_string()]).unwrap(),
            Tag::parse(["h", &f.home.to_string()]).unwrap(),
            Tag::parse(["type", "sample.doc"]).unwrap(),
            Tag::parse(["op", "create"]).unwrap(),
            Tag::parse(["title", "A document"]).unwrap(),
        ];
        let revision = EventBuilder::new(Kind::Custom(45010), "A document body")
            .tags(
                tags.into_iter()
                    .chain(preview_tags.into_iter().map(|tag| Tag::parse(tag).unwrap())),
            )
            .sign_with_keys(&f.owner)
            .unwrap();
        f.publish(&revision).await;
        let filter = json!([{"artifact":"summary","query":{"artifact":"current","#d":[id]}}]);
        let (status, body) = f.request("/query", filter).await;
        assert!(status.is_success(), "{status}: {body}");
        assert_eq!(body["summaries"][0]["revision"], revision.id.to_hex());
        assert_eq!(body["summaries"][0]["preview"], expected);
    }
}

#[tokio::test]
#[ignore = "requires Postgres"]
async fn artifact_summary_omits_a_preview_carried_forward_by_an_older_editor() {
    let f = Fixture::new().await;
    let id = Uuid::new_v4();
    let id_tag = id.to_string();
    let home = f.home.to_string();
    let revision = |content: &str, previous: Option<&Event>, preview: Tag| {
        let mut tags = vec![
            Tag::parse(["ar", "1"]).unwrap(),
            Tag::parse(["d", &id_tag]).unwrap(),
            Tag::parse(["h", &home]).unwrap(),
            Tag::parse(["type", "sample.doc"]).unwrap(),
            Tag::parse(["title", "Field notes"]).unwrap(),
            preview,
        ];
        if let Some(previous) = previous {
            tags.push(Tag::parse(["op", "update"]).unwrap());
            tags.push(Tag::parse(["prev", &previous.id.to_hex()]).unwrap());
        } else {
            tags.push(Tag::parse(["op", "create"]).unwrap());
        }
        EventBuilder::new(Kind::Custom(45010), content)
            .tags(tags)
            .sign_with_keys(&f.owner)
            .unwrap()
    };
    let original_preview = Tag::parse(["preview", "Meet at the gate", ""]).unwrap();
    let original = revision("Meet at the gate", None, original_preview.clone());
    let older_edit = revision("Meet by the river", Some(&original), original_preview);
    let refreshed_preview =
        Tag::parse(["preview", "Meet at the bridge", &older_edit.id.to_hex()]).unwrap();
    let newer_edit = revision("Meet at the bridge", Some(&older_edit), refreshed_preview);
    let filter = json!([{"artifact":"summary","query":{"artifact":"current","#d":[id]}}]);
    for (event, expected) in [
        (original, json!("Meet at the gate")),
        (older_edit, Value::Null),
        (newer_edit, json!("Meet at the bridge")),
    ] {
        f.publish(&event).await;
        let (status, body) = f.request("/query", filter.clone()).await;
        assert!(status.is_success(), "{status}: {body}");
        assert_eq!(body["summaries"][0]["revision"], event.id.to_hex());
        assert_eq!(body["summaries"][0]["preview"], expected);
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
            f.state
                .db
                .insert_event(Scope::Home(f.community), e)
                .await
                .unwrap();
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
            .insert_event(Scope::Channel(f.community, f.home), &event)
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
        &f.owner.public_key().to_bytes(),
        None,
        &f.state,
        f.community,
    )
    .await;
    let replay = f
        .state
        .db
        .query_events(query.scope(), &query)
        .await
        .unwrap();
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

#[path = "artifact_postgres_tests/sync_postgres_tests.rs"]
mod sync_postgres_tests;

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

    let first = change("A", Some(&root), now - 3);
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

    // A non-member learns only that the id is held; a member, that a
    // project takes no other form (§6.15).
    let held_by_file = format!("invalid: {}", buzz_db::channel::CHANNEL_ID_HELD_BY_FILE);
    for (held, expected) in [
        (
            sign(&f.peer, 30850, vec![vec!["d".into(), d.clone()]], now),
            held_by_file.as_str(),
        ),
        (
            sign(
                &f.owner,
                30851,
                vec![vec!["d".into(), d.clone()], vec!["h".into(), home.clone()]],
                now,
            ),
            "form-mismatch: a convert never changes who reads a file",
        ),
    ] {
        let (status, body) = f.try_publish(&held).await;
        assert_eq!(status, axum::http::StatusCode::BAD_REQUEST, "{body}");
        assert_ne!(body["accepted"], true, "{body}");
        assert!(body.to_string().contains(expected), "{body}");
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

/// Estiva: a list whose field read the database cancels at its statement
/// deadline answers the relay's 503 `query timed out`, as every other bridge
/// read does, never a 500. On 8 Dec 2026 lists failed with 500s after ~120 s
/// for ten minutes after a deploy (Sentry RELAY-4, RELAY-5).
/// Mutation: map `newest_changes`' error with `internal_error` again → RED
/// (500).
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_field_read_past_its_deadline_answers_query_timed_out() {
    let f = Fixture::new().await;
    // Only the request under test goes through a relay whose reads have a
    // 300 ms deadline; the setup runs without one.
    let base = crate::test_support::database_url();
    let sep = if base.contains('?') { '&' } else { '?' };
    let hurried = super::postgres_tests::bridge_handler_test_state_on(&format!(
        "{base}{sep}options=-c%20statement_timeout%3D300"
    ))
    .await
    .expect("Postgres and Redis");
    hurried
        .field_heads_ready
        .store(true, std::sync::atomic::Ordering::Release);
    let d = Uuid::new_v4().to_string();
    let root = EventBuilder::new(Kind::Custom(30850), "")
        .tags(
            [
                vec!["d".to_owned(), d.clone()],
                vec!["title".into(), "P".into()],
                vec!["h".into(), f.home.to_string()],
            ]
            .into_iter()
            .map(|t| Tag::parse(t).unwrap()),
        )
        .sign_with_keys(&f.owner)
        .unwrap();
    f.publish(&root).await;
    let list = json!([{"fields": "newest", "kinds": [30850], "#d": [d]}]);
    let (status, body) = f
        .request_through(hurried.clone(), &f.owner, "/query", list.clone())
        .await;
    assert!(status.is_success(), "{status}: {body}");

    // The kept heads are what a list reads once the backfill is done; held
    // locked (briefly: a parallel test's change write waits on it), the read
    // waits past its deadline and is cancelled.
    let mut lock = f.pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE file_field_heads IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *lock)
        .await
        .unwrap();
    let (status, body) = f.request_through(hurried, &f.owner, "/query", list).await;
    lock.rollback().await.unwrap();
    assert_eq!(
        status,
        axum::http::StatusCode::SERVICE_UNAVAILABLE,
        "{body}"
    );
    assert_eq!(body["error"], crate::api::QUERY_TIMED_OUT, "{body}");
}

/// Estiva: opening a file (`"text": true` beside `#d`, SPEC §6.13, C40) reads
/// its first record, one change per field and exactly one text, the current
/// one, however many saves it had; never without `#d`; and to someone who
/// cannot read its home, no text, though the record is stored workspace-wide.
/// Mutation: add the text's change whether or not it was asked for → RED (the
/// plain list carries text). The home check is backed by the re-entered read:
/// a change filed in the private Folder never reaches the peer either way.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn opening_a_file_reads_one_text_only_for_readers_of_its_home() {
    let f = Fixture::new().await;
    let d = Uuid::new_v4().to_string();
    let folder = f.private.to_string();
    let now = nostr::Timestamp::now().as_secs();
    let root = signed(
        &f.owner,
        30850,
        vec![
            tag_of(&["d", &d]),
            tag_of(&["name", "Atlas"]),
            tag_of(&["buzz-channel", &folder]),
        ],
        "",
        now - 100,
    );
    f.store_from_before_the_rule(&root).await;
    let a = format!("30850:{}:{d}", f.owner.public_key().to_hex());
    let change = |field: &str, value: &str, prev: &Event, at: u64| {
        signed(
            &f.owner,
            1851,
            vec![
                tag_of(&["a", &a]),
                tag_of(&["O", &d]),
                tag_of(&["field", field]),
                tag_of(&["value", value]),
                tag_of(&["h", &folder]),
                tag_of(&["prev", &prev.id.to_hex()]),
            ],
            "",
            at,
        )
    };
    let title = change("title", "Atlas plan", &root, now - 90);
    f.publish(&title).await;
    let mut text = root.clone();
    for i in 0..40 {
        text = change(
            buzz_core::fields::TEXT_FIELD,
            &format!("save {i}"),
            &text,
            now - 80 + i,
        );
        f.publish(&text).await;
    }
    let open = json!([{"fields": "newest", "kinds": [30850], "#d": [d], "text": true}]);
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

    let (status, body) = f.request("/query", open.clone()).await;
    assert!(status.is_success(), "{body}");
    let mut expected = vec![root.id.to_hex(), title.id.to_hex(), text.id.to_hex()];
    expected.sort();
    assert_eq!(ids(&body), expected, "one change per field, one text");

    let (_, body) = f
        .request(
            "/query",
            json!([{"fields": "newest", "kinds": [30850], "#d": [d]}]),
        )
        .await;
    let mut expected = vec![root.id.to_hex(), title.id.to_hex()];
    expected.sort();
    assert_eq!(ids(&body), expected, "a list carries no text");

    let (status, body) = f
        .request(
            "/query",
            json!([{"fields": "newest", "kinds": [30850], "text": true}]),
        )
        .await;
    assert_eq!(status, axum::http::StatusCode::BAD_REQUEST, "{body}");

    // Stored workspace-wide, so the peer reads the record; its home is the
    // private Folder, so the peer gets no text.
    let (status, body) = f.request_as(&f.peer, "/query", open).await;
    assert!(status.is_success(), "{body}");
    assert_eq!(
        ids(&body),
        vec![root.id.to_hex()],
        "home unreadable: {body}"
    );

    // A file whose text was never changed opens with none: its seed is it.
    let d2 = Uuid::new_v4().to_string();
    let untouched = signed(
        &f.owner,
        30850,
        vec![tag_of(&["d", &d2]), tag_of(&["h", &folder])],
        "",
        now - 10,
    );
    f.publish(&untouched).await;
    let (_, body) = f
        .request(
            "/query",
            json!([{"fields": "newest", "kinds": [30850], "#d": [d2], "text": true}]),
        )
        .await;
    assert_eq!(ids(&body), vec![untouched.id.to_hex()]);
}

/// Estiva: the times read (`"fields": "times"`, SPEC §6.13) answers, for the
/// files a filter picks (a project's issues by `#a`), when each field last
/// changed and the fields each current change sets, the text's time without
/// its words; a deleted file is answered with its `deleted` change; nobody
/// gets a time whose event they could not read: the peer outside the private
/// Folder gets no issue, and of the workspace-wide project no change at all.
/// Mutation: ask `current_changes` for no file's text → RED (the owner gets
/// no text time); answer the changes without the reader's `ReadScope` (in
/// `admitted_changes`, keep every row) → RED (the peer gets the project's
/// changes).
#[tokio::test]
#[ignore = "requires Postgres"]
async fn the_times_read_answers_when_each_field_changed_to_its_readers_only() {
    let f = Fixture::new().await;
    let folder = f.private.to_string();
    let now = nostr::Timestamp::now().as_secs();
    let owner = f.owner.public_key().to_hex();
    let project_d = Uuid::new_v4().to_string();
    let project = signed(
        &f.owner,
        30850,
        vec![
            tag_of(&["d", &project_d]),
            tag_of(&["buzz-channel", &folder]),
        ],
        "",
        now - 100,
    );
    f.store_from_before_the_rule(&project).await;
    let project_a = format!("30850:{owner}:{project_d}");
    let issue_d = Uuid::new_v4().to_string();
    let issue = signed(
        &f.owner,
        30851,
        vec![
            tag_of(&["d", &issue_d]),
            tag_of(&["a", &project_a]),
            tag_of(&["h", &folder]),
        ],
        "the first words of a long issue",
        now - 90,
    );
    // An issue from before the close, with its text in its first record.
    f.state
        .db
        .replace_parameterized_event_with_status(
            buzz_db::Scope::channel_or_home(f.community, Some(f.private)),
            &issue,
            &issue_d,
        )
        .await
        .unwrap();
    let change = |a: &str, d: &str, field: &str, value: &str, prev: &Event, at: u64| {
        signed(
            &f.owner,
            1851,
            vec![
                tag_of(&["a", a]),
                tag_of(&["O", d]),
                tag_of(&["field", field]),
                tag_of(&["value", value]),
                tag_of(&["h", &folder]),
                tag_of(&["prev", &prev.id.to_hex()]),
            ],
            "",
            at,
        )
    };
    let issue_a = format!("30851:{owner}:{issue_d}");
    let status = change(&issue_a, &issue_d, "status", "started", &issue, now - 80);
    let text = change(
        &issue_a,
        &issue_d,
        buzz_core::fields::TEXT_FIELD,
        "a whole new text",
        &issue,
        now - 70,
    );
    let title = change(&project_a, &project_d, "title", "Atlas", &project, now - 60);
    let project_text = change(
        &project_a,
        &project_d,
        buzz_core::fields::TEXT_FIELD,
        "the plan",
        &project,
        now - 50,
    );
    for event in [&status, &text, &title, &project_text] {
        f.publish(event).await;
    }
    let under = json!([{"fields": "times", "kinds": [30851], "#a": [project_a.clone()]}]);
    let of_project = json!([{"fields": "times", "kinds": [30850], "#d": [project_d.clone()]}]);
    let changed = |file: &Value| -> Vec<(String, Vec<String>)> {
        file["changes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| {
                let mut names: Vec<String> = c["fields"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|n| n.as_str().unwrap().to_owned())
                    .collect();
                names.sort();
                (c["id"].as_str().unwrap().to_owned(), names)
            })
            .collect()
    };

    let (status_code, body) = f.request("/query", under.clone()).await;
    assert!(status_code.is_success(), "{body}");
    let files = body["times"].as_array().unwrap();
    assert_eq!(files.len(), 1, "{body}");
    assert_eq!(files[0]["a"], issue_a);
    assert_eq!(files[0]["under"], project_a);
    assert_eq!(files[0]["h"], folder);
    assert_eq!(files[0]["created_at"], now - 90);
    assert_eq!(
        changed(&files[0]),
        vec![
            (text.id.to_hex(), vec!["description".to_owned()]),
            (status.id.to_hex(), vec!["status".to_owned()]),
        ],
        "newest first, the text's time included"
    );
    assert!(!body.to_string().contains("a whole new text"), "{body}");
    assert!(!body.to_string().contains("first words"), "{body}");
    assert!(!body.to_string().contains("\"sig\""), "{body}");

    let (_, body) = f.request_as(&f.peer, "/query", under.clone()).await;
    assert_eq!(body["times"], json!([]), "the peer reads no issue: {body}");

    let (_, body) = f.request("/query", of_project.clone()).await;
    assert_eq!(
        changed(&body["times"][0]),
        vec![
            (project_text.id.to_hex(), vec!["description".to_owned()]),
            (title.id.to_hex(), vec!["title".to_owned()]),
        ]
    );
    // Stored workspace-wide, so the peer reads the record; its changes are
    // filed in the private Folder and its home is that Folder: no time at all.
    let (_, body) = f.request_as(&f.peer, "/query", of_project).await;
    assert_eq!(body["times"][0]["a"], project_a, "{body}");
    assert_eq!(body["times"][0]["changes"], json!([]), "{body}");

    let deleted = change(
        &issue_a,
        &issue_d,
        buzz_core::fields::DELETED_FIELD,
        "true",
        &issue,
        now - 40,
    );
    f.publish(&deleted).await;
    let (_, body) = f.request("/query", under).await;
    let files = body["times"].as_array().unwrap();
    assert_eq!(files.len(), 1, "a deleted file is still answered: {body}");
    assert_eq!(files[0]["changes"][0]["id"], deleted.id.to_hex());
    assert_eq!(files[0]["changes"][0]["fields"], json!(["deleted"]));
}

/// Estiva: a change stored outside any team is everyone's to read, as a plain
/// read of it by id is: the list read answers its event and the times read its
/// time, to someone who shares no private team with its author.
/// Mutation: in `change_in_scope`, refuse a row with no team → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_change_outside_any_team_is_answered_to_everyone() {
    let f = Fixture::new().await;
    let now = nostr::Timestamp::now().as_secs();
    let d = Uuid::new_v4().to_string();
    let project = signed(&f.owner, 30850, vec![tag_of(&["d", &d])], "", now - 100);
    f.store_from_before_the_rule(&project).await;
    let address = format!("30850:{}:{d}", f.owner.public_key().to_hex());
    let title = signed(
        &f.owner,
        1851,
        vec![
            tag_of(&["a", &address]),
            tag_of(&["O", &d]),
            tag_of(&["field", "title"]),
            tag_of(&["value", "Atlas"]),
            tag_of(&["prev", &project.id.to_hex()]),
        ],
        "",
        now - 60,
    );
    let tags: Vec<Vec<String>> = title.tags.iter().map(|t| t.as_slice().to_vec()).collect();
    let change = buzz_core::fields::parse_change(&title.id.to_hex(), (now - 60) as i64, &tags)
        .unwrap()
        .unwrap();
    // Past ingest, which files a change in its file's team.
    let (_, status) = f
        .state
        .db
        .insert_change_checked(f.community, &title, &change, None, None, true)
        .await
        .unwrap();
    assert_eq!(status, buzz_db::fields::ChangeWriteStatus::Inserted);

    let list = json!([{"fields": "newest", "kinds": [30850], "#d": [d.clone()]}]);
    let times = json!([{"fields": "times", "kinds": [30850], "#d": [d]}]);
    for reader in [&f.owner, &f.peer] {
        let (_, body) = f.request_as(reader, "/query", list.clone()).await;
        assert_eq!(body, json!([project, title]), "{body}");
        let (_, body) = f.request_as(reader, "/query", times.clone()).await;
        assert_eq!(
            body["times"][0]["changes"],
            json!([{"id": title.id.to_hex(), "created_at": now - 60, "fields": ["title"]}]),
            "{body}"
        );
    }
}

/// Estiva: the list read with `search` (SPEC §6.13) answers the signed records
/// and, beside them, a match per file in rank order, with the words around a
/// text match; someone who cannot read the project's home finds nothing; a
/// kind that is no file's is refused, not answered empty.
/// Mutation: answer from the index without checking the reader's homes →
/// RED (the peer finds the private project).
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_search_answers_records_and_matches_only_to_readers_of_the_home() {
    let f = Fixture::new().await;
    let d = Uuid::new_v4().to_string();
    let folder = f.private.to_string();
    let now = nostr::Timestamp::now().as_secs();
    let root = signed(
        &f.owner,
        30850,
        vec![
            tag_of(&["d", &d]),
            tag_of(&["name", "Atlas plan"]),
            tag_of(&["h", &folder]),
        ],
        "",
        now - 10,
    );
    f.publish(&root).await;
    let a = format!("30850:{}:{d}", f.owner.public_key().to_hex());
    let doc = json!({"type": "doc", "content": [{"type": "paragraph", "id": "p1",
        "content": [{"type": "text", "text": "the rollout of zanzibarquux starts in May"}]}]})
    .to_string();
    let text = signed(
        &f.owner,
        1851,
        vec![
            tag_of(&["a", &a]),
            tag_of(&["O", &d]),
            tag_of(&["field", buzz_core::fields::TEXT_FIELD]),
            tag_of(&["value", &doc]),
            tag_of(&["h", &folder]),
            tag_of(&["content-format", "estiva-blocks-1"]),
            tag_of(&["prev", &root.id.to_hex()]),
        ],
        "",
        now - 5,
    );
    f.publish(&text).await;
    let search = |typed: &str| json!([{"fields": "newest", "kinds": [30850], "search": typed}]);

    // Before the backfill has finished, a row may be stale: no answer from it.
    let (status, body) = f.request("/query", search("zanzib")).await;
    assert_eq!(
        status,
        axum::http::StatusCode::SERVICE_UNAVAILABLE,
        "{body}"
    );
    f.state.file_search_ready.mark("osnova.project");

    let (status, body) = f.request("/query", search("zanzib")).await;
    assert!(status.is_success(), "{body}");
    let ids: Vec<&str> = body["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        ids,
        vec![root.id.to_hex().as_str()],
        "the root, no text-only change"
    );
    let matches = body["matches"].as_array().unwrap();
    assert_eq!(matches.len(), 1, "{body}");
    assert_eq!(matches[0]["a"], a);
    assert_eq!(matches[0]["match"]["fields"], json!(["text"]));
    assert!(
        matches[0]["match"]["around"]
            .as_str()
            .is_some_and(|w| w.contains("zanzibarquux")),
        "{body}"
    );

    let (status, body) = f.request_as(&f.peer, "/query", search("zanzib")).await;
    assert!(status.is_success(), "{body}");
    assert_eq!(
        body,
        json!({"events": [], "matches": []}),
        "outside the home"
    );
    let (_, body) = f.request_as(&f.peer, "/query", search("atlas")).await;
    assert_eq!(
        body,
        json!({"events": [], "matches": []}),
        "not by title either"
    );

    // A root filed by `buzz-channel` is stored workspace-wide, so a plain read
    // returns it to the peer; its home is still the private Folder, and only
    // the home check keeps the peer from finding it by its words.
    let d2 = Uuid::new_v4().to_string();
    let wide = signed(
        &f.owner,
        30850,
        vec![
            tag_of(&["d", &d2]),
            tag_of(&["name", "Quokka budget"]),
            tag_of(&["buzz-channel", &folder]),
        ],
        "",
        now - 9,
    );
    f.store_from_before_the_rule(&wide).await;
    let (_, body) = f
        .request_as(&f.peer, "/query", json!([{"kinds": [30850], "#d": [d2]}]))
        .await;
    assert_eq!(body.as_array().map(Vec::len), Some(1), "readable: {body}");
    let (_, body) = f.request_as(&f.peer, "/query", search("quokka")).await;
    assert_eq!(
        body,
        json!({"events": [], "matches": []}),
        "home unreadable"
    );
    let (_, body) = f.request("/query", search("quokka")).await;
    assert_eq!(body["matches"].as_array().map(Vec::len), Some(1), "{body}");

    // A kind that is no file's is refused, never answered empty; every file
    // kind is indexed since highlights are (HIGH-4), and issues and highlights,
    // not yet filled (only projects are marked here), are asked to wait.
    let (status, body) = f
        .request(
            "/query",
            json!([{"fields": "newest", "kinds": [1], "search": "zanzib"}]),
        )
        .await;
    assert_eq!(status, axum::http::StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body.to_string().contains("kinds must be file kinds"),
        "{body}"
    );
    for kinds in [json!([30851]), json!([30852]), json!([30850, 30851])] {
        let (status, body) = f
            .request(
                "/query",
                json!([{"fields": "newest", "kinds": kinds, "search": "zanzib"}]),
            )
            .await;
        assert_eq!(
            status,
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            "{kinds}: {body}"
        );
    }
    let (_, body) = f.request("/query", search("zqxj")).await;
    assert_eq!(
        body,
        json!({"events": [], "matches": []}),
        "a nonsense word"
    );
}

fn tag_of(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|p| (*p).to_owned()).collect()
}

fn signed(key: &Keys, kind: u16, tags: Vec<Vec<String>>, content: &str, at: u64) -> Event {
    EventBuilder::new(Kind::Custom(kind), content)
        .tags(tags.into_iter().map(|t| Tag::parse(t).unwrap()))
        // A person joins and sets their own level: the `p` names the signer.
        .allow_self_tagging()
        .custom_created_at(nostr::Timestamp::from(at))
        .sign_with_keys(key)
        .unwrap()
}

impl Fixture {
    /// An open stream the owner owns.
    async fn folder(&self) -> Uuid {
        let id = Uuid::new_v4();
        sqlx::query("INSERT INTO channels(community_id,id,name,visibility,channel_type,created_by) VALUES($1,$2,$2::text,'open','stream',$3)")
            .bind(self.community.as_uuid()).bind(id).bind(self.owner.public_key().as_bytes().as_slice()).execute(&self.pool).await.unwrap();
        sqlx::query("INSERT INTO channel_members(community_id,channel_id,pubkey,role) VALUES($1,$2,$3,'owner')")
            .bind(self.community.as_uuid()).bind(id).bind(self.owner.public_key().as_bytes().as_slice()).execute(&self.pool).await.unwrap();
        id
    }

    fn tenant(&self) -> buzz_core::tenant::TenantContext {
        buzz_core::tenant::TenantContext::resolved(self.community, self.host.clone())
    }

    /// The tags of the newest relay-signed `kind:39000` of `folder`, in this
    /// fixture's workspace or in `community`.
    async fn signed_metadata_in(
        &self,
        community: buzz_core::CommunityId,
        folder: Uuid,
    ) -> Vec<Vec<String>> {
        let meta = self
            .state
            .db
            .query_events(
                buzz_db::Scope::Community(community),
                &buzz_db::event::EventQuery {
                    kinds: Some(vec![39000]),
                    d_tag: Some(folder.to_string()),
                    limit: Some(1),
                    ..buzz_db::event::EventQuery::for_community(community)
                },
            )
            .await
            .unwrap();
        let event = &meta.first().expect("a signed kind:39000").event;
        assert_eq!(event.pubkey, self.state.relay_keypair.public_key());
        event.tags.iter().map(|t| t.as_slice().to_vec()).collect()
    }

    async fn signed_metadata(&self, folder: Uuid) -> Vec<Vec<String>> {
        self.signed_metadata_in(self.community, folder).await
    }
}

/// Estiva: the operator names an older workspace's Company Folder once
/// (`BUZZ_COMPANY_FOLDER`): only a Folder with its relay-signed 30890 is
/// marked, the mark never moves, and its 39000 is signed with the mark. A new
/// workspace is born with a marked Folder that has its 39000 and 30890.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn the_company_folder_is_marked_once_and_born_with_a_workspace() {
    use crate::handlers::company_folder::{announce_new_company_folder, mark_company_folder};
    use buzz_db::company_folder::CompanyMark;
    let f = Fixture::new().await;
    let tenant = f.tenant();
    let hq = f.folder().await;
    assert_eq!(
        mark_company_folder(&f.state, &tenant, hq).await.unwrap(),
        CompanyMark::Ineligible,
        "no kind:30890 yet"
    );
    crate::handlers::side_effects::emit_folder_state(&tenant, &f.state, hq, &[], None)
        .await
        .unwrap();
    assert_eq!(
        mark_company_folder(&f.state, &tenant, hq).await.unwrap(),
        CompanyMark::Marked
    );
    assert!(f.signed_metadata(hq).await.contains(&tag_of(&["company"])));
    assert_eq!(
        mark_company_folder(&f.state, &tenant, hq).await.unwrap(),
        CompanyMark::Kept
    );
    crate::handlers::side_effects::emit_folder_state(&tenant, &f.state, f.home, &[], None)
        .await
        .unwrap();
    assert_eq!(
        mark_company_folder(&f.state, &tenant, f.home)
            .await
            .unwrap(),
        CompanyMark::Elsewhere(hq)
    );

    let host = format!("company-new-{}.local", Uuid::new_v4());
    let owner = Keys::generate();
    let write = f
        .state
        .db
        .create_community_with_owner(
            buzz_db::Scope::Fleet,
            &host,
            &owner.public_key().to_hex(),
            &f.state.relay_keypair,
        )
        .await
        .unwrap();
    let buzz_db::CreateCommunityWithOwnerResult::Created(created) = write.outcome else {
        panic!("a new workspace");
    };
    let born = buzz_core::tenant::TenantContext::resolved(created.id, host);
    announce_new_company_folder(&f.state, &born).await.unwrap();
    let folder = f
        .state
        .db
        .company_folder(created.id)
        .await
        .unwrap()
        .expect("born with one");
    let tags = f.signed_metadata_in(created.id, folder).await;
    assert!(tags.contains(&tag_of(&["company"])), "{tags:?}");
    assert!(tags.contains(&tag_of(&["public"])), "{tags:?}");
    assert!(
        crate::handlers::side_effects::load_folder_state(&born, &f.state, folder)
            .await
            .is_some(),
        "born with its kind:30890"
    );
}

/// Estiva: the Company Folder (SPEC §3.4) through ingest. A delete, an archive
/// (by 9002, by a TTL, by a 1851 in either form) are refused, naming the
/// Company Folder, and a make-private is refused naming the Company Folder
/// before its state is signed, and after it because a team keeps its
/// visibility (since PRI-2); the same on another Folder lands. A
/// rename lands and its relay-signed 39000 keeps the mark. A client's mark, on
/// any Folder with any value, is refused. Mutation: drop the `channel.company`
/// guard in validate_admin_event → RED (the 9008 lands); drop
/// company_folder_archive_refusal → RED (the 1851 lands).
#[tokio::test]
#[ignore = "requires Postgres"]
async fn the_company_folder_is_kept_and_only_the_relay_marks_it() {
    let f = Fixture::new().await;
    assert_eq!(
        f.state
            .db
            .mark_company_folder(f.community, f.home)
            .await
            .unwrap(),
        buzz_db::company_folder::CompanyMark::Marked
    );
    // Before its state is signed, a team's own visibility rule does not hold
    // it yet: only the Company team's rule keeps it open.
    let (_, body) = f
        .try_publish(&signed(
            &f.owner,
            9002,
            vec![
                tag_of(&["h", &f.home.to_string()]),
                tag_of(&["visibility", "private"]),
            ],
            "",
            nostr::Timestamp::now().as_secs(),
        ))
        .await;
    assert!(
        body.to_string()
            .contains("invalid: company-team-kept: the Company team is kept for good"),
        "{body}"
    );
    // Marked, but its state never signed (a start that failed midway): the
    // next start signs its 39000 and its 30890 instead of calling it
    // ineligible.
    assert_eq!(
        crate::handlers::company_folder::mark_company_folder(&f.state, &f.tenant(), f.home)
            .await
            .unwrap(),
        buzz_db::company_folder::CompanyMark::Kept
    );
    assert!(
        crate::handlers::side_effects::load_folder_state(&f.tenant(), &f.state, f.home)
            .await
            .is_some(),
        "its kind:30890 signed"
    );
    let now = nostr::Timestamp::now().as_secs();
    let t = tag_of;
    let sign = |kind: u16, tags: Vec<Vec<String>>| signed(&f.owner, kind, tags, "", now);
    let relay = f.state.relay_keypair.public_key().to_hex();
    let address = |h: &str| format!("39000:{relay}:{h}");
    // Each leaves the Folder open, then the archive, then the delete.
    let unkeep = |folder: Uuid| {
        let h = folder.to_string();
        let a = address(&h);
        vec![
            sign(9002, vec![t(&["h", &h]), t(&["ttl", "3600"])]),
            sign(9002, vec![t(&["h", &h]), t(&["visibility", "private"])]),
            sign(
                1851,
                vec![
                    t(&["a", &a]),
                    t(&["field", "archived"]),
                    t(&["value", "true"]),
                    t(&["h", &h]),
                ],
            ),
            sign(
                1851,
                vec![t(&["a", &a]), t(&["set", "archived", "yes"]), t(&["h", &h])],
            ),
            sign(9002, vec![t(&["h", &h]), t(&["archived", "true"])]),
            sign(9008, vec![t(&["h", &h])]),
        ]
    };
    // The groups archived flag is refused on any team, the Company team's
    // included, before the Company team's own rule (TEA-9).
    for event in unkeep(f.home) {
        let (status, body) = f.try_publish(&event).await;
        assert_ne!(body["accepted"], true, "kind {}: {body}", event.kind);
        let flag = event.kind.as_u16() == 9002
            && event
                .tags
                .iter()
                .any(|t| t.kind().to_string() == "archived");
        let private = event.kind.as_u16() == 9002
            && event
                .tags
                .iter()
                .any(|t| t.kind().to_string() == "visibility");
        let want = if flag {
            "invalid: archive-by-field: a team is archived by its archived field"
        } else if private {
            // A team keeps its visibility since PRI-2 (a plain group, as in
            // the controls below, may still change it), so the Company team's
            // make-private is refused by that rule before its own.
            "invalid: visibility-kept: an open team stays open"
        } else {
            "invalid: company-team-kept: the Company team is kept for good"
        };
        assert!(
            body.to_string().contains(want),
            "kind {} {status}: {body}",
            event.kind
        );
    }
    let h = f.home.to_string();
    f.publish(&sign(
        1851,
        vec![
            t(&["a", &address(&h)]),
            t(&["field", "archived"]),
            t(&["value", ""]),
            t(&["h", &h]),
        ],
    ))
    .await;
    // Controls: all but the delete on one Folder, the delete on an empty one
    // (an archived Folder refuses a 9008 for being archived).
    let mut controls = unkeep(f.folder().await);
    controls.pop();
    controls.extend(unkeep(f.folder().await).pop());
    for event in controls {
        f.publish(&event).await;
    }

    f.publish(&sign(9002, vec![t(&["h", &h]), t(&["name", "Estiva HQ"])]))
        .await;
    let tags = f.signed_metadata(f.home).await;
    assert!(tags.contains(&t(&["company"])), "{tags:?}");
    assert!(tags.contains(&t(&["name", "Estiva HQ"])), "{tags:?}");

    let other = Uuid::new_v4().to_string();
    for event in [
        sign(9002, vec![t(&["h", &h]), t(&["company"])]),
        sign(
            9002,
            vec![t(&["h", &h]), t(&["name", "x"]), t(&["company", "false"])],
        ),
        sign(
            9007,
            vec![t(&["h", &other]), t(&["name", "Second"]), t(&["company"])],
        ),
    ] {
        let (_, body) = f.try_publish(&event).await;
        assert_ne!(body["accepted"], true, "{body}");
        assert!(body.to_string().contains("company mark"), "{body}");
    }
    assert_eq!(
        f.state.db.company_folder(f.community).await.unwrap(),
        Some(f.home)
    );
}

/// Estiva: a named first record (`kind:30852`, SPEC §6.1) lands with one
/// non-base `k` and is refused in any other shape. It is
/// kept in order from its first event: a `member:<P>` change needs no `prev`,
/// a `title` change does, it is written once, and no kind:5 deletes it.
/// Mutation: drop KIND_NAMED_FILE from `FILE_KINDS` → RED (the title change
/// with no prev lands).
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_named_first_record_lands_and_is_kept_in_order() {
    let f = Fixture::new().await;
    let now = nostr::Timestamp::now().as_secs();
    let h = f.home.to_string();
    let t = tag_of;
    let sign = |kind: u16, tags: Vec<Vec<String>>, content: &str, at: u64| {
        signed(&f.owner, kind, tags, content, at)
    };
    let d = Uuid::new_v4().to_string();
    let first = |tags: Vec<Vec<String>>, content: &str, at: u64| {
        let mut all = vec![t(&["d", &d])];
        all.extend(tags);
        sign(30852, all, content, at)
    };
    // A second Folder the owner may write in: two `h`s must not authorize in
    // one and file in the other.
    let other = f.folder().await.to_string();
    for (tags, content, want) in [
        (vec![t(&["h", &h])], "", "exactly one k"),
        (
            vec![t(&["k", "a.b"]), t(&["k", "c.d"]), t(&["h", &h])],
            "",
            "exactly one k",
        ),
        (
            vec![t(&["k", "osnova.project"]), t(&["h", &h])],
            "",
            "its own kind",
        ),
        (
            vec![
                t(&["k", "acme.invoice"]),
                t(&["h", &h]),
                t(&["buzz-channel", &h]),
            ],
            "",
            "never buzz-channel",
        ),
        (
            vec![t(&["k", "acme.invoice"]), t(&["h", &h]), t(&["h", &other])],
            "",
            "exactly one h",
        ),
        (
            vec![t(&["k", "acme.invoice"]), t(&["h", &h])],
            "text",
            "content is empty",
        ),
    ] {
        let (_, body) = f.try_publish(&first(tags, content, now - 10)).await;
        assert_ne!(body["accepted"], true, "{body}");
        assert!(body.to_string().contains(want), "{want}: {body}");
    }
    let kept = |title: &str| {
        vec![
            t(&["k", "acme.invoice"]),
            t(&["h", &h]),
            t(&["set", "title", title]),
        ]
    };
    let root = first(kept("Invoice 1"), "", now - 10);
    f.publish(&root).await;
    let (_, body) = f.try_publish(&first(kept("Other"), "", now - 9)).await;
    assert_ne!(body["accepted"], true, "{body}");
    assert!(body.to_string().contains("written once"), "{body}");

    let address = format!("30852:{}:{d}", f.owner.public_key().to_hex());
    let change = |field: &str, prev: Option<&Event>, at: u64| {
        let mut tags = vec![
            t(&["a", &address]),
            t(&["O", &d]),
            t(&["h", &h]),
            t(&["field", field]),
            t(&["value", "v"]),
        ];
        if let Some(prev) = prev {
            tags.push(t(&["prev", &prev.id.to_hex()]));
        }
        if let Some(person) = field.strip_prefix("member:") {
            tags.push(t(&["p", person]));
        }
        sign(1851, tags, "", at)
    };
    let member = format!("member:{}", f.peer.public_key().to_hex());
    f.publish(&change(&member, None, now - 5)).await;
    let (_, body) = f.try_publish(&change("title", None, now - 4)).await;
    assert_ne!(body["accepted"], true, "{body}");
    assert!(
        body.to_string()
            .contains("names the change it follows in prev"),
        "{body}"
    );
    f.publish(&change("title", Some(&root), now - 3)).await;

    for named in [t(&["a", &address]), t(&["e", &root.id.to_hex()])] {
        let (_, body) = f.try_publish(&sign(5, vec![named], "", now - 2)).await;
        assert_ne!(body["accepted"], true, "{body}");
        assert!(body.to_string().contains("not kind 5"), "{body}");
    }

    // Another type on its id is a form (§6.15) only in a form's shape.
    let issue = sign(
        30851,
        vec![t(&["d", &d]), t(&["h", &h]), t(&["title", "I"])],
        "",
        now,
    );
    let (_, body) = f.try_publish(&issue).await;
    assert_ne!(body["accepted"], true, "one id, one file: {body}");
    assert!(body.to_string().contains("form-mismatch"), "{body}");
}

/// ISS-2, SPEC §6.13: with no switch (from the close), a new issue or project
/// carrying its text is refused `text-is-a-change`, an issue change with no
/// `prev` `requires-prev`, and a `kind:5` naming an issue `delete-by-field`,
/// in the words older agents match. A non-reader's `kind:5` on an issue it
/// wrote is refused as not found and deletes nothing, and an `a` is refused by
/// its kind alone.
/// Mutations: drop `refuses_text` → RED (text lands); drop the reader check
/// in `kind5_fence_refusal` → RED (the non-reader is told the code); return
/// `None` for a non-reader → RED (the issue is deleted).
#[tokio::test]
#[ignore = "requires Postgres"]
async fn issues_are_kept_in_order_with_no_switch() {
    let f = Fixture::new().await;
    let now = nostr::Timestamp::now().as_secs();
    let h = f.home.to_string();
    let t = tag_of;
    let issue = |key: &Keys, team: &str, extra: Vec<Vec<String>>, content: &str, at: u64| {
        let d = Uuid::new_v4().to_string();
        let mut tags = vec![t(&["d", &d]), t(&["title", "I"]), t(&["h", team])];
        tags.extend(extra);
        (d, signed(key, 30851, tags, content, at))
    };
    let refused =
        |body: &Value, starts: &str| body["accepted"] != true && body.to_string().contains(starts);

    // Text in a new first record: refused for an issue and a project alike.
    let (_, with_content) = issue(&f.owner, &h, vec![], "first text", now - 20);
    let (_, with_tag) = issue(&f.owner, &h, vec![t(&["description", "x"])], "", now - 20);
    let project = signed(
        &f.owner,
        30850,
        vec![
            t(&["d", &Uuid::new_v4().to_string()]),
            t(&["name", "P"]),
            t(&["buzz-channel", &h]),
            t(&["description", "x"]),
        ],
        "",
        now - 20,
    );
    for event in [&with_content, &with_tag, &project] {
        let (_, body) = f.try_publish(event).await;
        assert!(refused(&body, "invalid: text-is-a-change: "), "{body}");
    }

    // An issue without text lands; a change with no prev is refused, coded.
    let (d, root) = issue(&f.owner, &h, vec![], "", now - 19);
    f.publish(&root).await;
    let address = format!("30851:{}:{d}", f.owner.public_key().to_hex());
    let change = |prev: Option<&Event>, at: u64| {
        let mut tags = vec![
            t(&["a", &address]),
            t(&["O", &d]),
            t(&["h", &h]),
            t(&["field", "status"]),
            t(&["value", "done"]),
        ];
        if let Some(prev) = prev {
            tags.push(t(&["prev", &prev.id.to_hex()]));
        }
        signed(&f.owner, 1851, tags, "", at)
    };
    let (_, body) = f.try_publish(&change(None, now - 18)).await;
    assert!(
        refused(
            &body,
            "invalid: requires-prev: an issue change names the change it follows in prev; reload"
        ),
        "{body}"
    );
    f.publish(&change(Some(&root), now - 17)).await;

    // kind:5 on it, by its address and by its first record.
    for named in [t(&["a", &address]), t(&["e", &root.id.to_hex()])] {
        let (_, body) = f
            .try_publish(&signed(&f.owner, 5, vec![named], "", now - 16))
            .await;
        assert!(
            refused(
                &body,
                "invalid: delete-by-field: an issue is deleted by its deleted field, not kind 5"
            ),
            "{body}"
        );
    }

    // A non-reader of the private team, the issue's author, is refused as
    // for a target that is not there, and the issue stays.
    let (hidden_d, hidden) = issue(&f.peer, &f.private.to_string(), vec![], "", now - 15);
    f.state
        .db
        .replace_parameterized_event_with_status(
            buzz_db::Scope::channel_or_home(f.community, None),
            &hidden,
            &hidden_d,
        )
        .await
        .unwrap();
    // By its first record: told nothing of the file.
    let (_, body) = f
        .try_publish(&signed(
            &f.peer,
            5,
            vec![t(&["e", &hidden.id.to_hex()])],
            "",
            now - 14,
        ))
        .await;
    assert!(
        refused(&body, "deletion target not found or not deletable by you")
            && !body.to_string().contains("delete-by-field"),
        "{body}"
    );
    // By its address, an `a` is refused by its kind alone, stored or not,
    // so it tells nothing either; the deletion reads `030851` and `+30851`
    // as kind 30851, and each spelling is refused.
    for spelling in ["30851", "030851", "+30851"] {
        for d in [hidden_d.clone(), Uuid::new_v4().to_string()] {
            let address = format!("{spelling}:{}:{d}", f.peer.public_key().to_hex());
            let (_, body) = f
                .try_publish(&signed(&f.peer, 5, vec![t(&["a", &address])], "", now - 13))
                .await;
            assert!(
                refused(&body, "invalid: delete-by-field: an issue"),
                "{spelling}: {body}"
            );
        }
    }
    let (live,): (bool,) = sqlx::query_as("SELECT deleted_at IS NULL FROM events WHERE id = $1")
        .bind(hidden.id.as_bytes().as_slice())
        .fetch_one(&f.pool)
        .await
        .unwrap();
    assert!(live, "a non-reader's kind:5 deleted the issue");
}

/// TEA-7, SPEC §3.4: the relay keeps everyone in the company on the Company
/// team with commands it signs and stores, leaves a service off, takes off
/// whoever leaves the company, and refuses a leave, a removal or an
/// outsider's add there; a role change for someone in it still lands.
/// Mutations: drop the sync in `commit_membership_write` → RED (no 9000);
/// drop `NOT rm.service` → RED (the app key goes on); drop
/// `refuse_leaving_the_company_folder` → RED (the leave lands); drop the
/// outsider check in `validate_put_user` → RED (the outsider goes on).
#[tokio::test]
#[ignore = "requires Postgres"]
async fn everyone_in_the_company_is_on_the_company_team_and_stays() {
    let f = Fixture::new().await;
    // Marked, then its kind:30890 signed at the next start, so it is a team
    // that takes adds.
    f.state
        .db
        .mark_company_folder(f.community, f.home)
        .await
        .unwrap();
    assert_eq!(
        crate::handlers::company_folder::mark_company_folder(&f.state, &f.tenant(), f.home)
            .await
            .unwrap(),
        buzz_db::company_folder::CompanyMark::Kept
    );
    let keys = f.state.relay_keypair.clone();
    let relay = keys.public_key();
    let hex = |k: &Keys| k.public_key().to_hex();
    let roster = || async {
        let rows: Vec<Vec<u8>> = sqlx::query_scalar(
            "SELECT pubkey FROM channel_members WHERE community_id = $1 AND channel_id = $2 \
             AND removed_at IS NULL ORDER BY pubkey",
        )
        .bind(f.community.as_uuid())
        .bind(f.home)
        .fetch_all(&f.pool)
        .await
        .unwrap();
        rows.into_iter().map(hex::encode).collect::<Vec<_>>()
    };
    let command = |stored: &buzz_core::StoredEvent, kind: u16, who: &str| {
        assert_eq!(stored.event.kind.as_u16(), kind);
        assert_eq!(stored.event.pubkey, relay, "signed by the relay");
        assert_eq!(
            stored.channel_id,
            Some(f.home),
            "stored on the Company team"
        );
        let tags: Vec<Vec<String>> = stored
            .event
            .tags
            .iter()
            .map(|t| t.as_slice().to_vec())
            .collect();
        assert!(
            tags.contains(&vec!["h".into(), f.home.to_string()]),
            "{tags:?}"
        );
        assert!(
            tags.contains(&vec!["p".into(), who.to_string()]),
            "{tags:?}"
        );
    };

    // The owner is let in: already on the team, nothing to add.
    let write = f
        .state
        .db
        .add_relay_member(
            buzz_db::Scope::Home(f.community),
            &hex(&f.owner),
            "admin",
            None,
            &keys,
        )
        .await
        .unwrap();
    assert!(write.company.is_empty(), "{:?}", write.company);

    // A person is let in: the relay puts them on with a stored 9000.
    let write = f
        .state
        .db
        .add_relay_member(
            buzz_db::Scope::Home(f.community),
            &hex(&f.peer),
            "member",
            None,
            &keys,
        )
        .await
        .unwrap();
    assert_eq!(write.company.len(), 1);
    command(&write.company[0], 9000, &hex(&f.peer));
    crate::handlers::side_effects::fan_out_company_roster(&f.tenant(), &f.state, write.company)
        .await;

    // An app's key is let in as a service: it may write, and is on no team;
    // the workspace roster says so in a fourth element.
    let app = Keys::generate();
    let write = f
        .state
        .db
        .admit_relay_member(f.community, &hex(&app), "member", true, None, &keys)
        .await
        .unwrap();
    assert!(
        write.outcome && write.company.is_empty(),
        "{:?}",
        write.company
    );
    let list: Vec<Vec<String>> = write
        .snapshot
        .expect("13534 written")
        .event
        .tags
        .iter()
        .map(|t| t.as_slice().to_vec())
        .collect();
    assert!(
        list.contains(&vec![
            "member".into(),
            hex(&app),
            "member".into(),
            "service".into()
        ]),
        "{list:?}"
    );
    assert!(
        list.contains(&vec!["member".into(), hex(&f.peer), "member".into()]),
        "{list:?}"
    );
    let mut expected = vec![hex(&f.owner), hex(&f.peer)];
    expected.sort();
    assert_eq!(roster().await, expected);

    // The team's 39002 was republished with the newcomer.
    let members: serde_json::Value = sqlx::query_scalar(
        "SELECT tags FROM events WHERE community_id = $1 AND kind = 39002 AND channel_id = $2 \
         AND deleted_at IS NULL ORDER BY created_at DESC LIMIT 1",
    )
    .bind(f.community.as_uuid())
    .bind(f.home)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert!(members.to_string().contains(&hex(&f.peer)), "{members}");

    // Nobody still in the company leaves it or is removed from it, and an
    // outsider is not put on it; a role change for someone in it lands.
    let now = nostr::Timestamp::now().as_secs();
    let h = f.home.to_string();
    let t = tag_of;
    let outsider = Keys::generate();
    for (event, why) in [
        (
            signed(&f.peer, 9022, vec![t(&["h", &h])], "", now),
            "invalid: company-team-kept: everyone in the company stays on the Company team",
        ),
        (
            signed(
                &f.owner,
                9001,
                vec![t(&["h", &h]), t(&["p", &hex(&f.peer)])],
                "",
                now,
            ),
            "invalid: company-team-kept: everyone in the company stays on the Company team",
        ),
        (
            signed(
                &f.owner,
                9000,
                vec![t(&["h", &h]), t(&["p", &hex(&outsider)])],
                "",
                now,
            ),
            "invalid: not-in-company: only someone in the company",
        ),
        (
            signed(
                &f.owner,
                9000,
                vec![t(&["h", &h]), t(&["p", &hex(&app)])],
                "",
                now,
            ),
            "invalid: service-key: a key that only does a job is on no team",
        ),
    ] {
        let (status, body) = f.try_publish(&event).await;
        assert_ne!(body["accepted"], true, "kind {}: {body}", event.kind);
        assert!(
            body.to_string().contains(why),
            "kind {} {status}: {body}",
            event.kind
        );
    }
    f.publish(&signed(
        &f.owner,
        9000,
        vec![t(&["h", &h]), t(&["p", &hex(&f.peer), "", "admin"])],
        "",
        now,
    ))
    .await;
    assert_eq!(roster().await, expected, "a role change keeps the roster");

    // Marked a service later, by admitting the key again with the mark: the
    // relay takes it off with a stored 9001. Admitting it without the mark
    // never clears one.
    let write = f
        .state
        .db
        .admit_relay_member(f.community, &hex(&f.peer), "member", true, None, &keys)
        .await
        .unwrap();
    assert!(!write.outcome && write.snapshot.is_some());
    assert_eq!(write.company.len(), 1);
    command(&write.company[0], 9001, &hex(&f.peer));
    let write = f
        .state
        .db
        .admit_relay_member(f.community, &hex(&f.peer), "member", false, None, &keys)
        .await
        .unwrap();
    assert!(write.snapshot.is_none() && write.company.is_empty());
    assert_eq!(roster().await, vec![hex(&f.owner)]);

    // A self-join is held to the same rules: a service joins no team, and an
    // outsider does not join the Company team.
    for (key, why) in [
        (&app, "invalid: service-key: a key that only does a job"),
        (
            &outsider,
            "invalid: not-in-company: only someone in the company",
        ),
    ] {
        let join = signed(key, 9021, vec![t(&["h", &h])], "", now);
        let (status, body) = f.request_as(key, "/events", json!(join)).await;
        assert_ne!(body["accepted"], true, "{body}");
        assert!(body.to_string().contains(why), "{status}: {body}");
    }

    // Marking follows the grant rule: an admin may not mark another admin a
    // service, which would take them off the Company team.
    let colleague = Keys::generate();
    let _ = f
        .state
        .db
        .add_relay_member(
            buzz_db::Scope::Home(f.community),
            &hex(&colleague),
            "admin",
            None,
            &keys,
        )
        .await
        .unwrap();
    let mark = signed(
        &f.owner,
        9030,
        vec![t(&["p", &hex(&colleague)]), t(&["service"])],
        "",
        now,
    );
    let (status, body) = f.try_publish(&mark).await;
    assert_ne!(body["accepted"], true, "{body}");
    assert!(
        body.to_string().contains("only owner can mark"),
        "{status}: {body}"
    );
    assert!(!f
        .state
        .db
        .is_service(f.community, &hex(&colleague))
        .await
        .unwrap());
    // Leaving the company takes them off the team again.
    let write = f
        .state
        .db
        .remove_relay_member(buzz_db::Scope::Home(f.community), &hex(&colleague), &keys)
        .await
        .unwrap();
    command(&write.company[0], 9001, &hex(&colleague));

    // The operator's one-time marking (BUZZ_SERVICE_KEYS), in one write: a
    // marked member comes off, but the team's last owner stays.
    let operator = Keys::generate();
    let write = f
        .state
        .db
        .add_relay_member(
            buzz_db::Scope::Home(f.community),
            &hex(&operator),
            "member",
            None,
            &keys,
        )
        .await
        .unwrap();
    command(&write.company[0], 9000, &hex(&operator));
    let write = f
        .state
        .db
        .mark_relay_services(f.community, &[hex(&operator), hex(&f.owner)], &keys)
        .await
        .unwrap();
    assert_eq!(write.outcome, 2);
    assert_eq!(
        write.company.len(),
        1,
        "the owner is kept: {:?}",
        write.company
    );
    command(&write.company[0], 9001, &hex(&operator));
    assert_eq!(roster().await, vec![hex(&f.owner)]);
    sqlx::query("UPDATE relay_members SET service = FALSE WHERE community_id = $1 AND pubkey = $2")
        .bind(f.community.as_uuid())
        .bind(hex(&f.owner))
        .execute(&f.pool)
        .await
        .unwrap();

    // A member the operator CLI wrote with no relay running, and the startup
    // reconcile: it goes on; and the reconcile takes off whoever left.
    let late = Keys::generate();
    sqlx::query("INSERT INTO relay_members (community_id, pubkey, role) VALUES ($1, $2, 'member')")
        .bind(f.community.as_uuid())
        .bind(hex(&late))
        .execute(&f.pool)
        .await
        .unwrap();
    let changes = f
        .state
        .db
        .reconcile_company_roster(f.community, &keys)
        .await
        .unwrap();
    assert_eq!(changes.len(), 1);
    command(&changes[0], 9000, &hex(&late));
    sqlx::query("DELETE FROM relay_members WHERE community_id = $1 AND pubkey = $2")
        .bind(f.community.as_uuid())
        .bind(hex(&late))
        .execute(&f.pool)
        .await
        .unwrap();
    let changes = f
        .state
        .db
        .reconcile_company_roster(f.community, &keys)
        .await
        .unwrap();
    assert_eq!(changes.len(), 1);
    command(&changes[0], 9001, &hex(&late));
    assert_eq!(roster().await, vec![hex(&f.owner)]);
    assert!(f
        .state
        .db
        .reconcile_company_roster(f.community, &keys)
        .await
        .unwrap()
        .is_empty());
}

/// 2af0fed3, SPEC §9.2 R2–R7: with no switch (from the close), a
/// document and a topic are kept in order as an issue is (a change with no
/// `prev` refused naming the type, a stale one a conflict, joining and a
/// person's level excepted), a `kind:5` naming one is refused
/// `delete-by-field`, a new one carrying text `text-is-a-change`, one carrying
/// a NIP-40 `expiration` refused, and an owner's `kind:9005` naming its first
/// record or a field's current change refused, while a replaced change and a
/// message are still removed.
/// Mutations: drop `KIND_DOCUMENT` or `KIND_FILE` from `FILE_KINDS` →
/// RED (the no-`prev` change lands); drop `file_removal_refusal` from the
/// `9005` validator and from `handle_delete_event_side_effect` → RED (the
/// first record is removed); drop the `expires` check → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn pages_and_topics_are_kept_in_order_and_no_file_is_removed_for_good() {
    let now = nostr::Timestamp::now().as_secs();
    let t = tag_of;
    let refused =
        |body: &Value, starts: &str| body["accepted"] != true && body.to_string().contains(starts);
    let first = |key: &Keys, kind: u16, team: &str, extra: Vec<Vec<String>>, content: &str| {
        let d = Uuid::new_v4().to_string();
        let mut tags = vec![t(&["d", &d]), t(&["title", "T"]), t(&["h", team])];
        tags.extend(extra);
        let root = signed(key, kind, tags, content, now - 60);
        let address = format!("{kind}:{}:{d}", key.public_key().to_hex());
        (d, address, root)
    };
    let change = |key: &Keys,
                  (d, address, team): (&str, &str, &str),
                  (field, value): (&str, &str),
                  prev: Option<&Event>,
                  extra: Vec<Vec<String>>,
                  at: u64| {
        let mut tags = vec![
            t(&["a", address]),
            t(&["O", d]),
            t(&["h", team]),
            t(&["field", field]),
            t(&["value", value]),
        ];
        if let Some(prev) = prev {
            tags.push(t(&["prev", &prev.id.to_hex()]));
        }
        tags.extend(extra);
        signed(key, 1851, tags, "", at)
    };
    let removal = |key: &Keys, team: &str, target: &Event, at: u64| {
        signed(
            key,
            9005,
            vec![t(&["h", team]), t(&["e", &target.id.to_hex()])],
            "",
            at,
        )
    };
    let live = |pool: sqlx::PgPool, event: Event| async move {
        let (live,): (bool,) =
            sqlx::query_as("SELECT deleted_at IS NULL FROM events WHERE id = $1")
                .bind(event.id.as_bytes().as_slice())
                .fetch_one(&pool)
                .await
                .unwrap();
        live
    };
    let expiry = || t(&["expiration", &(now + 3600).to_string()]);

    let f = Fixture::new().await;
    let h = f.home.to_string();
    let me = f.owner.public_key().to_hex();

    for (kind, noun) in [(30842u16, "a document"), (30840u16, "a topic")] {
        // Text in a new first record, and an expiry date on one.
        let (_, _, with_text) = first(&f.owner, kind, &h, vec![], "first text");
        let (_, body) = f.try_publish(&with_text).await;
        assert!(
            refused(&body, "invalid: text-is-a-change: "),
            "{noun}: {body}"
        );
        let (_, _, expiring) = first(&f.owner, kind, &h, vec![expiry()], "");
        let (_, body) = f.try_publish(&expiring).await;
        assert!(
            refused(&body, &format!("invalid: {noun} is kept for good")),
            "{noun}: {body}"
        );

        // In order: no prev refused by name, a stale prev a conflict.
        let (d, address, root) = first(&f.owner, kind, &h, vec![], "");
        f.publish(&root).await;
        let file = (d.as_str(), address.as_str(), h.as_str());
        let (_, body) = f
            .try_publish(&change(
                &f.owner,
                file,
                ("title", "b"),
                None,
                vec![],
                now - 50,
            ))
            .await;
        assert!(
            refused(
                &body,
                &format!("invalid: requires-prev: {noun} change names the change it follows in prev; reload")
            ),
            "{noun}: {body}"
        );
        let renamed = change(
            &f.owner,
            file,
            ("title", "b"),
            Some(&root),
            vec![],
            now - 49,
        );
        f.publish(&renamed).await;
        let (_, body) = f
            .try_publish(&change(
                &f.owner,
                file,
                ("title", "c"),
                Some(&root),
                vec![],
                now - 48,
            ))
            .await;
        assert!(refused(&body, "conflict: title"), "{noun}: {body}");
        let again = change(
            &f.owner,
            file,
            ("title", "c"),
            Some(&renamed),
            vec![],
            now - 47,
        );
        f.publish(&again).await;
        let (_, body) = f
            .try_publish(&change(
                &f.owner,
                file,
                ("title", "d"),
                Some(&again),
                vec![expiry()],
                now - 46,
            ))
            .await;
        assert!(
            refused(&body, &format!("invalid: {noun} is kept for good")),
            "{noun}: {body}"
        );

        // Joining and a person's level name no prev and land.
        let person = vec![t(&["p", &me])];
        f.publish(&change(
            &f.owner,
            file,
            (&format!("member:{me}"), "true"),
            None,
            person.clone(),
            now - 45,
        ))
        .await;
        f.publish(&change(
            &f.owner,
            file,
            (&format!("follow:{me}"), "all"),
            None,
            person,
            now - 44,
        ))
        .await;

        // kind:5 by its address and by its first record.
        for named in [t(&["a", &address]), t(&["e", &root.id.to_hex()])] {
            let (_, body) = f
                .try_publish(&signed(&f.owner, 5, vec![named], "", now - 43))
                .await;
            assert!(
                refused(
                    &body,
                    &format!("invalid: delete-by-field: {noun} is deleted by its deleted field, not kind 5")
                ),
                "{noun}: {body}"
            );
        }

        // An owner's removal: the first record and the current title stay,
        // the replaced title goes.
        let (_, body) = f.try_publish(&removal(&f.owner, &h, &root, now - 42)).await;
        assert!(
            refused(&body, &format!("{noun} is never removed for good")),
            "{noun}: {body}"
        );
        let (_, body) = f
            .try_publish(&removal(&f.owner, &h, &again, now - 41))
            .await;
        assert!(
            refused(
                &body,
                &format!("the current value of {noun}'s field is never removed")
            ),
            "{noun}: {body}"
        );
        assert!(
            live(f.pool.clone(), root.clone()).await,
            "{noun}: its first record was removed"
        );
        assert!(
            live(f.pool.clone(), again.clone()).await,
            "{noun}: its title was removed"
        );
        f.publish(&removal(&f.owner, &h, &renamed, now - 40)).await;
        assert!(
            !live(f.pool.clone(), renamed.clone()).await,
            "{noun}: a replaced change stays"
        );

        // Its deleted field still deletes it and brings it back.
        let gone = change(
            &f.owner,
            file,
            ("deleted", "true"),
            Some(&root),
            vec![],
            now - 39,
        );
        f.publish(&gone).await;
        f.publish(&change(
            &f.owner,
            file,
            ("deleted", ""),
            Some(&gone),
            vec![],
            now - 38,
        ))
        .await;
    }

    // A project and an issue are kept for good on every team from the deploy.
    // A project filed by `buzz-channel` alone sits in no channel, so a
    // removal never reached it: it is refused as a target that is not there.
    for (kind, noun, home, why) in [
        (
            30850u16,
            "a project",
            "buzz-channel",
            "deletion target not found",
        ),
        (
            30850u16,
            "a project",
            "h",
            "a project is never removed for good",
        ),
        (
            30851u16,
            "an issue",
            "h",
            "an issue is never removed for good",
        ),
    ] {
        let d = Uuid::new_v4().to_string();
        let name = if kind == 30850 { "name" } else { "title" };
        let root = signed(
            &f.owner,
            kind,
            vec![t(&["d", &d]), t(&[name, "T"]), t(&[home, &h])],
            "",
            now - 30,
        );
        f.publish(&root).await;
        let (_, body) = f.try_publish(&removal(&f.owner, &h, &root, now - 29)).await;
        assert!(refused(&body, why), "{noun} by {home}: {body}");
        assert!(
            live(f.pool.clone(), root).await,
            "{noun}: its first record was removed"
        );
    }

    // A message is still removed by its team's owner.
    let message = signed(&f.owner, 9, vec![t(&["h", &h])], "hello", now - 20);
    f.publish(&message).await;
    f.publish(&removal(&f.owner, &h, &message, now - 19)).await;
    assert!(
        !live(f.pool.clone(), message).await,
        "a message's removal did not land"
    );
}

/// 2af0fed3, SPEC §3.3, §9.2 R8: a team that ever held a file is archived,
/// never deleted, and the refusal says so. A file deleted by its `deleted`
/// field counts, and so does one removed for good by a `kind:5` before its
/// type was kept in order: "ever held". Control: a team that never held a
/// file is deleted.
/// Mutation: drop the `count_first_records_ever_filed_in` check → RED (the
/// team whose only file was removed is deleted).
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_team_that_ever_held_a_file_is_archived_not_deleted() {
    let f = Fixture::new().await;
    let now = nostr::Timestamp::now().as_secs();
    let t = tag_of;
    let delete_team = |team: &str, at: u64| signed(&f.owner, 9008, vec![t(&["h", team])], "", at);
    let page = |team: &str, at: u64| {
        let d = Uuid::new_v4().to_string();
        let root = signed(
            &f.owner,
            30842,
            vec![t(&["d", &d]), t(&["title", "P"]), t(&["h", team])],
            "",
            at,
        );
        (
            format!("30842:{}:{d}", f.owner.public_key().to_hex()),
            d,
            root,
        )
    };

    // Its only file deleted by its `deleted` field.
    let marked = f.folder().await.to_string();
    let (address, d, root) = page(&marked, now - 30);
    f.publish(&root).await;
    f.publish(&signed(
        &f.owner,
        1851,
        vec![
            t(&["a", &address]),
            t(&["O", &d]),
            t(&["h", &marked]),
            t(&["field", "deleted"]),
            t(&["value", "true"]),
            t(&["prev", &root.id.to_hex()]),
        ],
        "",
        now - 29,
    ))
    .await;
    let (_, body) = f.try_publish(&delete_team(&marked, now - 28)).await;
    assert!(
        body["accepted"] != true
            && body.to_string().contains("deleted ones included")
            && body.to_string().contains("archive it instead"),
        "{body}"
    );

    // Its only file removed for good by a kind:5, the old way, before the
    // close: the relay removed its first record.
    let removed = f.folder().await.to_string();
    let (_, _, root) = page(&removed, now - 20);
    f.publish(&root).await;
    assert!(f
        .state
        .db
        .soft_delete_event_and_update_thread(
            buzz_db::Scope::Community(f.community),
            root.id.as_bytes().as_slice(),
            None,
            None
        )
        .await
        .unwrap());
    let (_, body) = f.try_publish(&delete_team(&removed, now - 18)).await;
    assert!(
        body["accepted"] != true
            && body
                .to_string()
                .contains("team held 1 file(s), since removed")
            && body.to_string().contains("archive it instead"),
        "{body}"
    );

    // Control: a team that never held a file is deleted.
    let empty = f.folder().await.to_string();
    f.publish(&delete_team(&empty, now - 10)).await;
}

/// 2af0fed3, SPEC §6.13: search finds a document by a word of its title,
/// summary and current text, and a topic by its title and summary only: what
/// an old topic's first record carries in `content` is not its words. A
/// search naming no kinds answers from the types that are ready, so a type
/// still being indexed never takes search away from the others.
/// Mutation: give a topic `TEXT_FIELD` as its text slot → RED (the topic is
/// found by its content); require every indexed type ready for a search with
/// no kinds → RED (503 while topics are being indexed).
#[tokio::test]
#[ignore = "requires Postgres"]
async fn search_finds_a_page_by_its_words_and_a_topic_by_its_title() {
    let f = Fixture::new().await;
    let now = nostr::Timestamp::now().as_secs();
    let t = tag_of;
    let h = f.home.to_string();
    let me = f.owner.public_key().to_hex();
    let d = Uuid::new_v4().to_string();
    let page = signed(
        &f.owner,
        30842,
        vec![
            t(&["d", &d]),
            t(&["title", "Wombatquux handbook"]),
            t(&["summary", "about numbatzorp"]),
            t(&["h", &h]),
        ],
        "",
        now - 30,
    );
    f.publish(&page).await;
    let a = format!("30842:{me}:{d}");
    let text = |words: &str, prev: &Event, at: u64| {
        let doc = json!({"type": "doc", "content": [{"type": "paragraph", "id": "p1",
            "content": [{"type": "text", "text": words}]}]})
        .to_string();
        signed(
            &f.owner,
            1851,
            vec![
                t(&["a", &a]),
                t(&["O", &d]),
                t(&["field", buzz_core::fields::TEXT_FIELD]),
                t(&["value", &doc]),
                t(&["h", &h]),
                t(&["content-format", "estiva-blocks-1"]),
                t(&["prev", &prev.id.to_hex()]),
            ],
            "",
            at,
        )
    };
    let old = text("the quollfizz rollout", &page, now - 29);
    f.publish(&old).await;
    f.publish(&text("the bilbyjinx rollout", &old, now - 28))
        .await;
    let topic_d = Uuid::new_v4().to_string();
    let topic = signed(
        &f.owner,
        30840,
        vec![
            t(&["d", &topic_d]),
            t(&["title", "Dingoplex planning"]),
            t(&["h", &h]),
        ],
        "an old topic's potoroovex content",
        now - 27,
    );
    // A topic from before the close, with content in its first record.
    f.state
        .db
        .replace_parameterized_event_with_status(
            buzz_db::Scope::channel_or_home(f.community, Some(f.home)),
            &topic,
            &topic_d,
        )
        .await
        .unwrap();

    let found = |body: &Value| -> Vec<String> {
        body["matches"]
            .as_array()
            .map(|m| {
                m.iter()
                    .filter_map(|m| m["a"].as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default()
    };
    let search =
        |kinds: Value, typed: &str| json!([{"fields": "newest", "kinds": kinds, "search": typed}]);

    // Documents ready, topics still being indexed.
    f.state.file_search_ready.mark("osnova.document");
    for typed in ["wombatq", "numbatz", "bilbyj"] {
        let (status, body) = f.request("/query", search(json!([30842]), typed)).await;
        assert!(status.is_success(), "{typed}: {body}");
        assert_eq!(found(&body), vec![a.clone()], "{typed}: {body}");
    }
    let (status, body) = f.request("/query", search(json!([30842]), "quollf")).await;
    assert!(status.is_success() && found(&body).is_empty(), "{body}");
    let (status, body) = f.request("/query", search(json!([30840]), "dingop")).await;
    assert_eq!(
        status,
        axum::http::StatusCode::SERVICE_UNAVAILABLE,
        "{body}"
    );

    // Topics ready: found by its title, never by its old content.
    f.state.file_search_ready.mark("osnova.topic");
    let topic_a = format!("30840:{me}:{topic_d}");
    let (status, body) = f.request("/query", search(json!([30840]), "dingop")).await;
    assert!(status.is_success(), "{body}");
    assert_eq!(found(&body), vec![topic_a], "{body}");
    let (status, body) = f
        .request("/query", search(json!([30840]), "potoroov"))
        .await;
    assert!(status.is_success() && found(&body).is_empty(), "{body}");
}

/// HIGH-4, SPEC §6.13: search finds a highlight (a named file whose `k` is
/// `osnova.highlight`, a To-do or a Journal entry as much as a passage marked
/// in a page) by its current title, never by an old one or its word; a named
/// file of another type is never words, and the backfill does not wait on it.
/// Mutations: drop `is_indexed_file`'s type check → RED (the other type is
/// found); drop `ONLY_HIGHLIGHTS` from the backfill's missing count → RED
/// (missing stays 1); index the `word` field → RED ("decision" finds it).
#[tokio::test]
#[ignore = "requires Postgres"]
async fn search_finds_a_highlight_by_its_title_and_no_other_named_type() {
    let f = Fixture::new().await;
    let now = nostr::Timestamp::now().as_secs() - 100;
    let t = tag_of;
    let h = f.home.to_string();
    let me = f.owner.public_key().to_hex();
    let named = |k: &str, title: &str, at: u64| {
        let d = Uuid::new_v4().to_string();
        let first = signed(
            &f.owner,
            30852,
            vec![
                t(&["d", &d]),
                t(&["k", k]),
                t(&["h", &h]),
                t(&["set", "title", title]),
                t(&["set", "word", "decision"]),
            ],
            "",
            at,
        );
        (format!("30852:{me}:{d}"), d, first)
    };
    let (mark_a, mark_d, mark) = named("osnova.highlight", "Wombatquux comes first", now);
    f.publish(&mark).await;
    let (_, _, other) = named("osnova.candidate", "Wombatquux hire", now + 1);
    f.publish(&other).await;
    let rename = signed(
        &f.owner,
        1851,
        vec![
            t(&["a", &mark_a]),
            t(&["O", &mark_d]),
            t(&["K", "osnova.highlight"]),
            t(&["h", &h]),
            t(&["set", "title", "Numbatzorp comes first", &mark.id.to_hex()]),
        ],
        "",
        now + 2,
    );
    f.publish(&rename).await;

    let count = f
        .state
        .db
        .backfill_file_search(
            f.community,
            buzz_core::kind::KIND_NAMED_FILE,
            buzz_core::file_search::HIGHLIGHT_TYPE,
        )
        .await
        .unwrap();
    assert_eq!(count.missing, 0, "{count:?}");

    let found = |body: &Value| -> Vec<String> {
        body["matches"]
            .as_array()
            .map(|m| {
                m.iter()
                    .filter_map(|m| m["a"].as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default()
    };
    let search = |typed: &str| json!([{"fields": "newest", "kinds": [30852], "search": typed}]);
    let (status, body) = f.request("/query", search("numbatzorp")).await;
    assert_eq!(
        status,
        axum::http::StatusCode::SERVICE_UNAVAILABLE,
        "not listed before its backfill: {body}"
    );
    f.state
        .file_search_ready
        .mark(buzz_core::file_search::HIGHLIGHT_TYPE);
    let (status, body) = f.request("/query", search("numbatzorp")).await;
    assert!(status.is_success(), "{body}");
    assert_eq!(found(&body), vec![mark_a], "{body}");
    for typed in ["wombatquux", "decision"] {
        let (status, body) = f.request("/query", search(typed)).await;
        assert!(
            status.is_success() && found(&body).is_empty(),
            "{typed}: {body}"
        );
    }
}

/// 6d75ae75, SPEC §6.13: an Artifact is found by the words on its page (its
/// §13.7 HTML read for its text, never a tag, a stylesheet or a script) and by
/// its summary, when the search names it by `#k`; a highlight search of the
/// same words finds nothing, a `#k` naming a type search never finds is
/// refused, Artifacts are not searched before their backfill, and a
/// highlight ranked above it never takes its place among the candidates.
/// Mutations: drop `HTML_FORMAT`'s reader → RED (the page's word finds
/// nothing); index `<style>` text → RED ("lostword" finds it); drop the `#k`
/// refusal → RED (`acme.invoice` is answered); ignore `FileSearchQuery::types`
/// → RED (the highlight is the one candidate; seen 16 Dec).
#[tokio::test]
#[ignore = "requires Postgres"]
async fn search_finds_an_artifact_by_the_words_on_its_page() {
    let f = Fixture::new().await;
    let now = nostr::Timestamp::now().as_secs() - 100;
    let t = tag_of;
    let h = f.home.to_string();
    let me = f.owner.public_key().to_hex();
    let d = Uuid::new_v4().to_string();
    let a = format!("30852:{me}:{d}");
    let first = signed(
        &f.owner,
        30852,
        vec![
            t(&["d", &d]),
            t(&["k", "osnova.artifact"]),
            t(&["h", &h]),
            t(&["set", "title", "Probe review"]),
            t(&["set", "summary", "About the quokkablend"]),
        ],
        "",
        now,
    );
    f.publish(&first).await;
    let page = "<h1>Review</h1><p>The <b>zephyr</b>quartz rollout</p>\
                <style>p{color:red}/* lostword */</style>";
    let text = |page: &str, prev: &Event, at: u64| {
        signed(
            &f.owner,
            1851,
            vec![
                t(&["a", &a]),
                t(&["O", &d]),
                t(&["field", buzz_core::fields::TEXT_FIELD]),
                t(&["value", page]),
                t(&["h", &h]),
                t(&["content-format", "estiva-html-1"]),
                t(&["prev", &prev.id.to_hex()]),
            ],
            "",
            at,
        )
    };
    let saved = text(page, &first, now + 1);
    f.publish(&saved).await;
    // An Artifact saved before the relay indexed Artifacts has no row: the
    // Artifact backfill is what writes it.
    sqlx::query("DELETE FROM file_search WHERE community_id = $1")
        .bind(f.community.as_uuid())
        .execute(f.state.db.pool())
        .await
        .unwrap();
    let count = f
        .state
        .db
        .backfill_file_search(
            f.community,
            buzz_core::kind::KIND_NAMED_FILE,
            buzz_core::file_search::ARTIFACT_TYPE,
        )
        .await
        .unwrap();
    assert_eq!((count.files, count.missing), (1, 0), "{count:?}");

    let found = |body: &Value| -> Vec<String> {
        body["matches"]
            .as_array()
            .map(|m| {
                m.iter()
                    .filter_map(|m| m["a"].as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default()
    };
    let search = |k: &str, typed: &str| json!([{"fields": "newest", "kinds": [30852], "#k": [k], "search": typed}]);
    // After a start, highlights are ready while Artifacts are still indexed:
    // a search of Artifacts waits, also beside projects (`#k` asks for named
    // files alone); one of highlights is answered.
    f.state
        .file_search_ready
        .mark(buzz_core::file_search::HIGHLIGHT_TYPE);
    f.state.file_search_ready.mark("osnova.project");
    let mixed = json!([{"fields": "newest", "kinds": [30850, 30852], "#k": ["osnova.artifact"], "search": "zephyrquartz"}]);
    for (asked, filter) in [
        ("named files", search("osnova.artifact", "zephyrquartz")),
        ("beside projects", mixed.clone()),
        // As the apps ask: both types at once, one of them still indexed.
        (
            "with highlights",
            json!([{"fields": "newest", "kinds": [30852], "#k": ["osnova.highlight", "osnova.artifact"], "search": "zephyrquartz"}]),
        ),
    ] {
        let (status, body) = f.request("/query", filter).await;
        assert_eq!(
            status,
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            "{asked}: not searched before its backfill: {body}"
        );
    }
    let (status, body) = f
        .request("/query", search("osnova.highlight", "zephyrquartz"))
        .await;
    assert!(status.is_success(), "{body}");
    let empty = json!([{"fields": "newest", "kinds": [30852], "#k": [], "search": "zephyrquartz"}]);
    let (status, body) = f.request("/query", empty).await;
    assert_eq!(status, axum::http::StatusCode::BAD_REQUEST, "{body}");
    f.state
        .file_search_ready
        .mark(buzz_core::file_search::ARTIFACT_TYPE);
    let (status, body) = f.request("/query", mixed).await;
    assert!(status.is_success(), "{body}");
    assert_eq!(found(&body), vec![a.clone()], "beside projects: {body}");
    for typed in ["zephyrquartz", "quokkablend", "probe"] {
        let (status, body) = f.request("/query", search("osnova.artifact", typed)).await;
        assert!(status.is_success(), "{typed}: {body}");
        assert_eq!(found(&body), vec![a.clone()], "{typed}: {body}");
    }
    for (k, typed) in [
        ("osnova.artifact", "lostword"),
        ("osnova.highlight", "zephyrquartz"),
    ] {
        let (status, body) = f.request("/query", search(k, typed)).await;
        assert!(
            status.is_success() && found(&body).is_empty(),
            "{k} {typed}: {body}"
        );
    }
    let (status, body) = f
        .request("/query", search("acme.invoice", "zephyrquartz"))
        .await;
    assert_eq!(status, axum::http::StatusCode::BAD_REQUEST, "{body}");

    // A new version saved after the backfill is found by its own words at
    // once, and never by the words it took out.
    f.publish(&text("<p>The wallabyquill rollout</p>", &saved, now + 3))
        .await;
    let (_, body) = f
        .request("/query", search("osnova.artifact", "wallabyquill"))
        .await;
    assert_eq!(found(&body), vec![a.clone()], "the new version: {body}");
    let (_, body) = f
        .request("/query", search("osnova.artifact", "zephyrquartz"))
        .await;
    assert!(found(&body).is_empty(), "the old version: {body}");

    // `#k` narrows before the candidates are cut: a highlight holding the
    // word in its title ranks first, yet never takes the Artifact's place.
    let hd = Uuid::new_v4().to_string();
    f.publish(&signed(
        &f.owner,
        30852,
        vec![
            t(&["d", &hd]),
            t(&["k", "osnova.highlight"]),
            t(&["h", &h]),
            t(&["set", "title", "Wallabyquill notes"]),
        ],
        "",
        now + 2,
    ))
    .await;
    let words = buzz_search::WordStartSql::new("wallabyquill").unwrap();
    let only = |types: Option<Vec<String>>| buzz_db::file_search::FileSearchQuery {
        kinds: vec![buzz_core::kind::KIND_NAMED_FILE],
        homes: vec![f.home],
        authors: None,
        ids: None,
        types,
        limit: 1,
    };
    let first = |hits: Vec<buzz_db::file_search::FileHit>| -> Vec<String> {
        hits.into_iter().map(|h| h.file.to_tag_value()).collect()
    };
    let db = &f.state.db;
    let all = db
        .search_files(f.community, &only(None), &words)
        .await
        .unwrap();
    assert_eq!(
        first(all),
        vec![format!("30852:{me}:{hd}")],
        "the highlight ranks first"
    );
    let artifacts = only(Some(vec!["osnova.artifact".to_owned()]));
    let hits = db
        .search_files(f.community, &artifacts, &words)
        .await
        .unwrap();
    assert_eq!(first(hits), vec![a.clone()]);
}

/// ATO-2, SPEC §6.15: a To-do converts into an issue in place and back. The
/// issue form's empty first record lands on the To-do's id; one change sets
/// `form`, its first `prev` the To-do's first record; the issue's next change
/// follows the convert (one line per file); a change on the To-do's address
/// after the convert is refused `form follows`, while a comment there lands;
/// a form in another team, with a title, of a type the file has, or from a
/// non-member is refused; a turn-back and a second convert keep what was set
/// in between. Lists by kind show the current form only, reads by `#d` every
/// form, the times read every form, and search finds it as its current type.
/// Mutations: drop `check_new_form`'s Accepted → RED (the form is refused
/// "a file already has this id"); key heads by `a` again (drop the
/// `kept_under` join) → RED (the issue's change is refused `status follows`);
/// drop `stale_form_conflict` → RED (the stale tab lands); drop
/// `current_forms_only` → RED (the highlight list has the issue).
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_to_do_converts_into_an_issue_and_back() {
    let f = Fixture::new().await;
    f.state.file_search_ready.mark("osnova.issue");
    let now = nostr::Timestamp::now().as_secs() - 100;
    let h = f.private.to_string();
    let other = f.home.to_string();
    let t = tag_of;
    let owner = f.owner.public_key().to_hex();
    let d = Uuid::new_v4().to_string();
    let todo_a = format!("30852:{owner}:{d}");
    let issue_a = format!("30851:{owner}:{d}");
    let sign = |kind: u16, tags: Vec<Vec<String>>, at: u64| signed(&f.owner, kind, tags, "", at);
    let change = |a: &str, k: &str, sets: &[(&str, &str, &Event)], at: u64| {
        let mut tags = vec![t(&["a", a]), t(&["O", &d]), t(&["K", k]), t(&["h", &h])];
        for (field, value, prev) in sets {
            tags.push(t(&["set", field, value, &prev.id.to_hex()]));
        }
        sign(1851, tags, at)
    };
    let refused =
        |body: &Value, want: &str| body["accepted"] != true && body.to_string().contains(want);

    let todo = sign(
        30852,
        vec![
            t(&["d", &d]),
            t(&["k", "osnova.highlight"]),
            t(&["h", &h]),
            t(&["set", "title", "Zanzibar empty state"]),
            t(&["set", "word", "todo"]),
        ],
        now,
    );
    f.publish(&todo).await;
    let text = change(
        &todo_a,
        "osnova.highlight",
        &[("description", "Draw it.", &todo)],
        now + 1,
    );
    f.publish(&text).await;

    // Not a form: other tags, another team, a project.
    for (tags, kind, want) in [
        (
            vec![t(&["d", &d]), t(&["h", &h]), t(&["title", "x"])],
            30851,
            "form-mismatch",
        ),
        (
            vec![t(&["d", &d]), t(&["h", &other])],
            30851,
            "form-mismatch",
        ),
        (vec![t(&["d", &d]), t(&["h", &h])], 30850, "form-mismatch"),
    ] {
        let (_, body) = f.try_publish(&sign(kind, tags, now + 2)).await;
        assert!(refused(&body, want), "{want}: {body}");
    }
    let form = sign(30851, vec![t(&["d", &d]), t(&["h", &h])], now + 3);
    f.publish(&form).await;

    // The convert: its first `prev`s are the To-do's first record.
    let convert = change(
        &todo_a,
        "osnova.highlight",
        &[
            ("form", &issue_a, &todo),
            ("status", "todo", &todo),
            ("ref", "ZAN-1", &todo),
        ],
        now + 4,
    );
    f.publish(&convert).await;
    let started = change(
        &issue_a,
        "osnova.issue",
        &[("status", "in_progress", &convert)],
        now + 5,
    );
    f.publish(&started).await;
    let assigned = change(
        &issue_a,
        "osnova.issue",
        &[("assignee", &owner, &todo)],
        now + 6,
    );
    f.publish(&assigned).await;

    let stale = change(
        &todo_a,
        "osnova.highlight",
        &[("title", "old tab", &todo)],
        now + 7,
    );
    let (status, body) = f.try_publish(&stale).await;
    assert!(
        refused(
            &body,
            &format!("conflict: form follows {}", convert.id.to_hex())
        ),
        "{status}: {body}"
    );
    let comment = sign(
        1111,
        vec![
            t(&["A", &todo_a]),
            t(&["K", "30852"]),
            t(&["P", &owner]),
            t(&["O", &d]),
            t(&["a", &todo_a]),
            t(&["k", "30852"]),
            t(&["h", &h]),
        ],
        now + 7,
    );
    f.publish(&comment).await;

    let peer_back = signed(
        &f.peer,
        1851,
        vec![
            t(&["a", &issue_a]),
            t(&["O", &d]),
            t(&["K", "osnova.issue"]),
            t(&["h", &h]),
            t(&["set", "form", &todo_a, &convert.id.to_hex()]),
        ],
        "",
        now + 8,
    );
    let (_, body) = f.try_publish(&peer_back).await;
    assert_ne!(body["accepted"], true, "a non-member: {body}");
    let nowhere = change(
        &issue_a,
        "osnova.issue",
        &[("form", &format!("30842:{owner}:{d}"), &convert)],
        now + 8,
    );
    let (_, body) = f.try_publish(&nowhere).await;
    assert!(refused(&body, "one of its first records"), "{body}");

    let ids_of = |body: &Value| -> Vec<String> {
        body.as_array()
            .unwrap()
            .iter()
            .map(|e| e["id"].as_str().unwrap().to_owned())
            .collect()
    };
    let lists = || async {
        let (_, issues) = f
            .request("/query", json!([{"kinds": [30851], "#h": [h.clone()]}]))
            .await;
        let (_, highlights) = f
            .request(
                "/query",
                json!([{"kinds": [30852], "#k": ["osnova.highlight"], "#h": [h.clone()]}]),
            )
            .await;
        (ids_of(&issues), ids_of(&highlights))
    };
    let (issues, highlights) = lists().await;
    assert_eq!(issues, vec![form.id.to_hex()], "the issue list has it");
    assert!(
        highlights.is_empty(),
        "the highlight list leaves it out: {highlights:?}"
    );
    let (_, both) = f
        .request(
            "/query",
            json!([{"kinds": [30851, 30852], "#d": [d.clone()]}]),
        )
        .await;
    assert_eq!(ids_of(&both).len(), 2, "by #d, every form: {both}");
    let (_, listed) = f
        .request(
            "/query",
            json!([{"fields": "newest", "kinds": [30851], "#h": [h.clone()]}]),
        )
        .await;
    // A list leaves the text out; the lines set before and after the convert
    // are one line.
    for kept in [&convert, &started, &assigned] {
        assert!(listed.to_string().contains(&kept.id.to_hex()), "{listed}");
    }
    // Before the startup backfill has checked the kept heads, a list folds the
    // stored changes, found through `idx_events_change_file` by the forms
    // their file has had; it answers the same, the converted lines included.
    let ready = &f.state.field_heads_ready;
    ready.store(false, std::sync::atomic::Ordering::Release);
    let (_, folded) = f
        .request(
            "/query",
            json!([{"fields": "newest", "kinds": [30851], "#h": [h.clone()]}]),
        )
        .await;
    ready.store(true, std::sync::atomic::Ordering::Release);
    let sorted = |v: &Value| {
        let mut ids = ids_of(v);
        ids.sort();
        ids
    };
    assert_eq!(sorted(&folded), sorted(&listed), "the fold: {folded}");
    let (_, found) = f
        .request(
            "/query",
            json!([{"fields": "newest", "kinds": [30851], "search": "zanzibar"}]),
        )
        .await;
    assert!(
        found.to_string().contains(&form.id.to_hex()),
        "search finds the issue: {found}"
    );

    // A form named with its key in capitals is no address the relay writes:
    // accepted, it would hide the file from every list.
    let upper = format!("30852:{}:{d}", owner.to_uppercase());
    let shouting = change(
        &issue_a,
        "osnova.issue",
        &[("form", &upper, &convert)],
        now + 8,
    );
    let (_, body) = f.try_publish(&shouting).await;
    assert!(refused(&body, "one of its first records"), "{body}");

    // Turned back, then converted again: the assignee set as an issue stays.
    let back = change(
        &issue_a,
        "osnova.issue",
        &[
            ("form", &todo_a, &convert),
            ("status", "proposed", &started),
        ],
        now + 9,
    );
    f.publish(&back).await;
    let race = change(
        &issue_a,
        "osnova.issue",
        &[("form", &todo_a, &convert)],
        now + 10,
    );
    let (_, body) = f.try_publish(&race).await;
    assert!(refused(&body, "conflict: form follows"), "{body}");
    let (issues, highlights) = lists().await;
    assert!(
        issues.is_empty() && highlights == vec![todo.id.to_hex()],
        "{issues:?} {highlights:?}"
    );
    let (_, times) = f
        .request(
            "/query",
            json!([{"fields": "times", "kinds": [30851], "#h": [h.clone()]}]),
        )
        .await;
    assert!(
        times.to_string().contains(&issue_a),
        "the times read answers the issue form: {times}"
    );
    let (_, found) = f
        .request(
            "/query",
            json!([{"fields": "newest", "kinds": [30851], "search": "zanzibar"}]),
        )
        .await;
    assert!(!found.to_string().contains(&form.id.to_hex()), "{found}");

    let again = change(
        &todo_a,
        "osnova.highlight",
        &[("form", &issue_a, &back), ("status", "todo", &back)],
        now + 11,
    );
    f.publish(&again).await;
    let (_, listed) = f
        .request(
            "/query",
            json!([{"fields": "newest", "kinds": [30851], "#h": [h.clone()]}]),
        )
        .await;
    assert!(
        listed.to_string().contains(&assigned.id.to_hex()),
        "{listed}"
    );
    let (_, comments) = f
        .request("/query", json!([{"kinds": [1111], "#O": [d.clone()]}]))
        .await;
    assert_eq!(ids_of(&comments), vec![comment.id.to_hex()]);

    // A deleted file converts no more.
    let deleted = change(
        &issue_a,
        "osnova.issue",
        &[("deleted", "true", &todo)],
        now + 12,
    );
    f.publish(&deleted).await;
    let revived = change(
        &issue_a,
        "osnova.issue",
        &[("form", &todo_a, &again)],
        now + 13,
    );
    let (_, body) = f.try_publish(&revived).await;
    assert!(refused(&body, "the file is deleted"), "{body}");
}
