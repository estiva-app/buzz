//! What an app's own key may do (SPEC §2.1), at the wire: over sockets and
//! HTTP requests to a members-only community, with every other key's traffic
//! beside it.
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/an-apps-own-key-may-only-publish-its-description.md
mod postgres_tests {
    use super::super::members_only::postgres_tests::{
        admitted, auth, dropped, frame, nip_oa, relay_state, serve, set_policy, Client,
    };
    use super::super::*;
    use crate::app_key::REFUSAL;
    use base64::Engine as _;
    use buzz_db::Scope;
    use futures_util::SinkExt;
    use nostr::{Event, EventBuilder, Keys, Kind, Tag, Timestamp};
    use serde_json::{json, Value};
    use sha2::Digest as _;
    use tokio_tungstenite::tungstenite::{client::IntoClientRequest, Message};

    struct Bench {
        state: Arc<AppState>,
        community: buzz_core::CommunityId,
        host: String,
        addr: std::net::SocketAddr,
        owner: Keys,
        owner_socket: Client,
        /// An open team the owner made, and a message in it.
        team: String,
        message: Event,
        server: tokio::task::JoinHandle<()>,
    }

    /// A members-only community whose owner has a team with a message in it.
    async fn bench(label: &str) -> Bench {
        let (state, operator) = relay_state(true).await;
        let owner = Keys::generate();
        let host = format!("{label}-{}.example", uuid::Uuid::new_v4());
        let buzz_db::CreateCommunityWithOwnerResult::Created(community) = state
            .db
            .create_community_with_owner(Scope::Fleet, &host, &owner.public_key().to_hex(), &owner)
            .await
            .unwrap()
            .outcome
        else {
            panic!("community")
        };
        set_policy(&state, &operator, community.id, &host, true).await;
        let (addr, server) = serve(&state).await;
        let mut owner_socket = admitted(addr, &host, &owner, None).await;
        let team = uuid::Uuid::new_v4().to_string();
        let create = signed(
            &owner,
            9007,
            &[&["h", &team], &["name", &format!("team-{team}")]],
            "",
        );
        sent(&mut owner_socket, &create).await.expect("a team");
        let message = signed(&owner, 9, &[&["h", &team]], "for the team only");
        sent(&mut owner_socket, &message).await.expect("a message");
        Bench {
            state,
            community: community.id,
            host,
            addr,
            owner,
            owner_socket,
            team,
            message,
            server,
        }
    }

    impl Bench {
        /// The owner lets `key` in as an app, with the kind:9030 it takes.
        async fn add_app(&mut self, key: &Keys) {
            let add = signed(
                &self.owner,
                9030,
                &[&["p", &key.public_key().to_hex()], &["role", "app"]],
                "",
            );
            sent(&mut self.owner_socket, &add).await.expect("add app");
        }

        async fn add_member(&self, key: &Keys, service: bool) {
            let _ = self
                .state
                .db
                .admit_relay_member(
                    self.community,
                    &key.public_key().to_hex(),
                    "member",
                    service,
                    None,
                    &self.state.relay_keypair,
                )
                .await
                .expect("admit");
        }

        /// One HTTP request through the whole router: its status and body.
        async fn http(
            &self,
            method: &str,
            path: &str,
            authorization: String,
            body: Vec<u8>,
        ) -> (StatusCode, String) {
            use tower::ServiceExt as _;
            let hash = hex::encode(sha2::Sha256::digest(&body));
            let request = axum::http::Request::builder()
                .method(method)
                .uri(path)
                .header("host", &self.host)
                .header("content-type", "application/json")
                .header("x-sha-256", hash)
                .header("authorization", authorization)
                .body(axum::body::Body::from(body))
                .unwrap();
            let response = build_router(self.state.clone())
                .oneshot(request)
                .await
                .unwrap();
            let status = response.status();
            let body = axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .unwrap();
            (status, String::from_utf8_lossy(&body).into_owned())
        }

        /// `POST` of `body` to `path`, signed by `key`.
        async fn post(&self, key: &Keys, path: &str, body: &Value) -> (StatusCode, String) {
            let body = body.to_string().into_bytes();
            let url = format!("http://{}{path}", self.host);
            let proof = crate::nip98::nip98_header(key, &url, &body).unwrap();
            self.http("POST", path, proof, body).await
        }
    }

    fn signed(key: &Keys, kind: u16, tags: &[&[&str]], content: &str) -> Event {
        EventBuilder::new(Kind::Custom(kind), content)
            .tags(
                tags.iter()
                    .map(|tag| Tag::parse(tag.iter().copied()).unwrap()),
            )
            .sign_with_keys(key)
            .unwrap()
    }

    fn description(key: &Keys) -> Event {
        signed(
            key,
            31990,
            &[
                &["d", "an-app"],
                &["k", "30840"],
                &["web", "https://example.invalid/<bech32>", "naddr"],
            ],
            r#"{"name":"An app"}"#,
        )
    }

    fn header(event: &Event) -> String {
        format!(
            "Nostr {}",
            base64::engine::general_purpose::STANDARD.encode(serde_json::to_string(event).unwrap())
        )
    }

    /// Sends `ask` and returns the relay's answer to it: the frame that ends a
    /// read, a write's `OK`, or a reconciliation's reply, and the events before
    /// it.
    async fn answer(client: &mut Client, ask: Value) -> (Value, Vec<Value>) {
        client
            .send(Message::Text(ask.to_string().into()))
            .await
            .unwrap();
        let mut events = Vec::new();
        loop {
            let Some(Message::Text(text)) = frame(client).await else {
                panic!("closed before the answer to {ask}")
            };
            let reply: Value = serde_json::from_str(&text).unwrap();
            match reply[0].as_str().unwrap_or_default() {
                "EOSE" | "CLOSED" | "COUNT" | "NEG-MSG" | "NEG-ERR" | "OK" => {
                    return (reply, events)
                }
                "EVENT" => events.push(reply[2].clone()),
                _ => {}
            }
        }
    }

    /// Publishes `event`: `Err` is the relay's reason.
    async fn sent(client: &mut Client, event: &Event) -> Result<(), String> {
        let (ok, _) = answer(client, json!(["EVENT", event])).await;
        assert_eq!(ok[1], event.id.to_hex(), "{ok}");
        match ok[2] == true {
            true => Ok(()),
            false => Err(ok[3].as_str().unwrap_or_default().to_owned()),
        }
    }

    /// Everything an app's key may not publish, by what it is.
    fn writes(bench: &Bench, app: &Keys) -> Vec<(&'static str, Event)> {
        let team = bench.team.as_str();
        let me = app.public_key().to_hex();
        let another = Keys::generate();
        let theirs = format!("31990:{}:an-app", another.public_key().to_hex());
        let mine = format!("31990:{me}:an-app");
        let message = bench.message.id.to_hex();
        let unknown = "ab".repeat(32);
        vec![
            ("a message", signed(app, 9, &[&["h", team]], "hello")),
            (
                "a file",
                signed(
                    app,
                    30851,
                    &[&["d", "x"], &["h", team], &["title", "x"]],
                    "",
                ),
            ),
            (
                "a team",
                signed(
                    app,
                    9007,
                    &[&["h", &uuid::Uuid::new_v4().to_string()], &["name", "mine"]],
                    "",
                ),
            ),
            ("a typing sign", signed(app, 20002, &[&["h", team]], "")),
            ("a profile", signed(app, 0, &[], "{}")),
            (
                "a wrapped message",
                signed(&another, 1059, &[&["p", &me]], "x"),
            ),
            ("another app's description", description(&another)),
            ("a deletion of nothing", signed(app, 5, &[], "")),
            ("a deletion by kind", signed(app, 5, &[&["k", "31990"]], "")),
            (
                "a deletion of another app's description",
                signed(app, 5, &[&["a", &theirs]], ""),
            ),
            (
                "a deletion of its own and another's",
                signed(app, 5, &[&["a", &mine], &["a", &theirs]], ""),
            ),
            (
                "a deletion filed in a team",
                signed(app, 5, &[&["a", &mine], &["h", team]], "a note"),
            ),
            (
                "a deletion of a message",
                signed(app, 5, &[&["e", &message]], ""),
            ),
            (
                "a deletion of an unknown event",
                signed(app, 5, &[&["e", &unknown]], ""),
            ),
        ]
    }

    /// Everything an app's key may not read, as one request's filters.
    fn reads(bench: &Bench) -> Vec<(&'static str, Value)> {
        let team = bench.team.as_str();
        let message = bench.message.id.to_hex();
        let owner = bench.owner.public_key().to_hex();
        vec![
            ("a conversation", json!([{"kinds": [9], "#h": [team]}])),
            ("files", json!([{"kinds": [30851]}])),
            (
                "who is in a team",
                json!([{"kinds": [39002], "#d": [team]}]),
            ),
            ("the member list", json!([{"kinds": [13534]}])),
            ("an event by its id", json!([{"ids": [message]}])),
            ("a person's events", json!([{"authors": [owner]}])),
            ("a search", json!([{"kinds": [31990], "search": "team"}])),
            (
                "descriptions beside a conversation",
                json!([{"kinds": [31990]}, {"kinds": [9], "#h": [team]}]),
            ),
        ]
    }

    /// Mutations: drop the `may_send` call from `enforce_ws_admission` → the
    /// app reads the conversation and posts → RED; drop `set_admitted_app` in
    /// `handle_auth` → the same → RED; accept any `e` target in `may_publish`
    /// → deleting a message is answered with another reason → RED.
    #[tokio::test]
    #[ignore = "requires Postgres and Redis"]
    async fn an_apps_socket_publishes_its_description_and_is_refused_everything_else() {
        let mut bench = bench("app-socket").await;
        let app = Keys::generate();
        bench.add_app(&app).await;
        let mut socket = admitted(bench.addr, &bench.host, &app, None).await;

        // Its description, and taking it back: by address, sent again, and by
        // the id of the one it published.
        let first = description(&app);
        sent(&mut socket, &first).await.expect("publish");
        let read = json!(["REQ", "own", {"kinds": [31990], "authors": [app.public_key()]}]);
        let (end, events) = answer(&mut socket, read.clone()).await;
        assert_eq!((end[0].as_str(), events.len()), (Some("EOSE"), 1), "{end}");
        let mine = format!("31990:{}:an-app", app.public_key().to_hex());
        let id = first.id.to_hex();
        for (how, tag) in [("by address", ["a", &mine]), ("by its id", ["e", &id])] {
            let deletion = signed(&app, 5, &[&tag, &["k", "31990"]], "");
            sent(&mut socket, &deletion).await.expect(how);
            sent(&mut socket, &deletion).await.expect("sent again");
        }
        let (_, events) = answer(&mut socket, read).await;
        assert!(events.is_empty(), "taken back: {events:?}");

        for (what, event) in writes(&bench, &app) {
            let refused = sent(&mut socket, &event).await.expect_err(what);
            assert_eq!(refused, REFUSAL, "{what}");
        }
        for (what, filters) in reads(&bench) {
            let filters = filters.as_array().unwrap();
            for verb in ["REQ", "COUNT"] {
                let mut ask = vec![json!(verb), json!("s")];
                ask.extend(filters.iter().cloned());
                let (reply, events) = answer(&mut socket, Value::Array(ask)).await;
                assert_eq!(reply, json!(["CLOSED", "s", REFUSAL]), "{verb} {what}");
                assert!(events.is_empty(), "{verb} {what}: {events:?}");
            }
        }
        let open = json!(["NEG-OPEN", "n", {"kinds": [9]}, "6100"]);
        let (reply, _) = answer(&mut socket, open).await;
        assert_eq!(reply, json!(["NEG-ERR", "n", REFUSAL]));
        bench.server.abort();
    }

    /// Mutation: pass `Asked::Other` for `/events` or `/query` → the app's own
    /// description is refused → RED; answer `App` as `Member` in
    /// `enforce_relay_membership_for` → every refused row goes through → RED.
    #[tokio::test]
    #[ignore = "requires Postgres and Redis"]
    async fn an_apps_requests_publish_its_description_and_are_refused_everything_else() {
        let mut bench = bench("app-http").await;
        let app = Keys::generate();
        bench.add_app(&app).await;

        let (status, body) = bench.post(&app, "/events", &json!(description(&app))).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let own = json!([{"kinds": [0, 31990], "authors": [app.public_key()]}]);
        let (status, body) = bench.post(&app, "/query", &own).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let events: Vec<Value> = serde_json::from_str(&body).unwrap();
        assert_eq!(events.len(), 1, "{body}");
        let (status, body) = bench.post(&app, "/count", &own).await;
        assert_eq!(status, StatusCode::OK, "{body}");

        let mut answered_otherwise = Vec::new();
        let mut refused = |what: &str, (status, body): (StatusCode, String)| {
            if status != StatusCode::FORBIDDEN || !body.contains(REFUSAL) {
                answered_otherwise.push(format!("{what}: {status} {body}"));
            }
        };
        for (what, event) in writes(&bench, &app) {
            // The request is the app's; `/events` takes only its signer's own.
            if event.pubkey == app.public_key() {
                refused(what, bench.post(&app, "/events", &json!(event)).await);
            }
        }
        for (what, filters) in reads(&bench) {
            for path in ["/query", "/count"] {
                refused(what, bench.post(&app, path, &filters).await);
            }
        }
        let fields = json!([{"kinds": [31990], "fields": [["title"]]}]);
        refused("a field query", bench.post(&app, "/query", &fields).await);
        for path in ["/api/invites", "/profiles/search"] {
            let body = json!({"query": "a"});
            refused(path, bench.post(&app, path, &body).await);
        }

        // Files in and out, and git, each signed as its clients sign it.
        let blob = b"a picture".to_vec();
        let sha = hex::encode(sha2::Sha256::digest(&blob));
        let expires = (Timestamp::now().as_secs() + 300).to_string();
        let proof = |verb: &str| {
            let tags: [&[&str]; 4] = [
                &["t", verb],
                &["x", &sha],
                &["expiration", &expires],
                &["server", &bench.host],
            ];
            header(&signed(&app, 24242, &tags, "a file"))
        };
        refused(
            "an upload",
            bench.http("PUT", "/upload", proof("upload"), blob).await,
        );
        let path = format!("/media/{sha}");
        refused(
            "a download",
            bench.http("GET", &path, proof("get"), Vec::new()).await,
        );
        let repo = format!("/git/{}/r.git", bench.owner.public_key().to_hex());
        let url = format!("http://{}{repo}", bench.host);
        let git = signed(&app, 27235, &[&["u", &url], &["method", "GET"]], "");
        let path = format!("{repo}/info/refs?service=git-upload-pack");
        refused(
            "git",
            bench.http("GET", &path, header(&git), Vec::new()).await,
        );
        let url = format!("http://{}/api/members", bench.host);
        let roster = signed(&app, 27235, &[&["u", &url], &["method", "GET"]], "");
        refused(
            "the member list's own route",
            bench
                .http("GET", "/api/members", header(&roster), Vec::new())
                .await,
        );
        assert!(answered_otherwise.is_empty(), "{answered_otherwise:#?}");
        bench.server.abort();
    }

    /// An invite is how a key joins; an app's is on the list and joins
    /// nothing. Mutation: drop the role check in `claim_invite_authed` → the
    /// claim answers `already_member` → RED.
    #[tokio::test]
    #[ignore = "requires Postgres and Redis"]
    async fn an_app_claims_no_invite() {
        let mut bench = bench("app-invite").await;
        let app = Keys::generate();
        bench.add_app(&app).await;
        let (status, body) = bench.post(&bench.owner, "/api/invites", &json!({})).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let invite: Value = serde_json::from_str(&body).unwrap();
        let claim = json!({"code": invite["code"]});
        let (status, body) = bench.post(&app, "/api/invites/claim", &claim).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert!(body.contains(REFUSAL), "{body}");
        bench.server.abort();
    }

    /// Mutation: in the huddle handler, let the `App` arm and the final check's
    /// `AsApp` both through → it joins as anyone who may read the team → RED.
    /// Either one alone still refuses.
    #[tokio::test]
    #[ignore = "requires Postgres and Redis"]
    async fn an_app_joins_no_huddle() {
        let mut bench = bench("app-huddle").await;
        let app = Keys::generate();
        bench.add_app(&app).await;
        let mut request = format!("ws://{}/huddle/{}/audio", bench.addr, bench.team)
            .into_client_request()
            .unwrap();
        request
            .headers_mut()
            .insert("host", bench.host.parse().unwrap());
        let (mut client, _) = tokio_tungstenite::connect_async(request).await.unwrap();
        let Some(Message::Text(challenge)) = frame(&mut client).await else {
            panic!("challenge")
        };
        let challenge: Value = serde_json::from_str(&challenge).unwrap();
        let relay = format!("ws://{}", bench.host);
        let challenge = challenge["challenge"].as_str().unwrap();
        let event = signed(
            &app,
            22242,
            &[&["relay", &relay], &["challenge", challenge]],
            "",
        );
        let join = json!({"type": "auth", "event": event, "parent_channel_id": null, "protocol_version": 1});
        client
            .send(Message::Text(join.to_string().into()))
            .await
            .unwrap();
        let Some(Message::Text(reply)) = frame(&mut client).await else {
            panic!("closed without a reason")
        };
        let reply: Value = serde_json::from_str(&reply).unwrap();
        assert_eq!(reply, json!({"type": "error", "message": REFUSAL}));
        bench.server.abort();
    }

    /// A session opened while the key was a person's closes when the key
    /// becomes an app's, saying why, and the next one is judged as an app's.
    /// Its own agents lose theirs too, and sign in no more.
    /// The members-only sweep keeps the new session and closes one that was
    /// never marked as an app's, should its own close have been missed.
    /// Mutations: drop `close_live_access` from `add_app` → the session goes
    /// on reading → RED; let an `app` row through `owner_admits` → the agent
    /// signs in → RED; in `disconnect_non_members`, close every app's session
    /// → the marked one goes → RED, keep every one → the missed ones stay →
    /// RED, or drop its app check → the one let in by its owner stays → RED;
    /// in `is_own_description_id`, drop the signer or the kind → another app's
    /// or its own older event is taken → RED.
    #[tokio::test]
    #[ignore = "requires Postgres and Redis"]
    async fn a_session_from_before_the_key_became_an_app_closes() {
        let mut bench = bench("app-became").await;
        let (app, agent) = (Keys::generate(), Keys::generate());
        bench.add_member(&app, true).await;
        crate::test_support::profile_names_owner(
            &bench.state.db,
            bench.community,
            agent.public_key().as_bytes(),
            app.public_key().as_bytes(),
        )
        .await;
        let tag = nip_oa(&app, &agent);
        let mut socket = admitted(bench.addr, &bench.host, &app, None).await;
        let mut agents = admitted(bench.addr, &bench.host, &agent, Some(&tag)).await;
        let conversation = json!(["REQ", "s", {"kinds": [9], "#h": [bench.team]}]);
        let (_, events) = answer(&mut socket, conversation.clone()).await;
        assert_eq!(events.len(), 1, "a service reads an open team");
        let before = signed(&app, 0, &[], "{}");
        sent(&mut socket, &before).await.expect("a profile, before");

        bench.add_app(&app).await;
        dropped(&mut socket).await;
        dropped(&mut agents).await;

        let mut socket = admitted(bench.addr, &bench.host, &app, None).await;
        let (reply, _) = answer(&mut socket, conversation).await;
        assert_eq!(reply, json!(["CLOSED", "s", REFUSAL]));
        let (_, ok) = auth(bench.addr, &bench.host, &agent, Some(&tag)).await;
        assert_eq!(ok[2], false, "an app brings nobody in: {ok}");

        // One session of its own, and one let in through its owner.
        let (missed, owned) = (Keys::generate(), Keys::generate());
        bench.add_member(&missed, true).await;
        crate::test_support::profile_names_owner(
            &bench.state.db,
            bench.community,
            owned.public_key().as_bytes(),
            bench.owner.public_key().as_bytes(),
        )
        .await;
        let tag = nip_oa(&bench.owner, &owned);
        let mut unmarked = admitted(bench.addr, &bench.host, &missed, None).await;
        let mut through_owner = admitted(bench.addr, &bench.host, &owned, Some(&tag)).await;
        for key in [&missed, &owned] {
            let _ = bench
                .state
                .db
                .admit_relay_app(
                    bench.community,
                    &key.public_key().to_hex(),
                    None,
                    &bench.state.relay_keypair,
                )
                .await
                .expect("became an app, and nobody closed its session");
        }
        let closed = bench.state.disconnect_non_members(bench.community).await;
        assert_eq!(closed.unwrap(), 2, "only the unmarked sessions");
        dropped(&mut unmarked).await;
        dropped(&mut through_owner).await;

        let mut other = admitted(bench.addr, &bench.host, &missed, None).await;
        let theirs = description(&missed);
        sent(&mut other, &theirs).await.expect("another app's");
        for (what, id) in [
            ("its own from before", before.id),
            ("another app's description", theirs.id),
        ] {
            let take_back = signed(&app, 5, &[&["e", &id.to_hex()]], "");
            let refused = sent(&mut socket, &take_back).await;
            assert_eq!(refused, Err(REFUSAL.to_owned()), "{what}");
        }
        let read = json!(["REQ", "own", {"kinds": [31990]}]);
        let (reply, _) = answer(&mut socket, read).await;
        assert_eq!(reply[0], "EOSE", "the app's own session stays: {reply}");
        bench.server.abort();
    }

    /// Creating a team seats its creator and the people it names, and a
    /// service is on no team (SPEC §3.4), nor on a channel of another type.
    /// Mutations: drop the `is_service` loop from the `kind:9007` check → all
    /// three are created → RED; run it only for teams → the system one is →
    /// RED.
    #[tokio::test]
    #[ignore = "requires Postgres and Redis"]
    async fn a_service_neither_creates_a_team_nor_starts_on_one() {
        let mut bench = bench("service-team").await;
        let service = Keys::generate();
        bench.add_member(&service, true).await;
        let hex = service.public_key().to_hex();
        let mut socket = admitted(bench.addr, &bench.host, &service, None).await;
        let ids: [String; 3] = std::array::from_fn(|_| uuid::Uuid::new_v4().to_string());
        let own = signed(&service, 9007, &[&["h", &ids[0]], &["name", "own"]], "");
        let named = signed(
            &bench.owner,
            9007,
            &[&["h", &ids[1]], &["name", "named"], &["p", &hex]],
            "",
        );
        let system = signed(
            &service,
            9007,
            &[
                &["h", &ids[2]],
                &["name", "system"],
                &["channel_type", "system"],
                &["visibility", "private"],
            ],
            "",
        );
        for refused in [
            sent(&mut socket, &own).await,
            sent(&mut socket, &system).await,
            sent(&mut bench.owner_socket, &named).await,
        ] {
            let refused = refused.expect_err("a service on a team");
            assert!(refused.contains("service-key: "), "{refused}");
        }
        bench.server.abort();
    }
}
