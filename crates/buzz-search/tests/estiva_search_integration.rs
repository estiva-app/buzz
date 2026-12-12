//! Estiva's own search cases, against Postgres: comments (kind:1111) and
//! objects (issues, projects, pages) are searchable, and every search reads
//! typing as word starts (SPEC §5.2).
//!
//! Kept apart from `postgres_fts_integration.rs` so upstream's changes to that
//! file never conflict with ours. Run as that file is run: point
//! BUZZ_TEST_DATABASE_URL at a disposable database.
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/search-matches-every-word-as-a-word-start.md

#[allow(unused_macros, unused_imports)]
mod search_suite;

use buzz_core::CommunityId;
use buzz_search::{ChannelScope, SearchQuery, SearchService};
use search_suite::{insert_event, mk_community, rand_bytes32, setup, teardown};
use sqlx::PgPool;
use uuid::Uuid;

fn service(pool: &PgPool) -> SearchService {
    SearchService::new(buzz_db::SearchStore::from_pool(pool.clone()))
}

/// A NIP-22 kind:1111 comment is searchable under the fresh-install allowlist
/// (0008 + 0035). A file's conversation is written as 1111, and a relay that
/// indexed only kind:9 answered a `search` over `[1111]` with nothing —
/// measured on the Estiva relay, 140 comments, 2026-09-20. A kind the
/// allowlist still leaves out (40001, a channel-create) stays unsearchable,
/// so this proves the wrap added one kind and did not open the column.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn comments_are_searchable_under_the_allowlist() {
    let (pool, schema) = setup().await;

    let c = mk_community(&pool, "comments.example").await;
    let token = "commentkinds_unique_marker_plugh";
    let comment_id = rand_bytes32();
    insert_event(
        &pool,
        c,
        comment_id,
        rand_bytes32(),
        1111,
        &format!("a comment on a file — {token}"),
        None,
        1_700_000_000,
    )
    .await;
    insert_event(
        &pool,
        c,
        rand_bytes32(),
        rand_bytes32(),
        40001,
        &format!("not on the allowlist — {token}"),
        None,
        1_700_000_001,
    )
    .await;

    let svc = service(&pool);
    let result = svc
        .search(&SearchQuery {
            community: c,
            q: token.into(),
            channel_scope: ChannelScope::Any,
            kinds: None,
            authors: None,
            since: None,
            until: None,
            page: 1,
            per_page: 10,
            mode: buzz_search::SearchMode::FullText,
            sort: buzz_search::SearchSort::Relevance,
            from: None,
        })
        .await
        .expect("search ok");

    let kinds: Vec<i32> = result.hits.iter().map(|h| h.kind).collect();
    assert_eq!(
        kinds,
        vec![1111],
        "only the comment is searchable, got kinds={kinds:?}"
    );
    assert_eq!(result.hits[0].event_id, comment_id);

    teardown(pool, &schema).await;
}

/// Insert an event with explicit tags (JSON array of string arrays).
async fn insert_tagged(
    pool: &PgPool,
    community: CommunityId,
    kind: i32,
    tags: serde_json::Value,
    content: &str,
    channel_id: Option<Uuid>,
) -> [u8; 32] {
    let id = rand_bytes32();
    sqlx::query(
        "INSERT INTO events (community_id, id, pubkey, created_at, kind, tags, content, sig, channel_id) \
         VALUES ($1, $2, $3, to_timestamp(1700000000), $4, $5, $6, $7, $8)",
    )
    .bind(community.as_uuid())
    .bind(&id[..])
    .bind(&rand_bytes32()[..])
    .bind(kind)
    .bind(tags)
    .bind(content)
    .bind(b"signature".as_slice())
    .bind(channel_id)
    .execute(pool)
    .await
    .expect("insert tagged event");
    id
}

async fn search_ids(
    pool: &PgPool,
    community: CommunityId,
    q: &str,
    scope: ChannelScope,
    mode: buzz_search::SearchMode,
) -> Vec<[u8; 32]> {
    service(pool)
        .search(&SearchQuery {
            community,
            q: q.into(),
            channel_scope: scope,
            kinds: None,
            authors: None,
            since: None,
            until: None,
            page: 1,
            per_page: 50,
            mode,
            sort: buzz_search::SearchSort::Relevance,
            from: None,
        })
        .await
        .expect("search ok")
        .hits
        .into_iter()
        .map(|h| h.event_id)
        .collect()
}

/// Objects are found by title, an issue also by ref, and a kind:1851 change by
/// the value of a title or ref change aimed at an object (0036, SPEC §5
/// Search). Typing `[` to reference a file in another Folder found nothing on
/// the Estiva relay because none of 30850/30851/30840 was indexed (2026-10-03).
/// Descriptions, other change fields, 1851s aimed at the relay-signed 39000
/// block or at a non-issue's ref, malformed `a` tags, and kind:30078 app data
/// stay unsearchable.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn objects_are_searchable_by_title_and_ref() {
    use buzz_search::SearchMode::{FullText, Prefix};
    use serde_json::json;
    let (pool, schema) = setup().await;
    let c = mk_community(&pool, "objects.example").await;
    let folder_id = Uuid::new_v4();
    let folder = Some(folder_id);
    let issue_addr = "30851:aa:issue-d";

    let issue = insert_tagged(
        &pool,
        c,
        30851,
        json!([
            ["d", "issue-d"],
            ["title", "Picker finds zebrafile"],
            ["ref", "CON-33"],
            ["h", "f"]
        ]),
        "descriptiononly marker in the body",
        folder,
    )
    .await;
    let renamed = insert_tagged(
        &pool,
        c,
        1851,
        json!([
            ["a", issue_addr],
            ["field", "title"],
            ["value", "Renamed to quokkaword"]
        ]),
        "Title → Renamed to quokkaword",
        folder,
    )
    .await;
    let reffed = insert_tagged(
        &pool,
        c,
        1851,
        json!([["a", issue_addr], ["field", "ref"], ["value", "PEE-77"]]),
        "Ref → PEE-77",
        folder,
    )
    .await;
    // A topic with no `h` is channel-less: found under a channel-less scope,
    // exactly as a plain read would return it, and not inside a Folder scope.
    let topic = insert_tagged(
        &pool,
        c,
        30840,
        json!([["d", "t"], ["title", "otterword notes"]]),
        "",
        None,
    )
    .await;
    // The rule, not a list: an object kind nobody named is found by title.
    let article = insert_tagged(
        &pool,
        c,
        30023,
        json!([["d", "x"], ["title", "articleword"]]),
        "",
        folder,
    )
    .await;
    // A project root keeps its name in `name` (1003, SPEC §5.2 and TYPES.md
    // `osnova.project`); a record older than that carries `title` instead.
    // Either is found, and a root with only one of them is not NULL.
    let named_project = insert_tagged(
        &pool,
        c,
        30850,
        json!([
            ["d", "p1"],
            ["name", "Widgets 2: build 1 — messages"],
            ["summary", "summaryonly words"],
            ["buzz-channel", "f"],
            ["key", "WBM"]
        ]),
        "",
        folder,
    )
    .await;
    let titled_project = insert_tagged(
        &pool,
        c,
        30850,
        json!([["d", "p2"], ["title", "pelicanword roadmap"], ["h", "f"]]),
        "",
        folder,
    )
    .await;
    let message = insert_tagged(&pool, c, 9, json!([]), "zebrafile in a message", folder).await;

    // None of these may be found.
    for (kind, tags, content) in [
        (
            1851,
            json!([
                ["a", issue_addr],
                ["field", "status"],
                ["value", "statusword"]
            ]),
            "Status → statusword",
        ),
        (
            1851,
            json!([
                ["a", issue_addr],
                ["field", "description"],
                ["value", "descword"]
            ]),
            "descword",
        ),
        (
            1851,
            json!([
                ["a", "39000:relay:f"],
                ["field", "title"],
                ["value", "groupword"]
            ]),
            "",
        ),
        (
            1851,
            json!([
                ["a", "30179:aa:agent"],
                ["field", "title"],
                ["value", "privatetitleword"]
            ]),
            "",
        ),
        (
            1851,
            json!([["a", "30850:aa:p"], ["field", "ref"], ["value", "projref"]]),
            "",
        ),
        (
            1851,
            json!([
                ["a", "not-an-address"],
                ["field", "title"],
                ["value", "malformedword"]
            ]),
            "",
        ),
        (
            1851,
            json!([["a"], ["field", "title"], ["value", 5]]),
            "malformedword",
        ),
        (
            39000,
            json!([["d", "f"], ["title", "groupword"]]),
            "{\"name\":\"groupword\"}",
        ),
        (
            30078,
            json!([["d", "x"], ["title", "appdataword"], ["t", "read-state"]]),
            "appdataword",
        ),
    ] {
        insert_tagged(&pool, c, kind, tags, content, folder).await;
    }

    let any = || ChannelScope::Any;
    let mut zebra = search_ids(&pool, c, "zebrafile", any(), FullText).await;
    zebra.sort();
    let mut expected = vec![issue, message];
    expected.sort();
    assert_eq!(zebra, expected, "root title and the kind:9 control");
    assert_eq!(
        search_ids(&pool, c, "CON-33", any(), FullText).await,
        vec![issue]
    );
    assert_eq!(
        search_ids(&pool, c, "quokkaword", any(), FullText).await,
        vec![renamed]
    );
    assert_eq!(
        search_ids(&pool, c, "PEE-77", any(), FullText).await,
        vec![reffed]
    );
    assert_eq!(
        search_ids(&pool, c, "articleword", any(), FullText).await,
        vec![article]
    );
    let mut zebra_prefix = search_ids(
        &pool,
        c,
        "zebraf",
        ChannelScope::Channels(vec![folder_id]),
        Prefix,
    )
    .await;
    zebra_prefix.sort();
    assert_eq!(zebra_prefix, expected, "prefix finds the same two");
    for (q, mode) in [
        ("Widgets 2", Prefix),
        ("build", Prefix),
        ("buil", Prefix),
        ("messages", FullText),
    ] {
        assert_eq!(
            search_ids(&pool, c, q, any(), mode).await,
            vec![named_project],
            "a project by a word of its root name: {q}"
        );
    }
    assert_eq!(
        search_ids(&pool, c, "pelicanword", any(), FullText).await,
        vec![titled_project],
        "an older project root by its title"
    );
    assert_eq!(
        search_ids(
            &pool,
            c,
            "otterword",
            ChannelScope::ChannelLessOnly,
            FullText
        )
        .await,
        vec![topic]
    );
    assert!(search_ids(
        &pool,
        c,
        "otterword",
        ChannelScope::Channels(vec![folder_id]),
        FullText
    )
    .await
    .is_empty());
    for word in [
        "descriptiononly",
        "statusword",
        "descword",
        "groupword",
        "projref",
        "malformedword",
        "appdataword",
        "privatetitleword",
        "summaryonly",
        "WBM",
    ] {
        assert!(
            search_ids(&pool, c, word, any(), FullText).await.is_empty(),
            "{word} must not be searchable"
        );
    }

    teardown(pool, &schema).await;
}

/// of a word, in any order; `"…"` is an exact phrase of whole words; `-word`
/// leaves out anything with a word starting that way; whole-word hits rank
/// first. Peek's search found nothing for "Remov" or "remov short" while the
/// shared matcher on the device would have shown the file (2026-10-19).
#[tokio::test]
#[ignore = "requires Postgres"]
async fn word_start_mode_matches_every_word_as_a_word_start() {
    use buzz_search::SearchMode::WordStart;
    use serde_json::json;
    let (pool, schema) = setup().await;
    let c = mk_community(&pool, "wordstart.example").await;

    let remove = insert_tagged(
        &pool,
        c,
        30851,
        json!([
            ["d", "r"],
            ["title", "Remove Short summary from few places"]
        ]),
        "",
        None,
    )
    .await;
    let leaf_one = insert_tagged(
        &pool,
        c,
        30842,
        json!([["d", "l1"], ["title", "Leaf 1"]]),
        "",
        None,
    )
    .await;
    let leaf_probe = insert_tagged(
        &pool,
        c,
        30842,
        json!([["d", "lp"], ["title", "Leaf probe 123830"]]),
        "",
        None,
    )
    .await;
    let sum7 = insert_tagged(
        &pool,
        c,
        30842,
        json!([["d", "s7"], ["title", "sum7 202455"]]),
        "",
        None,
    )
    .await;
    let message = rand_bytes32();
    insert_event(
        &pool,
        c,
        message,
        rand_bytes32(),
        9,
        "the drafted summary is shorter now",
        None,
        1_700_000_000,
    )
    .await;

    let find = |q: &'static str| {
        let pool = pool.clone();
        async move { search_ids(&pool, c, q, ChannelScope::Any, WordStart).await }
    };

    // Every word a prefix, in either order; a word inside another word is not a start.
    assert_eq!(find("Remov").await, vec![remove]);
    assert_eq!(find("remov short").await, vec![remove]);
    assert_eq!(find("short remov").await, vec![remove]);
    assert_eq!(find("sum7 20").await, vec![sum7]);
    assert!(
        find("emove").await.is_empty(),
        "mid-word is not a word start"
    );
    assert!(find("zqxjvk").await.is_empty(), "nonsense control");
    // Messages follow the same rule.
    assert_eq!(find("draft short").await, vec![message]);

    // Whole-word hits rank above word-start hits.
    assert_eq!(find("Leaf 1").await, vec![leaf_one, leaf_probe]);

    // Quotes: whole words, adjacent, in order.
    assert_eq!(find(r#""short summary""#).await, vec![remove]);
    assert!(find(r#""summary short""#).await.is_empty());
    assert!(
        find(r#""short summ""#).await.is_empty(),
        "a phrase is whole words"
    );
    assert_eq!(find(r#""leaf 1""#).await, vec![leaf_one]);

    // Minus leaves out anything with a word starting that way.
    assert!(find("remov -short").await.is_empty());
    assert_eq!(find("leaf -prob").await, vec![leaf_one]);
    assert!(
        find("-leaf").await.is_empty(),
        "only exclusions finds nothing"
    );
    // A minus phrase leaves out those words next to each other, and nothing else.
    assert!(find(r#"remov -"short summary""#).await.is_empty());
    assert_eq!(find(r#"remov -"summary short""#).await, vec![remove]);
    assert_eq!(find(r#"leaf -"leaf probe""#).await, vec![leaf_one]);
    // A quoted word is a whole word: "drafted" stays, unlike `-draft`.
    assert_eq!(find(r#"drafted -"draft""#).await, vec![message]);
    assert!(find("drafted -draft").await.is_empty());
    // An unclosed quote leaves out nothing yet.
    assert_eq!(find(r#"remov -"short summ"#).await, vec![remove]);
    assert!(
        find(r#"-"short summary""#).await.is_empty(),
        "only an excluded phrase finds nothing"
    );

    // `or`, `key:value` and stray punctuation are ordinary input, not operators.
    assert!(
        find("leaf or remov").await.is_empty(),
        "or is a word, ANDed"
    );
    assert_eq!(find("remov, short!").await, vec![remove]);
    assert!(find("title:remov").await.is_empty());

    teardown(pool, &schema).await;
}
