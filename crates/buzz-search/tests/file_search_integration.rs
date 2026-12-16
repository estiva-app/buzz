//! Estiva: search over each file's current fields (SPEC §6.13), through the
//! relay's own write transactions on Postgres: a first record, a checked
//! change, and a deletion each rewrite the file's words, and a search reads
//! them with SPEC §5.2's typing rule.
//!
//! Run through `scripts/postgres-test-run.sh -p buzz-search --tests`, or point
//! BUZZ_TEST_DATABASE_URL at a disposable database.

use std::collections::HashMap;
use std::sync::Mutex;

use buzz_core::fields::{self, FileAddress};
use buzz_core::CommunityId;
use buzz_db::fields::ChangeWriteStatus;
use buzz_db::file_search::{FileHit, FileSearchQuery};
use buzz_db::Db;
use buzz_search::WordStartSql;
use nostr::{Event, EventBuilder, Keys, Kind, Tag, Timestamp};
use serde_json::json;
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

const TEST_DB_URL: &str = "postgres://buzz:buzz_dev@localhost:5432/buzz"; // sadscan:disable np.postgres.1 -- local test-only credentials
const T0: u64 = 1_800_000_000;

struct Fixture {
    db: Db,
    community: CommunityId,
    /// The QA Folder every project here is filed in.
    home: Uuid,
    qa1: Keys,
    /// Each file's first record (field `""`) and each field's current
    /// change, by `(d, field)`, so a change names the one it follows (§6.13).
    heads: Mutex<HashMap<(String, String), String>>,
}

impl Fixture {
    async fn new() -> Self {
        let url =
            std::env::var("BUZZ_TEST_DATABASE_URL").unwrap_or_else(|_| TEST_DB_URL.to_string());
        let pool = PgPoolOptions::new()
            .max_connections(5)
            .connect(&url)
            .await
            .expect("connect test database");
        if std::env::var("BUZZ_TEST_SCHEMA_MODE").as_deref() != Ok("desired") {
            buzz_db::migration::run_migrations(&pool)
                .await
                .expect("apply production migrations");
        }
        let db = Db::from_pool(pool);
        db.maintain_partitions(
            1,
            buzz_db::partition::PartitionMaintenancePolicy {
                create_enabled: true,
                advance_enabled: false,
            },
        )
        .await
        .expect("partitions");
        let community = CommunityId::from_uuid(Uuid::new_v4());
        sqlx::query("INSERT INTO communities (id, host) VALUES ($1, $2)")
            .bind(community.as_uuid())
            .bind(format!("search-{}.test", community.as_uuid()))
            .execute(db.pool())
            .await
            .expect("insert community");
        Self {
            db,
            community,
            home: Uuid::new_v4(),
            qa1: Keys::generate(),
            heads: Mutex::default(),
        }
    }

    fn sign(&self, kind: u16, at: u64, content: &str, tags: Vec<Vec<String>>) -> Event {
        EventBuilder::new(Kind::Custom(kind), content)
            .tags(tags.into_iter().map(|t| Tag::parse(t).unwrap()))
            .custom_created_at(Timestamp::from(at))
            .sign_with_keys(&self.qa1)
            .unwrap()
    }

    /// Store a first record, as the relay held it, and note it as what each
    /// field's first change follows.
    async fn store_root(&self, root: &Event, d: &str) {
        self.db
            .replace_parameterized_event_with_status(
                buzz_db::Scope::channel_or_home(self.community, None),
                root,
                d,
            )
            .await
            .expect("store first record");
        let key = (d.to_owned(), String::new());
        self.heads.lock().unwrap().insert(key, root.id.to_hex());
    }

    /// A project's first record by QA-1, named `name`, filed in the home.
    async fn project(&self, d: &str, name: &str, extra: &[[&str; 2]]) -> FileAddress {
        let mut tags = vec![
            vec!["d".to_owned(), d.to_owned()],
            vec!["name".to_owned(), name.to_owned()],
            vec!["h".to_owned(), self.home.to_string()],
        ];
        tags.extend(
            extra
                .iter()
                .map(|[n, v]| vec![(*n).to_owned(), (*v).to_owned()]),
        );
        let root = self.sign(30850, T0, "", tags);
        self.store_root(&root, d).await;
        FileAddress {
            kind: 30850,
            pubkey: self.qa1.public_key().to_hex(),
            d: d.to_owned(),
        }
    }

    /// A change setting one field, filed in `h`, `step` seconds after T0.
    async fn try_set_in(
        &self,
        file: &FileAddress,
        h: &str,
        step: u64,
        field: &str,
        value: &str,
        extra: &[[&str; 2]],
    ) -> (Event, ChangeWriteStatus) {
        let mut tags = vec![
            vec!["a".to_owned(), file.to_tag_value()],
            vec!["O".to_owned(), file.d.clone()],
            vec!["field".to_owned(), field.to_owned()],
            vec!["value".to_owned(), value.to_owned()],
            vec!["h".to_owned(), h.to_owned()],
        ];
        tags.extend(
            extra
                .iter()
                .map(|[n, v]| vec![(*n).to_owned(), (*v).to_owned()]),
        );
        let key = (file.d.clone(), field.to_owned());
        let prev = {
            let heads = self.heads.lock().unwrap();
            heads
                .get(&key)
                .or_else(|| heads.get(&(file.d.clone(), String::new())))
                .cloned()
                .expect("a stored first record")
        };
        tags.push(vec!["prev".to_owned(), prev]);
        let event = self.sign(1851, T0 + step, "", tags);
        let parsed: Vec<Vec<String>> = event.tags.iter().map(|t| t.as_slice().to_vec()).collect();
        let change = fields::parse_change(
            &event.id.to_hex(),
            event.created_at.as_secs() as i64,
            &parsed,
        )
        .unwrap()
        .unwrap();
        let (_, status) = self
            .db
            .insert_change_checked(self.community, &event, &change, None, None, false)
            .await
            .expect("store change");
        if status == ChangeWriteStatus::Inserted {
            self.heads.lock().unwrap().insert(key, event.id.to_hex());
        }
        (event, status)
    }

    /// [`Self::try_set_in`], which the relay takes.
    async fn set_in(
        &self,
        file: &FileAddress,
        h: &str,
        step: u64,
        field: &str,
        value: &str,
        extra: &[[&str; 2]],
    ) -> Event {
        let (event, status) = self.try_set_in(file, h, step, field, value, extra).await;
        assert_eq!(status, ChangeWriteStatus::Inserted);
        event
    }

    async fn set(&self, file: &FileAddress, step: u64, field: &str, value: &str) -> Event {
        let home = self.home.to_string();
        self.set_in(file, &home, step, field, value, &[]).await
    }

    /// Set the text as a block document of one paragraph.
    async fn text(&self, file: &FileAddress, step: u64, words: &str) -> Event {
        let home = self.home.to_string();
        let doc = json!({"type": "doc", "content": [{"type": "paragraph", "id": "p1",
            "content": [{"type": "text", "text": words}]}]})
        .to_string();
        self.set_in(
            file,
            &home,
            step,
            "description",
            &doc,
            &[["content-format", "estiva-blocks-1"]],
        )
        .await
    }

    async fn search_as(&self, homes: Vec<Uuid>, typed: &str) -> Vec<FileHit> {
        self.search_kind(30850, homes, typed).await
    }

    /// An issue in the home: `title`, `content` as its first record's text,
    /// and `extra` tags (a summary, a ref).
    async fn issue(&self, d: &str, title: &str, content: &str, extra: &[[&str; 2]]) -> FileAddress {
        let mut tags = vec![
            vec!["d".to_owned(), d.to_owned()],
            vec!["title".to_owned(), title.to_owned()],
            vec!["h".to_owned(), self.home.to_string()],
        ];
        tags.extend(
            extra
                .iter()
                .map(|[n, v]| vec![(*n).to_owned(), (*v).to_owned()]),
        );
        let root = self.sign(30851, T0, content, tags);
        self.store_root(&root, d).await;
        FileAddress {
            kind: 30851,
            pubkey: self.qa1.public_key().to_hex(),
            d: d.to_owned(),
        }
    }

    /// The issues a reader of `homes` finds, by id.
    async fn found_issues(&self, homes: Vec<Uuid>, typed: &str) -> Vec<String> {
        self.search_kind(30851, homes, typed)
            .await
            .into_iter()
            .map(|h| h.file.d)
            .collect()
    }

    async fn search_kind(&self, kind: u32, homes: Vec<Uuid>, typed: &str) -> Vec<FileHit> {
        let Some(words) = WordStartSql::new(typed) else {
            return Vec::new();
        };
        self.db
            .search_files(
                self.community,
                &FileSearchQuery {
                    kinds: vec![kind],
                    homes,
                    authors: None,
                    ids: None,
                    types: None,
                    limit: 20,
                },
                &words,
            )
            .await
            .expect("search")
    }

    /// The files a reader of the home finds, by id.
    async fn found(&self, typed: &str) -> Vec<String> {
        self.search_as(vec![self.home], typed)
            .await
            .into_iter()
            .map(|h| h.file.d)
            .collect()
    }

    async fn around(&self, file: &FileAddress, typed: &str) -> Option<String> {
        let words = WordStartSql::new(typed).unwrap();
        self.db
            .search_files_around(self.community, std::slice::from_ref(file), &words)
            .await
            .expect("around")
            .remove(file)
    }

    async fn remove(&self, event: &Event) {
        assert!(self
            .db
            .soft_delete_event_and_update_thread(
                buzz_db::Scope::Community(self.community),
                event.id.as_bytes().as_slice(),
                None,
                None
            )
            .await
            .expect("remove for good"));
    }
}

/// Done-when leg 1: a word only in the text, as a word start, finds the
/// project; its middle does not, nor a block's type; a later text without it
/// finds nothing. A word only in an older title finds nothing either, while
/// the current title does (the negative control).
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_text_word_finds_the_project_until_a_later_text_drops_it() {
    let f = Fixture::new().await;
    let p = f.project("p1", "Atlas plan", &[]).await;
    f.text(&p, 1, "the rollout of zanzibarquux starts in May")
        .await;

    let hits = f.search_as(vec![f.home], "zanzib").await;
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].fields, vec!["text"]);
    let around = f.around(&p, "zanzib").await.unwrap();
    assert!(around.contains("zanzibarquux"), "{around}");
    assert!(f.found("nzibar").await.is_empty(), "a word's middle");
    assert!(f.found("paragraph").await.is_empty(), "a block's type");
    assert!(f.found("zqxj").await.is_empty(), "a nonsense word");

    f.text(&p, 2, "the rollout starts in May").await;
    assert!(
        f.found("zanzib").await.is_empty(),
        "removed by a later text"
    );
    assert_eq!(f.found("rollout").await, vec!["p1"]);

    f.set(&p, 3, "title", "Borealis plan").await;
    assert!(f.found("atlas").await.is_empty(), "an older title");
    assert_eq!(f.found("boreal").await, vec!["p1"]);
}

/// Done-when leg 2: only a reader of the project's home finds it, and a
/// change filed in another Folder adds no words: the relay refuses it (§6.13),
/// and a reader would never fold it (§6.2).
#[tokio::test]
#[ignore = "requires Postgres"]
async fn only_a_reader_of_the_home_finds_the_project() {
    let f = Fixture::new().await;
    let p = f.project("p1", "Private plan", &[]).await;
    f.text(&p, 1, "quokkasecret budget").await;

    assert!(f.search_as(vec![], "quokka").await.is_empty());
    assert!(f.search_as(vec![Uuid::new_v4()], "quokka").await.is_empty());
    assert_eq!(f.found("quokka").await, vec!["p1"]);

    let elsewhere = Uuid::new_v4().to_string();
    let (_, status) = f
        .try_set_in(&p, &elsewhere, 2, "summary", "wombatword", &[])
        .await;
    assert!(
        matches!(status, ChangeWriteStatus::Refused(_)),
        "{status:?}"
    );
    assert!(f.found("wombat").await.is_empty());
    assert!(f
        .search_as(vec![f.home, elsewhere.parse().unwrap()], "wombat")
        .await
        .is_empty());
}

/// Done-when leg 3: a deleted project is not found; restored, it is. A first
/// record removed by address takes the file out entirely.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_deleted_project_is_not_found_and_a_restored_one_is() {
    let f = Fixture::new().await;
    let p = f.project("p1", "Delta plan", &[]).await;
    f.set(&p, 1, "deleted", "true").await;
    assert!(f.found("delta").await.is_empty());
    f.set(&p, 2, "deleted", "").await;
    assert_eq!(f.found("delta").await, vec!["p1"]);

    // A status change leaves the words alone.
    f.set(&p, 3, "status", "completed").await;
    assert_eq!(f.found("delta").await, vec!["p1"]);

    let pubkey = f.qa1.public_key().to_bytes();
    assert!(f
        .db
        .soft_delete_by_coordinate(
            buzz_db::Scope::Home(f.community),
            30850,
            &pubkey,
            "p1",
            (T0 + 10) as i64
        )
        .await
        .unwrap());
    assert!(f.found("delta").await.is_empty());
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM file_search WHERE community_id = $1")
        .bind(f.community.as_uuid())
        .fetch_one(f.db.pool())
        .await
        .unwrap();
    assert_eq!(rows, 0);
}

/// Done-when leg 4, SPEC §6.5's password steps: once the text is saved
/// without the word, nothing finds it, and still nothing after the earlier
/// change that carried it is removed for good. Removing the newest change
/// instead makes the newest remaining one count.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_pasted_password_is_not_found_once_saved_without_it_or_removed() {
    let f = Fixture::new().await;
    let p = f.project("p1", "Echo plan", &[]).await;
    let pasted = f.text(&p, 1, "notes hunter2xyzzy more notes").await;
    assert_eq!(f.found("hunter2x").await, vec!["p1"]);
    f.text(&p, 2, "notes more notes").await;
    assert!(f.found("hunter2x").await.is_empty());
    f.remove(&pasted).await;
    assert!(f.found("hunter2x").await.is_empty());
    assert_eq!(f.found("notes").await, vec!["p1"]);

    // The other way round: remove the current change, and the one before it
    // counts again.
    let q = f.project("q1", "Foxtrot plan", &[]).await;
    f.text(&q, 1, "first draft kiwiword").await;
    let newest = f.text(&q, 2, "second draft").await;
    assert!(f.found("kiwiw").await.is_empty());
    f.remove(&newest).await;
    assert_eq!(f.found("kiwiw").await, vec!["q1"]);
}

/// Done-when leg 5: a title match comes above a text-only match; a hit names
/// every field holding a typed word, best first.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_title_match_comes_above_a_text_match_and_names_every_field() {
    let f = Fixture::new().await;
    let in_text = f.project("t1", "Golf plan", &[]).await;
    f.text(&in_text, 1, "the moonrise review").await;
    let in_title = f
        .project("t2", "Moonrise review", &[["summary", "Hotel summary"]])
        .await;

    let hits = f.search_as(vec![f.home], "moonr").await;
    let order: Vec<&str> = hits.iter().map(|h| h.file.d.as_str()).collect();
    assert_eq!(order, vec!["t2", "t1"]);
    assert_eq!(hits[0].fields, vec!["title"]);
    assert_eq!(hits[1].fields, vec!["text"]);

    let spread = f.search_as(vec![f.home], "golf moonr").await;
    assert_eq!(spread.len(), 1);
    assert_eq!(spread[0].fields, vec!["title", "text"]);
    let both = f.search_as(vec![f.home], "moonr hotel").await;
    assert_eq!(both[0].fields, vec!["title", "summary"]);
    assert!(f.around(&in_title, "moonr hotel").await.is_none());

    f.set(&in_text, 2, "key", "INDIA").await;
    let by_key = f.search_as(vec![f.home], "india").await;
    assert_eq!(by_key[0].fields, vec!["key"]);
}

/// Unlabelled marker text (SPEC §13.4) is read for its words, and a word only
/// in a link's URL finds nothing.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn unlabelled_marker_text_is_found_by_its_words_not_its_link_urls() {
    let f = Fixture::new().await;
    let p = f
        .project(
            "m1",
            "Juliet plan",
            &[[
                "description",
                "**Kilo** notes, see [the docs](https://x.example/limaword)",
            ]],
        )
        .await;
    assert_eq!(f.found("kilo").await, vec!["m1"]);
    assert!(f.found("limaword").await.is_empty());
    let around = f.around(&p, "kilo").await.unwrap();
    assert!(!around.contains("**"), "{around}");
}

/// The backfill fills the rows of files written before the index, counts
/// them, and leaves nothing missing; a second run changes nothing.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn the_backfill_indexes_every_project_and_is_idempotent() {
    let f = Fixture::new().await;
    let p = f.project("b1", "Mike plan", &[]).await;
    f.text(&p, 1, "novemberword").await;
    f.project("b2", "Oscar plan", &[]).await;
    sqlx::query("DELETE FROM file_search WHERE community_id = $1")
        .bind(f.community.as_uuid())
        .execute(f.db.pool())
        .await
        .unwrap();
    assert!(f.found("novemb").await.is_empty());

    let count =
        f.db.backfill_file_search(f.community, 30850, "osnova.project")
            .await
            .unwrap();
    assert_eq!(
        (
            count.rows_before,
            count.files,
            count.rows_after,
            count.missing
        ),
        (0, 2, 2, 0)
    );
    assert_eq!(f.found("novemb").await, vec!["b1"]);
    let again =
        f.db.backfill_file_search(f.community, 30850, "osnova.project")
            .await
            .unwrap();
    assert_eq!(
        (again.rows_before, again.rows_after, again.missing),
        (2, 2, 0)
    );
}

/// ISS-2: an issue is found by a word of its current title, summary, ref or
/// text; its first record's content is its text only until its text is first
/// changed; a reader of another team finds nothing; and the issue backfill
/// fills issues alone, counting them on their own.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn an_issue_is_found_by_the_words_of_its_current_fields() {
    let f = Fixture::new().await;
    let i = f
        .issue(
            "i1",
            "Sprocket rollout",
            "the zanzibar plan",
            &[["summary", "about gizmos"], ["ref", "QZX-7"]],
        )
        .await;
    for typed in ["sprock", "gizmo", "QZX-7", "zanzib"] {
        assert_eq!(
            f.found_issues(vec![f.home], typed).await,
            vec!["i1"],
            "{typed}"
        );
    }
    assert!(
        f.found("sprock").await.is_empty(),
        "a project search finds no issue"
    );
    f.text(&i, 1, "the oxford plan").await;
    assert!(f.found_issues(vec![f.home], "zanzib").await.is_empty());
    assert_eq!(f.found_issues(vec![f.home], "oxfor").await, vec!["i1"]);
    f.set(&i, 2, "ref", "QZY-8").await;
    assert!(f.found_issues(vec![f.home], "QZX-7").await.is_empty());
    assert_eq!(f.found_issues(vec![f.home], "QZY-8").await, vec!["i1"]);
    assert!(f
        .found_issues(vec![Uuid::new_v4()], "sprock")
        .await
        .is_empty());

    sqlx::query("DELETE FROM file_search WHERE community_id = $1")
        .bind(f.community.as_uuid())
        .execute(f.db.pool())
        .await
        .unwrap();
    f.project("p1", "Mike plan", &[]).await;
    let count =
        f.db.backfill_file_search(f.community, 30851, "osnova.issue")
            .await
            .unwrap();
    assert_eq!((count.files, count.rows_after, count.missing), (1, 1, 0));
    assert_eq!(f.found_issues(vec![f.home], "oxfor").await, vec!["i1"]);
}

/// An issue record whose file's current form is another one (a To-do) is not
/// the issue list's to index, so the backfill does not count it missing. It
/// did on production from 4 Dec: the backfill never finished, rewrote every
/// issue's row every 75 s, and issue word search stayed unadvertised.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn an_issue_record_of_a_file_now_in_another_form_is_not_missing() {
    let f = Fixture::new().await;
    f.issue("i1", "Sprocket rollout", "", &[]).await;
    f.issue("i2", "Widget rollout", "", &[]).await;
    let todo = format!("30852:{}:i2", f.qa1.public_key().to_hex());
    sqlx::query(
        "INSERT INTO file_forms (community_id, d, first_form, current_form) \
         VALUES ($1, 'i2', $2, $2) \
         ON CONFLICT (community_id, d) DO UPDATE SET current_form = $2",
    )
    .bind(f.community.as_uuid())
    .bind(&todo)
    .execute(f.db.pool())
    .await
    .unwrap();

    let count =
        f.db.backfill_file_search(f.community, 30851, "osnova.issue")
            .await
            .unwrap();
    assert_eq!((count.rows_after, count.missing), (1, 0));
    assert_eq!(f.found_issues(vec![f.home], "sprock").await, vec!["i1"]);
}
