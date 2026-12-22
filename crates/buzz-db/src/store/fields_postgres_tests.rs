//! PostgreSQL regression tests for a file's fields kept in order: the checked
//! change insert, the list's newest changes, the fence, and one id per file.
use super::fields::ChangeWriteStatus;
use super::replaceable::ParameterizedReplaceStatus;
use crate::Db;
use buzz_core::fields;
use buzz_core::CommunityId;
use nostr::{Event, EventBuilder, Keys, Kind, Tag, Timestamp};
use sqlx::PgPool;
use uuid::Uuid;

const FOLDER: &str = "a78e60b1-a41f-48c9-bcb0-6ceacdee8c69";
const T0: u64 = 1_800_000_000;

struct Fixture {
    db: Db,
    community: CommunityId,
    qa1: Keys,
    qa2: Keys,
}

impl Fixture {
    async fn new() -> Self {
        let pool = PgPool::connect(&crate::test_support::database_url())
            .await
            .unwrap();
        if std::env::var("BUZZ_TEST_SCHEMA_MODE").as_deref() != Ok("desired") {
            crate::migration::run_migrations(&pool).await.unwrap();
        }
        let db = Db::from_pool(pool);
        db.maintain_partitions(
            1,
            crate::partition::PartitionMaintenancePolicy {
                create_enabled: true,
                advance_enabled: false,
            },
        )
        .await
        .unwrap();
        let community = CommunityId::from_uuid(Uuid::new_v4());
        sqlx::query("INSERT INTO communities(id,host) VALUES($1,$2)")
            .bind(community.as_uuid())
            .bind(format!("fields-{}.test", community.as_uuid()))
            .execute(&db.pool)
            .await
            .unwrap();
        Self {
            db,
            community,
            qa1: Keys::generate(),
            qa2: Keys::generate(),
        }
    }

    fn sign(key: &Keys, kind: u16, at: u64, tags: Vec<Vec<String>>) -> Event {
        EventBuilder::new(Kind::Custom(kind), "")
            .tags(tags.into_iter().map(|t| Tag::parse(t).unwrap()))
            .custom_created_at(Timestamp::from(at))
            .sign_with_keys(key)
            .unwrap()
    }

    /// A project's first record by QA-1, placed in the QA Folder.
    async fn project(&self, d: &str) -> Event {
        self.first_record(30850, d, "buzz-channel").await
    }

    /// An issue filed in `FOLDER`, by `h` as Ship files one.
    async fn issue(&self, d: &str) -> Event {
        self.first_record(30851, d, "h").await
    }

    async fn first_record(&self, kind: u16, d: &str, team_tag: &str) -> Event {
        let root = Self::sign(
            &self.qa1,
            kind,
            T0,
            vec![
                vec!["d".into(), d.into()],
                vec!["title".into(), "P".into()],
                vec![team_tag.into(), FOLDER.into()],
            ],
        );
        let result = self
            .db
            .replace_parameterized_event_with_status(crate::Scope::channel_or_home(self.community, None), &root, d)
            .await
            .unwrap();
        assert_eq!(result.status, ParameterizedReplaceStatus::Inserted);
        root
    }

    fn change(
        key: &Keys,
        root: &Event,
        d: &str,
        at: u64,
        h: &str,
        sets: &[(&str, &str, Option<&Event>)],
    ) -> Event {
        let a = format!("{}:{}:{d}", root.kind.as_u16(), root.pubkey.to_hex());
        let mut tags = vec![vec!["a".into(), a], vec!["O".into(), d.into()]];
        if let [(field, value, prev)] = sets {
            tags.push(vec!["field".into(), (*field).into()]);
            tags.push(vec!["value".into(), (*value).into()]);
            tags.push(vec!["h".into(), h.into()]);
            if let Some(prev) = prev {
                tags.push(vec!["prev".into(), prev.id.to_hex()]);
            }
        } else {
            tags.push(vec!["h".into(), h.into()]);
            for (field, value, prev) in sets {
                let mut set = vec!["set".into(), (*field).into(), (*value).into()];
                if let Some(prev) = prev {
                    set.push(prev.id.to_hex());
                }
                tags.push(set);
            }
        }
        Self::sign(key, 1851, at, tags)
    }

    /// Store a change as a relay did before its type was kept in order (§6.13):
    /// with no check, its fields' current changes kept as it lands. Such
    /// changes stay on the relay, and every read folds them by time.
    async fn written_before_the_close(&self, event: &Event) {
        let mut tx = crate::begin_community_event_write_transaction(
            &self.db.pool,
            crate::WriteScope::Home(self.community),
            crate::observability::WriterOperation::EventWrite,
        )
        .await
        .unwrap();
        let (_, inserted) =
            crate::event::insert_event_with_thread_metadata_tx(&mut tx, event, None, None)
                .await
                .unwrap();
        assert!(inserted);
        crate::store::field_heads::add_change(&mut tx, event.id.as_bytes().as_slice())
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }

    async fn write(&self, event: &Event) -> ChangeWriteStatus {
        let tags: Vec<Vec<String>> = event.tags.iter().map(|t| t.as_slice().to_vec()).collect();
        let change =
            fields::parse_change(&event.id.to_hex(), event.created_at.as_secs() as i64, &tags)
                .unwrap()
                .unwrap();
        // The check reads the kept heads, as a relay does once its backfill is
        // done; `newest` holds them equal to the fold after every write.
        self.db
            .insert_change_checked(self.community, event, &change, None, None, true)
            .await
            .unwrap()
            .1
    }

    /// `(differences, rows)` between `file_field_heads` and a fold of every
    /// stored change in the community, after the backfill folds them again.
    async fn backfill(&self) -> (i64, i64) {
        let count = self.db.backfill_field_heads(self.community).await.unwrap();
        (count.differences, count.rows)
    }

    async fn head_rows(&self) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM file_field_heads WHERE community_id = $1")
            .bind(self.community.as_uuid())
            .fetch_one(&self.db.pool)
            .await
            .unwrap()
    }

    async fn stored(&self, event: &Event) -> bool {
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM events WHERE community_id=$1 AND id=$2)")
            .bind(self.community.as_uuid())
            .bind(event.id.as_bytes().as_slice())
            .fetch_one(&self.db.pool)
            .await
            .unwrap()
    }

    async fn newest(&self, root: &Event, d: &str) -> super::fields::NewestChanges {
        let file = fields::FileAddress {
            kind: 30850,
            pubkey: root.pubkey.to_hex(),
            d: d.into(),
        };
        let listed = super::fields::ListedRoot {
            file: file.clone(),
            root: fields::Root {
                id: root.id.to_hex(),
                created_at: root.created_at.as_secs() as i64,
                folder: Some(FOLDER.into()),
            },
        };
        // Every list is read both ways: the kept heads, as each write left
        // them, must answer exactly what folding the stored changes answers.
        let folded = self
            .db
            .newest_changes(self.community, std::slice::from_ref(&listed), false)
            .await
            .unwrap()
            .remove(&file)
            .unwrap();
        let kept = self
            .db
            .newest_changes(self.community, &[listed], true)
            .await
            .unwrap()
            .remove(&file)
            .unwrap();
        assert_eq!(kept, folded, "the kept heads answer the fold's list");
        folded
    }
}

fn conflict(status: &ChangeWriteStatus, needle: &str) -> bool {
    matches!(status, ChangeWriteStatus::Refused(r) if r.starts_with("conflict:") && r.contains(needle))
}

fn invalid(status: &ChangeWriteStatus, needle: &str) -> bool {
    matches!(status, ChangeWriteStatus::Refused(r) if r.starts_with("invalid:") && r.contains(needle))
}

/// A file with no home folds changes from every Folder, so a stale `prev`
/// is refused without naming the current change, which may sit in a Folder
/// the signer cannot read (SPEC §6.2). Mutation: drop the `None` arm in
/// `refusal` → RED (the id is named).
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_file_with_no_home_names_no_current_change() {
    let f = Fixture::new().await;
    let d = Uuid::new_v4().to_string();
    let root = Fixture::sign(
        &f.qa1,
        30850,
        T0,
        vec![
            vec!["d".into(), d.clone()],
            vec!["title".into(), "P".into()],
        ],
    );
    let result =
        f.db.replace_parameterized_event_with_status(crate::Scope::channel_or_home(f.community, None), &root, &d)
            .await
            .unwrap();
    assert_eq!(result.status, ParameterizedReplaceStatus::Inserted);
    let elsewhere = Uuid::new_v4().to_string();
    let first = Fixture::change(
        &f.qa1,
        &root,
        &d,
        T0 + 1,
        &elsewhere,
        &[("title", "A", Some(&root))],
    );
    assert_eq!(f.write(&first).await, ChangeWriteStatus::Inserted);
    let stale = Fixture::change(
        &f.qa2,
        &root,
        &d,
        T0 + 2,
        FOLDER,
        &[("title", "B", Some(&root))],
    );
    let refused = f.write(&stale).await;
    assert_eq!(
        refused,
        ChangeWriteStatus::Refused("conflict: title".into()),
        "names no change"
    );
}

#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_change_must_follow_its_fields_current_change() {
    let f = Fixture::new().await;
    let d = Uuid::new_v4().to_string();
    let root = f.project(&d).await;

    // QA-1 and QA-2 change different fields from the same copy: both land.
    let title = Fixture::change(
        &f.qa1,
        &root,
        &d,
        T0 + 1,
        FOLDER,
        &[("title", "A", Some(&root))],
    );
    let status = Fixture::change(
        &f.qa2,
        &root,
        &d,
        T0 + 1,
        FOLDER,
        &[("status", "done", Some(&root))],
    );
    assert_eq!(f.write(&title).await, ChangeWriteStatus::Inserted);
    assert_eq!(f.write(&status).await, ChangeWriteStatus::Inserted);
    assert_eq!(f.write(&title).await, ChangeWriteStatus::Duplicate);

    // Both change the same field: the second is refused, naming the current change.
    let stale = Fixture::change(
        &f.qa2,
        &root,
        &d,
        T0 + 2,
        FOLDER,
        &[("title", "B", Some(&root))],
    );
    let refused = f.write(&stale).await;
    assert!(
        conflict(&refused, &format!("title follows {}", title.id.to_hex())),
        "{refused:?}"
    );
    assert!(!f.stored(&stale).await);

    // A several-field change with one stale prev is refused whole.
    let several = Fixture::change(
        &f.qa2,
        &root,
        &d,
        T0 + 3,
        FOLDER,
        &[
            ("assignee", "qa2", Some(&root)),
            ("title", "C", Some(&root)),
        ],
    );
    assert!(conflict(&f.write(&several).await, "title follows"));
    assert!(!f.stored(&several).await);
    assert!(f
        .newest(&root, &d)
        .await
        .ids
        .iter()
        .all(|id| *id != several.id.to_hex()));

    // A change that does not sort after its prev.
    let early = Fixture::change(
        &f.qa1,
        &root,
        &d,
        T0,
        FOLDER,
        &[("title", "D", Some(&title))],
    );
    assert!(conflict(&f.write(&early).await, "does not sort after"));

    // A prev on a file whose first record is not here is refused (§6.2).
    let orphan = Fixture::change(
        &f.qa1,
        &root,
        &Uuid::new_v4().to_string(),
        T0 + 4,
        FOLDER,
        &[("title", "E", Some(&root))],
    );
    assert!(invalid(&f.write(&orphan).await, "first record"));

    // A change filed in another Folder learns nothing of the file: a stale
    // prev is not a conflict naming the current change.
    let outside = Fixture::change(
        &f.qa2,
        &root,
        &d,
        T0 + 4,
        "another-folder",
        &[("title", "E", Some(&root))],
    );
    assert!(invalid(&f.write(&outside).await, "first record"));

    // The control: a change naming the current change lands.
    let next = Fixture::change(
        &f.qa2,
        &root,
        &d,
        T0 + 5,
        FOLDER,
        &[("title", "F", Some(&title))],
    );
    assert_eq!(f.write(&next).await, ChangeWriteStatus::Inserted);
}

#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_list_returns_each_fields_newest_change_without_the_text() {
    let f = Fixture::new().await;
    let d = Uuid::new_v4().to_string();
    let root = f.project(&d).await;
    let mut prev = root.clone();
    for i in 0..50 {
        let next = Fixture::change(
            &f.qa1,
            &root,
            &d,
            T0 + 1 + i,
            FOLDER,
            &[("title", "t", Some(&prev))],
        );
        assert_eq!(f.write(&next).await, ChangeWriteStatus::Inserted);
        prev = next;
    }
    let text = Fixture::change(
        &f.qa1,
        &root,
        &d,
        T0 + 60,
        FOLDER,
        &[("description", "words", Some(&root))],
    );
    let member = Fixture::change(
        &f.qa2,
        &root,
        &d,
        T0 + 61,
        FOLDER,
        &[(
            &format!("member:{}", f.qa2.public_key().to_hex()),
            "true",
            None,
        )],
    );
    let elsewhere = Fixture::change(
        &f.qa1,
        &root,
        &d,
        T0 + 62,
        "another-folder",
        &[("title", "x", None)],
    );
    for e in [&text, &member] {
        assert_eq!(f.write(e).await, ChangeWriteStatus::Inserted);
    }
    // A change filed in another team, from before the close: never folded.
    f.written_before_the_close(&elsewhere).await;
    // A `member:<P>`=`false` not signed by P is not the field's current
    // change, so P's next change naming their own as prev lands (§11.8).
    let member_field = format!("member:{}", f.qa2.public_key().to_hex());
    let not_by_p = Fixture::change(
        &f.qa1,
        &root,
        &d,
        T0 + 63,
        FOLDER,
        &[(&member_field, "false", None)],
    );
    let again = Fixture::change(
        &f.qa2,
        &root,
        &d,
        T0 + 64,
        FOLDER,
        &[(&member_field, "true", Some(&member))],
    );
    for e in [&not_by_p, &again] {
        assert_eq!(f.write(e).await, ChangeWriteStatus::Inserted);
    }
    let newest = f.newest(&root, &d).await;
    assert_eq!(
        newest.ids,
        vec![prev.id.to_hex()],
        "50 title changes, one returned; a newer title from another Folder does not hide it"
    );
    assert_eq!(newest.deleted, None);

    // Inside one second, a trusted `ts` orders, not the id; a `ts` that
    // disagrees with `created_at` is not trusted.
    let stamped = |ms: u64, at: u64| {
        let a = format!("30850:{}:{d}", root.pubkey.to_hex());
        Fixture::sign(
            &f.qa1,
            1851,
            at,
            vec![
                vec!["a".into(), a],
                vec!["O".into(), d.clone()],
                vec!["h".into(), FOLDER.into()],
                vec!["field".into(), "summary".into()],
                vec!["value".into(), ms.to_string()],
                vec!["ts".into(), ms.to_string()],
            ],
        )
    };
    let second = T0 + 80;
    let (later, earlier) = (0..)
        .map(|n| {
            (
                stamped(second * 1000 + 500 + n, second),
                stamped(second * 1000 + 100, second),
            )
        })
        .find(|(later, earlier)| later.id < earlier.id)
        .unwrap();
    let untrusted = stamped((second + 1) * 1000 + 999, second);
    // Changes from before the close, which name no `prev`: folded by time.
    for e in [&later, &earlier, &untrusted] {
        f.written_before_the_close(e).await;
    }
    let newest = f.newest(&root, &d).await;
    assert!(newest.ids.contains(&later.id.to_hex()), "{:?}", newest.ids);

    // A several-field change with the text comes whole; deleted is named.
    let both = Fixture::change(
        &f.qa1,
        &root,
        &d,
        T0 + 70,
        FOLDER,
        &[
            ("deleted", "true", Some(&root)),
            ("description", "more", Some(&text)),
        ],
    );
    assert_eq!(f.write(&both).await, ChangeWriteStatus::Inserted);
    let newest = f.newest(&root, &d).await;
    let mut expected = vec![prev.id.to_hex(), both.id.to_hex(), later.id.to_hex()];
    expected.sort();
    assert_eq!(newest.ids, expected);
    assert_eq!(newest.deleted, Some(both.id.to_hex()));
}

/// Each field's current change is kept as it is written, so a list reads one
/// row per (file, Folder, field) however many changes there were (ALO-25). A
/// deleted change gives its field back to the change before it; the startup
/// backfill fills a table that predates the changes and then finds it equal
/// to the fold. Mutations: drop `add_change` from the checked insert, or
/// `refresh_after_deletion` from the by-id delete, or `refresh_files` from
/// the backfill → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn each_fields_current_change_is_kept_as_it_is_written() {
    let f = Fixture::new().await;
    let d = Uuid::new_v4().to_string();
    let root = f.project(&d).await;
    let mut prev = root.clone();
    let mut titles = Vec::new();
    for i in 0..30 {
        let next = Fixture::change(
            &f.qa1,
            &root,
            &d,
            T0 + 1 + i,
            FOLDER,
            &[("title", "t", Some(&prev))],
        );
        assert_eq!(f.write(&next).await, ChangeWriteStatus::Inserted);
        titles.push(next.clone());
        prev = next;
    }
    let status = Fixture::change(
        &f.qa2,
        &root,
        &d,
        T0 + 40,
        FOLDER,
        &[("status", "done", Some(&root))],
    );
    assert_eq!(f.write(&status).await, ChangeWriteStatus::Inserted);
    // A change older by §6.3's order arrives last and keeps nothing.
    let late = Fixture::change(
        &f.qa1,
        &root,
        &d,
        T0 + 35,
        FOLDER,
        &[("status", "todo", None)],
    );
    f.written_before_the_close(&late).await;
    assert_eq!(f.head_rows().await, 2, "31 changes, two fields, two rows");
    let mut expected = vec![prev.id.to_hex(), status.id.to_hex()];
    expected.sort();
    assert_eq!(f.newest(&root, &d).await.ids, expected);

    // Deleting the newest title by id gives the field back to the one before.
    let newest_title = titles.pop().unwrap();
    assert!(f
        .db
        .soft_delete_event_and_update_thread(crate::Scope::Community(f.community),
            newest_title.id.as_bytes().as_slice(),
            None,
            None,
        )
        .await
        .unwrap());
    let mut expected = vec![titles.last().unwrap().id.to_hex(), status.id.to_hex()];
    expected.sort();
    assert_eq!(f.newest(&root, &d).await.ids, expected);
    // The next title follows the one that is current again.
    let after = Fixture::change(
        &f.qa1,
        &root,
        &d,
        T0 + 50,
        FOLDER,
        &[("title", "t", titles.last())],
    );
    assert_eq!(f.write(&after).await, ChangeWriteStatus::Inserted);
    assert_eq!(f.backfill().await, (0, 2));

    // Changes stored before the table existed: the backfill fills it, and
    // only then does the kept read answer the list.
    sqlx::query("DELETE FROM file_field_heads WHERE community_id = $1")
        .bind(f.community.as_uuid())
        .execute(&f.db.pool)
        .await
        .unwrap();
    assert_eq!(f.head_rows().await, 0);
    assert_eq!(f.backfill().await, (0, 2));
    let mut expected = vec![after.id.to_hex(), status.id.to_hex()];
    expected.sort();
    assert_eq!(f.newest(&root, &d).await.ids, expected);
}

/// A row keeps its change's tags without their values, and a list reads them
/// from it instead of unpacking the change (SAPOCW-10). A relay that predates
/// them replaces the change alone, or stores a row with none: the list then
/// works them out from the change, and the startup backfill fills them.
/// Mutations: drop `light_tags` from `add_change`'s update, or the
/// `light_tags_of` condition from the kept read, or read them from `events`
/// always → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_list_reads_each_current_changes_light_tags_from_its_row() {
    let f = Fixture::new().await;
    let d = Uuid::new_v4().to_string();
    let root = f.project(&d).await;
    let text = "a page's whole text";
    let set = |statement: &'static str| {
        sqlx::query(statement)
            .bind(f.community.as_uuid())
            .execute(&f.db.pool)
    };
    // One change setting two fields (`set`, with a `prev` on one), then one
    // setting a third by `field` and `value`, then a newer one of the first.
    let two = Fixture::change(
        &f.qa1,
        &root,
        &d,
        T0 + 1,
        FOLDER,
        &[("title", text, Some(&root)), ("status", text, None)],
    );
    f.written_before_the_close(&two).await;
    let body = Fixture::change(
        &f.qa1,
        &root,
        &d,
        T0 + 2,
        FOLDER,
        &[("priority", text, Some(&root))],
    );
    assert_eq!(f.write(&body).await, ChangeWriteStatus::Inserted);
    let title = Fixture::change(
        &f.qa1,
        &root,
        &d,
        T0 + 3,
        FOLDER,
        &[("title", text, Some(&two))],
    );
    assert_eq!(f.write(&title).await, ChangeWriteStatus::Inserted);
    let mut current = vec![two.id.to_hex(), body.id.to_hex(), title.id.to_hex()];
    current.sort();
    assert_eq!(f.newest(&root, &d).await.ids, current);
    let filled = "SELECT count(*) FROM file_field_heads WHERE community_id = $1 \
         AND light_tags_of = change_id AND light_tags @> '[[\"a\"]]' \
         AND light_tags::text NOT LIKE '%whole text%'";
    let count = |statement: &'static str| {
        sqlx::query_scalar::<_, i64>(statement)
            .bind(f.community.as_uuid())
            .fetch_one(&f.db.pool)
    };
    assert_eq!(count(filled).await.unwrap(), 3, "each write fills its rows");

    // An older relay's newer title: the row names it beside the tags of the
    // change before, which set another field too.
    set(
        "UPDATE file_field_heads h SET light_tags = o.light_tags, light_tags_of = o.change_id \
         FROM file_field_heads o WHERE h.community_id = $1 AND o.community_id = $1 \
         AND h.file = o.file AND h.field = 'title' AND o.field = 'status'",
    )
    .await
    .unwrap();
    assert_eq!(f.newest(&root, &d).await.ids, current);
    // An older relay's new row has no tags at all.
    set(
        "UPDATE file_field_heads SET light_tags = NULL, light_tags_of = NULL \
         WHERE community_id = $1 AND field = 'priority'",
    )
    .await
    .unwrap();
    assert_eq!(f.newest(&root, &d).await.ids, current);
    assert_eq!(count(filled).await.unwrap(), 1);
    assert_eq!(f.backfill().await, (0, 3));
    assert_eq!(count(filled).await.unwrap(), 3, "the backfill fills them");

    // The list takes them from the row: emptied there, the change is skipped.
    set("UPDATE file_field_heads SET light_tags = '[]' \
         WHERE community_id = $1 AND field = 'priority'")
    .await
    .unwrap();
    let file = fields::FileAddress {
        kind: 30850,
        pubkey: root.pubkey.to_hex(),
        d: d.clone(),
    };
    let listed = super::fields::ListedRoot {
        file: file.clone(),
        root: fields::Root {
            id: root.id.to_hex(),
            created_at: root.created_at.as_secs() as i64,
            folder: Some(FOLDER.into()),
        },
    };
    let read =
        f.db.newest_changes(f.community, &[listed], true)
            .await
            .unwrap();
    assert!(!read[&file].ids.contains(&body.id.to_hex()));
}

/// A change that sets very many fields keeps its light tags in none of its
/// rows, so what it stores grows with its fields and not with their square; a
/// list works them out from the change. Mutation: raise
/// `MAX_KEPT_TAGS` to 1000 → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_change_of_many_fields_keeps_its_light_tags_in_no_row() {
    let f = Fixture::new().await;
    let d = Uuid::new_v4().to_string();
    let root = f.project(&d).await;
    let names: Vec<String> = (0..200).map(|n| format!("field{n}")).collect();
    let sets: Vec<(&str, &str, Option<&Event>)> =
        names.iter().map(|n| (n.as_str(), "v", None)).collect();
    let many = Fixture::change(&f.qa1, &root, &d, T0 + 1, FOLDER, &sets);
    f.written_before_the_close(&many).await;
    let few = Fixture::change(
        &f.qa1,
        &root,
        &d,
        T0 + 2,
        FOLDER,
        &[("field0", "v", Some(&many))],
    );
    f.written_before_the_close(&few).await;
    let kept = "SELECT count(*), count(light_tags) FROM file_field_heads WHERE community_id = $1";
    let mut current = vec![many.id.to_hex(), few.id.to_hex()];
    current.sort();
    for _ in 0..2 {
        let counted: (i64, i64) = sqlx::query_as(kept)
            .bind(f.community.as_uuid())
            .fetch_one(&f.db.pool)
            .await
            .unwrap();
        assert_eq!(counted, (200, 1), "only the small change's row keeps them");
        assert_eq!(f.newest(&root, &d).await.ids, current);
        assert_eq!(f.backfill().await, (0, 200));
    }
}

/// Every file is kept in order on every team, with no switch (SPEC §6.13,
/// from the close): a change naming no `prev` is refused with the code on a
/// project and an issue alike, one from another team gets an absent first
/// record's words, a `member:<P>` needs none, and a `kind:5` naming one of
/// its changes finds the file. Mutation: make `keeps_in_order` false for a
/// base kind → RED (the change with no `prev` lands).
#[tokio::test]
#[ignore = "requires Postgres"]
async fn every_file_is_kept_in_order_on_every_team() {
    let f = Fixture::new().await;
    for (kind, noun) in [(30850u16, "a project"), (30851, "an issue")] {
        let d = Uuid::new_v4().to_string();
        let root = if kind == 30850 {
            f.project(&d).await
        } else {
            f.issue(&d).await
        };
        let member_field = format!("member:{}", f.qa2.public_key().to_hex());
        let no_prev = Fixture::change(&f.qa1, &root, &d, T0 + 1, FOLDER, &[("title", "A", None)]);
        let refused = f.write(&no_prev).await;
        assert!(
            invalid(&refused, &format!("requires-prev: {noun} change names")),
            "{refused:?}"
        );
        let wrong_h = Fixture::change(
            &f.qa1,
            &root,
            &d,
            T0 + 2,
            "another-folder",
            &[("title", "B", Some(&root))],
        );
        // In the words an absent first record gets, so it says nothing of the file.
        assert!(invalid(&f.write(&wrong_h).await, "first record"));
        let absent = Fixture::change(
            &f.qa1,
            &root,
            &Uuid::new_v4().to_string(),
            T0 + 2,
            "another-folder",
            &[("title", "B", Some(&root))],
        );
        assert_eq!(f.write(&wrong_h).await, f.write(&absent).await);
        let member = Fixture::change(
            &f.qa2,
            &root,
            &d,
            T0 + 3,
            FOLDER,
            &[(&member_field, "true", None)],
        );
        assert_eq!(f.write(&member).await, ChangeWriteStatus::Inserted);
        // The control: a change naming the current change lands.
        let next = Fixture::change(
            &f.qa1,
            &root,
            &d,
            T0 + 4,
            FOLDER,
            &[("title", "C", Some(&root))],
        );
        assert_eq!(f.write(&next).await, ChangeWriteStatus::Inserted);

        let file = fields::FileAddress {
            kind: u32::from(kind),
            pubkey: root.pubkey.to_hex(),
            d: d.clone(),
        };
        assert_eq!(
            f.db.first_record_elsewhere(f.community, &file, Uuid::new_v4().as_bytes())
                .await
                .unwrap(),
            Some(Some(FOLDER.to_owned()))
        );
        assert_eq!(
            f.db.first_record_elsewhere(f.community, &file, root.id.as_bytes())
                .await
                .unwrap(),
            None
        );
        let named =
            f.db.ordered_file_folders_named(f.community, &[next.id.as_bytes().to_vec()], &[])
                .await
                .unwrap();
        assert_eq!(named, vec![(u32::from(kind), Some(FOLDER.to_owned()))]);
    }
}

#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_second_first_record_on_a_held_id_is_refused() {
    let f = Fixture::new().await;
    let d = Uuid::new_v4().to_string();
    let root = f.project(&d).await;
    // Another kind, another author: refused.
    for (key, kind) in [(&f.qa2, 30851), (&f.qa1, 30842), (&f.qa2, 30850)] {
        let second = Fixture::sign(key, kind, T0 + 1, vec![vec!["d".into(), d.clone()]]);
        let result =
            f.db.replace_parameterized_event_with_status(crate::Scope::channel_or_home(f.community, None), &second, &d)
                .await
                .unwrap();
        assert_eq!(
            result.status,
            ParameterizedReplaceStatus::IdHeld,
            "kind {kind}"
        );
    }
    // The author's own replacement passes (the fence refuses it, not this).
    let newer = Fixture::sign(
        &f.qa1,
        30850,
        T0 + 2,
        vec![
            vec!["d".into(), d.clone()],
            vec!["buzz-channel".into(), FOLDER.into()],
        ],
    );
    let result =
        f.db.replace_parameterized_event_with_status(crate::Scope::channel_or_home(f.community, None), &newer, &d)
            .await
            .unwrap();
    assert_eq!(result.status, ParameterizedReplaceStatus::Inserted);
    assert_ne!(newer.id, root.id);

    // A Folder on a file's id is refused; a fresh id makes one.
    let owner = f.qa1.public_key().to_bytes();
    let channel_on = |id| {
        crate::channel::create_channel_with_id(
            &f.db.pool,
            f.community,
            id,
            "Taken",
            crate::channel::ChannelType::Stream,
            crate::channel::ChannelVisibility::Open,
            None,
            &owner,
            None,
            &[],
        )
    };
    let refused = |result: crate::Result<_>| matches!(result, Err(crate::DbError::AccessDenied(r)) if r == crate::channel::CHANNEL_ID_HELD_BY_FILE);
    assert!(refused(channel_on(Uuid::parse_str(&d).unwrap()).await));
    let fresh = Uuid::new_v4();
    assert!(channel_on(fresh).await.is_ok());
    // And a first record on a channel's id is refused.
    let on_channel = Fixture::sign(&f.qa1, 30851, T0, vec![vec!["d".into(), fresh.to_string()]]);
    let result = f
        .db
        .replace_parameterized_event_with_status(crate::Scope::channel_or_home(f.community, None), &on_channel, &fresh.to_string())
        .await
        .unwrap();
    assert_eq!(result.status, ParameterizedReplaceStatus::IdHeld);
}

/// A `kind:1853` about `root`, filed in `h` (SPEC §6.16).
fn suggestion(key: &Keys, root: &Event, d: &str, at: u64, h: &str) -> Event {
    let a = format!("{}:{}:{d}", root.kind.as_u16(), root.pubkey.to_hex());
    Fixture::sign(
        key,
        1853,
        at,
        vec![
            vec!["a".into(), a],
            vec!["O".into(), d.into()],
            vec!["K".into(), "osnova.project".into()],
            vec!["h".into(), h.into()],
            vec!["set".into(), "status".into(), "done".into(), String::new()],
        ],
    )
}

async fn suggest(f: &Fixture, event: &Event) -> ChangeWriteStatus {
    let tags: Vec<Vec<String>> = event.tags.iter().map(|t| t.as_slice().to_vec()).collect();
    let parsed =
        fields::parse_suggestion(&event.id.to_hex(), event.created_at.as_secs() as i64, &tags)
            .unwrap();
    f.db.insert_suggestion_checked(f.community, event, &parsed, None, true)
        .await
        .unwrap()
        .1
}

#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_suggestion_is_checked_against_its_file_and_changes_nothing() {
    let f = Fixture::new().await;
    let d = Uuid::new_v4().to_string();
    let root = f.project(&d).await;

    // Another member's suggestion about a live file in its team is stored,
    // and the file's fields stay as they were: nothing is folded.
    let before = f.newest(&root, &d).await;
    let stored = suggestion(&f.qa2, &root, &d, T0 + 1, FOLDER);
    assert_eq!(suggest(&f, &stored).await, ChangeWriteStatus::Inserted);
    assert_eq!(suggest(&f, &stored).await, ChangeWriteStatus::Duplicate);
    assert!(f.stored(&stored).await);
    assert_eq!(f.newest(&root, &d).await, before);
    // A change still follows the first record, not the suggestion.
    let title = Fixture::change(
        &f.qa1,
        &root,
        &d,
        T0 + 2,
        FOLDER,
        &[("title", "A", Some(&root))],
    );
    assert_eq!(f.write(&title).await, ChangeWriteStatus::Inserted);

    // A deletion naming it is refused by what this finds: the suggestion's
    // team, and nothing for a change, which the file's own fence covers.
    let named = |e: &Event| vec![e.id.to_bytes().to_vec()];
    assert_eq!(
        f.db.suggestion_teams_named(f.community, &named(&stored))
            .await
            .unwrap(),
        vec![Some(FOLDER.to_owned())]
    );
    assert!(f
        .db
        .suggestion_teams_named(f.community, &named(&title))
        .await
        .unwrap()
        .is_empty());

    // Filed in another team, it is answered as one about an absent file.
    let elsewhere = suggestion(&f.qa2, &root, &d, T0 + 3, &Uuid::new_v4().to_string());
    let status = suggest(&f, &elsewhere).await;
    assert!(
        invalid(&status, "first record is not on this relay"),
        "{status:?}"
    );
    assert!(!f.stored(&elsewhere).await);

    // About a file that is not stored: the same words.
    let absent_d = Uuid::new_v4().to_string();
    let absent = suggestion(&f.qa2, &root, &absent_d, T0 + 3, FOLDER);
    let status = suggest(&f, &absent).await;
    assert!(
        invalid(&status, "first record is not on this relay"),
        "{status:?}"
    );

    // About a deleted file: refused, and it says why.
    let deleted = Fixture::change(
        &f.qa1,
        &root,
        &d,
        T0 + 4,
        FOLDER,
        &[("deleted", "true", Some(&root))],
    );
    assert_eq!(f.write(&deleted).await, ChangeWriteStatus::Inserted);
    let late = suggestion(&f.qa2, &root, &d, T0 + 5, FOLDER);
    let status = suggest(&f, &late).await;
    assert!(invalid(&status, "the file is deleted"), "{status:?}");
    assert!(!f.stored(&late).await);
}

/// Estiva: until the startup backfill has checked the kept heads, a list folds
/// the stored changes, and it finds each listed file's changes through
/// `idx_events_change_file`, by the change's own file (its first `a`), as a
/// prepared read under a generic plan. A jsonpath OR over every listed address
/// cost changes × files instead: 20.7 s for 2,000 files on production, and
/// six at once ran past the statement timeout (8 Dec 2026). A change naming a
/// second file after its own is its own file's, read both ways.
/// Mutation: spell `CHANGE_FILE` otherwise than the index (drop
/// `@.size() >= 2`) → RED (no index condition on the file); bind the kind in
/// `changes_to_files` instead of writing it → RED (the partial index cannot
/// serve a generic plan); drop the full-value comparison → RED (the filter
/// gives a file the changes of one alike for the index key's 256 characters).
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_list_finds_its_files_changes_through_their_index() {
    let f = Fixture::new().await;
    let (d1, d2) = (Uuid::new_v4().to_string(), Uuid::new_v4().to_string());
    let one = f.project(&d1).await;
    let two = f.project(&d2).await;
    let own = Fixture::change(
        &f.qa1,
        &one,
        &d1,
        T0 + 1,
        FOLDER,
        &[("title", "One", Some(&one))],
    );
    let mut tags: Vec<Vec<String>> = own.tags.iter().map(|t| t.as_slice().to_vec()).collect();
    tags.push(vec![
        "a".into(),
        format!("30850:{}:{d2}", two.pubkey.to_hex()),
    ]);
    let naming_two = Fixture::sign(&f.qa1, 1851, T0 + 1, tags);
    f.written_before_the_close(&naming_two).await;
    assert_eq!(f.newest(&one, &d1).await.ids, vec![naming_two.id.to_hex()]);
    assert!(
        f.newest(&two, &d2).await.ids.is_empty(),
        "a change is its first `a`'s, not a file it names after"
    );

    let mut conn = f.db.pool.acquire().await.unwrap();
    let filter = super::fields::changes_to_files("$2");
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "SET plan_cache_mode = force_generic_plan; SET enable_seqscan = off; \
         PREPARE change_file_probe(uuid, text[]) AS SELECT e.id FROM events e WHERE {filter}"
    )))
    .execute(&mut *conn)
    .await
    .unwrap();
    let plan: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "EXPLAIN EXECUTE change_file_probe('{}', ARRAY['30850:{}:{d1}'])",
        f.community.as_uuid(),
        one.pubkey.to_hex()
    )))
    .fetch_all(&mut *conn)
    .await
    .unwrap();
    sqlx::raw_sql("DEALLOCATE change_file_probe; RESET plan_cache_mode; RESET enable_seqscan")
        .execute(&mut *conn)
        .await
        .unwrap();
    let plan = plan.join("\n");
    assert!(
        plan.lines()
            .any(|l| l.contains("Index Cond") && l.contains("jsonb_path_query_first")),
        "the fold reads a file's changes through idx_events_change_file:\n{plan}"
    );

    // The index keeps a file's first 256 characters; two files alike that
    // far are still told apart.
    let alike = "x".repeat(300);
    let (d3, d4) = (format!("{alike}-3"), format!("{alike}-4"));
    let three = f.project(&d3).await;
    let four = f.project(&d4).await;
    let to_three = Fixture::change(
        &f.qa1,
        &three,
        &d3,
        T0 + 1,
        FOLDER,
        &[("title", "Three", Some(&three))],
    );
    f.written_before_the_close(&to_three).await;
    assert_eq!(f.newest(&three, &d3).await.ids, vec![to_three.id.to_hex()]);
    assert!(
        f.newest(&four, &d4).await.ids.is_empty(),
        "a file alike for 256 characters is not the same file"
    );
    let changes_to = |root: &Event, d: &str| {
        let address = format!("30850:{}:{d}", root.pubkey.to_hex());
        let sql = format!("SELECT e.id FROM events e WHERE {filter}");
        let pool = f.db.pool.clone();
        let community = f.community;
        async move {
            let ids: Vec<Vec<u8>> = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
                .bind(community.as_uuid())
                .bind(vec![address])
                .fetch_all(&pool)
                .await
                .unwrap();
            ids.iter().map(hex::encode).collect::<Vec<_>>()
        }
    };
    assert_eq!(changes_to(&three, &d3).await, vec![to_three.id.to_hex()]);
    assert!(
        changes_to(&four, &d4).await.is_empty(),
        "the filter compares the whole file, not only the index's 256 characters"
    );
}

/// Estiva (SAPOCW-9): a client's read of files' changes, `kinds:[1851]` and
/// `#a`, walks `idx_events_change_file` before the exact tag match, as a
/// prepared read under a generic plan. The jsonpath alone went through the
/// tags GIN index, which matched every event naming those files: 31 ms
/// against 3.9 ms for one of Miky's team reads on production, and up to
/// 2.1 s while his apps opened (21 Dec 2026). The read answers the same
/// changes, by the whole address, and a read of other kinds is unchanged.
/// Mutation: drop the key from the `#a` pushdown → RED (no index condition);
/// bind the kind instead of writing it → RED (the partial index cannot serve
/// a generic plan); drop the exact match → RED (a file alike for 256
/// characters answers the other's change).
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_read_of_changes_by_file_walks_their_index() {
    let f = Fixture::new().await;
    let alike = "x".repeat(300);
    let (d1, d2) = (format!("{alike}-1"), format!("{alike}-2"));
    let one = f.project(&d1).await;
    let two = f.project(&d2).await;
    let to_one = Fixture::change(
        &f.qa1,
        &one,
        &d1,
        T0 + 1,
        FOLDER,
        &[("title", "One", Some(&one))],
    );
    f.written_before_the_close(&to_one).await;
    let address = |root: &Event, d: &str| format!("30850:{}:{d}", root.pubkey.to_hex());
    let read = |kinds: Vec<i32>, files: Vec<String>| {
        let mut q = super::event::EventQuery::for_community(f.community);
        q.kinds = Some(kinds);
        q.a_tags = Some(files);
        let pool = f.db.pool.clone();
        async move {
            let rows = super::event::query_events(&pool, &q).await.unwrap();
            rows.iter().map(|r| r.event.id.to_hex()).collect::<Vec<_>>()
        }
    };
    assert_eq!(
        read(vec![1851], vec![address(&one, &d1)]).await,
        vec![to_one.id.to_hex()]
    );
    assert!(
        read(vec![1851], vec![address(&two, &d2)]).await.is_empty(),
        "a file alike for 256 characters is not the same file"
    );
    assert_eq!(
        read(vec![1851], vec![address(&two, &d2), address(&one, &d1)]).await,
        vec![to_one.id.to_hex()]
    );

    let q = {
        let mut q = super::event::EventQuery::for_community(f.community);
        q.kinds = Some(vec![1851]);
        q.a_tags = Some(vec![address(&one, &d1)]);
        q
    };
    let mut qb =
        sqlx::QueryBuilder::<sqlx::Postgres>::new("SELECT id FROM events WHERE community_id = ");
    qb.push_bind(f.community.as_uuid());
    qb.push(" AND deleted_at IS NULL");
    super::event::push_a_tag_filter(&mut qb, "", &q);
    let mut conn = f.db.pool.acquire().await.unwrap();
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "SET plan_cache_mode = force_generic_plan; SET enable_seqscan = off; \
         PREPARE a_read_probe(uuid, text[], text) AS {}",
        qb.sql().as_str()
    )))
    .execute(&mut *conn)
    .await
    .unwrap();
    let plan: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "EXPLAIN EXECUTE a_read_probe('{}', ARRAY['{}'], '{}')",
        f.community.as_uuid(),
        address(&one, &d1),
        super::event::exact_tag_jsonpath("a", &[address(&one, &d1)]).replace('\'', "''")
    )))
    .fetch_all(&mut *conn)
    .await
    .unwrap();
    sqlx::raw_sql("DEALLOCATE a_read_probe; RESET plan_cache_mode; RESET enable_seqscan")
        .execute(&mut *conn)
        .await
        .unwrap();
    let plan = plan.join("\n");
    assert!(
        plan.lines()
            .any(|l| l.contains("Index Cond") && l.contains("jsonb_path_query_first")),
        "a read of changes by file walks idx_events_change_file:\n{plan}"
    );
}

/// The list and times reads take changes as rows ([`Db::change_events`],
/// [`Db::change_teams`]); each is the event a read by id rebuilds, word for
/// word, with the team it is scoped by. A row outside any team holds either
/// NULL or the all-zero id, and both are no team. A deleted change is not
/// read, nor one whose author was erased.
/// Mutation: drop `channel_from_db` from `change_events` or `change_teams` →
/// RED; drop the `pubkey` or the `deleted_at` condition from either → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_change_read_as_a_row_is_the_event_a_read_by_id_answers() {
    let f = Fixture::new().await;
    let d = Uuid::new_v4().to_string();
    let root = f.project(&d).await;
    let words = "Příliš \"žluťoučký\"\n\\ kůň \u{1F40E}";
    let title = [("title", words, Some(&root))];
    let several = [("title", "B", Some(&root)), ("status", "done", None)];
    let sets: [&[(&str, &str, Option<&Event>)]; 5] = [&title, &several, &title, &title, &title];
    let mut changes = Vec::new();
    for (at, sets) in (T0 + 1..).zip(sets) {
        let change = Fixture::change(&f.qa1, &root, &d, at, FOLDER, sets);
        f.written_before_the_close(&change).await;
        changes.push(change);
    }
    // The times read answers each change's fields by name, from the fold.
    let names = f.newest(&root, &d).await.names;
    assert_eq!(
        names.get(&changes[1].id.to_hex()),
        Some(&vec!["title".to_owned(), "status".to_owned()])
    );
    assert_eq!(names.len(), 2, "the newest title, and the newest status");

    let ids: Vec<Vec<u8>> = changes.iter().map(|c| c.id.as_bytes().to_vec()).collect();
    for (id, set) in ids.iter().zip([
        "channel_id = 'a78e60b1-a41f-48c9-bcb0-6ceacdee8c69'",
        "channel_id = '00000000-0000-0000-0000-000000000000'",
        "channel_id = NULL",
        "deleted_at = now()",
        "pubkey = ''::bytea",
    ]) {
        let sql = format!("UPDATE events SET {set} WHERE community_id = $1 AND id = $2");
        let done = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(f.community.as_uuid())
            .bind(id)
            .execute(&f.db.pool)
            .await
            .unwrap();
        assert_eq!(done.rows_affected(), 1, "{set}");
    }

    let mut q = super::event::EventQuery::for_community(f.community);
    q.kinds = Some(vec![1851]);
    q.ids = Some(ids.clone());
    let mut by_id: Vec<(String, Option<Uuid>, serde_json::Value)> =
        super::event::query_events(&f.db.pool, &q)
            .await
            .unwrap()
            .into_iter()
            .map(|s| {
                let json = serde_json::to_value(&s.event).unwrap();
                (s.event.id.to_hex(), s.channel_id, json)
            })
            .collect();
    by_id.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(by_id.len(), 3, "the deleted and the erased are not read");

    let mut rows: Vec<_> =
        f.db.change_events(f.community, &ids)
            .await
            .unwrap()
            .into_iter()
            .map(|r| {
                let id = r.event["id"].as_str().unwrap().to_owned();
                (id, r.channel_id, r.event)
            })
            .collect();
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(rows, by_id);

    let mut teams: Vec<_> =
        f.db.change_teams(f.community, &ids)
            .await
            .unwrap()
            .into_iter()
            .map(|r| (hex::encode(r.id), r.channel_id, r.created_at))
            .collect();
    teams.sort();
    let mut expected: Vec<_> = by_id
        .iter()
        .map(|(id, team, json)| (id.clone(), *team, json["created_at"].as_u64().unwrap()))
        .collect();
    expected.sort();
    assert_eq!(teams, expected);
}
