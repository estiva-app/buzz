//! PostgreSQL regression tests for a file's fields kept in order: the checked
//! change insert, the list's newest changes, the fence, and one id per file.
use super::fields::ChangeWriteStatus;
use super::replaceable::ParameterizedReplaceStatus;
use crate::Db;
use buzz_core::fields::{self, Fences, FilesFence};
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
            .replace_parameterized_event_with_status(self.community, &root, d, None)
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

    /// Write with projects' switch `fence` and issues' off.
    async fn write(&self, event: &Event, fence: &FilesFence) -> ChangeWriteStatus {
        self.write_under(event, &fence.clone().into()).await
    }

    async fn write_under(&self, event: &Event, fence: &Fences) -> ChangeWriteStatus {
        let tags: Vec<Vec<String>> = event.tags.iter().map(|t| t.as_slice().to_vec()).collect();
        let change =
            fields::parse_change(&event.id.to_hex(), event.created_at.as_secs() as i64, &tags)
                .unwrap()
                .unwrap();
        // The check reads the kept heads, as a relay does once its backfill is
        // done; `newest` holds them equal to the fold after every write.
        self.db
            .insert_change_checked(self.community, event, &change, None, None, fence, true)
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
    let off = FilesFence::Off;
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
        f.db.replace_parameterized_event_with_status(f.community, &root, &d, None)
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
    assert_eq!(f.write(&first, &off).await, ChangeWriteStatus::Inserted);
    let stale = Fixture::change(
        &f.qa2,
        &root,
        &d,
        T0 + 2,
        FOLDER,
        &[("title", "B", Some(&root))],
    );
    let refused = f.write(&stale, &off).await;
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
    let off = FilesFence::Off;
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
    assert_eq!(f.write(&title, &off).await, ChangeWriteStatus::Inserted);
    assert_eq!(f.write(&status, &off).await, ChangeWriteStatus::Inserted);
    assert_eq!(f.write(&title, &off).await, ChangeWriteStatus::Duplicate);

    // Both change the same field: the second is refused, naming the current change.
    let stale = Fixture::change(
        &f.qa2,
        &root,
        &d,
        T0 + 2,
        FOLDER,
        &[("title", "B", Some(&root))],
    );
    let refused = f.write(&stale, &off).await;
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
    assert!(conflict(&f.write(&several, &off).await, "title follows"));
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
    assert!(conflict(
        &f.write(&early, &off).await,
        "does not sort after"
    ));

    // A prev on a file whose first record is not here is refused only where
    // the type is kept in order, behind the fence (§6.2).
    let missing = Uuid::new_v4().to_string();
    let orphan = |at| {
        Fixture::change(
            &f.qa1,
            &root,
            &missing,
            at,
            FOLDER,
            &[("title", "E", Some(&root))],
        )
    };
    assert_eq!(
        f.write(&orphan(T0 + 4), &off).await,
        ChangeWriteStatus::Inserted
    );
    assert!(invalid(
        &f.write(&orphan(T0 + 5), &FilesFence::All).await,
        "first record"
    ));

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
    assert_eq!(f.write(&outside, &off).await, ChangeWriteStatus::Inserted);

    // The control: a change naming the current change lands.
    let next = Fixture::change(
        &f.qa2,
        &root,
        &d,
        T0 + 5,
        FOLDER,
        &[("title", "F", Some(&title))],
    );
    assert_eq!(f.write(&next, &off).await, ChangeWriteStatus::Inserted);
}

#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_list_returns_each_fields_newest_change_without_the_text() {
    let f = Fixture::new().await;
    let off = FilesFence::Off;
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
        assert_eq!(f.write(&next, &off).await, ChangeWriteStatus::Inserted);
        prev = next;
    }
    let text = Fixture::change(
        &f.qa1,
        &root,
        &d,
        T0 + 60,
        FOLDER,
        &[("description", "words", None)],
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
    for e in [&text, &member, &elsewhere] {
        assert_eq!(f.write(e, &off).await, ChangeWriteStatus::Inserted);
    }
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
        assert_eq!(f.write(e, &off).await, ChangeWriteStatus::Inserted);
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
    for e in [&later, &earlier, &untrusted] {
        assert_eq!(f.write(e, &off).await, ChangeWriteStatus::Inserted);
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
    assert_eq!(f.write(&both, &off).await, ChangeWriteStatus::Inserted);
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
    let off = FilesFence::Off;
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
        assert_eq!(f.write(&next, &off).await, ChangeWriteStatus::Inserted);
        titles.push(next.clone());
        prev = next;
    }
    let status = Fixture::change(
        &f.qa2,
        &root,
        &d,
        T0 + 40,
        FOLDER,
        &[("status", "done", None)],
    );
    assert_eq!(f.write(&status, &off).await, ChangeWriteStatus::Inserted);
    // A change older by §6.3's order arrives last and keeps nothing.
    let late = Fixture::change(
        &f.qa1,
        &root,
        &d,
        T0 + 35,
        FOLDER,
        &[("status", "todo", None)],
    );
    assert_eq!(f.write(&late, &off).await, ChangeWriteStatus::Inserted);
    assert_eq!(f.head_rows().await, 2, "31 changes, two fields, two rows");
    let mut expected = vec![prev.id.to_hex(), status.id.to_hex()];
    expected.sort();
    assert_eq!(f.newest(&root, &d).await.ids, expected);

    // Deleting the newest title by id gives the field back to the one before.
    let newest_title = titles.pop().unwrap();
    assert!(f
        .db
        .soft_delete_event_and_update_thread(
            f.community,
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
    assert_eq!(f.write(&after, &off).await, ChangeWriteStatus::Inserted);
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

#[tokio::test]
#[ignore = "requires Postgres"]
async fn the_fence_applies_only_to_fenced_folders() {
    let f = Fixture::new().await;
    let fenced = FilesFence::parse(FOLDER);
    let other = FilesFence::parse("some-other-folder");
    let d = Uuid::new_v4().to_string();
    let root = f.project(&d).await;
    let member_field = format!("member:{}", f.qa2.public_key().to_hex());

    let no_prev = Fixture::change(&f.qa1, &root, &d, T0 + 1, FOLDER, &[("title", "A", None)]);
    let wrong_h = Fixture::change(
        &f.qa1,
        &root,
        &d,
        T0 + 2,
        "another-folder",
        &[("title", "B", Some(&root))],
    );
    let member = Fixture::change(
        &f.qa2,
        &root,
        &d,
        T0 + 3,
        FOLDER,
        &[(&member_field, "true", None)],
    );
    assert!(invalid(&f.write(&no_prev, &fenced).await, "prev"));
    // In the words an absent first record gets, so it says nothing of the file.
    assert!(invalid(&f.write(&wrong_h, &fenced).await, "first record"));
    // The absent control: under `all`, a change from another Folder and one
    // naming no stored file get the same answer, so it tells nothing apart.
    let absent = Fixture::change(
        &f.qa1,
        &root,
        &Uuid::new_v4().to_string(),
        T0 + 2,
        "another-folder",
        &[("title", "B", Some(&root))],
    );
    assert_eq!(
        f.write(&wrong_h, &FilesFence::All).await,
        f.write(&absent, &FilesFence::All).await
    );
    assert_eq!(f.write(&member, &fenced).await, ChangeWriteStatus::Inserted);

    // The negative control: the same writes on an unfenced Folder land
    // (`wrong_h` first, while the first record is still the title's current).
    assert_eq!(f.write(&wrong_h, &other).await, ChangeWriteStatus::Inserted);
    assert_eq!(f.write(&no_prev, &other).await, ChangeWriteStatus::Inserted);

    // A republished first record and a kind:5 on a project are read here.
    let file = fields::FileAddress {
        kind: 30850,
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
        f.db.ordered_file_folders_named(f.community, &[no_prev.id.as_bytes().to_vec()], &[])
            .await
            .unwrap();
    assert_eq!(named, vec![(30850, Some(FOLDER.to_owned()))]);
}

/// Issues have their own switch (SPEC §6.13): projects' fence on every team
/// does not keep an issue in order, and issues' fence on one team does, there
/// only, with the `requires-prev` code; a `kind:5` naming one is found.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn an_issue_is_kept_in_order_by_its_own_switch() {
    let f = Fixture::new().await;
    let d = Uuid::new_v4().to_string();
    let root = f.issue(&d).await;
    let projects_only: Fences = FilesFence::All.into();
    let issues_here = Fences {
        files: FilesFence::All,
        issues: FilesFence::parse(FOLDER),
        pages: FilesFence::Off,
    };
    let issues_elsewhere = Fences {
        files: FilesFence::All,
        issues: FilesFence::parse("some-other-folder"),
        pages: FilesFence::Off,
    };
    let no_prev = |at| Fixture::change(&f.qa1, &root, &d, at, FOLDER, &[("status", "done", None)]);
    let refused = f.write_under(&no_prev(T0 + 1), &issues_here).await;
    assert!(
        invalid(&refused, "requires-prev: an issue change names"),
        "{refused:?}"
    );
    assert_eq!(
        f.write_under(&no_prev(T0 + 2), &issues_elsewhere).await,
        ChangeWriteStatus::Inserted
    );
    let after = no_prev(T0 + 3);
    assert_eq!(
        f.write_under(&after, &projects_only).await,
        ChangeWriteStatus::Inserted
    );
    let named =
        f.db.ordered_file_folders_named(f.community, &[after.id.as_bytes().to_vec()], &[])
            .await
            .unwrap();
    assert_eq!(named, vec![(30851, Some(FOLDER.to_owned()))]);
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
            f.db.replace_parameterized_event_with_status(f.community, &second, &d, None)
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
        f.db.replace_parameterized_event_with_status(f.community, &newer, &d, None)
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
        .replace_parameterized_event_with_status(f.community, &on_channel, &fresh.to_string(), None)
        .await
        .unwrap();
    assert_eq!(result.status, ParameterizedReplaceStatus::IdHeld);
}
