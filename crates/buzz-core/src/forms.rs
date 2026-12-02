//! Estiva: a file that converts into another type keeps every form it has had,
//! and one is current (SPEC §6.15).
//!
//! A *form* is a first record of one type holding the file's id: a `30851`
//! for an issue, a `30852` with its `k` for a named type. The file's earliest
//! first record is its first form; the one its `form` field names is current,
//! and a file whose `form` was never set is its first form. These are the rules
//! that need no database: what a new form's first record may carry, and when a
//! change written under a form that is not current is refused. The relay
//! checks only what holds for every type, never a list of types.
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-file-converts-in-place-keeps-every-form-it-has-had-and-can-be-turned-back.md

use crate::fields::{is_member_field, Change, FileAddress};
use crate::kind::{KIND_LL_PROJECT, KIND_NAMED_FILE};
use crate::refusal::Code;

/// The field whose value is the address of the file's current form.
pub const FORM_FIELD: &str = "form";

/// File kinds every member of the workspace reads, whatever team they are
/// filed in (§6.13): a convert takes a file into or out of none of them.
pub const WORKSPACE_WIDE_KINDS: [u32; 1] = [KIND_LL_PROJECT];

/// What a new form is checked against: the file's first form and the forms it
/// already has.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Held {
    /// The first form's kind.
    pub kind: u32,
    /// The first form's created_at, in seconds.
    pub created_at: i64,
    /// The first form's tags.
    pub tags: Vec<Vec<String>>,
    /// Every form the file has: its kind, and its `k` on a `30852`.
    pub forms: Vec<(u32, Option<String>)>,
    /// Whether the file is deleted (its `deleted` field is `true`).
    pub deleted: bool,
}

fn values<'a>(tags: &'a [Vec<String>], name: &str) -> Vec<&'a str> {
    tags.iter()
        .filter(|t| t.first().is_some_and(|n| n == name))
        .map(|t| t.get(1).map_or("", String::as_str))
        .collect()
}

/// A named first record's type, its one `k`.
pub fn named_type(kind: u32, tags: &[Vec<String>]) -> Option<String> {
    (kind == KIND_NAMED_FILE)
        .then(|| values(tags, "k").first().map(|k| (*k).to_owned()))
        .flatten()
}

/// Why a first record of `kind` on an id `held` holds is no new form of that
/// file (`form-mismatch`), or `None` when it is one (§6.15, "What the relay
/// checks"): the same `h` and `writers` as the first form, tags exactly `d`,
/// `h`, `k` on a `30852` and `writers` when the file has it, no text, a time
/// after the first form's, a type the file does not have yet, never a `30850`
/// (read by the whole workspace) and never a form of a project, and a file
/// that is not deleted. The signer's right to edit the file is its membership
/// of that `h`, which ingest checks for every first record.
pub fn new_form_refusal(
    kind: u32,
    tags: &[Vec<String>],
    content: &str,
    created_at: i64,
    held: &Held,
) -> Option<String> {
    let refuse = |why: &str| Some(Code::FormMismatch.refuse(why));
    // A convert never changes who reads a file: a kind the whole workspace
    // reads is on neither side of one, however the file is filed.
    if WORKSPACE_WIDE_KINDS.contains(&kind) || WORKSPACE_WIDE_KINDS.contains(&held.kind) {
        return refuse("a convert never changes who reads a file: a kind the whole workspace reads (a project) takes no other form, and no file becomes one");
    }
    if held.deleted {
        return refuse("the file is deleted; it takes no new form");
    }
    if values(tags, "h") != values(&held.tags, "h") {
        return refuse("a new form is in the file's team: its h is the file's");
    }
    if values(tags, "writers") != values(&held.tags, "writers") {
        return refuse("a new form carries the file's writers exactly");
    }
    let allowed = |name: &str| match name {
        "d" | "h" | "writers" => true,
        "k" => kind == KIND_NAMED_FILE,
        _ => false,
    };
    let names_k = values(tags, "k").len() == usize::from(kind == KIND_NAMED_FILE);
    if !content.is_empty()
        || !names_k
        || tags.iter().any(|t| !t.first().is_some_and(|n| allowed(n)))
    {
        return refuse(
            "a new form's first record carries only d, h, k on a 30852 and writers, with no text",
        );
    }
    if created_at <= held.created_at {
        return refuse("a new form is written after the file's first form");
    }
    let this = (kind, named_type(kind, tags));
    if held.forms.contains(&this) {
        return refuse("the file already has a form of this type; a convert names that one");
    }
    None
}

/// `conflict: form follows <id>` when `change` is written under a form that is
/// not the file's current one and follows a field's `prev`, so a tab that
/// still shows the old form reads the file again before it writes (§6.15).
/// `form_head` is the `form` field's current change, or the first form's
/// first record while `form` was never set. A `member:` or `follow:` change
/// takes no `prev` and is kept beside the file whichever form it names, as a
/// comment and a read marker are (§11.8).
pub fn stale_form_conflict(
    change: &Change,
    current: &FileAddress,
    form_head: &str,
) -> Option<String> {
    let follows = change.fields.iter().any(|f| !is_member_field(&f.name));
    (follows && change.file != *current)
        .then(|| format!("conflict: {FORM_FIELD} follows {form_head}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kind::{KIND_LL_ISSUE, KIND_NAMED_FILE};

    fn t(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|s| (*s).to_owned()).collect()
    }

    fn todo() -> Held {
        Held {
            kind: KIND_NAMED_FILE,
            created_at: 100,
            tags: vec![
                t(&["d", "x"]),
                t(&["k", "osnova.highlight"]),
                t(&["h", "team"]),
                t(&["set", "title", "T"]),
            ],
            forms: vec![(KIND_NAMED_FILE, Some("osnova.highlight".into()))],
            deleted: false,
        }
    }

    #[test]
    fn a_new_form_is_exactly_d_h_k_and_writers_after_the_first_form() {
        let ok = vec![t(&["d", "x"]), t(&["h", "team"])];
        assert_eq!(new_form_refusal(KIND_LL_ISSUE, &ok, "", 101, &todo()), None);
        type Case<'a> = (u32, Vec<Vec<String>>, &'a str, i64, &'a str);
        let cases: Vec<Case> = vec![
            (
                KIND_LL_ISSUE,
                vec![t(&["d", "x"]), t(&["h", "other"])],
                "",
                101,
                "team",
            ),
            (
                KIND_LL_ISSUE,
                vec![t(&["d", "x"]), t(&["h", "team"]), t(&["title", "x"])],
                "",
                101,
                "carries only",
            ),
            (KIND_LL_ISSUE, ok.clone(), "text", 101, "carries only"),
            (KIND_LL_ISSUE, ok.clone(), "", 100, "after"),
            (
                KIND_LL_ISSUE,
                vec![
                    t(&["d", "x"]),
                    t(&["h", "team"]),
                    t(&["writers", "workspace-admins"]),
                ],
                "",
                101,
                "writers",
            ),
            (KIND_NAMED_FILE, ok.clone(), "", 101, "carries only"),
            (
                KIND_NAMED_FILE,
                vec![
                    t(&["d", "x"]),
                    t(&["h", "team"]),
                    t(&["k", "osnova.highlight"]),
                ],
                "",
                101,
                "already has",
            ),
            (KIND_LL_PROJECT, ok.clone(), "", 101, "project"),
        ];
        for (kind, tags, content, at, why) in cases {
            let refused = new_form_refusal(kind, &tags, content, at, &todo()).unwrap_or_default();
            assert!(
                refused.starts_with("invalid: form-mismatch: "),
                "{kind} {tags:?}: {refused}"
            );
            assert!(refused.contains(why), "{refused} should say {why}");
            assert_eq!(Code::of(&refused), Some(Code::FormMismatch));
        }
        let deleted = Held {
            deleted: true,
            ..todo()
        };
        assert!(new_form_refusal(KIND_LL_ISSUE, &ok, "", 101, &deleted).is_some());
        let project = Held {
            kind: KIND_LL_PROJECT,
            ..todo()
        };
        assert!(new_form_refusal(KIND_LL_ISSUE, &ok, "", 101, &project).is_some());
    }

    #[test]
    fn a_change_under_an_old_form_is_refused_unless_it_takes_no_prev() {
        let todo = FileAddress {
            kind: KIND_NAMED_FILE,
            pubkey: "aa".into(),
            d: "x".into(),
        };
        let issue = FileAddress {
            kind: KIND_LL_ISSUE,
            ..todo.clone()
        };
        let change = |file: &FileAddress, field: &str| Change {
            id: "c".into(),
            file: file.clone(),
            folder: Some("team".into()),
            ms: 0,
            fields: vec![crate::fields::FieldSet {
                name: field.into(),
                prev: Some("p".into()),
            }],
            several: true,
        };
        assert_eq!(
            stale_form_conflict(&change(&todo, "title"), &issue, "f").as_deref(),
            Some("conflict: form follows f")
        );
        assert_eq!(
            stale_form_conflict(&change(&issue, "title"), &issue, "f"),
            None
        );
        assert_eq!(
            stale_form_conflict(&change(&todo, "member:bb"), &issue, "f"),
            None
        );
    }
}
