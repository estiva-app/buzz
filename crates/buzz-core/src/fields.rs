//! Estiva: a file's fields, each kept in order by the relay (SPEC §6.2, §6.3,
//! §6.13). A `kind:1851` change names its file by `a` (and `O`), sets one field
//! (`field`/`value`/`prev`) or several (`set`), and names the change it follows
//! for each field by `prev`. The relay folds the stored changes of one file the
//! way a reader does and refuses a change that does not follow a field's
//! current change. Nothing here touches storage, so the rules are tested alone.
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-file-is-its-fields-each-kept-in-order-by-the-relay.md
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/one-change-may-set-several-fields-taken-whole-or-refused-whole.md

use std::collections::{HashMap, HashSet};

use crate::kind::{
    KIND_DOCUMENT, KIND_FILE, KIND_FOLDER_COMMAND, KIND_LL_CHANGE, KIND_LL_ISSUE, KIND_LL_PROJECT,
    KIND_NAMED_FILE,
};
use crate::refusal::Code;

/// First-record kinds whose fields a `kind:1851` changes: a Peek topic, a Leaf
/// document, a project, an issue, and every other type's named first record.
pub const FILE_KINDS: [u32; 5] = [
    KIND_FILE,
    KIND_DOCUMENT,
    KIND_LL_PROJECT,
    KIND_LL_ISSUE,
    KIND_NAMED_FILE,
];

/// What NIP-11 `files` says (§6.13, "NIP-11"): kept after the close for apps
/// and agents loaded before it, which read it to learn a type is kept in
/// order. It names the four base types and never grows; an app written after
/// the close never reads it.
pub fn files_descriptor() -> serde_json::Value {
    serde_json::json!({ "requires_prev": BASE_TYPES })
}

/// The types that keep their own first-record kinds (§6.1); a `30852` never
/// names one.
pub const BASE_TYPES: [&str; 4] = [
    "osnova.project",
    "osnova.issue",
    "osnova.document",
    "osnova.topic",
];

/// The field that holds a file's text. A list never returns a change that sets
/// only this field (§6.13).
pub const TEXT_FIELD: &str = "description";

/// The field whose `true` takes a file off a list (§6.5).
pub const DELETED_FIELD: &str = "deleted";

/// The prefix of a person's level on a place, `follow:<P>` (§11.8).
pub const FOLLOW_PREFIX: &str = "follow:";

/// The prefix of a person's membership of a file, `member:<P>` (§11.8).
pub const MEMBER_PREFIX: &str = "member:";

/// Who is on a file, and at what level, is kept beside it (§11.8): never in a
/// `set`, never needs a `prev`, never a field's current change.
pub fn is_member_field(name: &str) -> bool {
    name.starts_with(MEMBER_PREFIX) || name.starts_with(FOLLOW_PREFIX)
}

/// The relay's refusal of a `kind:1851` that sets a membership field the
/// wrong way (§11.8), whatever its `a` names — a team's chat is its `39000`
/// address, which [`parse_change`] does not keep: a `member:` or `follow:`
/// inside a `set`; a `follow:<P>` not signed by `P`, where `P` is the
/// signer's lowercase hex exactly; a `follow:<P>` whose value is not
/// `all`, `important` or empty, since not following is never public; and a
/// `member:<P>` or `follow:<P>` without `["p", P]`, since every app finds a
/// file's members by reading its changes by `#p` (ALO-21, Miky 2026-11-10).
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-persons-level-on-a-place-is-theirs-alone.md
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-membership-change-names-the-person-it-is-about.md
pub fn membership_change_refusal(signer: &str, tags: &[Vec<String>]) -> Option<String> {
    let named = |name: &'static str| {
        tags.iter()
            .filter(move |t| t.first().is_some_and(|n| n == name))
    };
    if named("set")
        .filter_map(|t| t.get(1))
        .any(|name| is_member_field(name))
    {
        return Some(invalid("a member or follow field is never in a set"));
    }
    for name in named("field").filter_map(|t| t.get(1)) {
        let (person, follow) = match name.strip_prefix(FOLLOW_PREFIX) {
            Some(person) => (person, true),
            None => match name.strip_prefix(MEMBER_PREFIX) {
                Some(person) => (person, false),
                None => continue,
            },
        };
        if follow {
            if person != signer {
                return Some("restricted: only the person a follow: field names may set it".into());
            }
            match named("value")
                .next()
                .and_then(|t| t.get(1))
                .map(String::as_str)
            {
                Some("all" | "important" | "") => {}
                _ => return Some(invalid("a follow value is all, important or empty")),
            }
        }
        // A `#p` read matches the key exactly, so P is a lowercase hex key.
        let is_key = person.len() == 64
            && person
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if !is_key || !named("p").any(|t| t.get(1).is_some_and(|p| p == person)) {
            return Some(
                crate::refusal::Code::PersonNotNamed
                    .refuse("a membership change names its person in a p tag"),
            );
        }
    }
    None
}

/// The people a `kind:1851` adds: the `P` of every `member:<P>` field, when
/// the change's value is `true`; none for a leave, a follow or another field.
/// The relay refuses the change when one of them is a person's own agent
/// (SPEC §11.8, §2.1 `agent-not-member`).
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/naming-a-persons-agent-places-its-person.md
pub fn members_added(tags: &[Vec<String>]) -> Vec<&str> {
    let named = |name: &'static str| {
        tags.iter()
            .filter(move |t| t.first().is_some_and(|n| n == name))
            .filter_map(|t| t.get(1))
    };
    if named("value").next().map(String::as_str) != Some("true") {
        return Vec::new();
    }
    named("field")
        .filter_map(|name| name.strip_prefix(MEMBER_PREFIX))
        .collect()
}

/// The file a change's `a` names.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct FileAddress {
    /// One of [`FILE_KINDS`].
    pub kind: u32,
    /// The first record's author, lowercase hex as written in the `a`.
    pub pubkey: String,
    /// The file's id.
    pub d: String,
}

impl FileAddress {
    /// `kind:pubkey:d`, as an `a` tag carries it.
    pub fn to_tag_value(&self) -> String {
        format!("{}:{}:{}", self.kind, self.pubkey, self.d)
    }
}

/// Parse `kind:pubkey:d` when the kind is one of [`FILE_KINDS`], written as
/// the plain number (`30850`, never `030850` or `+30850`), so a file has one
/// address and the relay keeps its fields under it (ALO-25).
pub fn parse_file_address(value: &str) -> Option<FileAddress> {
    let mut parts = value.splitn(3, ':');
    let written = parts.next()?;
    let kind: u32 = written.parse().ok()?;
    if kind.to_string() != written {
        return None;
    }
    let pubkey = parts.next()?;
    let d = parts.next()?;
    if !FILE_KINDS.contains(&kind) || pubkey.is_empty() || d.is_empty() {
        return None;
    }
    Some(FileAddress {
        kind,
        pubkey: pubkey.to_owned(),
        d: d.to_owned(),
    })
}

/// One field a change sets, and the change it says it follows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldSet {
    /// The field's name.
    pub name: String,
    /// The `prev` event id, lowercase hex, when written.
    pub prev: Option<String>,
}

/// A parsed `kind:1851` change to a file. Values are not kept: nothing the
/// relay checks reads them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    /// The change's own event id, lowercase hex.
    pub id: String,
    /// The file its `a` names.
    pub file: FileAddress,
    /// Its first `h` with a value: the Folder it is filed in.
    pub folder: Option<String>,
    /// Its time in ms: a trusted `ts`, else `created_at` × 1000 (§6.2).
    pub ms: i64,
    /// The fields it sets, in tag order.
    pub fields: Vec<FieldSet>,
    /// Whether it uses the several-field (`set`) form.
    pub several: bool,
}

impl Change {
    /// Whether this change sets only the text, in either form, which a list
    /// leaves out.
    pub fn is_text_only(&self) -> bool {
        self.fields.len() == 1 && self.fields[0].name == TEXT_FIELD
    }

    fn key(&self) -> (i64, &str) {
        (self.ms, self.id.as_str())
    }
}

/// `ts` when it agrees with `created_at` to the second, exactly; otherwise
/// `created_at` in ms (§6.2, "agrees to the second").
pub fn trusted_ms(ts: Option<&str>, created_at: i64) -> i64 {
    ts.and_then(|ts| ts.parse::<i64>().ok())
        .filter(|ts| ts.div_euclid(1000) == created_at)
        .unwrap_or(created_at.saturating_mul(1000))
}

fn first_value<'a>(tags: &'a [Vec<String>], name: &str) -> Option<&'a str> {
    tags.iter()
        .find(|t| t.first().is_some_and(|n| n == name) && t.get(1).is_some_and(|v| !v.is_empty()))
        .and_then(|t| t.get(1))
        .map(String::as_str)
}

fn valid_event_id(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn invalid(reason: &str) -> String {
    format!("invalid: {reason}")
}

/// The refusal of a `kind:1851` change that names more than one file: it
/// carries one `a` (SPEC §6.2's tag table). A read of a file's changes by `#a`
/// finds them by their first `a` (`idx_events_change_file`), so a second one
/// would make that read and a plain tag match disagree.
pub fn second_file_refusal(tags: &[Vec<String>]) -> Option<String> {
    let files = tags
        .iter()
        .filter(|t| t.first().is_some_and(|n| n == "a"))
        .count();
    (files > 1).then(|| invalid("a change names one file, in one a"))
}

/// The type a change says for its file: its first `K` (§6.2). `None` for a
/// change that says none, which is accepted: one written before the rule, or
/// by a tab or an agent loaded before it. [`check_said_type`] has refused a
/// change that says two, so the first is the only one.
pub fn said_type(tags: &[Vec<String>]) -> Option<&str> {
    first_value(tags, "K")
}

/// Refuse a new change that says the wrong type for its file (§6.2): every
/// `K` it carries is checked, since a `#K` read matches any of them, so a
/// second one would put an issue's change in another type's read. A base
/// kind's type is the kind's own name; a named file's is its first record's
/// `k`, checked where that is read, and here only that it says one type.
///
/// Asked when a change arrives, never when a stored one is read: a reader
/// does not drop a change for its `K`.
pub fn check_said_type(tags: &[Vec<String>]) -> Result<(), String> {
    let Some(file) = first_value(tags, "a").and_then(parse_file_address) else {
        return Ok(());
    };
    let mut said = tags
        .iter()
        .filter(|t| t.first().is_some_and(|n| n == "K"))
        .map(|t| t.get(1).map_or("", String::as_str));
    let Some(first) = said_type(tags) else {
        return Ok(());
    };
    match base_type_of(file.kind) {
        Some(base) => match said.find(|k| *k != base) {
            Some(wrong) => Err(type_mismatch(wrong, base)),
            None => Ok(()),
        },
        None => match said.find(|k| *k != first) {
            Some(other) => Err(Code::TypeMismatch.refuse(format!(
                "the change says its file is {first} and {other}, and a file has one type"
            ))),
            None => Ok(()),
        },
    }
}

/// The type of a base kind, by name (§6.1). `None` for a named file, whose
/// type is its first record's `k`.
pub fn base_type_of(kind: u32) -> Option<&'static str> {
    match kind {
        KIND_LL_PROJECT => Some("osnova.project"),
        KIND_LL_ISSUE => Some("osnova.issue"),
        KIND_DOCUMENT => Some("osnova.document"),
        KIND_FILE => Some("osnova.topic"),
        _ => None,
    }
}

/// The refusal of a change whose `K` is not its file's type (§6.2).
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/the-relay-refuses-a-change-that-says-the-wrong-type.md
pub fn type_mismatch(said: &str, is: &str) -> String {
    Code::TypeMismatch.refuse(format!(
        "the change says its file is {said}, and the file is {is}"
    ))
}

/// Parse a `kind:1851` change from its tags. `Ok(None)` when its first `a` does
/// not name a file of [`FILE_KINDS`], which this module does not keep. `Err`
/// carries an `invalid:` refusal for a change shaped against §6.2: both forms,
/// a field named twice, `member:<P>` in a `set`, a `set` with no `O`, an `O`
/// that is not the `a`'s file, or a malformed `prev`.
///
/// The same parse reads a stored change's light tags (no `value`), so a `set`
/// may carry an empty value.
pub fn parse_change(
    id: &str,
    created_at: i64,
    tags: &[Vec<String>],
) -> Result<Option<Change>, String> {
    let Some(file) = first_value(tags, "a").and_then(parse_file_address) else {
        return Ok(None);
    };
    let named = |name: &'static str| {
        tags.iter()
            .filter(move |t| t.first().is_some_and(|n| n == name))
    };
    let o = first_value(tags, "O");
    if o.is_some_and(|o| o != file.d) {
        return Err(invalid("a and O name different files"));
    }
    let field_tags: Vec<&Vec<String>> = named("field").collect();
    let set_tags: Vec<&Vec<String>> = named("set").collect();
    let prev_tags: Vec<&Vec<String>> = named("prev").collect();
    if !field_tags.is_empty() && !set_tags.is_empty() {
        return Err(invalid("a change sets one field or several, not both"));
    }
    let check_prev = |prev: Option<&String>| -> Result<Option<String>, String> {
        match prev {
            None => Ok(None),
            Some(p) if valid_event_id(p) => Ok(Some(p.clone())),
            Some(_) => Err(invalid("prev is not an event id")),
        }
    };
    let several = !set_tags.is_empty();
    let fields = if several {
        if o.is_none() {
            return Err(invalid("a change setting several fields needs O"));
        }
        if !prev_tags.is_empty() {
            return Err(invalid(
                "a change setting several fields carries prev in each set",
            ));
        }
        let mut fields = Vec::with_capacity(set_tags.len());
        for tag in set_tags {
            let name = tag
                .get(1)
                .filter(|n| !n.is_empty())
                .ok_or_else(|| invalid("set names no field"))?;
            if is_member_field(name) {
                return Err(invalid("a member or follow field is never in a set"));
            }
            if tag.len() < 3 {
                return Err(invalid("set carries no value"));
            }
            fields.push(FieldSet {
                name: name.clone(),
                prev: check_prev(tag.get(3))?,
            });
        }
        fields
    } else {
        if field_tags.len() > 1 || prev_tags.len() > 1 {
            return Err(invalid("a one-field change carries one field and one prev"));
        }
        let prev = check_prev(prev_tags.first().and_then(|t| t.get(1)))?;
        match field_tags
            .first()
            .and_then(|t| t.get(1))
            .filter(|n| !n.is_empty())
        {
            Some(name) => vec![FieldSet {
                name: name.clone(),
                prev,
            }],
            None if prev.is_some() => return Err(invalid("prev names no field")),
            None => Vec::new(),
        }
    };
    let mut seen = HashSet::new();
    if !fields.iter().all(|f| seen.insert(f.name.as_str())) {
        return Err(invalid("a change names a field twice"));
    }
    Ok(Some(Change {
        id: id.to_owned(),
        file,
        folder: first_value(tags, "h").map(str::to_owned),
        ms: trusted_ms(first_value(tags, "ts"), created_at),
        fields,
        several,
    }))
}

/// Parse a `kind:1853` suggestion about a file (SPEC §6.16) into the file it
/// names and the team it is filed in, as a [`Change`] that sets no field: the
/// relay checks it against its file as it checks a change, and reads nothing
/// of what it proposes. `Err` carries an `invalid:` refusal for one that names
/// no file, no `O` or another file's, no `K`, or no team.
pub fn parse_suggestion(id: &str, created_at: i64, tags: &[Vec<String>]) -> Result<Change, String> {
    let Some(file) = first_value(tags, "a").and_then(parse_file_address) else {
        return Err(invalid("a suggestion names the file it is about in a"));
    };
    match first_value(tags, "O") {
        Some(o) if o == file.d => {}
        Some(_) => return Err(invalid("a and O name different files")),
        None => return Err(invalid("a suggestion names its file by id in O")),
    }
    if said_type(tags).is_none() {
        return Err(invalid("a suggestion says its file's type in K"));
    }
    let Some(folder) = first_value(tags, "h").filter(|h| !h.is_empty()) else {
        return Err(invalid("a suggestion is filed in its file's team"));
    };
    Ok(Change {
        id: id.to_owned(),
        file,
        folder: Some(folder.to_owned()),
        ms: trusted_ms(first_value(tags, "ts"), created_at),
        fields: Vec::new(),
        several: false,
    })
}

/// The value a whole change sets for `field`, in either form.
pub fn value_of<'a>(tags: &'a [Vec<String>], field: &str) -> Option<&'a str> {
    if first_value(tags, "field") == Some(field) {
        return tags
            .iter()
            .find(|t| t.first().is_some_and(|n| n == "value"))
            .and_then(|t| t.get(1))
            .map(String::as_str);
    }
    tags.iter()
        .find(|t| t.first().is_some_and(|n| n == "set") && t.get(1).is_some_and(|n| n == field))
        .and_then(|t| t.get(2))
        .map(String::as_str)
}

/// A file's first record, as the fold needs it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Root {
    /// Its event id, lowercase hex: every field's first `prev`.
    pub id: String,
    /// Its `created_at`, in seconds.
    pub created_at: i64,
    /// The Folder it is filed in: its first `h`, else its `buzz-channel` (§6.2).
    pub folder: Option<String>,
}

impl Root {
    /// Read a first record's Folder from its tags.
    pub fn folder_of(tags: &[Vec<String>]) -> Option<String> {
        first_value(tags, "h")
            .or_else(|| first_value(tags, "buzz-channel"))
            .map(str::to_owned)
    }

    fn ms(&self) -> i64 {
        self.created_at.saturating_mul(1000)
    }
}

/// A field's current change: the newest a reader folds, or the first record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Head {
    /// The current change's id, or the first record's when no change applies.
    pub id: String,
    /// Its time in ms.
    pub ms: i64,
    /// Whether `id` is the first record rather than a change.
    pub is_root: bool,
}

/// Whether a reader folds `change` into `root` (§6.2): filed in the root's
/// Folder (a root that names none folds every change).
pub fn folds_into(change: &Change, root: &Root) -> bool {
    match (&root.folder, &change.folder) {
        (None, _) => true,
        (Some(root), Some(change)) => root == change,
        (Some(_), None) => false,
    }
}

/// Each field's current change: per field, the newest by (ms, then the higher
/// id) of the changes a reader folds (§6.3). `member:<P>` fields are kept, so
/// a `prev` on one is checked like any other (§6.2); the caller leaves out a
/// `member:<P>`=`false` not signed by `P`, which a reader ignores (§11.8).
/// A field with no change has none here; [`head_of`] gives its first record.
pub fn fold_heads<'a>(
    root: &Root,
    changes: impl IntoIterator<Item = &'a Change>,
) -> HashMap<String, Head> {
    let mut heads: HashMap<String, (&'a Change, Head)> = HashMap::new();
    for change in changes {
        if !folds_into(change, root) {
            continue;
        }
        for field in &change.fields {
            let newer = heads
                .get(&field.name)
                .is_none_or(|(current, _)| change.key() > current.key());
            if newer {
                let head = Head {
                    id: change.id.clone(),
                    ms: change.ms,
                    is_root: false,
                };
                heads.insert(field.name.clone(), (change, head));
            }
        }
    }
    heads
        .into_iter()
        .map(|(name, (_, head))| (name, head))
        .collect()
}

/// A field's current change, falling back to the first record.
pub fn head_of(heads: &HashMap<String, Head>, root: &Root, field: &str) -> Head {
    heads.get(field).cloned().unwrap_or_else(|| Head {
        id: root.id.clone(),
        ms: root.ms(),
        is_root: true,
    })
}

/// Check every field of `change` that carries a `prev` against that field's
/// current change: `prev` must be it, and the change must sort after it
/// (§6.2). A change setting several fields is refused whole on the first
/// failure. The message starts `conflict:` and names the current change, so an
/// app can read it and send again.
pub fn check_prevs(
    change: &Change,
    root: &Root,
    heads: &HashMap<String, Head>,
) -> Result<(), String> {
    for field in &change.fields {
        let Some(prev) = &field.prev else {
            continue;
        };
        let head = head_of(heads, root, &field.name);
        if *prev != head.id {
            return Err(format!("conflict: {} follows {}", field.name, head.id));
        }
        if change.key() <= (head.ms, head.id.as_str()) {
            return Err(format!(
                "conflict: {} does not sort after its prev {}; stamp it at least 1 ms later, ts and created_at agreeing",
                field.name, head.id
            ));
        }
    }
    Ok(())
}

/// A stale-`prev` refusal, `conflict: <field> follows <id>`, as a signer who
/// cannot read the file's home gets it: `conflict: <field>`, naming no change
/// (§6.2). `None` for any other message, which names no current change.
pub fn conflict_without_current(reason: &str) -> Option<String> {
    let (field, id) = reason
        .strip_prefix("conflict: ")?
        .rsplit_once(" follows ")?;
    valid_event_id(id).then(|| format!("conflict: {field}"))
}

/// The ids of the changes a list returns for one file (§6.13): each field's
/// current change, once, except a change that sets only the text and a
/// `member:<P>` change. First records are not included.
pub fn listed_change_ids<'a>(
    heads: &HashMap<String, Head>,
    changes: impl IntoIterator<Item = &'a Change>,
) -> Vec<String> {
    let text_only: HashSet<&str> = changes
        .into_iter()
        .filter(|c| c.is_text_only())
        .map(|c| c.id.as_str())
        .collect();
    let mut ids: Vec<String> = heads
        .iter()
        .filter(|(name, h)| {
            !h.is_root && !is_member_field(name) && !text_only.contains(h.id.as_str())
        })
        .map(|(_, h)| h.id.clone())
        .collect();
    ids.sort_unstable();
    ids.dedup();
    ids
}

/// Whether a file of `kind` is kept in order: every file kind, on every team,
/// with no switch since the close (§6.13, "Every file is kept in order"). Every
/// change but a `member:<P>` names the change it follows, a first record is
/// written once, a change stays in its file's team, a `kind:5` naming it is
/// refused, and neither its first record nor a field's current change is
/// removed for good (§9.2 R6, R7).
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/every-file-type-is-kept-in-order-and-a-delete-only-marks-the-file.md
pub fn keeps_in_order(kind: u32) -> bool {
    FILE_KINDS.contains(&kind)
}

/// Whether a new first record of `kind` may not carry its text (§6.13,
/// `text-is-a-change`): every base type's. A named first record is checked in
/// [`named_file_refusal`].
pub fn refuses_text(kind: u32) -> bool {
    matches!(
        kind,
        KIND_LL_PROJECT | KIND_LL_ISSUE | KIND_DOCUMENT | KIND_FILE
    )
}

/// A file of `kind`, with its article, as a refusal names it (§6.13).
pub fn file_noun(kind: u32) -> &'static str {
    match kind {
        KIND_LL_PROJECT => "a project",
        KIND_LL_ISSUE => "an issue",
        KIND_DOCUMENT => "a document",
        KIND_FILE => "a topic",
        _ => "a file",
    }
}

/// The `kind:5` refusal of a file kept in order (§6.5, `delete-by-field`).
/// Its words after the code are matched by agents that predate the code
/// (`deleted by its deleted field`): keep them.
pub fn delete_by_field_refusal(kind: u32) -> String {
    Code::DeleteByField.refuse(format!(
        "{} is deleted by its deleted field, not kind 5",
        file_noun(kind)
    ))
}

/// The refusal of a `kind:5` naming a suggestion, and of a suggestion that
/// carries a NIP-40 `expiration`: either would remove what a person's answer
/// names (SPEC §6.16).
pub fn suggestion_kept_refusal() -> String {
    invalid("a suggestion is kept for good: its signer takes it back with a signed statement, not kind 5 or an expiration")
}

/// The refusal of a file's first record or change that carries a NIP-40
/// `expiration` tag (§9.2 R7): it would remove the file, or a field's line,
/// for good.
pub fn expiration_refusal(kind: u32) -> String {
    invalid(&format!(
        "{} is kept for good: its first record and its changes carry no expiration",
        file_noun(kind)
    ))
}

/// The refusal of a new first record that carries its text (§6.13,
/// `text-is-a-change`).
pub fn text_in_first_record_refusal(kind: u32) -> String {
    Code::TextIsAChange.refuse(format!(
        "{}'s first record carries no text; write its text as its first change",
        file_noun(kind)
    ))
}

/// The order's refusals of a change to a file (§6.13): one filed in another
/// team, and one with no `prev` on a field other than `member:<P>`. `root` is
/// `None` when the first record is not stored.
pub fn fence_refusal(change: &Change, root: Option<&Root>) -> Option<String> {
    let kind = change.file.kind;
    let noun = file_noun(kind);
    let Some(root) = root else {
        let noun = noun.split_once(' ').map_or(noun, |(_, n)| n);
        return keeps_in_order(kind)
            .then(|| invalid(&format!("the {noun}'s first record is not on this relay")));
    };
    if root.folder.is_some() && change.folder != root.folder {
        return Some(invalid("a change is filed in its file's team"));
    }
    if keeps_in_order(kind)
        && change
            .fields
            .iter()
            .any(|f| f.prev.is_none() && !is_member_field(&f.name))
    {
        // A named first record was in order from its start; only a base
        // type's writer can be one that read the relay before its type was.
        let what_to_do = if kind == KIND_NAMED_FILE {
            ""
        } else {
            "; reload the page and save again (an agent: restart it)"
        };
        let sentence = format!("{noun} change names the change it follows in prev{what_to_do}");
        return Some(Code::RequiresPrev.refuse(sentence));
    }
    None
}

/// Whether `d` is a file's id: a random (version 4) lowercase uuid with the
/// RFC variant, hyphenated, and nothing else (§6.1). So the all-zero uuid,
/// another version, upper case and the braced, urn and simple forms
/// `uuid::Uuid::parse_str` takes are not.
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-files-id-is-a-random-uuid-the-same-rule-as-a-teams-id.md
pub fn is_file_id(d: &str) -> bool {
    let bytes = d.as_bytes();
    bytes.len() == 36
        && bytes.iter().enumerate().all(|(i, &b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            14 => b == b'4',
            19 => matches!(b, b'8' | b'9' | b'a' | b'b'),
            _ => matches!(b, b'0'..=b'9' | b'a'..=b'f'),
        })
}

/// Why an event is refused for naming a file by an id that is not one
/// ([`is_file_id`]; §6.1, §9.2 R10), from its tags alone, so the answer is the
/// same whether or not the relay holds the file:
///
/// - an event of a [`FILE_KINDS`] kind with no `d`, two, or one that is not;
/// - a `kind:1851` or `kind:1852` whose `a` names a file kind with such a `d`,
///   or whose `o` is one, and a `1851` naming a file whose `O` is one.
///
/// Other tags that name a file (an issue's project `a`, a move's `A`, a field
/// value, a comment's or a message's tags) are left to readers, which treat a
/// file that cannot exist as any missing file.
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/every-server-refuses-a-file-whose-id-is-not-a-random-uuid.md
pub fn file_id_refusal(kind: u32, tags: &[Vec<String>]) -> Option<String> {
    let values = |name: &'static str| {
        tags.iter()
            .filter(move |t| t.first().is_some_and(|n| n == name))
            .map(|t| t.get(1).map(String::as_str).unwrap_or_default())
    };
    if FILE_KINDS.contains(&kind) {
        let d: Vec<&str> = values("d").collect();
        if d.len() != 1 || !is_file_id(d[0]) {
            return Some(
                Code::BadFileId
                    .refuse("a file's id is exactly one d, a random (version 4) lowercase uuid"),
            );
        }
    }
    if kind == KIND_LL_CHANGE || kind == KIND_FOLDER_COMMAND {
        // The `d` of every `a` whose kind is a file's, an empty or missing one
        // included, which `parse_file_address` would not call an address.
        let files: Vec<&str> = values("a")
            .filter_map(|a| {
                let mut parts = a.splitn(3, ':');
                let written = parts.next()?;
                // Written as the plain number, as `parse_file_address` reads it.
                let kind = written
                    .parse::<u32>()
                    .ok()
                    .filter(|k| k.to_string() == written)?;
                FILE_KINDS
                    .contains(&kind)
                    .then(|| parts.nth(1).unwrap_or_default())
            })
            .collect();
        let about = (kind == KIND_LL_CHANGE && !files.is_empty())
            .then(|| values("O"))
            .into_iter()
            .flatten();
        let mut named = files.into_iter().chain(about).chain(values("o"));
        if named.any(|d| !is_file_id(d)) {
            return Some(Code::BadFileId.refuse(
                "it names a file by an id that is not a random (version 4) lowercase uuid, \
                 so no such file can exist",
            ));
        }
    }
    None
}

/// Why a named first record (`kind:30852`, §6.1) is refused, from its tags and
/// content: `d` not a file's id ([`file_id_refusal`]), no `k` or two, a `k` naming a base type,
/// no `h` or two, or one not a lowercase UUID, a `buzz-channel`, or any content.
pub fn named_file_refusal(tags: &[Vec<String>], content: &str) -> Option<String> {
    let values = |name: &str| {
        tags.iter()
            .filter(move |t| t.first().is_some_and(|n| n == name))
            .map(|t| t.get(1).map(String::as_str).unwrap_or_default())
            .collect::<Vec<_>>()
    };
    let lowercase_uuid =
        |d: &str| uuid::Uuid::parse_str(d).is_ok_and(|u| u.hyphenated().to_string() == d);
    if let Some(refusal) = file_id_refusal(KIND_NAMED_FILE, tags) {
        return Some(refusal);
    }
    match values("k").as_slice() {
        [k] if !k.is_empty() && !BASE_TYPES.contains(k) => {}
        [k] if BASE_TYPES.contains(k) => {
            return Some(invalid(
                "a base type is written on its own kind, not as a named first record",
            ))
        }
        _ => {
            return Some(invalid(
                "a named first record names its type in exactly one k",
            ))
        }
    }
    // One `h`: the Folder that authorizes the write is the one it is filed in.
    match values("h").as_slice() {
        [h] if lowercase_uuid(h) => {}
        _ => {
            return Some(invalid(
                "a named first record names its team in exactly one h, a lowercase UUID",
            ))
        }
    }
    if !values("buzz-channel").is_empty() {
        return Some(invalid(
            "a named first record names its team in h, never buzz-channel",
        ));
    }
    // Its text is its first change, never in the record (§6.1, `text-is-a-change`).
    let sets_text = tags.iter().any(|t| {
        t.first().is_some_and(|n| n == "set") && t.get(1).is_some_and(|f| f == TEXT_FIELD)
    });
    if !content.is_empty() || sets_text {
        return Some(
            Code::TextIsAChange.refuse(
                "a named first record's content is empty; its text is the description field",
            ),
        );
    }
    None
}

/// The type of a highlight (TYPES `osnova.highlight`).
pub const HIGHLIGHT_TYPE: &str = "osnova.highlight";

/// A highlight's sources field (SPEC §6.1): a list of passages, all in one file.
pub const SOURCES_FIELD: &str = "sources";

/// The most passages one highlight holds, so a value stays a comment's size.
pub const MAX_SOURCES: usize = 50;

/// The longest quote a passage keeps, in characters: a comment's (§13.6).
pub const MAX_QUOTE: usize = 1000;

/// Where in its file a passage is (SPEC §6.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceAt {
    /// A run of the file's text blocks, pinned to the save the person was reading.
    Text {
        /// The run's block ids, in order.
        blocks: Vec<String>,
        /// The save: the file's first record or one of its `description` changes.
        pin: String,
    },
    /// A comment on the file, by its event id.
    Comment {
        /// The comment's event id.
        id: String,
    },
}

/// One passage of a highlight: where it is and the words it quotes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourcePassage {
    /// Where it is.
    pub at: SourceAt,
    /// The words quoted; `None` when whole blocks or a whole comment are marked.
    pub quote: Option<serde_json::Value>,
}

/// A highlight's first record's sources: the file they are all in, by id, and
/// its passages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HighlightSources {
    /// The file's id, its `d`, as the first record's one `o` names it.
    pub file: String,
    /// Its passages, in the order they were added.
    pub passages: Vec<SourcePassage>,
}

fn is_event_id(v: &str) -> bool {
    v.len() == 64 && v.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// A block id as SPEC §13.6.1 writes one, `[A-Za-z0-9_-]{1,64}`, so every
/// reader keeps the run the relay stored.
fn is_block_id(b: &str) -> bool {
    (1..=64).contains(&b.len())
        && b.bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
}

/// A sources value read as its passages, or why it is refused (`bad-source`).
/// The value is a JSON list of 1 to [`MAX_SOURCES`] objects, each exactly one
/// of `{"part": [<block>…], "pin": <save id>, "quote"?: <words>}` or
/// `{"comment": <event id>, "quote"?: <words>}`; any other key is refused.
pub fn parse_sources(value: &str) -> Result<Vec<SourcePassage>, String> {
    let bad = |sentence: &str| Code::BadSource.refuse(sentence);
    let list: Vec<serde_json::Map<String, serde_json::Value>> = serde_json::from_str(value)
        .map_err(|_| bad("a highlight's sources are a JSON list of passages"))?;
    if list.is_empty() || list.len() > MAX_SOURCES {
        return Err(bad("a highlight holds 1 to 50 passages"));
    }
    list.into_iter()
        .map(|entry| {
            // A comment's quote (§13.6): a non-empty `start`, and an `end`,
            // `prefix` and `suffix` when needed, each within a comment's length.
            let quote = match entry.get("quote") {
                None => None,
                Some(serde_json::Value::Object(q))
                    if q.get("start")
                        .and_then(serde_json::Value::as_str)
                        .is_some_and(|s| !s.is_empty())
                        && q.iter().all(|(k, v)| {
                            matches!(k.as_str(), "start" | "end" | "prefix" | "suffix")
                                // Counted as a comment's quote is, in UTF-16
                                // units, so every reader keeps what is stored.
                                && v.as_str()
                                    .is_some_and(|s| s.encode_utf16().count() <= MAX_QUOTE)
                        }) =>
                {
                    Some(serde_json::Value::Object(q.clone()))
                }
                Some(_) => return Err(bad("a passage's quote is a comment's: a start, and an end, prefix or suffix when needed")),
            };
            let keys: Vec<&str> = entry
                .keys()
                .map(String::as_str)
                .filter(|k| *k != "quote")
                .collect();
            let text = |k: &str| entry.get(k).and_then(serde_json::Value::as_str);
            let at = match keys.as_slice() {
                ["part", "pin"] | ["pin", "part"] => {
                    let blocks: Option<Vec<String>> = entry
                        .get("part")
                        .and_then(serde_json::Value::as_array)
                        .map(|a| {
                            a.iter()
                                .filter_map(|b| b.as_str().filter(|b| is_block_id(b)))
                                .map(str::to_string)
                                .collect()
                        });
                    let n = entry
                        .get("part")
                        .and_then(serde_json::Value::as_array)
                        .map_or(0, Vec::len);
                    let pin = text("pin").filter(|p| is_event_id(p));
                    // A run as §13.6.1 writes one: distinct ids, at most 64.
                    let distinct = |b: &[String]| {
                        b.iter().collect::<std::collections::HashSet<_>>().len() == b.len()
                    };
                    match (blocks, pin) {
                        (Some(blocks), Some(pin))
                            if (1..=64).contains(&blocks.len())
                                && blocks.len() == n
                                && distinct(&blocks) =>
                        {
                            SourceAt::Text {
                                blocks,
                                pin: pin.to_string(),
                            }
                        }
                        _ => return Err(bad(
                            "a passage of text lists its block ids and pins a save by its event id",
                        )),
                    }
                }
                ["comment"] => match text("comment").filter(|c| is_event_id(c)) {
                    Some(id) => SourceAt::Comment { id: id.to_string() },
                    None => return Err(bad("a passage of a comment names it by its event id")),
                },
                _ => return Err(bad(
                    "a passage is either a part with its pin, or a comment, with at most a quote",
                )),
            };
            Ok(SourcePassage { at, quote })
        })
        .collect()
}

/// The sources a highlight's first record carries, `None` for a highlight with
/// none (or a first record of any other type), or why they are refused
/// (`bad-source`): a sources value needs exactly one `["o", <file id>]`, the
/// file all its passages are in, and an `o` needs a sources value.
pub fn highlight_sources(tags: &[Vec<String>]) -> Result<Option<HighlightSources>, String> {
    let is_highlight = tags.iter().any(|t| {
        t.first().is_some_and(|n| n == "k") && t.get(1).is_some_and(|k| k == HIGHLIGHT_TYPE)
    });
    if !is_highlight {
        return Ok(None);
    }
    let ids: Vec<&str> = tags
        .iter()
        .filter(|t| t.first().is_some_and(|n| n == "o"))
        .map(|t| t.get(1).map(String::as_str).unwrap_or_default())
        .collect();
    // A first record sets its sources once, with `set` (§6.1): a `field`
    // naming them, or two values, would let a reader fold one the relay never
    // checked.
    let named = |t: &Vec<String>| t.get(1).is_some_and(|f| f == SOURCES_FIELD);
    let sets: Vec<&str> = tags
        .iter()
        .filter(|t| t.first().is_some_and(|n| n == "set") && named(t))
        .map(|t| t.get(2).map(String::as_str).unwrap_or_default())
        .collect();
    if sets.len() > 1
        || tags
            .iter()
            .any(|t| t.first().is_some_and(|n| n == "field") && named(t))
    {
        return Err(Code::BadSource.refuse("a highlight sets its sources once, with set"));
    }
    let value = sets.first().copied();
    let (file, value) = match (ids.as_slice(), value) {
        ([], None) => return Ok(None),
        ([file], Some(value)) if is_file_id(file) => (*file, value),
        _ => {
            return Err(Code::BadSource
                .refuse("a highlight with sources carries one o, the id of the file they are in"))
        }
    };
    Ok(Some(HighlightSources {
        file: file.to_string(),
        passages: parse_sources(value)?,
    }))
}

/// Why a change of a highlight's sources from `current` to `next` is refused
/// (`bad-source`), or `None`: the list only grows, so `next` is `current` with
/// at least one passage added at its end (record
/// a-highlight-holds-its-sources-as-a-list-that-only-grows). `current` is
/// `None` for a highlight made without sources, which never gains them.
pub fn sources_change_refusal(current: Option<&str>, next: Option<&str>) -> Option<String> {
    let Some(current) = current else {
        return Some(Code::BadSource.refuse("a highlight's sources are set when it is made"));
    };
    // A change naming the field with no value would empty the list.
    let Some(next) = next else {
        return Some(
            Code::BadSource.refuse("a change of a highlight's sources writes the whole list"),
        );
    };
    let next = match parse_sources(next) {
        Ok(next) => next,
        Err(reason) => return Some(reason),
    };
    // A stored value this relay cannot read is never taken as empty, which
    // would let any list replace it.
    let Ok(current) = parse_sources(current) else {
        return Some(Code::BadSource.refuse("a highlight's stored sources cannot be read"));
    };
    (next.len() <= current.len() || next[..current.len()] != current[..]).then(|| {
        Code::BadSource.refuse(
            "a highlight's sources only grow: keep every passage as it is and add at the end",
        )
    })
}

#[cfg(test)]
mod highlight_source_tests {
    use super::*;

    const PAGE: &str = "a78e60b1-0000-4000-8000-000000000002";
    const SAVE: &str = "63b4ae0c5ac75a748c4602727a01e468b6abfa84dfddd1535b58ec20dc682dda";
    const NOTE: &str = "1111ae0c5ac75a748c4602727a01e468b6abfa84dfddd1535b58ec20dc682dda";

    fn t(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    fn highlight(extra: &[&[&str]]) -> Vec<Vec<String>> {
        let mut tags = vec![
            t(&["d", "a78e60b1-0000-4000-8000-000000000001"]),
            t(&["k", HIGHLIGHT_TYPE]),
            t(&["h", "a78e60b1-0000-4000-8000-0000000000ff"]),
        ];
        tags.extend(extra.iter().map(|v| t(v)));
        tags
    }

    fn two() -> String {
        format!(
            r#"[{{"part":["b1","b2"],"pin":"{SAVE}","quote":{{"start":"kind of lost"}}}},{{"comment":"{NOTE}"}}]"#
        )
    }

    /// Two passages, one of text and one a comment, read back in order; a
    /// highlight with none, or another type, carries none.
    /// Mutation: return Ok(None) for every highlight → RED.
    #[test]
    fn a_highlight_carries_its_passages_in_order() {
        let value = two();
        let tags = highlight(&[&["o", PAGE], &["set", SOURCES_FIELD, &value]]);
        assert_eq!(
            highlight_sources(&tags),
            Ok(Some(HighlightSources {
                file: PAGE.into(),
                passages: vec![
                    SourcePassage {
                        at: SourceAt::Text {
                            blocks: vec!["b1".into(), "b2".into()],
                            pin: SAVE.into()
                        },
                        quote: Some(serde_json::json!({"start": "kind of lost"}))
                    },
                    SourcePassage {
                        at: SourceAt::Comment { id: NOTE.into() },
                        quote: None
                    },
                ]
            }))
        );
        assert_eq!(highlight_sources(&highlight(&[])), Ok(None));
        // The longest block id SPEC §13.6.1 allows is kept.
        // A run of 64 blocks is the longest a reader keeps.
        let ids: Vec<String> = (0..64).map(|i| format!(r#""b{i}""#)).collect();
        let widest = format!(r#"[{{"part":[{}],"pin":"{SAVE}"}}]"#, ids.join(","));
        assert!(highlight_sources(&highlight(&[
            &["o", PAGE],
            &["set", SOURCES_FIELD, &widest]
        ]))
        .is_ok());
        let longest = format!(r#"[{{"part":["{}"],"pin":"{SAVE}"}}]"#, "b".repeat(64));
        assert!(highlight_sources(&highlight(&[
            &["o", PAGE],
            &["set", SOURCES_FIELD, &longest]
        ]))
        .is_ok());
        let mut issue = tags.clone();
        issue[1] = t(&["k", "osnova.issue"]);
        assert_eq!(highlight_sources(&issue), Ok(None));
    }

    /// Every malformed source is refused as `bad-source`, never stored with a
    /// part the readers check did not see. Mutation: drop any one check → RED.
    #[test]
    fn a_malformed_source_is_refused() {
        let one = |entry: &str| format!("[{entry}]");
        let text = |blocks: &str, pin: &str| format!(r#"{{"part":{blocks},"pin":"{pin}"}}"#);
        let ok = one(&text(r#"["b1"]"#, SAVE));
        let long = "x".repeat(MAX_QUOTE + 1);
        let long_block = format!(r#"["{}"]"#, "b".repeat(65));
        let many = format!(
            "[{}]",
            vec![text(r#"["b1"]"#, SAVE); MAX_SOURCES + 1].join(",")
        );
        let src = |value: &str| highlight(&[&["o", PAGE], &["set", SOURCES_FIELD, value]]);
        let run_of = |n: usize| {
            let ids: Vec<String> = (0..n).map(|i| format!(r#""b{i}""#)).collect();
            format!("[{}]", ids.join(","))
        };
        // 501 characters outside the BMP: 1,002 UTF-16 units, as a reader counts.
        let astral = "😀".repeat(MAX_QUOTE / 2 + 1);
        let cases: Vec<(&str, Vec<Vec<String>>)> = vec![
            (
                "one good id beside a bad one",
                src(&one(&text(r#"["b1","b 2"]"#, SAVE))),
            ),
            (
                "the same block twice",
                src(&one(&text(r#"["b1","b1"]"#, SAVE))),
            ),
            ("a run of 65 blocks", src(&one(&text(&run_of(65), SAVE)))),
            (
                "a comment that is no event id",
                src(&one(r#"{"comment":"x"}"#)),
            ),
            (
                "a quote with a key no comment has",
                src(&one(&format!(
                    r#"{{"comment":"{NOTE}","quote":{{"start":"a","where":"b"}}}}"#
                ))),
            ),
            (
                "a quote long in UTF-16",
                src(&one(&format!(
                    r#"{{"comment":"{NOTE}","quote":{{"start":"{astral}"}}}}"#
                ))),
            ),
            (
                "sources as field and value",
                highlight(&[&["o", PAGE], &["field", SOURCES_FIELD], &["value", &ok]]),
            ),
            (
                "sources set twice",
                highlight(&[
                    &["o", PAGE],
                    &["set", SOURCES_FIELD, &ok],
                    &["set", SOURCES_FIELD, &ok],
                ]),
            ),
            ("o without sources", highlight(&[&["o", PAGE]])),
            (
                "sources without o",
                highlight(&[&["set", SOURCES_FIELD, &ok]]),
            ),
            (
                "two o",
                highlight(&[&["o", PAGE], &["o", PAGE], &["set", SOURCES_FIELD, &ok]]),
            ),
            (
                "an address as o",
                highlight(&[
                    &["o", &format!("30842:{}:{PAGE}", "ab".repeat(32))],
                    &["set", SOURCES_FIELD, &ok],
                ]),
            ),
            (
                "not JSON",
                highlight(&[&["o", PAGE], &["set", SOURCES_FIELD, "b1"]]),
            ),
            (
                "no passages",
                highlight(&[&["o", PAGE], &["set", SOURCES_FIELD, "[]"]]),
            ),
            (
                "too many passages",
                highlight(&[&["o", PAGE], &["set", SOURCES_FIELD, &many]]),
            ),
            (
                "no blocks",
                highlight(&[
                    &["o", PAGE],
                    &["set", SOURCES_FIELD, &one(&text("[]", SAVE))],
                ]),
            ),
            (
                "a block id no reader keeps",
                highlight(&[
                    &["o", PAGE],
                    &["set", SOURCES_FIELD, &one(&text(r#"["b 1"]"#, SAVE))],
                ]),
            ),
            (
                "a block id past 64 characters",
                highlight(&[
                    &["o", PAGE],
                    &["set", SOURCES_FIELD, &one(&text(&long_block, SAVE))],
                ]),
            ),
            (
                "a pin that is no event id",
                highlight(&[
                    &["o", PAGE],
                    &["set", SOURCES_FIELD, &one(&text(r#"["b1"]"#, "x"))],
                ]),
            ),
            (
                "a part with no pin",
                highlight(&[
                    &["o", PAGE],
                    &["set", SOURCES_FIELD, r#"[{"part":["b1"]}]"#],
                ]),
            ),
            (
                "a comment and a part at once",
                highlight(&[
                    &["o", PAGE],
                    &[
                        "set",
                        SOURCES_FIELD,
                        &one(&format!(
                            r#"{{"comment":"{NOTE}","part":["b1"],"pin":"{SAVE}"}}"#
                        )),
                    ],
                ]),
            ),
            (
                "a stranger key",
                highlight(&[
                    &["o", PAGE],
                    &[
                        "set",
                        SOURCES_FIELD,
                        &one(&format!(r#"{{"comment":"{NOTE}","file":"x"}}"#)),
                    ],
                ]),
            ),
            (
                "a quote as plain words, not a comment's",
                highlight(&[
                    &["o", PAGE],
                    &[
                        "set",
                        SOURCES_FIELD,
                        &one(&format!(r#"{{"comment":"{NOTE}","quote":"agreed"}}"#)),
                    ],
                ]),
            ),
            (
                "an empty quote",
                highlight(&[
                    &["o", PAGE],
                    &[
                        "set",
                        SOURCES_FIELD,
                        &one(&format!(r#"{{"comment":"{NOTE}","quote":{{"start":""}}}}"#)),
                    ],
                ]),
            ),
            (
                "a quote past a comment's length",
                highlight(&[
                    &["o", PAGE],
                    &[
                        "set",
                        SOURCES_FIELD,
                        &one(&format!(
                            r#"{{"comment":"{NOTE}","quote":{{"start":"{long}"}}}}"#
                        )),
                    ],
                ]),
            ),
        ];
        for (name, tags) in cases {
            let refused = highlight_sources(&tags);
            assert!(
                matches!(&refused, Err(r) if r.starts_with("invalid: bad-source: ")),
                "{name}: {refused:?}"
            );
        }
    }

    /// The list only grows: a passage added at the end is accepted; one
    /// dropped, changed, reordered, or nothing added is refused; a highlight
    /// made without sources never gains them.
    /// Mutation: accept any well-formed next value → RED.
    #[test]
    fn sources_only_grow() {
        let first = format!(r#"[{{"part":["b1"],"pin":"{SAVE}"}}]"#);
        let both = two()
            .replace(r#"["b1","b2"]"#, r#"["b1"]"#)
            .replace(r#","quote":{"start":"kind of lost"}"#, "");
        assert_eq!(sources_change_refusal(Some(&first), Some(&both)), None);
        // The same passage written with its keys in another order and spaced
        // out is the same passage. Mutation: compare the raw strings → RED.
        let respelled = format!(r#"[ {{ "pin": "{SAVE}", "part": ["b1"] }} ]"#);
        assert_eq!(sources_change_refusal(Some(&respelled), Some(&both)), None);
        let refused = |current: Option<&str>, next: &str| {
            sources_change_refusal(current, Some(next))
                .is_some_and(|r| r.starts_with("invalid: bad-source: "))
        };
        assert!(
            sources_change_refusal(Some(&first), None).is_some(),
            "a change naming sources with no value"
        );
        assert!(
            refused(Some("not a list"), &both),
            "a stored value that cannot be read"
        );
        let swapped = format!(r#"[{{"comment":"{NOTE}"}},{{"part":["b1"],"pin":"{SAVE}"}}]"#);
        let changed = format!(r#"[{{"part":["b2"],"pin":"{SAVE}"}},{{"comment":"{NOTE}"}}]"#);
        assert!(refused(Some(&first), &first), "nothing added");
        assert!(refused(Some(&both), &first), "one dropped");
        assert!(refused(Some(&first), &swapped), "reordered");
        assert!(refused(Some(&first), &changed), "the first changed");
        assert!(refused(None, &first), "a highlight made without sources");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PK: &str = "c562b90f00000000000000000000000000000000000000000000000000000000";
    const D: &str = "a78e60b1-0000-4000-8000-000000000001";
    const FOLDER: &str = "folder-1";

    /// A change names one file: a second `a`, even an empty one, is refused,
    /// so a read of a file's changes by its first `a` misses none.
    /// Mutation: count from two → RED.
    #[test]
    fn a_change_naming_a_second_file_is_refused() {
        let file = format!("30850:{PK}:{D}");
        let one = tags(&[&["a", &file], &["O", D], &["h", FOLDER]]);
        assert_eq!(second_file_refusal(&one), None);
        for second in [&["a", "30851:x:y"][..], &["a"][..]] {
            let mut two = one.clone();
            two.push(second.iter().map(|s| s.to_string()).collect());
            assert!(second_file_refusal(&two).is_some(), "{second:?}");
        }
    }

    /// A file has one address: a kind written another way names no file, so
    /// its change is never folded, as the relay never keeps it (ALO-25).
    /// Mutation: drop the plain-number check → RED.
    #[test]
    fn a_file_address_writes_its_kind_as_the_plain_number() {
        let plain = format!("30850:{PK}:{D}");
        assert_eq!(
            parse_file_address(&plain).map(|f| f.to_tag_value()),
            Some(plain)
        );
        for other in [format!("030850:{PK}:{D}"), format!("+30850:{PK}:{D}")] {
            assert_eq!(parse_file_address(&other), None, "{other}");
        }
    }

    fn id(n: u8) -> String {
        format!("{n:02x}").repeat(32)
    }

    fn tags(list: &[&[&str]]) -> Vec<Vec<String>> {
        list.iter()
            .map(|t| t.iter().map(|s| (*s).to_owned()).collect())
            .collect()
    }

    fn addr() -> String {
        format!("30850:{PK}:{D}")
    }

    fn root() -> Root {
        Root {
            id: id(1),
            created_at: 100,
            folder: Some(FOLDER.into()),
        }
    }

    fn one(n: u8, created_at: i64, field: &str, prev: Option<String>) -> Change {
        let a = addr();
        let mut t = vec![
            vec!["a".into(), a],
            vec!["O".into(), D.into()],
            vec!["field".into(), field.into()],
            vec!["value".into(), "v".into()],
            vec!["h".into(), FOLDER.into()],
        ];
        if let Some(prev) = prev {
            t.push(vec!["prev".into(), prev]);
        }
        parse_change(&id(n), created_at, &t).unwrap().unwrap()
    }

    #[test]
    fn parse_refuses_malformed_shapes() {
        let a = addr();
        let cases: Vec<(Vec<Vec<String>>, &str)> = vec![
            (
                tags(&[
                    &["a", &a],
                    &["O", D],
                    &["field", "title"],
                    &["set", "status", "x", &id(1)],
                ]),
                "both",
            ),
            (
                tags(&[
                    &["a", &a],
                    &["O", D],
                    &["set", "title", "x"],
                    &["set", "title", "y"],
                ]),
                "twice",
            ),
            (
                tags(&[&["a", &a], &["O", D], &["set", "member:ab", "true"]]),
                "never in a set",
            ),
            (tags(&[&["a", &a], &["set", "title", "x"]]), "needs O"),
            (
                tags(&[&["a", &a], &["O", "other"], &["field", "title"]]),
                "different files",
            ),
            (
                tags(&[&["a", &a], &["field", "title"], &["prev", "nothex"]]),
                "not an event id",
            ),
        ];
        for (t, expect) in cases {
            let err = parse_change(&id(9), 1, &t).unwrap_err();
            assert!(
                err.starts_with("invalid:") && err.contains(expect),
                "{err} / {expect}"
            );
        }
        // The type it says is its file's (§6.2): the kind's own name is taken,
        // in either form; another type's is refused with the code; none is
        // taken, as a writer loaded before the rule sends it.
        let says = |k: &str| tags(&[&["a", &a], &["O", D], &["K", k], &["field", "title"]]);
        let kind: u32 = a.split(':').next().unwrap().parse().unwrap();
        let own = base_type_of(kind).expect("the test's file is a base kind");
        assert_eq!(check_said_type(&says(own)), Ok(()));
        let several = tags(&[&["a", &a], &["O", D], &["K", own], &["set", "title", "x"]]);
        assert_eq!(check_said_type(&several), Ok(()));
        let wrong = BASE_TYPES.iter().find(|t| **t != own).unwrap();
        let err = check_said_type(&says(wrong)).unwrap_err();
        assert!(err.starts_with("invalid: type-mismatch: "), "{err}");
        assert_eq!(Code::of(&err), Some(Code::TypeMismatch));
        // A second `K` is checked too: a `#K` read matches any of them.
        let two = tags(&[
            &["a", &a],
            &["O", D],
            &["K", own],
            &["K", wrong],
            &["field", "title"],
        ]);
        assert_eq!(
            Code::of(&check_said_type(&two).unwrap_err()),
            Some(Code::TypeMismatch)
        );
        let none = tags(&[&["a", &a], &["O", D], &["field", "title"]]);
        assert_eq!(check_said_type(&none), Ok(()));
        // A named file's type is not known here; saying two is refused.
        let named = format!("30852:{PK}:{D}");
        let one = tags(&[
            &["a", &named],
            &["O", D],
            &["K", "acme.invoice"],
            &["field", "title"],
        ]);
        assert_eq!(check_said_type(&one), Ok(()));
        let both = tags(&[
            &["a", &named],
            &["O", D],
            &["K", "acme.invoice"],
            &["K", "osnova.issue"],
            &["field", "title"],
        ]);
        assert_eq!(
            Code::of(&check_said_type(&both).unwrap_err()),
            Some(Code::TypeMismatch)
        );
        // A stored change is read whatever its `K` says: a reader drops none for it.
        assert!(parse_change(&id(9), 1, &says(wrong)).unwrap().is_some());
        // Not a file kind: not ours.
        let other = tags(&[&["a", &format!("30023:{PK}:x")], &["field", "title"]]);
        assert_eq!(parse_change(&id(9), 1, &other).unwrap(), None);
    }

    #[test]
    fn trusted_ms_requires_the_same_second() {
        assert_eq!(trusted_ms(Some("100999"), 100), 100_999);
        assert_eq!(trusted_ms(Some("101000"), 100), 100_000);
        assert_eq!(trusted_ms(Some("99999"), 100), 100_000);
        assert_eq!(trusted_ms(None, 100), 100_000);
    }

    #[test]
    fn fold_takes_newest_per_field_and_skips_other_folders() {
        let r = root();
        let a = one(2, 200, "title", None);
        let b = one(3, 300, "title", None);
        let c = one(4, 250, "status", None);
        let mut elsewhere = one(5, 400, "title", None);
        elsewhere.folder = Some("other".into());
        let member = one(6, 500, "member:ab", None);
        let heads = fold_heads(&r, [&a, &b, &c, &elsewhere, &member]);
        assert_eq!(heads["title"].id, id(3));
        assert_eq!(heads["status"].id, id(4));
        // A member change is a current change its own `prev` is checked
        // against, and the list leaves it out.
        assert_eq!(heads["member:ab"].id, id(6));
        let next = one(7, 600, "member:ab", Some(id(6)));
        assert_eq!(check_prevs(&next, &r, &heads), Ok(()));
        assert!(!listed_change_ids(&heads, [&a, &b, &c, &member]).contains(&id(6)));
        assert!(head_of(&heads, &r, "assignee").is_root);
        // Same ms: the higher id wins.
        let tie = one(7, 300, "title", None);
        assert_eq!(fold_heads(&r, [&b, &tie])["title"].id, id(7));
    }

    #[test]
    fn check_refuses_stale_prev_and_one_that_does_not_sort_after() {
        let r = root();
        let first = one(2, 200, "title", Some(id(1)));
        let heads = fold_heads(&r, []);
        assert_eq!(check_prevs(&first, &r, &heads), Ok(()));
        let heads = fold_heads(&r, [&first]);
        // Different field from the same copy: accepted.
        assert_eq!(
            check_prevs(&one(3, 200, "status", Some(id(1))), &r, &heads),
            Ok(())
        );
        // Same field from the same copy: refused, naming the current change.
        let err = check_prevs(&one(4, 300, "title", Some(id(1))), &r, &heads).unwrap_err();
        assert_eq!(err, format!("conflict: title follows {}", id(2)));
        // To a signer who cannot read the home: the field, no change named.
        assert_eq!(
            conflict_without_current(&err).as_deref(),
            Some("conflict: title")
        );
        // Right prev, earlier time.
        let err = check_prevs(&one(5, 150, "title", Some(id(2))), &r, &heads).unwrap_err();
        assert!(
            err.starts_with("conflict: title does not sort after"),
            "{err}"
        );
        assert_eq!(conflict_without_current(&err), None);
        // Same ms, lower id: does not sort after.
        let err = check_prevs(&one(1, 200, "title", Some(id(2))), &r, &heads).unwrap_err();
        assert!(err.contains("does not sort after"), "{err}");
    }

    #[test]
    fn several_fields_are_refused_whole_on_one_stale_prev() {
        let r = root();
        let title = one(2, 200, "title", Some(id(1)));
        let heads = fold_heads(&r, [&title]);
        let a = addr();
        let t = tags(&[
            &["a", &a],
            &["O", D],
            &["h", FOLDER],
            &["set", "status", "done", &id(1)],
            &["set", "title", "x", &id(1)],
        ]);
        let change = parse_change(&id(3), 300, &t).unwrap().unwrap();
        assert!(check_prevs(&change, &r, &heads)
            .unwrap_err()
            .contains("title follows"));
    }

    #[test]
    fn listed_ids_leave_out_text_only_but_keep_a_set_with_text() {
        let r = root();
        let text = one(2, 200, "description", None);
        let title = one(3, 200, "title", None);
        let a = addr();
        let t = tags(&[
            &["a", &a],
            &["O", D],
            &["h", FOLDER],
            &["set", "status", ""],
            &["set", "description", ""],
        ]);
        let both = parse_change(&id(4), 300, &t).unwrap().unwrap();
        // The text alone, written as one `set`, is text-only too.
        let t = tags(&[
            &["a", &a],
            &["O", D],
            &["h", FOLDER],
            &["set", "description", ""],
        ]);
        assert!(parse_change(&id(5), 300, &t)
            .unwrap()
            .unwrap()
            .is_text_only());
        assert!(!both.is_text_only());
        let heads = fold_heads(&r, [&text, &title]);
        assert_eq!(listed_change_ids(&heads, [&text, &title]), vec![id(3)]);
        let heads = fold_heads(&r, [&text, &title, &both]);
        assert_eq!(
            listed_change_ids(&heads, [&text, &title, &both]),
            vec![id(3), id(4)]
        );
    }

    /// Every file kind is kept in order with no switch (§6.13, from the
    /// close): a change with no `prev` but a `member:<P>` is refused with its
    /// code and what to do, one in another team is refused, and one to an
    /// absent first record is refused, on every base type and a named one.
    #[test]
    fn every_file_kind_is_kept_in_order() {
        let r = root();
        for (kind, noun) in [
            (KIND_LL_PROJECT, "a project"),
            (KIND_LL_ISSUE, "an issue"),
            (KIND_DOCUMENT, "a document"),
            (KIND_FILE, "a topic"),
            (KIND_NAMED_FILE, "a file"),
        ] {
            assert!(keeps_in_order(kind), "{noun}");
            let of = |field: &str, prev: Option<String>| {
                let mut change = one(2, 200, field, prev);
                change.file.kind = kind;
                change
            };
            let reason = fence_refusal(&of("title", None), Some(&r)).unwrap();
            assert!(
                reason.starts_with(&format!(
                    "invalid: requires-prev: {noun} change names the change it follows in prev"
                )),
                "{reason}"
            );
            assert_eq!(
                reason.ends_with("; reload the page and save again (an agent: restart it)"),
                kind != KIND_NAMED_FILE,
                "{reason}"
            );
            assert_eq!(fence_refusal(&of("member:ab", None), Some(&r)), None);
            assert_eq!(fence_refusal(&of("title", Some(id(1))), Some(&r)), None);
            let mut elsewhere = of("title", Some(id(1)));
            elsewhere.folder = Some("other".into());
            assert!(fence_refusal(&elsewhere, Some(&r))
                .unwrap()
                .contains("its file's team"));
            assert!(fence_refusal(&of("title", Some(id(1))), None)
                .unwrap()
                .contains("first record is not on this relay"));
        }
        assert!(!keeps_in_order(1));
    }

    /// NIP-11 `files` names the four base types and never grows (§6.13,
    /// "NIP-11"), and text in a new first record is refused on each of them.
    #[test]
    fn the_kept_descriptor_names_the_four_base_types() {
        assert_eq!(
            files_descriptor(),
            serde_json::json!({ "requires_prev": [
                "osnova.project", "osnova.issue", "osnova.document", "osnova.topic"
            ] })
        );
        for kind in [KIND_LL_PROJECT, KIND_LL_ISSUE, KIND_DOCUMENT, KIND_FILE] {
            assert!(refuses_text(kind));
        }
        assert!(!refuses_text(KIND_NAMED_FILE));
        assert!(text_in_first_record_refusal(KIND_LL_ISSUE)
            .starts_with("invalid: text-is-a-change: an issue's first record"));
    }

    /// Agents that predate the code fall back to the `deleted` field on the
    /// words `deleted by its deleted field` (estiva-agent `ship.ts`): the code
    /// goes before them and they stay.
    #[test]
    fn a_kind5_refusal_keeps_the_words_older_agents_match() {
        assert_eq!(
            delete_by_field_refusal(KIND_LL_PROJECT),
            "invalid: delete-by-field: a project is deleted by its deleted field, not kind 5"
        );
        assert_eq!(
            delete_by_field_refusal(KIND_DOCUMENT),
            "invalid: delete-by-field: a document is deleted by its deleted field, not kind 5"
        );
    }

    #[test]
    fn a_named_first_record_has_its_shape() {
        let d = "a78e60b1-0000-4000-8000-000000000001";
        // A Folder is a channel, named by its UUID.
        const FOLDER: &str = "05bebd5b-0000-4000-8000-000000000002";
        let ok: &[&[&str]] = &[&["d", d], &["k", "acme.invoice"], &["h", FOLDER]];
        assert_eq!(named_file_refusal(&tags(ok), ""), None);
        let upper = d.to_uppercase();
        let other = "05bebd5b-0000-4000-8000-000000000003";
        let cases: Vec<(Vec<Vec<String>>, &str, &str)> = vec![
            (
                tags(&[
                    &["d", d],
                    &["k", "acme.invoice"],
                    &["h", FOLDER],
                    &["h", other],
                ]),
                "",
                "exactly one h",
            ),
            (
                tags(&[&["d", d], &["k", "acme.invoice"], &["h", "junk"]]),
                "",
                "exactly one h",
            ),
            (
                tags(&[
                    &["d", d],
                    &["k", "acme.invoice"],
                    &["h", &FOLDER.to_uppercase()],
                ]),
                "",
                "exactly one h",
            ),
            (tags(&[&["d", d], &["h", FOLDER]]), "", "exactly one k"),
            (
                tags(&[&["d", d], &["k", "a.b"], &["k", "c.d"], &["h", FOLDER]]),
                "",
                "exactly one k",
            ),
            (
                tags(&[&["d", d], &["k", ""], &["h", FOLDER]]),
                "",
                "exactly one k",
            ),
            (
                tags(&[&["d", d], &["k", "osnova.project"], &["h", FOLDER]]),
                "",
                "its own kind",
            ),
            (
                tags(&[&["d", d], &["k", "acme.invoice"]]),
                "",
                "exactly one h",
            ),
            (
                tags(&[
                    &["d", d],
                    &["k", "acme.invoice"],
                    &["h", FOLDER],
                    &["buzz-channel", FOLDER],
                ]),
                "",
                "never buzz-channel",
            ),
            (
                tags(&[&["d", &upper], &["k", "acme.invoice"], &["h", FOLDER]]),
                "",
                "invalid: bad-file-id: ",
            ),
            (
                tags(&[&["d", "invoice-1"], &["k", "acme.invoice"], &["h", FOLDER]]),
                "",
                "invalid: bad-file-id: ",
            ),
            (
                tags(ok),
                "text",
                "text-is-a-change: a named first record's content",
            ),
            (
                tags(&[
                    &["d", d],
                    &["k", "acme.invoice"],
                    &["h", FOLDER],
                    &["set", "description", "{}"],
                ]),
                "",
                "text-is-a-change: ",
            ),
        ];
        let titled: &[&[&str]] = &[
            &["d", d],
            &["k", "acme.invoice"],
            &["h", FOLDER],
            &["set", "title", "x"],
        ];
        assert_eq!(named_file_refusal(&tags(titled), ""), None);
        for (t, content, want) in cases {
            let got = named_file_refusal(&t, content);
            assert!(
                got.as_deref().is_some_and(|r| r.contains(want)),
                "{t:?}: {got:?}"
            );
        }
    }

    /// A file's id is a random lowercase uuid on every file kind, and a change
    /// or a move that names a file by any other id is refused (§6.1, §9.2 R10).
    #[test]
    fn a_file_id_is_a_random_lowercase_uuid() {
        const V4: &str = "9f1c4e8a-2b7d-4c31-9e05-6a8f2d3b1c47";
        const TEAM: &str = "05bebd5b-0000-4000-8000-000000000002";
        let odd = [
            "PROJ-1",
            "9F1C4E8A-2B7D-4C31-9E05-6A8F2D3B1C47",
            "6ba7b810-9dad-11d1-80b4-00c04fd430c8",
            "01936b2e-8a3c-7c4d-9e5f-0a1b2c3d4e5f",
            "00000000-0000-0000-0000-000000000000",
            "9f1c4e8a-2b7d-4c31-7e05-6a8f2d3b1c47",
            "9f1c4e8a2b7d4c319e056a8f2d3b1c47",
            "{9f1c4e8a-2b7d-4c31-9e05-6a8f2d3b1c47}",
            "urn:uuid:9f1c4e8a-2b7d-4c31-9e05-6a8f2d3b1c47",
            "9f1c4e8a-2b7d-4c31-9e05-6a8f2d3b1c47 ",
            "",
        ];
        assert!(is_file_id(V4));
        // Every RFC variant digit is a random uuid's, and so every hex digit
        // elsewhere: a quarter of new files would otherwise be refused.
        for variant in ['8', '9', 'a', 'b'] {
            for digit in "0123456789abcdef".chars() {
                let d = format!("{digit}f1c4e8a-2b7d-4c31-{variant}e05-6a8f2d3b1c4{digit}");
                assert!(is_file_id(&d), "{d}");
                assert_eq!(
                    file_id_refusal(KIND_LL_ISSUE, &tags(&[&["d", &d]])),
                    None,
                    "{d}"
                );
            }
        }
        let reason = file_id_refusal(KIND_LL_ISSUE, &tags(&[&["d", "PROJ-1"]])).unwrap();
        assert_eq!(Code::of(&reason), Some(Code::BadFileId), "{reason}");
        for d in odd {
            assert!(!is_file_id(d), "{d:?}");
        }
        let refused = |kind: u32, t: &[&[&str]]| {
            file_id_refusal(kind, &tags(t)).is_some_and(|r| r.starts_with("invalid: bad-file-id: "))
        };
        for kind in FILE_KINDS {
            assert!(!refused(kind, &[&["d", V4], &["h", TEAM]]), "{kind}");
            assert!(refused(kind, &[&["h", TEAM]]), "{kind} no d");
            assert!(
                refused(kind, &[&["d", V4], &["d", V4], &["h", TEAM]]),
                "{kind} two d"
            );
            for d in odd {
                assert!(refused(kind, &[&["d", d], &["h", TEAM]]), "{kind} {d:?}");
                let at = format!("{kind}:{}:{d}", "ab".repeat(32));
                // A change aimed at it, by `a` (with its `O`) and by `o`.
                assert!(refused(
                    KIND_LL_CHANGE,
                    &[&["a", &at], &["O", d], &["h", TEAM]]
                ));
                assert!(refused(KIND_LL_CHANGE, &[&["a", &at], &["h", TEAM]]));
                let fine = format!("{kind}:{}:{V4}", "ab".repeat(32));
                assert!(refused(
                    KIND_LL_CHANGE,
                    &[&["a", &fine], &["O", V4], &["o", d]]
                ));
                // A move naming it, by `a` or by `o`.
                assert!(refused(KIND_FOLDER_COMMAND, &[&["a", &at], &["h", TEAM]]));
                assert!(refused(KIND_FOLDER_COMMAND, &[&["o", d], &["h", TEAM]]));
            }
            let fine = format!("{kind}:{}:{V4}", "ab".repeat(32));
            assert!(!refused(
                KIND_LL_CHANGE,
                &[&["a", &fine], &["O", V4], &["o", V4]]
            ));
            assert!(!refused(KIND_FOLDER_COMMAND, &[&["a", &fine], &["o", V4]]));
        }
        // A change on a team's own address is not a file's, and carries no `O`
        // to check; an `a` naming a kind that is no file is not looked at.
        let team = format!("39000:{}:{TEAM}", "ab".repeat(32));
        assert!(!refused(
            KIND_LL_CHANGE,
            &[&["a", &team], &["field", "archived"]]
        ));
        let settings = format!("30078:{}:PROJ-1", "ab".repeat(32));
        assert!(!refused(KIND_FOLDER_COMMAND, &[&["a", &settings]]));
        // Any other kind keeps its own `d`: app settings and listings.
        assert!(!refused(30078, &[&["d", "estiva-ship-settings"]]));
        assert!(!refused(31990, &[&["d", "tide-table"]]));
    }

    /// Only `P` sets `follow:<P>`, to all, important or empty, on any place —
    /// a team's chat (`39000`) included — and no membership field is in a set.
    #[test]
    fn a_level_is_its_persons_own() {
        let me = "ab".repeat(32);
        let other = "cd".repeat(32);
        let chat = format!("39000:{}:{FOLDER}", "ef".repeat(32));
        let level = |place: &str, who: &str, value: &str| {
            tags(&[
                &["a", place],
                &["field", &format!("follow:{who}")],
                &["value", value],
                &["h", FOLDER],
                &["p", who],
            ])
        };
        let a = addr();
        let cases: Vec<(Vec<Vec<String>>, Option<&str>)> = vec![
            (level(&a, &me, "all"), None),
            (level(&a, &me, "important"), None),
            (level(&a, &me, ""), None),
            (level(&chat, &me, "important"), None),
            (level(&a, &other, "important"), Some("restricted")),
            (level(&chat, &other, "all"), Some("restricted")),
            (level(&a, &me.to_uppercase(), "all"), Some("restricted")),
            (level(&a, &me, "none"), Some("all, important or empty")),
            (
                tags(&[&["a", &a], &["field", &format!("follow:{me}")]]),
                Some("all, important or empty"),
            ),
            (
                tags(&[
                    &["a", &chat],
                    &["O", FOLDER],
                    &["set", &format!("follow:{me}"), "all"],
                ]),
                Some("never in a set"),
            ),
            (
                tags(&[
                    &["a", &chat],
                    &["O", FOLDER],
                    &["set", &format!("member:{other}"), "true"],
                ]),
                Some("never in a set"),
            ),
            (level(&a, &me, "all")[..1].to_vec(), None),
            (
                tags(&[
                    &["a", &a],
                    &["field", &format!("member:{other}")],
                    &["value", "true"],
                    &["p", &other],
                ]),
                None,
            ),
        ];
        for (t, want) in cases {
            let got = membership_change_refusal(&me, &t);
            match want {
                None => assert_eq!(got, None, "{t:?}"),
                Some(want) => assert!(
                    got.as_deref().is_some_and(|r| r.contains(want)),
                    "{t:?}: {got:?}"
                ),
            }
        }
        assert!(is_member_field(&format!("follow:{me}")));
    }

    /// ALO-21 (Miky, 2026-11-10): a `member:<P>` or `follow:<P>` change
    /// carries `["p", P]`, so a `#p` read finds it; one without it,
    /// or whose `p` names somebody else, is refused.
    /// Mutation: drop the `p` check in `membership_change_refusal` → RED.
    #[test]
    fn a_membership_change_names_its_person_in_a_p_tag() {
        let me = "ab".repeat(32);
        let other = "cd".repeat(32);
        let a = addr();
        let change = |field: String, value: &str, p: Option<&str>| {
            let mut t = tags(&[
                &["a", &a],
                &["field", &field],
                &["value", value],
                &["h", FOLDER],
            ]);
            if let Some(p) = p {
                t.push(vec!["p".into(), p.into()]);
            }
            t
        };
        let refusal = Some(
            "invalid: person-not-named: a membership change names its person in a p tag"
                .to_string(),
        );
        let member = || format!("member:{other}");
        let follow = || format!("follow:{me}");
        for (t, want) in [
            (change(member(), "true", Some(&other)), None),
            (change(member(), "false", Some(&other)), None),
            (change(member(), "true", None), refusal.clone()),
            (change(member(), "true", Some(&me)), refusal.clone()),
            (
                change(member(), "true", Some(&other.to_uppercase())),
                refusal.clone(),
            ),
            (change(follow(), "all", Some(&me)), None),
            (change(follow(), "all", None), refusal.clone()),
            (change(follow(), "important", Some(&other)), refusal.clone()),
            (change("title".into(), "x", None), None),
            // P is a lowercase hex key, even when a `p` repeats it.
            (
                change(
                    format!("member:{}", other.to_uppercase()),
                    "true",
                    Some(&other.to_uppercase()),
                ),
                refusal.clone(),
            ),
            (
                change("member:x".into(), "true", Some("x")),
                refusal.clone(),
            ),
            // A second `field` is checked too.
            (
                {
                    let mut t = change(member(), "true", Some(&other));
                    t.push(vec!["field".into(), format!("member:{me}")]);
                    t
                },
                refusal.clone(),
            ),
        ] {
            assert_eq!(membership_change_refusal(&me, &t), want, "{t:?}");
        }
    }

    /// The people a change adds, which the relay checks for a person's own
    /// agent (SPEC §11.8): every `member:` field of a `true`, nobody on a
    /// leave, a follow or another field.
    #[test]
    fn members_added_reads_every_member_field_of_a_true() {
        let tags = |fields: &[&str], value: &str| -> Vec<Vec<String>> {
            let mut t: Vec<Vec<String>> = fields
                .iter()
                .map(|f| vec!["field".to_string(), (*f).to_string()])
                .collect();
            t.push(vec!["value".into(), value.into()]);
            t
        };
        let a = "a".repeat(64);
        let b = "b".repeat(64);
        let add_a = format!("member:{a}");
        let add_b = format!("member:{b}");
        let follow_a = format!("follow:{a}");
        assert_eq!(members_added(&tags(&[&add_a], "true")), vec![a.as_str()]);
        assert!(members_added(&tags(&[&add_a], "false")).is_empty());
        assert!(members_added(&tags(&[&follow_a], "true")).is_empty());
        assert!(members_added(&tags(&["title"], "true")).is_empty());
        // A second `field` is read too, so an agent cannot hide behind another field.
        assert_eq!(
            members_added(&tags(&["title", &add_b], "true")),
            vec![b.as_str()]
        );
    }

    #[test]
    fn a_suggestion_names_its_file_its_type_and_its_team() {
        let a = addr();
        let whole: &[&[&str]] = &[
            &["a", &a],
            &["O", D],
            &["K", "osnova.project"],
            &["h", "team"],
            &["set", "status", "done", ""],
        ];
        let parsed = parse_suggestion(&id(1), 100, &tags(whole)).unwrap();
        assert_eq!(parsed.file.d, D);
        assert_eq!(parsed.folder.as_deref(), Some("team"));
        // The relay reads nothing of what it proposes.
        assert!(parsed.fields.is_empty());

        // Each of these is what the relay checks a suggestion's file by:
        // without one, or with another file's id, it is refused.
        for (drop, needle) in [
            ("a", "names the file"),
            ("O", "by id in O"),
            ("K", "type in K"),
            ("h", "its file's team"),
        ] {
            let without: Vec<&[&str]> = whole.iter().copied().filter(|t| t[0] != drop).collect();
            let err = parse_suggestion(&id(1), 100, &tags(&without)).unwrap_err();
            assert!(
                err.starts_with("invalid: ") && err.contains(needle),
                "{drop}: {err}"
            );
        }
        let other: Vec<&[&str]> = whole
            .iter()
            .map(|t| {
                if t[0] == "O" {
                    &["O", "another"][..]
                } else {
                    *t
                }
            })
            .collect();
        let err = parse_suggestion(&id(1), 100, &tags(&other)).unwrap_err();
        assert!(err.contains("different files"), "{err}");
        // A kind that is no file's is not something to suggest about.
        let team = tags(&[
            &["a", "39000:pk:x"],
            &["O", "x"],
            &["K", "t"],
            &["h", "team"],
        ]);
        assert!(parse_suggestion(&id(1), 100, &team).is_err());
    }
}
