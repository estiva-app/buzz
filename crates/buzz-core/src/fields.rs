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

/// The base types the relay can keep in order, each behind a switch, by
/// NIP-11 name (§6.13, "Before the close"): what
/// `files.requires_prev` advertises once a type's switch is `all`, and what
/// [`fence_refusal`] enforces, from this one list so the two never disagree.
pub const IN_ORDER_TYPES: [(u32, &str); 4] = [
    (KIND_LL_PROJECT, "osnova.project"),
    (KIND_LL_ISSUE, "osnova.issue"),
    (KIND_DOCUMENT, "osnova.document"),
    (KIND_FILE, "osnova.topic"),
];

/// What NIP-11 `files` says (§6.13): the types kept in order on every team.
/// A type whose switch is on for chosen teams only is left out: that is for
/// testing, and an app that read `files` would switch on every team. `None`
/// while no type is switched on everywhere.
pub fn files_descriptor(fences: &Fences) -> Option<serde_json::Value> {
    let types: Vec<&str> = IN_ORDER_TYPES
        .iter()
        .filter(|(kind, _)| fences.of_type(*kind) == Some(&FilesFence::All))
        .map(|(_, name)| *name)
        .collect();
    (!types.is_empty()).then(|| serde_json::json!({ "requires_prev": types }))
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
    IN_ORDER_TYPES
        .iter()
        .find(|(k, _)| *k == kind)
        .map(|(_, name)| *name)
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

/// `BUZZ_FILES_FENCE`: SPEC §6.13's switch set. `all` is the switch, and is
/// advertised as NIP-11 `files` ([`files_descriptor`]); chosen Folders are for
/// testing before it, and never advertised.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum FilesFence {
    /// No Folder is fenced (the default).
    #[default]
    Off,
    /// Every Folder is fenced.
    All,
    /// Only these Folder ids are fenced.
    Folders(HashSet<String>),
}

impl FilesFence {
    /// Parse `off`, `all`, or comma-separated Folder ids. Empty is `off`.
    pub fn parse(value: &str) -> Self {
        let value = value.trim();
        match value {
            "" | "off" => Self::Off,
            "all" => Self::All,
            ids => Self::Folders(
                ids.split(',')
                    .map(str::trim)
                    .filter(|id| !id.is_empty())
                    .map(str::to_owned)
                    .collect(),
            ),
        }
    }

    /// Whether a file filed in `folder` is fenced. A file whose Folder is not
    /// known is fenced only by `all`.
    pub fn covers(&self, folder: Option<&str>) -> bool {
        match self {
            Self::Off => false,
            Self::All => true,
            Self::Folders(ids) => folder.is_some_and(|f| ids.contains(f)),
        }
    }

    /// Whether any Folder is fenced.
    pub fn is_on(&self) -> bool {
        *self != Self::Off
    }

    /// Whether a file of `kind` filed in `folder` is fenced. A named first
    /// record always is: the kind has no older events (§6.1).
    pub fn covers_file(&self, kind: u32, folder: Option<&str>) -> bool {
        kind == KIND_NAMED_FILE || self.covers(folder)
    }
}

/// The relay's switches (§6.13, "Each type has its own switch"): `files`
/// (`BUZZ_FILES_FENCE`) is projects' switch, and fences every file's team (a
/// change filed in its file's team, a first record written once); `issues`
/// (`BUZZ_ISSUES_FENCE`) is issues' own, and starts the refusal of text in a
/// new project's or issue's first record; `pages` (`BUZZ_PAGES_FENCE`) is
/// documents' and topics', one switch since the two switch together (§6.13,
/// "Before the close"). A named first record is fenced whatever they say
/// (§6.1).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Fences {
    /// `BUZZ_FILES_FENCE`.
    pub files: FilesFence,
    /// `BUZZ_ISSUES_FENCE`.
    pub issues: FilesFence,
    /// `BUZZ_PAGES_FENCE`: documents and topics.
    pub pages: FilesFence,
}

impl From<FilesFence> for Fences {
    fn from(files: FilesFence) -> Self {
        Self {
            files,
            issues: FilesFence::Off,
            pages: FilesFence::Off,
        }
    }
}

impl Fences {
    /// The switch of a type in [`IN_ORDER_TYPES`].
    pub fn of_type(&self, kind: u32) -> Option<&FilesFence> {
        match kind {
            KIND_LL_PROJECT => Some(&self.files),
            KIND_LL_ISSUE => Some(&self.issues),
            KIND_DOCUMENT | KIND_FILE => Some(&self.pages),
            _ => None,
        }
    }

    /// Whether any switch is on for any team.
    pub fn is_on(&self) -> bool {
        self.files.is_on() || self.issues.is_on() || self.pages.is_on()
    }

    /// Whether the team rules fence a file of `kind` filed in `folder`.
    pub fn covers_file(&self, kind: u32, folder: Option<&str>) -> bool {
        self.files.covers_file(kind, folder) || self.keeps_in_order(kind, folder)
    }

    /// Whether a file of `kind` filed in `folder` is kept in order: every
    /// change but a `member:<P>` names the change it follows, and a `kind:5`
    /// naming it is refused (§6.13). A named first record always is.
    pub fn keeps_in_order(&self, kind: u32, folder: Option<&str>) -> bool {
        kind == KIND_NAMED_FILE || self.of_type(kind).is_some_and(|f| f.covers(folder))
    }

    /// Whether every file of `kind` is kept in order, so a `kind:5` naming
    /// one is refused by its kind alone, without reading what is stored.
    pub fn keeps_every_file_in_order(&self, kind: u32) -> bool {
        kind == KIND_NAMED_FILE || self.of_type(kind) == Some(&FilesFence::All)
    }

    /// Whether a new first record of `kind` filed in `folder` may not carry
    /// its text (§6.13, `text-is-a-change`): a project's and an issue's from
    /// the issues switch, together. A named first record is checked in
    /// [`named_file_refusal`].
    pub fn refuses_text(&self, kind: u32, folder: Option<&str>) -> bool {
        match kind {
            KIND_LL_PROJECT | KIND_LL_ISSUE => self.issues.covers(folder),
            KIND_DOCUMENT | KIND_FILE => self.pages.covers(folder),
            _ => false,
        }
    }

    /// Whether a file of `kind` filed in `folder` can no longer be removed
    /// for good (§9.2 R6, R7): no removal names its first record or a
    /// field's current change, and neither carries a NIP-40 `expiration`.
    /// The promise starts at each type's switch.
    pub fn keeps_for_good(&self, kind: u32, folder: Option<&str>) -> bool {
        FILE_KINDS.contains(&kind) && self.keeps_in_order(kind, folder)
    }

    /// Whether a refusal on `kind` carries its code. A project's waits for
    /// the issues switch: apps that predate the code match a project's
    /// `prev` refusal by its words from the start (§6.13, "A writer from
    /// before the switch"), and learn the code before issues switch.
    fn codes(&self, kind: u32) -> bool {
        kind != KIND_LL_PROJECT || self.issues == FilesFence::All
    }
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

/// The fence's refusals of a change to a fenced file (§6.13): one filed in
/// another Folder, and on a file kept in order one with no `prev` on a field
/// other than `member:<P>`. `root` is `None` when the first record is not
/// stored.
pub fn fence_refusal(change: &Change, root: Option<&Root>, fences: &Fences) -> Option<String> {
    let kind = change.file.kind;
    let noun = file_noun(kind);
    let Some(root) = root else {
        let noun = noun.split_once(' ').map_or(noun, |(_, n)| n);
        return fences
            .keeps_in_order(kind, change.folder.as_deref())
            .then(|| invalid(&format!("the {noun}'s first record is not on this relay")));
    };
    if root.folder.is_some() && change.folder != root.folder {
        return Some(invalid("a change is filed in its file's team"));
    }
    if fences.keeps_in_order(kind, root.folder.as_deref())
        && change
            .fields
            .iter()
            .any(|f| f.prev.is_none() && !is_member_field(&f.name))
    {
        // A named first record was fenced from its start; only a project's
        // or an issue's writer can be one that read the relay before its
        // type's switch.
        let what_to_do = if kind == KIND_NAMED_FILE {
            ""
        } else {
            "; reload the page and save again (an agent: restart it)"
        };
        let sentence = format!("{noun} change names the change it follows in prev{what_to_do}");
        return Some(if fences.codes(kind) {
            Code::RequiresPrev.refuse(sentence)
        } else {
            invalid(&sentence)
        });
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

#[cfg(test)]
mod tests {
    use super::*;

    const PK: &str = "c562b90f00000000000000000000000000000000000000000000000000000000";
    const D: &str = "a78e60b1-0000-4000-8000-000000000001";
    const FOLDER: &str = "folder-1";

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

    /// Projects' switch on every team, issues' off: the relay today.
    fn projects_fenced() -> Fences {
        FilesFence::All.into()
    }

    /// Both switches on every team.
    fn both_fenced() -> Fences {
        Fences {
            files: FilesFence::All,
            issues: FilesFence::All,
            pages: FilesFence::Off,
        }
    }

    /// Projects on every team, issues on the test team `FOLDER` only.
    fn issues_on_qa() -> Fences {
        Fences {
            files: FilesFence::All,
            issues: FilesFence::parse(FOLDER),
            pages: FilesFence::Off,
        }
    }

    #[test]
    fn fence_parses_and_refuses() {
        assert_eq!(FilesFence::parse(""), FilesFence::Off);
        assert_eq!(FilesFence::parse("all"), FilesFence::All);
        let fence = FilesFence::parse(" a , b ");
        assert!(fence.covers(Some("a")) && fence.covers(Some("b")));
        assert!(!fence.covers(Some("c")) && !fence.covers(None));

        let r = root();
        let f = projects_fenced();
        assert!(fence_refusal(&one(2, 200, "title", None), Some(&r), &f)
            .unwrap()
            .contains("prev"));
        assert_eq!(
            fence_refusal(&one(2, 200, "member:ab", None), Some(&r), &f),
            None
        );
        assert_eq!(
            fence_refusal(&one(2, 200, "title", Some(id(1))), Some(&r), &f),
            None
        );
        let mut elsewhere = one(2, 200, "title", Some(id(1)));
        elsewhere.folder = Some("other".into());
        assert!(fence_refusal(&elsewhere, Some(&r), &f)
            .unwrap()
            .contains("its file's team"));
    }

    /// What NIP-11 `files.requires_prev` advertises is what the fence refuses
    /// without `prev`, type by type (§6.13): an advertised type whose change
    /// with no `prev` were taken would leave an app switched on a relay that
    /// does not keep it in order, and a refused type not advertised would
    /// refuse every write of an app that never switched for it. Each type
    /// joins at its own switch.
    #[test]
    fn the_switch_advertises_exactly_the_types_it_refuses_without_prev() {
        let base = [
            (KIND_LL_PROJECT, "osnova.project"),
            (KIND_LL_ISSUE, "osnova.issue"),
            (KIND_DOCUMENT, "osnova.document"),
            (KIND_FILE, "osnova.topic"),
        ];
        assert_eq!(base.map(|(_, name)| name), BASE_TYPES);
        let r = root();
        for fences in [projects_fenced(), both_fenced()] {
            let advertised = files_descriptor(&fences).unwrap();
            let advertised: Vec<&str> = advertised["requires_prev"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap())
                .collect();
            for (kind, name) in base {
                let mut change = one(2, 200, "title", None);
                change.file.kind = kind;
                let refused = fence_refusal(&change, Some(&r), &fences)
                    .is_some_and(|reason| reason.contains("names the change it follows in prev"));
                assert_eq!(refused, advertised.contains(&name), "{name} {fences:?}");
            }
        }
        assert_eq!(files_descriptor(&Fences::default()), None);
        assert_eq!(files_descriptor(&FilesFence::parse(FOLDER).into()), None);
        // Issues switched on chosen teams only are not advertised.
        assert_eq!(
            files_descriptor(&issues_on_qa()).unwrap()["requires_prev"],
            serde_json::json!(["osnova.project"])
        );
    }

    /// A project or issue change refused for no `prev` says what to do: the
    /// writer read the relay before the switch (§6.13). Apps that predate the
    /// code match a project's words before `;` from its start, so a project's
    /// refusal carries `requires-prev` only from the issues switch; an
    /// issue's carries it from its own.
    #[test]
    fn a_change_with_no_prev_is_told_to_reload_or_update() {
        let mut issue = one(2, 200, "title", None);
        issue.file.kind = KIND_LL_ISSUE;
        let project = one(2, 200, "title", None);
        let uncoded = "invalid: a project change names the change it follows in prev; ";
        for (change, fences, starts) in [
            (&project, projects_fenced(), uncoded),
            (&project, issues_on_qa(), uncoded),
            (
                &project,
                both_fenced(),
                "invalid: requires-prev: a project change names the change it follows in prev; ",
            ),
            (
                &issue,
                issues_on_qa(),
                "invalid: requires-prev: an issue change names the change it follows in prev; ",
            ),
        ] {
            let reason = fence_refusal(change, Some(&root()), &fences).unwrap();
            assert!(reason.starts_with(starts), "{reason}");
            assert!(
                reason.ends_with("; reload the page and save again (an agent: restart it)"),
                "{reason}"
            );
        }
    }

    /// An issue is kept in order only on a team its own switch covers;
    /// projects' switch does not reach it.
    #[test]
    fn an_issue_is_kept_in_order_by_its_own_switch() {
        let mut issue = one(2, 200, "title", None);
        issue.file.kind = KIND_LL_ISSUE;
        assert_eq!(
            fence_refusal(&issue, Some(&root()), &projects_fenced()),
            None
        );
        assert_eq!(fence_refusal(&issue, None, &projects_fenced()), None);
        assert!(fence_refusal(&issue, Some(&root()), &issues_on_qa()).is_some());
        assert!(fence_refusal(&issue, None, &issues_on_qa())
            .unwrap()
            .contains("the issue's first record is not on this relay"));
        let mut other = root();
        other.folder = Some("folder-2".into());
        let mut elsewhere = issue.clone();
        elsewhere.folder = Some("folder-2".into());
        assert_eq!(
            fence_refusal(&elsewhere, Some(&other), &issues_on_qa()),
            None
        );
        // The issues switch alone fences an issue's team.
        let issues_only = Fences {
            files: FilesFence::Off,
            issues: FilesFence::parse(FOLDER),
            pages: FilesFence::Off,
        };
        assert!(issues_only.covers_file(KIND_LL_ISSUE, Some(FOLDER)));
        assert!(!issues_only.covers_file(KIND_LL_PROJECT, Some(FOLDER)));
        assert!(!issues_only.covers_file(KIND_LL_ISSUE, Some("folder-2")));
    }

    /// Text in a new first record is refused for projects and issues together,
    /// from the issues switch; a `kind:5` naming one is refused by its kind
    /// alone only once its type is switched on every team.
    #[test]
    fn the_issues_switch_starts_text_and_kind5_refusals() {
        for kind in [KIND_LL_PROJECT, KIND_LL_ISSUE] {
            assert!(!projects_fenced().refuses_text(kind, Some(FOLDER)));
            assert!(issues_on_qa().refuses_text(kind, Some(FOLDER)));
            assert!(!issues_on_qa().refuses_text(kind, Some("folder-2")));
            assert!(both_fenced().refuses_text(kind, None));
        }
        assert!(!both_fenced().refuses_text(KIND_DOCUMENT, None));
        assert!(projects_fenced().keeps_every_file_in_order(KIND_LL_PROJECT));
        assert!(!issues_on_qa().keeps_every_file_in_order(KIND_LL_ISSUE));
        assert!(both_fenced().keeps_every_file_in_order(KIND_LL_ISSUE));
        assert!(Fences::default().keeps_every_file_in_order(KIND_NAMED_FILE));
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
            delete_by_field_refusal(KIND_LL_ISSUE),
            "invalid: delete-by-field: an issue is deleted by its deleted field, not kind 5"
        );
    }

    /// A named first record is fenced with the fence off (§6.1): a change to it
    /// but a `member:<P>` names its `prev`, and one to an absent one is refused.
    #[test]
    fn a_named_first_record_is_fenced_from_the_start() {
        let off = Fences::default();
        assert!(off.covers_file(KIND_NAMED_FILE, None));
        assert!(!off.covers_file(KIND_LL_ISSUE, Some(FOLDER)));
        let named = |field: &str, prev: Option<String>| {
            let mut change = one(2, 200, field, prev);
            change.file.kind = KIND_NAMED_FILE;
            change
        };
        let r = root();
        assert!(fence_refusal(&named("title", None), Some(&r), &off)
            .unwrap()
            .starts_with(
                "invalid: requires-prev: a file change names the change it follows in prev"
            ));
        assert_eq!(
            fence_refusal(&named("member:ab", None), Some(&r), &off),
            None
        );
        assert_eq!(
            fence_refusal(&named("title", Some(id(1))), Some(&r), &off),
            None
        );
        assert!(fence_refusal(&named("title", Some(id(1))), None, &off)
            .unwrap()
            .contains("first record is not on this relay"));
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
}
