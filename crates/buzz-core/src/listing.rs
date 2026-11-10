//! A Folder's listing: the entries a `kind:1852` command names and the
//! relay-signed `kind:30890` keeps, and the role an entry may carry (SPEC §3.3).
//!
//! An entry names a file by address (`a`) or by id (`o`). Both forms of one
//! file are one entry: an `o` of `<d>` and the full address of the file
//! holding `<d>` (its kind, its first record's author, `<d>`) name the same
//! file, so a command in either form adds, re-marks or removes it. An `a`
//! that only ends `:<d>` is another entry. A role is the entry tag's fourth
//! element, after an empty third (NIP-01 reads an `a` tag's third element as
//! a relay hint): `["a", <address>, "", "space"]`.

use std::collections::HashMap;

use crate::refusal::Code;

/// The only role an entry carries: the team marks the topic as its space.
pub const SPACE: &str = "space";

/// The full address of the file holding each id, as the relay found it: what
/// an `o` entry is matched against (SPEC §3.3).
#[derive(Clone, Debug, Default)]
pub struct Holders(HashMap<String, Option<String>>);

impl Holders {
    /// From the addresses of the first records holding the ids looked up. An
    /// id held at two addresses (written before ids were unique) is held by
    /// neither, so neither is folded with its `o`.
    pub fn new(addresses: impl IntoIterator<Item = String>) -> Self {
        let mut by_id: HashMap<String, Option<String>> = HashMap::new();
        for address in addresses {
            let Some(id) = address.splitn(3, ':').nth(2).map(str::to_string) else {
                continue;
            };
            by_id
                .entry(id)
                .and_modify(|held| {
                    if held.as_deref() != Some(address.as_str()) {
                        *held = None;
                    }
                })
                .or_insert(Some(address));
        }
        Self(by_id)
    }

    /// The full address of the file holding `id`, when exactly one does.
    pub fn address_of(&self, id: &str) -> Option<&str> {
        self.0.get(id)?.as_deref()
    }
}

/// One entry of a Folder's listing, kept as its tag so the state reads back as
/// written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// `a` or `o`.
    pub tag: String,
    /// The file's address, or its id.
    pub value: String,
    /// The role the team gave it, if any.
    pub role: Option<String>,
}

impl Entry {
    /// The file the entry names: its id, written either way.
    pub fn file(&self) -> &str {
        match self.tag.as_str() {
            "a" => self.value.splitn(3, ':').nth(2).unwrap_or(&self.value),
            _ => &self.value,
        }
    }

    /// Whether two entries name one file: the same tag and value, or an `o`
    /// of `<d>` and the full address of the file `holders` says holds `<d>`.
    /// Two addresses are one file only when they are equal, whatever their
    /// `d`, and an `a` with another kind or author than the holder's is not
    /// the `o`'s file.
    pub fn is(&self, other: &Entry, holders: &Holders) -> bool {
        let (address, id) = match (self.tag.as_str(), other.tag.as_str()) {
            _ if self.tag == other.tag => return self.value == other.value,
            ("a", _) => (self, other),
            _ => (other, self),
        };
        // As written: an author in another case is refused at the gate
        // (`address_refusal`), and an id in another case is another file's.
        holders
            .address_of(&id.value)
            .is_some_and(|held| held == address.value)
    }

    /// The entry as tag elements: the role, when there is one, after an empty
    /// third.
    pub fn to_tag(&self) -> Vec<&str> {
        match &self.role {
            Some(role) => vec![&self.tag, &self.value, "", role],
            None => vec![&self.tag, &self.value],
        }
    }
}

/// The `a` and `o` entries in `tags`, in order, empty values skipped. An
/// empty fourth element is no role.
pub fn entries(tags: &[Vec<String>]) -> Vec<Entry> {
    tags.iter()
        .filter_map(|t| {
            let (tag, value) = (t.first()?, t.get(1)?);
            (matches!(tag.as_str(), "a" | "o") && !value.is_empty()).then(|| Entry {
                tag: tag.clone(),
                value: value.clone(),
                role: t.get(3).filter(|r| !r.is_empty()).cloned(),
            })
        })
        .collect()
}

/// The refusal of a command entry whose role this relay does not keep: a role
/// other than `space`, or a role after a non-empty third element. Refused,
/// never dropped, so a client never believes it marked what it did not.
pub fn role_refusal(tags: &[Vec<String>]) -> Option<String> {
    tags.iter()
        .filter(|t| t.first().is_some_and(|n| n == "a" || n == "o"))
        .filter_map(|t| Some((t.get(2), t.get(3).filter(|r| !r.is_empty())?)))
        .find_map(|(third, role)| {
            if role != SPACE {
                Some(format!(
                    "unknown list role {role:?}: the only role is space"
                ))
            } else if third.is_some_and(|t| !t.is_empty()) {
                Some("a list entry's role follows an empty third element".into())
            } else {
                None
            }
        })
}

/// The refusal of an `a` entry not in NIP-01's one spelling, `<kind>:<author>:<d>`
/// with the kind in plain decimal and the author in lower-case hex: a listing
/// names a file by its address as written, so another spelling (`030840:`,
/// `nostr:`, an `naddr`, an author in upper case), which apps read as the same
/// file, would be one no other team's listing matches.
pub fn address_refusal(entries: &[Entry]) -> Option<String> {
    entries
        .iter()
        .any(|e| e.tag == "a" && !is_canonical_address(&e.value))
        .then(|| {
            "a list entry's address is <kind>:<author>:<d>, the kind in decimal and the author in lower-case hex".into()
        })
}

fn is_canonical_address(value: &str) -> bool {
    let mut parts = value.splitn(3, ':');
    let (Some(kind), Some(author), Some(_)) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    kind.parse::<u32>().is_ok_and(|k| k.to_string() == kind)
        && author.len() == 64
        && author
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The tag a `move` names the team its files leave by; its `h` is the team
/// they go to.
pub const MOVE_SOURCE: &str = "from";

/// The refusal of a command whose `from` does not fit its op: a `move` names
/// exactly one source, other than its `h`, and no other op names one.
pub fn move_source_refusal(op: &str, tags: &[Vec<String>]) -> Option<String> {
    let value_of = |name: &str| -> Vec<&str> {
        tags.iter()
            .filter(|t| t.first().is_some_and(|n| n == name))
            .map(|t| t.get(1).map(String::as_str).unwrap_or_default())
            .collect()
    };
    let sources = value_of(MOVE_SOURCE);
    match (op, sources.as_slice()) {
        ("move", [""]) => Some("a move's from names a team".into()),
        ("move", [source]) if value_of("h").contains(source) => {
            Some("a move's from and h are two different teams".into())
        }
        ("move", [_]) => None,
        ("move", _) => Some("a move names exactly one from: the team its files leave".into()),
        (_, []) => None,
        _ => Some("only a move names a from".into()),
    }
}

/// A `move` worked out against both teams' listings: what each lists after it,
/// and whether each side changes that team's marks.
#[derive(Debug, PartialEq, Eq)]
pub struct Move {
    /// The source's listing without the moved entries.
    pub source: Vec<Entry>,
    /// The target's listing with them, each with the role the command gives
    /// it, so a space stays one only when the command says so.
    pub target: Vec<Entry>,
    /// The source loses a marked entry: only its members may.
    pub source_touches_roles: bool,
    /// The target gains or changes a mark: only its members may.
    pub target_touches_roles: bool,
}

/// A `move` of `named` from the `source` listing to the `target` one, or the
/// refusal: a move takes at least one entry off the source, and every topic it
/// names, so it never puts on the target a topic it took from nowhere. Any
/// other entry the source does not list (a project's issue, listed by being
/// inside it) is only added to the target.
pub fn moved(
    source: &[Entry],
    target: &[Entry],
    named: &[Entry],
    is_topic: impl Fn(&Entry) -> bool,
    holders: &Holders,
) -> Result<Move, String> {
    let listed = |n: &Entry| source.iter().any(|e| e.is(n, holders));
    if named.is_empty() {
        return Err("a move names the files it moves".into());
    }
    if let Some(stray) = named.iter().find(|n| is_topic(n) && !listed(n)) {
        return Err(Code::Changed.refuse(format_args!(
            "the team a move leaves does not list {}",
            stray.value
        )));
    }
    if !named.iter().any(listed) {
        return Err(Code::Changed.refuse("the team a move leaves lists none of its files"));
    }
    let next_source = next("remove", source, named, holders).unwrap_or_default();
    let next_target = next("add", target, named, holders).unwrap_or_default();
    Ok(Move {
        source_touches_roles: touches_roles(source, &next_source, &[], holders),
        target_touches_roles: touches_roles(target, &next_target, named, holders),
        source: next_source,
        target: next_target,
    })
}

/// The listing after `op` (`add`, `remove` or `set`) names `named`, or `None`
/// for an unknown op. An `add` of a listed file replaces its role, so an `add`
/// without one unmarks it, and keeps the form and place it was listed in.
pub fn next(op: &str, current: &[Entry], named: &[Entry], holders: &Holders) -> Option<Vec<Entry>> {
    let mut out: Vec<Entry> = match op {
        "set" => Vec::with_capacity(named.len()),
        "add" => current.to_vec(),
        "remove" => {
            return Some(
                current
                    .iter()
                    .filter(|e| !named.iter().any(|n| n.is(e, holders)))
                    .cloned()
                    .collect(),
            )
        }
        _ => return None,
    };
    for entry in named {
        match out.iter_mut().find(|e| e.is(entry, holders)) {
            Some(listed) if op == "add" => listed.role = entry.role.clone(),
            Some(_) => {}
            None => out.push(entry.clone()),
        }
    }
    Some(out)
}

/// Whether a command changes the team's marks, which only its members may do
/// (SPEC §3.3): it names an entry with a role, or the listing it leaves gives
/// an entry a role, or changes or removes one that carried one.
pub fn touches_roles(
    current: &[Entry],
    next: &[Entry],
    named: &[Entry],
    holders: &Holders,
) -> bool {
    let role_of = |list: &[Entry], entry: &Entry| {
        list.iter()
            .find(|e| e.is(entry, holders))
            .and_then(|e| e.role.clone())
    };
    named.iter().any(|e| e.role.is_some())
        || current
            .iter()
            .chain(next)
            .filter(|e| e.role.is_some())
            .any(|e| role_of(current, e) != role_of(next, e))
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "30840:aa:t1";

    /// `t1` is held at `A`, and nothing else is known.
    fn held() -> Holders {
        Holders::new([A.to_string()])
    }

    fn e(tag: &str, value: &str, role: Option<&str>) -> Entry {
        Entry {
            tag: tag.into(),
            value: value.into(),
            role: role.map(Into::into),
        }
    }

    fn tags(list: &[&[&str]]) -> Vec<Vec<String>> {
        list.iter()
            .map(|t| t.iter().map(|s| (*s).to_owned()).collect())
            .collect()
    }

    #[test]
    fn entries_read_the_role_and_round_trip() {
        let parsed = entries(&tags(&[
            &["h", "f"],
            &["op", "add"],
            &["a", A, "", "space"],
            &["o", "t2"],
            &["o", ""],
            &["a", "30851:aa:x", "", ""],
        ]));
        assert_eq!(
            parsed,
            vec![
                e("a", A, Some("space")),
                e("o", "t2", None),
                e("a", "30851:aa:x", None)
            ]
        );
        assert_eq!(parsed[0].to_tag(), vec!["a", A, "", "space"]);
        assert_eq!(parsed[1].to_tag(), vec!["o", "t2"]);
        assert_eq!(parsed[0].file(), "t1");
    }

    #[test]
    fn a_role_is_space_after_an_empty_third() {
        assert_eq!(
            role_refusal(&tags(&[&["a", A, "", "space"], &["o", "x"]])),
            None
        );
        assert_eq!(role_refusal(&tags(&[&["a", A, "wss://r", ""]])), None);
        assert!(role_refusal(&tags(&[&["a", A, "", "pinned"]]))
            .is_some_and(|r| r.contains("only role")));
        assert!(role_refusal(&tags(&[&["o", "x", "wss://r", "space"]]))
            .is_some_and(|r| r.contains("empty third")));
    }

    /// (op, current, named, next, touches a role)
    #[test]
    fn next_listing_and_whether_it_touches_a_mark() {
        let space = || e("a", A, Some("space"));
        let plain = || e("a", A, None);
        let by_id = |role: Option<&str>| e("o", "t1", role);
        let other = || e("o", "t9", None);
        type Case = (&'static str, Vec<Entry>, Vec<Entry>, Vec<Entry>, bool);
        let cases: Vec<Case> = vec![
            // Plain filing: no role anywhere.
            ("add", vec![], vec![plain()], vec![plain()], false),
            (
                "add",
                vec![plain()],
                vec![by_id(None)],
                vec![plain()],
                false,
            ),
            (
                "remove",
                vec![plain(), other()],
                vec![by_id(None)],
                vec![other()],
                false,
            ),
            (
                "add",
                vec![space()],
                vec![other()],
                vec![space(), other()],
                false,
            ),
            (
                "remove",
                vec![space(), other()],
                vec![other()],
                vec![space()],
                false,
            ),
            // An address with the id but another kind or author is not the
            // file holding it: never folded with its `o`, so it neither
            // hides the file nor absorbs a re-add or removal by id.
            (
                "add",
                vec![by_id(None)],
                vec![e("a", "30851:aa:t1", None)],
                vec![by_id(None), e("a", "30851:aa:t1", None)],
                false,
            ),
            (
                "add",
                vec![e("a", "30840:bb:t1", None)],
                vec![by_id(None)],
                vec![e("a", "30840:bb:t1", None), by_id(None)],
                false,
            ),
            (
                "remove",
                vec![e("a", "30840:bb:t1", None), plain()],
                vec![by_id(None)],
                vec![e("a", "30840:bb:t1", None)],
                false,
            ),
            // An id whose holder is unknown is folded with no address.
            (
                "add",
                vec![e("a", "30840:aa:t2", None)],
                vec![e("o", "t2", None)],
                vec![e("a", "30840:aa:t2", None), e("o", "t2", None)],
                false,
            ),
            // Two addresses sharing a `d` are two files.
            (
                "add",
                vec![space()],
                vec![e("a", "30851:bb:t1", None)],
                vec![space(), e("a", "30851:bb:t1", None)],
                false,
            ),
            (
                "remove",
                vec![space(), other()],
                vec![e("a", "30851:bb:t1", None)],
                vec![space(), other()],
                false,
            ),
            // Marking, re-marking, unmarking, in either form.
            ("add", vec![plain()], vec![space()], vec![space()], true),
            ("add", vec![], vec![space()], vec![space()], true),
            ("add", vec![space()], vec![space()], vec![space()], true),
            ("add", vec![space()], vec![by_id(None)], vec![plain()], true),
            ("add", vec![space()], vec![plain()], vec![plain()], true),
            (
                "add",
                vec![plain()],
                vec![by_id(Some("space"))],
                vec![space()],
                true,
            ),
            // Removing a space, by either form, and a set that drops it.
            (
                "remove",
                vec![space(), other()],
                vec![by_id(None)],
                vec![other()],
                true,
            ),
            ("set", vec![space()], vec![other()], vec![other()], true),
            ("set", vec![space()], vec![plain()], vec![plain()], true),
            (
                "set",
                vec![space()],
                vec![space(), other()],
                vec![space(), other()],
                true,
            ),
            (
                "set",
                vec![plain()],
                vec![by_id(None), plain()],
                vec![by_id(None)],
                false,
            ),
        ];
        for (op, current, named, want, touches) in cases {
            let got = next(op, &current, &named, &held()).expect("known op");
            assert_eq!(got, want, "{op} {current:?} {named:?}");
            assert_eq!(
                touches_roles(&current, &got, &named, &held()),
                touches,
                "{op} {current:?} {named:?}"
            );
        }
        assert_eq!(next("move", &[], &[], &held()), None);
    }

    /// A move takes the named entries off the source and puts them on the
    /// target, in either form, and says which side's marks it changes.
    #[test]
    fn a_move_changes_both_listings_and_each_sides_marks() {
        let space = || e("a", A, Some("space"));
        let plain = || e("a", A, None);
        let other = || e("o", "t9", None);
        let kept = || e("o", "k", None);
        let topic = |_: &Entry| true;

        // A plain topic: neither side's marks change.
        let m = moved(
            &[plain(), kept()],
            &[other()],
            &[e("o", "t1", None)],
            topic,
            &held(),
        )
        .unwrap();
        assert_eq!(m.source, vec![kept()]);
        assert_eq!(m.target, vec![other(), e("o", "t1", None)]);
        assert!(!m.source_touches_roles && !m.target_touches_roles);

        // A space leaves without its mark: the source's marks change.
        let m = moved(&[space()], &[], &[plain()], topic, &held()).unwrap();
        assert_eq!((m.source, m.target.clone()), (vec![], vec![plain()]));
        assert!(m.source_touches_roles && !m.target_touches_roles);

        // Kept a space in the target: both sides' marks change.
        let m = moved(&[space()], &[], &[space()], topic, &held()).unwrap();
        assert_eq!(m.target, vec![space()]);
        assert!(m.source_touches_roles && m.target_touches_roles);

        // Marked on arrival though it was plain: only the target's.
        let m = moved(&[plain()], &[], &[space()], topic, &held()).unwrap();
        assert!(!m.source_touches_roles && m.target_touches_roles);

        // Already on the target's list (a stray second listing): one entry.
        let m = moved(&[plain()], &[plain()], &[plain()], topic, &held()).unwrap();
        assert_eq!(m.target, vec![plain()]);

        // A project and its issue: the source lists the project only, so the
        // issue is only added to the target.
        let issue = || e("o", "i1", None);
        let only_a = |n: &Entry| n.value == A;
        let m = moved(&[plain()], &[], &[plain(), issue()], only_a, &held()).unwrap();
        assert_eq!((m.source, m.target), (vec![], vec![plain(), issue()]));

        // Refused: nothing named, a topic the source does not list, or
        // nothing the source lists at all.
        assert!(moved(&[plain()], &[], &[], topic, &held()).is_err());
        assert!(moved(&[plain()], &[], &[plain(), other()], topic, &held())
            .is_err_and(|r| r.starts_with("invalid: changed: ") && r.contains("does not list t9")));
        assert!(moved(&[], &[plain()], &[plain()], topic, &held()).is_err());
        assert!(
            moved(&[kept()], &[], &[issue()], |_: &Entry| false, &held())
                .is_err_and(|r| r.starts_with("invalid: changed: ") && r.contains("lists none"))
        );

        // A planted address with the topic's id is not the topic: the move
        // by id is refused rather than taking the planted entry along.
        let planted = || e("a", "30851:bb:t1", None);
        assert!(
            moved(&[planted()], &[], &[e("o", "t1", None)], topic, &held())
                .is_err_and(|r| r.contains("does not list t1"))
        );
    }

    /// An id is held by one address; one held at two is held by neither.
    #[test]
    fn holders_name_one_address_per_id() {
        let h = Holders::new([
            A.into(),
            A.into(),
            "30851:bb:t2".into(),
            "30840:aa:t2".into(),
        ]);
        assert_eq!(h.address_of("t1"), Some(A));
        assert_eq!(h.address_of("t2"), None);
        assert_eq!(h.address_of("t3"), None);
        assert!(e("o", "t1", None).is(&e("a", A, None), &h));
        assert!(!e("o", "t2", None).is(&e("a", "30840:aa:t2", None), &h));
    }

    /// (op, tags, refused because)
    type SourceCase = (&'static str, Vec<Vec<String>>, Option<&'static str>);

    #[test]
    fn a_move_names_one_source_other_than_its_team() {
        let cases: Vec<SourceCase> = vec![
            ("move", tags(&[&["h", "t"], &["from", "s"]]), None),
            ("move", tags(&[&["h", "t"]]), Some("exactly one from")),
            (
                "move",
                tags(&[&["h", "t"], &["from", "s"], &["from", "u"]]),
                Some("exactly one from"),
            ),
            (
                "move",
                tags(&[&["h", "t"], &["from", ""]]),
                Some("names a team"),
            ),
            (
                "move",
                tags(&[&["h", "t"], &["from"]]),
                Some("names a team"),
            ),
            (
                "move",
                tags(&[&["h", "t"], &["from", "t"]]),
                Some("two different"),
            ),
            ("add", tags(&[&["h", "t"]]), None),
            (
                "add",
                tags(&[&["h", "t"], &["from", "s"]]),
                Some("only a move"),
            ),
            (
                "remove",
                tags(&[&["h", "t"], &["from", "s"]]),
                Some("only a move"),
            ),
        ];
        for (op, tags, want) in cases {
            let got = move_source_refusal(op, &tags);
            match want {
                None => assert_eq!(got, None, "{op} {tags:?}"),
                Some(why) => assert!(
                    got.as_deref().is_some_and(|r| r.contains(why)),
                    "{op} {tags:?}: {got:?}"
                ),
            }
        }
    }
}
