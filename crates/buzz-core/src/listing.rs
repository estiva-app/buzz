//! A Folder's listing: the entries a `kind:1852` command names and the
//! relay-signed `kind:30890` keeps, and the role an entry may carry (SPEC §3.3).
//!
//! An entry names a file by address (`a`) or by id (`o`). Both forms of one
//! file are one entry: an `o` of `<d>` and an `a` ending `:<d>` name the same
//! file, so a command in either form adds, re-marks or removes it. A role is
//! the entry tag's fourth element, after an empty third (NIP-01 reads an `a`
//! tag's third element as a relay hint): `["a", <address>, "", "space"]`.

/// The only role an entry carries: the team marks the topic as its space.
pub const SPACE: &str = "space";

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
    /// of `<d>` and an `a` ending `:<d>`. Two addresses are one file only
    /// when they are equal, whatever their `d`.
    pub fn is(&self, other: &Entry) -> bool {
        if self.tag == other.tag {
            self.value == other.value
        } else {
            self.file() == other.file()
        }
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

/// The listing after `op` (`add`, `remove` or `set`) names `named`, or `None`
/// for an unknown op. An `add` of a listed file replaces its role, so an `add`
/// without one unmarks it, and keeps the form and place it was listed in.
pub fn next(op: &str, current: &[Entry], named: &[Entry]) -> Option<Vec<Entry>> {
    let mut out: Vec<Entry> = match op {
        "set" => Vec::with_capacity(named.len()),
        "add" => current.to_vec(),
        "remove" => {
            return Some(
                current
                    .iter()
                    .filter(|e| !named.iter().any(|n| n.is(e)))
                    .cloned()
                    .collect(),
            )
        }
        _ => return None,
    };
    for entry in named {
        match out.iter_mut().find(|e| e.is(entry)) {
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
pub fn touches_roles(current: &[Entry], next: &[Entry], named: &[Entry]) -> bool {
    let role_of = |list: &[Entry], entry: &Entry| {
        list.iter()
            .find(|e| e.is(entry))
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
            let got = next(op, &current, &named).expect("known op");
            assert_eq!(got, want, "{op} {current:?} {named:?}");
            assert_eq!(
                touches_roles(&current, &got, &named),
                touches,
                "{op} {current:?} {named:?}"
            );
        }
        assert_eq!(next("move", &[], &[]), None);
    }
}
