//! A refusal says why with a short code every app reads, before its sentence
//! (Estiva SPEC §6.2): `<NIP-01 prefix>: <code>: <sentence>`. An access
//! refusal is `restricted:`, a rule one `invalid:`. The sentence keeps the
//! words it had, for people reading logs and for apps that predate the code.
//!
//! An uncoded refusal never has its first word after the prefix followed by
//! `: `, so an app tells "no code" (an older server) from "a code it does not
//! know" (say only that nothing changed).
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-refusal-starts-with-a-reason-code-every-app-reads.md

use std::fmt::Display;

/// Why the server refuses a change, each defined by the server's condition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Code {
    /// The team (or channel) the change writes to is archived.
    Archived,
    /// The signer may not write here: not a member of the team, or it names
    /// a topic the signer cannot open or that the server holds nothing at.
    NotMember,
    /// The lists changed since the sender read them.
    Changed,
    /// An add or set lists a topic no team lists outside its home.
    NotHome,
    /// A remove (or a set leaving it out) of a live topic no other team lists.
    LeavesByMoving,
    /// No Company team, the topic's `h` is not a team, no team lists it, and
    /// the signer is not its author.
    AuthorListsFirst,
    /// A `kind:9002` sets the groups `archived` flag on a team.
    ArchiveByField,
    /// The change would delete, archive, hide or empty the Company team.
    CompanyTeamKept,
    /// The change puts on the Company team a key not in the company.
    NotInCompany,
    /// The change puts a service key on a team.
    ServiceKey,
}

impl Code {
    /// The code as it goes on the wire.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Archived => "archived",
            Self::NotMember => "not-member",
            Self::Changed => "changed",
            Self::NotHome => "not-home",
            Self::LeavesByMoving => "leaves-by-moving",
            Self::AuthorListsFirst => "author-lists-first",
            Self::ArchiveByField => "archive-by-field",
            Self::CompanyTeamKept => "company-team-kept",
            Self::NotInCompany => "not-in-company",
            Self::ServiceKey => "service-key",
        }
    }

    /// The NIP-01 prefix the code goes after: `restricted` for access,
    /// `invalid` for a rule.
    pub const fn prefix(self) -> &'static str {
        match self {
            Self::NotMember => "restricted",
            _ => "invalid",
        }
    }

    /// The refusal: `<prefix>: <code>: <sentence>`.
    pub fn refuse(self, sentence: impl Display) -> String {
        format!("{}: {}: {sentence}", self.prefix(), self.as_str())
    }
}

/// `reason` as a rule refusal: `invalid: ` before it, unless it already
/// carries its NIP-01 prefix, as a coded refusal does. So an access refusal
/// made deep in a check reaches the client as `restricted: not-member: …`,
/// never as `invalid: restricted: …`.
pub fn invalid(reason: impl Display) -> String {
    let reason = reason.to_string();
    if reason.starts_with("invalid: ") || reason.starts_with("restricted: ") {
        reason
    } else {
        format!("invalid: {reason}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refusal_is_prefix_code_sentence() {
        assert_eq!(
            Code::NotMember.refuse("not a channel member"),
            "restricted: not-member: not a channel member"
        );
        assert_eq!(
            Code::LeavesByMoving.refuse("a topic leaves"),
            "invalid: leaves-by-moving: a topic leaves"
        );
    }

    #[test]
    fn a_rule_refusal_keeps_the_prefix_it_has() {
        let access = Code::NotMember.refuse("x");
        assert_eq!(invalid(&access), access);
        let rule = Code::Archived.refuse("x");
        assert_eq!(invalid(&rule), rule);
        assert_eq!(invalid("channel not found"), "invalid: channel not found");
    }

    #[test]
    fn every_code_fits_the_grammar() {
        for code in [
            Code::Archived,
            Code::NotMember,
            Code::Changed,
            Code::NotHome,
            Code::LeavesByMoving,
            Code::AuthorListsFirst,
            Code::ArchiveByField,
            Code::CompanyTeamKept,
            Code::NotInCompany,
            Code::ServiceKey,
        ] {
            let s = code.as_str();
            assert!(s.starts_with(|c: char| c.is_ascii_lowercase()), "{s}");
            assert!(
                s.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'),
                "{s}"
            );
        }
    }
}
