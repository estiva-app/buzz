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
    /// The change makes an app of a key that is not a service: a person's, an
    /// admin's or the owner's (SPEC §2.1).
    NotAService,
    /// The signer of an app manifest (`kind:31990`) is not on the workspace's
    /// list as `app` (SPEC §2.1).
    NotAnApp,
    /// The signed-in key is an app's own, on the workspace's list as `app`: it
    /// may only publish the app's description, take it back, and read
    /// descriptions and its own events (SPEC §2.1). Sent before any other code.
    AppKey,
    /// The change puts a person's own agent on a team: it stands where its
    /// person stands and is never a member beside them.
    AgentNotMember,
    /// A person's own agent signs what only the workspace's owners and admins
    /// may: running the workspace stays the person's own (SPEC §2.1).
    AgentNotAdmin,
    /// A `member:<P>` or `follow:<P>` change does not carry `["p", P]`, with
    /// `P` a lowercase hex key.
    PersonNotNamed,
    /// A change with no `prev` to a file of a type kept in order (§6.13).
    RequiresPrev,
    /// A new first record carries its text, once the relay refuses that
    /// (§6.13, "Each type has its own switch"); or a `30852` with any (§6.1).
    TextIsAChange,
    /// A `kind:5` names a file of a type kept in order, or one of its
    /// changes; the file's `deleted` field deletes it (§6.5).
    DeleteByField,
    /// A change's `K` is not the type of the file its `a` names (§6.2).
    TypeMismatch,
    /// A file event whose `d` is not exactly one random (version 4) lowercase
    /// uuid, or a change or move that names a file by such an id (§6.1, §9.2
    /// R10).
    BadFileId,
    /// A first record on an id a file holds that is no new form of it: another
    /// team, other tags than `d`, `h`, `k` and `writers`, a time not after the
    /// file's first form, a type the file already has, or a file that takes no
    /// other form (§6.15).
    FormMismatch,
    /// A file listed or placed in the other room of a private team: an inside
    /// file on its front or on any team the whole company reads, a file
    /// everyone reads on a private team's inside, a move into or out of either
    /// room, or a project placed by `buzz-channel` on a team that is not open
    /// (SPEC §3.1, §3.3).
    OtherRoom,
    /// A join, add or remove on a private team's front: its people are its
    /// team's members (SPEC §3.3).
    FrontOfTeam,
    /// A change on a private team's front by somebody who is not one of its
    /// team's members: anyone in the company adds there, and only the team's
    /// members change anything that is not their own words (SPEC §3).
    MembersOnly,
    /// A change to a team's visibility: an open team stays open and a private
    /// team private (SPEC §3.3).
    VisibilityKept,
    /// A highlight's source is malformed: not one `part` naming a file by id
    /// with its blocks, an `o` that is not that id, two quotes, or no single
    /// `["e", <save>, "", "marked"]` pin; or a pin that is not one of the
    /// source's saves (SPEC §6.1, TYPES `osnova.highlight`).
    BadSource,
    /// A highlight whose source not everyone who reads it can read: it is
    /// filed outside its source's team, and its source is not read by the
    /// whole company; or this relay holds no such source (SPEC §3.3).
    SourceReaders,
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
            Self::NotAService => "not-a-service",
            Self::NotAnApp => "not-an-app",
            Self::AppKey => "app-key",
            Self::AgentNotMember => "agent-not-member",
            Self::AgentNotAdmin => "agent-not-admin",
            Self::PersonNotNamed => "person-not-named",
            Self::RequiresPrev => "requires-prev",
            Self::TextIsAChange => "text-is-a-change",
            Self::DeleteByField => "delete-by-field",
            Self::TypeMismatch => "type-mismatch",
            Self::BadFileId => "bad-file-id",
            Self::FormMismatch => "form-mismatch",
            Self::OtherRoom => "other-room",
            Self::FrontOfTeam => "front-of-team",
            Self::MembersOnly => "members-only",
            Self::VisibilityKept => "visibility-kept",
            Self::BadSource => "bad-source",
            Self::SourceReaders => "source-readers",
        }
    }

    /// The NIP-01 prefix the code goes after: `restricted` for access,
    /// `invalid` for a rule.
    pub const fn prefix(self) -> &'static str {
        match self {
            Self::NotMember
            | Self::MembersOnly
            | Self::NotAnApp
            | Self::AppKey
            | Self::AgentNotAdmin
            | Self::SourceReaders => "restricted",
            _ => "invalid",
        }
    }

    /// The refusal: `<prefix>: <code>: <sentence>`.
    pub fn refuse(self, sentence: impl Display) -> String {
        format!("{}: {}: {sentence}", self.prefix(), self.as_str())
    }

    /// The code `reason` starts with, when it is one of these, after its
    /// prefix.
    pub fn of(reason: &str) -> Option<Self> {
        [
            Self::Archived,
            Self::NotMember,
            Self::Changed,
            Self::NotHome,
            Self::LeavesByMoving,
            Self::AuthorListsFirst,
            Self::ArchiveByField,
            Self::CompanyTeamKept,
            Self::NotInCompany,
            Self::ServiceKey,
            Self::NotAService,
            Self::NotAnApp,
            Self::AppKey,
            Self::AgentNotMember,
            Self::AgentNotAdmin,
            Self::PersonNotNamed,
            Self::RequiresPrev,
            Self::TextIsAChange,
            Self::DeleteByField,
            Self::TypeMismatch,
            Self::BadFileId,
            Self::FormMismatch,
            Self::OtherRoom,
            Self::FrontOfTeam,
            Self::MembersOnly,
            Self::VisibilityKept,
            Self::BadSource,
            Self::SourceReaders,
        ]
        .into_iter()
        .find(|code| {
            reason
                .strip_prefix(code.prefix())
                .and_then(|rest| rest.strip_prefix(": "))
                .and_then(|rest| rest.strip_prefix(code.as_str()))
                .is_some_and(|rest| rest.starts_with(": "))
        })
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
    fn a_refusal_tells_its_code() {
        assert_eq!(
            Code::of(&Code::ServiceKey.refuse("x")),
            Some(Code::ServiceKey)
        );
        assert_eq!(
            Code::of(&Code::NotMember.refuse("x")),
            Some(Code::NotMember)
        );
        // Who signs decides it, so it is an access refusal.
        assert_eq!(Code::of("restricted: not-an-app: x"), Some(Code::NotAnApp));
        for uncoded in [
            "invalid: channel not found",
            "invalid: not-member: wrong prefix",
            "policy:nobody — this agent has disabled external channel additions",
            "invalid: archived",
        ] {
            assert_eq!(Code::of(uncoded), None, "{uncoded}");
        }
    }
}
