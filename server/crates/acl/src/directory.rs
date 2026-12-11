//! People directory (`.org/users.yaml`): maps the subject proven by the identity provider
//! to the name used in permission rules.
//!
//! The identity key is the (`iss`, `sub`) pair: unique at the issuer and never reassigned,
//! unlike email. Rules keep human-readable names (`etienne`, `@dev`); the directory is the
//! only place that binds a name to a subject.

use crate::model::{Acl, UserEntry};

/// What the identity provider proved.
#[derive(Debug, Clone, Copy)]
pub struct Claimed<'a> {
    /// Token issuer. `None`: issuerless provider (`dev` test identity), whose name is kept as-is.
    pub issuer: Option<&'a str>,
    /// `sub` claim.
    pub subject: &'a str,
    /// Verified email, lowercased.
    pub email: Option<&'a str>,
    /// Name derived by the provider (email local part, or configured claim).
    pub derived: &'a str,
}

/// Resolved name for a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Person {
    /// Provider without issuer (`dev` test identity): the provider's name.
    Derived(String),
    /// (`iss`, `sub`) pair found in the directory.
    Bound(String),
    /// Entry without `sub` matched by verified email: bind by adding `sub`.
    Pending(String),
}

impl Person {
    pub fn name(&self) -> &str {
        match self {
            Person::Derived(n) | Person::Bound(n) | Person::Pending(n) => n,
        }
    }
}

/// Refusal: the person is absent from the directory (`Unlisted`), or the derived name belongs to
/// another person in the directory (`NameTaken`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DirectoryError {
    Unlisted,
    NameTaken(String),
}

fn issuer_matches(entry: &UserEntry, issuer: &str) -> bool {
    entry
        .iss
        .as_deref()
        .is_none_or(|want| want == issuer.trim_end_matches('/'))
}

impl Acl {
    /// Resolved name for `who` according to the directory.
    ///
    /// 1. Without issuer (`dev`): the provider's name.
    /// 2. Declared (`iss`, `sub`): the entry's name.
    /// 3. Entry without `sub` whose email matches the verified email: the entry's name (pending).
    /// 4. Otherwise reject: [`DirectoryError::NameTaken`] if the provider's name is declared for
    ///    someone else, so another account can never assume the permissions of an already-assigned
    ///    name; [`DirectoryError::Unlisted`] if the person is not in the directory at all.
    pub fn resolve_person(&self, who: Claimed<'_>) -> Result<Person, DirectoryError> {
        let users = &self.users;
        let Some(issuer) = who.issuer else {
            return Ok(Person::Derived(who.derived.to_string()));
        };
        if let Some((name, _)) = users
            .iter()
            .find(|(_, e)| e.sub.as_deref() == Some(who.subject) && issuer_matches(e, issuer))
        {
            return Ok(Person::Bound(name.clone()));
        }
        if let Some(email) = who.email {
            if let Some((name, _)) = users.iter().find(|(_, e)| {
                e.sub.is_none() && e.email.as_deref() == Some(email) && issuer_matches(e, issuer)
            }) {
                return Ok(Person::Pending(name.clone()));
            }
        }
        if users.contains_key(who.derived) {
            return Err(DirectoryError::NameTaken(who.derived.to_string()));
        }
        Err(DirectoryError::Unlisted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ISS: &str = "https://clerk.acme.test";

    fn acl(users: &str) -> Acl {
        let files = vec![
            (".org/users.yaml", users),
            (
                ".permissions",
                "version: 2\ngrants:\n  \"@all\": read\n  etienne: admin\n",
            ),
        ];
        Acl::from_files(files).unwrap()
    }

    fn who<'a>(sub: &'a str, email: Option<&'a str>, derived: &'a str) -> Claimed<'a> {
        Claimed {
            issuer: Some(ISS),
            subject: sub,
            email,
            derived,
        }
    }

    const DIR: &str = "version: 2\nusers:\n  etienne:\n    admin: true\n    iss: https://clerk.acme.test/\n    sub: user_1\n    email: Etienne@acme.test\n  claire:\n    email: claire@acme.test\n";

    #[test]
    fn the_directory_is_required() {
        let e = Acl::from_files(vec![(".permissions", "version: 2\ngrants:\n  bob: read\n")])
            .unwrap_err()
            .to_string();
        assert!(e.contains(".org/users.yaml: missing"), "{e}");
        let v1 = "version: 1\nusers:\n  bob:\n    sub: a\n";
        let e = Acl::from_files(vec![(".org/users.yaml", v1)])
            .unwrap_err()
            .to_string();
        assert!(e.contains("version must be 2"), "{e}");
    }

    #[test]
    fn admins_come_from_the_directory() {
        let a = acl(DIR);
        assert!(a.is_admin("etienne"));
        assert!(!a.is_admin("claire"));
        // A legacy .org/admins.yaml grants nothing.
        let a = Acl::from_files(vec![
            (".org/users.yaml", DIR),
            (".org/admins.yaml", "version: 1\nadmins:\n  - claire\n"),
        ])
        .unwrap();
        assert!(!a.is_admin("claire"));
    }

    #[test]
    fn subject_wins_over_email_and_derived_name() {
        let a = acl(DIR);
        assert_eq!(
            a.resolve_person(who("user_1", Some("et@example.test"), "et")),
            Ok(Person::Bound("etienne".into()))
        );
    }

    #[test]
    fn another_issuer_is_another_person() {
        let a = acl(DIR);
        let mut w = who("user_1", None, "zoe");
        w.issuer = Some("https://other.test");
        assert_eq!(a.resolve_person(w), Err(DirectoryError::Unlisted));
    }

    #[test]
    fn email_binds_only_entries_without_subject() {
        let a = acl(DIR);
        assert_eq!(
            a.resolve_person(who("user_9", Some("claire@acme.test"), "claire")),
            Ok(Person::Pending("claire".into()))
        );
        // etienne has a sub: email alone is no longer enough.
        assert_eq!(
            a.resolve_person(who("user_9", Some("etienne@acme.test"), "etienne")),
            Err(DirectoryError::NameTaken("etienne".into()))
        );
    }

    #[test]
    fn a_declared_name_is_never_taken_by_another_account() {
        let a = acl(DIR);
        assert_eq!(
            a.resolve_person(who("user_7", Some("etienne@example.test"), "etienne")),
            Err(DirectoryError::NameTaken("etienne".into()))
        );
        assert_eq!(
            a.resolve_person(who("user_7", Some("zoe@example.test"), "zoe")),
            Err(DirectoryError::Unlisted)
        );
    }

    #[test]
    fn issuerless_provider_keeps_its_name() {
        let a = acl(DIR);
        let mut w = who("etienne", None, "etienne");
        w.issuer = None;
        assert_eq!(a.resolve_person(w), Ok(Person::Derived("etienne".into())));
    }

    #[test]
    fn names_in_rules_must_be_declared() {
        let files = vec![
            (
                ".org/users.yaml",
                "version: 2\nusers:\n  etienne:\n    admin: true\n    sub: user_1\n",
            ),
            (
                ".org/groups/dev.yaml",
                "version: 1\nmembers:\n  - bob\n  - etiene\n",
            ),
            (
                "dev/.permissions",
                "version: 2\ngrants:\n  \"@dev\": write\n  alice: admin\n  agent-ci: read\n",
            ),
        ];
        let e = Acl::from_files(files).unwrap_err().to_string();
        assert!(e.contains("\"etiene\" missing"), "{e}");
        assert!(e.contains("\"bob\" missing"), "{e}");
        assert!(e.contains("\"alice\" missing"), "{e}");
        assert!(!e.contains("agent-ci"), "{e}");
        assert!(!e.contains("\"etienne\" missing"), "{e}");
    }

    #[test]
    fn directory_entries_are_checked() {
        let bad = [
            (
                "version: 2\nusers:\n  Etienne:\n    sub: a\n",
                "invalid name",
            ),
            (
                "version: 2\nusers:\n  e:\n    iss: x\n",
                "missing sub and email",
            ),
            (
                "version: 2\nusers:\n  a:\n    sub: s\n  b:\n    sub: s\n",
                "share the same sub",
            ),
            (
                "version: 2\nusers:\n  a:\n    email: X@a.t\n  b:\n    email: x@a.t\n",
                "share the same email",
            ),
            (
                "version: 2\nusers:\n  a:\n    email: nope\n",
                "invalid email",
            ),
            (
                "version: 2\nusers:\n  a:\n    sub: s\n    phone: 1\n",
                "unknown field",
            ),
            (
                "version: 2\nusers:\n  a:\n    sub: s\n    admin: yes-please\n",
                "admin",
            ),
        ];
        for (text, want) in bad {
            let e = Acl::from_files(vec![(".org/users.yaml", text)])
                .unwrap_err()
                .to_string();
            assert!(e.contains(want), "{text} → {e}");
        }
        // Same sub at two different issuers: two distinct people.
        let ok = "version: 2\nusers:\n  a:\n    iss: https://one\n    sub: s\n  b:\n    iss: https://two\n    sub: s\n";
        assert!(Acl::from_files(vec![(".org/users.yaml", ok)]).is_ok());
    }
}
