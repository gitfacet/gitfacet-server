//! Strict parsing of `.permissions` and `.org/` files.
//!
//! Any error invalidates the entire ACL: access must never be opened because a rule
//! could not be parsed (guardrail #4).

use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;

use crate::model::{Acl, HistoryOnGrant, PermFile, PushMode, Role, Scope, UserEntry};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPerm {
    version: u8,
    #[serde(default = "yes")]
    inherit: bool,
    push_mode: Option<PushMode>,
    history_on_grant: Option<HistoryOnGrant>,
    #[serde(default)]
    grants: BTreeMap<String, Role>,
    files: Option<BTreeMap<String, RawFileEntry>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFileEntry {
    #[serde(default = "yes")]
    inherit: bool,
    push_mode: Option<PushMode>,
    history_on_grant: Option<HistoryOnGrant>,
    #[serde(default)]
    grants: BTreeMap<String, Role>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGroup {
    #[allow(dead_code)]
    version: u8,
    #[serde(default)]
    #[allow(dead_code)]
    owners: Vec<String>,
    #[serde(default)]
    members: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawUsers {
    version: u8,
    #[serde(default)]
    users: BTreeMap<String, RawUser>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawUser {
    #[serde(default)]
    admin: bool,
    iss: Option<String>,
    sub: Option<String>,
    email: Option<String>,
}

/// Path of the people directory. Required: it names every person and the super-admins.
pub const USERS_PATH: &str = ".org/users.yaml";

/// Version of the `.org/users.yaml` format (2: `admin` flag, replaces `.org/admins.yaml`).
pub const USERS_VERSION: u8 = 2;

/// Directory `.org/users.yaml`: valid names, each entry bound (`sub`) or pending (`email`),
/// unique (`iss`, `sub`) pairs and emails.
fn parse_users(text: &str, errors: &mut Vec<String>) -> Option<BTreeMap<String, UserEntry>> {
    let raw = match serde_yaml::from_str::<RawUsers>(text) {
        Ok(r) => r,
        Err(e) => {
            errors.push(format!("{USERS_PATH}: {e}"));
            return None;
        }
    };
    if raw.version != USERS_VERSION {
        errors.push(format!(
            "{USERS_PATH}: version must be {USERS_VERSION} (found {})",
            raw.version
        ));
    }
    let clean = |v: Option<String>| v.map(|x| x.trim().to_string()).filter(|x| !x.is_empty());
    let mut users = BTreeMap::new();
    let mut subjects = BTreeMap::new();
    let mut emails = BTreeMap::new();
    for (name, u) in raw.users {
        if !is_valid_name(&name) || name.starts_with("agent-") || name != name.to_lowercase() {
            errors.push(format!("{USERS_PATH}: invalid name \"{name}\""));
            continue;
        }
        let entry = UserEntry {
            admin: u.admin,
            iss: clean(u.iss).map(|i| i.trim_end_matches('/').to_string()),
            sub: clean(u.sub),
            email: clean(u.email).map(|e| e.to_lowercase()),
        };
        if entry.sub.is_none() && entry.email.is_none() {
            errors.push(format!("{USERS_PATH}: \"{name}\" missing sub and email"));
        }
        if entry
            .sub
            .as_deref()
            .is_some_and(|s| s.len() > 255 || s.chars().any(char::is_control))
        {
            errors.push(format!("{USERS_PATH}: \"{name}\": invalid sub"));
        }
        if entry.email.as_deref().is_some_and(|e| !e.contains('@')) {
            errors.push(format!("{USERS_PATH}: \"{name}\": invalid email"));
        }
        if let Some(sub) = &entry.sub {
            let key = (entry.iss.clone(), sub.clone());
            if let Some(other) = subjects.insert(key, name.clone()) {
                errors.push(format!(
                    "{USERS_PATH}: \"{name}\" and \"{other}\" share the same sub"
                ));
            }
        }
        if let Some(email) = &entry.email {
            if let Some(other) = emails.insert(email.clone(), name.clone()) {
                errors.push(format!(
                    "{USERS_PATH}: \"{name}\" and \"{other}\" share the same email"
                ));
            }
        }
        users.insert(name, entry);
    }
    Some(users)
}

fn yes() -> bool {
    true
}

/// Parsing or validation errors, one per problem found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AclErrors(pub Vec<String>);

impl std::fmt::Display for AclErrors {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0.join("; "))
    }
}

impl std::error::Error for AclErrors {}

/// Valid login or group name (see `permissions.schema.json`).
pub fn is_valid_name(s: &str) -> bool {
    let mut chars = s.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphanumeric())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

fn valid_file_key(name: &str) -> bool {
    !name.is_empty()
        && !name.contains('/')
        && !name.contains(['*', '?', '[', ']'])
        && !matches!(name, ".permissions" | "." | "..")
}

fn scope(
    inherit: bool,
    push_mode: Option<PushMode>,
    history_on_grant: Option<HistoryOnGrant>,
    grants: BTreeMap<String, Role>,
) -> Scope {
    Scope {
        inherit,
        push_mode,
        history_on_grant,
        grants,
    }
}

/// Parses a `.permissions` file (without verifying that referenced groups exist).
pub fn parse_permissions(path: &str, text: &str) -> Result<PermFile, AclErrors> {
    let raw: RawPerm =
        serde_yaml::from_str(text).map_err(|e| AclErrors(vec![format!("{path}: {e}")]))?;
    let mut errors = Vec::new();
    if raw.version != 1 && raw.version != 2 {
        errors.push(format!("{path}: invalid version ({})", raw.version));
    }
    let mut files = BTreeMap::new();
    if let Some(raw_files) = raw.files {
        if raw.version != 2 {
            errors.push(format!("{path}: files: requires version: 2"));
        }
        for (name, e) in raw_files {
            if !valid_file_key(&name) {
                errors.push(format!("{path}: invalid files key \"{name}\""));
                continue;
            }
            files.insert(
                name,
                scope(e.inherit, e.push_mode, e.history_on_grant, e.grants),
            );
        }
    }
    if !errors.is_empty() {
        return Err(AclErrors(errors));
    }
    Ok(PermFile {
        version: raw.version,
        folder: scope(raw.inherit, raw.push_mode, raw.history_on_grant, raw.grants),
        files,
    })
}

/// Folder carrying a `.permissions` file (`""` for root), or `None` if not a `.permissions` file.
pub fn permissions_dir(path: &str) -> Option<&str> {
    if path == ".permissions" {
        Some("")
    } else {
        path.strip_suffix("/.permissions")
    }
}

pub(crate) fn group_name(path: &str) -> Option<&str> {
    let name = path.strip_prefix(".org/groups/")?;
    let name = name
        .strip_suffix(".yaml")
        .or_else(|| name.strip_suffix(".yml"))?;
    (!name.contains('/')).then_some(name)
}

impl Acl {
    /// Builds an ACL from a commit's files (`(path, content)`).
    /// Paths that are neither `.permissions` nor `.org/` are ignored.
    pub fn from_files<'a>(
        files: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) -> Result<Acl, AclErrors> {
        let mut acl = Acl::default();
        let mut errors = Vec::new();
        let mut users = None;
        let mut users_seen = false;

        for (path, text) in files {
            if let Some(dir) = permissions_dir(path) {
                match parse_permissions(path, text) {
                    Ok(p) => {
                        acl.perms.insert(dir.to_string(), p);
                    }
                    Err(e) => errors.extend(e.0),
                }
            } else if path == USERS_PATH {
                users = parse_users(text, &mut errors);
                users_seen = true;
            } else if let Some(name) = group_name(path) {
                if name == crate::model::ALL_GROUP {
                    // @all is built-in: a legacy all.yaml is ignored (never a restriction).
                    continue;
                }
                match serde_yaml::from_str::<RawGroup>(text) {
                    Ok(g) => {
                        acl.groups.insert(
                            name.to_string(),
                            g.members.into_iter().collect::<BTreeSet<_>>(),
                        );
                    }
                    Err(e) => errors.push(format!("{path}: {e}")),
                }
            }
        }

        // The directory is required: without it nobody is an admin and no name can be checked.
        if !users_seen {
            errors.push(format!("{USERS_PATH}: missing (required)"));
        }
        let directory_read = users.is_some();
        if let Some(users) = users {
            acl.admins = users
                .iter()
                .filter(|(_, e)| e.admin)
                .map(|(n, _)| n.clone())
                .collect();
            acl.users = users;
        }

        // Principals: valid syntax and existing groups.
        for (dir, p) in &acl.perms {
            let scopes = std::iter::once(("folder".to_string(), &p.folder))
                .chain(p.files.iter().map(|(n, s)| (format!("files[\"{n}\"]"), s)));
            for (label, s) in scopes {
                for principal in s.grants.keys() {
                    let name = principal.strip_prefix('@').unwrap_or(principal);
                    if !is_valid_name(name) {
                        errors.push(format!("/{dir} {label}: invalid principal \"{principal}\""));
                    } else if principal.starts_with('@')
                        && name != crate::model::ALL_GROUP
                        && !acl.groups.contains_key(name)
                    {
                        errors.push(format!(
                            "/{dir} {label}: non-existent group \"{principal}\""
                        ));
                    }
                }
            }
        }

        // Every person named in the rules must be declared in the directory: a typo is refused
        // at push instead of opening a free name.
        if directory_read {
            let mut named: BTreeSet<(String, String)> = BTreeSet::new();
            for (g, members) in &acl.groups {
                for m in members {
                    named.insert((format!(".org/groups/{g}.yaml"), m.clone()));
                }
            }
            for (dir, p) in &acl.perms {
                let scopes = std::iter::once(&p.folder).chain(p.files.values());
                for s in scopes {
                    for principal in s.grants.keys().filter(|k| !k.starts_with('@')) {
                        named.insert((format!("/{dir}"), principal.clone()));
                    }
                }
            }
            for (place, name) in named {
                if !name.starts_with("agent-") && !acl.users.contains_key(&name) {
                    errors.push(format!("{place}: \"{name}\" missing from {USERS_PATH}"));
                }
            }
        }

        if errors.is_empty() {
            Ok(acl)
        } else {
            Err(AclErrors(errors))
        }
    }
}
