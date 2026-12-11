//! Access rule model (docs/permissions-spec.md).

use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;

/// Built-in group: every authenticated person. `.org/groups/all.yaml` is ignored on read
/// (backwards compatibility) and rejected on push.
pub const ALL_GROUP: &str = "all";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Read,
    Write,
    Admin,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PushMode {
    Direct,
    Pr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HistoryOnGrant {
    None,
    Full,
}

/// A scope: the whole folder, or a `files.<name>` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scope {
    pub inherit: bool,
    pub push_mode: Option<PushMode>,
    pub history_on_grant: Option<HistoryOnGrant>,
    /// Principal (`login` or `@group`) → role.
    pub grants: BTreeMap<String, Role>,
}

/// A parsed `.permissions` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermFile {
    pub version: u8,
    pub folder: Scope,
    /// Direct child file name → override.
    pub files: BTreeMap<String, Scope>,
}

/// All rules for a commit: `.org/` + every `**/.permissions`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Acl {
    /// Super-admins: the `.org/users.yaml` entries with `admin: true`.
    pub admins: BTreeSet<String>,
    /// Group name (without `@`) → members.
    pub groups: BTreeMap<String, BTreeSet<String>>,
    /// Folder (`""` = root, without trailing `/`) → rules.
    pub perms: BTreeMap<String, PermFile>,
    /// Directory `.org/users.yaml` (required): name → identity at the provider.
    pub users: BTreeMap<String, UserEntry>,
}

/// A person in the `.org/users.yaml` directory. The identity key is the (`iss`, `sub`) pair;
/// email is only used for initial linking while `sub` is absent.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UserEntry {
    /// Super-admin: every right everywhere, and the only one who writes `.org/`.
    pub admin: bool,
    /// OIDC issuer. Absent: any issuer accepted by the gateway.
    pub iss: Option<String>,
    /// `sub` claim at the issuer.
    pub sub: Option<String>,
    /// Verified email (lowercased), for pending binding.
    pub email: Option<String>,
}
