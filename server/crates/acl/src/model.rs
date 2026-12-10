//! Modèle des règles d'accès (docs/permissions-spec.md).

use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;

/// Groupe intégré : toute personne authentifiée. `.org/groups/all.yaml` est ignoré en lecture
/// (rétrocompatibilité) et refusé au push.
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

/// Une portée : le dossier entier, ou une entrée `files.<nom>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scope {
    pub inherit: bool,
    pub push_mode: Option<PushMode>,
    pub history_on_grant: Option<HistoryOnGrant>,
    /// Principal (`login` ou `@groupe`) → rôle.
    pub grants: BTreeMap<String, Role>,
}

/// Un fichier `.permissions` parsé.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermFile {
    pub version: u8,
    pub folder: Scope,
    /// Nom d'un fichier enfant direct → surcharge.
    pub files: BTreeMap<String, Scope>,
}

/// Toutes les règles d'un commit : `.org/` + chaque `**/.permissions`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Acl {
    pub admins: BTreeSet<String>,
    /// Nom du groupe (sans `@`) → membres.
    pub groups: BTreeMap<String, BTreeSet<String>>,
    /// Dossier (`""` = racine, sans `/` final) → règles.
    pub perms: BTreeMap<String, PermFile>,
}
