//! Parsing strict des fichiers `.permissions` et `.org/`.
//!
//! Toute erreur rend l'ACL entier invalide : on ne doit jamais ouvrir un accès
//! parce qu'une règle n'a pas pu être lue (garde-fou n° 4).

use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;

use crate::model::{Acl, HistoryOnGrant, PermFile, PushMode, Role, Scope};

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
struct RawAdmins {
    #[allow(dead_code)]
    version: u8,
    #[allow(dead_code)]
    push_mode: Option<PushMode>,
    #[serde(default)]
    admins: Vec<String>,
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

fn yes() -> bool {
    true
}

/// Erreurs de parsing ou de validation, une par problème trouvé.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AclErrors(pub Vec<String>);

impl std::fmt::Display for AclErrors {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0.join("; "))
    }
}

impl std::error::Error for AclErrors {}

/// Login ou nom de groupe valide (cf. `permissions.schema.json`).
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

/// Parse un `.permissions` (sans vérifier l'existence des groupes).
pub fn parse_permissions(path: &str, text: &str) -> Result<PermFile, AclErrors> {
    let raw: RawPerm =
        serde_yaml::from_str(text).map_err(|e| AclErrors(vec![format!("{path} : {e}")]))?;
    let mut errors = Vec::new();
    if raw.version != 1 && raw.version != 2 {
        errors.push(format!("{path} : version invalide ({})", raw.version));
    }
    let mut files = BTreeMap::new();
    if let Some(raw_files) = raw.files {
        if raw.version != 2 {
            errors.push(format!("{path} : files: exige version: 2"));
        }
        for (name, e) in raw_files {
            if !valid_file_key(&name) {
                errors.push(format!("{path} : clé files invalide \"{name}\""));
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

/// Dossier qui porte un `.permissions` (`""` pour la racine), ou `None` si ce n'en est pas un.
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
    /// Construit l'ACL à partir des fichiers d'un commit (chemin, contenu).
    /// Les chemins qui ne sont ni `.permissions` ni `.org/` sont ignorés.
    pub fn from_files<'a>(
        files: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) -> Result<Acl, AclErrors> {
        let mut acl = Acl::default();
        let mut errors = Vec::new();

        for (path, text) in files {
            if let Some(dir) = permissions_dir(path) {
                match parse_permissions(path, text) {
                    Ok(p) => {
                        acl.perms.insert(dir.to_string(), p);
                    }
                    Err(e) => errors.extend(e.0),
                }
            } else if path == ".org/admins.yaml" {
                match serde_yaml::from_str::<RawAdmins>(text) {
                    Ok(a) => acl.admins = a.admins.into_iter().collect(),
                    Err(e) => errors.push(format!("{path} : {e}")),
                }
            } else if let Some(name) = group_name(path) {
                if name == crate::model::ALL_GROUP {
                    // @all est intégré : un ancien all.yaml est ignoré (jamais une restriction).
                    continue;
                }
                match serde_yaml::from_str::<RawGroup>(text) {
                    Ok(g) => {
                        acl.groups.insert(
                            name.to_string(),
                            g.members.into_iter().collect::<BTreeSet<_>>(),
                        );
                    }
                    Err(e) => errors.push(format!("{path} : {e}")),
                }
            }
        }

        // Principaux : syntaxe valide et groupes existants.
        for (dir, p) in &acl.perms {
            let scopes = std::iter::once(("dossier".to_string(), &p.folder))
                .chain(p.files.iter().map(|(n, s)| (format!("files[\"{n}\"]"), s)));
            for (label, s) in scopes {
                for principal in s.grants.keys() {
                    let name = principal.strip_prefix('@').unwrap_or(principal);
                    if !is_valid_name(name) {
                        errors.push(format!(
                            "/{dir} {label} : principal invalide \"{principal}\""
                        ));
                    } else if principal.starts_with('@')
                        && name != crate::model::ALL_GROUP
                        && !acl.groups.contains_key(name)
                    {
                        errors.push(format!(
                            "/{dir} {label} : groupe inexistant \"{principal}\""
                        ));
                    }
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
