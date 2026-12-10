//! Compilation de l'ACL en filtre Josh pour un utilisateur (docs/permissions-spec.md §6).
//!
//! Seuls les `.permissions` et `.org/` sont nécessaires, pas la liste des fichiers :
//! la visibilité d'un chemin ne dépend que du `.permissions` le plus proche et des
//! entrées `files:`. Les règles appliquent l'ACL de `HEAD` à tout l'historique
//! (comportement `history_on_grant: full`, cf. docs/plan-passerelle-fetch.md §4).

use std::collections::BTreeMap;

use crate::model::Acl;
use crate::resolve::parent_dir;

/// Filtre qui sélectionne uniquement les règles : utilisé par la passerelle pour charger l'ACL.
pub const ACL_FILTER: &str = ":[::**/.permissions,::.org/]";

/// Filtre identité de Josh (tout le dépôt).
pub const ALL: &str = ":/";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompileError {
    /// Un chemin de règle contient un caractère qu'on ne sait pas écrire dans un filtre.
    UnsafePath(String),
}

impl std::fmt::Display for CompileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CompileError::UnsafePath(p) => {
                write!(f, "chemin non représentable dans un filtre Josh : {p:?}")
            }
        }
    }
}

impl std::error::Error for CompileError {}

/// Un élément de la composition : un dossier ou un fichier inclus, avec ses exclusions.
pub(crate) struct Item {
    /// `""` pour la racine, `d/` pour un dossier, `d/f` pour un fichier.
    pub(crate) include: String,
    pub(crate) excludes: Vec<String>,
}

/// On refuse plutôt que d'échapper : un échappement raté pourrait élargir la vue.
/// Public : le contrôle du push applique la même liste blanche (SEC-14).
pub fn check(path: &str) -> Result<(), CompileError> {
    let ok = path
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/'));
    if ok && !path.split('/').any(|s| s == "." || s == "..") {
        Ok(())
    } else {
        Err(CompileError::UnsafePath(path.to_string()))
    }
}

pub(crate) fn join(dir: &str, name: &str) -> String {
    if dir.is_empty() {
        name.to_string()
    } else {
        format!("{dir}/{name}")
    }
}

/// Arbre des cellules : dossiers à droits propres (racine comprise) et entrées `files:`.
/// Une cellule est un dossier de l'arbre moins ses sous-dossiers de l'arbre et ses fichiers
/// surchargés ; tous ses chemins ont le même rôle dans un état des droits donné.
#[derive(Debug, Clone, Default)]
pub(crate) struct CellTree {
    /// Dossier → sous-dossiers de l'arbre dont il est le plus proche ancêtre dans l'arbre.
    children: BTreeMap<String, Vec<String>>,
    /// Dossier → noms des fichiers qui y ont une entrée `files:`.
    files: BTreeMap<String, Vec<String>>,
}

impl CellTree {
    /// Arbre construit sur un ensemble de dossiers (`""` = racine) et d'entrées `files:`.
    pub(crate) fn new<'a>(
        dirs: impl IntoIterator<Item = &'a str>,
        files: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) -> CellTree {
        let dirs: std::collections::BTreeSet<&str> = dirs.into_iter().collect();
        let mut children: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for dir in dirs.iter().filter(|d| !d.is_empty()) {
            let mut p = parent_dir(dir);
            while !p.is_empty() && !dirs.contains(p) {
                p = parent_dir(p);
            }
            children
                .entry(p.to_string())
                .or_default()
                .push(dir.to_string());
        }
        let mut by_dir: BTreeMap<String, std::collections::BTreeSet<String>> = BTreeMap::new();
        for (dir, name) in files {
            by_dir
                .entry(dir.to_string())
                .or_default()
                .insert(name.to_string());
        }
        CellTree {
            children,
            files: by_dir
                .into_iter()
                .map(|(d, n)| (d, n.into_iter().collect()))
                .collect(),
        }
    }

    /// Chemins de toutes les cellules : dossiers (`""`, `a`, `a/b`) et fichiers (`a/f`).
    pub(crate) fn cells(&self) -> (Vec<String>, Vec<String>) {
        let mut dirs = vec![String::new()];
        dirs.extend(self.children.values().flatten().cloned());
        let files = self
            .files
            .iter()
            .flat_map(|(d, names)| names.iter().map(move |n| join(d, n)))
            .collect();
        (dirs, files)
    }

    /// Éléments de la composition pour une visibilité donnée des dossiers et des fichiers.
    pub(crate) fn items(
        &self,
        vis_dir: &dyn Fn(&str) -> bool,
        vis_file: &dyn Fn(&str) -> bool,
    ) -> Result<Vec<Item>, CompileError> {
        let mut items = Vec::new();
        self.walk(vis_dir, vis_file, "", None, &mut items)?;
        Ok(items)
    }

    /// `open` : index de l'élément qui inclut déjà ce dossier, s'il est visible par héritage de vue.
    fn walk(
        &self,
        vis_dir: &dyn Fn(&str) -> bool,
        vis_file: &dyn Fn(&str) -> bool,
        dir: &str,
        open: Option<usize>,
        items: &mut Vec<Item>,
    ) -> Result<(), CompileError> {
        let visible = vis_dir(dir);
        let cur = match (visible, open) {
            (true, Some(i)) => Some(i),
            (true, None) => {
                let include = if dir.is_empty() {
                    String::new()
                } else {
                    format!("{dir}/")
                };
                check(&include)?;
                items.push(Item {
                    include,
                    excludes: vec![],
                });
                Some(items.len() - 1)
            }
            (false, Some(i)) => {
                // Chemin caché sans barre finale (D23) : exclut aussi un fichier qui porterait
                // ce nom, que josh pourrait sinon écrire par-dessus le dossier caché.
                let path = dir.to_string();
                check(&path)?;
                items[i].excludes.push(path);
                None
            }
            (false, None) => None,
        };

        for name in self.files.get(dir).into_iter().flatten() {
            let path = join(dir, name);
            let file_visible = vis_file(&path);
            match cur {
                Some(i) if !file_visible => {
                    check(&path)?;
                    items[i].excludes.push(path);
                }
                None if file_visible => {
                    check(&path)?;
                    items.push(Item {
                        include: path,
                        excludes: vec![],
                    });
                }
                _ => {}
            }
        }

        for child in self.children.get(dir).into_iter().flatten() {
            self.walk(vis_dir, vis_file, child, cur, items)?;
        }
        Ok(())
    }
}

impl Acl {
    /// Arbre des cellules de ce seul état des droits.
    pub(crate) fn cell_tree(&self) -> CellTree {
        CellTree::new(
            self.perms.keys().map(String::as_str),
            self.perms
                .iter()
                .flat_map(|(d, p)| p.files.keys().map(move |n| (d.as_str(), n.as_str()))),
        )
    }

    /// Filtre Josh de la vue de `user`. `Ok(None)` : l'utilisateur ne voit rien.
    /// Droits de cet état appliqués à tout l'historique ; la coupure dans le temps est
    /// calculée par [`crate::RightsHistory::view`].
    pub fn compile(&self, user: &str) -> Result<Option<String>, CompileError> {
        if self.is_admin(user) {
            return Ok(Some(ALL.to_string()));
        }
        let items = self
            .cell_tree()
            .items(&|d| self.dir_role(user, d).is_some(), &|f| {
                self.file_role(user, f).is_some()
            })?;
        Ok(render(&items))
    }
}

pub(crate) fn render(items: &[Item]) -> Option<String> {
    let parts: Vec<String> = items
        .iter()
        .map(|it| {
            let base = if it.include.is_empty() {
                ALL.to_string()
            } else {
                format!("::{}", it.include)
            };
            if it.excludes.is_empty() {
                base
            } else {
                let ex: Vec<String> = it.excludes.iter().map(|e| format!("::{e}")).collect();
                format!("{base}:exclude[{}]", ex.join(","))
            }
        })
        .collect();
    match parts.len() {
        0 => None,
        1 => parts.into_iter().next(),
        _ => Some(format!(":[{}]", parts.join(","))),
    }
}
