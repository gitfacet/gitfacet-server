//! Compilation of an ACL into a Josh filter for a user (docs/permissions-spec.md §6).
//!
//! Only `.permissions` and `.org/` files are needed, not the list of repository files:
//! a path's visibility depends only on the nearest `.permissions` and `files:` entries.
//! Rules apply the `HEAD` ACL across the whole history (`history_on_grant: full` behavior,
//! see docs/plan-passerelle-fetch.md §4).

use std::collections::BTreeMap;

use crate::model::Acl;
use crate::resolve::parent_dir;

/// Filter selecting only permission files: used by the gateway to load the ACL.
pub const ACL_FILTER: &str = ":[::**/.permissions,::.org/]";

/// Josh identity filter (the entire repository).
pub const ALL: &str = ":/";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompileError {
    /// A rule path contains a character that cannot be safely written into a filter.
    UnsafePath(String),
}

impl std::fmt::Display for CompileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CompileError::UnsafePath(p) => {
                write!(f, "path cannot be represented in a Josh filter: {p:?}")
            }
        }
    }
}

impl std::error::Error for CompileError {}

/// An element of the composition: an included folder or file, with its exclusions.
pub(crate) struct Item {
    /// `""` for root, `d/` for a folder, `d/f` for a file.
    pub(crate) include: String,
    pub(crate) excludes: Vec<String>,
}

/// Reject rather than escape: a botched escape could widen the view.
/// Public: push validation applies the same allowlist (SEC-14).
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

/// Cell tree: folders with their own rules (including root) and `files:` entries.
/// A cell is a folder in the tree minus its child folders in the tree and its overridden
/// files; all paths in a cell share the same role in a given permission state.
#[derive(Debug, Clone, Default)]
pub(crate) struct CellTree {
    /// Folder → child folders in the tree whose nearest ancestor in the tree is this folder.
    children: BTreeMap<String, Vec<String>>,
    /// Folder → file names that have a `files:` entry here.
    files: BTreeMap<String, Vec<String>>,
}

impl CellTree {
    /// Tree built over a set of folders (`""` = root) and `files:` entries.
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

    /// Paths of all cells: folders (`""`, `a`, `a/b`) and files (`a/f`).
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

    /// Composition items for a given visibility of folders and files.
    pub(crate) fn items(
        &self,
        vis_dir: &dyn Fn(&str) -> bool,
        vis_file: &dyn Fn(&str) -> bool,
    ) -> Result<Vec<Item>, CompileError> {
        let mut items = Vec::new();
        self.walk(vis_dir, vis_file, "", None, &mut items)?;
        Ok(items)
    }

    /// `open`: index of the item already including this folder, if visible via view inheritance.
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
                // Hidden path without trailing slash (D23): also excludes a file with the same
                // name, which josh could otherwise write over the hidden folder.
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
    /// Cell tree for this single permission state.
    pub(crate) fn cell_tree(&self) -> CellTree {
        CellTree::new(
            self.perms.keys().map(String::as_str),
            self.perms
                .iter()
                .flat_map(|(d, p)| p.files.keys().map(move |n| (d.as_str(), n.as_str()))),
        )
    }

    /// Josh filter for `user`'s view. `Ok(None)`: user sees nothing.
    /// Applies this state's permissions across the whole history; time-based cutoffs are
    /// computed by [`crate::RightsHistory::view`].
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
