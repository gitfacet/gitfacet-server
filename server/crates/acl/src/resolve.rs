//! Rôle effectif d'un utilisateur sur un chemin (algorithme de permissions-spec.md §2).

use crate::model::{Acl, Role, Scope};

pub fn parent_dir(path: &str) -> &str {
    path.rfind('/').map_or("", |i| &path[..i])
}

pub fn base_name(path: &str) -> &str {
    path.rfind('/').map_or(path, |i| &path[i + 1..])
}

/// Dossiers de la racine jusqu'à `dir` inclus : `""`, `a`, `a/b`, …
fn dir_chain(dir: &str) -> impl Iterator<Item = &str> {
    std::iter::once("").chain(
        dir.match_indices('/')
            .map(|(i, _)| &dir[..i])
            .chain((!dir.is_empty()).then_some(dir)),
    )
}

impl Acl {
    pub fn is_admin(&self, user: &str) -> bool {
        self.admins.contains(user)
    }

    /// Vrai si `user` a un rôle d'écriture quelque part (super-admin, ou une portée qui lui
    /// donne `write` ou `admin`). Faux : tout push de cette identité sera refusé, la passerelle
    /// répond sans lire le corps (SEC-04).
    pub fn may_write_somewhere(&self, user: &str) -> bool {
        self.is_admin(user)
            || self.perms.values().any(|p| {
                std::iter::once(&p.folder).chain(p.files.values()).any(|s| {
                    s.grants
                        .iter()
                        .any(|(pr, r)| *r >= Role::Write && self.matches(pr, user))
                })
            })
    }

    /// `@all` (intégré) désigne toute personne authentifiée, sans fichier de groupe.
    pub(crate) fn matches(&self, principal: &str, user: &str) -> bool {
        match principal.strip_prefix('@') {
            Some(crate::model::ALL_GROUP) => true,
            Some(g) => self.groups.get(g).is_some_and(|m| m.contains(user)),
            None => principal == user,
        }
    }

    fn apply(&self, scope: &Scope, user: &str, acc: Option<Role>) -> Option<Role> {
        let base = if scope.inherit { acc } else { None };
        scope
            .grants
            .iter()
            .filter(|(p, _)| self.matches(p, user))
            .map(|(_, r)| *r)
            .fold(base, |a, r| a.max(Some(r)))
    }

    /// Rôle sur un dossier (`""` = racine). `None` = invisible.
    pub fn dir_role(&self, user: &str, dir: &str) -> Option<Role> {
        if self.is_admin(user) {
            return Some(Role::Admin);
        }
        dir_chain(dir).fold(None, |acc, d| match self.perms.get(d) {
            Some(p) => self.apply(&p.folder, user, acc),
            None => acc,
        })
    }

    /// Rôle sur un fichier, surcharges `files:` comprises. `None` = invisible.
    pub fn file_role(&self, user: &str, path: &str) -> Option<Role> {
        if self.is_admin(user) {
            return Some(Role::Admin);
        }
        let dir = parent_dir(path);
        let role = self.dir_role(user, dir);
        match self
            .perms
            .get(dir)
            .and_then(|p| p.files.get(base_name(path)))
        {
            Some(entry) => self.apply(entry, user, role),
            None => role,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chain() {
        assert_eq!(dir_chain("").collect::<Vec<_>>(), vec![""]);
        assert_eq!(
            dir_chain("a/b/c").collect::<Vec<_>>(),
            vec!["", "a", "a/b", "a/b/c"]
        );
    }
}
