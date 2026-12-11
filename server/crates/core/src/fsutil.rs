//! Private directories and branch names.

use std::path::Path;

use anyhow::{bail, Context, Result};

/// Creates `dir` with mode 0700 if missing, then verifies it is a real directory (not a symlink)
/// owned by the current user; permissions are tightened to 0700 (SEC-20).
pub fn private_dir(dir: &Path) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    if std::fs::symlink_metadata(dir).is_err() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .with_context(|| format!("creating {}", dir.display()))?;
    }
    let meta = std::fs::symlink_metadata(dir).with_context(|| format!("{}", dir.display()))?;
    if meta.file_type().is_symlink() {
        bail!("{} is a symlink: refused", dir.display());
    }
    if !meta.is_dir() {
        bail!("{} is not a directory", dir.display());
    }
    // SAFETY: geteuid takes no arguments and has no side effects.
    let me = unsafe { libc_geteuid() };
    if meta.uid() != me {
        bail!(
            "{} is owned by user {}, not current user {me}",
            dir.display(),
            meta.uid()
        );
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode != 0o700 {
        // Owned by us but too permissive (e.g. created by `mkdir` with umask 022): tighten it.
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .with_context(|| format!("setting 0700 on {}", dir.display()))?;
        tracing::warn!("{}: permissions {mode:o} tightened to 0700", dir.display());
    }
    Ok(())
}

extern "C" {
    #[link_name = "geteuid"]
    fn libc_geteuid() -> u32;
}

/// Branch name with no character that could break out of a URL or GraphQL query.
pub fn valid_branch(b: &str) -> bool {
    !b.is_empty()
        && !b.starts_with(['-', '/', '_'])
        && !b.ends_with('/')
        && !b
            .split('/')
            .any(|s| s.is_empty() || s == "." || s == ".." || s.ends_with(".lock"))
        && b.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn branch_names() {
        for ok in ["main", "prod", "release/2026", "v1.2_x"] {
            assert!(valid_branch(ok), "{ok}");
        }
        for ko in [
            "", "-x", "a//b", "a/../b", "x\"y", "a b", "/main", "main/", "_h", "x.lock",
        ] {
            assert!(!valid_branch(ko), "{ko}");
        }
    }

    #[test]
    fn private_dir_refuses_symlinks_and_tightens_mode() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!("gitacl-core-priv-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let d = root.join("d");
        private_dir(&d).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
        private_dir(&d).unwrap();
        let mode = std::fs::metadata(&d).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
        std::os::unix::fs::symlink(&d, root.join("link")).unwrap();
        assert!(private_dir(&root.join("link")).is_err());
        let _ = std::fs::remove_dir_all(&root);
    }
}
