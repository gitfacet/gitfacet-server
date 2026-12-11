//! Gateway configuration from environment variables (module-independent settings:
//! listen address, state directory, public URL, size limits, resource limits).

use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use gitacl_core::private_dir;

use crate::limits::LimitsConfig;

/// Default maximum file size: 100 MiB.
pub const DEFAULT_MAX_FILE_BYTES: u64 = 104_857_600;
/// Default maximum push size: 256 MiB (SEC-04).
pub const DEFAULT_MAX_PUSH_BYTES: u64 = 268_435_456;

#[derive(Debug, Clone)]
pub struct GatewayConfig {
    /// `GITACL_LISTEN`, else `0.0.0.0:$PORT`, else `0.0.0.0:8080`.
    pub listen: SocketAddr,
    /// `GITACL_STATE_DIR`: private directory (temporary push repos, rule clones).
    pub state_dir: PathBuf,
    /// `PUBLIC_URL`: public origin, without trailing `/`. Sole source of the URL advertised
    /// by discovery (never derived from the `Host` header, SEC-13).
    pub public_url: Option<String>,
    /// `GITACL_MAX_FILE_BYTES` (default 100 MiB, GitHub limit).
    pub max_file_bytes: u64,
    /// `GITACL_MAX_PUSH_BYTES` (default 256 MiB).
    pub max_push_bytes: u64,
    /// Resource limits (concurrent pushes, connections, timeouts, rate limit).
    pub limits: LimitsConfig,
}

impl GatewayConfig {
    pub fn from_env() -> Result<Self> {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    /// Configuration from an environment lookup function (tests).
    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Self> {
        let var = |name: &str| get(name).filter(|v| !v.is_empty());
        let listen = match (var("GITACL_LISTEN"), var("PORT")) {
            (Some(l), _) => l,
            (None, Some(port)) => format!("0.0.0.0:{port}"),
            (None, None) => "0.0.0.0:8080".into(),
        };
        let bytes = |name: &str, default: u64| -> Result<u64> {
            match var(name) {
                None => Ok(default),
                Some(v) => match v.trim().parse::<u64>() {
                    Ok(n) if n > 0 => Ok(n),
                    _ => bail!("invalid {name}: {v:?} (positive byte count expected)"),
                },
            }
        };
        Ok(GatewayConfig {
            listen: listen
                .parse()
                .with_context(|| format!("invalid listen address: {listen:?}"))?,
            state_dir: var("GITACL_STATE_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(|| std::env::temp_dir().join("git-acl")),
            public_url: var("PUBLIC_URL").map(|u| u.trim().trim_end_matches('/').to_string()),
            max_file_bytes: bytes("GITACL_MAX_FILE_BYTES", DEFAULT_MAX_FILE_BYTES)?,
            max_push_bytes: bytes("GITACL_MAX_PUSH_BYTES", DEFAULT_MAX_PUSH_BYTES)?,
            limits: LimitsConfig::from_lookup(var)?,
        })
    }

    /// Private state directory (SEC-20): created or tightened to 0700, refused if it is a
    /// symlink or owned by another user. Leftovers from interrupted pushes (`pushes/`) are
    /// removed (SEC-05). Called by [`crate::serve`].
    pub fn prepare_state_dir(&self) -> Result<()> {
        private_dir(&self.state_dir)?;
        let pushes = self.state_dir.join("pushes");
        if let Ok(meta) = std::fs::symlink_metadata(&pushes) {
            if meta.file_type().is_symlink() {
                bail!("{} is a symlink: refused", pushes.display());
            }
            let r = if meta.is_dir() {
                std::fs::remove_dir_all(&pushes)
            } else {
                std::fs::remove_file(&pushes)
            };
            r.with_context(|| format!("cleaning {}", pushes.display()))?;
        }
        private_dir(&pushes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(vars: &[(&str, &str)]) -> Result<GatewayConfig> {
        let vars: Vec<(String, String)> = vars
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        GatewayConfig::from_lookup(|n| vars.iter().find(|(k, _)| k == n).map(|(_, v)| v.clone()))
    }

    #[test]
    fn listen_address_falls_back_to_port() {
        let c = cfg(&[]).unwrap();
        assert_eq!(c.listen.to_string(), "0.0.0.0:8080");
        let c = cfg(&[("PORT", "4321")]).unwrap();
        assert_eq!(c.listen.to_string(), "0.0.0.0:4321");
        let c = cfg(&[("PORT", "4321"), ("GITACL_LISTEN", "127.0.0.1:9")]).unwrap();
        assert_eq!(c.listen.to_string(), "127.0.0.1:9");
        assert!(cfg(&[("PORT", "x")]).is_err());
    }

    #[test]
    fn public_url_without_trailing_slash() {
        let c = cfg(&[("PUBLIC_URL", " https://git.acme.test/ ")]).unwrap();
        assert_eq!(c.public_url.as_deref(), Some("https://git.acme.test"));
        assert_eq!(cfg(&[]).unwrap().public_url, None);
    }

    #[test]
    fn size_limits() {
        let c = cfg(&[]).unwrap();
        assert_eq!(c.max_file_bytes, DEFAULT_MAX_FILE_BYTES);
        assert_eq!(c.max_push_bytes, DEFAULT_MAX_PUSH_BYTES);
        let c = cfg(&[
            ("GITACL_MAX_FILE_BYTES", "1048576"),
            ("GITACL_MAX_PUSH_BYTES", "4096"),
        ])
        .unwrap();
        assert_eq!((c.max_file_bytes, c.max_push_bytes), (1_048_576, 4096));
        assert!(cfg(&[("GITACL_MAX_FILE_BYTES", "-1")]).is_err());
        assert!(cfg(&[("GITACL_MAX_PUSH_BYTES", "0")]).is_err());
        assert!(cfg(&[("GITACL_PUSHES_PER_MINUTE", "0")]).is_err());
    }

    #[test]
    fn state_dir_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!("git-acl-state-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let mut c = cfg(&[]).unwrap();
        c.state_dir = root.join("s");
        c.prepare_state_dir().unwrap();
        let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&c.state_dir), 0o700);
        // Leftovers from an interrupted push: removed at startup.
        std::fs::create_dir_all(c.state_dir.join("pushes/123-0-1/objects")).unwrap();
        c.prepare_state_dir().unwrap();
        assert_eq!(
            std::fs::read_dir(c.state_dir.join("pushes"))
                .unwrap()
                .count(),
            0
        );
        assert_eq!(mode(&c.state_dir.join("pushes")), 0o700);
        // Overly permissive mode: tightened to 0700.
        std::fs::set_permissions(&c.state_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        c.prepare_state_dir().unwrap();
        assert_eq!(mode(&c.state_dir), 0o700);
        // Symlink: refused.
        std::os::unix::fs::symlink(&c.state_dir, root.join("link")).unwrap();
        c.state_dir = root.join("link");
        assert!(c.prepare_state_dir().is_err());
        let _ = std::fs::remove_dir_all(&root);
    }
}
