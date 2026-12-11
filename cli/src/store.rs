//! Stored tokens, one per gateway origin, in `hosts.json` (mode 0600, directory 0700).
//!
//! Location: `$GF_CONFIG_DIR`, else `$XDG_CONFIG_HOME/gitfacet`, else `~/.config/gitfacet`.
//!
//! Writes are atomic (randomly named temp file created with `create_new`, never through a
//! symlink, synced then renamed). Every read -> modify -> write sequence runs under the
//! exclusive `hosts.json.lock` lock (see [`Store::lock`]) so concurrent `gfct` processes
//! invoked by git never lose a refreshed token.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use url::Url;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Host {
    pub issuer: String,
    pub client_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    pub token_endpoint: String,
    pub id_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
}

/// Known gateways indexed by their origin (`https://host[:port]`).
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Store {
    #[serde(default)]
    pub hosts: BTreeMap<String, Host>,
}

pub fn config_dir() -> Result<PathBuf> {
    if let Some(d) = std::env::var_os("GF_CONFIG_DIR").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(d));
    }
    if let Some(d) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(d).join("gitfacet"));
    }
    let home = std::env::var_os("HOME").context("HOME is not set")?;
    Ok(PathBuf::from(home).join(".config").join("gitfacet"))
}

fn path() -> Result<PathBuf> {
    Ok(config_dir()?.join("hosts.json"))
}

/// Creates the config directory with mode 0700, or tightens it to 0700 if more permissive.
fn ensure_dir(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        if !dir.is_dir() {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .with_context(|| format!("creating {}", dir.display()))?;
        }
        let meta = fs::symlink_metadata(dir).with_context(|| format!("{}", dir.display()))?;
        if meta.file_type().is_symlink() {
            // A symlink to an owned directory is allowed; its permissions are checked.
            let target = fs::metadata(dir).with_context(|| format!("{}", dir.display()))?;
            if !target.is_dir() {
                bail!("{} is not a directory", dir.display());
            }
        }
        let mode = fs::metadata(dir)?.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
                .with_context(|| format!("setting permissions on {}", dir.display()))?;
        }
    }
    #[cfg(not(unix))]
    fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    Ok(())
}

/// If `hosts.json` is group- or world-accessible, tighten to 0600 and warn.
#[cfg(unix)]
fn tighten_file(p: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let meta = match fs::symlink_metadata(p) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e).with_context(|| format!("{}", p.display())),
    };
    if meta.file_type().is_symlink() {
        bail!("{} is a symlink: refused", p.display());
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        fs::set_permissions(p, fs::Permissions::from_mode(0o600))
            .with_context(|| format!("setting permissions on {}", p.display()))?;
        eprintln!(
            "gfct: {} was accessible to other accounts (mode {mode:o}); tightened to 600",
            p.display()
        );
    }
    Ok(())
}

fn random_hex(bytes: usize) -> Result<String> {
    let mut buf = vec![0u8; bytes];
    getrandom::getrandom(&mut buf).map_err(|e| anyhow!("randomness unavailable: {e}"))?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

/// Exclusive lock on `hosts.json.lock`, released on drop.
pub struct StoreLock {
    _file: fs::File,
}

impl Store {
    /// Acquires the exclusive (blocking) lock for the config directory.
    pub fn lock() -> Result<StoreLock> {
        let p = path()?;
        let dir = p.parent().context("config directory not found")?;
        ensure_dir(dir)?;
        let lock_path = dir.join("hosts.json.lock");
        let mut opts = fs::OpenOptions::new();
        opts.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let file = opts
            .open(&lock_path)
            .with_context(|| format!("lock {}", lock_path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            loop {
                // SAFETY: valid file descriptor owned by `file` for the duration of the call.
                let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
                if rc == 0 {
                    break;
                }
                let err = std::io::Error::last_os_error();
                if err.kind() != std::io::ErrorKind::Interrupted {
                    return Err(err).with_context(|| format!("lock {}", lock_path.display()));
                }
            }
        }
        Ok(StoreLock { _file: file })
    }

    pub fn load() -> Result<Self> {
        let p = path()?;
        #[cfg(unix)]
        tighten_file(&p)?;
        match fs::read(&p) {
            Ok(bytes) => {
                serde_json::from_slice(&bytes).with_context(|| format!("reading {}", p.display()))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Store::default()),
            Err(e) => Err(e).with_context(|| format!("reading {}", p.display())),
        }
    }

    /// Atomic owner-only write. Caller holds [`Store::lock`].
    pub fn save(&self) -> Result<()> {
        let p = path()?;
        let dir = p.parent().context("config directory not found")?;
        ensure_dir(dir)?;
        let tmp = dir.join(format!(".hosts.json.{}.tmp", random_hex(16)?));
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let mut f = opts
            .open(&tmp)
            .with_context(|| format!("writing {}", tmp.display()))?;
        let written = (|| -> Result<()> {
            f.write_all(&serde_json::to_vec_pretty(self)?)?;
            f.sync_all()?;
            Ok(())
        })();
        drop(f);
        if let Err(e) = written {
            let _ = fs::remove_file(&tmp);
            return Err(e.context(format!("writing {}", tmp.display())));
        }
        if let Ok(m) = fs::symlink_metadata(&p) {
            if m.file_type().is_symlink() {
                let _ = fs::remove_file(&tmp);
                bail!("{} is a symlink: refused", p.display());
            }
        }
        if let Err(e) = fs::rename(&tmp, &p) {
            let _ = fs::remove_file(&tmp);
            return Err(e).with_context(|| format!("writing {}", p.display()));
        }
        Ok(())
    }
}

pub fn is_loopback(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "[::1]" | "::1") || host.ends_with(".localhost")
}

/// Origin of a URL: `scheme://host[:port]`, omitting default ports (matching the form git
/// sends to credential helpers). HTTPS is required, except plain HTTP on loopback.
pub fn origin(raw: &str) -> Result<String> {
    let raw = raw.trim();
    // Bare hostname (`git.acme.test`): implicit HTTPS, like `gh auth login --hostname`.
    let full = if raw.contains("://") {
        raw.to_string()
    } else {
        format!("https://{raw}")
    };
    let u = Url::parse(&full).with_context(|| format!("invalid URL: {raw}"))?;
    let host = u
        .host_str()
        .with_context(|| format!("URL missing host: {raw}"))?;
    match u.scheme() {
        "https" => {}
        "http" if is_loopback(host) => {}
        "http" => bail!("plain http URL refused (https required off localhost): {raw}"),
        s => bail!("unsupported scheme {s}: {raw}"),
    }
    if !u.username().is_empty() || u.password().is_some() {
        bail!("URL must not contain credentials: {raw}");
    }
    Ok(match u.port() {
        Some(p) => format!("{}://{host}:{p}", u.scheme()),
        None => format!("{}://{host}", u.scheme()),
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Tests share the process environment (`GF_CONFIG_DIR`): serialize them.
    pub(crate) fn env_lock() -> std::sync::MutexGuard<'static, ()> {
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn temp_config_dir(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "gfct-test-{tag}-{}-{}",
            std::process::id(),
            random_hex(4).unwrap()
        ))
    }

    fn sample() -> Store {
        let mut st = Store::default();
        st.hosts.insert(
            "https://git.acme.test".into(),
            Host {
                issuer: "https://idp.acme.test".into(),
                client_id: "gfct".into(),
                client_secret: None,
                token_endpoint: "https://idp.acme.test/token".into(),
                id_token: Some("MARKER_ID_TOKEN".into()),
                refresh_token: None,
                email: None,
            },
        );
        st
    }

    #[test]
    fn origins() {
        assert_eq!(
            origin("https://Git.Acme.test").unwrap(),
            "https://git.acme.test"
        );
        assert_eq!(
            origin("https://git.acme.test/").unwrap(),
            "https://git.acme.test"
        );
        assert_eq!(
            origin("https://git.acme.test/acme/brain.git").unwrap(),
            "https://git.acme.test"
        );
        assert_eq!(
            origin("https://git.acme.test:443").unwrap(),
            "https://git.acme.test"
        );
        assert_eq!(
            origin("https://git.acme.test:8443").unwrap(),
            "https://git.acme.test:8443"
        );
        assert_eq!(
            origin("http://localhost:8080").unwrap(),
            "http://localhost:8080"
        );
        assert_eq!(
            origin("http://127.0.0.1:8080").unwrap(),
            "http://127.0.0.1:8080"
        );
        assert!(origin("http://git.acme.test").is_err());
        assert!(origin("http://example.test").is_err());
        assert!(origin("ssh://git.acme.test").is_err());
        assert!(origin("https://u:p@git.acme.test").is_err());
        assert_eq!(origin("git.acme.test").unwrap(), "https://git.acme.test");
        assert!(origin("https://").is_err());
    }

    /// D1: directory created 0700 (or tightened to 0700), file 0600, no temp leftovers.
    #[cfg(unix)]
    #[test]
    fn d1_dir_0700_file_0600_atomic() {
        use std::os::unix::fs::PermissionsExt;
        let _g = env_lock();
        let dir = temp_config_dir("d1");
        std::env::set_var("GF_CONFIG_DIR", &dir);
        let _l = Store::lock().unwrap();
        sample().save().unwrap();
        let dmode = fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        let fmode = fs::metadata(dir.join("hosts.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dmode, 0o700);
        assert_eq!(fmode, 0o600);

        // Overly permissive directory: tightened to 0700 on next write.
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        sample().save().unwrap();
        let dmode = fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(dmode, 0o700);

        // No temporary files left behind.
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
        assert_eq!(
            Store::load().unwrap().hosts["https://git.acme.test"].id_token,
            Some("MARKER_ID_TOKEN".into())
        );
        drop(_l);
        let _ = fs::remove_dir_all(&dir);
    }

    /// D1: `hosts.json` replaced by symlink -> write refused, target untouched.
    #[cfg(unix)]
    #[test]
    fn d1_refuses_symlinked_hosts_json() {
        let _g = env_lock();
        let dir = temp_config_dir("d1-link");
        std::env::set_var("GF_CONFIG_DIR", &dir);
        ensure_dir(&dir).unwrap();
        let victim = dir.join("victim.txt");
        fs::write(&victim, "intact").unwrap();
        std::os::unix::fs::symlink(&victim, dir.join("hosts.json")).unwrap();
        assert!(sample().save().is_err());
        assert!(Store::load().is_err());
        assert_eq!(fs::read_to_string(&victim).unwrap(), "intact");
        let _ = fs::remove_dir_all(&dir);
    }

    /// D2: overly permissive `hosts.json` is tightened to 0600 on read.
    #[cfg(unix)]
    #[test]
    fn d2_load_tightens_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let _g = env_lock();
        let dir = temp_config_dir("d2");
        std::env::set_var("GF_CONFIG_DIR", &dir);
        sample().save().unwrap();
        let p = dir.join("hosts.json");
        fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
        let st = Store::load().unwrap();
        assert!(st.hosts.contains_key("https://git.acme.test"));
        let fmode = fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(fmode, 0o600);
        let _ = fs::remove_dir_all(&dir);
    }

    /// D3: lock is exclusive across two descriptors (two `gfct` processes).
    #[cfg(unix)]
    #[test]
    fn d3_lock_is_exclusive() {
        use std::os::unix::io::AsRawFd;
        let _g = env_lock();
        let dir = temp_config_dir("d3");
        std::env::set_var("GF_CONFIG_DIR", &dir);
        let held = Store::lock().unwrap();
        let other = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(dir.join("hosts.json.lock"))
            .unwrap();
        // SAFETY: valid descriptor owned by `other`.
        let rc = unsafe { libc::flock(other.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        assert_eq!(rc, -1, "lock should be held");
        drop(held);
        // SAFETY: same.
        let rc = unsafe { libc::flock(other.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        assert_eq!(rc, 0, "lock should be free");
        let _ = fs::remove_dir_all(&dir);
    }
}
