//! Jetons enregistrés, un par passerelle, dans `hosts.json` (droits 0600, dossier 0700).
//!
//! Emplacement : `$GF_CONFIG_DIR`, sinon `$XDG_CONFIG_HOME/gitfacet`, sinon
//! `~/.config/gitfacet`.
//!
//! Les écritures sont atomiques (fichier temporaire au nom aléatoire, créé en exclusivité,
//! jamais à travers un lien symbolique, synchronisé puis renommé). Toute séquence
//! lecture → modification → écriture se fait sous le verrou exclusif `hosts.json.lock`
//! (voir [`Store::lock`]), pour que deux `gfct` lancés en même temps par git ne perdent pas
//! un jeton renouvelé.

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

/// Passerelles connues, indexées par leur origine (`https://hôte[:port]`).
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
    let home = std::env::var_os("HOME").context("HOME n'est pas défini")?;
    Ok(PathBuf::from(home).join(".config").join("gitfacet"))
}

fn path() -> Result<PathBuf> {
    Ok(config_dir()?.join("hosts.json"))
}

/// Crée le dossier de configuration en 0700, ou le ramène à 0700 s'il est plus ouvert.
fn ensure_dir(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        if !dir.is_dir() {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .with_context(|| format!("création de {}", dir.display()))?;
        }
        let meta = fs::symlink_metadata(dir).with_context(|| format!("{}", dir.display()))?;
        if meta.file_type().is_symlink() {
            // Un lien vers un dossier à soi est toléré, ce sont ses droits qui comptent.
            let target = fs::metadata(dir).with_context(|| format!("{}", dir.display()))?;
            if !target.is_dir() {
                bail!("{} n'est pas un dossier", dir.display());
            }
        }
        let mode = fs::metadata(dir)?.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
                .with_context(|| format!("droits de {}", dir.display()))?;
        }
    }
    #[cfg(not(unix))]
    fs::create_dir_all(dir).with_context(|| format!("création de {}", dir.display()))?;
    Ok(())
}

/// Si `hosts.json` est lisible par le groupe ou les autres : le remettre en 0600 et avertir.
#[cfg(unix)]
fn tighten_file(p: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let meta = match fs::symlink_metadata(p) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e).with_context(|| format!("{}", p.display())),
    };
    if meta.file_type().is_symlink() {
        bail!("{} est un lien symbolique : refusé", p.display());
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        fs::set_permissions(p, fs::Permissions::from_mode(0o600))
            .with_context(|| format!("droits de {}", p.display()))?;
        eprintln!(
            "gfct : {} était accessible à d'autres comptes (droits {mode:o}) ; ramené à 600",
            p.display()
        );
    }
    Ok(())
}

fn random_hex(bytes: usize) -> Result<String> {
    let mut buf = vec![0u8; bytes];
    getrandom::getrandom(&mut buf).map_err(|e| anyhow!("aléa indisponible : {e}"))?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

/// Verrou exclusif sur `hosts.json.lock`, relâché à la destruction.
pub struct StoreLock {
    _file: fs::File,
}

impl Store {
    /// Prend le verrou exclusif (bloquant) du dossier de configuration.
    pub fn lock() -> Result<StoreLock> {
        let p = path()?;
        let dir = p.parent().context("dossier de configuration introuvable")?;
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
            .with_context(|| format!("verrou {}", lock_path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            loop {
                // SAFETY : descripteur valide, détenu par `file` pendant tout l'appel.
                let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
                if rc == 0 {
                    break;
                }
                let err = std::io::Error::last_os_error();
                if err.kind() != std::io::ErrorKind::Interrupted {
                    return Err(err).with_context(|| format!("verrou {}", lock_path.display()));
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
            Ok(bytes) => serde_json::from_slice(&bytes)
                .with_context(|| format!("lecture de {}", p.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Store::default()),
            Err(e) => Err(e).with_context(|| format!("lecture de {}", p.display())),
        }
    }

    /// Écriture atomique, lisible par son seul propriétaire. L'appelant tient [`Store::lock`].
    pub fn save(&self) -> Result<()> {
        let p = path()?;
        let dir = p.parent().context("dossier de configuration introuvable")?;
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
            .with_context(|| format!("écriture de {}", tmp.display()))?;
        let written = (|| -> Result<()> {
            f.write_all(&serde_json::to_vec_pretty(self)?)?;
            f.sync_all()?;
            Ok(())
        })();
        drop(f);
        if let Err(e) = written {
            let _ = fs::remove_file(&tmp);
            return Err(e.context(format!("écriture de {}", tmp.display())));
        }
        if let Ok(m) = fs::symlink_metadata(&p) {
            if m.file_type().is_symlink() {
                let _ = fs::remove_file(&tmp);
                bail!("{} est un lien symbolique : refusé", p.display());
            }
        }
        if let Err(e) = fs::rename(&tmp, &p) {
            let _ = fs::remove_file(&tmp);
            return Err(e).with_context(|| format!("écriture de {}", p.display()));
        }
        Ok(())
    }
}

pub fn is_loopback(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "[::1]" | "::1") || host.ends_with(".localhost")
}

/// Origine d'une adresse : `schéma://hôte[:port]`, port seulement s'il n'est pas celui par
/// défaut (c'est la forme que git donne à l'assistant d'identifiants). https obligatoire,
/// sauf http sur la boucle locale (instance de développement).
pub fn origin(raw: &str) -> Result<String> {
    let raw = raw.trim();
    // Hôte seul (`git.acme.test`) : https implicite, comme `gh auth login --hostname`.
    let full = if raw.contains("://") {
        raw.to_string()
    } else {
        format!("https://{raw}")
    };
    let u = Url::parse(&full).with_context(|| format!("adresse invalide : {raw}"))?;
    let host = u
        .host_str()
        .with_context(|| format!("adresse sans hôte : {raw}"))?;
    match u.scheme() {
        "https" => {}
        "http" if is_loopback(host) => {}
        "http" => bail!("adresse en http refusée (https obligatoire hors de localhost) : {raw}"),
        s => bail!("schéma {s} non pris en charge : {raw}"),
    }
    if !u.username().is_empty() || u.password().is_some() {
        bail!("l'adresse ne doit pas contenir d'identifiants : {raw}");
    }
    Ok(match u.port() {
        Some(p) => format!("{}://{host}:{p}", u.scheme()),
        None => format!("{}://{host}", u.scheme()),
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Les tests partagent l'environnement du processus (`GF_CONFIG_DIR`) : un seul à la fois.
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
                id_token: Some("MARQUEUR_ID_TOKEN".into()),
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
        assert!(origin("http://exemple.test").is_err());
        assert!(origin("ssh://git.acme.test").is_err());
        assert!(origin("https://u:p@git.acme.test").is_err());
        assert_eq!(origin("git.acme.test").unwrap(), "https://git.acme.test");
        assert!(origin("https://").is_err());
    }

    /// D1 : dossier créé en 0700 (ou ramené à 0700), fichier en 0600, aucun résidu temporaire.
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

        // Dossier trop ouvert : ramené à 0700 à l'écriture suivante.
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        sample().save().unwrap();
        let dmode = fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(dmode, 0o700);

        // Aucun fichier temporaire laissé derrière.
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
        assert_eq!(
            Store::load().unwrap().hosts["https://git.acme.test"].id_token,
            Some("MARQUEUR_ID_TOKEN".into())
        );
        drop(_l);
        let _ = fs::remove_dir_all(&dir);
    }

    /// D1 : `hosts.json` remplacé par un lien symbolique → écriture refusée, cible intacte.
    #[cfg(unix)]
    #[test]
    fn d1_refuses_symlinked_hosts_json() {
        let _g = env_lock();
        let dir = temp_config_dir("d1-link");
        std::env::set_var("GF_CONFIG_DIR", &dir);
        ensure_dir(&dir).unwrap();
        let victim = dir.join("victime.txt");
        fs::write(&victim, "intact").unwrap();
        std::os::unix::fs::symlink(&victim, dir.join("hosts.json")).unwrap();
        assert!(sample().save().is_err());
        assert!(Store::load().is_err());
        assert_eq!(fs::read_to_string(&victim).unwrap(), "intact");
        let _ = fs::remove_dir_all(&dir);
    }

    /// D2 : `hosts.json` lisible par d'autres est ramené à 0600 à la lecture.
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

    /// D3 : le verrou est exclusif entre deux descripteurs (deux processus `gfct`).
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
        // SAFETY : descripteur valide détenu par `other`.
        let rc = unsafe { libc::flock(other.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        assert_eq!(rc, -1, "le verrou devrait être tenu");
        drop(held);
        // SAFETY : idem.
        let rc = unsafe { libc::flock(other.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        assert_eq!(rc, 0, "le verrou devrait être libre");
        let _ = fs::remove_dir_all(&dir);
    }
}
