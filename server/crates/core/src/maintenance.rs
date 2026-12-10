//! Entretien automatique des fichiers de paquet du dépôt interne de josh (#16, plan §2.7).
//!
//! josh ne lit plus son dépôt interne au-delà de 32 fichiers de paquet. Après chaque opération,
//! la passerelle compte les `.pack` de `<josh_dir>/overlay/objects/pack` ; au seuil souple (20
//! par défaut) elle les regroupe, à chaud, avec la seule commande vérifiée en phase 0 :
//!
//! ```text
//! GIT_ALTERNATE_OBJECT_DIRECTORIES=<josh_dir>/mirror/objects \
//!   git -C <josh_dir>/overlay repack -d -n -l --cruft --no-write-bitmap-index -q
//! ```
//!
//! Un verrou lecteurs/écrivain par espace de travail : chaque push le tient en mode partagé, le
//! regroupement en mode exclusif. Les lectures ne prennent rien sous le seuil dur (28 par
//! défaut) ; au seuil dur, toute opération attend la fin du regroupement (30 s au plus), puis
//! reçoit [`Busy`] (503 avec `Retry-After: 5`).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{bail, Result};
use tokio::process::Command;
use tokio::sync::{OwnedRwLockReadGuard, OwnedRwLockWriteGuard, RwLock};

use crate::secret::loggable;
use crate::types::JoshOp;

pub const DEFAULT_SOFT_PACKS: usize = 20;
pub const DEFAULT_HARD_PACKS: usize = 28;
pub const DEFAULT_REPACK_TIMEOUT: Duration = Duration::from_secs(120);
pub const DEFAULT_GATE_TIMEOUT: Duration = Duration::from_secs(30);
/// Délai minimal avant un nouvel essai après un échec.
pub const RETRY_DELAY: Duration = Duration::from_secs(30);
/// Intervalle de nouveau comptage pendant une attente au seuil dur.
const GATE_POLL: Duration = Duration::from_millis(100);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaintenanceConfig {
    /// `GITACL_REPACK_SOFT_PACKS`, défaut 20.
    pub soft_packs: usize,
    /// `GITACL_REPACK_HARD_PACKS`, défaut 28.
    pub hard_packs: usize,
    /// `GITACL_REPACK_TIMEOUT_SECS`, défaut 120.
    pub repack_timeout: Duration,
    /// Attente maximale d'une opération au seuil dur, 30 s.
    pub gate_timeout: Duration,
    /// `GITACL_GIT_BIN`, défaut `git`.
    pub git_bin: PathBuf,
}

impl Default for MaintenanceConfig {
    fn default() -> Self {
        MaintenanceConfig {
            soft_packs: DEFAULT_SOFT_PACKS,
            hard_packs: DEFAULT_HARD_PACKS,
            repack_timeout: DEFAULT_REPACK_TIMEOUT,
            gate_timeout: DEFAULT_GATE_TIMEOUT,
            git_bin: PathBuf::from("git"),
        }
    }
}

impl MaintenanceConfig {
    pub fn from_env() -> Result<Self> {
        Self::from_lookup(|n| std::env::var(n).ok().filter(|v| !v.is_empty()))
    }

    pub fn from_lookup(var: impl Fn(&str) -> Option<String>) -> Result<Self> {
        let d = MaintenanceConfig::default();
        let num = |name: &str, default: u64| -> Result<u64> {
            match var(name) {
                None => Ok(default),
                Some(v) => match v.trim().parse::<u64>() {
                    Ok(n) if n > 0 => Ok(n),
                    _ => bail!("{name} invalide : {v:?} (entier positif attendu)"),
                },
            }
        };
        let soft = num("GITACL_REPACK_SOFT_PACKS", d.soft_packs as u64)? as usize;
        let hard = num("GITACL_REPACK_HARD_PACKS", d.hard_packs as u64)? as usize;
        if soft > hard || hard >= 32 {
            bail!(
                "seuils de regroupement invalides : souple {soft}, dur {hard} \
                 (souple ≤ dur < 32 attendu)"
            );
        }
        Ok(MaintenanceConfig {
            soft_packs: soft,
            hard_packs: hard,
            repack_timeout: Duration::from_secs(num(
                "GITACL_REPACK_TIMEOUT_SECS",
                d.repack_timeout.as_secs(),
            )?),
            gate_timeout: d.gate_timeout,
            git_bin: var("GITACL_GIT_BIN")
                .map(PathBuf::from)
                .unwrap_or(d.git_bin),
        })
    }
}

/// Nombre de fichiers de paquet du dépôt interne de josh (`<josh_dir>/overlay/objects/pack`).
pub fn pack_count(josh_dir: &Path) -> usize {
    std::fs::read_dir(josh_dir.join("overlay/objects/pack"))
        .map(|d| {
            d.filter_map(|e| e.ok())
                .filter(|e| e.file_name().to_string_lossy().ends_with(".pack"))
                .count()
        })
        .unwrap_or(0)
}

/// Commande de regroupement exacte (phase 0, scénarios 19 et 20). Jamais `-a` sans `--cruft` :
/// le dépôt interne n'a aucune branche, ses objets seraient supprimés.
pub fn repack_command(cfg: &MaintenanceConfig, josh_dir: &Path) -> Command {
    let mut c = Command::new(&cfg.git_bin);
    c.env_clear();
    for k in ["PATH", "HOME"] {
        if let Some(v) = std::env::var_os(k) {
            c.env(k, v);
        }
    }
    c.env("LANG", "C")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env(
            "GIT_ALTERNATE_OBJECT_DIRECTORIES",
            josh_dir.join("mirror/objects"),
        );
    c.arg("-c")
        .arg("core.fsmonitor=false")
        .arg("-C")
        .arg(josh_dir.join("overlay"))
        .args([
            "repack",
            "-d",
            "-n",
            "-l",
            "--cruft",
            "--no-write-bitmap-index",
            "-q",
        ]);
    c.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    c
}

/// Opération refusée : regroupement trop long au seuil dur (→ 503, `Retry-After: 5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Busy;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepackReport {
    pub packs_before: usize,
    pub packs_after: usize,
    pub duration: Duration,
}

#[derive(Default)]
struct State {
    running: bool,
    retry_at: Option<Instant>,
}

struct Workspace {
    lock: Arc<RwLock<()>>,
    state: Mutex<State>,
}

/// Un verrou lecteurs/écrivain par espace de travail.
pub struct PackMaintenance {
    cfg: MaintenanceConfig,
    workspaces: Mutex<HashMap<String, Arc<Workspace>>>,
    retry_delay: Duration,
}

/// Garde d'opération : partagée pour `Write`, rien pour `Read`. À sa destruction, le nombre de
/// paquets est recompté en tâche de fond (le client n'attend pas).
pub struct OpGuard {
    shared: Option<OwnedRwLockReadGuard<()>>,
    after: Option<(Arc<PackMaintenance>, String, PathBuf)>,
}

impl Drop for OpGuard {
    fn drop(&mut self) {
        drop(self.shared.take());
        if let Some((m, ws, dir)) = self.after.take() {
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                rt.spawn(async move {
                    let _ = m.maintain(&ws, &dir).await;
                });
            }
        }
    }
}

/// Côté écrivain du verrou d'un espace de travail.
pub struct ExclusiveGuard {
    _guard: OwnedRwLockWriteGuard<()>,
}

/// Remet `running` à faux même si le regroupement est abandonné en cours de route.
struct Running<'a> {
    ws: &'a Workspace,
    failed: bool,
    retry_delay: Duration,
}

impl Drop for Running<'_> {
    fn drop(&mut self) {
        let mut st = self.ws.state.lock().unwrap();
        st.running = false;
        if self.failed {
            st.retry_at = Some(Instant::now() + self.retry_delay);
        }
    }
}

impl PackMaintenance {
    pub fn new(cfg: MaintenanceConfig) -> Arc<Self> {
        Arc::new(PackMaintenance {
            cfg,
            workspaces: Mutex::new(HashMap::new()),
            retry_delay: RETRY_DELAY,
        })
    }

    pub fn config(&self) -> &MaintenanceConfig {
        &self.cfg
    }

    fn workspace(&self, id: &str) -> Arc<Workspace> {
        self.workspaces
            .lock()
            .unwrap()
            .entry(id.to_string())
            .or_insert_with(|| {
                Arc::new(Workspace {
                    lock: Arc::new(RwLock::new(())),
                    state: Mutex::new(State::default()),
                })
            })
            .clone()
    }

    /// Début d'une opération sur le josh de `workspace_id`, dont le dossier local est `josh_dir`.
    pub async fn enter(
        self: &Arc<Self>,
        workspace_id: &str,
        josh_dir: &Path,
        op: JoshOp,
    ) -> Result<OpGuard, Busy> {
        let ws = self.workspace(workspace_id);
        let deadline = tokio::time::Instant::now() + self.cfg.gate_timeout;
        if pack_count(josh_dir) >= self.cfg.hard_packs {
            tracing::warn!(
                workspace = %workspace_id,
                packs = pack_count(josh_dir),
                "seuil dur de paquets atteint : opération en attente du regroupement"
            );
            loop {
                if !ws.state.lock().unwrap().running {
                    let (m, id, dir) = (
                        self.clone(),
                        workspace_id.to_string(),
                        josh_dir.to_path_buf(),
                    );
                    tokio::spawn(async move {
                        let _ = m.maintain(&id, &dir).await;
                    });
                }
                tokio::time::sleep(GATE_POLL).await;
                if pack_count(josh_dir) < self.cfg.hard_packs {
                    break;
                }
                if tokio::time::Instant::now() >= deadline {
                    tracing::error!(workspace = %workspace_id, "opération refusée : regroupement des paquets trop long");
                    return Err(Busy);
                }
            }
        }
        let shared = match op {
            JoshOp::Read => None,
            JoshOp::Write => Some(
                tokio::time::timeout_at(deadline, ws.lock.clone().read_owned())
                    .await
                    .map_err(|_| Busy)?,
            ),
        };
        Ok(OpGuard {
            shared,
            after: Some((
                self.clone(),
                workspace_id.to_string(),
                josh_dir.to_path_buf(),
            )),
        })
    }

    /// Exclusivité sur l'espace de travail, pour arrêter son josh ou supprimer son dossier.
    pub async fn exclusive(self: &Arc<Self>, workspace_id: &str) -> ExclusiveGuard {
        let ws = self.workspace(workspace_id);
        ExclusiveGuard {
            _guard: ws.lock.clone().write_owned().await,
        }
    }

    /// Compte les paquets et regroupe si le seuil souple est atteint. Un seul regroupement à la
    /// fois par espace de travail ; après un échec, pas de nouvel essai avant 30 s.
    pub async fn maintain(
        self: &Arc<Self>,
        workspace_id: &str,
        josh_dir: &Path,
    ) -> Result<Option<RepackReport>> {
        if pack_count(josh_dir) < self.cfg.soft_packs {
            return Ok(None);
        }
        let ws = self.workspace(workspace_id);
        {
            let mut st = ws.state.lock().unwrap();
            if st.running || st.retry_at.is_some_and(|t| Instant::now() < t) {
                return Ok(None);
            }
            st.running = true;
        }
        let mut running = Running {
            ws: &ws,
            failed: false,
            retry_delay: self.retry_delay,
        };
        // Attend la fin des pushs en cours ; les pushs suivants attendent la fin du regroupement.
        let exclusive = ws.lock.clone().write_owned().await;
        let packs_before = pack_count(josh_dir);
        if packs_before < self.cfg.soft_packs {
            return Ok(None);
        }
        let started = Instant::now();
        let mut cmd = repack_command(&self.cfg, josh_dir);
        let outcome = match cmd.spawn() {
            Err(e) => Err(format!("lancement de git impossible : {e}")),
            Ok(child) => {
                match tokio::time::timeout(self.cfg.repack_timeout, child.wait_with_output()).await
                {
                    // Délai dépassé : le processus, abandonné, est tué (`kill_on_drop`).
                    Err(_) => Err(format!(
                        "durée maximale de {:?} dépassée",
                        self.cfg.repack_timeout
                    )),
                    Ok(Err(e)) => Err(format!("git : {e}")),
                    Ok(Ok(out)) if out.status.success() => Ok(()),
                    Ok(Ok(out)) => Err(format!(
                        "git a échoué ({}) : {}",
                        out.status,
                        loggable(String::from_utf8_lossy(&out.stderr).trim(), 300)
                    )),
                }
            }
        };
        drop(exclusive);
        let duration = started.elapsed();
        match outcome {
            Ok(()) => {
                let packs_after = pack_count(josh_dir);
                tracing::info!(
                    workspace = %workspace_id,
                    packs_before,
                    packs_after,
                    duration_ms = duration.as_millis() as u64,
                    "regroupement des paquets de josh"
                );
                Ok(Some(RepackReport {
                    packs_before,
                    packs_after,
                    duration,
                }))
            }
            Err(e) => {
                running.failed = true;
                tracing::error!(
                    workspace = %workspace_id,
                    packs_before,
                    "ALERTE entretien : regroupement des paquets de josh en échec, nouvel essai \
                     dans {}s au plus tôt : {e}",
                    self.retry_delay.as_secs()
                );
                bail!("regroupement des paquets en échec : {e}")
            }
        }
    }

    pub fn forget(&self, workspace_id: &str) {
        self.workspaces.lock().unwrap().remove(workspace_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static SEQ: AtomicUsize = AtomicUsize::new(0);

    /// Dossier josh factice avec `packs` fichiers de paquet, et faux `git` (script shell).
    struct Fixture {
        root: PathBuf,
        dir: PathBuf,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    fn fixture(packs: usize, script: &str) -> (Fixture, MaintenanceConfig) {
        let root = std::env::temp_dir().join(format!(
            "gitacl-maint-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&root);
        let dir = root.join("josh");
        add_packs(&dir, packs);
        let git = root.join("faux-git");
        std::fs::write(&git, format!("#!/bin/sh\n{script}\n")).unwrap();
        std::fs::set_permissions(&git, std::fs::Permissions::from_mode(0o755)).unwrap();
        let cfg = MaintenanceConfig {
            soft_packs: 20,
            hard_packs: 28,
            repack_timeout: Duration::from_secs(10),
            gate_timeout: Duration::from_secs(5),
            git_bin: git,
        };
        (Fixture { root, dir }, cfg)
    }

    fn add_packs(dir: &Path, n: usize) {
        let p = dir.join("overlay/objects/pack");
        std::fs::create_dir_all(&p).unwrap();
        for i in 0..n {
            std::fs::write(p.join(format!("pack-{i:03}.pack")), b"").unwrap();
        }
    }

    /// Faux `git` : `$4` est `<josh_dir>/overlay` ; regroupe en un seul paquet après `delay`.
    fn repack_after(delay: &str) -> String {
        format!("sleep {delay}\ncd \"$4/objects/pack\" || exit 3\nrm -f ./*.pack\n: > pack-un.pack")
    }

    #[test]
    fn command_is_the_verified_one() {
        let cfg = MaintenanceConfig::default();
        let c = repack_command(&cfg, Path::new("/srv/josh"));
        let args: Vec<String> = c
            .as_std()
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(args.iter().any(|a| a == "--cruft"), "{args:?}");
        assert!(!args.iter().any(|a| a == "-a" || a == "-A"), "{args:?}");
        for want in [
            "repack",
            "-d",
            "-n",
            "-l",
            "--no-write-bitmap-index",
            "-q",
            "-C",
        ] {
            assert!(args.iter().any(|a| a == want), "{want}");
        }
        assert!(args.iter().any(|a| a == "/srv/josh/overlay"));
        let alt = c
            .as_std()
            .get_envs()
            .find(|(k, _)| *k == "GIT_ALTERNATE_OBJECT_DIRECTORIES")
            .and_then(|(_, v)| v.map(|v| v.to_string_lossy().into_owned()));
        assert_eq!(alt.as_deref(), Some("/srv/josh/mirror/objects"));
    }

    #[test]
    fn config_from_lookup() {
        let c = MaintenanceConfig::from_lookup(|_| None).unwrap();
        assert_eq!(c, MaintenanceConfig::default());
        let c = MaintenanceConfig::from_lookup(|n| match n {
            "GITACL_REPACK_SOFT_PACKS" => Some("10".into()),
            "GITACL_REPACK_HARD_PACKS" => Some("12".into()),
            "GITACL_REPACK_TIMEOUT_SECS" => Some("5".into()),
            "GITACL_GIT_BIN" => Some("/usr/bin/git".into()),
            _ => None,
        })
        .unwrap();
        assert_eq!((c.soft_packs, c.hard_packs), (10, 12));
        assert_eq!(c.repack_timeout, Duration::from_secs(5));
        assert_eq!(c.git_bin, PathBuf::from("/usr/bin/git"));
        assert!(MaintenanceConfig::from_lookup(
            |n| (n == "GITACL_REPACK_HARD_PACKS").then(|| "40".to_string())
        )
        .is_err());
        assert!(MaintenanceConfig::from_lookup(
            |n| (n == "GITACL_REPACK_SOFT_PACKS").then(|| "x".to_string())
        )
        .is_err());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn below_soft_threshold_nothing_runs() {
        let (f, cfg) = fixture(5, "exit 7");
        let m = PackMaintenance::new(cfg);
        assert_eq!(m.maintain("a", &f.dir).await.unwrap(), None);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn push_in_progress_delays_the_repack() {
        let (f, cfg) = fixture(20, &repack_after("0"));
        let m = PackMaintenance::new(cfg);
        let push = m.enter("a", &f.dir, JoshOp::Write).await.unwrap();
        let (m2, dir) = (m.clone(), f.dir.clone());
        let repack = tokio::spawn(async move { m2.maintain("a", &dir).await });
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!repack.is_finished());
        assert_eq!(pack_count(&f.dir), 20);
        drop(push);
        let report = repack.await.unwrap().unwrap().unwrap();
        assert_eq!((report.packs_before, report.packs_after), (20, 1));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn repack_in_progress_delays_a_push_but_not_a_read() {
        let (f, cfg) = fixture(21, &repack_after("0.6"));
        let m = PackMaintenance::new(cfg);
        let (m2, dir) = (m.clone(), f.dir.clone());
        let repack = tokio::spawn(async move { m2.maintain("a", &dir).await });
        tokio::time::sleep(Duration::from_millis(150)).await;
        // Lecture sous le seuil dur : aucune attente.
        let t = Instant::now();
        let read = m.enter("a", &f.dir, JoshOp::Read).await.unwrap();
        assert!(
            t.elapsed() < Duration::from_millis(100),
            "{:?}",
            t.elapsed()
        );
        drop(read);
        // Push : attend la fin du regroupement.
        let t = Instant::now();
        let push = m.enter("a", &f.dir, JoshOp::Write).await.unwrap();
        assert!(
            t.elapsed() >= Duration::from_millis(250),
            "{:?}",
            t.elapsed()
        );
        assert_eq!(pack_count(&f.dir), 1);
        drop(push);
        assert!(repack.await.unwrap().unwrap().is_some());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn at_the_hard_threshold_a_read_waits_for_the_repack() {
        let (f, cfg) = fixture(28, &repack_after("0.5"));
        let m = PackMaintenance::new(cfg);
        let t = Instant::now();
        let read = m.enter("a", &f.dir, JoshOp::Read).await.unwrap();
        assert!(
            t.elapsed() >= Duration::from_millis(400),
            "{:?}",
            t.elapsed()
        );
        assert!(pack_count(&f.dir) < 28);
        drop(read);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn at_the_hard_threshold_a_failing_repack_gives_busy() {
        let (f, mut cfg) = fixture(28, "exit 1");
        cfg.gate_timeout = Duration::from_millis(400);
        let m = PackMaintenance::new(cfg);
        let t = Instant::now();
        assert!(m.enter("a", &f.dir, JoshOp::Read).await.is_err());
        assert!(t.elapsed() < Duration::from_secs(3));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn two_workspaces_do_not_block_each_other() {
        let (fa, cfg) = fixture(20, &repack_after("1"));
        let m = PackMaintenance::new(cfg);
        let (m2, dir) = (m.clone(), fa.dir.clone());
        let repack = tokio::spawn(async move { m2.maintain("a", &dir).await });
        tokio::time::sleep(Duration::from_millis(150)).await;
        let other = fa.root.join("autre");
        add_packs(&other, 3);
        let t = Instant::now();
        let push = m.enter("b", &other, JoshOp::Write).await.unwrap();
        assert!(
            t.elapsed() < Duration::from_millis(100),
            "{:?}",
            t.elapsed()
        );
        assert!(!repack.is_finished());
        drop(push);
        let _excl = m.exclusive("b").await;
        repack.await.unwrap().unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn git_failure_releases_the_lock() {
        let (f, cfg) = fixture(20, "echo erreur >&2\nexit 1");
        let m = PackMaintenance::new(cfg);
        assert!(m.maintain("a", &f.dir).await.is_err());
        let t = Instant::now();
        let push = m.enter("a", &f.dir, JoshOp::Write).await.unwrap();
        drop(push);
        let _x = m.exclusive("a").await;
        assert!(t.elapsed() < Duration::from_millis(200));
        // Pas de nouvel essai immédiat après un échec.
        drop(_x);
        assert_eq!(m.maintain("a", &f.dir).await.unwrap(), None);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn timeout_kills_git_and_releases_the_lock() {
        let (f, mut cfg) = fixture(20, "sleep 30");
        cfg.repack_timeout = Duration::from_millis(300);
        let m = PackMaintenance::new(cfg);
        let t = Instant::now();
        assert!(m.maintain("a", &f.dir).await.is_err());
        assert!(t.elapsed() < Duration::from_secs(5));
        let _x = m.exclusive("a").await;
    }
}
