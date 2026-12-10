//! `StaticJosh` : un josh fixe, joint par `GITACL_JOSH_URL`, pour l'image OSS.
//!
//! Entretien des paquets (#16) si `GITACL_JOSH_DIR` est défini (repli : ancien nom
//! `GITACL_JOSH_LOCAL_DIR`) : chaque bail prend une garde de [`PackMaintenance`] sur un espace de
//! travail unique, `static` (un seul dépôt interne de josh, quel que soit le dépôt servi).
//! Sans ce dossier (josh dans un autre conteneur), aucun entretien : un avertissement au
//! démarrage le rappelle.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;

use anyhow::{bail, Result};
use gitacl_core::maintenance::pack_count;
use gitacl_core::{
    JoshError, JoshLease, JoshOp, JoshRuntime, PackMaintenance, TenantContext, JOSH_HARDENED,
    JOSH_UNSAFE,
};

/// Adresse de josh par défaut (conteneur tout-en-un).
pub const DEFAULT_JOSH_URL: &str = "http://127.0.0.1:8000";
/// Espace de travail de l'entretien : un seul josh, un seul dépôt interne.
pub const STATIC_WORKSPACE: &str = "static";

pub struct StaticJosh {
    base_url: String,
    dir: Option<PathBuf>,
    hardening: Arc<AtomicU8>,
    maintenance: Arc<PackMaintenance>,
}

impl StaticJosh {
    pub fn from_env(maintenance: Arc<PackMaintenance>) -> Result<Self> {
        Self::from_lookup(maintenance, |n| std::env::var(n).ok())
    }

    pub fn from_lookup(
        maintenance: Arc<PackMaintenance>,
        get: impl Fn(&str) -> Option<String>,
    ) -> Result<Self> {
        let var = |n: &str| get(n).filter(|v| !v.trim().is_empty());
        let url = var("GITACL_JOSH_URL").unwrap_or_else(|| DEFAULT_JOSH_URL.into());
        let url = url.trim().trim_end_matches('/').to_string();
        if !(url.starts_with("http://") || url.starts_with("https://")) {
            bail!("GITACL_JOSH_URL invalide : {url:?} (adresse http:// ou https:// attendue)");
        }
        let dir = var("GITACL_JOSH_DIR")
            .or_else(|| var("GITACL_JOSH_LOCAL_DIR"))
            .map(PathBuf::from);
        match &dir {
            Some(d) => tracing::info!(
                josh_dir = %d.display(),
                soft = maintenance.config().soft_packs,
                hard = maintenance.config().hard_packs,
                "entretien automatique des paquets de josh actif"
            ),
            None => tracing::warn!(
                "GITACL_JOSH_DIR absent : aucun entretien des paquets de josh par la passerelle \
                 (josh externe : à entretenir à part)"
            ),
        }
        Ok(StaticJosh::new(url, dir, maintenance))
    }

    pub fn new(base_url: String, dir: Option<PathBuf>, maintenance: Arc<PackMaintenance>) -> Self {
        StaticJosh {
            base_url: base_url.trim_end_matches('/').to_string(),
            dir,
            hardening: Arc::new(AtomicU8::new(gitacl_core::JOSH_UNKNOWN)),
            maintenance,
        }
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn josh_dir(&self) -> Option<&std::path::Path> {
        self.dir.as_deref()
    }

    /// État du durcissement partagé par tous les baux.
    pub fn hardening(&self) -> Arc<AtomicU8> {
        self.hardening.clone()
    }
}

impl JoshRuntime for StaticJosh {
    fn name(&self) -> &'static str {
        "static"
    }

    async fn lease(&self, _tenant: &TenantContext, op: JoshOp) -> Result<JoshLease, JoshError> {
        if self.hardening.load(Ordering::SeqCst) == JOSH_UNSAFE {
            return Err(JoshError::Unavailable("josh-proxy non durci".into()));
        }
        let lease = JoshLease::new(self.base_url.clone(), self.hardening.clone());
        match &self.dir {
            None => Ok(lease),
            Some(dir) => {
                let guard = self
                    .maintenance
                    .enter(STATIC_WORKSPACE, dir, op)
                    .await
                    .map_err(|_| JoshError::Busy)?;
                Ok(lease.with_op(guard))
            }
        }
    }

    /// Prêt : durcissement vérifié, et dépôt interne sous le seuil dur de paquets.
    async fn is_ready(&self) -> bool {
        if self.hardening.load(Ordering::SeqCst) != JOSH_HARDENED {
            return false;
        }
        match &self.dir {
            Some(dir) => {
                let packs = pack_count(dir);
                if packs >= self.maintenance.config().hard_packs {
                    tracing::warn!(packs, "dépôt interne de josh trop fragmenté");
                    return false;
                }
                true
            }
            None => true,
        }
    }

    /// Rien à arrêter : josh est lancé par l'image (`entrypoint.sh`) ou à part.
    async fn shutdown(&self) {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use gitacl_core::MaintenanceConfig;

    fn lookup<'a>(vars: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |n| {
            vars.iter()
                .find(|(k, _)| *k == n)
                .map(|(_, v)| v.to_string())
        }
    }

    fn m() -> Arc<PackMaintenance> {
        PackMaintenance::new(MaintenanceConfig::default())
    }

    fn tenant() -> TenantContext {
        TenantContext {
            id: "default".into(),
            repo: "o/r".into(),
            branch: "main".into(),
        }
    }

    #[test]
    fn configuration() {
        let j = StaticJosh::from_lookup(m(), lookup(&[])).unwrap();
        assert_eq!(j.base_url(), DEFAULT_JOSH_URL);
        assert_eq!(j.josh_dir(), None);
        let j = StaticJosh::from_lookup(
            m(),
            lookup(&[
                ("GITACL_JOSH_URL", "http://josh:8000/"),
                ("GITACL_JOSH_LOCAL_DIR", "/ancien"),
            ]),
        )
        .unwrap();
        assert_eq!(j.base_url(), "http://josh:8000");
        assert_eq!(j.josh_dir(), Some(std::path::Path::new("/ancien")));
        let j = StaticJosh::from_lookup(
            m(),
            lookup(&[
                ("GITACL_JOSH_DIR", "/nouveau"),
                ("GITACL_JOSH_LOCAL_DIR", "/ancien"),
            ]),
        )
        .unwrap();
        assert_eq!(j.josh_dir(), Some(std::path::Path::new("/nouveau")));
        assert!(StaticJosh::from_lookup(m(), lookup(&[("GITACL_JOSH_URL", "file:///x")])).is_err());
    }

    #[tokio::test]
    async fn lease_and_readiness_follow_hardening() {
        let j = StaticJosh::new("http://j/".into(), None, m());
        assert!(!j.is_ready().await);
        let l = j.lease(&tenant(), JoshOp::Read).await.unwrap();
        assert_eq!(l.base_url, "http://j");
        l.hardening.store(JOSH_HARDENED, Ordering::SeqCst);
        assert!(j.is_ready().await);
        drop(l);
        j.hardening().store(JOSH_UNSAFE, Ordering::SeqCst);
        assert!(!j.is_ready().await);
        assert!(matches!(
            j.lease(&tenant(), JoshOp::Read).await,
            Err(JoshError::Unavailable(_))
        ));
    }

    #[tokio::test]
    async fn too_many_packs_is_not_ready() {
        let dir = std::env::temp_dir().join(format!("git-acl-sj-{}", std::process::id()));
        let packs = dir.join("overlay/objects/pack");
        std::fs::create_dir_all(&packs).unwrap();
        let j = StaticJosh::new("http://j".into(), Some(dir.clone()), m());
        j.hardening().store(JOSH_HARDENED, Ordering::SeqCst);
        assert!(j.is_ready().await);
        for i in 0..MaintenanceConfig::default().hard_packs {
            std::fs::write(packs.join(format!("pack-{i}.pack")), b"").unwrap();
        }
        assert!(!j.is_ready().await);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
