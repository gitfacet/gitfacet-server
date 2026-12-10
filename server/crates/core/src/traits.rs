//! Interfaces des modules (plan §2.2). Méthodes qui rendent `impl Future + Send`, sans objet
//! dynamique : l'assemblage se fait par types génériques.

use std::future::Future;

use anyhow::{bail, Result};

use crate::acl_store::{CommitRenames, RightsLogEntry};
use crate::types::{
    AuthenticatedIdentity, JoshError, JoshLease, JoshOp, ProtectedResourceMetadata, RepoSession,
    RequestTarget, Resolution, TenantContext, TenantError, UpstreamAccess, Verdict,
};

pub trait IdentityProvider: Send + Sync {
    /// Nom écrit dans le journal (`dev`, `oidc`).
    fn name(&self) -> &'static str;
    /// Seule question posée : qui a fait cette requête ?
    fn identify(&self, basic_user: &str, secret: &str) -> impl Future<Output = Verdict> + Send;
    /// Utilisé par `/ready` (clés publiques chargées, etc.).
    fn is_ready(&self) -> impl Future<Output = bool> + Send;
    /// `public_origin` : origine publique de la passerelle. `None` → 404 (cas de `dev`).
    fn discovery(&self, public_origin: &str) -> Option<ProtectedResourceMetadata>;
}

pub trait TenantResolver: Send + Sync {
    /// Nom écrit dans le journal (`single`, `saas`).
    fn name(&self) -> &'static str;
    /// Appelée APRÈS l'identification. Rend le dépôt et l'accès amont, ou `Unknown` si le dépôt
    /// n'existe pas ou si cette identité n'y a pas droit (indistinguables).
    fn resolve(
        &self,
        target: &RequestTarget<'_>,
        identity: &AuthenticatedIdentity,
    ) -> impl Future<Output = Result<Resolution, TenantError>> + Send;
    /// L'amont a refusé l'accès (401 ou 403) avec l'accès fourni : oublier tout jeton en cache.
    fn upstream_denied(&self, tenant: &TenantContext) -> impl Future<Output = ()> + Send;
    /// Pour `/ready`. `Ok(Some(r))` : un dépôt fixe à sonder (mono-locataire). `Ok(None)` : pas
    /// de dépôt fixe, la source des locataires répond (SaaS).
    fn probe(&self) -> impl Future<Output = Result<Option<Resolution>, TenantError>> + Send;
}

pub trait UpstreamBackend: Send + Sync {
    /// `github`, `local-git`.
    fn kind(&self) -> &'static str;
    fn access(&self, tenant: &TenantContext)
        -> impl Future<Output = Result<UpstreamAccess>> + Send;
}

pub trait JoshRuntime: Send + Sync {
    /// `static`, `pool`.
    fn name(&self) -> &'static str;
    fn lease(
        &self,
        tenant: &TenantContext,
        op: JoshOp,
    ) -> impl Future<Output = Result<JoshLease, JoshError>> + Send;
    /// Pour `/ready`, sans démarrer de processus.
    fn is_ready(&self) -> impl Future<Output = bool> + Send;
    /// Arrêt propre de tout ce que l'implémentation a lancé.
    fn shutdown(&self) -> impl Future<Output = ()> + Send;
}

/// Source des règles (ancien `RulesSource`), avec la session de dépôt en premier paramètre.
/// Les cinq dernières méthodes ont une implémentation par défaut (fausses sources des tests).
pub trait PolicyStore: Send + Sync {
    /// Identifiant d'origine (40 caractères) de la tête de la branche servie.
    fn head(&self, s: &RepoSession) -> impl Future<Output = Result<String>> + Send;

    /// Fichiers de droits au commit `head` : (arbre de la vue des droits, fichiers).
    fn rules_files(
        &self,
        s: &RepoSession,
        head: &str,
    ) -> impl Future<Output = Result<(String, Vec<(String, String)>)>> + Send;

    /// Historique de la vue des droits au commit `head`, par le premier parent, du plus récent
    /// au plus ancien, au plus `limit` entrées. Par défaut : un seul état, celui de `head`.
    fn rights_log(
        &self,
        s: &RepoSession,
        head: &str,
        limit: usize,
    ) -> impl Future<Output = Result<Vec<RightsLogEntry>>> + Send {
        let _ = (s, limit);
        let head = head.to_string();
        async move {
            Ok(vec![RightsLogEntry {
                filtered: String::new(),
                original: head,
                parents: vec![],
            }])
        }
    }

    /// Fichiers de droits d'un commit de la vue des droits (déjà récupéré par `rules_files`).
    fn rules_files_of(
        &self,
        s: &RepoSession,
        filtered: &str,
    ) -> impl Future<Output = Result<(String, Vec<(String, String)>)>> + Send {
        let _ = s;
        let filtered = filtered.to_string();
        async move { bail!("état des droits {filtered} illisible : source sans historique") }
    }

    /// Commits de `main` à partir de `from` (compris), par le premier parent, au plus `limit`,
    /// chacun avec ses parents.
    fn first_parent_history(
        &self,
        s: &RepoSession,
        from: &str,
        limit: usize,
    ) -> impl Future<Output = Result<Vec<(String, Vec<String>)>>> + Send {
        let _ = (s, limit);
        let from = from.to_string();
        async move { bail!("historique de {from} illisible : source sans historique") }
    }

    /// Commits de `main` à partir de `from`, avec leurs renommages exacts. Par défaut : aucun.
    fn exact_renames_at(
        &self,
        s: &RepoSession,
        from: &str,
        limit: usize,
    ) -> impl Future<Output = Result<Vec<CommitRenames>>> + Send {
        let _ = (s, from, limit);
        async move { Ok(vec![]) }
    }

    /// Tous les fichiers de `main` au commit `head` (chemins complets), visibles ou non.
    fn all_paths_at(
        &self,
        s: &RepoSession,
        head: &str,
    ) -> impl Future<Output = Result<Vec<String>>> + Send {
        let _ = (s, head);
        async move { Ok(vec![]) }
    }
}
