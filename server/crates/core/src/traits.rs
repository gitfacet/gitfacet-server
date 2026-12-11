//! Module interfaces (plan §2.2). Methods return `impl Future + Send`, with no trait objects:
//! wiring is done via generics.

use std::future::Future;

use anyhow::{bail, Result};

use crate::acl_store::{CommitRenames, RightsLogEntry};
use crate::types::{
    AuthenticatedIdentity, JoshError, JoshLease, JoshOp, ProtectedResourceMetadata, RepoSession,
    RequestTarget, Resolution, TenantContext, TenantError, UpstreamAccess, Verdict,
};

pub trait IdentityProvider: Send + Sync {
    /// Name written to logs (`dev`, `oidc`).
    fn name(&self) -> &'static str;
    /// Single question asked: who made this request?
    fn identify(&self, basic_user: &str, secret: &str) -> impl Future<Output = Verdict> + Send;
    /// Used by `/ready` (public keys loaded, etc.).
    fn is_ready(&self) -> impl Future<Output = bool> + Send;
    /// `public_origin`: public origin of the gateway. `None` → 404 (`dev` case).
    fn discovery(&self, public_origin: &str) -> Option<ProtectedResourceMetadata>;
}

pub trait TenantResolver: Send + Sync {
    /// Name written to logs (`single`, `saas`).
    fn name(&self) -> &'static str;
    /// Called AFTER authentication. Returns the repository and upstream access, or `Unknown`
    /// if the repo does not exist or this identity has no access to it (indistinguishable).
    fn resolve(
        &self,
        target: &RequestTarget<'_>,
        identity: &AuthenticatedIdentity,
    ) -> impl Future<Output = Result<Resolution, TenantError>> + Send;
    /// Upstream refused access (401 or 403) with the supplied credentials: evict cached token.
    fn upstream_denied(&self, tenant: &TenantContext) -> impl Future<Output = ()> + Send;
    /// For `/ready`. `Ok(Some(r))`: fixed repo to probe (single-tenant). `Ok(None)`: no fixed
    /// repo, the tenant source responds (SaaS).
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
    /// For `/ready`, without spawning a process.
    fn is_ready(&self) -> impl Future<Output = bool> + Send;
    /// Clean shutdown of everything the implementation spawned.
    fn shutdown(&self) -> impl Future<Output = ()> + Send;
}

/// Rules source (formerly `RulesSource`), taking the repository session as its first parameter.
/// The last five methods have default implementations (for mock test sources).
pub trait PolicyStore: Send + Sync {
    /// Original commit SHA (40 hex chars) at the tip of the served branch.
    fn head(&self, s: &RepoSession) -> impl Future<Output = Result<String>> + Send;

    /// Permission files at commit `head`: `(rights-view tree OID, files)`.
    fn rules_files(
        &self,
        s: &RepoSession,
        head: &str,
    ) -> impl Future<Output = Result<(String, Vec<(String, String)>)>> + Send;

    /// First-parent history of the rights view at commit `head`, newest to oldest, at most
    /// `limit` entries. Default: a single state, that of `head`.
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

    /// Permission files for a rights-view commit (already fetched by `rules_files`).
    fn rules_files_of(
        &self,
        s: &RepoSession,
        filtered: &str,
    ) -> impl Future<Output = Result<(String, Vec<(String, String)>)>> + Send {
        let _ = s;
        let filtered = filtered.to_string();
        async move { bail!("permission state {filtered} unreadable: history-less source") }
    }

    /// Commits of `main` starting from `from` (inclusive), following first parents, up to
    /// `limit`, each with its parents.
    fn first_parent_history(
        &self,
        s: &RepoSession,
        from: &str,
        limit: usize,
    ) -> impl Future<Output = Result<Vec<(String, Vec<String>)>>> + Send {
        let _ = (s, limit);
        let from = from.to_string();
        async move { bail!("history of {from} unreadable: history-less source") }
    }

    /// Commits of `main` starting from `from`, with their exact renames. Default: none.
    fn exact_renames_at(
        &self,
        s: &RepoSession,
        from: &str,
        limit: usize,
    ) -> impl Future<Output = Result<Vec<CommitRenames>>> + Send {
        let _ = (s, from, limit);
        async move { Ok(vec![]) }
    }

    /// All files on `main` at commit `head` (full paths), visible or hidden.
    fn all_paths_at(
        &self,
        s: &RepoSession,
        head: &str,
    ) -> impl Future<Output = Result<Vec<String>>> + Send {
        let _ = (s, head);
        async move { Ok(vec![]) }
    }
}
