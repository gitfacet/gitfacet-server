//! `tenant-single` module: one served repository, `default` workspace.
//!
//! `GITACL_REPO` (fallback `GITHUB_REPO`), `GITACL_BRANCH` (default `main`). `resolve` returns
//! `Unknown` if the requested path differs from the configured repo (exact case-sensitive match),
//! otherwise requests upstream access from the `upstream-*` module.

use anyhow::{bail, Context, Result};
use gitacl_core::{
    valid_branch, AuthenticatedIdentity, RequestTarget, Resolution, TenantContext, TenantError,
    TenantResolver, UpstreamBackend,
};

/// Single workspace ID in single-tenant mode.
pub const DEFAULT_TENANT: &str = "default";

/// Extracts `o/r` from `o/r`, `o/r.git`, `https://github.com/o/r(.git)`, or `git@github.com:o/r.git`.
pub fn normalize_repo(raw: &str) -> String {
    let mut r = raw.trim();
    for prefix in ["https://", "http://"] {
        if let Some(rest) = r.strip_prefix(prefix) {
            r = rest.split_once('/').map_or("", |(_, path)| path);
        }
    }
    if let Some(rest) = r.strip_prefix("git@") {
        r = rest.split_once(':').map_or("", |(_, path)| path);
    }
    r.trim_matches('/').trim_end_matches(".git").to_string()
}

pub struct SingleTenantResolver<U> {
    tenant: TenantContext,
    upstream: U,
}

impl<U: UpstreamBackend> SingleTenantResolver<U> {
    pub fn from_env(upstream: U) -> Result<Self> {
        Self::from_lookup(upstream, |n| std::env::var(n).ok())
    }

    pub fn from_lookup(upstream: U, get: impl Fn(&str) -> Option<String>) -> Result<Self> {
        let var = |name: &str| get(name).filter(|v| !v.is_empty());
        let repo = var("GITACL_REPO")
            .or_else(|| var("GITHUB_REPO"))
            .context("GITACL_REPO (or GITHUB_REPO) is required (e.g. etdej/git-acl-demo)")?;
        let repo = normalize_repo(&repo);
        if repo.is_empty()
            || repo.contains(':')
            || repo.split('/').any(|s| s.is_empty() || s == "..")
        {
            bail!("invalid GITACL_REPO: {repo:?}");
        }
        let branch = var("GITACL_BRANCH").unwrap_or_else(|| "main".into());
        if !valid_branch(&branch) {
            bail!("invalid GITACL_BRANCH: {branch:?}");
        }
        if var("GITACL_ACL_TTL_SECS").is_some() {
            tracing::warn!(
                "GITACL_ACL_TTL_SECS is ignored: rules are read at the served commit, with no TTL"
            );
        }
        Ok(SingleTenantResolver {
            tenant: TenantContext {
                id: DEFAULT_TENANT.into(),
                repo,
                branch,
            },
            upstream,
        })
    }

    pub fn tenant(&self) -> &TenantContext {
        &self.tenant
    }

    pub fn upstream(&self) -> &U {
        &self.upstream
    }

    async fn resolution(&self) -> Result<Resolution, TenantError> {
        let upstream = self.upstream.access(&self.tenant).await.map_err(|e| {
            TenantError::Unavailable(format!("upstream access ({}): {e:#}", self.upstream.kind()))
        })?;
        Ok(Resolution {
            tenant: self.tenant.clone(),
            upstream,
        })
    }
}

impl<U: UpstreamBackend> TenantResolver for SingleTenantResolver<U> {
    fn name(&self) -> &'static str {
        "single"
    }

    async fn resolve(
        &self,
        target: &RequestTarget<'_>,
        _identity: &AuthenticatedIdentity,
    ) -> Result<Resolution, TenantError> {
        if target.repo_path.as_str() != self.tenant.repo {
            return Err(TenantError::Unknown);
        }
        self.resolution().await
    }

    async fn upstream_denied(&self, tenant: &TenantContext) {
        // Static token: nothing to evict. Alert is logged by the gateway.
        tracing::debug!(tenant = %tenant.id, "upstream access refused: static token, nothing to evict");
    }

    async fn probe(&self) -> Result<Option<Resolution>, TenantError> {
        self.resolution().await.map(Some)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gitacl_core::{RepoPath, UpstreamAccess};

    struct Fixed;
    impl UpstreamBackend for Fixed {
        fn kind(&self) -> &'static str {
            "test"
        }
        async fn access(&self, _t: &TenantContext) -> Result<UpstreamAccess> {
            Ok(UpstreamAccess {
                authorization: Some("Basic eA==".into()),
            })
        }
    }

    fn lookup<'a>(vars: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |n| {
            vars.iter()
                .find(|(k, _)| *k == n)
                .map(|(_, v)| v.to_string())
        }
    }

    fn who() -> AuthenticatedIdentity {
        AuthenticatedIdentity {
            person: "alice".into(),
            external_subject: "alice".into(),
            issuer: None,
            email: None,
        }
    }

    #[test]
    fn repo_is_mandatory_with_the_exact_message() {
        let e = SingleTenantResolver::from_lookup(Fixed, lookup(&[]))
            .err()
            .unwrap()
            .to_string();
        assert_eq!(
            e,
            "GITACL_REPO (or GITHUB_REPO) is required (e.g. etdej/git-acl-demo)"
        );
    }

    #[test]
    fn repo_from_github_repo() {
        for raw in [
            "o/r",
            "o/r.git",
            "https://github.com/o/r",
            "https://github.com/o/r.git",
            "git@github.com:o/r.git",
        ] {
            let r =
                SingleTenantResolver::from_lookup(Fixed, lookup(&[("GITHUB_REPO", raw)])).unwrap();
            assert_eq!(r.tenant().repo, "o/r", "{raw}");
        }
        let r = SingleTenantResolver::from_lookup(
            Fixed,
            lookup(&[("GITACL_REPO", "a/b"), ("GITHUB_REPO", "o/r")]),
        )
        .unwrap();
        assert_eq!(r.tenant().repo, "a/b");
        assert_eq!(r.tenant().id, "default");
        assert_eq!(r.tenant().branch, "main");
        for bad in ["https://github.com/", "o/../r"] {
            assert!(
                SingleTenantResolver::from_lookup(Fixed, lookup(&[("GITHUB_REPO", bad)])).is_err()
            );
        }
        assert!(SingleTenantResolver::from_lookup(
            Fixed,
            lookup(&[("GITACL_REPO", "o/r"), ("GITACL_BRANCH", "-x")])
        )
        .is_err());
    }

    #[tokio::test]
    async fn resolve_only_the_configured_repo() {
        let r =
            SingleTenantResolver::from_lookup(Fixed, lookup(&[("GITACL_REPO", "o/r")])).unwrap();
        let ok = RepoPath::parse("o/r").unwrap();
        let res = r
            .resolve(
                &RequestTarget {
                    host: "h",
                    repo_path: &ok,
                },
                &who(),
            )
            .await
            .unwrap();
        assert_eq!(res.tenant.repo, "o/r");
        assert_eq!(res.upstream.authorization.as_deref(), Some("Basic eA=="));
        for other in ["O/r", "o/other", "x/o/r"] {
            let p = RepoPath::parse(other).unwrap();
            assert!(matches!(
                r.resolve(
                    &RequestTarget {
                        host: "h",
                        repo_path: &p
                    },
                    &who()
                )
                .await,
                Err(TenantError::Unknown)
            ));
        }
        assert_eq!(r.probe().await.unwrap().unwrap().tenant.repo, "o/r");
        assert_eq!(r.name(), "single");
    }
}
