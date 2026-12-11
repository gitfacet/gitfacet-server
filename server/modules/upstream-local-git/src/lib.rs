//! `upstream-local-git` module: local Git server for test suites.
//!
//! Optional credentials, no GitHub defaults: `GITACL_UPSTREAM_USER` and `GITACL_UPSTREAM_TOKEN`.
//! Nothing set: no header. A token without a user is refused at startup (no guessed user).
//! The value is never logged.

use anyhow::{bail, Result};
use base64::Engine;
use gitacl_core::{TenantContext, UpstreamAccess, UpstreamBackend};

#[derive(Clone)]
pub struct LocalGit {
    authorization: Option<String>,
}

impl std::fmt::Debug for LocalGit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let state = if self.authorization.is_some() {
            "<present>"
        } else {
            "<absent>"
        };
        write!(f, "LocalGit {{ authorization: {state} }}")
    }
}

impl LocalGit {
    pub fn from_env() -> Result<Self> {
        Self::from_lookup(|n| std::env::var(n).ok())
    }

    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Self> {
        let var = |n: &str| get(n).filter(|v| !v.is_empty());
        let authorization = match (var("GITACL_UPSTREAM_USER"), var("GITACL_UPSTREAM_TOKEN")) {
            (None, None) => None,
            (None, Some(_)) => bail!(
                "invalid configuration: GITACL_UPSTREAM_TOKEN set without GITACL_UPSTREAM_USER \
                 (UPSTREAM_BACKEND=local-git has no default user)"
            ),
            (Some(user), token) => Some(format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD
                    .encode(format!("{user}:{}", token.unwrap_or_default()))
            )),
        };
        Ok(LocalGit { authorization })
    }
}

impl UpstreamBackend for LocalGit {
    fn kind(&self) -> &'static str {
        "local-git"
    }

    async fn access(&self, _tenant: &TenantContext) -> Result<UpstreamAccess> {
        Ok(UpstreamAccess {
            authorization: self.authorization.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lookup<'a>(vars: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |n| {
            vars.iter()
                .find(|(k, _)| *k == n)
                .map(|(_, v)| v.to_string())
        }
    }

    fn tenant() -> TenantContext {
        TenantContext {
            id: "default".into(),
            repo: "o/r".into(),
            branch: "main".into(),
        }
    }

    #[tokio::test]
    async fn optional_credentials_without_github_default() {
        let l = LocalGit::from_lookup(lookup(&[])).unwrap();
        assert_eq!(l.access(&tenant()).await.unwrap().authorization, None);
        // GITHUB_TOKEN is not read.
        let l = LocalGit::from_lookup(lookup(&[("GITHUB_TOKEN", "x")])).unwrap();
        assert_eq!(l.access(&tenant()).await.unwrap().authorization, None);
        assert!(LocalGit::from_lookup(lookup(&[("GITACL_UPSTREAM_TOKEN", "t")])).is_err());
        let l = LocalGit::from_lookup(lookup(&[
            ("GITACL_UPSTREAM_USER", "svc"),
            ("GITACL_UPSTREAM_TOKEN", "t"),
        ]))
        .unwrap();
        assert_eq!(
            l.access(&tenant()).await.unwrap().authorization.as_deref(),
            Some("Basic c3ZjOnQ=")
        );
        assert_eq!(l.kind(), "local-git");
        assert!(!format!("{l:?}").contains("c3Zj"));
    }
}
