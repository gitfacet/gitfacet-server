//! Module `upstream-github` : jeton de service fixe, envoyé à GitHub en HTTP Basic.
//!
//! `GITACL_UPSTREAM_TOKEN` (repli `GITHUB_TOKEN`), utilisateur `GITACL_UPSTREAM_USER`
//! (défaut `x-access-token`, convention des jetons d'application GitHub). Sans jeton : aucun
//! en-tête (dépôt public). La valeur n'est jamais écrite au journal.

use anyhow::Result;
use base64::Engine;
use gitacl_core::{TenantContext, UpstreamAccess, UpstreamBackend};

/// Utilisateur HTTP Basic par défaut des jetons GitHub.
pub const DEFAULT_USER: &str = "x-access-token";

#[derive(Clone)]
pub struct GithubToken {
    authorization: Option<String>,
}

impl std::fmt::Debug for GithubToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let state = if self.authorization.is_some() {
            "<présent>"
        } else {
            "<absent>"
        };
        write!(f, "GithubToken {{ authorization: {state} }}")
    }
}

impl GithubToken {
    pub fn from_env() -> Result<Self> {
        Self::from_lookup(|n| std::env::var(n).ok())
    }

    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Self> {
        let var = |n: &str| get(n).filter(|v| !v.is_empty());
        let token = var("GITACL_UPSTREAM_TOKEN").or_else(|| var("GITHUB_TOKEN"));
        let authorization = token.map(|token| {
            let user = var("GITACL_UPSTREAM_USER").unwrap_or_else(|| DEFAULT_USER.into());
            basic(&user, &token)
        });
        Ok(GithubToken { authorization })
    }

    pub fn has_token(&self) -> bool {
        self.authorization.is_some()
    }
}

fn basic(user: &str, token: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{token}"))
    )
}

impl UpstreamBackend for GithubToken {
    fn kind(&self) -> &'static str {
        "github"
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
    async fn token_and_user() {
        let g = GithubToken::from_lookup(lookup(&[("GITHUB_TOKEN", "ghs_x")])).unwrap();
        let a = g.access(&tenant()).await.unwrap();
        assert_eq!(a.authorization, Some(basic("x-access-token", "ghs_x")));
        let g = GithubToken::from_lookup(lookup(&[
            ("GITHUB_TOKEN", "ghs_x"),
            ("GITACL_UPSTREAM_TOKEN", "t"),
            ("GITACL_UPSTREAM_USER", "svc"),
        ]))
        .unwrap();
        let a = g.access(&tenant()).await.unwrap();
        assert_eq!(a.authorization, Some(basic("svc", "t")));
        let g = GithubToken::from_lookup(lookup(&[("GITACL_UPSTREAM_USER", "svc")])).unwrap();
        assert_eq!(g.access(&tenant()).await.unwrap().authorization, None);
        assert_eq!(g.kind(), "github");
    }

    #[test]
    fn token_never_printed() {
        let g = GithubToken::from_lookup(lookup(&[("GITHUB_TOKEN", "SECRET-X")])).unwrap();
        let shown = format!("{g:?}");
        assert!(
            !shown.contains("SECRET") && !shown.contains("U0VDUkVU"),
            "{shown}"
        );
    }
}
