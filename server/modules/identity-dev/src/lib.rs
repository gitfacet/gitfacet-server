//! Module `identity-dev` : l'identité est le nom d'utilisateur HTTP Basic, sans vérification.
//! Bancs seulement, jamais en production.
//!
//! `person` = nom d'utilisateur (contrôlé par `is_person_id`), `external_subject` = la même
//! chaîne. Sans vérification d'identité, seule une écoute de boucle locale est admise, sauf
//! `GITACL_DEV_ALLOW_REMOTE=1` (banc en conteneur, SEC-19).

use std::net::SocketAddr;

use anyhow::{bail, Result};
use gitacl_core::{
    is_person_id, AuthenticatedIdentity, IdentityProvider, ProtectedResourceMetadata, Verdict,
};

/// Variables du fournisseur OIDC : interdites avec `IDENTITY_PROVIDER=dev`.
pub const OIDC_VARS: &[&str] = &[
    "OIDC_ISSUER",
    "OIDC_AUDIENCES",
    "OIDC_ORG_ID",
    "OIDC_CLI_CLIENT_ID",
    "OIDC_CLI_CLIENT_SECRET",
    "OIDC_MAX_LIFETIME_SECS",
    "OIDC_ALLOW_ANY_VERIFIED_EMAIL",
    "OIDC_USER_CLAIM",
    "ORG_DOMAIN",
];

#[derive(Debug, Default, Clone, Copy)]
pub struct Dev;

impl Dev {
    pub fn new() -> Dev {
        Dev
    }

    /// Refuse la configuration si une variable OIDC est posée (`var` : `None` si absente ou vide).
    pub fn check_env(var: impl Fn(&str) -> Option<String>) -> Result<()> {
        let set: Vec<&str> = OIDC_VARS
            .iter()
            .copied()
            .filter(|v| var(v).is_some())
            .collect();
        if !set.is_empty() {
            bail!(
                "configuration invalide : variables OIDC_* interdites avec IDENTITY_PROVIDER=dev : {}",
                set.join(", ")
            );
        }
        Ok(())
    }

    /// SEC-19 : écoute de boucle locale seulement, sauf `allow_remote`
    /// (`GITACL_DEV_ALLOW_REMOTE=1`).
    pub fn check_listen(listen: SocketAddr, allow_remote: bool) -> Result<()> {
        if !listen.ip().is_loopback() && !allow_remote {
            bail!(
                "configuration invalide : IDENTITY_PROVIDER=dev écoute sur {listen} ; seule une adresse \
                 de boucle locale est admise (GITACL_DEV_ALLOW_REMOTE=1 pour un banc en conteneur)"
            );
        }
        Ok(())
    }
}

impl IdentityProvider for Dev {
    fn name(&self) -> &'static str {
        "dev"
    }

    async fn identify(&self, basic_user: &str, _secret: &str) -> Verdict {
        if is_person_id(basic_user) {
            Verdict::Person(AuthenticatedIdentity {
                person: basic_user.to_string(),
                external_subject: basic_user.to_string(),
            })
        } else {
            Verdict::Refused(format!(
                "identifiant invalide : {}",
                gitacl_core::loggable(basic_user, 200)
            ))
        }
    }

    async fn is_ready(&self) -> bool {
        true
    }

    fn discovery(&self, _public_origin: &str) -> Option<ProtectedResourceMetadata> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn basic_user_is_the_identity() {
        let d = Dev::new();
        assert_eq!(
            d.identify("claire", "x").await,
            Verdict::Person(AuthenticatedIdentity {
                person: "claire".into(),
                external_subject: "claire".into(),
            })
        );
        assert!(matches!(
            d.identify("Claire", "").await,
            Verdict::Refused(_)
        ));
        assert!(matches!(
            d.identify("agent-x", "").await,
            Verdict::Refused(_)
        ));
        assert!(d.is_ready().await);
        assert!(d.discovery("https://x").is_none());
    }

    #[test]
    fn remote_listen_needs_explicit_opt_in() {
        assert!(Dev::check_listen("127.0.0.1:8080".parse().unwrap(), false).is_ok());
        assert!(Dev::check_listen("[::1]:8080".parse().unwrap(), false).is_ok());
        assert!(Dev::check_listen("0.0.0.0:8080".parse().unwrap(), false).is_err());
        assert!(Dev::check_listen("0.0.0.0:8080".parse().unwrap(), true).is_ok());
    }

    #[test]
    fn oidc_variables_are_refused() {
        assert!(Dev::check_env(|_| None).is_ok());
        let e = Dev::check_env(|n| (n == "OIDC_MAX_LIFETIME_SECS").then(|| "3600".into()))
            .unwrap_err()
            .to_string();
        assert!(e.contains("OIDC_MAX_LIFETIME_SECS"), "{e}");
    }
}
