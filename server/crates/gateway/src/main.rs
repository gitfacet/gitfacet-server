//! `git-acl-gateway` : binaire de l'image OSS. Seul endroit qui choisit les modules :
//! un dépôt (`tenant-single`), une identité (`identity-dev` ou `identity-oidc`), un accès amont
//! (`upstream-github` ou `upstream-local-git`), les règles lues par josh (`policy-josh`) et un
//! josh fixe ([`StaticJosh`]). Voir docs/architecture-modules.md et server/README.md.

#[cfg(not(any(feature = "identity-dev", feature = "identity-oidc")))]
compile_error!("au moins un module d'identité est requis : identity-dev ou identity-oidc");
#[cfg(not(any(feature = "upstream-github", feature = "upstream-local-git")))]
compile_error!(
    "au moins un module d'accès amont est requis : upstream-github ou upstream-local-git"
);

use anyhow::{bail, Result};
use gitacl_core::{
    AclStore, IdentityProvider, MaintenanceConfig, PackMaintenance, ProtectedResourceMetadata,
    TenantContext, UpstreamAccess, UpstreamBackend, Verdict,
};
use gitacl_gateway::{http_client, serve, Gateway, GatewayConfig, StaticJosh};
use gitacl_policy_josh::JoshPolicy;
use gitacl_tenant_single::SingleTenantResolver;

/// Identité choisie par `IDENTITY_PROVIDER` (`oidc` par défaut, `dev` pour les bancs).
enum AnyIdentity {
    #[cfg(feature = "identity-dev")]
    Dev(gitacl_identity_dev::Dev),
    #[cfg(feature = "identity-oidc")]
    Oidc(Box<gitacl_identity_oidc::Oidc>),
}

impl IdentityProvider for AnyIdentity {
    fn name(&self) -> &'static str {
        match self {
            #[cfg(feature = "identity-dev")]
            AnyIdentity::Dev(d) => d.name(),
            #[cfg(feature = "identity-oidc")]
            AnyIdentity::Oidc(o) => o.name(),
        }
    }

    async fn identify(&self, basic_user: &str, secret: &str) -> Verdict {
        match self {
            #[cfg(feature = "identity-dev")]
            AnyIdentity::Dev(d) => d.identify(basic_user, secret).await,
            #[cfg(feature = "identity-oidc")]
            AnyIdentity::Oidc(o) => o.identify(basic_user, secret).await,
        }
    }

    async fn is_ready(&self) -> bool {
        match self {
            #[cfg(feature = "identity-dev")]
            AnyIdentity::Dev(d) => d.is_ready().await,
            #[cfg(feature = "identity-oidc")]
            AnyIdentity::Oidc(o) => o.is_ready().await,
        }
    }

    fn discovery(&self, public_origin: &str) -> Option<ProtectedResourceMetadata> {
        match self {
            #[cfg(feature = "identity-dev")]
            AnyIdentity::Dev(d) => d.discovery(public_origin),
            #[cfg(feature = "identity-oidc")]
            AnyIdentity::Oidc(o) => o.discovery(public_origin),
        }
    }
}

/// Accès amont choisi par `UPSTREAM_BACKEND` (`github` par défaut, `local-git` pour les bancs).
enum AnyUpstream {
    #[cfg(feature = "upstream-github")]
    Github(gitacl_upstream_github::GithubToken),
    #[cfg(feature = "upstream-local-git")]
    LocalGit(gitacl_upstream_local_git::LocalGit),
}

impl UpstreamBackend for AnyUpstream {
    fn kind(&self) -> &'static str {
        match self {
            #[cfg(feature = "upstream-github")]
            AnyUpstream::Github(g) => g.kind(),
            #[cfg(feature = "upstream-local-git")]
            AnyUpstream::LocalGit(l) => l.kind(),
        }
    }

    async fn access(&self, tenant: &TenantContext) -> Result<UpstreamAccess> {
        match self {
            #[cfg(feature = "upstream-github")]
            AnyUpstream::Github(g) => g.access(tenant).await,
            #[cfg(feature = "upstream-local-git")]
            AnyUpstream::LocalGit(l) => l.access(tenant).await,
        }
    }
}

/// Variable posée et non vide.
fn var(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

#[allow(dead_code)] // inutilisée quand tous les modules sont présents
fn absent(module: &str) -> anyhow::Error {
    anyhow::anyhow!("module absent de cette image : {module}")
}

fn upstream_from_env() -> Result<AnyUpstream> {
    match var("UPSTREAM_BACKEND").as_deref() {
        None | Some("github") => {
            #[cfg(feature = "upstream-github")]
            return Ok(AnyUpstream::Github(
                gitacl_upstream_github::GithubToken::from_env()?,
            ));
            #[cfg(not(feature = "upstream-github"))]
            return Err(absent("upstream-github"));
        }
        Some("local-git") => {
            #[cfg(feature = "upstream-local-git")]
            return Ok(AnyUpstream::LocalGit(
                gitacl_upstream_local_git::LocalGit::from_env()?,
            ));
            #[cfg(not(feature = "upstream-local-git"))]
            return Err(absent("upstream-local-git"));
        }
        Some(_) => {
            bail!("configuration invalide : UPSTREAM_BACKEND doit valoir github ou local-git")
        }
    }
}

async fn identity_from_env(cfg: &mut GatewayConfig) -> Result<AnyIdentity> {
    match var("IDENTITY_PROVIDER").as_deref() {
        None | Some("oidc") => {
            #[cfg(feature = "identity-oidc")]
            {
                let oidc = gitacl_identity_oidc::Oidc::from_env()?;
                oidc.preload().await?;
                Ok(AnyIdentity::Oidc(Box::new(oidc)))
            }
            #[cfg(not(feature = "identity-oidc"))]
            {
                let _ = cfg;
                Err(absent("identity-oidc"))
            }
        }
        Some("dev") => {
            #[cfg(feature = "identity-dev")]
            {
                use gitacl_identity_dev::Dev;
                Dev::check_env(var)?;
                // SEC-19 : sans vérification d'identité, seule une écoute locale est admise.
                Dev::check_listen(
                    cfg.listen,
                    std::env::var("GITACL_DEV_ALLOW_REMOTE").as_deref() == Ok("1"),
                )?;
                // Bancs de développement : pas de limite de débit des pushs sauf demande explicite.
                if std::env::var_os("GITACL_PUSHES_PER_MINUTE").is_none() {
                    cfg.limits.pushes_per_minute = usize::MAX;
                }
                tracing::warn!(
                    "IDENTITY_PROVIDER=dev : l'identité est le nom d'utilisateur HTTP Basic, sans vérification. Jamais en production."
                );
                Ok(AnyIdentity::Dev(Dev::new()))
            }
            #[cfg(not(feature = "identity-dev"))]
            {
                let _ = cfg;
                Err(absent("identity-dev"))
            }
        }
        Some(_) => bail!("configuration invalide : IDENTITY_PROVIDER doit valoir oidc ou dev"),
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    // Ordre des contrôles : dépôt servi d'abord (message recherché par les bancs de l'image).
    let mut cfg = GatewayConfig::from_env()?;
    let upstream = upstream_from_env()?;
    let tenants = SingleTenantResolver::from_env(upstream)?;
    let identity = identity_from_env(&mut cfg).await?;

    let http = http_client(&cfg)?;
    let maintenance = PackMaintenance::new(MaintenanceConfig::from_env()?);
    let josh = StaticJosh::from_env(maintenance)?;
    let policy = AclStore::with_source(JoshPolicy::new(cfg.state_dir.clone(), http.clone()));
    tracing::info!(
        repo = %tenants.tenant().repo,
        branch = %tenants.tenant().branch,
        josh = %josh.base_url(),
        upstream = tenants.upstream().kind(),
        "modules assemblés"
    );
    serve(Gateway {
        cfg,
        tenants,
        identity,
        policy,
        josh,
        http,
    })
    .await
}
