//! `gitacl_gateway` : passerelle Git Smart HTTP devant josh-proxy (fetch filtré et push
//! contrôlé par identité), générique sur ses modules.
//!
//! Chaîne de traitement (plan §2.4) : routes fixes, chemin (`RepoPath`), identité, locataire,
//! bail josh et durcissement, droits, relais. Les binaires (`git-acl-gateway` pour l'image OSS,
//! ou tout autre assemblage) choisissent les modules et appellent [`serve`].

pub mod config;
pub mod limits;
pub mod pktline;
pub mod proxy;
pub mod push;
pub mod static_josh;

use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use gitacl_core::{AclStore, IdentityProvider, JoshRuntime, PolicyStore, TenantResolver};

pub use config::{GatewayConfig, DEFAULT_MAX_FILE_BYTES, DEFAULT_MAX_PUSH_BYTES};
pub use limits::LimitsConfig;
pub use proxy::App;
pub use static_josh::StaticJosh;

/// Les modules assemblés et la configuration commune.
pub struct Gateway<T, I, P, J> {
    pub cfg: GatewayConfig,
    pub tenants: T,
    pub identity: I,
    pub policy: AclStore<P>,
    pub josh: J,
    pub http: reqwest::Client,
}

/// Client HTTP vers josh : délais bornés, aucune redirection suivie (SEC-05, SEC-20).
pub fn http_client(cfg: &GatewayConfig) -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(5))
        .read_timeout(Duration::from_secs(cfg.limits.upstream_timeout_secs))
        .redirect(reqwest::redirect::Policy::none())
        .build()?)
}

/// Routeur de la passerelle : `/healthz` hors limite (sonde de vie), le reste sous la limite de
/// requêtes en cours (SEC-05).
pub fn router<T, I, P, J>(app: Arc<App<T, I, P, J>>) -> axum::Router
where
    T: TenantResolver + 'static,
    I: IdentityProvider + 'static,
    P: PolicyStore + 'static,
    J: JoshRuntime + 'static,
{
    let max = app.gw.cfg.limits.max_connections;
    let limited = axum::Router::new()
        .fallback(
            |axum::extract::State(app): axum::extract::State<Arc<App<T, I, P, J>>>,
             req: axum::http::Request<axum::body::Body>| async move {
                app.handle(req).await
            },
        )
        .layer(tower::limit::GlobalConcurrencyLimitLayer::new(max))
        .with_state(app);
    axum::Router::new()
        .route(
            "/healthz",
            axum::routing::get(|| async {
                (
                    [
                        (axum::http::header::CACHE_CONTROL, "no-store, private"),
                        (axum::http::header::VARY, "Authorization"),
                    ],
                    "ok\n",
                )
            }),
        )
        .merge(limited)
}

/// Écoute, sert, s'arrête proprement sur SIGINT et SIGTERM, puis appelle `josh.shutdown()`.
///
/// Avant d'écouter : dossier d'état privé (restes de pushs supprimés), durée maximale des
/// commandes `git`. Tâche de fond : vérification du durcissement de josh sur le dépôt fixe
/// rendu par `tenants.probe()` (mono-locataire), une sonde par seconde jusqu'au succès ; un
/// josh non durci arrête le processus (code 2). Sans dépôt fixe (SaaS), la vérification se fait
/// à la première utilisation de chaque josh.
pub async fn serve<T, I, P, J>(gw: Gateway<T, I, P, J>) -> Result<()>
where
    T: TenantResolver + 'static,
    I: IdentityProvider + 'static,
    P: PolicyStore + 'static,
    J: JoshRuntime + 'static,
{
    gw.cfg.prepare_state_dir()?;
    gitacl_core::gitcmd::set_timeout(gw.cfg.limits.git_timeout_secs);
    let listen = gw.cfg.listen;
    let app = Arc::new(App::new(gw));

    let probe = app.clone();
    tokio::spawn(async move { probe.hardening_probe().await });

    let listener = tokio::net::TcpListener::bind(listen).await?;
    tracing::info!(
        %listen,
        tenants = app.gw.tenants.name(),
        identity = app.gw.identity.name(),
        josh = app.gw.josh.name(),
        "git-acl prêt"
    );
    axum::serve(listener, router(app.clone()))
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    app.gw.josh.shutdown().await;
    Ok(())
}

/// Arrêt propre sur SIGTERM (conteneur) ou SIGINT (terminal).
async fn shutdown_signal() {
    let term = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term => {}
    }
    tracing::info!("arrêt demandé : fin des requêtes en cours");
}
