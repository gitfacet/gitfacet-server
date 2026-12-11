//! `gitacl_gateway`: Git Smart HTTP gateway in front of josh-proxy (filtered fetch and
//! identity-controlled push), generic over its pluggable modules.
//!
//! Processing pipeline (plan §2.4): fixed routes, path (`RepoPath`), identity, tenant,
//! josh lease and hardening, permissions, relay. Binaries select the modules and call [`serve`].

pub mod config;
pub mod limits;
pub mod pktline;
pub mod proxy;
pub mod push;
pub mod static_josh;
pub mod telemetry;

use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use gitacl_core::{AclStore, IdentityProvider, JoshRuntime, PolicyStore, TenantResolver};

pub use config::{GatewayConfig, DEFAULT_MAX_FILE_BYTES, DEFAULT_MAX_PUSH_BYTES};
pub use limits::LimitsConfig;
pub use proxy::App;
pub use static_josh::StaticJosh;
pub use telemetry::Telemetry;

/// Assembled modules and shared configuration.
pub struct Gateway<T, I, P, J> {
    pub cfg: GatewayConfig,
    pub tenants: T,
    pub identity: I,
    pub policy: AclStore<P>,
    pub josh: J,
    pub http: reqwest::Client,
    /// Optional OpenTelemetry export ([`Telemetry::from_env`]); disabled by default.
    pub telemetry: Telemetry,
}

/// HTTP client to josh: bounded timeouts, no redirects followed (SEC-05, SEC-20).
pub fn http_client(cfg: &GatewayConfig) -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(5))
        .read_timeout(Duration::from_secs(cfg.limits.upstream_timeout_secs))
        .redirect(reqwest::redirect::Policy::none())
        .build()?)
}

/// Gateway router: `/healthz` exempt from limits (liveness probe), everything else under
/// the in-flight request limit (SEC-05). When telemetry is enabled, its middleware wraps the
/// limit, so that waiting for a slot is measured; it changes nothing a client sees.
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
                telemetry::admitted();
                app.handle(req).await
            },
        )
        .layer(tower::limit::GlobalConcurrencyLimitLayer::new(max))
        .with_state(app.clone());
    let limited = if app.gw.telemetry.is_enabled() {
        limited.layer(axum::middleware::from_fn_with_state(
            app.gw.telemetry.clone(),
            telemetry::middleware,
        ))
    } else {
        limited
    };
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

/// Listens, serves, shuts down gracefully on SIGINT and SIGTERM, then calls `josh.shutdown()`.
///
/// Before listening: prepares private state dir (removes push leftovers), configures max
/// duration of `git` commands. Background task: probes josh hardening on the fixed repository
/// returned by `tenants.probe()` (single-tenant), once per second until verified; an unhardened
/// josh aborts the process (exit code 2). Without a fixed repository, verification happens on
/// the first use of each josh instance.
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
        "git-acl ready"
    );
    axum::serve(listener, router(app.clone()))
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    app.gw.telemetry.shutdown().await;
    app.gw.josh.shutdown().await;
    Ok(())
}

/// Graceful shutdown on SIGTERM (container) or SIGINT (terminal).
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
    tracing::info!("shutdown requested: draining in-flight requests");
}
