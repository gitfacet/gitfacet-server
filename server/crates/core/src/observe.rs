//! Timing hooks for phases that run inside the core and the modules (rules cache, view cache,
//! identity key cache), so the gateway can measure them without this crate or the modules
//! depending on a telemetry library.
//!
//! Privacy boundary: a probe carries only a closed enum and two instants. There is no way to
//! pass a string, a path, a ref name or any value derived from a repository through here.
//!
//! The gateway installs an [`Observer`] for the duration of one request with [`scope`]. Outside
//! such a scope (background tasks, tests, telemetry disabled) [`record`] is a no-op that costs
//! one task-local lookup.

use std::future::Future;
use std::sync::Arc;
use std::time::Instant;

/// Outcome of the signing-key lookup of the OIDC identity module.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyCache {
    /// Key already in memory.
    Hit,
    /// Unknown key, no refresh attempted (refresh cooldown).
    Miss,
    /// Unknown key, keys fetched again from the issuer.
    Refresh,
    /// No lookup: the token was refused before (malformed, wrong algorithm, no key id).
    Skipped,
}

/// Outcome of a lookup in an in-memory cache.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheUse {
    Hit,
    Miss,
}

/// A measured phase. Closed set: adding a variant is a code change reviewed with the
/// telemetry allowlist (`docs/observability.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Probe {
    /// `identity-oidc`: token verification, with the key cache outcome.
    IdentityVerify(KeyCache),
    /// `AclStore::rules_at`: rules at a commit.
    Rules(CacheUse),
    /// `AclStore::view_at`: an identity's view (filter and history bounds) at a commit.
    View(CacheUse),
}

/// Receives probes for the current request.
pub trait Observer: Send + Sync {
    fn observe(&self, probe: Probe, started: Instant, ended: Instant);
}

tokio::task_local! {
    static OBSERVER: Arc<dyn Observer>;
}

/// Runs `fut` with `observer` receiving every probe recorded by the same task.
pub async fn scope<F: Future>(observer: Arc<dyn Observer>, fut: F) -> F::Output {
    OBSERVER.scope(observer, fut).await
}

/// Records a phase that started at `started` and ends now. No-op outside [`scope`].
pub fn record(probe: Probe, started: Instant) {
    let _ = OBSERVER.try_with(|o| o.observe(probe, started, Instant::now()));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Default)]
    struct Seen(Mutex<Vec<Probe>>);
    impl Observer for Seen {
        fn observe(&self, probe: Probe, _: Instant, _: Instant) {
            self.0.lock().unwrap().push(probe);
        }
    }

    #[tokio::test]
    async fn records_only_inside_a_scope() {
        record(Probe::Rules(CacheUse::Hit), Instant::now());
        let seen = Arc::new(Seen::default());
        scope(seen.clone(), async {
            record(Probe::View(CacheUse::Miss), Instant::now());
        })
        .await;
        assert_eq!(*seen.0.lock().unwrap(), vec![Probe::View(CacheUse::Miss)]);
    }
}
