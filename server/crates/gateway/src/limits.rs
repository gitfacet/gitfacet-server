//! Resource limits (SEC-04, SEC-05, SEC-12, SEC-15) behind a small interface: each limit
//! receives a key (workspace then identity, SEC-10). Josh packfile maintenance lives in
//! `gitacl_core::maintenance` (#16).

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{bail, Result};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Settings read by `GatewayConfig` (`GITACL_*` variables).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LimitsConfig {
    /// Concurrent pushes processed (`GITACL_MAX_CONCURRENT_PUSHES`).
    pub max_concurrent_pushes: usize,
    /// Concurrent in-flight requests (`GITACL_MAX_CONNECTIONS`).
    pub max_connections: usize,
    /// Maximum duration of a `git` command (`GITACL_GIT_TIMEOUT_SECS`).
    pub git_timeout_secs: u64,
    /// Maximum inactivity on a josh call (`GITACL_UPSTREAM_TIMEOUT_SECS`).
    pub upstream_timeout_secs: u64,
    /// Pushes accepted per identity per minute (`GITACL_PUSHES_PER_MINUTE`).
    pub pushes_per_minute: usize,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        LimitsConfig {
            max_concurrent_pushes: 2,
            max_connections: 256,
            git_timeout_secs: gitacl_core::gitcmd::DEFAULT_GIT_TIMEOUT_SECS,
            upstream_timeout_secs: 60,
            pushes_per_minute: 6,
        }
    }
}

impl LimitsConfig {
    pub fn from_lookup(var: impl Fn(&str) -> Option<String>) -> Result<Self> {
        let d = LimitsConfig::default();
        let num = |name: &str, default: u64| -> Result<u64> {
            match var(name) {
                None => Ok(default),
                Some(v) => match v.trim().parse::<u64>() {
                    Ok(n) if n > 0 => Ok(n),
                    _ => bail!("invalid {name}: {v:?} (positive integer expected)"),
                },
            }
        };
        Ok(LimitsConfig {
            max_concurrent_pushes: num(
                "GITACL_MAX_CONCURRENT_PUSHES",
                d.max_concurrent_pushes as u64,
            )? as usize,
            max_connections: num("GITACL_MAX_CONNECTIONS", d.max_connections as u64)? as usize,
            git_timeout_secs: num("GITACL_GIT_TIMEOUT_SECS", d.git_timeout_secs)?,
            upstream_timeout_secs: num("GITACL_UPSTREAM_TIMEOUT_SECS", d.upstream_timeout_secs)?,
            pushes_per_minute: num("GITACL_PUSHES_PER_MINUTE", d.pushes_per_minute as u64)?
                as usize,
        })
    }
}

/// Maximum identities tracked by the rate limiter.
const RATE_KEYS: usize = 4096;
const RATE_WINDOW: Duration = Duration::from_secs(60);
/// Cache TTL for `/ready`.
pub const READY_TTL: Duration = Duration::from_secs(5);

pub struct Limits {
    pub cfg: LimitsConfig,
    pushes: Arc<Semaphore>,
    rate: Mutex<HashMap<String, VecDeque<Instant>>>,
    /// Last `/ready` success `(timestamp, repo, head)`; lock is held during the probe (one
    /// at a time).
    pub ready: tokio::sync::Mutex<Option<(Instant, gitacl_core::RepoKey, String)>>,
}

impl Limits {
    pub fn new(cfg: LimitsConfig) -> Self {
        Limits {
            cfg,
            pushes: Arc::new(Semaphore::new(cfg.max_concurrent_pushes)),
            rate: Mutex::new(HashMap::new()),
            ready: tokio::sync::Mutex::new(None),
        }
    }

    /// Non-blocking permit to process a push; `None` if too many pushes are in flight.
    pub fn try_push(&self) -> Option<OwnedSemaphorePermit> {
        self.pushes.clone().try_acquire_owned().ok()
    }

    /// Sliding one-minute window per key; `false`: limit reached (not recorded).
    pub fn allow_push(&self, key: &str) -> bool {
        self.allow_at(key, Instant::now())
    }

    fn allow_at(&self, key: &str, now: Instant) -> bool {
        let max = self.cfg.pushes_per_minute;
        let mut table = self.rate.lock().unwrap();
        if !table.contains_key(key) && table.len() >= RATE_KEYS {
            // Table full: drop keys with no recent push, else evict the oldest.
            table.retain(|_, q| {
                q.back()
                    .is_some_and(|t| now.duration_since(*t) < RATE_WINDOW)
            });
            if table.len() >= RATE_KEYS {
                let oldest = table
                    .iter()
                    .min_by_key(|(_, q)| q.back().copied())
                    .map(|(k, _)| k.clone());
                if let Some(k) = oldest {
                    table.remove(&k);
                }
            }
        }
        let q = table.entry(key.to_string()).or_default();
        while q
            .front()
            .is_some_and(|t| now.duration_since(*t) >= RATE_WINDOW)
        {
            q.pop_front();
        }
        if q.len() >= max {
            return false;
        }
        q.push_back(now);
        true
    }

    #[cfg(test)]
    fn tracked(&self) -> usize {
        self.rate.lock().unwrap().len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_parsing() {
        let d = LimitsConfig::from_lookup(|_| None).unwrap();
        assert_eq!(d, LimitsConfig::default());
        assert_eq!(d.max_concurrent_pushes, 2);
        assert_eq!(d.pushes_per_minute, 6);
        let c =
            LimitsConfig::from_lookup(|n| (n == "GITACL_PUSHES_PER_MINUTE").then(|| "3".into()))
                .unwrap();
        assert_eq!(c.pushes_per_minute, 3);
        assert!(LimitsConfig::from_lookup(|_| Some("0".into())).is_err());
        assert!(LimitsConfig::from_lookup(|_| Some("x".into())).is_err());
    }

    #[test]
    fn push_semaphore() {
        let l = Limits::new(LimitsConfig::default());
        let a = l.try_push().unwrap();
        let _b = l.try_push().unwrap();
        assert!(l.try_push().is_none());
        drop(a);
        assert!(l.try_push().is_some());
    }

    #[test]
    fn rate_is_per_key_and_sliding() {
        let l = Limits::new(LimitsConfig {
            pushes_per_minute: 2,
            ..LimitsConfig::default()
        });
        let t0 = Instant::now();
        assert!(l.allow_at("bob", t0));
        assert!(l.allow_at("bob", t0));
        assert!(!l.allow_at("bob", t0 + Duration::from_secs(10)));
        assert!(l.allow_at("alice", t0));
        assert!(l.allow_at("bob", t0 + Duration::from_secs(61)));
    }

    #[test]
    fn rate_table_is_bounded() {
        let l = Limits::new(LimitsConfig::default());
        let t0 = Instant::now();
        for i in 0..(RATE_KEYS + 50) {
            assert!(l.allow_at(&format!("u{i}"), t0));
        }
        assert!(l.tracked() <= RATE_KEYS);
    }
}
