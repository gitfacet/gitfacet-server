//! Tip of the served branch and access rules at a given commit, read through josh.
//!
//! For each request, the gateway reads the tip H (original commit SHA) once and then loads the
//! rules **at commit H**, via josh's URL pinned at H
//! (`…/<repo>.git@<H>:[::**/.permissions,::.org/].git`). A commit's rules never change: the
//! cache is keyed by H, without a TTL, and bounded in size. Invalid rules at H are a refusal
//! (503): never fall back to another commit's rules.
//!
//! History cutoff (design section 7): the history of permission states up to H is read from
//! josh alone. Josh's GraphQL endpoint returns, in a single query, the list of rights-view
//! commits with each one's original commit ID (the commit on `main` where permissions changed);
//! the content of each state comes from the local rules repo, populated by fetching the rights
//! view pinned at H, which brings its full history. The per-period filter is computed from it
//! (`acl::RightsHistory::view`). When it has boundaries, the gateway verifies via the same
//! interface that `main` is linear since the oldest boundary; otherwise 503. The result is
//! cached by `(H, identity)`.
//!
//! All caches are keyed by served repository ([`RepoKey`]) first: two workspaces at the same
//! commit have distinct entries. Maximum sizes remain global. The rules-loading lock is
//! per-repository (table bounded to [`LOADING_LOCKS_KEPT`] entries): a slow repository never
//! blocks others.

use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::Hash;
use std::sync::{Arc, Mutex};

use acl::{Acl, Move, PeriodError, RightsHistory, RightsState, View};
use anyhow::Result;

use crate::observe::{self, CacheUse, Probe};
use crate::traits::PolicyStore;
use crate::types::{RepoKey, RepoSession};

/// Number of commits whose rules are cached in memory.
const HEADS_KEPT: usize = 256;
/// Number of views `(head, identity)` cached in memory.
const VIEWS_KEPT: usize = 4096;
/// Number of heads whose rights history and linearity are cached in memory.
const HISTORIES_KEPT: usize = 64;
/// Previously parsed permission states, keyed by rights-view commit.
const STATES_KEPT: usize = 8192;
/// Limit on reading the rights history (number of permission changes). Beyond this, older
/// states are not read and nothing is visible before the oldest read state: narrower view,
/// never wider.
pub const MAX_RIGHTS_LOG: usize = 5000;
/// Commits read per query when walking `main` along first parents.
pub const CHAIN_PAGE: usize = 2000;
/// Maximum commits walked to verify linearity of a new head (excluding segments already
/// verified for an earlier head). Beyond this, an unreached boundary returns 503.
pub const MAX_CHAIN_WALK: usize = 200_000;
/// Commits read per query when searching for exact renames on `main`.
pub const RENAMES_PAGE: usize = 500;

/// Why a commit's rules are unavailable. In both cases: 503.
#[derive(Debug, Clone)]
pub enum RulesError {
    /// josh or git did not respond (not cached: retried on next request).
    Unavailable(String),
    /// Invalid permission files at commit `head` (cached: this commit will never change).
    Invalid { head: String, reason: String },
    /// Upstream refused the supplied credentials (josh returned 401 or 403; not cached):
    /// gateway responds 502 and notifies the tenant resolver.
    UpstreamDenied(u16),
}

/// Maps a policy-store error: recognizes upstream denial, otherwise "unavailable".
pub fn source_error(e: anyhow::Error) -> RulesError {
    match e
        .chain()
        .find_map(|c| c.downcast_ref::<crate::types::UpstreamDenied>())
    {
        Some(d) => RulesError::UpstreamDenied(d.0),
        None => RulesError::Unavailable(format!("{e:#}")),
    }
}

impl std::fmt::Display for RulesError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RulesError::Unavailable(e) => write!(f, "rules unreadable: {e}"),
            RulesError::UpstreamDenied(code) => {
                write!(
                    f,
                    "rules unreadable: upstream refused access (josh returned {code})"
                )
            }
            RulesError::Invalid { head, reason } => {
                write!(f, "invalid permission files at commit {head}: {reason}")
            }
        }
    }
}

/// A commit on `main` and its exact renames `(old_path, new_path)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitRenames {
    pub commit: String,
    pub parents: Vec<String>,
    pub renames: Vec<(String, String)>,
}

/// Pairs deleted and added files in a commit that share the same content hash: identical
/// filename first, then path order. Each path is used at most once.
pub fn pair_renames(
    deleted: &[(String, String)],
    added: &[(String, String)],
) -> Vec<(String, String)> {
    let base = |p: &str| p.rsplit('/').next().unwrap_or(p).to_string();
    let mut by_hash: std::collections::BTreeMap<&str, (Vec<&str>, Vec<&str>)> = Default::default();
    for (path, hash) in deleted {
        by_hash.entry(hash).or_default().0.push(path);
    }
    for (path, hash) in added {
        by_hash.entry(hash).or_default().1.push(path);
    }
    let mut out = Vec::new();
    for (_, (mut from, mut to)) in by_hash {
        from.sort();
        to.sort();
        let mut used_to = vec![false; to.len()];
        let mut left = Vec::new();
        for f in from {
            match (0..to.len()).find(|&i| !used_to[i] && base(to[i]) == base(f)) {
                Some(i) => {
                    used_to[i] = true;
                    out.push((f.to_string(), to[i].to_string()));
                }
                None => left.push(f),
            }
        }
        let mut rest = (0..to.len()).filter(|&i| !used_to[i]);
        for f in left {
            match rest.next() {
                Some(i) => out.push((f.to_string(), to[i].to_string())),
                None => break,
            }
        }
    }
    out.sort();
    out
}

/// A commit in the rights view and the original commit on `main` that produced it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RightsLogEntry {
    /// Commit ID in the rights view (`…@H:[::**/.permissions,::.org/]`).
    pub filtered: String,
    /// Original commit ID on `main`.
    pub original: String,
    /// Original parents (empty: first commit on `main`).
    pub parents: Vec<String>,
}

/// Why an identity's view cannot be served.
#[derive(Debug, Clone)]
pub enum ViewError {
    /// Tip rules or history unreadable, or rules invalid: 503.
    Rules(RulesError),
    /// Filter cannot be constructed (unrepresentable path, too long): 500 or 503.
    Period(PeriodError),
    /// Merge commit or boundary off `main`'s first-parent chain after the oldest boundary.
    NonLinear { periods: usize },
}

impl std::fmt::Display for ViewError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ViewError::Rules(e) => write!(f, "{e}"),
            ViewError::Period(e) => write!(f, "{e}"),
            ViewError::NonLinear { periods } => write!(
                f,
                "non-linear history on main after the oldest boundary ({periods} periods)"
            ),
        }
    }
}

/// Linear suffix of `main` below a head: rights commits reached along first parents without
/// crossing a merge (a merge that is itself a rights commit is included).
#[derive(Debug, Default)]
struct Chain {
    linear: HashSet<String>,
}

/// Small bounded map: evicts the oldest inserted entry when full.
pub struct Bounded<K, V> {
    max: usize,
    map: HashMap<K, V>,
    order: VecDeque<K>,
}

impl<K: Eq + Hash + Clone, V: Clone> Bounded<K, V> {
    pub fn new(max: usize) -> Self {
        Bounded {
            max,
            map: HashMap::new(),
            order: VecDeque::new(),
        }
    }
    pub fn get(&self, k: &K) -> Option<V> {
        self.map.get(k).cloned()
    }
    pub fn insert(&mut self, k: K, v: V) {
        if self.map.insert(k.clone(), v).is_none() {
            self.order.push_back(k);
            while self.order.len() > self.max {
                if let Some(old) = self.order.pop_front() {
                    self.map.remove(&old);
                }
            }
        }
    }
    pub fn len(&self) -> usize {
        self.map.len()
    }
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
    pub fn remove(&mut self, k: &K) -> Option<V> {
        let v = self.map.remove(k)?;
        self.order.retain(|o| o != k);
        Some(v)
    }
}

type Rules = Result<Arc<Acl>, RulesError>;

/// View for an identity at a head: filter and boundaries, no access, or refusal.
type ViewResult = Result<Option<View>, ViewError>;

/// Maximum per-repository loading locks retained.
pub const LOADING_LOCKS_KEPT: usize = 1024;

/// Cached permission state (`None`: invalid files).
type StateEntry = Option<Arc<Acl>>;

pub struct AclStore<P> {
    source: P,
    /// Rules by `(repo, commit H)` (valid or invalid; never transient read errors).
    by_head: Mutex<Bounded<(RepoKey, String), Rules>>,
    /// Already-parsed rules by `(repo, rights-view tree)`: commits not touching permissions
    /// avoid re-parsing.
    by_tree: Mutex<Bounded<(RepoKey, String), Rules>>,
    /// Single concurrent rules load per repository (shared local repo).
    loading: Mutex<Bounded<RepoKey, Arc<tokio::sync::Mutex<()>>>>,
    /// View by `(repo, head, identity)`; never transient read errors.
    views: Mutex<Bounded<(RepoKey, String, String), ViewResult>>,
    /// History of permission states by `(repo, head)`.
    histories: Mutex<Bounded<(RepoKey, String), Arc<RightsHistory>>>,
    /// Permission state by `(repo, rights-view commit)` (`None`: invalid).
    states: Mutex<Bounded<(RepoKey, String), StateEntry>>,
    /// Linear suffix of `main` by `(repo, head)`.
    chains: Mutex<Bounded<(RepoKey, String), Arc<Chain>>>,
    /// Read limits (module defaults; lowered by tests).
    pub limits: Limits,
}

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub rights_log: usize,
    pub chain_page: usize,
    pub chain_walk: usize,
    /// Maximum wait for the rules loading lock (SEC-05): past this, 503.
    pub loading_wait: std::time::Duration,
}

/// Default max wait on the loading lock: one git command plus margin.
pub const LOADING_WAIT: std::time::Duration = std::time::Duration::from_secs(150);

impl<P: PolicyStore> AclStore<P> {
    pub fn new(source: P) -> Self {
        Self::with_source(source)
    }

    pub fn with_source(source: P) -> Self {
        AclStore {
            source,
            by_head: Mutex::new(Bounded::new(HEADS_KEPT)),
            by_tree: Mutex::new(Bounded::new(HEADS_KEPT)),
            loading: Mutex::new(Bounded::new(LOADING_LOCKS_KEPT)),
            views: Mutex::new(Bounded::new(VIEWS_KEPT)),
            histories: Mutex::new(Bounded::new(HISTORIES_KEPT)),
            states: Mutex::new(Bounded::new(STATES_KEPT)),
            chains: Mutex::new(Bounded::new(HISTORIES_KEPT)),
            limits: Limits {
                rights_log: MAX_RIGHTS_LOG,
                chain_page: CHAIN_PAGE,
                chain_walk: MAX_CHAIN_WALK,
                loading_wait: LOADING_WAIT,
            },
        }
    }

    /// The rules source (`policy-*` module).
    pub fn source(&self) -> &P {
        &self.source
    }

    /// Repository loading lock, waited for at most `loading_wait` (never unbounded).
    async fn lock_loading(
        &self,
        key: &RepoKey,
    ) -> Result<tokio::sync::OwnedMutexGuard<()>, RulesError> {
        let lock = {
            let mut table = self.loading.lock().unwrap();
            match table.get(key) {
                Some(l) => l,
                None => {
                    let l = Arc::new(tokio::sync::Mutex::new(()));
                    table.insert(key.clone(), l.clone());
                    l
                }
            }
        };
        tokio::time::timeout(self.limits.loading_wait, lock.lock_owned())
            .await
            .map_err(|_| RulesError::Unavailable("rules loading timed out".into()))
    }

    /// Current branch tip, read through josh on every call.
    pub async fn head(&self, s: &RepoSession) -> Result<String, RulesError> {
        self.source.head(s).await.map_err(source_error)
    }

    /// Rules at commit `head`.
    pub async fn rules_at(&self, s: &RepoSession, head: &str) -> Rules {
        let started = std::time::Instant::now();
        let repo = s.cache_key();
        let hkey = (repo.clone(), head.to_string());
        if let Some(r) = self.by_head.lock().unwrap().get(&hkey) {
            observe::record(Probe::Rules(CacheUse::Hit), started);
            return r;
        }
        let rules = self.load_rules(s, head, repo, hkey).await;
        observe::record(Probe::Rules(CacheUse::Miss), started);
        rules
    }

    /// Cache miss of [`Self::rules_at`]: load under the per-repository lock.
    async fn load_rules(
        &self,
        s: &RepoSession,
        head: &str,
        repo: RepoKey,
        hkey: (RepoKey, String),
    ) -> Rules {
        let _guard = self.lock_loading(&repo).await?;
        if let Some(r) = self.by_head.lock().unwrap().get(&hkey) {
            return r;
        }
        let (tree, files) = self
            .source
            .rules_files(s, head)
            .await
            .map_err(source_error)?;
        let tkey = (repo.clone(), tree.clone());
        let known = self.by_tree.lock().unwrap().get(&tkey);
        let rules = match known {
            Some(r) => match r {
                Ok(acl) => Ok(acl),
                Err(RulesError::Invalid { reason, .. }) => Err(RulesError::Invalid {
                    head: head.to_string(),
                    reason,
                }),
                Err(e) => Err(e),
            },
            None => {
                let parsed = Acl::from_files(files.iter().map(|(p, t)| (p.as_str(), t.as_str())));
                let r = match parsed {
                    Ok(acl) => {
                        tracing::info!(tenant = %s.tenant.id, %head, %tree, files = files.len(), "rules loaded");
                        Ok(Arc::new(acl))
                    }
                    Err(e) => Err(RulesError::Invalid {
                        head: head.to_string(),
                        reason: e.to_string(),
                    }),
                };
                self.by_tree.lock().unwrap().insert(tkey, r.clone());
                r
            }
        };
        if let Err(e) = &rules {
            tracing::error!(tenant = %s.tenant.id, "{e}; service refused (503) while head carries these rules");
        }
        self.by_head.lock().unwrap().insert(hkey, rules.clone());
        rules
    }
}

impl<P: PolicyStore> AclStore<P> {
    /// View of `user` at commit `head`: per-period filter, or `None` if nothing is visible.
    pub async fn view_at(
        &self,
        s: &RepoSession,
        head: &str,
        user: &str,
    ) -> Result<Option<View>, ViewError> {
        let started = std::time::Instant::now();
        let key = (s.cache_key(), head.to_string(), user.to_string());
        if let Some(v) = self.views.lock().unwrap().get(&key) {
            observe::record(Probe::View(CacheUse::Hit), started);
            return v;
        }
        let r = self.compute_view(s, head, user).await;
        observe::record(Probe::View(CacheUse::Miss), started);
        let keep = !matches!(
            r,
            Err(ViewError::Rules(
                RulesError::Unavailable(_) | RulesError::UpstreamDenied(_)
            ))
        );
        if keep {
            self.views.lock().unwrap().insert(key, r.clone());
        }
        r
    }

    async fn compute_view(
        &self,
        s: &RepoSession,
        head: &str,
        user: &str,
    ) -> Result<Option<View>, ViewError> {
        let acl = self.rules_at(s, head).await.map_err(ViewError::Rules)?;
        let history = self
            .history_at(s, head, acl)
            .await
            .map_err(ViewError::Rules)?;
        let view = history.view(user).map_err(ViewError::Period)?;
        if let Some(v) = &view {
            if !v.bounds.is_empty() {
                // Possible boundaries: permission-state commits and move commits.
                let rights: HashSet<String> = history
                    .states
                    .iter()
                    .map(|s| s.commit.clone())
                    .chain(history.moves.iter().map(|m| m.commit.clone()))
                    .collect();
                let chain = self
                    .chain_at(s, head, &rights)
                    .await
                    .map_err(ViewError::Rules)?;
                if !v.bounds.iter().all(|b| chain.linear.contains(b)) {
                    return Err(ViewError::NonLinear {
                        periods: v.bounds.len() + 1,
                    });
                }
            }
        }
        Ok(view)
    }

    /// History of permission states on `main` up to `head` (whose state is `acl`).
    async fn history_at(
        &self,
        s: &RepoSession,
        head: &str,
        acl: Arc<Acl>,
    ) -> Result<Arc<RightsHistory>, RulesError> {
        let repo = s.cache_key();
        let hkey = (repo.clone(), head.to_string());
        if let Some(h) = self.histories.lock().unwrap().get(&hkey) {
            return Ok(h);
        }
        let unavailable = source_error;
        let mut log = self
            .source
            .rights_log(s, head, self.limits.rights_log + 1)
            .await
            .map_err(unavailable)?;
        let truncated = log.len() > self.limits.rights_log;
        if truncated {
            log.truncate(self.limits.rights_log);
            tracing::error!(
                %head,
                limit = self.limits.rights_log,
                "rights history truncated: nothing is visible before the oldest read state"
            );
        }
        let history = if log.is_empty() {
            // No permission files in history: single state, that of the tip.
            RightsHistory::single(head, acl)
        } else {
            let _guard = self.lock_loading(&repo).await?;
            let mut states = Vec::with_capacity(log.len());
            for (i, e) in log.iter().enumerate() {
                let state = if i == 0 {
                    // The most recent state of the rights view is the tip's state.
                    Some(acl.clone())
                } else {
                    self.state_of(s, &e.filtered).await.map_err(unavailable)?
                };
                states.push(RightsState {
                    commit: e.original.clone(),
                    acl: state,
                });
            }
            states.reverse();
            let from_root = !truncated && log.last().is_some_and(|e| e.parents.is_empty());
            let moves = self.moves_at(s, head, &states).await?;
            RightsHistory {
                states,
                from_root,
                moves,
            }
        };
        let history = Arc::new(history);
        self.histories.lock().unwrap().insert(hkey, history.clone());
        Ok(history)
    }

    /// Exact renames on `main` from the first read state up to `head`, oldest to newest,
    /// each tagged with the index of the effective permission state. Walking stops at the
    /// first state's commit, the root commit of `main`, or a merge (past a merge, no boundary
    /// is allowed: `chain_at`). Too long: 503, never a wider view.
    async fn moves_at(
        &self,
        s: &RepoSession,
        head: &str,
        states: &[RightsState],
    ) -> Result<Vec<Move>, RulesError> {
        let unavailable = source_error;
        let Some(mut idx) = states.len().checked_sub(1) else {
            return Ok(vec![]);
        };
        let mut moves = Vec::new();
        let mut cur = head.to_string();
        let mut walked = 0usize;
        'walk: loop {
            let page = self
                .source
                .exact_renames_at(s, &cur, RENAMES_PAGE)
                .await
                .map_err(unavailable)?;
            if page.is_empty() {
                break;
            }
            if page[0].commit != cur {
                return Err(RulesError::Unavailable(format!(
                    "inconsistent main history at {cur}"
                )));
            }
            let mut next = None;
            for (i, c) in page.iter().enumerate() {
                if i > 0 && Some(&c.commit) != page[i - 1].parents.first() {
                    return Err(RulesError::Unavailable(format!(
                        "inconsistent main history after {}",
                        page[i - 1].commit
                    )));
                }
                if c.parents.len() > 1 {
                    if !c.renames.is_empty() || idx > 0 {
                        tracing::warn!(commit = %c.commit, "merge on main: earlier moves ignored");
                    }
                    break 'walk;
                }
                for (from, to) in &c.renames {
                    moves.push(Move {
                        commit: c.commit.clone(),
                        state: idx,
                        from: from.clone(),
                        to: to.clone(),
                    });
                }
                walked += 1;
                if c.commit == states[idx].commit {
                    if idx == 0 {
                        break 'walk;
                    }
                    idx -= 1;
                }
                if c.parents.is_empty() {
                    break 'walk;
                }
                if walked >= self.limits.chain_walk {
                    return Err(RulesError::Unavailable(format!(
                        "move scan aborted after {walked} commits"
                    )));
                }
                next = Some(c.parents[0].clone());
            }
            match next {
                Some(n) if page.len() >= RENAMES_PAGE => cur = n,
                _ => break,
            }
        }
        moves.reverse();
        Ok(moves)
    }

    /// Permission files at commit `head`: path → text.
    pub async fn rights_files_at(
        &self,
        s: &RepoSession,
        head: &str,
    ) -> Result<std::collections::BTreeMap<String, String>, RulesError> {
        let _guard = self.lock_loading(&s.cache_key()).await?;
        let (_, files) = self
            .source
            .rules_files(s, head)
            .await
            .map_err(source_error)?;
        Ok(files.into_iter().collect())
    }

    /// All files on `main` at commit `head`.
    pub async fn all_paths_at(
        &self,
        s: &RepoSession,
        head: &str,
    ) -> Result<Vec<String>, RulesError> {
        self.source
            .all_paths_at(s, head)
            .await
            .map_err(source_error)
    }

    /// Permission state for a rights-view commit (`None`: invalid files).
    async fn state_of(&self, s: &RepoSession, filtered: &str) -> Result<Option<Arc<Acl>>> {
        let repo = s.cache_key();
        let skey = (repo.clone(), filtered.to_string());
        if let Some(st) = self.states.lock().unwrap().get(&skey) {
            return Ok(st);
        }
        let (tree, files) = self.source.rules_files_of(s, filtered).await?;
        let known = self.by_tree.lock().unwrap().get(&(repo, tree));
        let state = match known {
            Some(Ok(acl)) => Some(acl),
            Some(Err(_)) => None,
            None => match Acl::from_files(files.iter().map(|(p, t)| (p.as_str(), t.as_str()))) {
                Ok(acl) => Some(Arc::new(acl)),
                Err(e) => {
                    tracing::warn!(%filtered, "invalid permission state in history (rule D12): {e}");
                    None
                }
            },
        };
        self.states.lock().unwrap().insert(skey, state.clone());
        Ok(state)
    }

    /// Rights commits reached from `head` along first parents without crossing a merge.
    /// Reuses the segment already verified for an earlier head.
    async fn chain_at(
        &self,
        s: &RepoSession,
        head: &str,
        rights: &HashSet<String>,
    ) -> Result<Arc<Chain>, RulesError> {
        let repo = s.cache_key();
        if let Some(c) = self
            .chains
            .lock()
            .unwrap()
            .get(&(repo.clone(), head.to_string()))
        {
            return Ok(c);
        }
        let unavailable = source_error;
        let mut linear = HashSet::new();
        let mut cur = head.to_string();
        let mut walked = 0usize;
        'walk: loop {
            let page = self
                .source
                .first_parent_history(s, &cur, self.limits.chain_page)
                .await
                .map_err(unavailable)?;
            if page.first().map(|(c, _)| c.as_str()) != Some(cur.as_str()) {
                return Err(RulesError::Unavailable(format!(
                    "inconsistent main history at {cur}"
                )));
            }
            let mut next = None;
            for (i, (commit, parents)) in page.iter().enumerate() {
                if i > 0 && Some(commit) != page[i - 1].1.first() {
                    return Err(RulesError::Unavailable(format!(
                        "inconsistent main history after {}",
                        page[i - 1].0
                    )));
                }
                if commit != head {
                    let known = self
                        .chains
                        .lock()
                        .unwrap()
                        .get(&(repo.clone(), commit.clone()));
                    if let Some(known) = known {
                        linear.extend(known.linear.iter().cloned());
                        break 'walk;
                    }
                }
                if rights.contains(commit) {
                    linear.insert(commit.clone());
                }
                walked += 1;
                if parents.len() != 1 || linear.len() == rights.len() {
                    break 'walk;
                }
                if walked >= self.limits.chain_walk {
                    tracing::error!(%head, limit = self.limits.chain_walk, "main history walk aborted");
                    break 'walk;
                }
                next = Some(parents[0].clone());
            }
            match next {
                Some(n) if page.len() >= self.limits.chain_page => cur = n,
                // Incomplete page without root or merge: josh returned nothing further.
                _ => break,
            }
        }
        let chain = Arc::new(Chain { linear });
        self.chains
            .lock()
            .unwrap()
            .insert((repo, head.to_string()), chain.clone());
        Ok(chain)
    }
}

/// Full commit ID (40 lowercase hexadecimal characters).
pub fn is_commit_id(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{JoshLease, TenantContext, UpstreamAccess};
    use anyhow::{bail, Context};
    use std::sync::atomic::{AtomicUsize, Ordering};

    const H1: &str = "1111111111111111111111111111111111111111";
    const H2: &str = "2222222222222222222222222222222222222222";
    const H3: &str = "3333333333333333333333333333333333333333";
    const H4: &str = "4444444444444444444444444444444444444444";

    const USERS: &str = "version: 2\nusers:\n  etienne:\n    admin: true\n    email: etienne@acme.test\n  alice:\n    email: alice@acme.test\n  bob:\n    email: bob@acme.test\n  claire:\n    email: claire@acme.test\n";
    const RH: &str = "version: 1\nmembers:\n  - claire\n";
    const ROOT_OPEN: &str = "version: 2\ngrants:\n  \"@rh\": read\n";
    const RH_OPEN: &str = "version: 2\ngrants:\n  \"@rh\": write\n";
    const RH_CLOSED: &str = "version: 2\ninherit: false\ngrants:\n  etienne: admin\n";
    const INVALID: &str = "version: 2\ngrants:\n  \"@rh\": write\ndeny:\n  bob: read\n";

    type Files = Vec<(String, String)>;

    fn session(id: &str) -> RepoSession {
        RepoSession {
            tenant: TenantContext {
                id: id.into(),
                repo: "private/depot".into(),
                branch: "main".into(),
            },
            upstream: UpstreamAccess::default(),
            josh: JoshLease::new("http://josh.invalid".into(), Arc::default()),
        }
    }

    fn sess() -> RepoSession {
        session("default")
    }

    /// Fake source: a map of commit → permission files, and a movable head.
    struct Fake {
        head: Mutex<String>,
        commits: HashMap<&'static str, (&'static str, Files)>,
        reads: AtomicUsize,
        fail: Mutex<bool>,
    }

    fn files(rh: &str) -> Vec<(String, String)> {
        vec![
            (".org/users.yaml".into(), USERS.into()),
            (".org/groups/rh.yaml".into(), RH.into()),
            (".permissions".into(), ROOT_OPEN.into()),
            ("rh/.permissions".into(), rh.into()),
        ]
    }

    fn fake() -> Fake {
        let mut commits = HashMap::new();
        commits.insert(H1, ("t-open", files(RH_OPEN)));
        // H2: same rights tree as H1 (commit that does not touch permissions).
        commits.insert(H2, ("t-open", files(RH_OPEN)));
        // H3: an invalid permission file, with rh/ closed in the same commit.
        let mut bad = files(RH_CLOSED);
        bad.push(("dev/.permissions".into(), INVALID.into()));
        commits.insert(H3, ("t-bad", bad));
        commits.insert(H4, ("t-closed", files(RH_CLOSED)));
        Fake {
            head: Mutex::new(H1.into()),
            commits,
            reads: AtomicUsize::new(0),
            fail: Mutex::new(false),
        }
    }

    impl PolicyStore for Fake {
        async fn head(&self, _s: &RepoSession) -> Result<String> {
            Ok(self.head.lock().unwrap().clone())
        }
        async fn rules_files(
            &self,
            _s: &RepoSession,
            head: &str,
        ) -> Result<(String, Vec<(String, String)>)> {
            if *self.fail.lock().unwrap() {
                bail!("josh unreachable");
            }
            self.reads.fetch_add(1, Ordering::SeqCst);
            let (tree, files) = self.commits.get(head).context("unknown commit")?;
            Ok((tree.to_string(), files.clone()))
        }
    }

    fn sees_rh(acl: &Acl) -> bool {
        acl.dir_role("claire", "rh").is_some()
    }

    #[tokio::test]
    async fn rules_are_read_once_per_commit() {
        let store = AclStore::with_source(fake());
        let a = store.rules_at(&sess(), H1).await.unwrap();
        let b = store.rules_at(&sess(), H1).await.unwrap();
        assert!(Arc::ptr_eq(&a, &b));
        assert_eq!(store.source().reads.load(Ordering::SeqCst), 1);
        // Same rights tree at H2: one josh read, but the same rules instance.
        let c = store.rules_at(&sess(), H2).await.unwrap();
        assert!(Arc::ptr_eq(&a, &c));
        assert_eq!(store.source().reads.load(Ordering::SeqCst), 2);
        // No TTL: H1 stays cached even after other commits.
        store.rules_at(&sess(), H4).await.unwrap();
        store.rules_at(&sess(), H1).await.unwrap();
        assert_eq!(store.source().reads.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn rules_follow_the_commit_not_the_clock() {
        let store = AclStore::with_source(fake());
        assert!(sees_rh(&store.rules_at(&sess(), H1).await.unwrap()));
        // The restriction in commit H4 applies on the very first call for H4.
        assert!(!sees_rh(&store.rules_at(&sess(), H4).await.unwrap()));
        // And H1 keeps its own rules.
        assert!(sees_rh(&store.rules_at(&sess(), H1).await.unwrap()));
    }

    #[tokio::test]
    async fn invalid_rules_refuse_without_fallback() {
        let store = AclStore::with_source(fake());
        store.rules_at(&sess(), H1).await.unwrap();
        *store.source().head.lock().unwrap() = H3.into();
        let head = store.head(&sess()).await.unwrap();
        match store.rules_at(&sess(), &head).await {
            Err(RulesError::Invalid { head, reason }) => {
                assert_eq!(head, H3);
                assert!(reason.contains("dev/.permissions"), "{reason}");
            }
            other => panic!("expected Invalid, got {other:?}"),
        }
        // Cached: no new read, still refused.
        let reads = store.source().reads.load(Ordering::SeqCst);
        assert!(matches!(
            store.rules_at(&sess(), H3).await,
            Err(RulesError::Invalid { .. })
        ));
        assert_eq!(store.source().reads.load(Ordering::SeqCst), reads);
        // Repairing commit: service recovers automatically with the restriction.
        *store.source().head.lock().unwrap() = H4.into();
        let head = store.head(&sess()).await.unwrap();
        assert!(!sees_rh(&store.rules_at(&sess(), &head).await.unwrap()));
    }

    /// Slow source: a second request never waits indefinitely for the loading lock (SEC-05).
    struct Slow;
    impl PolicyStore for Slow {
        async fn head(&self, _s: &RepoSession) -> Result<String> {
            Ok(H1.into())
        }
        async fn rules_files(
            &self,
            _s: &RepoSession,
            _head: &str,
        ) -> Result<(String, Vec<(String, String)>)> {
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            bail!("too slow")
        }
    }

    #[tokio::test]
    async fn slow_source_gives_bounded_503() {
        let mut store = AclStore::with_source(Slow);
        store.limits.loading_wait = std::time::Duration::from_millis(200);
        let store = Arc::new(store);
        let s1 = store.clone();
        let first = tokio::spawn(async move { s1.rules_at(&sess(), H1).await });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let t = std::time::Instant::now();
        let second = store.rules_at(&sess(), H2).await;
        assert!(matches!(second, Err(RulesError::Unavailable(_))));
        assert!(t.elapsed() < std::time::Duration::from_secs(2));
        first.abort();
    }

    #[tokio::test]
    async fn read_errors_are_not_remembered() {
        let store = AclStore::with_source(fake());
        *store.source().fail.lock().unwrap() = true;
        assert!(matches!(
            store.rules_at(&sess(), H1).await,
            Err(RulesError::Unavailable(_))
        ));
        *store.source().fail.lock().unwrap() = false;
        assert!(store.rules_at(&sess(), H1).await.is_ok());
    }

    #[test]
    fn bounded_evicts_oldest() {
        let mut b = Bounded::new(2);
        b.insert("a", 1);
        b.insert("b", 2);
        b.insert("a", 3);
        assert_eq!(b.get(&"a"), Some(3));
        b.insert("c", 4);
        assert_eq!(b.len(), 2);
        assert_eq!(b.get(&"a"), None);
        assert_eq!(b.get(&"c"), Some(4));
    }

    // ---- Rights history, history cutoff, and linearity.

    /// Fake source with history: `main` is a commit → parents map; each commit carries a
    /// permission state; the rights view keeps only commits that change it.
    struct Hist {
        parents: HashMap<String, Vec<String>>,
        rights: HashMap<String, Files>,
        head: Mutex<String>,
        fail_log: Mutex<bool>,
        fail_walk: Mutex<bool>,
        logs: AtomicUsize,
        walked: AtomicUsize,
    }

    fn cid(n: u32) -> String {
        format!("{n:040x}")
    }
    /// Rights-view commit ID for an original commit.
    fn fid(c: &str) -> String {
        format!("f{}", &c[1..])
    }

    const DIR_CLOSED: &str = "version: 2\ninherit: false\ngrants:\n  etienne: admin\n";
    const DIR_CLAIRE: &str =
        "version: 2\ninherit: false\ngrants:\n  etienne: admin\n  claire: read\n";
    const DIR_BOB: &str = "version: 2\ninherit: false\ngrants:\n  etienne: admin\n  bob: read\n";

    fn rights(direction: &str) -> Files {
        vec![
            (".org/users.yaml".into(), USERS.into()),
            (
                ".org/groups/rh.yaml".into(),
                "version: 1\nmembers:\n  - alice\n  - bob\n  - claire\n".into(),
            ),
            (".permissions".into(), ROOT_OPEN.into()),
            ("rh/direction/.permissions".into(), direction.into()),
        ]
    }

    impl Hist {
        /// Linear `main`: commits 1..=n, permission state given by `state(i)`.
        fn linear(n: u32, state: impl Fn(u32) -> &'static str) -> Hist {
            let mut parents = HashMap::new();
            let mut rights = HashMap::new();
            for i in 1..=n {
                parents.insert(cid(i), if i == 1 { vec![] } else { vec![cid(i - 1)] });
                rights.insert(cid(i), super::tests::rights(state(i)));
            }
            Hist {
                parents,
                rights,
                head: Mutex::new(cid(n)),
                fail_log: Mutex::new(false),
                fail_walk: Mutex::new(false),
                logs: AtomicUsize::new(0),
                walked: AtomicUsize::new(0),
            }
        }
        fn first_parent(&self, from: &str) -> Vec<(String, Vec<String>)> {
            let mut out = vec![];
            let mut cur = Some(from.to_string());
            while let Some(c) = cur {
                let p = self.parents[&c].clone();
                cur = p.first().cloned();
                out.push((c, p));
            }
            out
        }
    }

    impl PolicyStore for Hist {
        async fn head(&self, _s: &RepoSession) -> Result<String> {
            Ok(self.head.lock().unwrap().clone())
        }
        async fn rules_files(&self, _s: &RepoSession, head: &str) -> Result<(String, Files)> {
            let f = self.rights.get(head).context("unknown commit")?;
            Ok((format!("tree-{}", f[3].1.len()), f.clone()))
        }
        async fn rights_log(
            &self,
            _s: &RepoSession,
            head: &str,
            limit: usize,
        ) -> Result<Vec<RightsLogEntry>> {
            if *self.fail_log.lock().unwrap() {
                bail!("josh: oid not found after fetch");
            }
            self.logs.fetch_add(1, Ordering::SeqCst);
            // Commits whose state differs from their first parent (or root commit).
            let mut log = vec![];
            for (c, p) in self.first_parent(head) {
                let changed = p.first().is_none_or(|q| self.rights[q] != self.rights[&c]);
                if changed {
                    log.push(RightsLogEntry {
                        filtered: fid(&c),
                        original: c,
                        parents: p,
                    });
                }
            }
            log.truncate(limit);
            Ok(log)
        }
        async fn rules_files_of(
            &self,
            _s: &RepoSession,
            filtered: &str,
        ) -> Result<(String, Files)> {
            let c = format!("0{}", &filtered[1..]);
            self.rules_files(_s, &c).await
        }
        async fn first_parent_history(
            &self,
            _s: &RepoSession,
            from: &str,
            limit: usize,
        ) -> Result<Vec<(String, Vec<String>)>> {
            if *self.fail_walk.lock().unwrap() {
                bail!("josh unreachable");
            }
            let mut h = self.first_parent(from);
            h.truncate(limit);
            self.walked.fetch_add(h.len(), Ordering::SeqCst);
            Ok(h)
        }
    }

    fn rev(inner: &str) -> String {
        format!(":~(history=\"no-splice\")[:rev({inner})]")
    }

    #[tokio::test]
    async fn grant_cuts_history_and_others_keep_their_filter() {
        // Grant to claire at commit 3 of 5.
        let store =
            AclStore::with_source(Hist::linear(
                5,
                |i| if i < 3 { DIR_CLOSED } else { DIR_CLAIRE },
            ));
        let v = store
            .view_at(&sess(), &cid(5), "claire")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(v.bounds, vec![cid(3)]);
        assert_eq!(
            v.filter,
            rev(&format!("<{}:exclude[::rh/direction],_:nop", cid(3)))
        );
        // bob: no change, simple filter, without walking main.
        let b = store
            .view_at(&sess(), &cid(5), "bob")
            .await
            .unwrap()
            .unwrap();
        assert!(b.bounds.is_empty());
        assert_eq!(b.filter, ":/:exclude[::rh/direction]");
    }

    #[tokio::test]
    async fn views_are_stable_when_someone_else_changes() {
        // bob receives rh/direction/ at commit 2; claire at commit 4.
        let src = Hist::linear(5, |i| {
            match i {
            1 => DIR_CLOSED,
            2 | 3 => DIR_BOB,
            _ => "version: 2\ninherit: false\ngrants:\n  etienne: admin\n  bob: read\n  claire: read\n",
        }
        });
        let store = AclStore::with_source(src);
        let at3 = store
            .view_at(&sess(), &cid(3), "bob")
            .await
            .unwrap()
            .unwrap();
        let at5 = store
            .view_at(&sess(), &cid(5), "bob")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(at3, at5);
        assert_eq!(at5.bounds, vec![cid(2)]);
        // alice does not read rh/direction/: same simple filter before and after.
        let a3 = store
            .view_at(&sess(), &cid(3), "alice")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(a3.filter, ":/:exclude[::rh/direction]");
        assert_eq!(
            Some(a3),
            store.view_at(&sess(), &cid(5), "alice").await.unwrap()
        );
    }

    #[tokio::test]
    async fn result_is_kept_per_head_and_identity() {
        let store =
            AclStore::with_source(Hist::linear(
                4,
                |i| if i < 3 { DIR_CLOSED } else { DIR_CLAIRE },
            ));
        store.view_at(&sess(), &cid(4), "claire").await.unwrap();
        let (logs, walked) = (
            store.source().logs.load(Ordering::SeqCst),
            store.source().walked.load(Ordering::SeqCst),
        );
        assert_eq!(logs, 1);
        store.view_at(&sess(), &cid(4), "claire").await.unwrap();
        store.view_at(&sess(), &cid(4), "bob").await.unwrap();
        assert_eq!(store.source().logs.load(Ordering::SeqCst), 1);
        assert_eq!(store.source().walked.load(Ordering::SeqCst), walked);
    }

    #[tokio::test]
    async fn linearity_is_checked_incrementally() {
        // main: 1..=40, grant to claire at commit 2, then 38 commits with no rights change.
        let mut src = Hist::linear(40, |i| if i < 2 { DIR_CLOSED } else { DIR_CLAIRE });
        src.head = Mutex::new(cid(30));
        let mut store = AclStore::with_source(src);
        store.limits.chain_page = 4;
        store
            .view_at(&sess(), &cid(30), "claire")
            .await
            .unwrap()
            .unwrap();
        // Walk from 30 down to 2 (pages of 4, 1-commit overlap per page).
        let first = store.source().walked.load(Ordering::SeqCst);
        assert!((29..=40).contains(&first), "{first}");
        // New head 40: only the 10 new commits are walked, 30 is already verified.
        store
            .view_at(&sess(), &cid(40), "claire")
            .await
            .unwrap()
            .unwrap();
        let second = store.source().walked.load(Ordering::SeqCst) - first;
        assert!(second <= 12, "{second}");
    }

    /// Adds a merged branch: commit `m` becomes a merge of `m-1` and a branch commit `b`
    /// (forked from `from`).
    fn merge_at(src: &mut Hist, m: u32, from: u32) {
        let b = cid(1000 + m);
        src.parents.insert(b.clone(), vec![cid(from)]);
        src.rights.insert(b.clone(), src.rights[&cid(from)].clone());
        src.parents.insert(cid(m), vec![cid(m - 1), b]);
    }

    #[tokio::test]
    async fn merge_after_the_oldest_bound_is_refused() {
        // Grant at commit 3, merge at commit 5 of a branch forked from commit 2.
        let mut src = Hist::linear(6, |i| if i < 3 { DIR_CLOSED } else { DIR_CLAIRE });
        merge_at(&mut src, 5, 2);
        let store = AclStore::with_source(src);
        assert!(matches!(
            store.view_at(&sess(), &cid(6), "claire").await,
            Err(ViewError::NonLinear { periods: 2 })
        ));
        // bob, without boundary: served normally.
        assert!(store
            .view_at(&sess(), &cid(6), "bob")
            .await
            .unwrap()
            .is_some());
    }

    #[tokio::test]
    async fn merge_before_or_at_the_oldest_bound_is_accepted() {
        // Merge at commit 3, grant at commit 4: merge is before the boundary.
        let mut src = Hist::linear(6, |i| if i < 4 { DIR_CLOSED } else { DIR_CLAIRE });
        merge_at(&mut src, 3, 1);
        let store = AclStore::with_source(src);
        assert_eq!(
            store
                .view_at(&sess(), &cid(6), "claire")
                .await
                .unwrap()
                .unwrap()
                .bounds,
            vec![cid(4)]
        );
        // Merge that is itself the grant commit: all its ancestors precede the boundary.
        let mut src = Hist::linear(6, |i| if i < 4 { DIR_CLOSED } else { DIR_CLAIRE });
        merge_at(&mut src, 4, 1);
        let store = AclStore::with_source(src);
        assert!(store.view_at(&sess(), &cid(6), "claire").await.is_ok());
    }

    #[tokio::test]
    async fn bound_out_of_reach_is_refused() {
        // Walk capped at 3 commits: boundary (commit 2) is not reached from 8.
        let mut store =
            AclStore::with_source(Hist::linear(
                8,
                |i| if i < 2 { DIR_CLOSED } else { DIR_CLAIRE },
            ));
        store.limits.chain_walk = 3;
        assert!(matches!(
            store.view_at(&sess(), &cid(8), "claire").await,
            Err(ViewError::NonLinear { .. })
        ));
    }

    #[tokio::test]
    async fn truncated_rights_history_gives_a_narrower_view() {
        // Four rights changes, log limited to the two most recent.
        let mut store = AclStore::with_source(Hist::linear(4, |i| match i {
            1 | 3 => DIR_CLOSED,
            _ => DIR_CLAIRE,
        }));
        store.limits.rights_log = 2;
        // alice: nothing before the oldest read state (commit 3).
        let a = store
            .view_at(&sess(), &cid(4), "alice")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(a.bounds, vec![cid(3)]);
        assert_eq!(
            a.filter,
            rev(&format!("<{}:empty,_:exclude[::rh/direction]", cid(3)))
        );
        // claire: grant at commit 4, after the oldest read state.
        let c = store
            .view_at(&sess(), &cid(4), "claire")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(c.bounds, vec![cid(3), cid(4)]);
    }

    #[tokio::test]
    async fn josh_failures_refuse_and_are_not_remembered() {
        let store =
            AclStore::with_source(Hist::linear(
                3,
                |i| if i < 2 { DIR_CLOSED } else { DIR_CLAIRE },
            ));
        // GraphQL query failure (e.g., commit josh has not seen yet).
        *store.source().fail_log.lock().unwrap() = true;
        for u in ["claire", "bob"] {
            assert!(matches!(
                store.view_at(&sess(), &cid(3), u).await,
                Err(ViewError::Rules(RulesError::Unavailable(_)))
            ));
        }
        *store.source().fail_log.lock().unwrap() = false;
        // Walk of main fails: only the identity with a boundary is refused.
        *store.source().fail_walk.lock().unwrap() = true;
        assert!(store
            .view_at(&sess(), &cid(3), "bob")
            .await
            .unwrap()
            .is_some());
        assert!(matches!(
            store.view_at(&sess(), &cid(3), "claire").await,
            Err(ViewError::Rules(RulesError::Unavailable(_)))
        ));
        *store.source().fail_walk.lock().unwrap() = false;
        assert_eq!(
            store
                .view_at(&sess(), &cid(3), "claire")
                .await
                .unwrap()
                .unwrap()
                .bounds,
            vec![cid(2)]
        );
    }

    #[test]
    fn renames_pair_same_content_same_name_first() {
        let s = |p: &str, h: &str| (p.to_string(), h.to_string());
        // Same content: identical filename first, then path order.
        let deleted = vec![s("a/x.md", "h1"), s("a/y.md", "h1"), s("a/z.md", "h2")];
        let added = vec![s("b/y.md", "h1"), s("b/w.md", "h1"), s("b/z.md", "h3")];
        assert_eq!(
            pair_renames(&deleted, &added),
            vec![
                ("a/x.md".to_string(), "b/w.md".to_string()),
                ("a/y.md".to_string(), "b/y.md".to_string()),
            ]
        );
        // More deletions than additions: unmatched deletions are left unpaired.
        assert_eq!(
            pair_renames(&[s("a", "h"), s("b", "h")], &[s("c", "h")]),
            vec![("a".to_string(), "c".to_string())]
        );
        assert!(pair_renames(&[s("a", "h")], &[s("b", "other")]).is_empty());
    }

    /// Source whose files depend on the session's workspace.
    struct PerTenant {
        reads: AtomicUsize,
    }
    impl PolicyStore for PerTenant {
        async fn head(&self, _s: &RepoSession) -> Result<String> {
            Ok(H1.into())
        }
        async fn rules_files(&self, s: &RepoSession, _head: &str) -> Result<(String, Files)> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            // Same tree for both workspaces: only the repo key separates them.
            let rh = if s.tenant.id == "a" {
                RH_OPEN
            } else {
                RH_CLOSED
            };
            Ok(("same-tree".into(), files(rh)))
        }
    }

    #[tokio::test]
    async fn two_tenants_at_the_same_commit_have_distinct_entries() {
        let store = AclStore::new(PerTenant {
            reads: AtomicUsize::new(0),
        });
        let (a, b) = (session("a"), session("b"));
        let ra = store.rules_at(&a, H1).await.unwrap();
        let rb = store.rules_at(&b, H1).await.unwrap();
        assert!(sees_rh(&ra));
        assert!(!sees_rh(&rb));
        assert!(!Arc::ptr_eq(&ra, &rb));
        assert_eq!(store.source().reads.load(Ordering::SeqCst), 2);
        // Each workspace reads back its own cached entry.
        assert!(Arc::ptr_eq(&ra, &store.rules_at(&a, H1).await.unwrap()));
        assert!(Arc::ptr_eq(&rb, &store.rules_at(&b, H1).await.unwrap()));
        assert_eq!(store.source().reads.load(Ordering::SeqCst), 2);
        // Distinct views as well.
        assert!(store.view_at(&a, H1, "claire").await.unwrap().is_some());
        let vb = store.view_at(&b, H1, "claire").await.unwrap().unwrap();
        assert!(vb.filter.contains("exclude"), "{}", vb.filter);
    }

    /// A slow repository does not block reading rules for another repository.
    struct SlowFor(&'static str);
    impl PolicyStore for SlowFor {
        async fn head(&self, _s: &RepoSession) -> Result<String> {
            Ok(H1.into())
        }
        async fn rules_files(&self, s: &RepoSession, _head: &str) -> Result<(String, Files)> {
            if s.tenant.id == self.0 {
                tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            }
            Ok(("t".into(), files(RH_OPEN)))
        }
    }

    #[tokio::test]
    async fn slow_repository_does_not_block_others() {
        let store = Arc::new(AclStore::new(SlowFor("slow")));
        let s1 = store.clone();
        let first = tokio::spawn(async move { s1.rules_at(&session("slow"), H1).await });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let t = std::time::Instant::now();
        assert!(store.rules_at(&session("fast"), H1).await.is_ok());
        assert!(t.elapsed() < std::time::Duration::from_secs(2));
        first.abort();
    }
}
