//! History cutoff: per-period filter for an identity, computed from the history of
//! permission states on `main` (MVP phase 1 design, section 7).
//!
//! Rule: a path is visible in a commit if the identity has read access in that commit's
//! permission state **and** in every subsequent state up to tip H.
//! Computation runs per cell (folder with its own rules in at least one state, minus its
//! child folders with their own rules; or file with a `files:` entry in at least one state):
//! all paths in a cell share the same role in a given state.
//!
//! Period start of a cell: the oldest state G such that it is readable in every state from
//! G to H. Filter boundaries are the distinct period starts, from oldest to newest; each
//! period keeps the cells whose start has been reached.
//! Form: `:~(history="no-splice")[:rev(<B1:F0,<B2:F1,…,_:Fk)]` (forms verified by
//! `tests/phase0`, scenarios 06, 13, 14, and 21). Without boundaries, the simple filter of H.
//!
//! Moved files (D28): an exact rename from P to Q in commit C is *retained* for the identity
//! if Q is not visible at C and P was readable in an earlier state before C; P is then
//! masked in all commits prior to C (extra `<C` boundary, file-by-file exclusion of P in
//! periods where P belongs to a visible cell).
//! Verifying that history is linear is the gateway's responsibility.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use crate::compile::{check, render, CellTree, CompileError, Item, ALL};
use crate::model::Acl;
use crate::resolve::parent_dir;

/// Maximum length of a per-period filter, in bytes. josh-proxy `r26.08.28` rejects a URL of
/// around 73,000 bytes and accepts 29,000 (e2e suite, 2026-12-09); beyond this limit, the
/// identity's view is unavailable (503), never widened.
pub const MAX_FILTER_LEN: usize = 32 * 1024;

/// A permission state in `main`'s history.
#[derive(Debug, Clone)]
pub struct RightsState {
    /// Original commit SHA (40 hex chars) on `main` that produced this state.
    pub commit: String,
    /// Rules for this state; `None` if its permission files are invalid.
    pub acl: Option<Arc<Acl>>,
}

/// History of permission states on `main` up to tip H, following first-parent links.
#[derive(Debug, Clone)]
pub struct RightsHistory {
    /// From oldest to newest; the last element is H's state.
    pub states: Vec<RightsState>,
    /// True if the first state is the very first commit of `main`. False if earlier commits
    /// exist without rules (migration commit) or if the history read was truncated: nothing
    /// is visible before the first state read (narrower view, never wider).
    pub from_root: bool,
    /// Exact renames on `main` (design section 7), oldest to newest, starting from the first
    /// state read. Empty if none.
    pub moves: Vec<Move>,
}

/// Exact rename of a file in a commit on `main` (same content, changed path).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Move {
    /// Original commit SHA (40 hex chars) performing the move.
    pub commit: String,
    /// Index of the permission state in effect at this commit (the last state whose commit
    /// is this commit or one of its ancestors).
    pub state: usize,
    /// Old path.
    pub from: String,
    /// New path.
    pub to: String,
}

/// Commit position in history: (effective permission state, commit rank after that state's
/// commit; 0 = the state's own commit).
type Key = (usize, usize);

/// An identity's filter and its boundary commits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct View {
    /// Complete josh filter.
    pub filter: String,
    /// Commits on `main` where a period starts, oldest to newest (empty: simple filter,
    /// no history cutoff).
    pub bounds: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeriodError {
    /// No state, or the tip state is invalid (gateway returns 503 earlier).
    InvalidHead,
    /// Path that cannot be safely written into a filter.
    Compile(CompileError),
    /// Filter longer than [`MAX_FILTER_LEN`].
    TooLong { len: usize, periods: usize },
}

impl std::fmt::Display for PeriodError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PeriodError::InvalidHead => write!(f, "head permission state missing or invalid"),
            PeriodError::Compile(e) => write!(f, "{e}"),
            PeriodError::TooLong { len, periods } => write!(
                f,
                "filter too long: {len} bytes for {periods} periods (limit {MAX_FILTER_LEN})"
            ),
        }
    }
}

impl std::error::Error for PeriodError {}

impl From<CompileError> for PeriodError {
    fn from(e: CompileError) -> Self {
        PeriodError::Compile(e)
    }
}

/// Period start of a cell visible at H.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Start {
    /// Readable since the first commit of `main`: never cut off.
    Always,
    /// Readable from state index i through H.
    At(usize),
}

impl RightsHistory {
    /// Single-state history from the root commit (no cutoff possible).
    pub fn single(commit: &str, acl: Arc<Acl>) -> Self {
        RightsHistory {
            states: vec![RightsState {
                commit: commit.to_string(),
                acl: Some(acl),
            }],
            from_root: true,
            moves: vec![],
        }
    }

    /// Key for each move, in history order. A move whose state lies outside the history read
    /// is ignored (nothing is visible before the first state).
    fn move_keys(&self) -> Vec<(Key, &Move)> {
        let mut out = Vec::with_capacity(self.moves.len());
        let mut prev: Option<(usize, &str)> = None;
        let mut rank = 0;
        for m in &self.moves {
            let Some(state) = self.states.get(m.state) else {
                continue;
            };
            let key = if m.commit == state.commit {
                (m.state, 0)
            } else {
                match prev {
                    Some((s, c)) if s == m.state && c == m.commit => {}
                    Some((s, _)) if s == m.state => rank += 1,
                    _ => rank = 1,
                }
                prev = Some((m.state, m.commit.as_str()));
                (m.state, rank)
            };
            out.push((key, m));
        }
        out
    }

    /// Readability of a path in each state. Invalid state (D12): readable only if readable in
    /// both the previous and next valid state; without a previous valid state, false.
    fn readable(&self, role: impl Fn(&Acl) -> bool) -> Vec<bool> {
        let direct: Vec<Option<bool>> = self
            .states
            .iter()
            .map(|s| s.acl.as_deref().map(&role))
            .collect();
        let n = direct.len();
        let mut next_valid = vec![None; n];
        let mut nv = None;
        for i in (0..n).rev() {
            if let Some(v) = direct[i] {
                nv = Some(v);
            }
            next_valid[i] = nv;
        }
        let mut prev = None;
        direct
            .iter()
            .enumerate()
            .map(|(i, d)| match d {
                Some(v) => {
                    prev = Some(*v);
                    *v
                }
                None => prev == Some(true) && next_valid[i] == Some(true),
            })
            .collect()
    }

    fn start(&self, readable: &[bool]) -> Option<Start> {
        if !*readable.last()? {
            return None;
        }
        let first = readable.iter().rposition(|r| !r).map_or(0, |i| i + 1);
        Some(if first == 0 && self.from_root {
            Start::Always
        } else {
            Start::At(first)
        })
    }

    /// Filter for `user` at tip. `Ok(None)`: nothing visible at tip.
    pub fn view(&self, user: &str) -> Result<Option<View>, PeriodError> {
        let head = match self.states.last().and_then(|s| s.acl.as_deref()) {
            Some(acl) => acl,
            None => return Err(PeriodError::InvalidHead),
        };

        // Cells: union of folders with their own rules and `files:` entries across all states.
        let mut dirs: BTreeSet<&str> = BTreeSet::new();
        let mut files: BTreeSet<(&str, &str)> = BTreeSet::new();
        for acl in self.states.iter().filter_map(|s| s.acl.as_deref()) {
            for (d, p) in &acl.perms {
                dirs.insert(d);
                for n in p.files.keys() {
                    files.insert((d, n));
                }
            }
        }
        let tree = CellTree::new(dirs, files);
        let (dir_cells, file_cells) = tree.cells();

        let dir_cells: HashMap<String, Cell> = dir_cells
            .into_iter()
            .map(|d| {
                let readable = self.readable(|a| a.dir_role(user, &d).is_some());
                let start = self.start(&readable);
                (d, Cell { start, readable })
            })
            .collect();
        let file_cells: HashMap<String, Cell> = file_cells
            .into_iter()
            .map(|f| {
                let readable = self.readable(|a| a.file_role(user, &f).is_some());
                let start = self.start(&readable);
                (f, Cell { start, readable })
            })
            .collect();
        let cell_of = |path: &str| -> &Cell {
            if let Some(c) = file_cells.get(path) {
                return c;
            }
            let mut d = parent_dir(path);
            loop {
                if let Some(c) = dir_cells.get(d) {
                    return c;
                }
                d = parent_dir(d);
            }
        };

        // Retained moves, walked from newest to oldest (chaining rule).
        let mut retained: Vec<(Key, String)> = Vec::new();
        for (key, m) in self.move_keys().into_iter().rev() {
            let (j, rank) = key;
            let target_visible = match cell_of(&m.to).start {
                Some(Start::Always) => true,
                Some(Start::At(i)) => i <= j,
                None => false,
            } && !retained.iter().any(|(k, p)| *k > key && *p == m.to);
            if target_visible {
                continue;
            }
            let before = if rank == 0 { j } else { j + 1 };
            if cell_of(&m.from).readable[..before].iter().any(|r| *r) {
                retained.push((key, m.from.clone()));
            }
        }

        let mut bounds: BTreeMap<Key, String> = BTreeMap::new();
        for c in dir_cells.values().chain(file_cells.values()) {
            if let Some(Start::At(i)) = c.start {
                bounds.insert((i, 0), self.states[i].commit.clone());
            }
        }
        for (key, m) in self.move_keys() {
            if retained.iter().any(|(k, p)| *k == key && *p == m.from) {
                bounds.entry(key).or_insert_with(|| m.commit.clone());
            }
        }

        if bounds.is_empty() {
            // No cutoff: exact simple filter (identical view commit SHAs).
            return Ok(head.compile(user)?.map(|filter| View {
                filter,
                bounds: vec![],
            }));
        }
        if dir_cells
            .values()
            .chain(file_cells.values())
            .all(|c| c.start.is_none())
        {
            return Ok(None);
        }

        let start_of =
            |cells: &HashMap<String, Cell>, path: &str| cells.get(path).and_then(|c| c.start);
        // Period preceding boundary `limit` (None: the final period, up to H).
        let period = |limit: Option<Key>| -> Result<String, CompileError> {
            let keep = |s: Option<Start>| match (s, limit) {
                (Some(Start::Always), _) => true,
                (Some(Start::At(i)), Some(l)) => (i, 0) < l,
                (Some(Start::At(_)), None) => true,
                (None, _) => false,
            };
            let mut items = tree.items(&|d| keep(start_of(&dir_cells, d)), &|f| {
                keep(start_of(&file_cells, f))
            })?;
            if let Some(l) = limit {
                let mut masked: BTreeSet<&str> = BTreeSet::new();
                for (k, p) in &retained {
                    if *k >= l {
                        masked.insert(p);
                    }
                }
                for p in masked {
                    mask(&mut items, p)?;
                }
            }
            Ok(render_rev(&items))
        };

        let mut parts = Vec::with_capacity(bounds.len() + 1);
        for (&b, commit) in &bounds {
            // Commits prior to boundary b: cells whose start is before b, minus old paths of
            // moves retained at or after b.
            parts.push(format!("<{}:{}", commit, period(Some(b))?));
        }
        parts.push(format!("_:{}", period(None)?));
        let filter = format!(":~(history=\"no-splice\")[:rev({})]", parts.join(","));
        if filter.len() > MAX_FILTER_LEN {
            return Err(PeriodError::TooLong {
                len: filter.len(),
                periods: parts.len(),
            });
        }
        Ok(Some(View {
            filter,
            bounds: bounds.into_values().collect(),
        }))
    }
}

/// Readability of a cell in each state, and its period start.
struct Cell {
    start: Option<Start>,
    readable: Vec<bool>,
}

/// Masks file `path` in a period: adds an exclusion to the item covering it (longest included
/// prefix) unless already hidden there; removes the item if it only includes this file.
/// No-op if the path is not visible in this period.
fn mask(items: &mut Vec<Item>, path: &str) -> Result<(), CompileError> {
    let covers = |inc: &str| inc.is_empty() || (inc.ends_with('/') && path.starts_with(inc));
    if let Some(i) = items.iter().position(|it| it.include == path) {
        items.remove(i);
        return Ok(());
    }
    let Some(i) = items
        .iter()
        .enumerate()
        .filter(|(_, it)| covers(&it.include))
        .max_by_key(|(_, it)| it.include.len())
        .map(|(i, _)| i)
    else {
        return Ok(());
    };
    let hidden = items[i]
        .excludes
        .iter()
        .any(|e| e == path || path.starts_with(&format!("{}/", e.trim_end_matches('/'))));
    if !hidden {
        check(path)?;
        items[i].excludes.push(path.to_string());
    }
    Ok(())
}

/// A period inside `:rev(…)`: the same expression as the simple filter, written without its
/// leading colon (`nop`, `exclude[…]`, `[…]`, `empty`).
fn render_rev(items: &[Item]) -> String {
    match items {
        [] => "empty".to_string(),
        [only] if only.include.is_empty() => {
            if only.excludes.is_empty() {
                "nop".to_string()
            } else {
                let ex: Vec<String> = only.excludes.iter().map(|e| format!("::{e}")).collect();
                format!("exclude[{}]", ex.join(","))
            }
        }
        _ => {
            let simple = render(items).unwrap_or_default();
            // `render` yields `:[a,b]` for multiple items, `::d/…` or `:/…` for one.
            if items.len() > 1 {
                simple[1..].to_string()
            } else if simple == ALL {
                "nop".to_string()
            } else {
                format!("[{simple}]")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Directory: every name the tests cite, etienne super-admin.
    fn users_with(admins: &[&str]) -> String {
        let mut out = String::from("version: 2\nusers:\n");
        for n in ["alice", "bob", "carl", "carole", "claire", "etienne"] {
            out.push_str(&format!("  {n}:\n    email: {n}@example.test\n"));
            if admins.contains(&n) {
                out.push_str("    admin: true\n");
            }
        }
        out
    }
    static USERS: std::sync::LazyLock<String> =
        std::sync::LazyLock::new(|| users_with(&["etienne"]));

    /// Permission state from `(path, content)`; `rh` and `dev` groups in free text.
    fn state(commit: &str, files: &[(&str, &str)]) -> RightsState {
        let mut all: Vec<(&str, &str)> = vec![(".org/users.yaml", USERS.as_str())];
        all.extend_from_slice(files);
        RightsState {
            commit: commit.to_string(),
            acl: Some(Arc::new(Acl::from_files(all).unwrap())),
        }
    }
    fn invalid(commit: &str) -> RightsState {
        RightsState {
            commit: commit.to_string(),
            acl: None,
        }
    }
    fn hist(states: Vec<RightsState>) -> RightsHistory {
        RightsHistory {
            states,
            from_root: true,
            moves: vec![],
        }
    }
    fn c(n: u8) -> String {
        format!("{:040x}", n)
    }
    fn view(h: &RightsHistory, u: &str) -> Option<View> {
        h.view(u).unwrap()
    }
    fn filter(h: &RightsHistory, u: &str) -> String {
        view(h, u).map(|v| v.filter).unwrap_or_else(|| "-".into())
    }
    fn nsp(inner: &str) -> String {
        format!(":~(history=\"no-splice\")[:rev({inner})]")
    }

    const ROOT_ALL: &str = "version: 2\ngrants:\n  \"@all\": read\n";
    const DIR_CLOSED: &str = "version: 2\ninherit: false\ngrants:\n  \"@rh-directors\": admin\n";
    const DIR_CLAIRE: &str =
        "version: 2\ninherit: false\ngrants:\n  \"@rh-directors\": admin\n  claire: read\n";
    const RHD: &str = "version: 1\nmembers:\n  - carole\n";
    const RHD_CLAIRE: &str = "version: 1\nmembers:\n  - carole\n  - claire\n";

    /// Root open to @all, rh/direction/ closed; `dir` is its .permissions, `rhd` the group.
    fn base(commit: u8, dir: &str, rhd: &str) -> RightsState {
        state(
            &c(commit),
            &[
                (".org/groups/rh-directors.yaml", rhd),
                (".permissions", ROOT_ALL),
                ("rh/direction/.permissions", dir),
            ],
        )
    }

    #[test]
    fn simple_grant_cuts_history_at_the_grant() {
        let h = hist(vec![base(1, DIR_CLOSED, RHD), base(2, DIR_CLAIRE, RHD)]);
        let v = view(&h, "claire").unwrap();
        assert_eq!(v.bounds, vec![c(2)]);
        assert_eq!(
            v.filter,
            nsp(&format!("<{}:exclude[::rh/direction],_:nop", c(2)))
        );
    }

    #[test]
    fn grant_by_group_membership() {
        let h = hist(vec![
            base(1, DIR_CLOSED, RHD),
            base(2, DIR_CLOSED, RHD_CLAIRE),
        ]);
        assert_eq!(
            filter(&h, "claire"),
            nsp(&format!("<{}:exclude[::rh/direction],_:nop", c(2)))
        );
        // carole, already a member: nothing changes for her (entire repo, built-in @all).
        assert_eq!(filter(&h, "carole"), ":/");
    }

    #[test]
    fn grant_then_restriction_hides_everything() {
        let h = hist(vec![
            base(1, DIR_CLOSED, RHD),
            base(2, DIR_CLAIRE, RHD),
            base(3, DIR_CLOSED, RHD),
        ]);
        // Restriction: applied to all history, simple filter without boundaries.
        assert_eq!(filter(&h, "claire"), ":/:exclude[::rh/direction]");
        assert!(view(&h, "claire").unwrap().bounds.is_empty());
    }

    #[test]
    fn grant_restriction_grant_shows_last_period_only() {
        let h = hist(vec![
            base(1, DIR_CLOSED, RHD),
            base(2, DIR_CLAIRE, RHD),
            base(3, DIR_CLOSED, RHD),
            base(4, DIR_CLAIRE, RHD),
        ]);
        assert_eq!(
            filter(&h, "claire"),
            nsp(&format!("<{}:exclude[::rh/direction],_:nop", c(4)))
        );
    }

    #[test]
    fn two_folders_granted_at_different_commits_oldest_bound_first() {
        let rh = "version: 2\ninherit: false\ngrants:\n  carole: read\n";
        let rh_b = "version: 2\ninherit: false\ngrants:\n  carole: read\n  bob: read\n";
        let dev = "version: 2\ninherit: false\ngrants:\n  alice: read\n";
        let dev_b = "version: 2\ninherit: false\ngrants:\n  alice: read\n  bob: read\n";
        let s = |n, rh, dev| {
            state(
                &c(n),
                &[
                    (".permissions", ROOT_ALL),
                    ("rh/.permissions", rh),
                    ("dev/.permissions", dev),
                ],
            )
        };
        // dev/ granted to bob at commit 2, rh/ at commit 3.
        let h = hist(vec![s(1, rh, dev), s(2, rh, dev_b), s(3, rh_b, dev_b)]);
        let v = view(&h, "bob").unwrap();
        assert_eq!(v.bounds, vec![c(2), c(3)]);
        assert_eq!(
            v.filter,
            nsp(&format!(
                "<{}:exclude[::dev,::rh],<{}:exclude[::rh],_:nop",
                c(2),
                c(3)
            ))
        );
        // Reverse order: rh/ at commit 2, dev/ at commit 3. Boundaries always oldest to
        // newest; each period accumulates restrictions.
        let h = hist(vec![s(1, rh, dev), s(2, rh_b, dev), s(3, rh_b, dev_b)]);
        assert_eq!(
            filter(&h, "bob"),
            nsp(&format!(
                "<{}:exclude[::dev,::rh],<{}:exclude[::dev],_:nop",
                c(2),
                c(3)
            ))
        );
    }

    #[test]
    fn grant_without_root_access_uses_composition() {
        // Root restricted to @employes (excluding bob): company-brain/ always, dev/ granted
        // at commit 2.
        let root = "version: 2\ngrants:\n  \"@employes\": read\n";
        let emp = "version: 1\nmembers:\n  - alice\n";
        let cb = "version: 2\ngrants:\n  bob: write\n";
        let dev = "version: 2\ngrants:\n  alice: write\n";
        let dev_b = "version: 2\ngrants:\n  alice: write\n  bob: write\n";
        let s = |n, dev| {
            state(
                &c(n),
                &[
                    (".org/groups/employes.yaml", emp),
                    (".permissions", root),
                    ("company-brain/.permissions", cb),
                    ("dev/.permissions", dev),
                ],
            )
        };
        let h = hist(vec![s(1, dev), s(2, dev_b)]);
        assert_eq!(
            filter(&h, "bob"),
            nsp(&format!(
                "<{}:[::company-brain/],_:[::company-brain/,::dev/]",
                c(2)
            ))
        );
        // First grant: nothing before (empty period).
        let h = hist(vec![
            state(
                &c(1),
                &[(".permissions", root), (".org/groups/employes.yaml", emp)],
            ),
            s(2, dev_b),
        ]);
        // No rights at commit 1; company-brain/ and dev/ at commit 2.
        assert_eq!(
            filter(&h, "bob"),
            nsp(&format!("<{}:empty,_:[::company-brain/,::dev/]", c(2)))
        );
    }

    #[test]
    fn builtin_all_ignores_legacy_all_yaml() {
        // A legacy .org/groups/all.yaml no longer restricts @all: zoe, mentioned nowhere, reads.
        let s = state(
            &c(1),
            &[
                (".org/groups/all.yaml", "version: 1\nmembers:\n  - alice\n"),
                (".permissions", ROOT_ALL),
            ],
        );
        let h = hist(vec![s]);
        assert_eq!(filter(&h, "zoe"), ":/");
    }

    #[test]
    fn person_without_change_keeps_the_simple_filter() {
        let h = hist(vec![base(1, DIR_CLOSED, RHD), base(2, DIR_CLAIRE, RHD)]);
        // alice does not read rh/direction/; nothing changed for her.
        let at_head = h.states[1].acl.as_ref().unwrap().compile("alice").unwrap();
        assert_eq!(filter(&h, "alice"), at_head.unwrap());
        assert_eq!(filter(&h, "alice"), ":/:exclude[::rh/direction]");
        assert_eq!(filter(&h, "etienne"), ":/");
        // Built-in @all: an identity mentioned nowhere reads what @all reads.
        assert_eq!(filter(&h, "mallory"), ":/:exclude[::rh/direction]");
    }

    #[test]
    fn change_for_someone_else_does_not_change_my_filter() {
        let one = hist(vec![base(1, DIR_CLOSED, RHD)]);
        let more = hist(vec![
            base(1, DIR_CLOSED, RHD),
            base(2, DIR_CLAIRE, RHD),
            base(3, DIR_CLOSED, RHD_CLAIRE),
        ]);
        for u in ["alice", "bob", "carole", "etienne", "mallory"] {
            assert_eq!(one.view(u), more.view(u), "{u}");
        }
        // claire has a boundary at commit 2 (readable from 2 to 3, via two paths).
        assert_eq!(view(&more, "claire").unwrap().bounds, vec![c(2)]);
    }

    #[test]
    fn new_permissions_file_for_others_keeps_my_filter() {
        // New closed folder bob cannot read: his filter gains an exclusion (as before), no bound.
        let mut s2 = base(2, DIR_CLOSED, RHD);
        s2 = state(
            &s2.commit,
            &[
                (".org/groups/rh-directors.yaml", RHD),
                (".permissions", ROOT_ALL),
                ("rh/direction/.permissions", DIR_CLOSED),
                ("juridique/.permissions", DIR_CLOSED),
            ],
        );
        let h = hist(vec![base(1, DIR_CLOSED, RHD), s2]);
        let v = view(&h, "bob").unwrap();
        assert!(v.bounds.is_empty());
        assert_eq!(v.filter, ":/:exclude[::juridique,::rh/direction]");
    }

    #[test]
    fn folder_opened_by_removing_its_permissions_file() {
        // rh/direction/.permissions removed at commit 2: visible from 2 onward only,
        // even though the folder no longer has a .permissions at tip (historical cell).
        let s2 = state(
            &c(2),
            &[
                (".org/groups/rh-directors.yaml", RHD),
                (".permissions", ROOT_ALL),
            ],
        );
        let h = hist(vec![base(1, DIR_CLOSED, RHD), s2]);
        assert_eq!(
            filter(&h, "claire"),
            nsp(&format!("<{}:exclude[::rh/direction],_:nop", c(2)))
        );
    }

    #[test]
    fn file_entry_granted_later() {
        let rh = "version: 2\ngrants:\n  \"@all\": read\nfiles:\n  grille.md:\n    inherit: false\n    grants:\n      carole: read\n";
        let rh_c = "version: 2\ngrants:\n  \"@all\": read\nfiles:\n  grille.md:\n    inherit: false\n    grants:\n      carole: read\n      claire: read\n";
        let s = |n, rh| {
            state(
                &c(n),
                &[(".permissions", ROOT_ALL), ("rh/.permissions", rh)],
            )
        };
        let h = hist(vec![s(1, rh), s(2, rh_c)]);
        assert_eq!(
            filter(&h, "claire"),
            nsp(&format!("<{}:exclude[::rh/grille.md],_:nop", c(2)))
        );
        assert_eq!(filter(&h, "alice"), ":/:exclude[::rh/grille.md]");
    }

    #[test]
    fn invalid_state_in_the_middle_is_transparent() {
        // Readable before and after the invalid state: no cutoff (D12).
        let h = hist(vec![
            base(1, DIR_CLAIRE, RHD),
            invalid(&c(2)),
            base(3, DIR_CLAIRE, RHD),
        ]);
        assert_eq!(filter(&h, "claire"), ":/");
        // Readable only after: cutoff at the next state, not at the invalid state.
        let h = hist(vec![
            base(1, DIR_CLOSED, RHD),
            invalid(&c(2)),
            base(3, DIR_CLAIRE, RHD),
        ]);
        assert_eq!(view(&h, "claire").unwrap().bounds, vec![c(3)]);
        // First state invalid: no rights before the next valid state.
        let h = hist(vec![invalid(&c(1)), base(2, DIR_CLAIRE, RHD)]);
        assert_eq!(view(&h, "claire").unwrap().bounds, vec![c(2)]);
        assert_eq!(filter(&h, "claire"), nsp(&format!("<{}:empty,_:nop", c(2))));
    }

    #[test]
    fn invalid_head_is_an_error() {
        let h = hist(vec![base(1, DIR_CLAIRE, RHD), invalid(&c(2))]);
        assert_eq!(h.view("claire"), Err(PeriodError::InvalidHead));
        assert_eq!(hist(vec![]).view("claire"), Err(PeriodError::InvalidHead));
    }

    #[test]
    fn history_not_from_root_cuts_everyone_at_the_first_state() {
        // Migration commit, or truncated history: nothing before the first state read.
        let h = RightsHistory {
            states: vec![base(5, DIR_CLOSED, RHD), base(6, DIR_CLAIRE, RHD)],
            from_root: false,
            moves: vec![],
        };
        assert_eq!(
            filter(&h, "alice"),
            nsp(&format!("<{}:empty,_:exclude[::rh/direction]", c(5)))
        );
        assert_eq!(
            filter(&h, "claire"),
            nsp(&format!(
                "<{}:empty,<{}:exclude[::rh/direction],_:nop",
                c(5),
                c(6)
            ))
        );
        assert_eq!(
            filter(&h, "etienne"),
            nsp(&format!("<{}:empty,_:nop", c(5)))
        );
    }

    #[test]
    fn admin_since_later_commit() {
        let s = |n, admins: &[&str]| RightsState {
            commit: c(n),
            acl: Some(Arc::new(
                Acl::from_files([
                    (".org/users.yaml", users_with(admins).as_str()),
                    (".permissions", ROOT_ALL),
                    ("rh/direction/.permissions", DIR_CLOSED),
                    (".org/groups/rh-directors.yaml", RHD),
                ])
                .unwrap(),
            )),
        };
        let h = hist(vec![s(1, &["etienne"]), s(2, &["etienne", "alice"])]);
        assert_eq!(
            filter(&h, "alice"),
            nsp(&format!("<{}:exclude[::rh/direction],_:nop", c(2)))
        );
    }

    #[test]
    fn too_many_periods_fail_closed() {
        // One folder granted to bob per commit: as many boundaries as folders.
        let n = 400u16;
        let mut states = Vec::new();
        let mut files: Vec<(String, String)> = vec![
            (".org/users.yaml".into(), USERS.clone()),
            (
                ".permissions".into(),
                "version: 2\ngrants:\n  alice: read\n".into(),
            ),
        ];
        for i in 0..n {
            files.push((
                format!("folder-with-a-rather-long-name-{i:04}/.permissions"),
                "version: 2\ngrants:\n  alice: read\n".into(),
            ));
        }
        let mk = |files: &Vec<(String, String)>, k: u16| RightsState {
            commit: format!("{:040x}", k as u32 + 1),
            acl: Some(Arc::new(
                Acl::from_files(files.iter().map(|(p, t)| (p.as_str(), t.as_str()))).unwrap(),
            )),
        };
        states.push(mk(&files, 0));
        for i in 0..n {
            let p = format!("folder-with-a-rather-long-name-{i:04}/.permissions");
            let e = files.iter_mut().find(|(q, _)| *q == p).unwrap();
            e.1 = "version: 2\ngrants:\n  alice: read\n  bob: read\n".into();
            states.push(mk(&files, i + 1));
        }
        let h = hist(states);
        match h.view("bob") {
            Err(PeriodError::TooLong { len, periods }) => {
                assert!(len > MAX_FILTER_LEN);
                assert_eq!(periods, n as usize + 1);
            }
            other => panic!("expected TooLong, got {other:?}"),
        }
        // alice, unchanged, keeps her simple filter.
        assert_eq!(filter(&h, "alice"), ":/");
    }

    #[test]
    fn unsafe_path_in_history_fails_closed() {
        let s1 = state(
            &c(1),
            &[
                (".permissions", "version: 2\ngrants:\n  bob: read\n"),
                (
                    "a b/.permissions",
                    "version: 2\ninherit: false\ngrants:\n  carl: read\n",
                ),
            ],
        );
        let s2 = state(
            &c(2),
            &[(".permissions", "version: 2\ngrants:\n  bob: read\n")],
        );
        let h = hist(vec![s1, s2]);
        assert!(matches!(h.view("bob"), Err(PeriodError::Compile(_))));
    }

    fn mv(commit: u8, state: usize, from: &str, to: &str) -> Move {
        Move {
            commit: c(commit),
            state,
            from: from.into(),
            to: to.into(),
        }
    }
    fn with_moves(mut h: RightsHistory, moves: Vec<Move>) -> RightsHistory {
        h.moves = moves;
        h
    }

    #[test]
    fn move_into_closed_folder_masks_old_path_before_the_move() {
        // Design §7, scenario 21: bob reads everything except rh/direction; dev/secret.md is
        // moved there at commit 5 (no rights change since state 1).
        let h = with_moves(
            hist(vec![base(1, DIR_CLOSED, RHD)]),
            vec![mv(5, 0, "dev/secret.md", "rh/direction/secret.md")],
        );
        let v = view(&h, "bob").unwrap();
        assert_eq!(v.bounds, vec![c(5)]);
        assert_eq!(
            v.filter,
            nsp(&format!(
                "<{}:exclude[::rh/direction,::dev/secret.md],_:exclude[::rh/direction]",
                c(5)
            ))
        );
        // carole reads the destination: move not retained, simple filter.
        assert_eq!(filter(&h, "carole"), ":/");
        assert_eq!(filter(&h, "etienne"), ":/");
    }

    #[test]
    fn two_moves_bounds_in_history_order() {
        let h = with_moves(
            hist(vec![base(1, DIR_CLOSED, RHD)]),
            vec![
                mv(3, 0, "dev/a.md", "rh/direction/a.md"),
                mv(5, 0, "dev/b.md", "rh/direction/b.md"),
                // Reorganization inside a hidden folder: not retained.
                mv(6, 0, "rh/direction/a.md", "rh/direction/archives-a.md"),
            ],
        );
        assert_eq!(
            filter(&h, "bob"),
            nsp(&format!(
                "<{}:exclude[::rh/direction,::dev/a.md,::dev/b.md],<{}:exclude[::rh/direction,::dev/b.md],_:exclude[::rh/direction]",
                c(3),
                c(5)
            ))
        );
    }

    #[test]
    fn move_combined_with_grant_after_the_move() {
        // Grant of rh/direction to claire at commit 4 (state 1), after the move at commit 2
        // (state 0): boundaries in history order, <2 then <4.
        let h = with_moves(
            hist(vec![base(1, DIR_CLOSED, RHD), base(4, DIR_CLAIRE, RHD)]),
            vec![mv(2, 0, "rh/notes.md", "rh/direction/notes.md")],
        );
        // For claire, the destination is visible from 4 onward only: invisible at commit 2,
        // so rh/notes.md is masked before 2.
        assert_eq!(
            filter(&h, "claire"),
            nsp(&format!(
                "<{}:exclude[::rh/direction,::rh/notes.md],<{}:exclude[::rh/direction],_:nop",
                c(2),
                c(4)
            ))
        );
    }

    #[test]
    fn move_at_a_rights_commit_and_chain() {
        // Commit 2 changes rights AND moves; then rh/x.md → dev/x.md (visible) at commit 3
        // is not retained.
        let h = with_moves(
            hist(vec![
                base(1, DIR_CLOSED, RHD),
                base(2, DIR_CLOSED, RHD_CLAIRE),
            ]),
            vec![
                mv(2, 1, "rh/a.md", "rh/direction/a.md"),
                mv(3, 1, "rh/x.md", "dev/x.md"),
            ],
        );
        // bob does not read rh/direction: rh/a.md masked before 2.
        assert_eq!(
            filter(&h, "bob"),
            nsp(&format!(
                "<{}:exclude[::rh/direction,::rh/a.md],_:exclude[::rh/direction]",
                c(2)
            ))
        );
        // Chain: P→Q then Q→R, R invisible; Q masked before the 2nd, so invisible at the 1st.
        let h = with_moves(
            hist(vec![base(1, DIR_CLOSED, RHD)]),
            vec![
                mv(3, 0, "dev/p.md", "dev/q.md"),
                mv(4, 0, "dev/q.md", "rh/direction/r.md"),
            ],
        );
        assert_eq!(
            filter(&h, "bob"),
            nsp(&format!(
                "<{}:exclude[::rh/direction,::dev/p.md,::dev/q.md],<{}:exclude[::rh/direction,::dev/q.md],_:exclude[::rh/direction]",
                c(3),
                c(4)
            ))
        );
    }

    #[test]
    fn move_of_never_readable_path_is_ignored() {
        // P never readable before C: neither boundary nor exclusion.
        let h = with_moves(
            hist(vec![base(1, DIR_CLOSED, RHD)]),
            vec![mv(3, 0, "rh/direction/a.md", "rh/direction/b/a.md")],
        );
        assert_eq!(filter(&h, "bob"), ":/:exclude[::rh/direction]");
    }

    #[test]
    fn move_masking_in_a_composition() {
        // Composed view (unreadable root): exclusion goes into the item covering P.
        let root = "version: 2\ngrants: {}\n";
        let cb = "version: 2\ngrants:\n  bob: read\n";
        let s = state(
            &c(1),
            &[
                (".permissions", root),
                ("company-brain/.permissions", cb),
                ("dev/.permissions", cb),
            ],
        );
        let h = with_moves(hist(vec![s]), vec![mv(3, 0, "dev/a.md", "rh/a.md")]);
        assert_eq!(
            filter(&h, "bob"),
            nsp(&format!(
                "<{}:[::company-brain/,::dev/:exclude[::dev/a.md]],_:[::company-brain/,::dev/]",
                c(3)
            ))
        );
    }

    #[test]
    fn render_rev_forms() {
        let it = |inc: &str, ex: &[&str]| Item {
            include: inc.into(),
            excludes: ex.iter().map(|s| s.to_string()).collect(),
        };
        assert_eq!(render_rev(&[]), "empty");
        assert_eq!(render_rev(&[it("", &[])]), "nop");
        assert_eq!(
            render_rev(&[it("", &["a/", "b.md"])]),
            "exclude[::a/,::b.md]"
        );
        assert_eq!(render_rev(&[it("a/", &[])]), "[::a/]");
        assert_eq!(render_rev(&[it("a/", &["a/x/"])]), "[::a/:exclude[::a/x/]]");
        assert_eq!(
            render_rev(&[it("", &["d/"]), it("d/o/", &[])]),
            "[:/:exclude[::d/],::d/o/]"
        );
    }
}
