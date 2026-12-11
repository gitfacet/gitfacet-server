//! Pure, I/O-free push validation (push-control and permissions-format specs). The gateway
//! supplies the received commits (changed paths, modes, sizes, text of permission files),
//! the rules of base commit H, and the list of upstream paths at H; this module returns
//! refusal reasons, one per path.
//!
//! Rules applied:
//! - all roles are evaluated at base commit H (never on a state produced by the push);
//! - any path that is, contains, or lies beneath a hidden path, or differs from an upstream
//!   path only by case or Unicode normalization, is refused `unauthorized`;
//! - modified permission files are validated against the strict MVP format in the state
//!   produced by their commit (`format`);
//! - paths modified by a commit must share the same readers (`different-readers`), checked
//!   only if the push has no `unauthorized` refusal;
//! - at most one reason per path, priority `unauthorized` > `format` > `file-too-large` >
//!   `different-readers`; all-or-nothing.

use std::collections::{BTreeMap, BTreeSet};

use serde_yaml::Value;
use unicode_normalization::UnicodeNormalization;

use crate::compile::check as filter_path_ok;
use crate::model::{Acl, Role, ALL_GROUP};
use crate::parse::{group_name, permissions_dir, USERS_PATH};
use crate::resolve::{base_name, parent_dir};

/// Maximum size of a permission file, in bytes (64 KiB).
pub const MAX_RIGHTS_FILE_BYTES: u64 = 65_536;
/// Maximum number of refusal lines displayed; beyond this, `… and N more`.
pub const MAX_REFUSAL_LINES: usize = 20;
/// Git file mode for a symlink.
pub const MODE_SYMLINK: u32 = 0o120000;
/// Git file mode for a submodule entry.
pub const MODE_GITLINK: u32 = 0o160000;

/// Push refusal code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Code {
    Branch,
    FastForward,
    Merge,
    Unauthorized,
    Format,
    DifferentReaders,
    FileTooLarge,
    PushTooLarge,
    Upstream,
    /// Too many pushes from the same identity in one minute (SEC-15).
    RateLimit,
}

impl Code {
    pub fn as_str(self) -> &'static str {
        match self {
            Code::Branch => "branch",
            Code::FastForward => "fast-forward",
            Code::Merge => "merge",
            Code::Unauthorized => "unauthorized",
            Code::Format => "format",
            Code::DifferentReaders => "different-readers",
            Code::FileTooLarge => "file-too-large",
            Code::PushTooLarge => "push-too-large",
            Code::Upstream => "upstream",
            Code::RateLimit => "rate-limit",
        }
    }

    /// Fixed explanation for the code (empty for `format`, whose explanation depends on the case).
    pub fn explanation(self) -> &'static str {
        match self {
            Code::Branch => "only the main branch is accepted in the MVP",
            Code::FastForward => "run git pull --rebase and push again",
            Code::Merge => "redo your work with git pull --rebase",
            Code::Unauthorized => "write not allowed on this path",
            Code::Format => "",
            Code::DifferentReaders => {
                "split this commit by folder; to move a file, rename it alone (git mv) then edit it in a following commit"
            }
            Code::FileTooLarge => {
                "file larger than 100 MiB, rejected by GitHub (Git LFS not supported)"
            }
            Code::PushTooLarge => "push too large for the gateway: push in smaller batches",
            Code::Upstream => {
                "the upstream repository did not accept the push: try again, then contact the administrator if the failure persists"
            }
            Code::RateLimit => "too many pushes, retry in one minute",
        }
    }

    /// Priority rank for a given path (smaller = higher priority).
    fn rank(self) -> u8 {
        match self {
            Code::Unauthorized => 0,
            Code::Format => 1,
            Code::FileTooLarge => 2,
            Code::DifferentReaders => 3,
            _ => 4,
        }
    }
}

impl std::fmt::Display for Code {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Explanation for code `upstream` when `main` moved during the push.
pub const MAIN_MOVED: &str = "main changed during the push: run git pull --rebase and push again";

/// Cause of an upstream write failure (#23). The code sent to the client remains `upstream`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpstreamFailure {
    /// `main` moved: `MAIN_MOVED`.
    Conflict,
    /// The service token lacks write permission: `UPSTREAM_DENIED`.
    Denied,
    /// An upstream rule (protected branch, required check): `UPSTREAM_REJECTED`.
    Rejected,
    /// Other: default explanation of `Code::Upstream`.
    Unknown,
}

impl UpstreamFailure {
    /// Explanation sent to the client.
    pub fn explanation(self) -> &'static str {
        match self {
            UpstreamFailure::Conflict => MAIN_MOVED,
            UpstreamFailure::Denied => UPSTREAM_DENIED,
            UpstreamFailure::Rejected => UPSTREAM_REJECTED,
            UpstreamFailure::Unknown => Code::Upstream.explanation(),
        }
    }

    /// Log keyword (`cause=…`).
    pub fn cause(self) -> &'static str {
        match self {
            UpstreamFailure::Conflict => "conflict",
            UpstreamFailure::Denied => "permissions",
            UpstreamFailure::Rejected => "rejected",
            UpstreamFailure::Unknown => "unknown",
        }
    }
}

/// Explanation for code `upstream` when the service token cannot write.
pub const UPSTREAM_DENIED: &str =
    "the gateway does not have permission to write to the upstream repository: contact the administrator, retrying will not help";
/// Explanation for code `upstream` when an upstream rule rejected the push.
pub const UPSTREAM_REJECTED: &str =
    "the upstream repository rejected this push due to one of its rules (protected branch, required status check): contact the administrator";

const DENIED_MARKERS: &[&str] = &[
    "write access to repository not granted",
    "permission denied",
    "authentication failed",
    "invalid username or password",
    "bad credentials",
    "resource not accessible by integration",
    "returned error: 401",
    "returned error: 403",
];
const CONFLICT_MARKERS: &[&str] = &[
    "non-fast-forward",
    "fetch first",
    "stale info",
    "cannot lock ref",
];
const REJECTED_MARKERS: &[&str] = &[
    "protected branch",
    "gh006",
    "gh013",
    "repository rule violations",
    "refusing to allow",
    "hook declined",
    "push declined",
];

/// Classifies a `git push` failure to josh (blueprint §2.8), rules checked in order.
/// `stderr`: push error output; `head_moved`: whether the tip changed during the push.
pub fn classify_upstream_failure(stderr: &str, head_moved: bool) -> UpstreamFailure {
    if head_moved {
        return UpstreamFailure::Conflict;
    }
    let s = stderr.to_lowercase();
    let has = |markers: &[&str]| markers.iter().any(|m| s.contains(m));
    if has(DENIED_MARKERS) || permission_to_denied(&s) {
        UpstreamFailure::Denied
    } else if has(CONFLICT_MARKERS) {
        UpstreamFailure::Conflict
    } else if has(REJECTED_MARKERS) {
        UpstreamFailure::Rejected
    } else {
        UpstreamFailure::Unknown
    }
}

/// `permission to … denied` on the same line (GitHub message: `Permission to o/r.git
/// denied to x.`).
fn permission_to_denied(lower: &str) -> bool {
    lower.lines().any(|l| {
        l.find("permission to ")
            .is_some_and(|i| l[i + "permission to ".len()..].contains(" denied"))
    })
}

/// A refusal reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// Pushed path, or ref name for `branch` and `push-too-large`.
    pub path: String,
    pub code: Code,
    pub explanation: String,
}

impl Refusal {
    /// Refusal with the code's fixed explanation.
    pub fn new(path: impl Into<String>, code: Code) -> Refusal {
        Refusal {
            path: path.into(),
            code,
            explanation: code.explanation().to_string(),
        }
    }

    pub fn with(path: impl Into<String>, code: Code, explanation: impl Into<String>) -> Refusal {
        Refusal {
            path: path.into(),
            code,
            explanation: explanation.into(),
        }
    }

    /// Line sent to the client (git prepends `remote: `).
    pub fn line(&self) -> String {
        format!(
            "git-acl: denied: {}: {}: {}",
            self.path, self.code, self.explanation
        )
    }
}

/// Refusal lines: at most [`MAX_REFUSAL_LINES`], then `… and N more`.
pub fn render_refusals(refusals: &[Refusal]) -> Vec<String> {
    let mut lines: Vec<String> = refusals
        .iter()
        .take(MAX_REFUSAL_LINES)
        .map(Refusal::line)
        .collect();
    if refusals.len() > MAX_REFUSAL_LINES {
        lines.push(format!(
            "git-acl: … and {} more",
            refusals.len() - MAX_REFUSAL_LINES
        ));
    }
    lines
}

/// Version of a path in a tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Git mode (`0o100644`, `0o100755`, `0o120000`, `0o160000`).
    pub mode: u32,
    /// Object ID.
    pub oid: String,
    /// Size in bytes.
    pub size: u64,
    /// File text, provided for permission files ([`needs_text`]) of at most
    /// [`MAX_RIGHTS_FILE_BYTES`] valid UTF-8 bytes; `None` otherwise.
    pub text: Option<String>,
}

/// A path added (`old` absent), modified, or deleted (`new` absent) by a commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    pub path: String,
    pub old: Option<Entry>,
    pub new: Option<Entry>,
}

/// A new commit in the push, oldest first, with its changes relative to its parent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushCommit {
    pub id: String,
    pub changes: Vec<Change>,
}

/// What the gateway knows about base commit H.
pub struct PushContext<'a> {
    /// Identity performing the push.
    pub user: &'a str,
    /// Rules at H (backwards-compatible read).
    pub base: &'a Acl,
    /// Permission files at H: path → text.
    pub base_rights: &'a BTreeMap<String, String>,
    /// All file paths in the upstream repository at H.
    pub upstream_paths: &'a [String],
    /// Maximum size of a pushed file, in bytes.
    pub max_file_bytes: u64,
}

/// True if the gateway must provide this path's text ([`Entry::text`]): permission files
/// and every file under `.org/`.
pub fn needs_text(path: &str) -> bool {
    path.starts_with(".org/") || base_name(path) == ".permissions"
}

/// Recognized permission file in the MVP ("Recognized permission files").
fn rights_kind(path: &str) -> Option<RightsKind> {
    if let Some(rest) = path.strip_prefix(".org/") {
        return match rest {
            "agents.yaml" => Some(RightsKind::Agents),
            "users.yaml" => Some(RightsKind::Users),
            _ => {
                let name = rest.strip_prefix("groups/")?;
                if name.contains('/') {
                    return None;
                }
                if let Some(n) = name.strip_suffix(".yaml") {
                    Some(RightsKind::Group(n.to_string()))
                } else if name == "all.yml" {
                    Some(RightsKind::Group(ALL_GROUP.to_string()))
                } else {
                    None
                }
            }
        };
    }
    (base_name(path) == ".permissions").then_some(RightsKind::Permissions)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RightsKind {
    Agents,
    Users,
    Group(String),
    Permissions,
}

/// Comparison key: ignores case and Unicode normalization form.
fn fold(s: &str) -> String {
    s.nfc().flat_map(char::to_lowercase).nfc().collect()
}

/// The path and each of its parent folders: `a`, `a/b`, `a/b/c`.
fn prefixes(path: &str) -> impl Iterator<Item = &str> {
    path.match_indices('/')
        .map(move |(i, _)| &path[..i])
        .chain(std::iter::once(path))
}

fn is_permissions_variant(name: &str) -> bool {
    name != ".permissions" && fold(name) == ".permissions"
}

/// Readers of a path (`resolution-droits` capability): every authenticated human (`@all`),
/// or a set of identifiers. Agents are out of scope for this lot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Readers {
    All,
    Only(BTreeSet<String>),
}

impl Readers {
    /// `self` ⊆ `other`.
    pub fn subset_of(&self, other: &Readers) -> bool {
        match (self, other) {
            (_, Readers::All) => true,
            (Readers::All, Readers::Only(_)) => false,
            (Readers::Only(a), Readers::Only(b)) => a.is_subset(b),
        }
    }
}

/// All identities named by rules: super-admins, group members, principals.
fn universe(acl: &Acl) -> BTreeSet<String> {
    let mut u: BTreeSet<String> = acl.admins.iter().cloned().collect();
    for m in acl.groups.values() {
        u.extend(m.iter().cloned());
    }
    for p in acl.perms.values() {
        let scopes = std::iter::once(&p.folder).chain(p.files.values());
        for s in scopes {
            u.extend(s.grants.keys().filter(|k| !k.starts_with('@')).cloned());
        }
    }
    u
}

/// Readers of `path` in `acl`. An identity not named by the rules only has `@all` rights:
/// if it can read the path, everyone can read it.
pub fn readers(acl: &Acl, universe: &BTreeSet<String>, path: &str) -> Readers {
    // Empty identifier: never valid, so member of no group and never named.
    if acl.file_role("", path).is_some() {
        return Readers::All;
    }
    Readers::Only(
        universe
            .iter()
            .filter(|u| acl.file_role(u, path).is_some())
            .cloned()
            .collect(),
    )
}

/// `readers(dest) ⊆ readers(src)` in `acl`.
pub fn readers_subset(acl: &Acl, dest: &str, src: &str) -> bool {
    let u = universe(acl);
    readers(acl, &u, dest).subset_of(&readers(acl, &u, src))
}

/// Exact renames in a commit: `(old, new)`, paired by identical basename first, then in path
/// order (design section 7). `None` if the commit contains anything else.
pub fn exact_renames(changes: &[Change]) -> Option<Vec<(String, String)>> {
    let mut dels: Vec<&Change> = Vec::new();
    let mut adds: Vec<&Change> = Vec::new();
    for c in changes {
        match (&c.old, &c.new) {
            (Some(_), None) => dels.push(c),
            (None, Some(_)) => adds.push(c),
            _ => return None,
        }
    }
    if dels.is_empty() || dels.len() != adds.len() {
        return None;
    }
    dels.sort_by(|a, b| a.path.cmp(&b.path));
    adds.sort_by(|a, b| a.path.cmp(&b.path));
    let oid = |c: &Change, new: bool| {
        let e = if new { c.new.as_ref() } else { c.old.as_ref() };
        e.map(|e| e.oid.clone()).unwrap_or_default()
    };
    let mut used = vec![false; adds.len()];
    let mut pairs: Vec<Option<usize>> = vec![None; dels.len()];
    // Same content and same filename first.
    for (i, d) in dels.iter().enumerate() {
        if let Some(j) = (0..adds.len()).find(|&j| {
            !used[j]
                && oid(adds[j], true) == oid(d, false)
                && base_name(&adds[j].path) == base_name(&d.path)
        }) {
            used[j] = true;
            pairs[i] = Some(j);
        }
    }
    // Then same content, in path order.
    for (i, d) in dels.iter().enumerate() {
        if pairs[i].is_some() {
            continue;
        }
        let j = (0..adds.len()).find(|&j| !used[j] && oid(adds[j], true) == oid(d, false))?;
        used[j] = true;
        pairs[i] = Some(j);
    }
    Some(
        dels.iter()
            .zip(pairs)
            .map(|(d, j)| (d.path.clone(), adds[j.unwrap()].path.clone()))
            .collect(),
    )
}

/// Refusals by path, at most one per path according to priority.
#[derive(Default)]
struct Reasons(BTreeMap<String, Refusal>);

impl Reasons {
    fn add(&mut self, r: Refusal) {
        match self.0.get(&r.path) {
            Some(cur) if cur.code.rank() <= r.code.rank() => {}
            _ => {
                self.0.insert(r.path.clone(), r);
            }
        }
    }
    fn has_unauthorized(&self) -> bool {
        self.0.values().any(|r| r.code == Code::Unauthorized)
    }
}

/// Full push validation. Empty: accepted.
pub fn check_push(ctx: &PushContext<'_>, commits: &[PushCommit]) -> Vec<Refusal> {
    let user = ctx.user;
    let acl = ctx.base;
    let mut reasons = Reasons::default();

    // Upstream paths at H: files, folders, hidden paths, folded keys.
    let upstream_files: BTreeSet<&str> = ctx.upstream_paths.iter().map(String::as_str).collect();
    let mut all_dirs: BTreeSet<&str> = BTreeSet::new();
    let mut visible_dirs: BTreeSet<&str> = BTreeSet::new();
    let mut hidden: BTreeSet<&str> = BTreeSet::new();
    for f in &upstream_files {
        let visible = acl.file_role(user, f).is_some();
        if !visible {
            hidden.insert(f);
        }
        let mut d = parent_dir(f);
        while !d.is_empty() {
            all_dirs.insert(d);
            if visible {
                visible_dirs.insert(d);
            }
            d = parent_dir(d);
        }
    }
    hidden.extend(all_dirs.difference(&visible_dirs).copied());
    let mut folded: BTreeMap<String, BTreeSet<&str>> = BTreeMap::new();
    for p in upstream_files.iter().chain(all_dirs.iter()) {
        folded.entry(fold(p)).or_default().insert(p);
    }
    let differs_from_upstream = |p: &str| {
        folded
            .get(&fold(p))
            .is_some_and(|s| s.iter().any(|u| *u != p))
    };
    // The path or one of its parents is hidden, or a hidden path lies beneath it.
    let touches_hidden = |p: &str| {
        let lo = format!("{p}/");
        let hi = format!("{p}0"); // '0' follows '/' in byte order
        prefixes(p).any(|q| hidden.contains(q))
            || hidden
                .range::<str, _>((
                    std::ops::Bound::Included(lo.as_str()),
                    std::ops::Bound::Excluded(hi.as_str()),
                ))
                .next()
                .is_some()
    };

    // Pushed paths present after their commit: mutually ambiguous names.
    let mut pushed_prefixes: BTreeMap<String, BTreeSet<&str>> = BTreeMap::new();
    for c in commits.iter().flat_map(|c| &c.changes) {
        if c.new.is_some() {
            for q in prefixes(&c.path) {
                pushed_prefixes.entry(fold(q)).or_default().insert(q);
            }
        }
    }

    // 1. Per-path checks at base commit H.
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for c in commits.iter().flat_map(|c| &c.changes) {
        let p = c.path.as_str();
        let name = base_name(p);
        let variant = is_permissions_variant(name);
        // Write permission, evaluated at H.
        let allowed = if p.starts_with(".org/") {
            acl.is_admin(user)
        } else if name == ".permissions" || variant {
            acl.dir_role(user, parent_dir(p)) == Some(Role::Admin)
        } else {
            let creating = !upstream_files.contains(p);
            acl.file_role(user, p) >= Some(Role::Write)
                && (!creating || acl.dir_role(user, parent_dir(p)) >= Some(Role::Write))
        };
        let collides = touches_hidden(p)
            || prefixes(p)
                .filter(|q| !(variant && *q == p))
                .any(differs_from_upstream);
        if !allowed || collides {
            reasons.add(Refusal::new(p, Code::Unauthorized));
            continue;
        }
        if variant {
            reasons.add(Refusal::with(
                p,
                Code::Format,
                "reserved name, only lowercase .permissions is accepted",
            ));
        }
        if let Some(new) = &c.new {
            if p.chars().any(char::is_control) {
                // Path is echoed in the refusal line: never return newlines or control chars.
                let shown: String = p
                    .chars()
                    .map(|ch| if ch.is_control() { '?' } else { ch })
                    .collect();
                reasons.add(Refusal::with(
                    &shown,
                    Code::Format,
                    "control character in path",
                ));
            }
            if new.mode == MODE_SYMLINK || new.mode == MODE_GITLINK || name == ".gitmodules" {
                reasons.add(Refusal::with(
                    p,
                    Code::Format,
                    "symlinks and submodules are not allowed",
                ));
            }
            if p.starts_with(".org/") && rights_kind(p).is_none() {
                reasons.add(Refusal::with(p, Code::Format, "file not allowed in .org/"));
            }
            if prefixes(p).any(|q| pushed_prefixes.get(&fold(q)).is_some_and(|s| s.len() > 1)) {
                reasons.add(Refusal::with(
                    p,
                    Code::Format,
                    "ambiguous name: two pushed paths differ only by case or Unicode normalization",
                ));
            }
            if new.size > ctx.max_file_bytes {
                reasons.add(Refusal::new(p, Code::FileTooLarge));
            }
        }
        seen.insert(p);
    }

    // 1b. Names that cannot be represented in a josh filter (SEC-14): a `.permissions` in a
    // folder outside the allowlist, or moving such a file to a folder with different readers,
    // would make some identities' filters uncompilable.
    const UNSUPPORTED: &str = "unsupported folder name";
    for c in commits.iter().flat_map(|c| &c.changes) {
        let p = c.path.as_str();
        if c.new.is_some()
            && base_name(p) == ".permissions"
            && filter_path_ok(parent_dir(p)).is_err()
        {
            reasons.add(Refusal::with(p, Code::Format, UNSUPPORTED));
        }
    }
    for commit in commits {
        let Some(pairs) = exact_renames(&commit.changes) else {
            continue;
        };
        let u = universe(acl);
        for (src, dst) in pairs {
            let exotic = filter_path_ok(&src).is_err() || filter_path_ok(&dst).is_err();
            if exotic && readers(acl, &u, &dst) != readers(acl, &u, &src) {
                reasons.add(Refusal::with(dst.as_str(), Code::Format, UNSUPPORTED));
            }
        }
    }

    // 2. Permission files, validated in the state produced by each commit.
    let mut rights: BTreeMap<String, RightsText> = ctx
        .base_rights
        .iter()
        .map(|(p, t)| (p.clone(), RightsText::Text(t.clone())))
        .collect();
    let mut states: Vec<Option<Acl>> = Vec::with_capacity(commits.len());
    for commit in commits {
        let mut changed: Vec<&Change> = Vec::new();
        for c in &commit.changes {
            if !needs_text(&c.path) {
                continue;
            }
            match &c.new {
                Some(e) => {
                    let t = match (&e.text, e.size > MAX_RIGHTS_FILE_BYTES) {
                        (_, true) => RightsText::TooBig(e.size),
                        (Some(t), false) => RightsText::Text(t.clone()),
                        (None, false) => RightsText::NotUtf8,
                    };
                    rights.insert(c.path.clone(), t);
                }
                None => {
                    rights.remove(&c.path);
                }
            }
            changed.push(c);
        }
        for c in changed {
            if let Err(msg) = validate_change(&c.path, c.new.is_some(), &rights) {
                reasons.add(Refusal::with(&c.path, Code::Format, msg));
            }
        }
        // Rules of this state (backwards-compatible read) for computing readers.
        let texts: Vec<(&str, &str)> = rights
            .iter()
            .filter_map(|(p, t)| match t {
                RightsText::Text(t) => Some((p.as_str(), t.as_str())),
                _ => None,
            })
            .collect();
        let valid = rights.values().all(|t| matches!(t, RightsText::Text(_)));
        states.push(if valid {
            match Acl::from_files(texts) {
                Ok(acl) => Some(acl),
                Err(e) => {
                    // The directory links files together (every cited name must be declared):
                    // its errors are refusals, otherwise the pushed tip would make the repo unavailable.
                    for msg in e.0.iter().filter(|m| m.contains(USERS_PATH)) {
                        reasons.add(Refusal::with(USERS_PATH, Code::Format, msg.clone()));
                    }
                    None
                }
            }
        } else {
            None
        });
    }

    // 3. Same readers per commit, only when there are no unauthorized refusals.
    if !reasons.has_unauthorized() {
        for (commit, state) in commits.iter().zip(&states) {
            let Some(state) = state else { continue };
            if commit.changes.is_empty() {
                continue;
            }
            let u = universe(state);
            let rd = |p: &str| readers(state, &u, p);
            let first = rd(&commit.changes[0].path);
            if commit.changes.iter().all(|c| rd(&c.path) == first) {
                continue;
            }
            let renames_ok = exact_renames(&commit.changes).is_some_and(|pairs| {
                let dest0 = rd(&pairs[0].1);
                pairs
                    .iter()
                    .all(|(src, dst)| rd(dst) == dest0 && rd(dst).subset_of(&rd(src)))
            });
            if renames_ok {
                continue;
            }
            let p = commit
                .changes
                .iter()
                .map(|c| c.path.as_str())
                .min()
                .unwrap_or_default();
            if !reasons.0.contains_key(p) {
                reasons.add(Refusal::new(p, Code::DifferentReaders));
            }
        }
    }

    reasons.0.into_values().collect()
}

#[derive(Debug, Clone)]
enum RightsText {
    Text(String),
    TooBig(u64),
    NotUtf8,
}

/// Validates a created, modified, or deleted permission file in the `rights` state produced
/// by its commit.
fn validate_change(
    path: &str,
    present: bool,
    rights: &BTreeMap<String, RightsText>,
) -> Result<(), String> {
    let kind = rights_kind(path);
    if !present {
        return match kind {
            Some(RightsKind::Users) => Err(format!("{USERS_PATH} is required")),
            Some(RightsKind::Group(name)) => {
                let needle = format!("@{name}");
                for (p, t) in rights {
                    if permissions_dir(p).is_none() || p.starts_with(".org/") {
                        continue;
                    }
                    if let RightsText::Text(t) = t {
                        if grants_mention(t, &needle) {
                            return Err(format!("group \"{name}\" is still used by {p}"));
                        }
                    }
                }
                Ok(())
            }
            _ => Ok(()),
        };
    }
    let Some(kind) = kind else {
        // Unrecognized file under .org/: already refused during per-path validation.
        return Ok(());
    };
    if path.starts_with(".org/") && base_name(path) == ".permissions" {
        return Err("file not allowed in .org/".into());
    }
    let text = match rights.get(path) {
        Some(RightsText::Text(t)) => t,
        Some(RightsText::TooBig(n)) => {
            return Err(format!(
                "permission file is {n} bytes, limit {MAX_RIGHTS_FILE_BYTES} bytes"
            ))
        }
        Some(RightsText::NotUtf8) | None => {
            return Err("unreadable permission file: UTF-8 encoding expected".into())
        }
    };
    let groups: BTreeSet<String> = rights
        .keys()
        .filter_map(|p| group_name(p))
        .filter(|n| *n != ALL_GROUP)
        .map(str::to_string)
        .collect();
    let map = yaml_map(text)?;
    match kind {
        RightsKind::Permissions => validate_permissions(&map, &groups),
        RightsKind::Group(name) => validate_group(&name, &map),
        RightsKind::Agents => validate_agents(&map),
        // Names, subjects and emails are checked with the whole state (declared names) by
        // `Acl::from_files`; here the shape and the super-admins.
        RightsKind::Users => validate_users(&map),
    }
}

/// True if a `.permissions` file mentions principal `needle` in `grants` (tolerant read).
fn grants_mention(text: &str, needle: &str) -> bool {
    let Ok(Value::Mapping(m)) = serde_yaml::from_str::<Value>(text) else {
        return false;
    };
    let mention = |g: Option<&Value>| match g {
        Some(Value::Mapping(g)) => g.keys().any(|k| k.as_str() == Some(needle)),
        _ => false,
    };
    if mention(m.get("grants")) {
        return true;
    }
    match m.get("files") {
        Some(Value::Mapping(files)) => files.values().any(|f| match f {
            Value::Mapping(f) => mention(f.get("grants")),
            _ => false,
        }),
        _ => false,
    }
}

type Map = Vec<(String, Value)>;

/// Single YAML document whose root is a string-keyed mapping, without anchors, aliases,
/// tags, or duplicate keys.
fn yaml_map(text: &str) -> Result<Map, String> {
    if has_anchor_or_alias(text) {
        return Err("YAML anchors, aliases, and tags are not allowed".into());
    }
    let v: Value = serde_yaml::from_str(text).map_err(|e| format!("invalid YAML: {e}"))?;
    let Value::Mapping(m) = v else {
        return Err("file must be a YAML mapping (keys and values)".into());
    };
    let mut out = Vec::with_capacity(m.len());
    for (k, v) in m {
        let Value::String(k) = k else {
            return Err("non-string key".into());
        };
        if matches!(v, Value::Tagged(_)) {
            return Err("YAML anchors, aliases, and tags are not allowed".into());
        }
        out.push((k, v));
    }
    Ok(out)
}

/// Coarse detector for YAML anchors (`&x`), aliases (`*x`), and tags (`!x`) in value position,
/// outside comments and quoted strings.
fn has_anchor_or_alias(text: &str) -> bool {
    for line in text.lines() {
        let mut in_single = false;
        let mut in_double = false;
        let mut prev = ' ';
        for c in line.chars() {
            match c {
                '\'' if !in_double => in_single = !in_single,
                '"' if !in_single => in_double = !in_double,
                '#' if !in_single && !in_double && (prev == ' ' || prev == '\t') => break,
                '&' | '*' | '!'
                    if !in_single && !in_double && matches!(prev, ' ' | '\t' | '[' | ',' | '{') =>
                {
                    return true
                }
                _ => {}
            }
            prev = c;
        }
    }
    false
}

/// Identifier: `^[a-z0-9][a-z0-9._-]*$`.
fn is_person_id(s: &str) -> bool {
    let mut chars = s.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_lowercase() || c.is_ascii_digit())
        && chars
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'))
}

/// Group name: `^[a-z0-9][a-z0-9-]*$`.
fn is_group_name(s: &str) -> bool {
    let mut chars = s.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_lowercase() || c.is_ascii_digit())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

fn unsupported(key: &str) -> Option<&'static str> {
    match key {
        "files" => Some(
            "key \"files\" is not supported in the MVP; place the file in a subfolder with inherit: false",
        ),
        "push_mode" => {
            Some("key \"push_mode\" is not supported in the MVP (all pushes go directly to main)")
        }
        "history_on_grant" => Some(
            "key \"history_on_grant\" is not supported in the MVP (nothing prior to the grant is shown)",
        ),
        "owners" => Some(
            "key \"owners\" is not supported in the MVP (only super-admins modify .org/)",
        ),
        _ => None,
    }
}

fn check_keys(map: &Map, allowed: &[&str]) -> Result<(), String> {
    for (k, _) in map {
        if allowed.contains(&k.as_str()) {
            continue;
        }
        return Err(match unsupported(k) {
            Some(m) => m.to_string(),
            None => format!("unknown key \"{k}\""),
        });
    }
    Ok(())
}

fn get<'a>(map: &'a Map, key: &str) -> Option<&'a Value> {
    map.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

fn check_version(map: &Map, expected: u64) -> Result<(), String> {
    match get(map, "version") {
        Some(Value::Number(n)) if n.as_u64() == Some(expected) => Ok(()),
        _ => Err(format!("version must be {expected}")),
    }
}

fn validate_permissions(map: &Map, groups: &BTreeSet<String>) -> Result<(), String> {
    check_keys(map, &["version", "inherit", "grants"])?;
    check_version(map, 2)?;
    match get(map, "inherit") {
        None | Some(Value::Bool(_)) => {}
        Some(_) => return Err("inherit must be true or false".into()),
    }
    let grants = match get(map, "grants") {
        None => return Ok(()),
        Some(Value::Mapping(g)) => g,
        Some(_) => return Err("grants must be a mapping (write grants: {} to grant none)".into()),
    };
    let mut seen = BTreeSet::new();
    for (k, v) in grants {
        let Some(k) = k.as_str() else {
            return Err("invalid principal (string expected)".into());
        };
        if !seen.insert(k) {
            return Err(format!("duplicate key \"{k}\""));
        }
        match k.strip_prefix('@') {
            Some(ALL_GROUP) => {}
            Some(g) => {
                if !groups.contains(g) {
                    return Err(format!("unknown group \"{g}\""));
                }
            }
            None => {
                if !is_person_id(k) {
                    return Err(format!("invalid principal \"{k}\" (lowercase only)"));
                }
            }
        }
        match v.as_str() {
            Some("read" | "write" | "admin") => {}
            Some(r) => return Err(format!("unknown role \"{r}\" (read, write, or admin)")),
            None => {
                return Err(format!(
                    "unknown role \"{}\" (read, write, or admin)",
                    yaml_scalar(v)
                ))
            }
        }
    }
    Ok(())
}

fn yaml_scalar(v: &Value) -> String {
    serde_yaml::to_string(v)
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

fn id_list(map: &Map, key: &str, required: bool) -> Result<Vec<String>, String> {
    match get(map, key) {
        None if required => Err(format!("{key} must contain at least one identifier")),
        None => Ok(vec![]),
        Some(Value::Sequence(s)) => {
            let mut out = Vec::with_capacity(s.len());
            for v in s {
                match v.as_str() {
                    Some(id) => out.push(id.to_string()),
                    None => return Err(format!("{key} must be a list of identifiers")),
                }
            }
            Ok(out)
        }
        Some(_) => Err(format!("{key} must be a list of identifiers")),
    }
}

fn validate_users(map: &Map) -> Result<(), String> {
    check_keys(map, &["version", "users"])?;
    check_version(map, u64::from(crate::parse::USERS_VERSION))?;
    let users = match get(map, "users") {
        Some(Value::Mapping(u)) => u,
        _ => return Err("users must be a map of name → entry".into()),
    };
    let mut admins = 0;
    for (name, entry) in users {
        let name = name.as_str().unwrap_or_default();
        let Value::Mapping(entry) = entry else {
            return Err(format!("entry \"{name}\" must be a map"));
        };
        // Unknown keys, names, subjects and emails: refused by `Acl::from_files`.
        match entry.get("admin") {
            None | Some(Value::Bool(false)) => {}
            Some(Value::Bool(true)) => admins += 1,
            Some(_) => return Err(format!("\"{name}\": admin must be true or false")),
        }
    }
    if admins == 0 {
        return Err("users must contain at least one entry with admin: true".into());
    }
    Ok(())
}

fn validate_group(name: &str, map: &Map) -> Result<(), String> {
    if name == ALL_GROUP {
        return Err("group \"all\" is built-in, remove .org/groups/all.yaml".into());
    }
    if !is_group_name(name) {
        return Err("invalid group name".into());
    }
    check_keys(map, &["version", "members"])?;
    check_version(map, 1)?;
    let members = id_list(map, "members", false)?;
    let mut seen = BTreeSet::new();
    for m in &members {
        if m.starts_with('@') {
            return Err(format!("nested group not allowed \"{m}\""));
        }
        if m.starts_with("agent-") {
            return Err(
                "an agent cannot be a group member (grant permissions directly to its identifier)"
                    .into(),
            );
        }
        if !is_person_id(m) {
            return Err(format!("invalid principal \"{m}\" (lowercase only)"));
        }
        if !seen.insert(m) {
            return Err(format!("duplicate identifier \"{m}\""));
        }
    }
    Ok(())
}

fn validate_agents(map: &Map) -> Result<(), String> {
    check_keys(map, &["version", "agents"])?;
    check_version(map, 1)?;
    let agents = match get(map, "agents") {
        None => return Ok(()),
        Some(Value::Mapping(a)) => a,
        Some(_) => return Err("agents must be an email → identifier mapping".into()),
    };
    let mut ids = BTreeSet::new();
    for (email, id) in agents {
        let email = email.as_str().unwrap_or_default();
        if email != email.to_lowercase() || email.matches('@').count() != 1 {
            return Err(format!("invalid agent email \"{email}\""));
        }
        let id = id.as_str().unwrap_or_default();
        let ok = id.strip_prefix("agent-").is_some_and(is_person_id);
        if !ok {
            return Err(format!(
                "invalid agent identifier \"{id}\" (prefix agent- followed by an identifier)"
            ));
        }
        if !ids.insert(id) {
            return Err(format!("duplicate identifier \"{id}\""));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Directory of the fixture: antoine and etienne are super-admins.
    fn users_yaml(names: &[&str]) -> String {
        let mut out = String::from("version: 2\nusers:\n");
        for (i, n) in names.iter().enumerate() {
            out.push_str(&format!("  {n}:\n    sub: user_{i}\n"));
            if matches!(*n, "antoine" | "etienne") {
                out.push_str("    admin: true\n");
            }
        }
        out
    }
    const NAMES: &[&str] = &[
        "alice",
        "antoine",
        "bob",
        "carole",
        "claire",
        "etienne",
        "julien",
        "prestataire",
    ];

    /// Reference fixture from tests/e2e/SCENARIOS.md (rules only).
    fn rights() -> BTreeMap<String, String> {
        let perms = |grants: &str, inherit: bool| {
            format!(
                "version: 2\n{}grants:\n{grants}",
                if inherit { "" } else { "inherit: false\n" }
            )
        };
        [
            (".org/users.yaml", users_yaml(NAMES)),
            (
                ".org/groups/dev.yaml",
                "version: 1\nmembers:\n  - alice\n  - bob\n  - prestataire\n".into(),
            ),
            (
                ".org/groups/rh.yaml",
                "version: 1\nmembers:\n  - carole\n  - claire\n".into(),
            ),
            (
                ".org/groups/rh-directors.yaml",
                "version: 1\nmembers:\n  - carole\n".into(),
            ),
            (
                ".org/groups/managers.yaml",
                "version: 1\nmembers:\n  - alice\n  - julien\n".into(),
            ),
            (".permissions", perms("  \"@all\": read\n", true)),
            (
                "company-brain/.permissions",
                perms("  \"@dev\": write\n", true),
            ),
            (
                "dev/.permissions",
                perms("  \"@dev\": write\n  alice: admin\n", true),
            ),
            ("dev/archives/.permissions", perms("  bob: read\n", true)),
            (
                "rh/.permissions",
                perms(
                    "  \"@all\": read\n  \"@rh\": write\n  \"@rh-directors\": admin\n",
                    true,
                ),
            ),
            (
                "rh/direction/.permissions",
                perms("  \"@rh-directors\": admin\n", false),
            ),
            (
                "rh/direction/annonce-publique/.permissions",
                perms("  \"@managers\": read\n  \"@rh-directors\": admin\n", false),
            ),
            (
                "rh/archives/confidentiel/.permissions",
                perms("  \"@rh-directors\": admin\n", false),
            ),
            ("users/alice/.permissions", perms("  alice: admin\n", false)),
            ("users/bob/.permissions", perms("  bob: admin\n", false)),
            (
                "juridique/.permissions",
                perms("  \"@managers\": read\n", false),
            ),
        ]
        .into_iter()
        .map(|(p, t)| (p.to_string(), t))
        .collect()
    }

    fn paths() -> Vec<String> {
        let mut p: Vec<String> = rights().keys().cloned().collect();
        p.extend(
            [
                "README.md",
                "company-brain/SKILL.md",
                "dev/choix-tech.md",
                "dev/notes.md",
                "dev/sous-dossier/guide.md",
                "dev/archives/2025.md",
                "rh/politique-rh.md",
                "rh/note-interne.md",
                "rh/direction/grille-salaires.md",
                "rh/direction/annonce-publique/communique.md",
                "rh/archives/2025.md",
                "rh/archives/confidentiel/audit.md",
                "users/alice/notes.md",
                "users/bob/notes.md",
                "juridique/statuts.md",
            ]
            .map(String::from),
        );
        p
    }

    struct Fx {
        rights: BTreeMap<String, String>,
        acl: Acl,
        paths: Vec<String>,
    }

    fn fx() -> Fx {
        let rights = rights();
        let acl = Acl::from_files(rights.iter().map(|(p, t)| (p.as_str(), t.as_str()))).unwrap();
        Fx {
            rights,
            acl,
            paths: paths(),
        }
    }

    fn blob(oid: &str, text: Option<&str>) -> Entry {
        Entry {
            mode: 0o100644,
            oid: oid.into(),
            size: text.map_or(10, |t| t.len() as u64),
            text: text.map(String::from),
        }
    }
    fn add(path: &str, oid: &str) -> Change {
        let text = needs_text(path).then_some("version: 2\n");
        Change {
            path: path.into(),
            old: None,
            new: Some(blob(oid, text)),
        }
    }
    fn add_text(path: &str, text: &str) -> Change {
        Change {
            path: path.into(),
            old: None,
            new: Some(blob("n", Some(text))),
        }
    }
    fn modify(path: &str) -> Change {
        Change {
            path: path.into(),
            old: Some(blob("o", None)),
            new: Some(blob("n", None)),
        }
    }
    fn modify_text(path: &str, text: &str) -> Change {
        Change {
            path: path.into(),
            old: Some(blob("o", None)),
            new: Some(blob("n", Some(text))),
        }
    }
    fn del(path: &str, oid: &str) -> Change {
        Change {
            path: path.into(),
            old: Some(blob(oid, None)),
            new: None,
        }
    }
    fn commit(changes: Vec<Change>) -> PushCommit {
        PushCommit {
            id: "c".into(),
            changes,
        }
    }

    fn check(f: &Fx, user: &str, commits: Vec<PushCommit>) -> Vec<(String, Code)> {
        let ctx = PushContext {
            user,
            base: &f.acl,
            base_rights: &f.rights,
            upstream_paths: &f.paths,
            max_file_bytes: 1000,
        };
        check_push(&ctx, &commits)
            .into_iter()
            .map(|r| (r.path, r.code))
            .collect()
    }
    fn lines(f: &Fx, user: &str, commits: Vec<PushCommit>) -> Vec<String> {
        let ctx = PushContext {
            user,
            base: &f.acl,
            base_rights: &f.rights,
            upstream_paths: &f.paths,
            max_file_bytes: 1000,
        };
        render_refusals(&check_push(&ctx, &commits))
    }
    fn one(p: &str, c: Code) -> Vec<(String, Code)> {
        vec![(p.to_string(), c)]
    }
    use Code::*;

    #[test]
    fn users_directory_is_pushable_only_when_complete() {
        let f = fx();
        let admin = "antoine";
        let mut more = NAMES.to_vec();
        more.push("zoe");
        let ok = users_yaml(&more);
        assert_eq!(
            check(
                &f,
                admin,
                vec![commit(vec![modify_text(".org/users.yaml", &ok)])]
            ),
            vec![]
        );
        // A name cited by the rules is missing: refused, the head would be unreadable (503).
        let partial = users_yaml(
            &NAMES
                .iter()
                .copied()
                .filter(|n| *n != "bob")
                .collect::<Vec<_>>(),
        );
        let r = lines(
            &f,
            admin,
            vec![commit(vec![modify_text(".org/users.yaml", &partial)])],
        );
        assert!(r.iter().any(|l| l.contains("\"bob\" missing")), "{r:?}");
        // No super-admin left: refused.
        let r = lines(
            &f,
            admin,
            vec![commit(vec![modify_text(
                ".org/users.yaml",
                &ok.replace("    admin: true\n", ""),
            )])],
        );
        assert!(
            r.iter()
                .any(|l| l.contains("at least one entry with admin: true")),
            "{r:?}"
        );
        // Old format: refused.
        let r = lines(
            &f,
            admin,
            vec![commit(vec![modify_text(
                ".org/users.yaml",
                &ok.replace("version: 2", "version: 1"),
            )])],
        );
        assert!(r.iter().any(|l| l.contains("version must be 2")), "{r:?}");
        // Only a super-admin writes the directory.
        assert!(!check(
            &f,
            "bob",
            vec![commit(vec![modify_text(".org/users.yaml", &ok)])]
        )
        .is_empty());
        // The legacy .org/admins.yaml is no longer a rights file.
        assert_eq!(
            lines(
                &f,
                admin,
                vec![commit(vec![add_text(
                    ".org/admins.yaml",
                    "version: 1\nadmins:\n  - bob\n"
                )])]
            ),
            vec!["git-acl: denied: .org/admins.yaml: format: file not allowed in .org/"]
        );
    }

    #[test]
    fn additions() {
        let f = fx();
        for (u, p) in [
            ("bob", "dev/nouveau.md"),
            ("bob", "dev/sous-dossier/tuto.md"),
            ("bob", "dev/sprint-1/plan.md"),
            ("bob", "dev/archives/2026.md"),
            ("alice", "dev/adr.md"),
            ("carole", "rh/direction/budget.md"),
            ("alice", "users/alice/todo.md"),
            ("antoine", "juridique/annexe.md"),
        ] {
            assert!(
                check(&f, u, vec![commit(vec![add(p, "x")])]).is_empty(),
                "{u} {p}"
            );
        }
        for (u, p) in [
            ("alice", "note-racine.md"),
            ("zoe", "note-racine.md"),
            ("bob", "rh/intrus.md"),
            ("julien", "dev/intrus.md"),
            ("zoe", "company-brain/intrus.md"),
            ("bob", "rh/nimportequoi/x.md"),
            ("bob", "rh/direction/x.md"),
            ("alice", "users/bob/x.md"),
            ("claire", "rh/direction/x.md"),
        ] {
            assert_eq!(
                check(&f, u, vec![commit(vec![add(p, "x")])]),
                one(p, Unauthorized),
                "{u} {p}"
            );
        }
        assert_eq!(
            lines(&f, "bob", vec![commit(vec![add("rh/nimportequoi/x.md", "x")])]),
            vec!["git-acl: denied: rh/nimportequoi/x.md: unauthorized: write not allowed on this path"]
        );
    }

    #[test]
    fn permissions_and_org_rights() {
        let f = fx();
        let p = "version: 2\ninherit: false\ngrants:\n  alice: admin\n";
        assert_eq!(
            check(
                &f,
                "bob",
                vec![commit(vec![add_text("dev/secret/.permissions", p)])]
            ),
            one("dev/secret/.permissions", Unauthorized)
        );
        assert!(check(
            &f,
            "alice",
            vec![commit(vec![add_text("dev/secret/.permissions", p)])]
        )
        .is_empty());
        let g = "version: 1\nmembers:\n  - julien\n";
        assert_eq!(
            check(
                &f,
                "carole",
                vec![commit(vec![add_text(".org/groups/ops.yaml", g)])]
            ),
            one(".org/groups/ops.yaml", Unauthorized)
        );
        assert!(check(
            &f,
            "antoine",
            vec![commit(vec![add_text(".org/groups/ops.yaml", g)])]
        )
        .is_empty());
        assert_eq!(
            lines(&f, "antoine", vec![commit(vec![add_text(".org/groups/all.yaml", g)])]),
            vec!["git-acl: denied: .org/groups/all.yaml: format: group \"all\" is built-in, remove .org/groups/all.yaml"]
        );
        // M11: roles evaluated at H, even if an earlier commit in the push grants admin.
        let elev = "version: 2\ngrants:\n  \"@all\": read\n  \"@rh\": write\n  \"@rh-directors\": admin\n  claire: admin\n";
        assert_eq!(
            check(
                &f,
                "claire",
                vec![
                    commit(vec![modify_text("rh/.permissions", elev)]),
                    commit(vec![add_text("rh/prive/.permissions", p)]),
                ]
            ),
            vec![
                ("rh/.permissions".to_string(), Unauthorized),
                ("rh/prive/.permissions".to_string(), Unauthorized)
            ]
        );
    }

    #[test]
    fn deletions() {
        let f = fx();
        assert!(check(&f, "bob", vec![commit(vec![del("dev/notes.md", "a")])]).is_empty());
        assert!(check(
            &f,
            "carole",
            vec![commit(vec![del("rh/direction/grille-salaires.md", "a")])]
        )
        .is_empty());
        // S07: deleting a visible file next to a hidden subfolder.
        assert!(check(
            &f,
            "claire",
            vec![commit(vec![del("rh/archives/2025.md", "a")])]
        )
        .is_empty());
        assert_eq!(
            check(
                &f,
                "alice",
                vec![commit(vec![del(
                    "rh/direction/annonce-publique/communique.md",
                    "a"
                )])]
            ),
            one("rh/direction/annonce-publique/communique.md", Unauthorized)
        );
        assert_eq!(
            check(&f, "bob", vec![commit(vec![del("dev/.permissions", "a")])]),
            one("dev/.permissions", Unauthorized)
        );
        assert!(check(
            &f,
            "carole",
            vec![commit(vec![del("rh/direction/.permissions", "a")])]
        )
        .is_empty());
        assert_eq!(
            lines(
                &f,
                "antoine",
                vec![commit(vec![del(".org/users.yaml", "a")])]
            ),
            vec!["git-acl: denied: .org/users.yaml: format: .org/users.yaml is required"]
        );
        assert_eq!(
            lines(&f, "antoine", vec![commit(vec![del(".org/groups/dev.yaml", "a")])]),
            vec!["git-acl: denied: .org/groups/dev.yaml: format: group \"dev\" is still used by company-brain/.permissions"]
        );
    }

    #[test]
    fn modifications_and_all_or_nothing() {
        let f = fx();
        assert!(check(
            &f,
            "antoine",
            vec![commit(vec![
                modify("dev/notes.md"),
                modify("rh/politique-rh.md")
            ])]
        )
        .is_empty());
        assert_eq!(
            lines(
                &f,
                "carole",
                vec![commit(vec![modify("rh/politique-rh.md"), modify("rh/direction/grille-salaires.md")])]
            ),
            vec!["git-acl: denied: rh/direction/grille-salaires.md: different-readers: split this commit by folder; to move a file, rename it alone (git mv) then edit it in a following commit"]
        );
        assert!(check(
            &f,
            "carole",
            vec![
                commit(vec![modify("rh/politique-rh.md")]),
                commit(vec![modify("rh/direction/grille-salaires.md")])
            ]
        )
        .is_empty());
        // M07: never different-readers when any path is unauthorized.
        assert_eq!(
            check(
                &f,
                "bob",
                vec![commit(vec![
                    modify("dev/notes.md"),
                    modify("rh/politique-rh.md")
                ])]
            ),
            one("rh/politique-rh.md", Unauthorized)
        );
        assert_eq!(
            check(
                &f,
                "claire",
                vec![
                    commit(vec![modify("rh/note-interne.md")]),
                    commit(vec![modify("dev/notes.md")]),
                    commit(vec![modify("rh/politique-rh.md")]),
                ]
            ),
            one("dev/notes.md", Unauthorized)
        );
    }

    #[test]
    fn strict_format_of_permissions() {
        let f = fx();
        let push = |text: &str| {
            let ctx = PushContext {
                user: "alice",
                base: &f.acl,
                base_rights: &f.rights,
                upstream_paths: &f.paths,
                max_file_bytes: 1000,
            };
            check_push(&ctx, &[commit(vec![modify_text("dev/.permissions", text)])])
        };
        let msg = |text: &str| {
            // An undeclared name is also refused on .org/users.yaml: only the file's own refusal.
            let r: Vec<_> = push(text)
                .into_iter()
                .filter(|r| r.path == "dev/.permissions")
                .collect();
            assert_eq!(r.len(), 1, "{text}: {r:?}");
            assert_eq!(r[0].code, Format, "{text}");
            r[0].explanation.clone()
        };
        assert!(msg("version: 2\ngrants: [\n").starts_with("invalid YAML"));
        assert_eq!(msg("version: 2\nfoo: bar\n"), "unknown key \"foo\"");
        assert!(
            msg("version: 2\nfiles:\n  a.md:\n    inherit: false\n").starts_with("key \"files\"")
        );
        assert_eq!(
            msg("version: 2\ngrants:\n  bob: owner\n"),
            "unknown role \"owner\" (read, write, or admin)"
        );
        assert_eq!(
            msg("version: 2\ngrants:\n  \"@fantome\": read\n"),
            "unknown group \"fantome\""
        );
        assert_eq!(msg("version: 1\ngrants: {}\n"), "version must be 2");
        assert_eq!(
            msg("version: 2\ninherit: yes\n"),
            "inherit must be true or false"
        );
        assert_eq!(
            msg("version: 2\ngrants:\n"),
            "grants must be a mapping (write grants: {} to grant none)"
        );
        assert_eq!(
            msg("version: 2\ngrants:\n  Bob: read\n"),
            "invalid principal \"Bob\" (lowercase only)"
        );
        assert!(msg("version: 2\ngrants: {}\ngrants: {}\n").contains("grants"));
        assert!(
            push("version: 2\ngrants:\n  \"@all\": read\n  \"@dev\": write\n  alice: admin\n")
                .is_empty()
        );
        // Too big.
        let ctx = PushContext {
            user: "alice",
            base: &f.acl,
            base_rights: &f.rights,
            upstream_paths: &f.paths,
            max_file_bytes: 1 << 30,
        };
        let big = Change {
            path: "dev/.permissions".into(),
            old: None,
            new: Some(Entry {
                mode: 0o100644,
                oid: "b".into(),
                size: 65_537,
                text: None,
            }),
        };
        let r = check_push(&ctx, &[commit(vec![big])]);
        assert_eq!(
            render_refusals(&r),
            vec!["git-acl: denied: dev/.permissions: format: permission file is 65537 bytes, limit 65536 bytes"]
        );
        // M13: non-admin, broken YAML: unauthorized only.
        assert_eq!(
            check(
                &f,
                "bob",
                vec![commit(vec![modify_text("rh/.permissions", "version: [")])]
            ),
            one("rh/.permissions", Unauthorized)
        );
        assert_eq!(
            check(
                &f,
                "bob",
                vec![commit(vec![add_text(
                    "rh/direction/.permissions",
                    "version: ["
                )])]
            ),
            one("rh/direction/.permissions", Unauthorized)
        );
    }

    #[test]
    fn org_files() {
        let f = fx();
        assert!(check(
            &f,
            "antoine",
            vec![commit(vec![modify_text(
                ".org/groups/rh.yaml",
                "version: 1\nmembers:\n  - carole\n  - claire\n  - julien\n"
            )])]
        )
        .is_empty());
        assert_eq!(
            check(
                &f,
                "carole",
                vec![commit(vec![modify_text(
                    ".org/groups/rh.yaml",
                    "version: 1\nmembers: []\n"
                )])]
            ),
            one(".org/groups/rh.yaml", Unauthorized)
        );
        assert_eq!(
            lines(&f, "antoine", vec![commit(vec![modify_text(".org/users.yaml", "version: 2\nusers: {}\n")])]),
            vec!["git-acl: denied: .org/users.yaml: format: users must contain at least one entry with admin: true"]
        );
        assert_eq!(
            lines(
                &f,
                "antoine",
                vec![commit(vec![add_text(".org/notes.md", "x")])]
            ),
            vec!["git-acl: denied: .org/notes.md: format: file not allowed in .org/"]
        );
        assert!(lines(
            &f,
            "antoine",
            vec![commit(vec![add_text(
                ".org/groups/ops.yaml",
                "version: 1\nowners: [a]\n"
            )])]
        )[0]
        .contains("owners"));
        // Group created then used in the same push: accepted; reverse order: refused.
        let g = add_text(
            ".org/groups/marketing.yaml",
            "version: 1\nmembers: [julien]\n",
        );
        let p = modify_text(
            "juridique/.permissions",
            "version: 2\ninherit: false\ngrants:\n  \"@marketing\": read\n",
        );
        assert!(check(
            &f,
            "antoine",
            vec![commit(vec![g.clone()]), commit(vec![p.clone()])]
        )
        .is_empty());
        assert_eq!(
            check(&f, "antoine", vec![commit(vec![p]), commit(vec![g])]),
            one("juridique/.permissions", Format)
        );
        // Unused group deleted.
        let mut f2 = fx();
        f2.rights.insert(
            ".org/groups/inutile.yaml".into(),
            "version: 1\nmembers: []\n".into(),
        );
        f2.paths.push(".org/groups/inutile.yaml".into());
        assert!(check(
            &f2,
            "antoine",
            vec![commit(vec![del(".org/groups/inutile.yaml", "a")])]
        )
        .is_empty());
        assert_eq!(
            check(
                &f2,
                "carole",
                vec![commit(vec![del(".org/groups/inutile.yaml", "a")])]
            ),
            one(".org/groups/inutile.yaml", Unauthorized)
        );
    }

    #[test]
    fn collisions_with_hidden_and_variants() {
        let f = fx();
        for (u, p) in [
            ("claire", "rh/direction/grille-salaires.md"),
            ("bob", "rh/direction/grille-salaires.md"),
            ("claire", "rh/direction"),
            ("claire", "rh/archives/confidentiel"),
            ("claire", "rh/archives/confidentiel/faux.md"),
            ("alice", "users/bob"),
            ("alice", "users/bob/notes.md"),
            ("claire", "rh/Direction/plan.md"),
            ("claire", "rh/Politique-RH.md"),
            ("claire", "rh/direction/.Permissions"),
        ] {
            assert_eq!(
                check(&f, u, vec![commit(vec![add(p, "x")])]),
                one(p, Unauthorized),
                "{u} {p}"
            );
        }
        assert_eq!(
            lines(&f, "alice", vec![commit(vec![add("dev/.Permissions", "x")])]),
            vec!["git-acl: denied: dev/.Permissions: format: reserved name, only lowercase .permissions is accepted"]
        );
        // Unicode normalization: composed e-acute vs e + combining accent.
        let mut f2 = fx();
        f2.paths.push("dev/r\u{e9}sum\u{e9}.md".into());
        assert_eq!(
            check(
                &f2,
                "bob",
                vec![commit(vec![add("dev/re\u{301}sume\u{301}.md", "x")])]
            ),
            one("dev/re\u{301}sume\u{301}.md", Unauthorized)
        );
        let r = check(
            &f,
            "bob",
            vec![commit(vec![
                add("dev/Brouillon.md", "x"),
                add("dev/brouillon.md", "y"),
            ])],
        );
        assert_eq!(r.len(), 2);
        assert!(r.iter().all(|(_, c)| *c == Format));
        assert!(lines(
            &f,
            "bob",
            vec![
                commit(vec![add("dev/Brouillon.md", "x")]),
                commit(vec![add("dev/brouillon.md", "y")])
            ]
        )[0]
        .contains("format: ambiguous name"));
    }

    #[test]
    fn symlinks_submodules_and_size() {
        let f = fx();
        let mut l = add("dev/lien", "x");
        l.new.as_mut().unwrap().mode = MODE_SYMLINK;
        assert_eq!(
            check(&f, "bob", vec![commit(vec![l])]),
            one("dev/lien", Format)
        );
        let mut sm = add("dev/sm", "x");
        sm.new.as_mut().unwrap().mode = MODE_GITLINK;
        assert_eq!(
            check(
                &f,
                "bob",
                vec![commit(vec![add(".gitmodules", "y"), sm.clone()])]
            ),
            vec![
                (".gitmodules".to_string(), Unauthorized),
                ("dev/sm".to_string(), Format)
            ]
        );
        let mut big = add("dev/demo.mp4", "x");
        big.new.as_mut().unwrap().size = 1001;
        assert_eq!(
            check(&f, "bob", vec![commit(vec![big.clone()])]),
            one("dev/demo.mp4", FileTooLarge)
        );
        let mut hidden_big = add("rh/direction/demo.mp4", "x");
        hidden_big.new.as_mut().unwrap().size = 1001;
        assert_eq!(
            check(&f, "bob", vec![commit(vec![hidden_big])]),
            one("rh/direction/demo.mp4", Unauthorized)
        );
    }

    #[test]
    fn moves() {
        let f = fx();
        // X01: rename within the same folder.
        assert!(check(
            &f,
            "bob",
            vec![commit(vec![
                del("dev/notes.md", "a"),
                add("dev/notes-v2.md", "a")
            ])]
        )
        .is_empty());
        // X02, X03: unauthorized on one side.
        assert_eq!(
            check(
                &f,
                "bob",
                vec![commit(vec![
                    del("dev/notes.md", "a"),
                    add("rh/notes.md", "a")
                ])]
            ),
            one("rh/notes.md", Unauthorized)
        );
        assert_eq!(
            check(
                &f,
                "bob",
                vec![commit(vec![
                    del("rh/politique-rh.md", "a"),
                    add("dev/politique-rh.md", "a")
                ])]
            ),
            one("rh/politique-rh.md", Unauthorized)
        );
        // X04: rename-only into a closed folder, accepted.
        assert!(check(
            &f,
            "carole",
            vec![commit(vec![
                del("rh/note-interne.md", "a"),
                add("rh/direction/note-interne.md", "a")
            ])]
        )
        .is_empty());
        // X05: rename with modification.
        assert_eq!(
            check(
                &f,
                "carole",
                vec![commit(vec![
                    del("rh/note-interne.md", "a"),
                    add("rh/direction/note-interne.md", "b")
                ])]
            ),
            one("rh/direction/note-interne.md", DifferentReaders)
        );
        // X06: move into a more open folder.
        assert_eq!(
            check(
                &f,
                "carole",
                vec![commit(vec![
                    del("rh/direction/grille-salaires.md", "a"),
                    add("rh/grille-salaires.md", "a")
                ])]
            ),
            one("rh/direction/grille-salaires.md", DifferentReaders)
        );
        // Two destinations with different readers.
        assert_eq!(
            check(
                &f,
                "antoine",
                vec![commit(vec![
                    del("rh/note-interne.md", "a"),
                    add("rh/direction/note-interne.md", "a"),
                    del("rh/politique-rh.md", "b"),
                    add("dev/politique-rh.md", "b"),
                ])]
            ),
            one("dev/politique-rh.md", DifferentReaders)
        );
    }

    #[test]
    fn exact_rename_pairing() {
        let ch = vec![
            del("a/x.md", "1"),
            del("a/y.md", "1"),
            add("b/y.md", "1"),
            add("b/x.md", "1"),
        ];
        assert_eq!(
            exact_renames(&ch).unwrap(),
            vec![
                ("a/x.md".to_string(), "b/x.md".to_string()),
                ("a/y.md".to_string(), "b/y.md".to_string())
            ]
        );
        assert!(exact_renames(&[del("a", "1"), add("b", "2")]).is_none());
        assert!(exact_renames(&[modify("a")]).is_none());
    }

    #[test]
    fn readers_and_subset() {
        let f = fx();
        let u = universe(&f.acl);
        assert_eq!(readers(&f.acl, &u, "dev/notes.md"), Readers::All);
        assert_eq!(
            readers(&f.acl, &u, "rh/direction/x.md"),
            Readers::Only(["antoine", "carole", "etienne"].map(String::from).into())
        );
        assert!(readers_subset(&f.acl, "rh/direction/x.md", "rh/x.md"));
        assert!(!readers_subset(&f.acl, "rh/x.md", "rh/direction/x.md"));
    }

    #[test]
    fn at_most_twenty_lines() {
        let r: Vec<Refusal> = (0..25)
            .map(|i| Refusal::new(format!("f{i:02}"), Unauthorized))
            .collect();
        let l = render_refusals(&r);
        assert_eq!(l.len(), 21);
        assert_eq!(l[20], "git-acl: … and 5 more");
    }

    /// SEC-14: a `.permissions` in a folder that the josh filter cannot express, or moving a
    /// file with an exotic name across different readers, is refused.
    #[test]
    fn control_characters_in_names_are_refused() {
        let f = fx();
        assert_eq!(
            check(&f, "bob", vec![commit(vec![add("dev/x\ny.md", "x")])]),
            one("dev/x?y.md", Format)
        );
    }

    #[test]
    fn exotic_folder_names_are_refused() {
        let f = fx();
        for p in [
            "dev/\u{00e0} review/.permissions",
            "dev/a]:[::rh/.permissions",
            "dev/name with space/.permissions",
        ] {
            assert_eq!(
                check(&f, "alice", vec![commit(vec![add(p, "x")])]),
                one(p, Format),
                "{p}"
            );
        }
        // An ordinary file with an exotic name is still accepted where created.
        assert!(check(
            &f,
            "bob",
            vec![commit(vec![add("dev/name with space.md", "e")])]
        )
        .is_empty());
        // Moving it to a folder with different readers is refused.
        let mv = vec![commit(vec![
            del("rh/x y.md", "e"),
            add("rh/direction/x y.md", "e"),
        ])];
        assert_eq!(check(&f, "carole", mv), one("rh/direction/x y.md", Format));
        // Same move with an ordinary name: accepted (into a more restricted folder).
        let mv = vec![commit(vec![
            del("rh/xy.md", "e"),
            add("rh/direction/xy.md", "e"),
        ])];
        assert!(check(&f, "carole", mv).is_empty());
    }

    #[test]
    fn may_write_somewhere() {
        let f = fx();
        for u in ["alice", "bob", "carole", "antoine", "claire"] {
            assert!(f.acl.may_write_somewhere(u), "{u}");
        }
        for u in ["julien", "zoe", ""] {
            assert!(!f.acl.may_write_somewhere(u), "{u}");
        }
    }

    #[test]
    fn upstream_failures_are_classified_in_order() {
        use UpstreamFailure::*;
        let c = classify_upstream_failure;
        // 1. tip moved: always a conflict.
        assert_eq!(c("remote: Permission denied", true), Conflict);
        // 2. permissions.
        for s in [
            "remote: Write access to repository not granted: the token is read-only",
            "remote: Permission to o/r.git denied to bot.",
            "fatal: Authentication failed for 'https://x'",
            "remote: Invalid username or password.",
            "Bad credentials",
            "Resource not accessible by integration",
            "error: RPC failed; The requested URL returned error: 403",
            "The requested URL returned error: 401",
            "ERROR: Permission denied (publickey)",
        ] {
            assert_eq!(c(s, false), Denied, "{s}");
        }
        // 3. conflicts.
        for s in [
            " ! [rejected] main -> main (non-fast-forward)",
            " ! [rejected] main -> main (fetch first)",
            " ! [rejected] (stale info)",
            "error: cannot lock ref 'refs/heads/main'",
        ] {
            assert_eq!(c(s, false), Conflict, "{s}");
        }
        // 4. upstream rules.
        for s in [
            "remote: error: GH006: Protected branch update failed",
            "remote: error: GH013: Repository rule violations found",
            "refusing to allow a GitHub App to create or update workflow",
            " ! [remote rejected] main -> main (pre-receive hook declined)",
            " ! [remote rejected] main (push declined due to policy)",
        ] {
            assert_eq!(c(s, false), Rejected, "{s}");
        }
        // A permissions denial wins over a conflict mentioned later.
        assert_eq!(c("permission denied\nnon-fast-forward", false), Denied);
        // 5. otherwise.
        assert_eq!(c("error: RPC failed; HTTP 500", false), Unknown);
        assert_eq!(c("", false), Unknown);
        // "permission to" without "denied" on the same line: not a permissions denial.
        assert_eq!(c("permission to push\nwas denied", false), Unknown);
    }

    #[test]
    fn upstream_failure_texts() {
        use UpstreamFailure::*;
        assert_eq!(Conflict.explanation(), MAIN_MOVED);
        assert_eq!(Denied.explanation(), UPSTREAM_DENIED);
        assert_eq!(Rejected.explanation(), UPSTREAM_REJECTED);
        assert_eq!(
            Unknown.explanation(),
            "the upstream repository did not accept the push: try again, then contact the administrator if the failure persists"
        );
        assert_eq!(
            [Conflict, Denied, Rejected, Unknown].map(|f| f.cause()),
            ["conflict", "permissions", "rejected", "unknown"]
        );
        for f in [Denied, Rejected, Unknown] {
            assert!(!f.explanation().contains("pull --rebase"), "{f:?}");
        }
    }

    #[test]
    fn upstream_refusal_line_never_carries_git_output() {
        let r5 = "remote: Write access to repository not granted: SECRET-X\n\
                  To http://svc:token@josh/r.git\n ! [remote rejected] main (pre-receive hook declined)";
        for (stderr, moved) in [
            (r5, false),
            (" ! [rejected] main -> main (fetch first)", false),
            (
                "remote: error: GH006: Protected branch update failed for SECRET-X",
                false,
            ),
            ("fatal: early EOF SECRET-X", false),
            ("remote: Permission denied SECRET-X", true),
        ] {
            let f = classify_upstream_failure(stderr, moved);
            let line = Refusal::with("refs/heads/main", Code::Upstream, f.explanation()).line();
            assert!(
                line.starts_with("git-acl: denied: refs/heads/main: upstream: "),
                "{line}"
            );
            assert!(
                !line.contains("SECRET") && !line.contains("remote") && !line.contains("token")
            );
        }
        assert_eq!(
            classify_upstream_failure(r5, false),
            UpstreamFailure::Denied
        );
        assert!(!UpstreamFailure::Denied
            .explanation()
            .contains("pull --rebase"));
    }
}
