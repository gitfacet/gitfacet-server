//! `policy-josh` module: rules source via josh (formerly `JoshSource`).
//!
//! Branch tip via josh's GraphQL endpoint, permission files via `git fetch` of the rights view
//! pinned at H into a per-repo local bare repository:
//! `<state_dir>/acl/<workspace>/<repo>.git`. All URLs and upstream credentials come from
//! [`RepoSession`]; this module reads no environment variables.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use acl::ACL_FILTER;
use anyhow::{bail, Context, Result};
use gitacl_core::gitcmd::{self, Input};
use gitacl_core::{
    is_commit_id, loggable, pair_renames, private_dir, valid_branch, valid_tenant_id,
    CommitRenames, PolicyStore, RepoSession, RightsLogEntry, Secret,
};
use tokio::process::Command;

pub use gitacl_core::UpstreamDenied;

/// Did the error come from an upstream access refusal (401/403)?
pub fn is_upstream_denied(e: &anyhow::Error) -> bool {
    e.chain()
        .any(|c| c.downcast_ref::<UpstreamDenied>().is_some())
}

/// Reads through josh: tip via GraphQL, rules via `git fetch` of the URL pinned at H,
/// into a local bare repository per served repo (`<state_dir>/acl/<workspace>/<repo>.git`).
pub struct JoshPolicy {
    state_dir: PathBuf,
    http: reqwest::Client,
    /// Local bare repositories already initialized.
    ready: Mutex<HashSet<PathBuf>>,
}

const LOCAL_REF: &str = "refs/git-acl/acl";

impl JoshPolicy {
    pub fn new(state_dir: PathBuf, http: reqwest::Client) -> Self {
        JoshPolicy {
            state_dir,
            http,
            ready: Mutex::new(HashSet::new()),
        }
    }

    /// Local rules repo for the served repository. Both repo path (`RepoPath`) and workspace ID
    /// are validated: no `..`, no absolute path.
    pub fn git_dir(&self, s: &RepoSession) -> PathBuf {
        self.state_dir
            .join("acl")
            .join(&s.tenant.id)
            .join(format!("{}.git", s.tenant.repo))
    }

    /// Creates the local bare repo if missing (called under the repository loading lock).
    async fn local(&self, s: &RepoSession) -> Result<PathBuf> {
        let dir = self.git_dir(s);
        if self.ready.lock().unwrap().contains(&dir) {
            return Ok(dir);
        }
        if !valid_tenant_id(&s.tenant.id)
            || s.tenant
                .repo
                .split('/')
                .any(|p| p.is_empty() || p == "." || p == "..")
        {
            bail!("invalid workspace or repository");
        }
        // Every level is private (0700, owned by us, not a symlink).
        let mut cur = self.state_dir.join("acl");
        private_dir(&cur)?;
        cur = cur.join(&s.tenant.id);
        private_dir(&cur)?;
        let parts: Vec<&str> = s.tenant.repo.split('/').collect();
        for p in &parts[..parts.len() - 1] {
            cur = cur.join(p);
            private_dir(&cur)?;
        }
        private_dir(&dir)?;
        if !dir.join("HEAD").exists() {
            run(gitcmd::git_command(&dir, None).args(["init", "--bare", "-q"])).await?;
        }
        self.ready.lock().unwrap().insert(dir.clone());
        Ok(dir)
    }

    /// Isolated `git` (gitcmd): no automatic gc (historical states of the rights view must
    /// remain readable), token passed via environment.
    fn git(&self, dir: &Path, s: &RepoSession) -> Command {
        let auth = s.upstream.authorization.clone().map(Secret::new);
        gitcmd::git_command(dir, auth.as_ref())
    }

    /// Queries josh's GraphQL endpoint; returns `data`.
    async fn graphql(&self, s: &RepoSession, query: &str) -> Result<serde_json::Value> {
        let url = s.graphql_url();
        let mut req = self
            .http
            .post(&url)
            .header("content-type", "application/json")
            .body(serde_json::json!({ "query": query }).to_string());
        if let Some(auth) = &s.upstream.authorization {
            req = req.header("authorization", auth.as_str());
        }
        let resp = req
            .send()
            .await
            .context("josh unreachable (GraphQL endpoint)")?;
        let status = resp.status();
        if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
            return Err(anyhow::Error::new(UpstreamDenied(status.as_u16())))
                .context("josh GraphQL endpoint");
        }
        let body = resp.bytes().await?;
        if !status.is_success() {
            bail!(
                "josh returned {status}: {}",
                loggable(&String::from_utf8_lossy(&body), 300)
            );
        }
        let v: serde_json::Value =
            serde_json::from_slice(&body).context("non-JSON GraphQL response")?;
        if let Some(errors) = v.get("errors").filter(|e| !e.is_null()) {
            bail!("josh: {}", loggable(&errors.to_string(), 300));
        }
        v.get("data")
            .cloned()
            .context("GraphQL response missing data")
    }

    async fn read_tree(
        &self,
        dir: &Path,
        s: &RepoSession,
        tree: &str,
    ) -> Result<Vec<(String, String)>> {
        let listing = run(self.git(dir, s).args(["ls-tree", "-r", "-z", "-l", tree])).await?;
        let mut files = Vec::new();
        for entry in listing.split('\0').filter(|e| !e.is_empty()) {
            // "<mode> <type> <sha> <size>\t<path>"
            let (meta, path) = entry
                .split_once('\t')
                .context("unexpected ls-tree output")?;
            let mut parts = meta.split_whitespace();
            let (_mode, kind, sha, size) = (parts.next(), parts.next(), parts.next(), parts.next());
            if kind != Some("blob") {
                continue;
            }
            let sha = sha.context("unexpected ls-tree output")?;
            // Oversized permission file (SEC-26.4): never read into memory.
            let size: u64 = size.and_then(|n| n.parse().ok()).unwrap_or(u64::MAX);
            if size > acl::push_policy::MAX_RIGHTS_FILE_BYTES {
                bail!(
                    "permission file is {size} bytes (limit {} bytes)",
                    acl::push_policy::MAX_RIGHTS_FILE_BYTES
                );
            }
            let text = run(self.git(dir, s).args(["cat-file", "blob", sha])).await?;
            files.push((path.to_string(), text));
        }
        Ok(files)
    }
}

fn hash_of(v: &serde_json::Value) -> Result<String> {
    let h = v
        .get("hash")
        .and_then(|h| h.as_str())
        .context("missing hash")?;
    if !is_commit_id(h) {
        bail!("unexpected commit id: {h:?}");
    }
    Ok(h.to_string())
}

fn parents_of(v: &serde_json::Value) -> Result<Vec<String>> {
    v.get("parents")
        .and_then(|p| p.as_array())
        .context("missing parents")?
        .iter()
        .map(hash_of)
        .collect()
}

/// Parses rights-view history (`data.rev.rev.history`): filtered commit, original commit,
/// and its parents.
pub fn parse_rights_log(data: &serde_json::Value) -> Result<Vec<RightsLogEntry>> {
    let history = data
        .pointer("/rev/rev/history")
        .and_then(|h| h.as_array())
        .context("missing rights history")?;
    history
        .iter()
        .map(|e| {
            let original = e.get("rev").context("missing original commit")?;
            Ok(RightsLogEntry {
                filtered: hash_of(e)?,
                original: hash_of(original)?,
                parents: parents_of(original)?,
            })
        })
        .collect()
}

/// Parses `data.rev.history`: first-parent commits with their parents.
pub fn parse_first_parent(data: &serde_json::Value) -> Result<Vec<(String, Vec<String>)>> {
    data.pointer("/rev/history")
        .and_then(|h| h.as_array())
        .context("missing history")?
        .iter()
        .map(|e| Ok((hash_of(e)?, parents_of(e)?)))
        .collect()
}

/// Parses `data.rev.hash` from josh's GraphQL response.
pub fn parse_head_response(body: &[u8]) -> Result<String> {
    let v: serde_json::Value = serde_json::from_slice(body).context("non-JSON GraphQL response")?;
    if let Some(errors) = v.get("errors").filter(|e| !e.is_null()) {
        bail!("josh: {errors}");
    }
    let hash = v
        .pointer("/data/rev/hash")
        .and_then(|h| h.as_str())
        .context("branch not found at josh (missing data.rev.hash)")?;
    if !is_commit_id(hash) {
        bail!("unexpected tip commit id: {hash:?}");
    }
    Ok(hash.to_string())
}

impl PolicyStore for JoshPolicy {
    async fn head(&self, s: &RepoSession) -> Result<String> {
        let url = s.graphql_url();
        // Branch is validated at config time: no quotes or backslashes.
        if !valid_branch(&s.tenant.branch) {
            bail!("invalid branch");
        }
        let query = format!(
            "{{ rev(at: \"refs/heads/{}\") {{ hash }} }}",
            s.tenant.branch
        );
        let mut req = self
            .http
            .post(&url)
            .header("content-type", "application/json")
            .body(serde_json::json!({ "query": query }).to_string());
        if let Some(auth) = &s.upstream.authorization {
            req = req.header("authorization", auth.as_str());
        }
        let resp = req.send().await.context("josh unreachable (head)")?;
        let status = resp.status();
        if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
            return Err(anyhow::Error::new(UpstreamDenied(status.as_u16())))
                .context("reading branch tip");
        }
        let body = resp.bytes().await?;
        if !status.is_success() {
            bail!(
                "josh returned {status} reading tip: {}",
                loggable(String::from_utf8_lossy(&body).trim(), 300)
            );
        }
        parse_head_response(&body)
    }

    async fn rules_files(
        &self,
        s: &RepoSession,
        head: &str,
    ) -> Result<(String, Vec<(String, String)>)> {
        if !is_commit_id(head) {
            bail!("invalid commit id: {head:?}");
        }
        let dir = self.local(s).await?;
        let url = s.pinned_url(head, ACL_FILTER);
        let refspec = format!("+refs/heads/_{head}:{LOCAL_REF}");
        run(self.git(&dir, s).args([
            "fetch",
            "--quiet",
            "--no-tags",
            "--no-write-fetch-head",
            &url,
            &refspec,
        ]))
        .await
        .context("fetching rules at pinned commit via Josh")?;
        let tree = run(self
            .git(&dir, s)
            .args(["rev-parse", &format!("{LOCAL_REF}^{{tree}}")]))
        .await?;
        let tree = tree.trim().to_string();
        let files = self.read_tree(&dir, s, &tree).await?;
        Ok((tree, files))
    }

    async fn rights_log(
        &self,
        s: &RepoSession,
        head: &str,
        limit: usize,
    ) -> Result<Vec<RightsLogEntry>> {
        if !is_commit_id(head) {
            bail!("invalid commit id: {head:?}");
        }
        // The rights filter contains no quotes or backslashes.
        let query = format!(
            "{{ rev(at: \"{head}\") {{ rev(filter: \"{ACL_FILTER}\") {{ history(limit: {limit}) \
             {{ hash rev(original: true) {{ hash parents {{ hash }} }} }} }} }} }}"
        );
        let data = self.graphql(s, &query).await.context("rights history")?;
        parse_rights_log(&data)
    }

    async fn rules_files_of(
        &self,
        s: &RepoSession,
        filtered: &str,
    ) -> Result<(String, Vec<(String, String)>)> {
        if !is_commit_id(filtered) {
            bail!("invalid commit id: {filtered:?}");
        }
        let dir = self.local(s).await?;
        let tree =
            run(self
                .git(&dir, s)
                .args(["rev-parse", "--verify", &format!("{filtered}^{{tree}}")]))
            .await
            .context("permission state missing from local repo")?;
        let tree = tree.trim().to_string();
        let files = self.read_tree(&dir, s, &tree).await?;
        Ok((tree, files))
    }

    async fn first_parent_history(
        &self,
        s: &RepoSession,
        from: &str,
        limit: usize,
    ) -> Result<Vec<(String, Vec<String>)>> {
        if !is_commit_id(from) {
            bail!("invalid commit id: {from:?}");
        }
        let query = format!(
            "{{ rev(at: \"{from}\") {{ history(limit: {limit}) {{ hash parents {{ hash }} }} }} }}"
        );
        let data = self.graphql(s, &query).await.context("main history")?;
        parse_first_parent(&data)
    }

    async fn exact_renames_at(
        &self,
        s: &RepoSession,
        from: &str,
        limit: usize,
    ) -> Result<Vec<CommitRenames>> {
        if !is_commit_id(from) {
            bail!("invalid commit id: {from:?}");
        }
        let query = format!(
            "{{ rev(at: \"{from}\") {{ history(limit: {limit}) {{ hash parents {{ hash }} \
             changedFiles {{ from {{ path hash }} to {{ path hash }} }} }} }} }}"
        );
        let data = self.graphql(s, &query).await.context("main renames")?;
        parse_renames(&data)
    }

    async fn all_paths_at(&self, s: &RepoSession, head: &str) -> Result<Vec<String>> {
        if !is_commit_id(head) {
            bail!("invalid commit id: {head:?}");
        }
        let query = format!("{{ rev(at: \"{head}\") {{ files {{ path }} }} }}");
        let data = self.graphql(s, &query).await.context("main files")?;
        parse_paths(&data)
    }
}

/// Parses `data.rev.history` with changed files: exact renames for each commit.
pub fn parse_renames(data: &serde_json::Value) -> Result<Vec<CommitRenames>> {
    let side = |v: &serde_json::Value| -> Result<Option<(String, String)>> {
        if v.is_null() {
            return Ok(None);
        }
        let path = v
            .get("path")
            .and_then(|p| p.as_str())
            .context("missing path")?;
        let hash = v
            .get("hash")
            .and_then(|p| p.as_str())
            .context("missing hash")?;
        Ok(Some((path.to_string(), hash.to_string())))
    };
    data.pointer("/rev/history")
        .and_then(|h| h.as_array())
        .context("missing history")?
        .iter()
        .map(|e| {
            let mut deleted = Vec::new();
            let mut added = Vec::new();
            let changed = e
                .get("changedFiles")
                .and_then(|c| c.as_array())
                .context("missing changedFiles")?;
            for c in changed {
                let null = serde_json::Value::Null;
                let from = side(c.get("from").unwrap_or(&null))?;
                let to = side(c.get("to").unwrap_or(&null))?;
                match (from, to) {
                    (Some(f), None) => deleted.push(f),
                    (None, Some(t)) => added.push(t),
                    (Some(f), Some(t)) if f.0 != t.0 => {
                        deleted.push(f);
                        added.push(t);
                    }
                    _ => {}
                }
            }
            Ok(CommitRenames {
                commit: hash_of(e)?,
                parents: parents_of(e)?,
                renames: pair_renames(&deleted, &added),
            })
        })
        .collect()
}

/// Parses `data.rev.files`: paths of all files.
pub fn parse_paths(data: &serde_json::Value) -> Result<Vec<String>> {
    data.pointer("/rev/files")
        .and_then(|h| h.as_array())
        .context("missing file list")?
        .iter()
        .map(|f| {
            f.get("path")
                .and_then(|p| p.as_str())
                .map(str::to_string)
                .context("missing path")
        })
        .collect()
}

/// Time-bounded git command (gitcmd); never includes environment in errors.
async fn run(cmd: &mut Command) -> Result<String> {
    let out = gitcmd::run(cmd, Input::None).await?;
    String::from_utf8(out).context("non-UTF-8 git output")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn head_response() {
        let ok = br#"{"data":{"rev":{"hash":"b60c6105f24a0327f5dbdc3d691a901c59ca38ed"}}}"#;
        assert_eq!(
            parse_head_response(ok).unwrap(),
            "b60c6105f24a0327f5dbdc3d691a901c59ca38ed"
        );
        assert!(parse_head_response(br#"{"data":{"rev":null}}"#).is_err());
        assert!(parse_head_response(br#"{"data":null,"errors":[{"message":"x"}]}"#).is_err());
        assert!(parse_head_response(br#"{"data":{"rev":{"hash":"abc"}}}"#).is_err());
        assert!(parse_head_response(b"<html>").is_err());
    }

    #[test]
    fn graphql_renames_parsing() {
        let a = "a".repeat(40);
        let b = "b".repeat(40);
        let data: serde_json::Value = serde_json::from_str(&format!(
            r#"{{"rev":{{"history":[
                {{"hash":"{a}","parents":[{{"hash":"{b}"}}],"changedFiles":[
                    {{"from":{{"path":"rh/a.md","hash":"h1"}},"to":null}},
                    {{"from":null,"to":{{"path":"dev/a.md","hash":"h1"}}}},
                    {{"from":{{"path":"dev/n.md","hash":"h2"}},"to":{{"path":"dev/n.md","hash":"h3"}}}}]}},
                {{"hash":"{b}","parents":[],"changedFiles":[]}}]}}}}"#
        ))
        .unwrap();
        let r = parse_renames(&data).unwrap();
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].commit, a);
        assert_eq!(r[0].parents, vec![b.clone()]);
        assert_eq!(
            r[0].renames,
            vec![("rh/a.md".to_string(), "dev/a.md".to_string())]
        );
        assert!(r[1].renames.is_empty() && r[1].parents.is_empty());
        let bad: serde_json::Value =
            serde_json::from_str(r#"{"rev":{"history":[{"hash":"x","parents":[]}]}}"#).unwrap();
        assert!(parse_renames(&bad).is_err());
    }

    #[test]
    fn graphql_rights_log_parsing() {
        let a = "a".repeat(40);
        let b = "b".repeat(40);
        let o = "0".repeat(40);
        let data: serde_json::Value = serde_json::from_str(&format!(
            r#"{{"rev":{{"rev":{{"history":[
                {{"hash":"{a}","rev":{{"hash":"{b}","parents":[{{"hash":"{o}"}}]}}}},
                {{"hash":"{o}","rev":{{"hash":"{o}","parents":[]}}}}]}}}}}}"#
        ))
        .unwrap();
        let log = parse_rights_log(&data).unwrap();
        assert_eq!(log.len(), 2);
        assert_eq!(log[0].filtered, a);
        assert_eq!(log[0].original, b);
        assert_eq!(log[0].parents, vec![o.clone()]);
        assert!(log[1].parents.is_empty());
        let bad: serde_json::Value = serde_json::from_str(
            r#"{"rev":{"rev":{"history":[{"hash":"x","rev":{"hash":"y","parents":[]}}]}}}"#,
        )
        .unwrap();
        assert!(parse_rights_log(&bad).is_err());
        let fp: serde_json::Value = serde_json::from_str(&format!(
            r#"{{"rev":{{"history":[{{"hash":"{a}","parents":[{{"hash":"{b}"}},{{"hash":"{o}"}}]}}]}}}}"#
        ))
        .unwrap();
        assert_eq!(
            parse_first_parent(&fp).unwrap(),
            vec![(a.clone(), vec![b.clone(), o.clone()])]
        );
    }

    #[test]
    fn local_rules_repository_is_per_tenant() {
        let p = JoshPolicy::new(PathBuf::from("/state"), reqwest::Client::new());
        let s = RepoSession {
            tenant: gitacl_core::TenantContext {
                id: "default".into(),
                repo: "acme/brain".into(),
                branch: "main".into(),
            },
            upstream: Default::default(),
            josh: gitacl_core::JoshLease::new("http://j".into(), Default::default()),
        };
        assert_eq!(
            p.git_dir(&s),
            PathBuf::from("/state/acl/default/acme/brain.git")
        );
    }

    #[test]
    fn denied_is_recognised_through_context() {
        let e = Err::<(), _>(anyhow::Error::new(UpstreamDenied(403)))
            .context("a")
            .context("b")
            .unwrap_err();
        assert!(is_upstream_denied(&e));
        assert!(!is_upstream_denied(&anyhow::anyhow!("other")));
    }
}
