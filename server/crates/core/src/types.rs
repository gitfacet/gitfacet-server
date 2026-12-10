//! Types partagés par le cœur, la passerelle et les modules (plan §2.2).

use std::sync::atomic::AtomicU8;
use std::sync::Arc;

use crate::maintenance::OpGuard;

/// État du durcissement d'un processus josh, vu par la passerelle.
pub const JOSH_UNKNOWN: u8 = 0;
pub const JOSH_HARDENED: u8 = 1;
pub const JOSH_UNSAFE: u8 = 2;

/// Longueur maximale d'un chemin de dépôt (octets).
pub const MAX_REPO_PATH: usize = 255;
/// Nombre maximal de segments d'un chemin de dépôt.
pub const MAX_REPO_SEGMENTS: usize = 4;
/// Longueur maximale d'un segment.
pub const MAX_SEGMENT: usize = 100;

/// Suffixes de requête Git servis après `<dépôt>.git`.
pub const GIT_SUFFIXES: &[&str] = &["/info/refs", "/git-upload-pack", "/git-receive-pack"];

/// Chemin de dépôt déjà validé (§2.3). Seul constructeur : [`RepoPath::parse`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RepoPath(String);

impl RepoPath {
    /// `raw` = partie du chemin HTTP entre le premier `/` et `.git`, non décodée.
    ///
    /// 1 à 4 segments séparés par `/`, 255 octets au plus ; chaque segment conforme à
    /// `^[A-Za-z0-9._-]{1,100}$`, différent de `.` et `..`, ne commence pas par `-` et ne
    /// finit pas par `.git`. Interdits partout : `%`, `@`, `:`, `~`, `\`, espace, `//` et tout
    /// octet hors ASCII imprimable (couverts par la règle des segments).
    pub fn parse(raw: &str) -> Option<RepoPath> {
        if raw.is_empty() || raw.len() > MAX_REPO_PATH {
            return None;
        }
        let mut n = 0;
        for seg in raw.split('/') {
            n += 1;
            if n > MAX_REPO_SEGMENTS || !valid_segment(seg) {
                return None;
            }
        }
        Some(RepoPath(raw.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn segments(&self) -> impl Iterator<Item = &str> {
        self.0.split('/')
    }
}

fn valid_segment(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_SEGMENT
        && s != "."
        && s != ".."
        && !s.starts_with('-')
        && !s.ends_with(".git")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Découpe un chemin HTTP brut `/<dépôt>.git<suffixe>` : chemin du dépôt validé et suffixe
/// (un de [`GIT_SUFFIXES`]). `None` : 404 avant toute identification.
pub fn parse_git_path(path: &str) -> Option<(RepoPath, &'static str)> {
    let rest = path.strip_prefix('/')?;
    let suffix = GIT_SUFFIXES.iter().copied().find(|s| rest.ends_with(s))?;
    let repo = rest[..rest.len() - suffix.len()].strip_suffix(".git")?;
    Some((RepoPath::parse(repo)?, suffix))
}

/// Ce que la passerelle sait de la requête avant toute décision.
pub struct RequestTarget<'a> {
    /// En-tête Host, pour le journal seulement.
    pub host: &'a str,
    /// Ex. `acme/company-brain`.
    pub repo_path: &'a RepoPath,
}

/// Identité prouvée par le fournisseur d'identité.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthenticatedIdentity {
    /// Identifiant utilisé dans les fichiers de droits. `^[a-z0-9][a-z0-9._-]*$`, sans préfixe
    /// `agent-`.
    pub person: String,
    /// Identifiant brut du sujet chez le fournisseur (revendication `sub`). Non vide, 255 octets
    /// au plus, sans caractère de contrôle. Jamais utilisé dans les droits.
    pub external_subject: String,
}

/// Identifiant de personne conforme aux fichiers de droits.
pub fn is_person_id(s: &str) -> bool {
    let mut c = s.chars();
    matches!(c.next(), Some(x) if x.is_ascii_lowercase() || x.is_ascii_digit())
        && c.all(|x| x.is_ascii_lowercase() || x.is_ascii_digit() || matches!(x, '.' | '_' | '-'))
        && !s.starts_with("agent-")
}

/// Sujet externe admissible : non vide, 255 octets au plus, sans caractère de contrôle.
pub fn is_external_subject(s: &str) -> bool {
    !s.is_empty() && s.len() <= 255 && !s.chars().any(char::is_control)
}

#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    Person(AuthenticatedIdentity),
    /// → 401 + `WWW-Authenticate` ; motif au journal seulement.
    Refused(String),
    /// → 503 sans `WWW-Authenticate`.
    Unavailable(String),
}

/// Le dépôt servi.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct TenantContext {
    /// Identifiant de l'espace de travail. `^[a-z0-9][a-z0-9-]{0,63}$`. `default` en
    /// mono-locataire, UUID en SaaS. Clé de cache et nom de dossier.
    pub id: String,
    /// Chemin du dépôt chez josh et dans l'amont, sans `.git`.
    pub repo: String,
    /// Seule branche servie. Validée par [`valid_branch`](crate::valid_branch).
    pub branch: String,
}

impl TenantContext {
    /// Clé de tous les caches du cœur : `<id>\0<repo>`.
    pub fn cache_key(&self) -> RepoKey {
        RepoKey(Arc::from(format!("{}\u{0}{}", self.id, self.repo)))
    }
}

/// Identifiant d'espace de travail admissible (clé de cache et nom de dossier).
pub fn valid_tenant_id(id: &str) -> bool {
    let b = id.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RepoKey(Arc<str>);

impl RepoKey {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Accès préparé à l'amont, opaque pour le cœur.
#[derive(Clone, Default)]
pub struct UpstreamAccess {
    /// Valeur complète de l'en-tête `Authorization` que josh enverra à l'amont. `None` : sans
    /// authentification.
    pub authorization: Option<String>,
}

impl std::fmt::Debug for UpstreamAccess {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let state = if self.authorization.is_some() {
            "<présent>"
        } else {
            "<absent>"
        };
        write!(f, "UpstreamAccess {{ authorization: {state} }}")
    }
}

pub struct Resolution {
    pub tenant: TenantContext,
    pub upstream: UpstreamAccess,
}

#[derive(Debug)]
pub enum TenantError {
    /// → 404 uniforme.
    Unknown,
    /// → 503 ; motif au journal seulement.
    Unavailable(String),
}

/// Document de découverte (`/.well-known/oauth-protected-resource`) : il dit au client `gfct`
/// où se connecter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtectedResourceMetadata {
    pub resource: String,
    pub authorization_servers: Vec<String>,
    pub gitfacet_cli_client_id: Option<String>,
    pub gitfacet_cli_client_secret: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JoshOp {
    /// Clone, fetch, lecture des règles.
    Read,
    /// Push.
    Write,
}

/// josh a répondu 401 ou 403 : l'amont refuse l'accès fourni. La passerelle rend 502 (jamais
/// 401 : `git` effacerait le jeton de l'utilisateur) et appelle `tenants.upstream_denied`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UpstreamDenied(pub u16);

impl std::fmt::Display for UpstreamDenied {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "l'amont refuse l'accès (josh a répondu {})", self.0)
    }
}

impl std::error::Error for UpstreamDenied {}

#[derive(Debug)]
pub enum JoshError {
    /// → 503 + `Retry-After: 5`.
    Busy,
    /// → 503.
    Unavailable(String),
}

/// Bail sur un josh prêt. Tant qu'il vit : pas d'arrêt du processus, pas de suppression de son
/// dossier, et (pour `Write`) pas de regroupement des paquets.
pub struct JoshLease {
    /// Ex. `http://127.0.0.1:18003`, sans `/` final.
    pub base_url: String,
    /// État du durcissement de CE processus josh (inconnu, vérifié, dangereux).
    pub hardening: Arc<AtomicU8>,
    op: Option<OpGuard>,
    release: Option<Box<dyn FnOnce() + Send + Sync>>,
}

impl JoshLease {
    pub fn new(base_url: String, hardening: Arc<AtomicU8>) -> Self {
        JoshLease {
            base_url: base_url.trim_end_matches('/').to_string(),
            hardening,
            op: None,
            release: None,
        }
    }

    pub fn with_op(mut self, guard: OpGuard) -> Self {
        self.op = Some(guard);
        self
    }

    pub fn on_release(mut self, f: Box<dyn FnOnce() + Send + Sync>) -> Self {
        self.release = Some(f);
        self
    }
}

impl Drop for JoshLease {
    fn drop(&mut self) {
        // D'abord la garde d'opération (fin de l'opération, comptage des paquets), puis la
        // libération du processus.
        drop(self.op.take());
        if let Some(f) = self.release.take() {
            f();
        }
    }
}

impl std::fmt::Debug for JoshLease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JoshLease")
            .field("base_url", &self.base_url)
            .finish_non_exhaustive()
    }
}

/// Tout ce qu'il faut pour parler d'un dépôt à josh pendant une requête.
#[derive(Debug)]
pub struct RepoSession {
    pub tenant: TenantContext,
    pub upstream: UpstreamAccess,
    pub josh: JoshLease,
}

impl RepoSession {
    /// `{base}/{repo}.git`
    pub fn repo_url(&self) -> String {
        format!("{}/{}.git", self.josh.base_url, self.tenant.repo)
    }
    /// `{base}/{repo}.git@{head}{filter}.git`
    pub fn pinned_url(&self, head: &str, filter: &str) -> String {
        format!(
            "{}/{}.git@{}{}.git",
            self.josh.base_url, self.tenant.repo, head, filter
        )
    }
    /// `{base}/~/graphql/{repo}.git`
    pub fn graphql_url(&self) -> String {
        format!("{}/~/graphql/{}.git", self.josh.base_url, self.tenant.repo)
    }
    pub fn cache_key(&self) -> RepoKey {
        self.tenant.cache_key()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repo_path_accepts_ordinary_paths() {
        for ok in [
            "acme/company-brain",
            "private/depot",
            "a",
            "a/b/c/d",
            "Org.Name/repo_1",
            "x/.hidden",
            "x/a..b",
        ] {
            let p = RepoPath::parse(ok).unwrap_or_else(|| panic!("{ok}"));
            assert_eq!(p.as_str(), ok);
        }
        assert_eq!(
            RepoPath::parse("acme/brain")
                .unwrap()
                .segments()
                .collect::<Vec<_>>(),
            vec!["acme", "brain"]
        );
        let long = format!("{}/{}", "a".repeat(100), "b".repeat(100));
        assert!(RepoPath::parse(&long).is_some());
    }

    #[test]
    fn repo_path_refuses_every_forbidden_form() {
        let seg101 = "a".repeat(101);
        let too_long = ["a".repeat(100), "b".repeat(100), "c".repeat(60)].join("/");
        assert!(too_long.len() > 255);
        let bad = [
            "",
            "a/b@c",
            "a@0123/b",
            "a:b",
            "a/b:/x",
            "a/~/graphql",
            "~",
            "a%2fb",
            "a/%2e%2e",
            "a/..",
            "../a",
            "a/.",
            ".",
            "a//b",
            "/a",
            "a/",
            "a/b.git",
            "a.git/b",
            "a/b/c/d/e",
            "a/-b",
            "-a",
            "a b",
            "a\\b",
            "a\tb",
            "a\u{0}b",
            "é/b",
            "a/b\r\nX: 1",
            seg101.as_str(),
            too_long.as_str(),
        ];
        for b in bad {
            assert!(RepoPath::parse(b).is_none(), "{b:?} accepté");
        }
    }

    #[test]
    fn git_path_split() {
        let (p, s) = parse_git_path("/acme/brain.git/info/refs").unwrap();
        assert_eq!((p.as_str(), s), ("acme/brain", "/info/refs"));
        let (p, s) = parse_git_path("/a.git/git-upload-pack").unwrap();
        assert_eq!((p.as_str(), s), ("a", "/git-upload-pack"));
        assert!(parse_git_path("/a.git/git-receive-pack").is_some());
        for bad in [
            "/private/depot.git%2finfo/refs",
            "/private%2fdepot.git/info/refs",
            "/private/depot.git/./info/refs",
            "//private/depot.git/info/refs",
            "/private/depot.git/info/refs/",
            "/private/depot.git@abc:/.git/info/refs",
            "/private/depot.git:/rh.git/info/refs",
            "/private/depot/info/refs",
            "/private/depot.git/info/lfs",
            "/private/depot.git/HEAD",
            "/.git/info/refs",
            "private/depot.git/info/refs",
        ] {
            assert!(parse_git_path(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn cache_keys_separate_tenants() {
        let a = TenantContext {
            id: "a".into(),
            repo: "x/y".into(),
            branch: "main".into(),
        };
        let mut b = a.clone();
        b.id = "b".into();
        assert_ne!(a.cache_key(), b.cache_key());
        assert_eq!(a.cache_key().as_str(), "a\u{0}x/y");
    }

    #[test]
    fn tenant_ids() {
        assert!(valid_tenant_id("default"));
        assert!(valid_tenant_id("0b7c-12"));
        assert!(!valid_tenant_id(""));
        assert!(!valid_tenant_id("-a"));
        assert!(!valid_tenant_id("A"));
        assert!(!valid_tenant_id("a/b"));
        assert!(!valid_tenant_id(&"a".repeat(65)));
    }

    #[test]
    fn upstream_access_debug_never_prints_the_value() {
        let a = UpstreamAccess {
            authorization: Some("Basic c2VjcmV0".into()),
        };
        let s = format!("{a:?}");
        assert!(!s.contains("c2VjcmV0") && s.contains("présent"), "{s}");
        assert!(format!("{:?}", UpstreamAccess::default()).contains("absent"));
    }

    #[test]
    fn session_urls() {
        let s = RepoSession {
            tenant: TenantContext {
                id: "default".into(),
                repo: "o/r".into(),
                branch: "main".into(),
            },
            upstream: UpstreamAccess::default(),
            josh: JoshLease::new("http://j:8000/".into(), Arc::default()),
        };
        assert_eq!(s.repo_url(), "http://j:8000/o/r.git");
        assert_eq!(
            s.pinned_url("abc", ":/x"),
            "http://j:8000/o/r.git@abc:/x.git"
        );
        assert_eq!(s.graphql_url(), "http://j:8000/~/graphql/o/r.git");
    }

    #[test]
    fn lease_release_runs_once_on_drop() {
        let n = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let n2 = n.clone();
        let lease =
            JoshLease::new("http://j".into(), Arc::default()).on_release(Box::new(move || {
                n2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }));
        drop(lease);
        assert_eq!(n.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[test]
    fn person_and_subject() {
        assert!(is_person_id("alice"));
        assert!(!is_person_id("agent-x"));
        assert!(is_external_subject("user_2abc"));
        assert!(!is_external_subject(""));
        assert!(!is_external_subject("a\nb"));
        assert!(!is_external_subject(&"x".repeat(256)));
    }
}
