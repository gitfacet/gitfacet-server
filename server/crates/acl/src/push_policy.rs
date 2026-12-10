//! Contrôle d'un push, pur et sans I/O (spécifications controle-push et
//! format-permissions). La passerelle fournit les commits reçus (chemins modifiés, modes,
//! tailles, texte des fichiers de droits), les règles du commit de base H et la liste des
//! chemins du dépôt amont à H ; ce module rend les motifs de refus, un par chemin.
//!
//! Règles appliquées :
//! - tous les rôles sont calculés au commit de base H (jamais sur un état produit par le push) ;
//! - un chemin qui est, contient ou se trouve sous un chemin caché, ou qui ne diffère d'un chemin
//!   amont que par la casse ou la forme Unicode, est refusé `non-autorise` ;
//! - les fichiers de droits modifiés sont validés au format strict du MVP dans l'état produit
//!   par leur commit (`format`) ;
//! - les chemins modifiés par un commit doivent avoir les mêmes lecteurs (`lecteurs-differents`),
//!   contrôle fait seulement si le push n'a aucun motif `non-autorise` ;
//! - un seul motif par chemin, priorité `non-autorise` > `format` > `fichier-trop-gros` >
//!   `lecteurs-differents` ; tout ou rien.

use std::collections::{BTreeMap, BTreeSet};

use serde_yaml::Value;
use unicode_normalization::UnicodeNormalization;

use crate::compile::check as filter_path_ok;
use crate::model::{Acl, Role, ALL_GROUP};
use crate::parse::{group_name, permissions_dir};
use crate::resolve::{base_name, parent_dir};

/// Taille maximale d'un fichier de droits, en octets (64 Kio).
pub const MAX_RIGHTS_FILE_BYTES: u64 = 65_536;
/// Nombre maximal de lignes de refus affichées ; au-delà, `… et N autres`.
pub const MAX_REFUSAL_LINES: usize = 20;
/// Mode Git d'un lien symbolique.
pub const MODE_SYMLINK: u32 = 0o120000;
/// Mode Git d'une entrée de sous-module.
pub const MODE_GITLINK: u32 = 0o160000;

/// Code d'un refus de push.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Code {
    Branche,
    AvanceRapide,
    Fusion,
    NonAutorise,
    Format,
    LecteursDifferents,
    FichierTropGros,
    PushTropGros,
    Amont,
    /// Trop de pushs de la même identité en une minute (SEC-15).
    Debit,
}

impl Code {
    pub fn as_str(self) -> &'static str {
        match self {
            Code::Branche => "branche",
            Code::AvanceRapide => "avance-rapide",
            Code::Fusion => "fusion",
            Code::NonAutorise => "non-autorise",
            Code::Format => "format",
            Code::LecteursDifferents => "lecteurs-differents",
            Code::FichierTropGros => "fichier-trop-gros",
            Code::PushTropGros => "push-trop-gros",
            Code::Amont => "amont",
            Code::Debit => "trop-de-pushs",
        }
    }

    /// Explication fixe du code (vide pour `format`, dont l'explication dépend du cas).
    pub fn explanation(self) -> &'static str {
        match self {
            Code::Branche => "seule la branche main est acceptée au MVP",
            Code::AvanceRapide => "faites git pull --rebase puis poussez à nouveau",
            Code::Fusion => "refaites votre travail avec git pull --rebase",
            Code::NonAutorise => "écriture non autorisée sur ce chemin",
            Code::Format => "",
            Code::LecteursDifferents => {
                "séparez ce commit par dossier ; pour déplacer un fichier, renommez-le seul (git mv) puis modifiez-le dans un commit suivant"
            }
            Code::FichierTropGros => {
                "fichier de plus de 100 Mio, refusé par GitHub (Git LFS non pris en charge)"
            }
            Code::PushTropGros => "push trop volumineux pour la passerelle : poussez en plusieurs fois",
            Code::Amont => {
                "le dépôt amont n'a pas enregistré l'écriture : réessayez, puis prévenez l'administrateur si l'échec persiste"
            },
            Code::Debit => "trop de pushs, réessayez dans une minute",
        }
    }

    /// Rang de priorité pour un même chemin (plus petit = plus prioritaire).
    fn rank(self) -> u8 {
        match self {
            Code::NonAutorise => 0,
            Code::Format => 1,
            Code::FichierTropGros => 2,
            Code::LecteursDifferents => 3,
            _ => 4,
        }
    }
}

impl std::fmt::Display for Code {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Explication du code `amont` quand `main` a bougé pendant le push.
pub const MAIN_MOVED: &str =
    "main a changé pendant le push : faites git pull --rebase puis poussez à nouveau";

/// Cause d'un échec de l'écriture vers l'amont (#23). Le code envoyé au client reste `amont`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpstreamFailure {
    /// `main` a bougé : `MAIN_MOVED`.
    Conflict,
    /// Le jeton de service n'a pas le droit d'écrire : `UPSTREAM_DENIED`.
    Denied,
    /// Une règle de l'amont (branche protégée, contrôle obligatoire) : `UPSTREAM_REJECTED`.
    Rejected,
    /// Autre : explication par défaut de `Code::Amont`.
    Unknown,
}

impl UpstreamFailure {
    /// Explication envoyée au client.
    pub fn explanation(self) -> &'static str {
        match self {
            UpstreamFailure::Conflict => MAIN_MOVED,
            UpstreamFailure::Denied => UPSTREAM_DENIED,
            UpstreamFailure::Rejected => UPSTREAM_REJECTED,
            UpstreamFailure::Unknown => Code::Amont.explanation(),
        }
    }

    /// Mot du journal (`cause=…`).
    pub fn cause(self) -> &'static str {
        match self {
            UpstreamFailure::Conflict => "conflit",
            UpstreamFailure::Denied => "droits",
            UpstreamFailure::Rejected => "rejet",
            UpstreamFailure::Unknown => "inconnu",
        }
    }
}

/// Explication du code `amont` quand le jeton de service ne peut pas écrire.
pub const UPSTREAM_DENIED: &str =
    "la passerelle n'a pas le droit d'écrire dans le dépôt amont : prévenez l'administrateur, réessayer n'y changera rien";
/// Explication du code `amont` quand une règle de l'amont a rejeté le push.
pub const UPSTREAM_REJECTED: &str =
    "le dépôt amont a rejeté ce push par une de ses règles (branche protégée, contrôle obligatoire) : prévenez l'administrateur";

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

/// Classement d'un échec du `git push` vers josh (blueprint §2.8), règles dans l'ordre.
/// `stderr` : sortie d'erreur du push ; `head_moved` : la tête a changé pendant le push.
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

/// `permission to … denied` sur une même ligne (message de GitHub : `Permission to o/r.git
/// denied to x.`).
fn permission_to_denied(lower: &str) -> bool {
    lower.lines().any(|l| {
        l.find("permission to ")
            .is_some_and(|i| l[i + "permission to ".len()..].contains(" denied"))
    })
}

/// Un motif de refus.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// Chemin poussé, ou nom de la référence pour `branche` et `push-trop-gros`.
    pub path: String,
    pub code: Code,
    pub explanation: String,
}

impl Refusal {
    /// Refus avec l'explication fixe du code.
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

    /// Ligne envoyée au client (git y ajoute `remote: `).
    pub fn line(&self) -> String {
        format!(
            "git-acl: refusé : {} : {} : {}",
            self.path, self.code, self.explanation
        )
    }
}

/// Lignes de refus : au plus [`MAX_REFUSAL_LINES`], puis `… et N autres`.
pub fn render_refusals(refusals: &[Refusal]) -> Vec<String> {
    let mut lines: Vec<String> = refusals
        .iter()
        .take(MAX_REFUSAL_LINES)
        .map(Refusal::line)
        .collect();
    if refusals.len() > MAX_REFUSAL_LINES {
        lines.push(format!(
            "git-acl: … et {} autres",
            refusals.len() - MAX_REFUSAL_LINES
        ));
    }
    lines
}

/// Version d'un chemin dans un arbre.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Mode Git (`0o100644`, `0o100755`, `0o120000`, `0o160000`).
    pub mode: u32,
    /// Identifiant de l'objet.
    pub oid: String,
    /// Taille en octets.
    pub size: u64,
    /// Texte du fichier, fourni pour les fichiers de droits ([`needs_text`]) d'au plus
    /// [`MAX_RIGHTS_FILE_BYTES`] octets encodés en UTF-8 ; `None` sinon.
    pub text: Option<String>,
}

/// Un chemin ajouté (`old` absent), modifié ou supprimé (`new` absent) par un commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    pub path: String,
    pub old: Option<Entry>,
    pub new: Option<Entry>,
}

/// Un nouveau commit du push, dans l'ordre (le plus ancien d'abord), avec ses changements par
/// rapport à son parent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushCommit {
    pub id: String,
    pub changes: Vec<Change>,
}

/// Ce que la passerelle sait du commit de base H.
pub struct PushContext<'a> {
    /// Identité qui pousse.
    pub user: &'a str,
    /// Règles de H (lecture compatible).
    pub base: &'a Acl,
    /// Fichiers de droits de H : chemin → texte.
    pub base_rights: &'a BTreeMap<String, String>,
    /// Tous les chemins de fichiers du dépôt amont à H.
    pub upstream_paths: &'a [String],
    /// Taille maximale d'un fichier poussé, en octets.
    pub max_file_bytes: u64,
}

/// Vrai si la passerelle doit fournir le texte de ce chemin ([`Entry::text`]) : fichiers de
/// droits et tout fichier sous `.org/`.
pub fn needs_text(path: &str) -> bool {
    path.starts_with(".org/") || base_name(path) == ".permissions"
}

/// Fichier de droits au sens du MVP (format-permissions, « Fichiers de droits reconnus »).
fn rights_kind(path: &str) -> Option<RightsKind> {
    if let Some(rest) = path.strip_prefix(".org/") {
        return match rest {
            "admins.yaml" => Some(RightsKind::Admins),
            "agents.yaml" => Some(RightsKind::Agents),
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
    Admins,
    Agents,
    Group(String),
    Permissions,
}

/// Clé de comparaison : casse et forme Unicode ignorées.
fn fold(s: &str) -> String {
    s.nfc().flat_map(char::to_lowercase).nfc().collect()
}

/// Le chemin et chacun de ses dossiers parents : `a`, `a/b`, `a/b/c`.
fn prefixes(path: &str) -> impl Iterator<Item = &str> {
    path.match_indices('/')
        .map(move |(i, _)| &path[..i])
        .chain(std::iter::once(path))
}

fn is_permissions_variant(name: &str) -> bool {
    name != ".permissions" && fold(name) == ".permissions"
}

/// Lecteurs d'un chemin (capacité `resolution-droits`) : tout humain authentifié (`@all`), ou un
/// ensemble d'identifiants. Les agents sont hors périmètre de ce lot.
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

/// Toutes les identités nommées par des règles : super-admins, membres de groupes, principaux.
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

/// Lecteurs de `path` dans `acl`. Une identité que les règles ne nomment pas a les droits de
/// `@all` seul : si elle lit le chemin, tout le monde le lit.
pub fn readers(acl: &Acl, universe: &BTreeSet<String>, path: &str) -> Readers {
    // Identifiant vide : jamais valide, donc membre d'aucun groupe et cité nulle part.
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

/// `readers(dest) ⊆ readers(src)` dans `acl`.
pub fn readers_subset(acl: &Acl, dest: &str, src: &str) -> bool {
    let u = universe(acl);
    readers(acl, &u, dest).subset_of(&readers(acl, &u, src))
}

/// Renommages exacts d'un commit : (ancien, nouveau), appariés par nom identique d'abord, puis
/// dans l'ordre des noms (design.md section 7). `None` si le commit contient autre chose.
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
    // Même contenu et même nom de fichier d'abord.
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
    // Puis même contenu, dans l'ordre des noms.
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

/// Motifs par chemin, un seul par chemin selon la priorité.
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
    fn has_non_autorise(&self) -> bool {
        self.0.values().any(|r| r.code == Code::NonAutorise)
    }
}

/// Contrôle complet d'un push. Vide : accepté.
pub fn check_push(ctx: &PushContext<'_>, commits: &[PushCommit]) -> Vec<Refusal> {
    let user = ctx.user;
    let acl = ctx.base;
    let mut reasons = Reasons::default();

    // Chemins amont à H : fichiers, dossiers, chemins cachés, clés de casse.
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
    // Le chemin ou l'un de ses parents est caché, ou un chemin caché est sous lui.
    let touches_hidden = |p: &str| {
        let lo = format!("{p}/");
        let hi = format!("{p}0"); // '0' suit '/' dans l'ordre des octets
        prefixes(p).any(|q| hidden.contains(q))
            || hidden
                .range::<str, _>((
                    std::ops::Bound::Included(lo.as_str()),
                    std::ops::Bound::Excluded(hi.as_str()),
                ))
                .next()
                .is_some()
    };

    // Chemins poussés présents après leur commit : noms ambigus entre eux.
    let mut pushed_prefixes: BTreeMap<String, BTreeSet<&str>> = BTreeMap::new();
    for c in commits.iter().flat_map(|c| &c.changes) {
        if c.new.is_some() {
            for q in prefixes(&c.path) {
                pushed_prefixes.entry(fold(q)).or_default().insert(q);
            }
        }
    }

    // 1. Contrôles par chemin, au commit de base H.
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for c in commits.iter().flat_map(|c| &c.changes) {
        let p = c.path.as_str();
        let name = base_name(p);
        let variant = is_permissions_variant(name);
        // Droit d'écrire, rôles de H.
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
            reasons.add(Refusal::new(p, Code::NonAutorise));
            continue;
        }
        if variant {
            reasons.add(Refusal::with(
                p,
                Code::Format,
                "nom réservé, seul .permissions (en minuscules) est accepté",
            ));
        }
        if let Some(new) = &c.new {
            if p.chars().any(char::is_control) {
                // Le nom est réécrit dans la ligne de refus : jamais de saut de ligne renvoyé.
                let shown: String = p
                    .chars()
                    .map(|ch| if ch.is_control() { '?' } else { ch })
                    .collect();
                reasons.add(Refusal::with(
                    &shown,
                    Code::Format,
                    "caractère de contrôle dans le nom",
                ));
            }
            if new.mode == MODE_SYMLINK || new.mode == MODE_GITLINK || name == ".gitmodules" {
                reasons.add(Refusal::with(
                    p,
                    Code::Format,
                    "liens symboliques et sous-modules refusés",
                ));
            }
            if p.starts_with(".org/") && rights_kind(p).is_none() {
                reasons.add(Refusal::with(
                    p,
                    Code::Format,
                    "fichier non autorisé dans .org/",
                ));
            }
            if prefixes(p).any(|q| pushed_prefixes.get(&fold(q)).is_some_and(|s| s.len() > 1)) {
                reasons.add(Refusal::with(
                    p,
                    Code::Format,
                    "nom ambigu : deux chemins du push ne diffèrent que par la casse ou la forme Unicode",
                ));
            }
            if new.size > ctx.max_file_bytes {
                reasons.add(Refusal::new(p, Code::FichierTropGros));
            }
        }
        seen.insert(p);
    }

    // 1 bis. Noms que le filtre josh ne sait pas écrire (SEC-14) : un `.permissions` dans un
    // dossier hors liste blanche, ou le déplacement d'un tel fichier vers un dossier aux
    // lecteurs différents, rendraient le filtre de certaines identités non compilable.
    const UNSUPPORTED: &str = "nom de dossier non pris en charge";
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

    // 2. Fichiers de droits, validés dans l'état produit par chaque commit.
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
        // Règles de cet état, lecture compatible, pour les lecteurs.
        let texts: Vec<(&str, &str)> = rights
            .iter()
            .filter_map(|(p, t)| match t {
                RightsText::Text(t) => Some((p.as_str(), t.as_str())),
                _ => None,
            })
            .collect();
        let valid = rights.values().all(|t| matches!(t, RightsText::Text(_)));
        states.push(if valid {
            Acl::from_files(texts).ok()
        } else {
            None
        });
    }

    // 3. Mêmes lecteurs par commit, seulement sans aucun refus non-autorise.
    if !reasons.has_non_autorise() {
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
                reasons.add(Refusal::new(p, Code::LecteursDifferents));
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

/// Validation d'un fichier de droits créé, modifié ou supprimé, dans l'état `rights` produit
/// par son commit.
fn validate_change(
    path: &str,
    present: bool,
    rights: &BTreeMap<String, RightsText>,
) -> Result<(), String> {
    let kind = rights_kind(path);
    if !present {
        return match kind {
            Some(RightsKind::Admins) => Err(".org/admins.yaml est obligatoire".into()),
            Some(RightsKind::Group(name)) => {
                let needle = format!("@{name}");
                for (p, t) in rights {
                    if permissions_dir(p).is_none() || p.starts_with(".org/") {
                        continue;
                    }
                    if let RightsText::Text(t) = t {
                        if grants_mention(t, &needle) {
                            return Err(format!("groupe « {name} » encore utilisé par {p}"));
                        }
                    }
                }
                Ok(())
            }
            _ => Ok(()),
        };
    }
    let Some(kind) = kind else {
        // Fichier sous .org/ non reconnu : déjà refusé au contrôle par chemin.
        return Ok(());
    };
    if path.starts_with(".org/") && base_name(path) == ".permissions" {
        return Err("fichier non autorisé dans .org/".into());
    }
    let text = match rights.get(path) {
        Some(RightsText::Text(t)) => t,
        Some(RightsText::TooBig(n)) => {
            return Err(format!(
                "fichier de droits de {n} octets, limite {MAX_RIGHTS_FILE_BYTES} octets"
            ))
        }
        Some(RightsText::NotUtf8) | None => {
            return Err("fichier de droits illisible : encodage UTF-8 attendu".into())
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
        RightsKind::Admins => validate_admins(&map),
        RightsKind::Group(name) => validate_group(&name, &map),
        RightsKind::Agents => validate_agents(&map),
    }
}

/// Vrai si un `.permissions` cite le principal `needle` dans `grants` (lecture tolérante).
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

/// Document YAML unique dont la racine est un dictionnaire à clés textuelles, sans ancre, alias,
/// étiquette ni clé en double.
fn yaml_map(text: &str) -> Result<Map, String> {
    if has_anchor_or_alias(text) {
        return Err("ancres, alias et étiquettes YAML refusés".into());
    }
    let v: Value = serde_yaml::from_str(text).map_err(|e| format!("YAML invalide : {e}"))?;
    let Value::Mapping(m) = v else {
        return Err("le fichier doit être un dictionnaire YAML (clés et valeurs)".into());
    };
    let mut out = Vec::with_capacity(m.len());
    for (k, v) in m {
        let Value::String(k) = k else {
            return Err("clé non textuelle".into());
        };
        if matches!(v, Value::Tagged(_)) {
            return Err("ancres, alias et étiquettes YAML refusés".into());
        }
        out.push((k, v));
    }
    Ok(out)
}

/// Repère grossier des ancres (`&x`), alias (`*x`) et étiquettes (`!x`) en position de valeur,
/// hors commentaires et chaînes entre guillemets.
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

/// Identifiant : `^[a-z0-9][a-z0-9._-]*$`.
fn is_person_id(s: &str) -> bool {
    let mut chars = s.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_lowercase() || c.is_ascii_digit())
        && chars
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'))
}

/// Nom de groupe : `^[a-z0-9][a-z0-9-]*$`.
fn is_group_name(s: &str) -> bool {
    let mut chars = s.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_lowercase() || c.is_ascii_digit())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

fn unsupported(key: &str) -> Option<&'static str> {
    match key {
        "files" => Some(
            "clé « files » non prise en charge au MVP, placez le fichier dans un sous-dossier avec inherit: false",
        ),
        "push_mode" => {
            Some("clé « push_mode » non prise en charge au MVP (tout push va directement sur main)")
        }
        "history_on_grant" => Some(
            "clé « history_on_grant » non prise en charge au MVP (rien d'antérieur à l'octroi n'est montré)",
        ),
        "owners" => Some(
            "clé « owners » non prise en charge au MVP (seuls les super-admins modifient .org/)",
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
            None => format!("clé inconnue « {k} »"),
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
        _ => Err(format!("version doit valoir {expected}")),
    }
}

fn validate_permissions(map: &Map, groups: &BTreeSet<String>) -> Result<(), String> {
    check_keys(map, &["version", "inherit", "grants"])?;
    check_version(map, 2)?;
    match get(map, "inherit") {
        None | Some(Value::Bool(_)) => {}
        Some(_) => return Err("inherit doit être true ou false".into()),
    }
    let grants = match get(map, "grants") {
        None => return Ok(()),
        Some(Value::Mapping(g)) => g,
        Some(_) => {
            return Err(
                "grants doit être un dictionnaire (écrire grants: {} pour n'en donner aucun)"
                    .into(),
            )
        }
    };
    let mut seen = BTreeSet::new();
    for (k, v) in grants {
        let Some(k) = k.as_str() else {
            return Err("principal invalide (texte attendu)".into());
        };
        if !seen.insert(k) {
            return Err(format!("clé en double « {k} »"));
        }
        match k.strip_prefix('@') {
            Some(ALL_GROUP) => {}
            Some(g) => {
                if !groups.contains(g) {
                    return Err(format!("groupe inconnu « {g} »"));
                }
            }
            None => {
                if !is_person_id(k) {
                    return Err(format!(
                        "principal invalide « {k} » (minuscules uniquement)"
                    ));
                }
            }
        }
        match v.as_str() {
            Some("read" | "write" | "admin") => {}
            Some(r) => return Err(format!("rôle inconnu « {r} » (read, write ou admin)")),
            None => {
                return Err(format!(
                    "rôle inconnu « {} » (read, write ou admin)",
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
        None if required => Err(format!("{key} doit contenir au moins un identifiant")),
        None => Ok(vec![]),
        Some(Value::Sequence(s)) => {
            let mut out = Vec::with_capacity(s.len());
            for v in s {
                match v.as_str() {
                    Some(id) => out.push(id.to_string()),
                    None => return Err(format!("{key} doit être une liste d'identifiants")),
                }
            }
            Ok(out)
        }
        Some(_) => Err(format!("{key} doit être une liste d'identifiants")),
    }
}

fn validate_admins(map: &Map) -> Result<(), String> {
    check_keys(map, &["version", "admins"])?;
    check_version(map, 1)?;
    let admins = id_list(map, "admins", true)?;
    if admins.is_empty() {
        return Err("admins doit contenir au moins un identifiant".into());
    }
    let mut seen = BTreeSet::new();
    for a in &admins {
        if a.starts_with("agent-") {
            return Err("un agent ne peut pas être super-admin".into());
        }
        if !is_person_id(a) {
            return Err(format!(
                "principal invalide « {a} » (minuscules uniquement)"
            ));
        }
        if !seen.insert(a) {
            return Err(format!("identifiant en double « {a} »"));
        }
    }
    Ok(())
}

fn validate_group(name: &str, map: &Map) -> Result<(), String> {
    if name == ALL_GROUP {
        return Err("le groupe « all » est intégré, supprimez .org/groups/all.yaml".into());
    }
    if !is_group_name(name) {
        return Err("nom de groupe invalide".into());
    }
    check_keys(map, &["version", "members"])?;
    check_version(map, 1)?;
    let members = id_list(map, "members", false)?;
    let mut seen = BTreeSet::new();
    for m in &members {
        if m.starts_with('@') {
            return Err(format!("groupe imbriqué interdit « {m} »"));
        }
        if m.starts_with("agent-") {
            return Err(
                "un agent ne peut pas être membre d'un groupe (ses droits se donnent par son identifiant)"
                    .into(),
            );
        }
        if !is_person_id(m) {
            return Err(format!(
                "principal invalide « {m} » (minuscules uniquement)"
            ));
        }
        if !seen.insert(m) {
            return Err(format!("identifiant en double « {m} »"));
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
        Some(_) => return Err("agents doit être un dictionnaire email → identifiant".into()),
    };
    let mut ids = BTreeSet::new();
    for (email, id) in agents {
        let email = email.as_str().unwrap_or_default();
        if email != email.to_lowercase() || email.matches('@').count() != 1 {
            return Err(format!("email d'agent invalide « {email} »"));
        }
        let id = id.as_str().unwrap_or_default();
        let ok = id.strip_prefix("agent-").is_some_and(is_person_id);
        if !ok {
            return Err(format!(
                "identifiant d'agent invalide « {id} » (préfixe agent- suivi d'un identifiant)"
            ));
        }
        if !ids.insert(id) {
            return Err(format!("identifiant en double « {id} »"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ADMINS: &str = "version: 1\nadmins:\n  - antoine\n  - etienne\n";

    /// Jeu de référence de tests/e2e/SCENARIOS.md (règles seules).
    fn rights() -> BTreeMap<String, String> {
        let perms = |grants: &str, inherit: bool| {
            format!(
                "version: 2\n{}grants:\n{grants}",
                if inherit { "" } else { "inherit: false\n" }
            )
        };
        [
            (".org/admins.yaml", ADMINS.to_string()),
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
                one(p, NonAutorise),
                "{u} {p}"
            );
        }
        assert_eq!(
            lines(&f, "bob", vec![commit(vec![add("rh/nimportequoi/x.md", "x")])]),
            vec!["git-acl: refusé : rh/nimportequoi/x.md : non-autorise : écriture non autorisée sur ce chemin"]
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
            one("dev/secret/.permissions", NonAutorise)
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
            one(".org/groups/ops.yaml", NonAutorise)
        );
        assert!(check(
            &f,
            "antoine",
            vec![commit(vec![add_text(".org/groups/ops.yaml", g)])]
        )
        .is_empty());
        assert_eq!(
            lines(&f, "antoine", vec![commit(vec![add_text(".org/groups/all.yaml", g)])]),
            vec!["git-acl: refusé : .org/groups/all.yaml : format : le groupe « all » est intégré, supprimez .org/groups/all.yaml"]
        );
        // M11 : rôles calculés sur H, même si un commit précédent du push donne admin.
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
                ("rh/.permissions".to_string(), NonAutorise),
                ("rh/prive/.permissions".to_string(), NonAutorise)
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
        // S07 : supprimer le visible à côté d'un sous-dossier caché.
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
            one("rh/direction/annonce-publique/communique.md", NonAutorise)
        );
        assert_eq!(
            check(&f, "bob", vec![commit(vec![del("dev/.permissions", "a")])]),
            one("dev/.permissions", NonAutorise)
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
                vec![commit(vec![del(".org/admins.yaml", "a")])]
            ),
            vec!["git-acl: refusé : .org/admins.yaml : format : .org/admins.yaml est obligatoire"]
        );
        assert_eq!(
            lines(&f, "antoine", vec![commit(vec![del(".org/groups/dev.yaml", "a")])]),
            vec!["git-acl: refusé : .org/groups/dev.yaml : format : groupe « dev » encore utilisé par company-brain/.permissions"]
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
            vec!["git-acl: refusé : rh/direction/grille-salaires.md : lecteurs-differents : séparez ce commit par dossier ; pour déplacer un fichier, renommez-le seul (git mv) puis modifiez-le dans un commit suivant"]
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
        // M07 : jamais lecteurs-differents quand un chemin est non autorisé.
        assert_eq!(
            check(
                &f,
                "bob",
                vec![commit(vec![
                    modify("dev/notes.md"),
                    modify("rh/politique-rh.md")
                ])]
            ),
            one("rh/politique-rh.md", NonAutorise)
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
            one("dev/notes.md", NonAutorise)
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
            let r = push(text);
            assert_eq!(r.len(), 1, "{text}: {r:?}");
            assert_eq!(r[0].code, Format, "{text}");
            r[0].explanation.clone()
        };
        assert!(msg("version: 2\ngrants: [\n").starts_with("YAML invalide"));
        assert_eq!(msg("version: 2\nfoo: bar\n"), "clé inconnue « foo »");
        assert!(
            msg("version: 2\nfiles:\n  a.md:\n    inherit: false\n").starts_with("clé « files »")
        );
        assert_eq!(
            msg("version: 2\ngrants:\n  bob: owner\n"),
            "rôle inconnu « owner » (read, write ou admin)"
        );
        assert_eq!(
            msg("version: 2\ngrants:\n  \"@fantome\": read\n"),
            "groupe inconnu « fantome »"
        );
        assert_eq!(msg("version: 1\ngrants: {}\n"), "version doit valoir 2");
        assert_eq!(
            msg("version: 2\ninherit: yes\n"),
            "inherit doit être true ou false"
        );
        assert_eq!(
            msg("version: 2\ngrants:\n"),
            "grants doit être un dictionnaire (écrire grants: {} pour n'en donner aucun)"
        );
        assert_eq!(
            msg("version: 2\ngrants:\n  Bob: read\n"),
            "principal invalide « Bob » (minuscules uniquement)"
        );
        assert!(msg("version: 2\ngrants: {}\ngrants: {}\n").contains("grants"));
        assert!(
            push("version: 2\ngrants:\n  \"@all\": read\n  \"@dev\": write\n  alice: admin\n")
                .is_empty()
        );
        // Trop gros.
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
            vec!["git-acl: refusé : dev/.permissions : format : fichier de droits de 65537 octets, limite 65536 octets"]
        );
        // M13 : non-admin, YAML cassé : non-autorise seul.
        assert_eq!(
            check(
                &f,
                "bob",
                vec![commit(vec![modify_text("rh/.permissions", "version: [")])]
            ),
            one("rh/.permissions", NonAutorise)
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
            one("rh/direction/.permissions", NonAutorise)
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
            one(".org/groups/rh.yaml", NonAutorise)
        );
        assert_eq!(
            lines(&f, "antoine", vec![commit(vec![modify_text(".org/admins.yaml", "version: 1\nadmins: []\n")])]),
            vec!["git-acl: refusé : .org/admins.yaml : format : admins doit contenir au moins un identifiant"]
        );
        assert_eq!(
            lines(
                &f,
                "antoine",
                vec![commit(vec![add_text(".org/notes.md", "x")])]
            ),
            vec!["git-acl: refusé : .org/notes.md : format : fichier non autorisé dans .org/"]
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
        // Groupe créé puis utilisé dans le même push : accepté ; dans l'ordre inverse, refusé.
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
        // Groupe inutilisé supprimé.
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
            one(".org/groups/inutile.yaml", NonAutorise)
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
                one(p, NonAutorise),
                "{u} {p}"
            );
        }
        assert_eq!(
            lines(&f, "alice", vec![commit(vec![add("dev/.Permissions", "x")])]),
            vec!["git-acl: refusé : dev/.Permissions : format : nom réservé, seul .permissions (en minuscules) est accepté"]
        );
        // Forme Unicode : « é » composé contre « e » + accent.
        let mut f2 = fx();
        f2.paths.push("dev/r\u{e9}sum\u{e9}.md".into());
        assert_eq!(
            check(
                &f2,
                "bob",
                vec![commit(vec![add("dev/re\u{301}sume\u{301}.md", "x")])]
            ),
            one("dev/re\u{301}sume\u{301}.md", NonAutorise)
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
        .contains("format : nom ambigu"));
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
                (".gitmodules".to_string(), NonAutorise),
                ("dev/sm".to_string(), Format)
            ]
        );
        let mut big = add("dev/demo.mp4", "x");
        big.new.as_mut().unwrap().size = 1001;
        assert_eq!(
            check(&f, "bob", vec![commit(vec![big.clone()])]),
            one("dev/demo.mp4", FichierTropGros)
        );
        let mut hidden_big = add("rh/direction/demo.mp4", "x");
        hidden_big.new.as_mut().unwrap().size = 1001;
        assert_eq!(
            check(&f, "bob", vec![commit(vec![hidden_big])]),
            one("rh/direction/demo.mp4", NonAutorise)
        );
    }

    #[test]
    fn moves() {
        let f = fx();
        // X01 : renommage dans le même dossier.
        assert!(check(
            &f,
            "bob",
            vec![commit(vec![
                del("dev/notes.md", "a"),
                add("dev/notes-v2.md", "a")
            ])]
        )
        .is_empty());
        // X02, X03 : non autorisé d'un côté.
        assert_eq!(
            check(
                &f,
                "bob",
                vec![commit(vec![
                    del("dev/notes.md", "a"),
                    add("rh/notes.md", "a")
                ])]
            ),
            one("rh/notes.md", NonAutorise)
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
            one("rh/politique-rh.md", NonAutorise)
        );
        // X04 : renommage seul vers un dossier fermé, accepté.
        assert!(check(
            &f,
            "carole",
            vec![commit(vec![
                del("rh/note-interne.md", "a"),
                add("rh/direction/note-interne.md", "a")
            ])]
        )
        .is_empty());
        // X05 : avec modification.
        assert_eq!(
            check(
                &f,
                "carole",
                vec![commit(vec![
                    del("rh/note-interne.md", "a"),
                    add("rh/direction/note-interne.md", "b")
                ])]
            ),
            one("rh/direction/note-interne.md", LecteursDifferents)
        );
        // X06 : vers un dossier plus ouvert.
        assert_eq!(
            check(
                &f,
                "carole",
                vec![commit(vec![
                    del("rh/direction/grille-salaires.md", "a"),
                    add("rh/grille-salaires.md", "a")
                ])]
            ),
            one("rh/direction/grille-salaires.md", LecteursDifferents)
        );
        // Deux destinations aux lecteurs différents.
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
            one("dev/politique-rh.md", LecteursDifferents)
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
            .map(|i| Refusal::new(format!("f{i:02}"), NonAutorise))
            .collect();
        let l = render_refusals(&r);
        assert_eq!(l.len(), 21);
        assert_eq!(l[20], "git-acl: … et 5 autres");
    }

    /// SEC-14 : un `.permissions` dans un dossier que le filtre josh ne sait pas écrire, ou le
    /// déplacement d'un fichier au nom exotique vers des lecteurs différents, est refusé.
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
            "dev/à voir/.permissions",
            "dev/a]:[::rh/.permissions",
            "dev/nom avec espace/.permissions",
        ] {
            assert_eq!(
                check(&f, "alice", vec![commit(vec![add(p, "x")])]),
                one(p, Format),
                "{p}"
            );
        }
        // Un fichier ordinaire au nom exotique reste accepté là où il est créé.
        assert!(check(
            &f,
            "bob",
            vec![commit(vec![add("dev/nom avec espace.md", "e")])]
        )
        .is_empty());
        // Son déplacement vers un dossier aux lecteurs différents est refusé.
        let mv = vec![commit(vec![
            del("rh/x y.md", "e"),
            add("rh/direction/x y.md", "e"),
        ])];
        assert_eq!(check(&f, "carole", mv), one("rh/direction/x y.md", Format));
        // Même déplacement avec un nom ordinaire : accepté (vers un dossier plus fermé).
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
        // 1. tête déplacée : toujours un conflit.
        assert_eq!(c("remote: Permission denied", true), Conflict);
        // 2. droits.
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
        // 3. conflits.
        for s in [
            " ! [rejected] main -> main (non-fast-forward)",
            " ! [rejected] main -> main (fetch first)",
            " ! [rejected] (stale info)",
            "error: cannot lock ref 'refs/heads/main'",
        ] {
            assert_eq!(c(s, false), Conflict, "{s}");
        }
        // 4. règles de l'amont.
        for s in [
            "remote: error: GH006: Protected branch update failed",
            "remote: error: GH013: Repository rule violations found",
            "refusing to allow a GitHub App to create or update workflow",
            " ! [remote rejected] main -> main (pre-receive hook declined)",
            " ! [remote rejected] main (push declined due to policy)",
        ] {
            assert_eq!(c(s, false), Rejected, "{s}");
        }
        // Un refus de droits l'emporte sur un conflit mentionné ensuite.
        assert_eq!(c("permission denied\nnon-fast-forward", false), Denied);
        // 5. sinon.
        assert_eq!(c("error: RPC failed; HTTP 500", false), Unknown);
        assert_eq!(c("", false), Unknown);
        // « permission to » sans « denied » sur la même ligne : pas un refus de droits.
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
            "le dépôt amont n'a pas enregistré l'écriture : réessayez, puis prévenez l'administrateur si l'échec persiste"
        );
        assert_eq!(
            [Conflict, Denied, Rejected, Unknown].map(|f| f.cause()),
            ["conflit", "droits", "rejet", "inconnu"]
        );
        for f in [Denied, Rejected, Unknown] {
            assert!(!f.explanation().contains("pull --rebase"), "{f:?}");
        }
    }

    #[test]
    fn upstream_refusal_line_never_carries_git_output() {
        let r5 = "remote: Write access to repository not granted: SECRET-X\n\
                  To http://svc:jeton@josh/r.git\n ! [remote rejected] main (pre-receive hook declined)";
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
            let line = Refusal::with("refs/heads/main", Code::Amont, f.explanation()).line();
            assert!(
                line.starts_with("git-acl: refusé : refs/heads/main : amont : "),
                "{line}"
            );
            assert!(
                !line.contains("SECRET") && !line.contains("remote") && !line.contains("jeton")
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
