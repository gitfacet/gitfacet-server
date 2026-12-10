//! Tête de la branche servie et règles d'accès à un commit donné, lues par josh.
//!
//! Pour chaque requête, la passerelle lit une seule fois la tête H (identifiant d'origine)
//! puis les règles **du commit H**, par l'adresse de josh épinglée sur H
//! (`…/<dépôt>.git@<H>:[::**/.permissions,::.org/].git`). Les règles d'un commit ne changent
//! jamais : la mémoire est rangée par H, sans durée de vie, de taille bornée. Des règles
//! invalides à H sont un refus (503) : jamais de repli sur les règles d'un autre commit.
//!
//! Coupure dans le temps (design.md, section 7) : l'historique des états des droits jusqu'à H
//! est lu auprès de josh seulement. L'interface de requêtes de josh donne, en une requête, la
//! liste des commits de la vue des droits avec l'identifiant d'origine de chacun (le commit de
//! `main` où les droits ont changé) ; le contenu de chaque état vient du dépôt local des
//! règles, rempli par la récupération de la vue des droits épinglée sur H, qui apporte tout
//! son historique. Le filtre par périodes en est déduit (`acl::RightsHistory::view`). Quand il
//! a des bornes, la passerelle vérifie par la même interface que `main` est linéaire depuis la
//! plus ancienne : sinon 503. Le résultat est gardé en mémoire par (H, identité).

//!
//! Toutes les mémoires sont rangées par dépôt servi ([`RepoKey`]) en tête de clé : deux
//! espaces de travail au même commit ont deux entrées distinctes. Les tailles maximales restent
//! globales. Le verrou de lecture des règles est un verrou par dépôt (table bornée à
//! [`LOADING_LOCKS_KEPT`] entrées) : un dépôt lent ne bloque pas les autres.

use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::Hash;
use std::sync::{Arc, Mutex};

use acl::{Acl, Move, PeriodError, RightsHistory, RightsState, View};
use anyhow::Result;

use crate::traits::PolicyStore;
use crate::types::{RepoKey, RepoSession};

/// Nombre de commits dont les règles sont gardées en mémoire.
const HEADS_KEPT: usize = 256;
/// Nombre de vues (tête, identité) gardées en mémoire.
const VIEWS_KEPT: usize = 4096;
/// Nombre de têtes dont l'historique des droits et la linéarité sont gardés en mémoire.
const HISTORIES_KEPT: usize = 64;
/// États des droits déjà lus, par commit de la vue des droits.
const STATES_KEPT: usize = 8192;
/// Limite de lecture de l'historique des droits (nombre de changements de droits). Au-delà,
/// les états plus anciens ne sont pas lus et rien n'est visible avant le plus ancien état lu :
/// vue plus restreinte, jamais plus large.
pub const MAX_RIGHTS_LOG: usize = 5000;
/// Commits lus par requête quand la passerelle parcourt `main` par le premier parent.
pub const CHAIN_PAGE: usize = 2000;
/// Nombre maximal de commits parcourus pour vérifier la linéarité d'une nouvelle tête (hors
/// parties déjà vérifiées pour une tête antérieure). Au-delà, une borne non atteinte donne 503.
pub const MAX_CHAIN_WALK: usize = 200_000;
/// Commits lus par requête quand la passerelle cherche les renommages exacts de `main`.
pub const RENAMES_PAGE: usize = 500;

/// Pourquoi les règles d'un commit ne sont pas disponibles. Dans les deux cas : 503.
#[derive(Debug, Clone)]
pub enum RulesError {
    /// josh ou git n'a pas répondu (non mémorisé : réessayé à la requête suivante).
    Unavailable(String),
    /// Fichiers de droits invalides au commit `head` (mémorisé : ce commit ne changera pas).
    Invalid { head: String, reason: String },
    /// L'amont refuse l'accès fourni (josh a répondu 401 ou 403 ; non mémorisé) : la passerelle
    /// répond 502 et prévient le résolveur de locataires.
    UpstreamDenied(u16),
}

/// Erreur d'une source de règles : refus de l'amont reconnu, sinon « indisponible ».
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
            RulesError::Unavailable(e) => write!(f, "règles illisibles : {e}"),
            RulesError::UpstreamDenied(code) => {
                write!(
                    f,
                    "règles illisibles : l'amont refuse l'accès (josh a répondu {code})"
                )
            }
            RulesError::Invalid { head, reason } => {
                write!(
                    f,
                    "fichiers de droits invalides au commit {head} : {reason}"
                )
            }
        }
    }
}

/// Un commit de `main` et ses renommages exacts (ancien chemin, nouveau chemin).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitRenames {
    pub commit: String,
    pub parents: Vec<String>,
    pub renames: Vec<(String, String)>,
}

/// Apparie les fichiers supprimés et ajoutés d'un commit qui ont le même contenu : d'abord à
/// nom de fichier égal, puis dans l'ordre des chemins. Chaque chemin sert au plus une fois.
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

/// Un commit de la vue des droits et le commit d'origine de `main` qui l'a produit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RightsLogEntry {
    /// Identifiant dans la vue des droits (`…@H:[::**/.permissions,::.org/]`).
    pub filtered: String,
    /// Identifiant d'origine, dans `main`.
    pub original: String,
    /// Parents d'origine (vide : premier commit de `main`).
    pub parents: Vec<String>,
}

/// Pourquoi la vue d'une identité n'est pas servie.
#[derive(Debug, Clone)]
pub enum ViewError {
    /// Règles de la tête ou historique illisibles, ou règles invalides : 503.
    Rules(RulesError),
    /// Filtre impossible à écrire (chemin non représentable, trop long) : 500 ou 503.
    Period(PeriodError),
    /// Commit de fusion ou borne hors du premier parent de `main` après la plus ancienne borne.
    NonLinear { periods: usize },
}

impl std::fmt::Display for ViewError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ViewError::Rules(e) => write!(f, "{e}"),
            ViewError::Period(e) => write!(f, "{e}"),
            ViewError::NonLinear { periods } => write!(
                f,
                "historique non linéaire sur main après la plus ancienne borne ({periods} périodes)"
            ),
        }
    }
}

/// Partie linéaire de `main` sous une tête : commits de droits atteints par le premier parent
/// sans traverser de fusion (une fusion qui est elle-même un commit de droits est comprise).
#[derive(Debug, Default)]
struct Chain {
    linear: HashSet<String>,
}

/// Petite table bornée : la plus ancienne entrée sort quand elle est pleine.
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

/// Vue d'une identité à une tête : filtre et bornes, aucun accès, ou refus.
type ViewResult = Result<Option<View>, ViewError>;

/// Verrous de lecture par dépôt gardés au plus.
pub const LOADING_LOCKS_KEPT: usize = 1024;

/// État des droits mémorisé (`None` : fichiers invalides).
type StateEntry = Option<Arc<Acl>>;

pub struct AclStore<P> {
    source: P,
    /// Règles par (dépôt, commit H) (valides ou invalides ; jamais les erreurs de lecture).
    by_head: Mutex<Bounded<(RepoKey, String), Rules>>,
    /// Règles déjà lues par (dépôt, arbre de la vue des droits) : un commit qui ne touche pas aux
    /// droits ne relit pas les fichiers.
    by_tree: Mutex<Bounded<(RepoKey, String), Rules>>,
    /// Une seule lecture de règles à la fois par dépôt (dépôt local partagé).
    loading: Mutex<Bounded<RepoKey, Arc<tokio::sync::Mutex<()>>>>,
    /// Vue par (dépôt, tête, identité) ; jamais les erreurs de lecture.
    views: Mutex<Bounded<(RepoKey, String, String), ViewResult>>,
    /// Historique des états des droits par (dépôt, tête).
    histories: Mutex<Bounded<(RepoKey, String), Arc<RightsHistory>>>,
    /// État des droits par (dépôt, commit de la vue des droits) (`None` : invalide).
    states: Mutex<Bounded<(RepoKey, String), StateEntry>>,
    /// Partie linéaire de `main` par (dépôt, tête).
    chains: Mutex<Bounded<(RepoKey, String), Arc<Chain>>>,
    /// Limites de lecture (constantes du module ; abaissées par les tests).
    pub limits: Limits,
}

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub rights_log: usize,
    pub chain_page: usize,
    pub chain_walk: usize,
    /// Attente maximale du verrou de lecture des règles (SEC-05) : au-delà, 503.
    pub loading_wait: std::time::Duration,
}

/// Attente maximale par défaut du verrou de lecture : une commande git plus une marge.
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

    /// La source des règles (module `policy-*`).
    pub fn source(&self) -> &P {
        &self.source
    }

    /// Verrou de lecture du dépôt, attendu au plus `loading_wait` (jamais une attente sans fin).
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
            .map_err(|_| RulesError::Unavailable("lecture des règles trop longue".into()))
    }

    /// Tête actuelle, lue par josh à chaque appel.
    pub async fn head(&self, s: &RepoSession) -> Result<String, RulesError> {
        self.source.head(s).await.map_err(source_error)
    }

    /// Règles au commit `head`.
    pub async fn rules_at(&self, s: &RepoSession, head: &str) -> Rules {
        let repo = s.cache_key();
        let hkey = (repo.clone(), head.to_string());
        if let Some(r) = self.by_head.lock().unwrap().get(&hkey) {
            return r;
        }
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
                        tracing::info!(tenant = %s.tenant.id, %head, %tree, files = files.len(), "règles chargées");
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
            tracing::error!(tenant = %s.tenant.id, "{e} ; service refusé (503) tant que la tête porte ces règles");
        }
        self.by_head.lock().unwrap().insert(hkey, rules.clone());
        rules
    }
}

impl<P: PolicyStore> AclStore<P> {
    /// Vue de `user` au commit `head` : filtre par périodes, ou `None` si rien n'est visible.
    pub async fn view_at(
        &self,
        s: &RepoSession,
        head: &str,
        user: &str,
    ) -> Result<Option<View>, ViewError> {
        let key = (s.cache_key(), head.to_string(), user.to_string());
        if let Some(v) = self.views.lock().unwrap().get(&key) {
            return v;
        }
        let r = self.compute_view(s, head, user).await;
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
                // Bornes possibles : commits des états des droits et commits de déplacement.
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

    /// Historique des états des droits de `main` jusqu'à `head` (dont l'état est `acl`).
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
                "historique des droits tronqué : rien n'est visible avant le plus ancien état lu"
            );
        }
        let history = if log.is_empty() {
            // Aucun fichier de droits dans l'historique : un seul état, celui de la tête.
            RightsHistory::single(head, acl)
        } else {
            let _guard = self.lock_loading(&repo).await?;
            let mut states = Vec::with_capacity(log.len());
            for (i, e) in log.iter().enumerate() {
                let state = if i == 0 {
                    // Le plus récent état de la vue des droits est celui de la tête.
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

    /// Renommages exacts de `main` depuis le premier état lu jusqu'à `head`, du plus ancien au
    /// plus récent, chacun avec l'indice de l'état des droits en vigueur. Le parcours s'arrête au
    /// commit du premier état, au premier commit de `main` ou à une fusion (au-delà, aucune
    /// borne n'est possible : `chain_at`). Trop long : 503, jamais une vue plus large.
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
                    "historique de main incohérent à {cur}"
                )));
            }
            let mut next = None;
            for (i, c) in page.iter().enumerate() {
                if i > 0 && Some(&c.commit) != page[i - 1].parents.first() {
                    return Err(RulesError::Unavailable(format!(
                        "historique de main incohérent après {}",
                        page[i - 1].commit
                    )));
                }
                if c.parents.len() > 1 {
                    if !c.renames.is_empty() || idx > 0 {
                        tracing::warn!(commit = %c.commit, "fusion sur main : déplacements antérieurs ignorés");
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
                        "recherche des déplacements interrompue après {walked} commits"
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

    /// Fichiers de droits au commit `head` : chemin → texte.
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

    /// Tous les fichiers de `main` au commit `head`.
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

    /// État des droits d'un commit de la vue des droits (`None` : fichiers invalides).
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
                    tracing::warn!(%filtered, "état des droits invalide dans l'historique (règle D12) : {e}");
                    None
                }
            },
        };
        self.states.lock().unwrap().insert(skey, state.clone());
        Ok(state)
    }

    /// Commits de droits atteints depuis `head` par le premier parent sans traverser de fusion.
    /// Réutilise la partie déjà vérifiée pour une tête antérieure.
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
                    "historique de main incohérent à {cur}"
                )));
            }
            let mut next = None;
            for (i, (commit, parents)) in page.iter().enumerate() {
                if i > 0 && Some(commit) != page[i - 1].1.first() {
                    return Err(RulesError::Unavailable(format!(
                        "historique de main incohérent après {}",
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
                    tracing::error!(%head, limit = self.limits.chain_walk, "parcours de main interrompu");
                    break 'walk;
                }
                next = Some(parents[0].clone());
            }
            match next {
                Some(n) if page.len() >= self.limits.chain_page => cur = n,
                // Page incomplète sans racine ni fusion : josh n'a rien rendu de plus.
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

/// Identifiant de commit complet (40 caractères hexadécimaux minuscules).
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

    const ADMINS: &str = "version: 1\nadmins:\n  - etienne\n";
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

    /// Fausse source : une table commit → fichiers de droits, et une tête déplaçable.
    struct Fake {
        head: Mutex<String>,
        commits: HashMap<&'static str, (&'static str, Files)>,
        reads: AtomicUsize,
        fail: Mutex<bool>,
    }

    fn files(rh: &str) -> Vec<(String, String)> {
        vec![
            (".org/admins.yaml".into(), ADMINS.into()),
            (".org/groups/rh.yaml".into(), RH.into()),
            (".permissions".into(), ROOT_OPEN.into()),
            ("rh/.permissions".into(), rh.into()),
        ]
    }

    fn fake() -> Fake {
        let mut commits = HashMap::new();
        commits.insert(H1, ("t-open", files(RH_OPEN)));
        // H2 : même arbre de droits que H1 (commit qui ne touche pas aux droits).
        commits.insert(H2, ("t-open", files(RH_OPEN)));
        // H3 : un fichier de droits invalide, et rh/ fermé dans le même commit.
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
                bail!("josh injoignable");
            }
            self.reads.fetch_add(1, Ordering::SeqCst);
            let (tree, files) = self.commits.get(head).context("commit inconnu")?;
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
        // Même arbre de droits à H2 : une lecture de josh, mais les mêmes règles.
        let c = store.rules_at(&sess(), H2).await.unwrap();
        assert!(Arc::ptr_eq(&a, &c));
        assert_eq!(store.source().reads.load(Ordering::SeqCst), 2);
        // Pas de durée de vie : H1 reste servi depuis la mémoire, même après d'autres commits.
        store.rules_at(&sess(), H4).await.unwrap();
        store.rules_at(&sess(), H1).await.unwrap();
        assert_eq!(store.source().reads.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn rules_follow_the_commit_not_the_clock() {
        let store = AclStore::with_source(fake());
        assert!(sees_rh(&store.rules_at(&sess(), H1).await.unwrap()));
        // La restriction du commit H4 s'applique dès le premier appel pour H4.
        assert!(!sees_rh(&store.rules_at(&sess(), H4).await.unwrap()));
        // Et H1 garde ses propres règles.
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
            other => panic!("attendu Invalid, obtenu {other:?}"),
        }
        // Mémorisé : pas de nouvelle lecture, toujours refusé.
        let reads = store.source().reads.load(Ordering::SeqCst);
        assert!(matches!(
            store.rules_at(&sess(), H3).await,
            Err(RulesError::Invalid { .. })
        ));
        assert_eq!(store.source().reads.load(Ordering::SeqCst), reads);
        // Commit qui répare : le service reprend seul, avec la restriction.
        *store.source().head.lock().unwrap() = H4.into();
        let head = store.head(&sess()).await.unwrap();
        assert!(!sees_rh(&store.rules_at(&sess(), &head).await.unwrap()));
    }

    /// Source lente : une seconde requête n'attend jamais sans fin le verrou de lecture (SEC-05).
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
            bail!("trop lent")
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

    // ---- Historique des droits, coupure dans le temps et linéarité.

    /// Fausse source avec historique : `main` est une table commit → parents ; chaque commit
    /// porte un état des droits ; la vue des droits ne garde que les commits qui le changent.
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
    /// Identifiant de la vue des droits d'un commit d'origine.
    fn fid(c: &str) -> String {
        format!("f{}", &c[1..])
    }

    const DIR_CLOSED: &str = "version: 2\ninherit: false\ngrants:\n  etienne: admin\n";
    const DIR_CLAIRE: &str =
        "version: 2\ninherit: false\ngrants:\n  etienne: admin\n  claire: read\n";
    const DIR_BOB: &str = "version: 2\ninherit: false\ngrants:\n  etienne: admin\n  bob: read\n";

    fn rights(direction: &str) -> Files {
        vec![
            (".org/admins.yaml".into(), ADMINS.into()),
            (
                ".org/groups/rh.yaml".into(),
                "version: 1\nmembers:\n  - alice\n  - bob\n  - claire\n".into(),
            ),
            (".permissions".into(), ROOT_OPEN.into()),
            ("rh/direction/.permissions".into(), direction.into()),
        ]
    }

    impl Hist {
        /// `main` linéaire : commits 1..=n, état des droits donné par `state(i)`.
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
            let f = self.rights.get(head).context("commit inconnu")?;
            Ok((format!("tree-{}", f[3].1.len()), f.clone()))
        }
        async fn rights_log(
            &self,
            _s: &RepoSession,
            head: &str,
            limit: usize,
        ) -> Result<Vec<RightsLogEntry>> {
            if *self.fail_log.lock().unwrap() {
                bail!("josh : oid not found after fetch");
            }
            self.logs.fetch_add(1, Ordering::SeqCst);
            // Commits dont l'état diffère de celui du premier parent (ou premier commit).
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
                bail!("josh injoignable");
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
        // Octroi à claire au commit 3 de 5.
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
        // bob : aucun changement, filtre simple d'aujourd'hui, sans parcours de main.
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
        // bob reçoit rh/direction/ au commit 2 ; claire au commit 4.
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
        // alice ne lit pas rh/direction/ : même filtre simple avant et après.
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
        // main : 1..=40, octroi à claire au commit 2, puis 38 commits sans changement de droits.
        let mut src = Hist::linear(40, |i| if i < 2 { DIR_CLOSED } else { DIR_CLAIRE });
        src.head = Mutex::new(cid(30));
        let mut store = AclStore::with_source(src);
        store.limits.chain_page = 4;
        store
            .view_at(&sess(), &cid(30), "claire")
            .await
            .unwrap()
            .unwrap();
        // Parcours de 30 jusqu'à 2 (pages de 4, chevauchement d'un commit par page).
        let first = store.source().walked.load(Ordering::SeqCst);
        assert!((29..=40).contains(&first), "{first}");
        // Nouvelle tête 40 : seuls les 10 nouveaux commits sont parcourus, 30 est déjà vérifié.
        store
            .view_at(&sess(), &cid(40), "claire")
            .await
            .unwrap()
            .unwrap();
        let second = store.source().walked.load(Ordering::SeqCst) - first;
        assert!(second <= 12, "{second}");
    }

    /// Ajoute une branche fusionnée : le commit `m` devient une fusion de `m-1` et d'un commit
    /// de branche `b` (créé sur `from`).
    fn merge_at(src: &mut Hist, m: u32, from: u32) {
        let b = cid(1000 + m);
        src.parents.insert(b.clone(), vec![cid(from)]);
        src.rights.insert(b.clone(), src.rights[&cid(from)].clone());
        src.parents.insert(cid(m), vec![cid(m - 1), b]);
    }

    #[tokio::test]
    async fn merge_after_the_oldest_bound_is_refused() {
        // Octroi au commit 3, fusion au commit 5 d'une branche partie du commit 2.
        let mut src = Hist::linear(6, |i| if i < 3 { DIR_CLOSED } else { DIR_CLAIRE });
        merge_at(&mut src, 5, 2);
        let store = AclStore::with_source(src);
        assert!(matches!(
            store.view_at(&sess(), &cid(6), "claire").await,
            Err(ViewError::NonLinear { periods: 2 })
        ));
        // bob, sans borne : servi normalement.
        assert!(store
            .view_at(&sess(), &cid(6), "bob")
            .await
            .unwrap()
            .is_some());
    }

    #[tokio::test]
    async fn merge_before_or_at_the_oldest_bound_is_accepted() {
        // Fusion au commit 3, octroi au commit 4 : fusion antérieure à la borne.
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
        // Fusion qui est elle-même le commit d'octroi : ses ancêtres sont tous avant la borne.
        let mut src = Hist::linear(6, |i| if i < 4 { DIR_CLOSED } else { DIR_CLAIRE });
        merge_at(&mut src, 4, 1);
        let store = AclStore::with_source(src);
        assert!(store.view_at(&sess(), &cid(6), "claire").await.is_ok());
    }

    #[tokio::test]
    async fn bound_out_of_reach_is_refused() {
        // Parcours plafonné à 3 commits : la borne (commit 2) n'est pas atteinte depuis 8.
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
        // Quatre changements de droits, lecture limitée aux deux plus récents.
        let mut store = AclStore::with_source(Hist::linear(4, |i| match i {
            1 | 3 => DIR_CLOSED,
            _ => DIR_CLAIRE,
        }));
        store.limits.rights_log = 2;
        // alice : rien d'antérieur au plus ancien état lu (commit 3).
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
        // claire : octroi au commit 4, après le plus ancien état lu.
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
        // Interface de requêtes en échec (par exemple commit que josh n'a pas encore vu).
        *store.source().fail_log.lock().unwrap() = true;
        for u in ["claire", "bob"] {
            assert!(matches!(
                store.view_at(&sess(), &cid(3), u).await,
                Err(ViewError::Rules(RulesError::Unavailable(_)))
            ));
        }
        *store.source().fail_log.lock().unwrap() = false;
        // Parcours de main en échec : seule l'identité qui a une borne est refusée.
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
        // Même contenu : d'abord le même nom de fichier, puis l'ordre des noms.
        let deleted = vec![s("a/x.md", "h1"), s("a/y.md", "h1"), s("a/z.md", "h2")];
        let added = vec![s("b/y.md", "h1"), s("b/w.md", "h1"), s("b/z.md", "h3")];
        assert_eq!(
            pair_renames(&deleted, &added),
            vec![
                ("a/x.md".to_string(), "b/w.md".to_string()),
                ("a/y.md".to_string(), "b/y.md".to_string()),
            ]
        );
        // Plus de suppressions que d'ajouts : les suppressions sans contrepartie restent seules.
        assert_eq!(
            pair_renames(&[s("a", "h"), s("b", "h")], &[s("c", "h")]),
            vec![("a".to_string(), "c".to_string())]
        );
        assert!(pair_renames(&[s("a", "h")], &[s("b", "autre")]).is_empty());
    }

    /// Source dont les fichiers dépendent de l'espace de travail de la session.
    struct PerTenant {
        reads: AtomicUsize,
    }
    impl PolicyStore for PerTenant {
        async fn head(&self, _s: &RepoSession) -> Result<String> {
            Ok(H1.into())
        }
        async fn rules_files(&self, s: &RepoSession, _head: &str) -> Result<(String, Files)> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            // Même arbre pour les deux espaces : seule la clé de dépôt les sépare.
            let rh = if s.tenant.id == "a" {
                RH_OPEN
            } else {
                RH_CLOSED
            };
            Ok(("meme-arbre".into(), files(rh)))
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
        // Chaque espace relit sa propre entrée en mémoire.
        assert!(Arc::ptr_eq(&ra, &store.rules_at(&a, H1).await.unwrap()));
        assert!(Arc::ptr_eq(&rb, &store.rules_at(&b, H1).await.unwrap()));
        assert_eq!(store.source().reads.load(Ordering::SeqCst), 2);
        // Vues distinctes aussi.
        assert!(store.view_at(&a, H1, "claire").await.unwrap().is_some());
        let vb = store.view_at(&b, H1, "claire").await.unwrap().unwrap();
        assert!(vb.filter.contains("exclude"), "{}", vb.filter);
    }

    /// Un dépôt lent ne bloque pas la lecture des règles d'un autre dépôt.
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
        let store = Arc::new(AclStore::new(SlowFor("lent")));
        let s1 = store.clone();
        let first = tokio::spawn(async move { s1.rules_at(&session("lent"), H1).await });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let t = std::time::Instant::now();
        assert!(store.rules_at(&session("vif"), H1).await.is_ok());
        assert!(t.elapsed() < std::time::Duration::from_secs(2));
        first.abort();
    }
}
