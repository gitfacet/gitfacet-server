//! Module `identity-oidc` : « qui a fait cette requête ? », à partir du jeton reçu de `git`.
//!
//! Le mot de passe HTTP Basic est un jeton d'identité OpenID Connect (JWT RS256) signé par
//! l'émetteur configuré. Fonctionne avec Clerk comme avec Google Workspace : découverte, clés
//! publiques (JWKS), signature, `iss`, `aud`, dates, email vérifié, domaine de l'organisation.
//!
//! Identité à deux champs : `person` (identifiant des fichiers de droits, partie avant `@` de
//! l'email vérifié ou revendication choisie par `OIDC_USER_CLAIM`) et `external_subject` (`sub`).
//!
//! Fermé par défaut (SEC-02) : sans `ORG_DOMAIN` ni `OIDC_ORG_ID`, le démarrage échoue, sauf
//! `OIDC_ALLOW_ANY_VERIFIED_EMAIL=1` (bancs) ou `allow_multi_org` posé par programme (binaire
//! SaaS, jamais lu depuis l'environnement).
//!
//! La brique rend une identité, un refus (401) ou « indisponible » (503) ; elle ne décide
//! d'aucun droit.

use std::collections::HashMap;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use gitacl_core::{
    is_external_subject, is_person_id, loggable, AuthenticatedIdentity, IdentityProvider,
    ProtectedResourceMetadata, Verdict,
};
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde::Deserialize;
use tokio::sync::{Mutex, RwLock};

pub const GOOGLE_ISSUER: &str = "https://accounts.google.com";
/// Tolérance d'horloge (60 s) et durée de vie maximale par défaut d'un jeton (1 h, SEC-08 ;
/// un émetteur aux jetons de 24 h, comme Clerk OAuth, demande `OIDC_MAX_LIFETIME_SECS=86400`).
const CLOCK_SKEW: i64 = 60;
pub const DEFAULT_MAX_LIFETIME: i64 = 3_600;
/// Taille maximale d'une réponse de l'émetteur (découverte, clés).
const MAX_ISSUER_RESPONSE: usize = 1 << 20;
/// Clés gardées au plus, et taille minimale d'une clé RSA (bits).
const MAX_KEYS: usize = 16;
const MIN_RSA_BITS: usize = 2048;
/// Délai minimal entre deux rechargements des clés déclenchés par un `kid` inconnu.
const JWKS_COOLDOWN: Duration = Duration::from_secs(30);
const HTTP_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone)]
pub struct OidcConfig {
    /// Émetteur, en https, sans `/` final. Clerk : URL de la Frontend API
    /// (ex. `https://clerk.acme.test` ou `https://xxx.clerk.accounts.dev`).
    pub issuer: String,
    /// Valeurs admises pour `aud` (le jeton doit en porter une seule).
    pub audiences: Vec<String>,
    /// Domaine de l'organisation : l'email doit être `<identifiant>@<ORG_DOMAIN>`. Obligatoire
    /// avec Google. Absent (autre émetteur) : tout email vérifié est accepté, l'identité est la
    /// partie avant `@` (l'émetteur choisit qui peut se connecter, ex. une organisation Clerk).
    pub org_domain: Option<String>,
    /// Clerk : si défini, le champ `org_id` du jeton doit valoir cette organisation.
    pub org_id: Option<String>,
    /// Client OAuth public de la CLI `gfct` (PKCE, redirection sur 127.0.0.1), annoncé par
    /// `/.well-known/oauth-protected-resource`. Ajouté à `audiences` s'il n'y figure pas.
    pub cli_client_id: Option<String>,
    /// Secret du client de la CLI, seulement pour un client « application de bureau »
    /// dont le secret n'est pas confidentiel (Google). Publié tel quel aux clients.
    pub cli_client_secret: Option<String>,
    /// Durée de vie maximale (`exp - iat`) acceptée pour un jeton d'identité, en secondes.
    pub max_lifetime: i64,
    /// Plusieurs organisations admises : l'appartenance est vérifiée ailleurs (binaire SaaS,
    /// par `web`). Jamais lu depuis l'environnement ; posé seulement par
    /// [`OidcConfig::from_env_multi_org`] (wave2-reconciliation, arbitrage 4).
    pub allow_multi_org: bool,
    /// Revendication qui donne `person` (`OIDC_USER_CLAIM`). `None` : partie avant `@` de
    /// l'email vérifié.
    pub user_claim: Option<String>,
}

/// Revendication `email` (défaut d'`OIDC_USER_CLAIM`).
pub const EMAIL_CLAIM: &str = "email";

impl OidcConfig {
    /// Lecture de l'environnement, fermée par défaut.
    pub fn from_env() -> Result<Self> {
        Self::from_lookup(|name| std::env::var(name).ok().filter(|v| !v.is_empty()))
    }

    /// Binaire SaaS seulement : plusieurs organisations admises, l'appartenance au dépôt est
    /// vérifiée par le plan de contrôle. Les autres contrôles restent ceux de [`Self::from_env`].
    pub fn from_env_multi_org() -> Result<Self> {
        Self::from_lookup_with(
            |name| std::env::var(name).ok().filter(|v| !v.is_empty()),
            true,
        )
    }

    /// Lecture de la configuration ; `var` rend `None` pour une variable absente ou vide.
    pub fn from_lookup(var: impl Fn(&str) -> Option<String>) -> Result<Self> {
        Self::from_lookup_with(var, false)
    }

    /// Comme [`Self::from_lookup`] ; `allow_multi_org` est un choix du programme, jamais une
    /// variable d'environnement.
    pub fn from_lookup_with(
        var: impl Fn(&str) -> Option<String>,
        allow_multi_org: bool,
    ) -> Result<Self> {
        let issuer = var("OIDC_ISSUER")
            .context("configuration invalide : OIDC_ISSUER est obligatoire")?
            .trim_end_matches('/')
            .to_string();
        if !issuer.starts_with("https://") {
            bail!("configuration invalide : OIDC_ISSUER doit être en https : {issuer}");
        }
        let mut audiences: Vec<String> = var("OIDC_AUDIENCES")
            .unwrap_or_default()
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let cli_client_id = var("OIDC_CLI_CLIENT_ID").map(|v| v.trim().to_string());
        if let Some(id) = &cli_client_id {
            // Le jeton obtenu par la CLI porte son propre client comme destinataire.
            if !audiences.contains(id) {
                audiences.push(id.clone());
            }
        }
        if audiences.is_empty() {
            bail!("configuration invalide : OIDC_AUDIENCES ou OIDC_CLI_CLIENT_ID est obligatoire");
        }
        let org_domain = var("ORG_DOMAIN")
            .map(|d| d.trim().to_lowercase())
            .filter(|d| !d.is_empty());
        let org_id = var("OIDC_ORG_ID").map(|v| v.trim().to_string());
        let allow_any = var("OIDC_ALLOW_ANY_VERIFIED_EMAIL").as_deref() == Some("1");
        if org_domain.is_none() {
            if issuer == GOOGLE_ISSUER {
                bail!("configuration invalide : ORG_DOMAIN est obligatoire avec Google");
            }
            match (&org_id, allow_any || allow_multi_org) {
                (None, false) => bail!(
                    "configuration invalide : ORG_DOMAIN ou OIDC_ORG_ID est obligatoire \
                     (OIDC_ALLOW_ANY_VERIFIED_EMAIL=1 pour accepter tout email vérifié)"
                ),
                (None, true) if allow_multi_org => tracing::info!(
                    %issuer,
                    "plusieurs organisations admises : appartenance vérifiée par le plan de contrôle"
                ),
                (None, true) => tracing::warn!(
                    %issuer,
                    "OIDC_ALLOW_ANY_VERIFIED_EMAIL=1 : tout email vérifié par l'émetteur est accepté \
                     (identité = partie avant @). Jamais en production."
                ),
                (Some(_), _) => tracing::warn!(
                    "OIDC_ORG_ID sans ORG_DOMAIN : deux emails de domaines différents avec la même \
                     partie locale sont la même personne"
                ),
            }
        }
        let cli_client_secret = var("OIDC_CLI_CLIENT_SECRET");
        if cli_client_secret.is_some() && cli_client_id.is_none() {
            bail!("configuration invalide : OIDC_CLI_CLIENT_SECRET sans OIDC_CLI_CLIENT_ID");
        }
        if cli_client_secret.is_some() {
            tracing::warn!(
                "OIDC_CLI_CLIENT_SECRET est publié tel quel par la découverte : seulement pour un \
                 client « application de bureau » dont le secret n'est pas confidentiel"
            );
        }
        let max_lifetime = match var("OIDC_MAX_LIFETIME_SECS") {
            None => DEFAULT_MAX_LIFETIME,
            Some(v) => match v.trim().parse::<i64>() {
                Ok(n) if n > 0 => n,
                _ => bail!("configuration invalide : OIDC_MAX_LIFETIME_SECS invalide : {v:?}"),
            },
        };
        let user_claim = match var("OIDC_USER_CLAIM").map(|c| c.trim().to_string()) {
            None => None,
            Some(c) if c == EMAIL_CLAIM => None,
            Some(c) => {
                let ok = !c.is_empty()
                    && c.len() <= 64
                    && c.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'));
                if !ok || RESERVED_CLAIMS.contains(&c.as_str()) {
                    bail!("configuration invalide : OIDC_USER_CLAIM invalide : {c:?}");
                }
                Some(c)
            }
        };
        Ok(OidcConfig {
            issuer,
            audiences,
            org_domain,
            org_id,
            cli_client_id,
            cli_client_secret,
            max_lifetime,
            allow_multi_org,
            user_claim,
        })
    }
}

/// Revendications qui ne peuvent pas donner l'identifiant d'une personne.
const RESERVED_CLAIMS: &[&str] = &[
    "iss",
    "aud",
    "exp",
    "iat",
    "nbf",
    "jti",
    "azp",
    "email_verified",
    "org_id",
    "hd",
];

/// Champs lus dans le jeton. `aud` : chaîne ou tableau ; `email_verified` : booléen ou chaîne.
#[derive(Debug, Deserialize)]
pub struct Claims {
    pub aud: serde_json::Value,
    pub iat: i64,
    pub exp: i64,
    #[serde(default)]
    pub nbf: Option<i64>,
    /// Sujet chez l'émetteur (Clerk : `user_…`) : `external_subject`.
    pub sub: String,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub email_verified: Option<serde_json::Value>,
    #[serde(default)]
    pub hd: Option<String>,
    #[serde(default)]
    pub org_id: Option<String>,
    /// Autres revendications (pour `OIDC_USER_CLAIM`).
    #[serde(flatten)]
    pub other: HashMap<String, serde_json::Value>,
}

/// Contrôles sur le contenu d'un jeton dont la signature et `iss` sont déjà vérifiés.
pub fn check_claims(
    cfg: &OidcConfig,
    c: &Claims,
    now: i64,
) -> Result<AuthenticatedIdentity, String> {
    // Destinataire unique, parmi ceux attendus (contrôle 7).
    let aud = match &c.aud {
        serde_json::Value::String(s) => s.as_str(),
        serde_json::Value::Array(a) if a.len() == 1 => a[0].as_str().unwrap_or(""),
        _ => return Err("aud : destinataire absent ou multiple".into()),
    };
    if !cfg.audiences.iter().any(|a| a == aud) {
        return Err(format!(
            "aud : destinataire étranger {}",
            loggable(aud, 200)
        ));
    }
    // Dates (contrôles 8 à 10).
    // Arithmétique vérifiée : une date extrême est un refus, jamais une panique (SEC-26).
    let late = now.checked_add(CLOCK_SKEW).ok_or("horloge invalide")?;
    match c.exp.checked_add(CLOCK_SKEW) {
        Some(e) if e >= now => {}
        _ => return Err("exp : jeton expiré ou date invalide".into()),
    }
    if c.iat > late {
        return Err("iat : émis dans le futur".into());
    }
    if c.nbf.is_some_and(|nbf| nbf > late) {
        return Err("nbf : jeton pas encore valable".into());
    }
    match c.exp.checked_sub(c.iat) {
        Some(life) if life <= cfg.max_lifetime => {}
        Some(life) => return Err(format!("durée de vie {life}s > {}s", cfg.max_lifetime)),
        None => return Err("durée de vie invalide".into()),
    }
    // Organisation Clerk (facultatif ; ignorée si l'appartenance est vérifiée ailleurs).
    if let (Some(want), false) = (&cfg.org_id, cfg.allow_multi_org) {
        if c.org_id.as_deref() != Some(want.as_str()) {
            return Err(format!(
                "org_id : {}, attendu {want}",
                loggable(c.org_id.as_deref().unwrap_or(""), 64)
            ));
        }
    }
    // Sujet : identifiant brut chez l'émetteur, jamais utilisé dans les droits.
    if !is_external_subject(&c.sub) {
        return Err("sub : vide, trop long ou avec un caractère de contrôle".into());
    }
    let external_subject = c.sub.clone();
    // Revendication choisie autre que `email`, sans ORG_DOMAIN : les contrôles d'email ne sont
    // pas obligatoires (plan §2.5).
    if let Some(claim) = &cfg.user_claim {
        if cfg.org_domain.is_none() {
            let person = claim_person(c, claim)?;
            return Ok(AuthenticatedIdentity {
                person,
                external_subject,
            });
        }
    }
    // Email présent et vérifié (contrôles 12, 13).
    let email = c
        .email
        .as_deref()
        .map(|e| e.trim().to_lowercase())
        .filter(|e| !e.is_empty())
        .ok_or("email absent")?;
    match &c.email_verified {
        Some(serde_json::Value::Bool(true)) => {}
        Some(serde_json::Value::String(s)) if s == "true" => {}
        _ => return Err("email_verified : email non vérifié".into()),
    }
    // Domaine : Google signe `hd` pour un compte Workspace ; Clerk n'en a pas, l'email
    // vérifié suffit. S'il est présent, `hd` doit valoir le domaine (contrôle 15).
    match (&c.hd, &cfg.org_domain) {
        (Some(hd), Some(want)) if hd.to_lowercase() != *want => {
            return Err(format!("hd={}", loggable(hd, 200)))
        }
        (None, _) if cfg.issuer == GOOGLE_ISSUER => {
            return Err("hd absent (compte hors Workspace)".into())
        }
        _ => {}
    }
    let (local, domain) = email.split_once('@').ok_or("email sans @")?;
    if domain.is_empty() {
        return Err("email sans domaine".into());
    }
    if let Some(want) = &cfg.org_domain {
        if domain != want {
            return Err(format!(
                "email hors du domaine {want} : {}",
                loggable(domain, 200)
            ));
        }
    }
    let person = match &cfg.user_claim {
        Some(claim) => claim_person(c, claim)?,
        None => {
            if !is_person_id(local) {
                return Err(format!("identifiant invalide : {}", loggable(local, 200)));
            }
            local.to_string()
        }
    };
    Ok(AuthenticatedIdentity {
        person,
        external_subject,
    })
}

/// `person` lue dans la revendication `claim` (chaîne), en minuscules, conforme à
/// `is_person_id`.
fn claim_person(c: &Claims, claim: &str) -> Result<String, String> {
    let raw = c
        .other
        .get(claim)
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("{claim} absent"))?;
    let person = raw.trim().to_lowercase();
    if !is_person_id(&person) {
        return Err(format!("{claim} non conforme : {}", loggable(raw, 200)));
    }
    Ok(person)
}

#[derive(Deserialize)]
struct Discovery {
    issuer: String,
    jwks_uri: String,
}

struct Keys {
    jwks_uri: Option<String>,
    by_kid: HashMap<String, DecodingKey>,
    /// Dernier essai de chargement des clés, et s'il a réussi.
    last_refresh: Option<Instant>,
    last_ok: bool,
}

/// Clé de signature retenue : RSA d'au moins 2 048 bits, pour signer (`use` absent ou `sig`),
/// en RS256 (`alg` absent ou `RS256`), avec un `kid`.
fn usable_key(raw: &serde_json::Value) -> Option<(String, DecodingKey)> {
    use jsonwebtoken::jwk::{AlgorithmParameters, Jwk, KeyAlgorithm, PublicKeyUse};
    if raw.get("kty").and_then(|v| v.as_str()) != Some("RSA") {
        return None;
    }
    let jwk: Jwk = serde_json::from_value(raw.clone()).ok()?;
    if !matches!(
        jwk.common.public_key_use,
        None | Some(PublicKeyUse::Signature)
    ) {
        return None;
    }
    if !matches!(jwk.common.key_algorithm, None | Some(KeyAlgorithm::RS256)) {
        return None;
    }
    let AlgorithmParameters::RSA(rsa) = &jwk.algorithm else {
        return None;
    };
    let n = base64::Engine::decode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        rsa.n.trim_end_matches('='),
    )
    .ok()?;
    let n: &[u8] = &n[n.iter().position(|b| *b != 0)?..];
    let bits = (n.len() - 1) * 8 + (8 - n[0].leading_zeros() as usize);
    if bits < MIN_RSA_BITS {
        return None;
    }
    let kid = jwk.common.key_id.clone()?;
    Some((kid, DecodingKey::from_jwk(&jwk).ok()?))
}

pub struct Oidc {
    cfg: OidcConfig,
    http: reqwest::Client,
    keys: RwLock<Keys>,
    refresh: Mutex<()>,
}

impl IdentityProvider for Oidc {
    fn name(&self) -> &'static str {
        "oidc"
    }

    /// Le jeton est le mot de passe de `Authorization: Basic`.
    async fn identify(&self, _basic_user: &str, secret: &str) -> Verdict {
        self.verify(secret.trim()).await
    }

    /// Prêt à trancher (`/ready`) : clés de l'émetteur chargées au moins une fois (nouvel essai
    /// à chaque appel tant qu'elles ne le sont pas).
    async fn is_ready(&self) -> bool {
        self.ready().await
    }

    /// Le jeton n'est accepté que comme mot de passe HTTP Basic : aucun
    /// `bearer_methods_supported` n'est annoncé.
    fn discovery(&self, public_origin: &str) -> Option<ProtectedResourceMetadata> {
        Some(ProtectedResourceMetadata {
            resource: public_origin.to_string(),
            authorization_servers: vec![self.cfg.issuer.clone()],
            gitfacet_cli_client_id: self.cfg.cli_client_id.clone(),
            gitfacet_cli_client_secret: self.cfg.cli_client_secret.clone(),
        })
    }
}

enum Fetch {
    Network(anyhow::Error),
    Config(anyhow::Error),
}

impl Oidc {
    /// Configuration lue dans l'environnement (fermée par défaut) ; `PUBLIC_URL` est obligatoire
    /// (la découverte n'annonce jamais une adresse tirée de l'en-tête `Host`, SEC-13).
    pub fn from_env() -> Result<Oidc> {
        let cfg = OidcConfig::from_env()?;
        require_public_url()?;
        Oidc::new(cfg)
    }

    /// Binaire SaaS : comme [`Oidc::from_env`], avec `allow_multi_org`.
    pub fn from_env_multi_org() -> Result<Oidc> {
        let cfg = OidcConfig::from_env_multi_org()?;
        require_public_url()?;
        Oidc::new(cfg)
    }

    pub fn config(&self) -> &OidcConfig {
        &self.cfg
    }

    /// Premier chargement des clés au démarrage. Émetteur injoignable : nouvel essai à la
    /// première requête (« indisponible » d'ici là). Émetteur incohérent : erreur (arrêt).
    pub async fn preload(&self) -> Result<()> {
        match self.refresh_keys().await {
            Ok(()) => Ok(()),
            Err(Fetch::Network(e)) => {
                tracing::warn!("émetteur OIDC injoignable au démarrage : {e:#}");
                Ok(())
            }
            Err(Fetch::Config(e)) => Err(e),
        }
    }

    pub fn new(cfg: OidcConfig) -> Result<Self> {
        let http = reqwest::Client::builder()
            .timeout(HTTP_TIMEOUT)
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Oidc {
            cfg,
            http,
            keys: RwLock::new(Keys {
                jwks_uri: None,
                by_kid: HashMap::new(),
                last_refresh: None,
                last_ok: false,
            }),
            refresh: Mutex::new(()),
        })
    }

    async fn ready(&self) -> bool {
        if !self.keys.read().await.by_kid.is_empty() {
            return true;
        }
        let _guard = self.refresh.lock().await;
        !self.keys.read().await.by_kid.is_empty() || self.refresh_keys().await.is_ok()
    }

    async fn refresh_keys(&self) -> Result<(), Fetch> {
        let r = self.load_keys().await;
        let mut k = self.keys.write().await;
        k.last_refresh = Some(Instant::now());
        k.last_ok = r.is_ok();
        r
    }

    async fn load_keys(&self) -> Result<(), Fetch> {
        let jwks_uri = self.keys.read().await.jwks_uri.clone();
        let jwks_uri = match jwks_uri {
            Some(u) => u,
            None => {
                let url = format!("{}/.well-known/openid-configuration", self.cfg.issuer);
                let d: Discovery = self
                    .get_json(&url)
                    .await
                    .map_err(|e| Fetch::Network(e.context(format!("découverte {url}"))))?;
                if d.issuer.trim_end_matches('/') != self.cfg.issuer {
                    return Err(Fetch::Config(anyhow::anyhow!(
                        "configuration invalide : OIDC_ISSUER {} mais la découverte annonce {}",
                        self.cfg.issuer,
                        loggable(&d.issuer, 200)
                    )));
                }
                if !d.jwks_uri.starts_with("https://") {
                    return Err(Fetch::Config(anyhow::anyhow!(
                        "configuration invalide : jwks_uri doit être en https : {}",
                        loggable(&d.jwks_uri, 200)
                    )));
                }
                d.jwks_uri
            }
        };
        let set: RawJwks = self
            .get_json(&jwks_uri)
            .await
            .map_err(|e| Fetch::Network(e.context(format!("clés {jwks_uri}"))))?;
        let by_kid = select_keys(&set.keys);
        let mut k = self.keys.write().await;
        k.jwks_uri = Some(jwks_uri);
        if by_kid.is_empty() {
            // Les clés précédentes restent en place.
            return Err(Fetch::Network(anyhow::anyhow!(
                "aucune clé RSA de signature utilisable dans le JWKS"
            )));
        }
        k.by_kid = by_kid;
        Ok(())
    }

    /// GET sans redirection, réponse lue en flux et bornée à 1 Mio (SEC-22).
    async fn get_json<T: serde::de::DeserializeOwned>(&self, url: &str) -> Result<T> {
        let mut resp = self.http.get(url).send().await?.error_for_status()?;
        if resp
            .content_length()
            .is_some_and(|n| n > MAX_ISSUER_RESPONSE as u64)
        {
            bail!("réponse de l'émetteur trop volumineuse");
        }
        let mut body = Vec::new();
        while let Some(chunk) = resp.chunk().await? {
            if body.len() + chunk.len() > MAX_ISSUER_RESPONSE {
                bail!("réponse de l'émetteur trop volumineuse");
            }
            body.extend_from_slice(&chunk);
        }
        Ok(serde_json::from_slice(&body)?)
    }

    async fn key_for(&self, kid: &str) -> Result<Option<DecodingKey>, String> {
        if let Some(k) = self.keys.read().await.by_kid.get(kid) {
            return Ok(Some(k.clone()));
        }
        // `kid` inconnu : rotation possible chez l'émetteur, on recharge (une seule fois
        // à la fois, et pas plus d'une fois par JWKS_COOLDOWN).
        let _guard = self.refresh.lock().await;
        {
            let k = self.keys.read().await;
            if let Some(key) = k.by_kid.get(kid) {
                return Ok(Some(key.clone()));
            }
            if k.jwks_uri.is_some() && k.last_refresh.is_some_and(|t| t.elapsed() < JWKS_COOLDOWN) {
                // Rechargement récent. S'il a réussi, la clé n'existe pas chez l'émetteur : refus
                // (401, SEC-22). S'il a échoué, on ne peut pas trancher : « indisponible » (503),
                // sinon git efface un jeton peut-être valide.
                if k.last_ok {
                    return Ok(None);
                }
                return Err(format!(
                    "clé {} inconnue, émetteur injoignable il y a moins de {JWKS_COOLDOWN:?}",
                    loggable(kid, 200)
                ));
            }
        }
        match self.refresh_keys().await {
            Ok(()) => Ok(self.keys.read().await.by_kid.get(kid).cloned()),
            Err(Fetch::Network(e)) | Err(Fetch::Config(e)) => Err(format!("{e:#}")),
        }
    }

    pub async fn verify(&self, token: &str) -> Verdict {
        let header = match jsonwebtoken::decode_header(token) {
            Ok(h) => h,
            Err(e) => return Verdict::Refused(format!("format : {e}")),
        };
        if header.alg != Algorithm::RS256 {
            return Verdict::Refused(format!("alg {:?} refusé", header.alg));
        }
        let Some(kid) = header.kid else {
            return Verdict::Refused("kid absent".into());
        };
        let key = match self.key_for(&kid).await {
            Ok(Some(k)) => k,
            Ok(None) => return Verdict::Refused(format!("clé inconnue : {}", loggable(&kid, 200))),
            Err(e) => return Verdict::Unavailable(e),
        };
        verify_with_key(&self.cfg, token, &key, now())
    }
}

fn require_public_url() -> Result<()> {
    if std::env::var("PUBLIC_URL").map_or(true, |v| v.trim().is_empty()) {
        bail!("configuration invalide : PUBLIC_URL est obligatoire avec IDENTITY_PROVIDER=oidc");
    }
    Ok(())
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Signature RS256, `iss`, puis [`check_claims`].
pub fn verify_with_key(cfg: &OidcConfig, token: &str, key: &DecodingKey, now: i64) -> Verdict {
    let mut v = Validation::new(Algorithm::RS256);
    let mut issuers = vec![cfg.issuer.clone()];
    if cfg.issuer == GOOGLE_ISSUER {
        issuers.push("accounts.google.com".into());
    }
    v.set_issuer(&issuers);
    v.set_required_spec_claims(&["iss", "aud", "sub", "exp", "iat"]);
    // Dates et destinataire : vérifiés par check_claims avec nos propres règles.
    v.validate_exp = false;
    v.validate_aud = false;
    v.validate_nbf = false;
    let claims = match jsonwebtoken::decode::<Claims>(token, key, &v) {
        Ok(d) => d.claims,
        Err(e) => return Verdict::Refused(format!("jeton invalide : {e}")),
    };
    match check_claims(cfg, &claims, now) {
        Ok(id) => {
            // Jamais le jeton : l'identité, son identifiant chez l'émetteur et le domaine.
            let email_domain = claims
                .email
                .as_deref()
                .and_then(|e| e.rsplit_once('@'))
                .map(|(_, d)| d.to_lowercase())
                .unwrap_or_default();
            tracing::info!(
                user = %id.person,
                sub = %loggable(&id.external_subject, 200),
                email_domain = %loggable(&email_domain, 200),
                "identité vérifiée"
            );
            Verdict::Person(id)
        }
        Err(why) => Verdict::Refused(why),
    }
}

/// JWKS lu sans interprétation : une clé d'un type inconnu ne fait pas échouer l'ensemble.
#[derive(Deserialize)]
struct RawJwks {
    keys: Vec<serde_json::Value>,
}

/// Clés retenues (au plus `MAX_KEYS`), voir [`usable_key`].
fn select_keys(keys: &[serde_json::Value]) -> HashMap<String, DecodingKey> {
    keys.iter().filter_map(usable_key).take(MAX_KEYS).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::{encode, EncodingKey, Header};
    use serde_json::json;

    const ISS: &str = "https://clerk.acme.test";
    const T0: i64 = 1_800_000_000;

    fn cfg() -> OidcConfig {
        OidcConfig {
            issuer: ISS.into(),
            audiences: vec!["https://git.acme.test".into()],
            org_domain: Some("acme.test".into()),
            org_id: None,
            cli_client_id: None,
            cli_client_secret: None,
            max_lifetime: DEFAULT_MAX_LIFETIME,
            allow_multi_org: false,
            user_claim: None,
        }
    }

    fn base() -> serde_json::Value {
        json!({
            "iss": ISS, "sub": "user_2abc", "aud": "https://git.acme.test",
            "iat": T0, "exp": T0 + 3600, "nbf": T0,
            "email": "Alice@acme.test", "email_verified": true,
            "org_id": "org_1",
        })
    }

    fn sign(claims: &serde_json::Value, pem: &[u8], alg: Algorithm) -> String {
        let mut h = Header::new(alg);
        h.kid = Some("k1".into());
        let key = match alg {
            Algorithm::HS256 => EncodingKey::from_secret(pem),
            _ => EncodingKey::from_rsa_pem(pem).unwrap(),
        };
        encode(&h, claims, &key).unwrap()
    }

    const PRIV: &[u8] = include_bytes!("../tests/fixtures/test-rsa.pem");
    const PUB: &[u8] = include_bytes!("../tests/fixtures/test-rsa.pub.pem");
    const OTHER: &[u8] = include_bytes!("../tests/fixtures/other-rsa.pem");

    fn check(claims: serde_json::Value) -> Verdict {
        check_with(&cfg(), claims)
    }
    fn check_with(cfg: &OidcConfig, claims: serde_json::Value) -> Verdict {
        let t = sign(&claims, PRIV, Algorithm::RS256);
        verify_with_key(cfg, &t, &DecodingKey::from_rsa_pem(PUB).unwrap(), T0 + 10)
    }
    fn with(k: &str, v: serde_json::Value) -> serde_json::Value {
        let mut c = base();
        c[k] = v;
        c
    }
    fn without(k: &str) -> serde_json::Value {
        let mut c = base();
        c.as_object_mut().unwrap().remove(k);
        c
    }
    fn alice() -> Verdict {
        person("alice")
    }
    fn person(p: &str) -> Verdict {
        Verdict::Person(AuthenticatedIdentity {
            person: p.into(),
            external_subject: "user_2abc".into(),
        })
    }
    fn refused(v: Verdict) -> bool {
        matches!(v, Verdict::Refused(_))
    }

    #[test]
    fn clerk_token_accepted() {
        assert_eq!(check(base()), alice());
        assert_eq!(check(with("email_verified", json!("true"))), alice());
        assert_eq!(
            check(with("aud", json!(["https://git.acme.test"]))),
            alice()
        );
    }

    #[test]
    fn bad_signature_or_alg() {
        let key = DecodingKey::from_rsa_pem(PUB).unwrap();
        let other = sign(&base(), OTHER, Algorithm::RS256);
        assert!(refused(verify_with_key(&cfg(), &other, &key, T0)));
        let hs = sign(&base(), PUB, Algorithm::HS256);
        assert!(refused(verify_with_key(&cfg(), &hs, &key, T0)));
        let mut t = sign(&base(), PRIV, Algorithm::RS256);
        t.push('x');
        assert!(refused(verify_with_key(&cfg(), &t, &key, T0)));
    }

    #[test]
    fn claims_refused() {
        assert!(refused(check(with("iss", json!("https://evil.example")))));
        assert!(refused(check(with("aud", json!("autre-appli")))));
        assert!(refused(check(with(
            "aud",
            json!(["https://git.acme.test", "autre"])
        ))));
        assert!(refused(check(with("exp", json!(T0 - 100)))));
        assert!(refused(check(with("iat", json!(T0 + 3600)))));
        assert!(refused(check(with("exp", json!(T0 + 30 * 86400)))));
        assert!(refused(check(without("email"))));
        assert!(refused(check(without("email_verified"))));
        assert!(refused(check(with("email_verified", json!(false)))));
        assert!(refused(check(with("email", json!("alice@acme-labs.test")))));
        assert!(refused(check(with(
            "email",
            json!("agent-brain@acme.test")
        ))));
        assert!(refused(check(with("email", json!("élodie@acme.test")))));
        assert!(refused(check(with("hd", json!("evil.test")))));
        assert!(refused(check(without("sub"))));
    }

    #[test]
    fn clerk_org_required() {
        let mut c = cfg();
        c.org_id = Some("org_1".into());
        assert_eq!(check_with(&c, base()), alice());
        assert!(refused(check_with(&c, with("org_id", json!("org_2")))));
        assert!(refused(check_with(&c, without("org_id"))));
    }

    fn lookup(vars: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let vars: Vec<(String, String)> = vars
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |name| {
            vars.iter()
                .find(|(k, v)| k == name && !v.is_empty())
                .map(|(_, v)| v.clone())
        }
    }

    #[test]
    fn cli_client_is_added_to_audiences() {
        let c = OidcConfig::from_lookup(lookup(&[
            ("OIDC_ISSUER", ISS),
            ("OIDC_AUDIENCES", "https://git.acme.test"),
            ("OIDC_CLI_CLIENT_ID", "cli-123"),
            ("ORG_DOMAIN", "Acme.Test"),
        ]))
        .unwrap();
        assert_eq!(c.audiences, vec!["https://git.acme.test", "cli-123"]);
        assert_eq!(c.org_domain.as_deref(), Some("acme.test"));
        // Le client de la CLI seul suffit.
        let c = OidcConfig::from_lookup(lookup(&[
            ("OIDC_ISSUER", ISS),
            ("OIDC_CLI_CLIENT_ID", "cli-123"),
            ("OIDC_ORG_ID", "org_1"),
        ]))
        .unwrap();
        assert_eq!(c.audiences, vec!["cli-123"]);
        assert!(!c.allow_multi_org);
        assert!(OidcConfig::from_lookup(lookup(&[("OIDC_ISSUER", ISS)])).is_err());
    }

    #[test]
    fn org_domain_or_org_id_mandatory() {
        assert!(OidcConfig::from_lookup(lookup(&[
            ("OIDC_ISSUER", GOOGLE_ISSUER),
            ("OIDC_CLI_CLIENT_ID", "cli.apps.googleusercontent.com"),
            ("OIDC_ALLOW_ANY_VERIFIED_EMAIL", "1"),
        ]))
        .is_err());
        // Ni domaine ni organisation : démarrage refusé (SEC-02).
        let err = OidcConfig::from_lookup(lookup(&[
            ("OIDC_ISSUER", ISS),
            ("OIDC_AUDIENCES", "https://git.acme.test"),
        ]))
        .unwrap_err()
        .to_string();
        assert!(err.contains("ORG_DOMAIN ou OIDC_ORG_ID"), "{err}");
        // Organisation seule, ou ouverture explicite : accepté.
        for extra in [
            ("OIDC_ORG_ID", "org_1"),
            ("OIDC_ALLOW_ANY_VERIFIED_EMAIL", "1"),
        ] {
            let c = OidcConfig::from_lookup(lookup(&[
                ("OIDC_ISSUER", ISS),
                ("OIDC_AUDIENCES", "https://git.acme.test"),
                extra,
            ]))
            .unwrap();
            assert_eq!(c.org_domain, None);
        }
        // Une autre valeur que 1 n'ouvre rien.
        assert!(OidcConfig::from_lookup(lookup(&[
            ("OIDC_ISSUER", ISS),
            ("OIDC_AUDIENCES", "https://git.acme.test"),
            ("OIDC_ALLOW_ANY_VERIFIED_EMAIL", "true"),
        ]))
        .is_err());
    }

    #[test]
    fn future_nbf_refused_and_extreme_dates_do_not_panic() {
        assert!(refused(check(with("nbf", json!(T0 + 3600)))));
        assert_eq!(check(with("nbf", json!(T0 + 60))), alice());
        assert!(refused(check(with("exp", json!(i64::MAX)))));
        assert!(refused(check(with("iat", json!(i64::MIN)))));
        let mut c = base();
        c["iat"] = json!(i64::MIN);
        c["exp"] = json!(i64::MAX);
        assert!(refused(check(c)));
    }

    fn rsa_jwk(pem_pub: &[u8]) -> serde_json::Value {
        // Module et exposant extraits de la clé publique PEM par openssl (fixture).
        let key = String::from_utf8(pem_pub.to_vec()).unwrap();
        let out = std::process::Command::new("openssl")
            .args(["rsa", "-pubin", "-noout", "-modulus"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .and_then(|mut c| {
                use std::io::Write;
                c.stdin.take().unwrap().write_all(key.as_bytes())?;
                c.wait_with_output()
            })
            .unwrap();
        let hex = String::from_utf8(out.stdout).unwrap();
        let hex = hex.trim().trim_start_matches("Modulus=");
        let n: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let b64 =
            |b: &[u8]| base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, b);
        json!({"kty": "RSA", "kid": "k1", "use": "sig", "alg": "RS256", "n": b64(&n), "e": "AQAB"})
    }

    #[test]
    fn jwks_keeps_only_strong_rsa_signing_keys() {
        let good = rsa_jwk(PUB);
        assert_eq!(select_keys(std::slice::from_ref(&good)).len(), 1);
        let mut enc = good.clone();
        enc["use"] = json!("enc");
        let mut ps = good.clone();
        ps["alg"] = json!("PS256");
        let mut nokid = good.clone();
        nokid.as_object_mut().unwrap().remove("kid");
        let mut small = good.clone();
        small["n"] = json!(base64::Engine::encode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            [0xC5u8; 128]
        ));
        let ec = json!({"kty": "EC", "kid": "e1", "crv": "P-256",
            "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
            "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"});
        let weird = json!({"kty": "inconnu", "kid": "w"});
        assert!(select_keys(&[enc, ps, nokid, small, ec, weird]).is_empty());
        // 16 clés au plus.
        let many: Vec<serde_json::Value> = (0..40)
            .map(|i| {
                let mut k = good.clone();
                k["kid"] = json!(format!("k{i}"));
                k
            })
            .collect();
        assert_eq!(select_keys(&many).len(), MAX_KEYS);
    }

    #[test]
    fn without_org_domain_any_verified_email_gives_its_local_part() {
        let mut c = cfg();
        c.org_domain = None;
        assert_eq!(
            check_with(&c, with("email", json!("Alice@ailleurs.test"))),
            alice()
        );
        assert!(refused(check_with(
            &c,
            with("email_verified", json!(false))
        )));
        assert!(refused(check_with(
            &c,
            with("email", json!("agent-x@acme.test"))
        )));
        assert!(refused(check_with(&c, with("email", json!("alice@")))));
        // Avec ORG_DOMAIN : contrôle strict.
        assert!(refused(check(with("email", json!("alice@ailleurs.test")))));
    }

    #[test]
    fn google_requires_hd() {
        let mut c = cfg();
        c.issuer = GOOGLE_ISSUER.into();
        let g = with("iss", json!("accounts.google.com"));
        assert!(refused(check_with(&c, g.clone())));
        let mut ok = g;
        ok["hd"] = json!("acme.test");
        assert_eq!(check_with(&c, ok), alice());
    }

    /// Oidc dont les clés ont été chargées à l'instant (`k1` = clé de test) ; émetteur injoignable.
    fn loaded() -> Oidc {
        let mut c = cfg();
        c.issuer = "https://127.0.0.1:1".into();
        let o = Oidc::new(c).unwrap();
        {
            let mut k = o.keys.try_write().unwrap();
            k.jwks_uri = Some("https://127.0.0.1:1/jwks".into());
            k.by_kid
                .insert("k1".into(), DecodingKey::from_rsa_pem(PUB).unwrap());
            k.last_refresh = Some(Instant::now());
            k.last_ok = true;
        }
        o
    }

    #[tokio::test]
    async fn unknown_kid_during_cooldown() {
        let o = loaded();
        let mut h = Header::new(Algorithm::RS256);
        h.kid = Some("k2".into());
        let t = encode(&h, &base(), &EncodingKey::from_rsa_pem(OTHER).unwrap()).unwrap();
        // Clés rechargées avec succès à l'instant : k2 n'existe pas chez l'émetteur → 401.
        assert!(refused(o.verify(&t).await));
        // Dernier rechargement en échec : on ne peut pas trancher → 503.
        o.keys.write().await.last_ok = false;
        assert!(matches!(o.verify(&t).await, Verdict::Unavailable(_)));
        // Clé connue : jugée normalement (ici refus de date, pas « indisponible »).
        let known = sign(&base(), PRIV, Algorithm::RS256);
        assert!(refused(o.verify(&known).await));
    }

    #[tokio::test]
    async fn ready_only_once_keys_are_loaded() {
        assert!(loaded().ready().await);
        let mut c = cfg();
        c.issuer = "https://127.0.0.1:1".into();
        assert!(!Oidc::new(c).unwrap().ready().await);
    }

    #[test]
    fn person_ids() {
        assert!(is_person_id("alice"));
        assert!(is_person_id("j.dupont-2"));
        assert!(!is_person_id("Alice"));
        assert!(!is_person_id("agent-brain"));
        assert!(!is_person_id(".x"));
        assert!(!is_person_id(""));
    }

    #[test]
    fn max_lifetime_default_and_override() {
        // Par défaut 3 600 s (SEC-08) : 1 h accepté, au-delà refusé.
        assert_eq!(check(base()), alice());
        assert!(refused(check(with("exp", json!(T0 + 3_601)))));

        // Surcharge OIDC_MAX_LIFETIME_SECS=86400 (Clerk OAuth) : 24 h acceptées.
        let long = OidcConfig::from_lookup(lookup(&[
            ("OIDC_ISSUER", ISS),
            ("OIDC_AUDIENCES", "https://git.acme.test"),
            ("ORG_DOMAIN", "acme.test"),
            ("OIDC_MAX_LIFETIME_SECS", "86400"),
        ]))
        .unwrap();
        assert_eq!(long.max_lifetime, 86_400);
        assert_eq!(check_with(&long, with("exp", json!(T0 + 86_400))), alice());
        assert!(refused(check_with(&long, with("exp", json!(T0 + 86_401)))));

        for bad in ["0", "-10", "abc"] {
            assert!(
                OidcConfig::from_lookup(lookup(&[
                    ("OIDC_ISSUER", ISS),
                    ("OIDC_AUDIENCES", "https://git.acme.test"),
                    ("ORG_DOMAIN", "acme.test"),
                    ("OIDC_MAX_LIFETIME_SECS", bad),
                ]))
                .is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn external_subject_is_sub() {
        match check(with("sub", json!("user_9xyz"))) {
            Verdict::Person(id) => {
                assert_eq!(id.person, "alice");
                assert_eq!(id.external_subject, "user_9xyz");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn bad_sub_refused() {
        assert!(refused(check(with("sub", json!("")))));
        assert!(refused(check(with("sub", json!("user\n1")))));
        assert!(refused(check(with("sub", json!("u".repeat(256))))));
        assert!(refused(check(with("sub", json!(42)))));
    }

    fn claim_cfg(claim: Option<&str>, org_domain: Option<&str>) -> OidcConfig {
        let mut vars = vec![
            ("OIDC_ISSUER", ISS),
            ("OIDC_AUDIENCES", "https://git.acme.test"),
            ("OIDC_ORG_ID", "org_1"),
        ];
        if let Some(c) = claim {
            vars.push(("OIDC_USER_CLAIM", c));
        }
        if let Some(d) = org_domain {
            vars.push(("ORG_DOMAIN", d));
        }
        OidcConfig::from_lookup(lookup(&vars)).unwrap()
    }

    #[test]
    fn user_claim_absent_or_email_gives_the_email_local_part() {
        for claim in [None, Some("email")] {
            let c = claim_cfg(claim, None);
            assert_eq!(c.user_claim, None);
            assert_eq!(check_with(&c, base()), alice());
        }
    }

    #[test]
    fn user_claim_preferred_username() {
        let c = claim_cfg(Some("preferred_username"), None);
        assert_eq!(c.user_claim.as_deref(), Some("preferred_username"));
        let tok = with("preferred_username", json!("Bob.Martin"));
        assert_eq!(check_with(&c, tok.clone()), person("bob.martin"));
        // Sans ORG_DOMAIN, l'email n'est plus obligatoire.
        let mut no_mail = tok.clone();
        no_mail.as_object_mut().unwrap().remove("email");
        no_mail.as_object_mut().unwrap().remove("email_verified");
        assert_eq!(check_with(&c, no_mail.clone()), person("bob.martin"));
        // Avec ORG_DOMAIN : l'email vérifié du domaine reste exigé.
        let d = claim_cfg(Some("preferred_username"), Some("acme.test"));
        assert_eq!(check_with(&d, tok), person("bob.martin"));
        assert!(refused(check_with(&d, no_mail)));
        // Revendication absente : refus.
        assert!(refused(check_with(&c, base())));
    }

    #[test]
    fn user_claim_value_must_be_a_person_id() {
        let c = claim_cfg(Some("preferred_username"), None);
        for bad in [
            json!("agent-x"),
            json!("élodie"),
            json!(""),
            json!("a b"),
            json!(7),
        ] {
            assert!(
                refused(check_with(&c, with("preferred_username", bad.clone()))),
                "{bad}"
            );
        }
        for bad in ["iss", "email_verified", "a b", ""] {
            let r = OidcConfig::from_lookup(lookup(&[
                ("OIDC_ISSUER", ISS),
                ("OIDC_AUDIENCES", "x"),
                ("OIDC_ORG_ID", "org_1"),
                ("OIDC_USER_CLAIM", bad),
            ]));
            assert!(bad.is_empty() || r.is_err(), "{bad}");
        }
    }

    #[test]
    fn multi_org_is_programmatic_only() {
        // Ni domaine ni organisation : refus par l'environnement, accepté par programme.
        let vars = [("OIDC_ISSUER", ISS), ("OIDC_AUDIENCES", "x")];
        assert!(OidcConfig::from_lookup(lookup(&vars)).is_err());
        let c = OidcConfig::from_lookup_with(lookup(&vars), true).unwrap();
        assert!(c.allow_multi_org);
        // Une variable d'environnement ne l'active jamais.
        let c = OidcConfig::from_lookup(lookup(&[
            ("OIDC_ISSUER", ISS),
            ("OIDC_AUDIENCES", "x"),
            ("OIDC_ORG_ID", "org_1"),
            ("OIDC_ALLOW_MULTI_ORG", "1"),
            ("ALLOW_MULTI_ORG", "true"),
        ]))
        .unwrap();
        assert!(!c.allow_multi_org);
        // En multi-organisation, `org_id` du jeton n'est plus comparé.
        let mut m = cfg();
        m.org_id = Some("org_1".into());
        m.allow_multi_org = true;
        assert_eq!(check_with(&m, with("org_id", json!("org_2"))), alice());
    }

    #[test]
    fn discovery_announces_issuer_and_cli_client() {
        let mut c = cfg();
        c.cli_client_id = Some("gfct-cli".into());
        let o = Oidc::new(c).unwrap();
        let d = o.discovery("https://git.acme.test").unwrap();
        assert_eq!(d.resource, "https://git.acme.test");
        assert_eq!(d.authorization_servers, vec![ISS.to_string()]);
        assert_eq!(d.gitfacet_cli_client_id.as_deref(), Some("gfct-cli"));
        assert_eq!(d.gitfacet_cli_client_secret, None);
    }
}
