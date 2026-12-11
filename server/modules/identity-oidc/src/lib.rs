//! Module `identity-oidc`: "who made this request?" from the token received from `git`.
//!
//! The HTTP Basic password is an OpenID Connect ID token (RS256 JWT) signed by the configured
//! issuer. Works with both Clerk and Google Workspace: discovery, public keys (JWKS), signature,
//! `iss`, `aud`, timestamps, verified email, and organization domain.
//!
//! Two-field identity: `person` (identifier used in permission files, local part before `@` of
//! the verified email or claim chosen by `OIDC_USER_CLAIM`) and `external_subject` (`sub`).
//!
//! Repository membership is restricted by `.org/users.yaml`; `ORG_DOMAIN` and `OIDC_ORG_ID`
//! provide optional identity-provider defense in depth.
//!
//! This module returns an identity, a refusal (401), or "unavailable" (503); it makes no access
//! control decisions.

use std::collections::HashMap;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use gitacl_core::observe::{self, KeyCache, Probe};
use gitacl_core::{
    is_external_subject, is_person_id, loggable, AuthenticatedIdentity, IdentityProvider,
    ProtectedResourceMetadata, Verdict,
};
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde::Deserialize;
use tokio::sync::{Mutex, RwLock};

pub const GOOGLE_ISSUER: &str = "https://accounts.google.com";
/// Clock skew tolerance (60 s) and default maximum token lifetime (1 h, SEC-08; an issuer with
/// 24 h tokens, such as Clerk OAuth, requires `OIDC_MAX_LIFETIME_SECS=86400`).
const CLOCK_SKEW: i64 = 60;
pub const DEFAULT_MAX_LIFETIME: i64 = 3_600;
/// Maximum response size from the issuer (discovery, keys).
const MAX_ISSUER_RESPONSE: usize = 1 << 20;
/// Maximum number of retained keys, and minimum RSA key size (bits).
const MAX_KEYS: usize = 16;
const MIN_RSA_BITS: usize = 2048;
/// Minimum interval between two key refreshes triggered by an unknown `kid`.
const JWKS_COOLDOWN: Duration = Duration::from_secs(30);
const HTTP_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone)]
pub struct OidcConfig {
    /// Issuer, over https, without trailing `/`. Clerk: Frontend API URL
    /// (e.g., `https://clerk.acme.test` or `https://xxx.clerk.accounts.dev`).
    pub issuer: String,
    /// Allowed values for `aud` (the token must carry a single one).
    pub audiences: Vec<String>,
    /// Optional organization domain. When set, verified email and Google `hd` are required to match.
    pub org_domain: Option<String>,
    /// Clerk: if set, the token's `org_id` claim must match this organization.
    pub org_id: Option<String>,
    /// Public OAuth client for the `gfct` CLI (PKCE, redirect to 127.0.0.1), advertised via
    /// `/.well-known/oauth-protected-resource`. Added to `audiences` if not already present.
    pub cli_client_id: Option<String>,
    /// CLI client secret, only for a "desktop application" client whose secret is not
    /// confidential (Google). Published as-is to clients.
    pub cli_client_secret: Option<String>,
    /// Maximum accepted ID token lifetime (`exp - iat`), in seconds.
    pub max_lifetime: i64,
    /// Multiple organizations allowed: membership is verified elsewhere (by the control plane).
    /// Never read from the environment; only set by [`OidcConfig::from_env_multi_org`].
    pub allow_multi_org: bool,
    /// Claim providing `person` (`OIDC_USER_CLAIM`). `None`: local part before `@` of the
    /// verified email.
    pub user_claim: Option<String>,
}

/// `email` claim (default for `OIDC_USER_CLAIM`).
pub const EMAIL_CLAIM: &str = "email";

impl OidcConfig {
    /// Read from the environment, closed by default.
    pub fn from_env() -> Result<Self> {
        Self::from_lookup(|name| std::env::var(name).ok().filter(|v| !v.is_empty()))
    }

    /// Multi-org binary only: multiple organizations allowed, repository membership is verified
    /// by the control plane. All other checks match [`Self::from_env`].
    pub fn from_env_multi_org() -> Result<Self> {
        Self::from_lookup_with(
            |name| std::env::var(name).ok().filter(|v| !v.is_empty()),
            true,
        )
    }

    /// Read configuration; `var` returns `None` for missing or empty variables.
    pub fn from_lookup(var: impl Fn(&str) -> Option<String>) -> Result<Self> {
        Self::from_lookup_with(var, false)
    }

    /// Like [`Self::from_lookup`]; `allow_multi_org` is a programmatic choice, never an
    /// environment variable.
    pub fn from_lookup_with(
        var: impl Fn(&str) -> Option<String>,
        allow_multi_org: bool,
    ) -> Result<Self> {
        let issuer = var("OIDC_ISSUER")
            .context("invalid configuration: OIDC_ISSUER is required")?
            .trim_end_matches('/')
            .to_string();
        if !issuer.starts_with("https://") {
            bail!("invalid configuration: OIDC_ISSUER must use https: {issuer}");
        }
        let mut audiences: Vec<String> = var("OIDC_AUDIENCES")
            .unwrap_or_default()
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let cli_client_id = var("OIDC_CLI_CLIENT_ID").map(|v| v.trim().to_string());
        if let Some(id) = &cli_client_id {
            // The token obtained by the CLI carries its own client as audience.
            if !audiences.contains(id) {
                audiences.push(id.clone());
            }
        }
        if audiences.is_empty() {
            bail!("invalid configuration: OIDC_AUDIENCES or OIDC_CLI_CLIENT_ID is required");
        }
        let org_domain = var("ORG_DOMAIN")
            .map(|d| d.trim().to_lowercase())
            .filter(|d| !d.is_empty());
        let org_id = var("OIDC_ORG_ID").map(|v| v.trim().to_string());
        if var("OIDC_ALLOW_ANY_VERIFIED_EMAIL").is_some() {
            tracing::warn!(%issuer, "OIDC_ALLOW_ANY_VERIFIED_EMAIL is deprecated and has no effect");
        }
        if org_domain.is_none() && org_id.is_none() {
            tracing::info!(%issuer, "no ORG_DOMAIN or OIDC_ORG_ID configured: repository access restricted strictly to .org/users.yaml");
        } else if org_id.is_some() && org_domain.is_none() {
            tracing::warn!(%issuer, "OIDC_ORG_ID without ORG_DOMAIN: local parts from different email domains may collide");
        }
        let cli_client_secret = var("OIDC_CLI_CLIENT_SECRET");
        if cli_client_secret.is_some() && cli_client_id.is_none() {
            bail!("invalid configuration: OIDC_CLI_CLIENT_SECRET without OIDC_CLI_CLIENT_ID");
        }
        if cli_client_secret.is_some() {
            tracing::warn!(
                "OIDC_CLI_CLIENT_SECRET is published as-is by discovery: only for a \
                 \"desktop application\" client whose secret is not confidential"
            );
        }
        let max_lifetime = match var("OIDC_MAX_LIFETIME_SECS") {
            None => DEFAULT_MAX_LIFETIME,
            Some(v) => match v.trim().parse::<i64>() {
                Ok(n) if n > 0 => n,
                _ => bail!("invalid configuration: invalid OIDC_MAX_LIFETIME_SECS: {v:?}"),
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
                    bail!("invalid configuration: invalid OIDC_USER_CLAIM: {c:?}");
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

/// Claims that cannot be used as a person identifier.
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

/// Fields read from the token. `aud`: string or array; `email_verified`: boolean or string.
#[derive(Debug, Deserialize)]
pub struct Claims {
    pub aud: serde_json::Value,
    pub iat: i64,
    pub exp: i64,
    #[serde(default)]
    pub nbf: Option<i64>,
    /// Subject at the issuer (Clerk: `user_…`): `external_subject`.
    pub sub: String,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub email_verified: Option<serde_json::Value>,
    #[serde(default)]
    pub hd: Option<String>,
    #[serde(default)]
    pub org_id: Option<String>,
    /// Other claims (for `OIDC_USER_CLAIM`).
    #[serde(flatten)]
    pub other: HashMap<String, serde_json::Value>,
}

/// Checks on the contents of a token whose signature and `iss` are already verified.
pub fn check_claims(
    cfg: &OidcConfig,
    c: &Claims,
    now: i64,
) -> Result<AuthenticatedIdentity, String> {
    // Single audience, among the expected ones (check 7).
    let aud = match &c.aud {
        serde_json::Value::String(s) => s.as_str(),
        serde_json::Value::Array(a) if a.len() == 1 => a[0].as_str().unwrap_or(""),
        _ => return Err("aud: missing or multiple audiences".into()),
    };
    if !cfg.audiences.iter().any(|a| a == aud) {
        return Err(format!("aud: unexpected audience {}", loggable(aud, 200)));
    }
    // Timestamps (checks 8 to 10).
    // Checked arithmetic: an extreme timestamp is a refusal, never a panic (SEC-26).
    let late = now.checked_add(CLOCK_SKEW).ok_or("invalid clock")?;
    match c.exp.checked_add(CLOCK_SKEW) {
        Some(e) if e >= now => {}
        _ => return Err("exp: token expired or invalid timestamp".into()),
    }
    if c.iat > late {
        return Err("iat: issued in the future".into());
    }
    if c.nbf.is_some_and(|nbf| nbf > late) {
        return Err("nbf: token not yet valid".into());
    }
    match c.exp.checked_sub(c.iat) {
        Some(life) if life <= cfg.max_lifetime => {}
        Some(life) => return Err(format!("lifetime {life}s > {}s", cfg.max_lifetime)),
        None => return Err("invalid lifetime".into()),
    }
    // Clerk organization (optional; ignored if membership is checked elsewhere).
    if let (Some(want), false) = (&cfg.org_id, cfg.allow_multi_org) {
        if c.org_id.as_deref() != Some(want.as_str()) {
            return Err(format!(
                "org_id: {}, expected {want}",
                loggable(c.org_id.as_deref().unwrap_or(""), 64)
            ));
        }
    }
    // Subject: raw identifier at the issuer, never used in permission rules.
    if !is_external_subject(&c.sub) {
        return Err("sub: empty, too long, or contains a control character".into());
    }
    let external_subject = c.sub.clone();
    // Chosen claim other than `email`, without ORG_DOMAIN: email checks are not required.
    if let Some(claim) = &cfg.user_claim {
        if cfg.org_domain.is_none() {
            let person = claim_person(c, claim)?;
            return Ok(AuthenticatedIdentity {
                person,
                external_subject,
                issuer: Some(cfg.issuer.clone()),
                email: verified_email(c),
            });
        }
    }
    // Present and verified email (checks 12, 13).
    let email = c
        .email
        .as_deref()
        .map(|e| e.trim().to_lowercase())
        .filter(|e| !e.is_empty())
        .ok_or("missing email")?;
    match &c.email_verified {
        Some(serde_json::Value::Bool(true)) => {}
        Some(serde_json::Value::String(s)) if s == "true" => {}
        _ => return Err("email_verified: unverified email".into()),
    }
    // Domain: Google signs `hd` for a Workspace account; Clerk does not, verified email suffices.
    // If present, `hd` must match the domain (check 15).
    match (&c.hd, &cfg.org_domain) {
        (Some(hd), Some(want)) if hd.to_lowercase() != *want => {
            return Err(format!("hd={}", loggable(hd, 200)))
        }
        (None, Some(_)) if cfg.issuer == GOOGLE_ISSUER => {
            return Err("missing hd (non-Workspace account)".into())
        }
        _ => {}
    }
    let (local, domain) = email.split_once('@').ok_or("email without @")?;
    if domain.is_empty() {
        return Err("email without domain".into());
    }
    if let Some(want) = &cfg.org_domain {
        if domain != want {
            return Err(format!(
                "email outside domain {want}: {}",
                loggable(domain, 200)
            ));
        }
    }
    let person = match &cfg.user_claim {
        Some(claim) => claim_person(c, claim)?,
        None => {
            if !is_person_id(local) {
                return Err(format!("invalid identifier: {}", loggable(local, 200)));
            }
            local.to_string()
        }
    };
    Ok(AuthenticatedIdentity {
        person,
        external_subject,
        issuer: Some(cfg.issuer.clone()),
        email: Some(email),
    })
}

/// Lowercase email, only if verified.
fn verified_email(c: &Claims) -> Option<String> {
    let verified = matches!(&c.email_verified, Some(serde_json::Value::Bool(true)))
        || matches!(&c.email_verified, Some(serde_json::Value::String(s)) if s == "true");
    c.email
        .as_deref()
        .map(|e| e.trim().to_lowercase())
        .filter(|e| verified && e.contains('@'))
}

/// `person` read from the `claim` claim (string), lowercased, valid according to `is_person_id`.
fn claim_person(c: &Claims, claim: &str) -> Result<String, String> {
    let raw = c
        .other
        .get(claim)
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("missing {claim}"))?;
    let person = raw.trim().to_lowercase();
    if !is_person_id(&person) {
        return Err(format!("invalid {claim}: {}", loggable(raw, 200)));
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
    /// Last attempt to fetch keys, and whether it succeeded.
    last_refresh: Option<Instant>,
    last_ok: bool,
}

/// Retained signing key: RSA of at least 2048 bits, for signing (`use` absent or `sig`),
/// using RS256 (`alg` absent or `RS256`), with a `kid`.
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

    /// The token is the password in `Authorization: Basic`.
    async fn identify(&self, _basic_user: &str, secret: &str) -> Verdict {
        self.verify(secret.trim()).await
    }

    /// Ready to decide (`/ready`): issuer keys loaded at least once (retried on each call until
    /// loaded).
    async fn is_ready(&self) -> bool {
        self.ready().await
    }

    /// The token is only accepted as an HTTP Basic password: no `bearer_methods_supported` is
    /// advertised.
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
    /// Configuration read from the environment (closed by default); `PUBLIC_URL` is required
    /// (discovery never advertises an address taken from the `Host` header, SEC-13).
    pub fn from_env() -> Result<Oidc> {
        let cfg = OidcConfig::from_env()?;
        require_public_url()?;
        Oidc::new(cfg)
    }

    /// Multi-org binary: like [`Oidc::from_env`], with `allow_multi_org`.
    pub fn from_env_multi_org() -> Result<Oidc> {
        let cfg = OidcConfig::from_env_multi_org()?;
        require_public_url()?;
        Oidc::new(cfg)
    }

    pub fn config(&self) -> &OidcConfig {
        &self.cfg
    }

    /// Initial key load at startup. Unreachable issuer: retried on the first request
    /// ("unavailable" until then). Inconsistent issuer: error (exit).
    pub async fn preload(&self) -> Result<()> {
        match self.refresh_keys().await {
            Ok(()) => Ok(()),
            Err(Fetch::Network(e)) => {
                tracing::warn!("OIDC issuer unreachable at startup: {e:#}");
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
                    .map_err(|e| Fetch::Network(e.context(format!("discovery {url}"))))?;
                if d.issuer.trim_end_matches('/') != self.cfg.issuer {
                    return Err(Fetch::Config(anyhow::anyhow!(
                        "invalid configuration: OIDC_ISSUER is {} but discovery advertises {}",
                        self.cfg.issuer,
                        loggable(&d.issuer, 200)
                    )));
                }
                if !d.jwks_uri.starts_with("https://") {
                    return Err(Fetch::Config(anyhow::anyhow!(
                        "invalid configuration: jwks_uri must use https: {}",
                        loggable(&d.jwks_uri, 200)
                    )));
                }
                d.jwks_uri
            }
        };
        let set: RawJwks = self
            .get_json(&jwks_uri)
            .await
            .map_err(|e| Fetch::Network(e.context(format!("keys {jwks_uri}"))))?;
        let by_kid = select_keys(&set.keys);
        let mut k = self.keys.write().await;
        k.jwks_uri = Some(jwks_uri);
        if by_kid.is_empty() {
            // Keep previous keys in place.
            return Err(Fetch::Network(anyhow::anyhow!(
                "no usable RSA signing key in JWKS"
            )));
        }
        k.by_kid = by_kid;
        Ok(())
    }

    /// GET without redirects, streamed response bounded to 1 MiB (SEC-22).
    async fn get_json<T: serde::de::DeserializeOwned>(&self, url: &str) -> Result<T> {
        let mut resp = self.http.get(url).send().await?.error_for_status()?;
        if resp
            .content_length()
            .is_some_and(|n| n > MAX_ISSUER_RESPONSE as u64)
        {
            bail!("issuer response too large");
        }
        let mut body = Vec::new();
        while let Some(chunk) = resp.chunk().await? {
            if body.len() + chunk.len() > MAX_ISSUER_RESPONSE {
                bail!("issuer response too large");
            }
            body.extend_from_slice(&chunk);
        }
        Ok(serde_json::from_slice(&body)?)
    }

    /// Key for `kid`, and how the key cache answered (telemetry only).
    async fn key_for(&self, kid: &str) -> (Result<Option<DecodingKey>, String>, KeyCache) {
        if let Some(k) = self.keys.read().await.by_kid.get(kid) {
            return (Ok(Some(k.clone())), KeyCache::Hit);
        }
        // Unknown `kid`: possible rotation at the issuer; refresh (one at a time, and at most
        // once per JWKS_COOLDOWN).
        let _guard = self.refresh.lock().await;
        {
            let k = self.keys.read().await;
            if let Some(key) = k.by_kid.get(kid) {
                // Refreshed by a concurrent request while this one waited.
                return (Ok(Some(key.clone())), KeyCache::Hit);
            }
            if k.jwks_uri.is_some() && k.last_refresh.is_some_and(|t| t.elapsed() < JWKS_COOLDOWN) {
                // Recent refresh. If it succeeded, the key does not exist at the issuer: refusal
                // (401, SEC-22). If it failed, we cannot decide: "unavailable" (503), otherwise
                // git would erase a potentially valid token.
                if k.last_ok {
                    return (Ok(None), KeyCache::Miss);
                }
                return (
                    Err(format!(
                        "unknown key {}, issuer unreachable less than {JWKS_COOLDOWN:?} ago",
                        loggable(kid, 200)
                    )),
                    KeyCache::Miss,
                );
            }
        }
        let r = match self.refresh_keys().await {
            Ok(()) => Ok(self.keys.read().await.by_kid.get(kid).cloned()),
            Err(Fetch::Network(e)) | Err(Fetch::Config(e)) => Err(format!("{e:#}")),
        };
        (r, KeyCache::Refresh)
    }

    /// Verifies `token`; the duration and key cache outcome go to the request's telemetry
    /// observer, if any (closed values only, see `gitacl_core::observe`).
    pub async fn verify(&self, token: &str) -> Verdict {
        let started = std::time::Instant::now();
        let mut cache = KeyCache::Skipped;
        let verdict = self.verify_with_cache(token, &mut cache).await;
        observe::record(Probe::IdentityVerify(cache), started);
        verdict
    }

    async fn verify_with_cache(&self, token: &str, cache: &mut KeyCache) -> Verdict {
        let header = match jsonwebtoken::decode_header(token) {
            Ok(h) => h,
            Err(e) => return Verdict::Refused(format!("format: {e}")),
        };
        if header.alg != Algorithm::RS256 {
            return Verdict::Refused(format!("alg {:?} refused", header.alg));
        }
        let Some(kid) = header.kid else {
            return Verdict::Refused("missing kid".into());
        };
        let (key, used) = self.key_for(&kid).await;
        *cache = used;
        let key = match key {
            Ok(Some(k)) => k,
            Ok(None) => return Verdict::Refused(format!("unknown key: {}", loggable(&kid, 200))),
            Err(e) => return Verdict::Unavailable(e),
        };
        verify_with_key(&self.cfg, token, &key, now())
    }
}

fn require_public_url() -> Result<()> {
    if std::env::var("PUBLIC_URL").map_or(true, |v| v.trim().is_empty()) {
        bail!("invalid configuration: PUBLIC_URL is required with IDENTITY_PROVIDER=oidc");
    }
    Ok(())
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// RS256 signature, `iss`, then [`check_claims`].
pub fn verify_with_key(cfg: &OidcConfig, token: &str, key: &DecodingKey, now: i64) -> Verdict {
    let mut v = Validation::new(Algorithm::RS256);
    let mut issuers = vec![cfg.issuer.clone()];
    if cfg.issuer == GOOGLE_ISSUER {
        issuers.push("accounts.google.com".into());
    }
    v.set_issuer(&issuers);
    v.set_required_spec_claims(&["iss", "aud", "sub", "exp", "iat"]);
    // Timestamps and audience: verified by check_claims using our own rules.
    v.validate_exp = false;
    v.validate_aud = false;
    v.validate_nbf = false;
    let claims = match jsonwebtoken::decode::<Claims>(token, key, &v) {
        Ok(d) => d.claims,
        Err(e) => return Verdict::Refused(format!("invalid token: {e}")),
    };
    match check_claims(cfg, &claims, now) {
        Ok(id) => {
            // Never log the token: only the identity, issuer subject, and domain.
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
                "identity verified"
            );
            Verdict::Person(id)
        }
        Err(why) => Verdict::Refused(why),
    }
}

/// JWKS read loosely: a key of an unknown type does not fail the whole set.
#[derive(Deserialize)]
struct RawJwks {
    keys: Vec<serde_json::Value>,
}

/// Retained keys (at most `MAX_KEYS`), see [`usable_key`].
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
    /// Verdict without issuer or email (verified separately by `issuer_and_verified_email`), to
    /// compare names.
    fn check_with(cfg: &OidcConfig, claims: serde_json::Value) -> Verdict {
        match check_full(cfg, claims) {
            Verdict::Person(mut id) => {
                assert_eq!(id.issuer.as_deref(), Some(cfg.issuer.as_str()));
                id.issuer = None;
                id.email = None;
                Verdict::Person(id)
            }
            v => v,
        }
    }
    fn check_full(cfg: &OidcConfig, claims: serde_json::Value) -> Verdict {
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
            issuer: None,
            email: None,
        })
    }

    #[test]
    fn issuer_and_verified_email() {
        match check_full(&cfg(), base()) {
            Verdict::Person(id) => {
                assert_eq!(id.issuer.as_deref(), Some(ISS));
                assert_eq!(id.email.as_deref(), Some("alice@acme.test"));
            }
            v => panic!("{v:?}"),
        }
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
        assert!(refused(check(with("aud", json!("other-app")))));
        assert!(refused(check(with(
            "aud",
            json!(["https://git.acme.test", "other"])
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
        assert!(refused(check(with(
            "email",
            json!("\u{00e9}lodie@acme.test")
        ))));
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
        // The CLI client alone is sufficient.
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
        .is_ok());
        // Neither filter is required at startup.
        let c = OidcConfig::from_lookup(lookup(&[
            ("OIDC_ISSUER", ISS),
            ("OIDC_AUDIENCES", "https://git.acme.test"),
        ]))
        .unwrap();
        assert!(c.org_domain.is_none() && c.org_id.is_none());
        // Organization alone, or the deprecated explicit opt-in: accepted.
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
        // Other values are ignored as deprecated compatibility input.
        assert!(OidcConfig::from_lookup(lookup(&[
            ("OIDC_ISSUER", ISS),
            ("OIDC_AUDIENCES", "https://git.acme.test"),
            ("OIDC_ALLOW_ANY_VERIFIED_EMAIL", "true"),
        ]))
        .is_ok());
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
        // Modulus and exponent extracted from the PEM public key via openssl (fixture).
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
        let weird = json!({"kty": "unknown", "kid": "w"});
        assert!(select_keys(&[enc, ps, nokid, small, ec, weird]).is_empty());
        // At most 16 keys.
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
            check_with(&c, with("email", json!("Alice@elsewhere.test"))),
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
        // With ORG_DOMAIN: strict check.
        assert!(refused(check(with("email", json!("alice@elsewhere.test")))));
    }

    #[test]
    fn google_requires_hd() {
        let mut c = cfg();
        c.issuer = GOOGLE_ISSUER.into();
        c.org_domain = Some("acme.test".into());
        let g = with("iss", json!("accounts.google.com"));
        assert!(refused(check_with(&c, g.clone())));
        let mut ok = g;
        ok["hd"] = json!("acme.test");
        assert_eq!(check_with(&c, ok), alice());
    }

    /// Oidc whose keys were just loaded (`k1` = test key); issuer unreachable.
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
        // Keys refreshed successfully just now: k2 does not exist at the issuer → 401.
        assert!(refused(o.verify(&t).await));
        // Last refresh failed: cannot decide → 503.
        o.keys.write().await.last_ok = false;
        assert!(matches!(o.verify(&t).await, Verdict::Unavailable(_)));
        // Known key: decided normally (here timestamp refusal, not "unavailable").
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
        // Default 3600 s (SEC-08): 1 h accepted, beyond refused.
        assert_eq!(check(base()), alice());
        assert!(refused(check(with("exp", json!(T0 + 3_601)))));

        // Override OIDC_MAX_LIFETIME_SECS=86400 (Clerk OAuth): 24 h accepted.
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
        // Without ORG_DOMAIN, email is no longer required.
        let mut no_mail = tok.clone();
        no_mail.as_object_mut().unwrap().remove("email");
        no_mail.as_object_mut().unwrap().remove("email_verified");
        assert_eq!(check_with(&c, no_mail.clone()), person("bob.martin"));
        // With ORG_DOMAIN: verified email in the domain is still required.
        let d = claim_cfg(Some("preferred_username"), Some("acme.test"));
        assert_eq!(check_with(&d, tok), person("bob.martin"));
        assert!(refused(check_with(&d, no_mail)));
        // Missing claim: refused.
        assert!(refused(check_with(&c, base())));
    }

    #[test]
    fn user_claim_value_must_be_a_person_id() {
        let c = claim_cfg(Some("preferred_username"), None);
        for bad in [
            json!("agent-x"),
            json!("\u{00e9}lodie"),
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
        // Neither filter set: accepted from the environment and in programmatic multi-org mode.
        let vars = [("OIDC_ISSUER", ISS), ("OIDC_AUDIENCES", "x")];
        assert!(OidcConfig::from_lookup(lookup(&vars)).is_ok());
        let c = OidcConfig::from_lookup_with(lookup(&vars), true).unwrap();
        assert!(c.allow_multi_org);
        // An environment variable never enables it.
        let c = OidcConfig::from_lookup(lookup(&[
            ("OIDC_ISSUER", ISS),
            ("OIDC_AUDIENCES", "x"),
            ("OIDC_ORG_ID", "org_1"),
            ("OIDC_ALLOW_MULTI_ORG", "1"),
            ("ALLOW_MULTI_ORG", "true"),
        ]))
        .unwrap();
        assert!(!c.allow_multi_org);
        // In multi-org mode, the token's `org_id` is no longer compared.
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
