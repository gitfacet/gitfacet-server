//! `gfct auth login --url <passerelle>` : connexion OIDC (code d'autorisation + PKCE).
//!
//! 1. Découverte RFC 9728 sur la passerelle (`/.well-known/oauth-protected-resource`) :
//!    émetteur OIDC et client OAuth de la CLI (`--issuer`, `--client-id` la remplacent).
//! 2. Découverte OIDC de l'émetteur, connexion dans le navigateur, retour sur
//!    `http://127.0.0.1:<port>/callback`, échange du code avec le vérificateur PKCE.
//! 3. Jeton d'identité (et jeton de renouvellement) enregistrés pour cette seule passerelle ;
//!    git configuré pour appeler `gfct auth git-credential` pour cette seule adresse.
//!
//! Garde-fous : aucune redirection HTTP suivie, https obligatoire hors boucle locale,
//! adresses de l'émetteur liées à son origine, première connexion à une passerelle confirmée,
//! écoute locale qui ignore (400) toute requête qui n'est pas le bon retour.

use std::io::{IsTerminal, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::Command;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use url::Url;

use crate::store::{self, Host, Store};

const LOGIN_TIMEOUT: Duration = Duration::from_secs(300);
const HTTP_TIMEOUT: Duration = Duration::from_secs(15);
/// Délai de lecture d'une requête sur l'écoute locale.
const CALLBACK_READ_TIMEOUT: Duration = Duration::from_secs(5);
/// Taille maximale lue d'une requête sur l'écoute locale.
const CALLBACK_MAX_BYTES: usize = 8 * 1024;
/// Longueur maximale d'un texte venu du navigateur ou de l'émetteur, une fois filtré.
const MAX_FOREIGN_TEXT: usize = 200;
const GOOGLE_ISSUER: &str = "https://accounts.google.com";

/// Émetteurs connus dont le point de jeton est sur une autre origine que l'émetteur.
const KNOWN_TOKEN_ORIGINS: &[(&str, &str)] = &[(GOOGLE_ISSUER, "https://oauth2.googleapis.com")];

#[derive(clap::Args)]
pub struct LoginArgs {
    /// Adresse de la passerelle (ex. https://git.acme.test).
    #[arg(long)]
    pub url: String,
    /// Émetteur OIDC, si la passerelle ne l'annonce pas.
    #[arg(long)]
    pub issuer: Option<String>,
    /// Client OAuth public de la CLI, si la passerelle ne l'annonce pas.
    #[arg(long)]
    pub client_id: Option<String>,
    /// Secret d'un client « application de bureau » (non confidentiel, ex. Google).
    #[arg(long)]
    pub client_secret: Option<String>,
    /// Port local du retour de connexion (0 : choisi par le système).
    #[arg(long, default_value_t = 0)]
    pub callback_port: u16,
    /// Afficher l'adresse de connexion sans ouvrir le navigateur.
    #[arg(long)]
    pub no_browser: bool,
    /// Ne pas modifier la configuration globale de git.
    #[arg(long)]
    pub skip_git_config: bool,
    /// Accepter sans question une première connexion à cette passerelle (automatisation).
    #[arg(long, short = 'y')]
    pub yes: bool,
}

/// Métadonnées RFC 9728 annoncées par la passerelle.
#[derive(Deserialize, Default)]
struct ResourceMetadata {
    #[serde(default)]
    authorization_servers: Vec<String>,
    gitfacet_cli_client_id: Option<String>,
    gitfacet_cli_client_secret: Option<String>,
}

#[derive(Deserialize)]
struct Discovery {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
}

#[derive(Deserialize)]
pub struct TokenResponse {
    pub id_token: Option<String>,
    pub refresh_token: Option<String>,
}

#[derive(Deserialize, Default)]
pub struct IdClaims {
    #[serde(default)]
    pub iss: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub nonce: Option<String>,
    #[serde(default)]
    pub exp: Option<i64>,
    #[serde(default)]
    pub aud: Option<serde_json::Value>,
}

/// Client HTTP de la CLI : aucune redirection suivie (un 30x est une erreur). Les autorités
/// de confiance sont les autorités publiques embarquées et celles du système, ou le fichier
/// désigné par `SSL_CERT_FILE` s'il est défini.
pub fn http() -> Result<reqwest::blocking::Client> {
    Ok(reqwest::blocking::Client::builder()
        .timeout(HTTP_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!("gfct/", env!("CARGO_PKG_VERSION")))
        .build()?)
}

pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn random_b64(bytes: usize) -> Result<String> {
    let mut buf = vec![0u8; bytes];
    getrandom::getrandom(&mut buf).map_err(|e| anyhow!("aléa indisponible : {e}"))?;
    Ok(URL_SAFE_NO_PAD.encode(buf))
}

pub fn pkce_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

/// Comparaison en temps constant (pour une même longueur).
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Texte venu de l'extérieur (navigateur, émetteur) rendu sûr pour un terminal :
/// caractères de contrôle retirés, 200 caractères au plus.
pub fn sanitize(s: &str) -> String {
    let mut out: String = s
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_FOREIGN_TEXT)
        .collect();
    if s.chars().filter(|c| !c.is_control()).count() > MAX_FOREIGN_TEXT {
        out.push('…');
    }
    out
}

fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// Lit le contenu d'un JWT sans vérifier sa signature. La CLI ne reçoit un jeton d'identité
/// que de l'émetteur lui-même, par un canal TLS direct (sans redirection) vers son point de
/// jeton : la signature est vérifiée par la passerelle à chaque requête git, pas ici.
pub fn decode_claims(jwt: &str) -> Result<IdClaims> {
    let payload = jwt
        .split('.')
        .nth(1)
        .context("jeton d'identité mal formé")?;
    let bytes = URL_SAFE_NO_PAD
        .decode(payload.trim_end_matches('='))
        .or_else(|_| URL_SAFE.decode(payload))
        .context("jeton d'identité mal formé")?;
    serde_json::from_slice(&bytes).context("jeton d'identité mal formé")
}

fn aud_contains(aud: &Option<serde_json::Value>, client_id: &str) -> bool {
    match aud {
        Some(serde_json::Value::String(s)) => s == client_id,
        Some(serde_json::Value::Array(a)) => a.iter().any(|v| v.as_str() == Some(client_id)),
        _ => false,
    }
}

fn same_issuer(claimed: &str, issuer: &str) -> bool {
    let claimed = claimed.trim_end_matches('/');
    let issuer = issuer.trim_end_matches('/');
    // Google émet parfois `iss` sans schéma.
    claimed == issuer || (issuer == GOOGLE_ISSUER && claimed == "accounts.google.com")
}

/// Contrôles du jeton d'identité reçu de l'émetteur (après échange ou renouvellement) :
/// `iss` == émetteur, `exp` dans le futur, `aud` contient le client, `nonce` (connexion).
/// Signature non vérifiée : voir [`decode_claims`].
fn validate_claims(c: &IdClaims, issuer: &str, client_id: &str, nonce: Option<&str>) -> Result<()> {
    match c.iss.as_deref() {
        Some(iss) if same_issuer(iss, issuer) => {}
        Some(iss) => bail!(
            "jeton d'identité refusé : émis par {} au lieu de {issuer}",
            sanitize(iss)
        ),
        None => bail!("jeton d'identité refusé : émetteur absent"),
    }
    match c.exp {
        Some(exp) if exp > now() => {}
        _ => bail!("jeton d'identité refusé : expiré ou sans date d'expiration"),
    }
    if !aud_contains(&c.aud, client_id) {
        bail!("jeton d'identité refusé : destiné à un autre client que {client_id}");
    }
    if let Some(n) = nonce {
        if !c
            .nonce
            .as_deref()
            .is_some_and(|got| ct_eq(got.as_bytes(), n.as_bytes()))
        {
            bail!("jeton d'identité refusé : nonce différent");
        }
    }
    Ok(())
}

fn check_https(u: &str, what: &str) -> Result<()> {
    if !u.contains("://") {
        bail!("{what} : adresse complète attendue : {}", sanitize(u));
    }
    store::origin(u).with_context(|| format!("{what} : {}", sanitize(u)))?;
    Ok(())
}

fn host_of(origin: &str) -> String {
    Url::parse(origin)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .unwrap_or_default()
}

/// Une adresse de l'émetteur (`authorization_endpoint`, `token_endpoint`) est acceptée si
/// elle passe `check_https` et :
/// - a la même origine que l'émetteur ;
/// - ou émetteur et adresse sont tous deux sur la boucle locale (bancs, développement) ;
/// - ou l'adresse est en https et vient du document de découverte que l'émetteur a servi
///   lui-même en TLS direct (`from_issuer_doc`) ;
/// - ou c'est un couple connu (Google).
fn endpoint_allowed(issuer: &str, endpoint: &str, what: &str, from_issuer_doc: bool) -> Result<()> {
    check_https(endpoint, what)?;
    let iss = store::origin(issuer)?;
    let ep = store::origin(endpoint)?;
    if iss == ep {
        return Ok(());
    }
    if store::is_loopback(&host_of(&iss)) && store::is_loopback(&host_of(&ep)) {
        return Ok(());
    }
    if KNOWN_TOKEN_ORIGINS
        .iter()
        .any(|(i, e)| *i == iss.as_str() && *e == ep.as_str())
    {
        return Ok(());
    }
    if from_issuer_doc && ep.starts_with("https://") {
        return Ok(());
    }
    bail!(
        "{what} {} n'a pas l'origine de l'émetteur {issuer}",
        sanitize(endpoint)
    )
}

fn resource_metadata(
    client: &reqwest::blocking::Client,
    origin: &str,
) -> Result<Option<ResourceMetadata>> {
    let url = format!("{origin}/.well-known/oauth-protected-resource");
    let resp = client
        .get(&url)
        .send()
        .with_context(|| format!("passerelle injoignable : {url}"))?;
    if resp.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if !resp.status().is_success() {
        bail!("découverte {url} : HTTP {}", resp.status());
    }
    Ok(Some(
        resp.json()
            .with_context(|| format!("réponse illisible : {url}"))?,
    ))
}

fn discovery(client: &reqwest::blocking::Client, issuer: &str) -> Result<Discovery> {
    check_https(issuer, "émetteur OIDC")?;
    let url = format!("{issuer}/.well-known/openid-configuration");
    let resp = client
        .get(&url)
        .send()
        .with_context(|| format!("émetteur OIDC injoignable : {url}"))?;
    if !resp.status().is_success() {
        bail!("émetteur OIDC : {url} : HTTP {}", resp.status());
    }
    let d: Discovery = resp
        .json()
        .with_context(|| format!("découverte OIDC illisible : {url}"))?;
    if d.issuer.trim_end_matches('/') != issuer {
        bail!(
            "l'émetteur {issuer} annonce un autre émetteur : {}",
            sanitize(&d.issuer)
        );
    }
    endpoint_allowed(issuer, &d.issuer, "issuer", false)?;
    endpoint_allowed(
        issuer,
        &d.authorization_endpoint,
        "authorization_endpoint",
        true,
    )?;
    endpoint_allowed(issuer, &d.token_endpoint, "token_endpoint", true)?;
    Ok(d)
}

fn token_request(
    client: &reqwest::blocking::Client,
    endpoint: &str,
    form: &[(&str, &str)],
) -> Result<TokenResponse> {
    check_https(endpoint, "token_endpoint")?;
    let resp = client
        .post(endpoint)
        .form(form)
        .send()
        .with_context(|| format!("émetteur injoignable : {endpoint}"))?;
    let status = resp.status();
    let body = resp.text().unwrap_or_default();
    if !status.is_success() {
        #[derive(Deserialize)]
        struct OAuthError {
            error: String,
            error_description: Option<String>,
        }
        return Err(match serde_json::from_str::<OAuthError>(&body) {
            Ok(e) => anyhow!(
                "refus de l'émetteur : {}{}",
                sanitize(&e.error),
                e.error_description
                    .map(|d| format!(" ({})", sanitize(&d)))
                    .unwrap_or_default()
            ),
            Err(_) => anyhow!("refus de l'émetteur : HTTP {status}"),
        });
    }
    serde_json::from_str(&body).context("réponse de l'émetteur illisible")
}

/// Nouveau jeton d'identité à partir du jeton de renouvellement.
pub fn refresh(host: &Host) -> Result<TokenResponse> {
    let refresh_token = host
        .refresh_token
        .as_deref()
        .context("aucun jeton de renouvellement")?;
    let client = http()?;
    // Le point de jeton enregistré doit être en https (hors boucle locale) et lié à
    // l'émetteur : même origine, ou confirmé par une nouvelle découverte de l'émetteur.
    check_https(&host.token_endpoint, "token_endpoint")?;
    if endpoint_allowed(&host.issuer, &host.token_endpoint, "token_endpoint", false).is_err() {
        let d = discovery(&client, &host.issuer)?;
        if d.token_endpoint != host.token_endpoint {
            bail!(
                "token_endpoint enregistré ({}) différent de celui annoncé par {}",
                sanitize(&host.token_endpoint),
                host.issuer
            );
        }
    }
    let mut form = vec![
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh_token),
        ("client_id", host.client_id.as_str()),
    ];
    if let Some(s) = &host.client_secret {
        form.push(("client_secret", s));
    }
    let t = token_request(&client, &host.token_endpoint, &form)?;
    let id = t
        .id_token
        .as_deref()
        .context("l'émetteur n'a pas renvoyé de jeton d'identité")?;
    let c = decode_claims(id)?;
    validate_claims(&c, &host.issuer, &host.client_id, None)?;
    Ok(t)
}

/// D11 (SEC-08) : une première connexion vers une passerelle inconnue est confirmée.
/// `--yes` accepte ; un terminal interactif pose la question ; sans terminal ni `--yes`,
/// refus immédiat (jamais d'attente bloquante sur une entrée qui ne viendra pas).
fn confirm_first_login(origin: &str, issuer: &str, yes: bool) -> Result<()> {
    eprintln!("Première connexion à cette passerelle :");
    eprintln!("  passerelle : {origin}");
    eprintln!("  émetteur   : {issuer}");
    if yes {
        return Ok(());
    }
    let stdin = std::io::stdin();
    if !stdin.is_terminal() {
        bail!(
            "première connexion à {origin} : confirmation impossible sans terminal ; relancez avec --yes si cette passerelle est la bonne"
        );
    }
    eprint!("Continuer ? [o/N] ");
    let _ = std::io::stderr().flush();
    let mut answer = String::new();
    stdin.read_line(&mut answer)?;
    if matches!(
        answer.trim().to_lowercase().as_str(),
        "o" | "oui" | "y" | "yes"
    ) {
        Ok(())
    } else {
        bail!("connexion annulée")
    }
}

pub fn run(args: LoginArgs) -> Result<()> {
    let origin = store::origin(&args.url)?;
    let client = http()?;

    // 1. Émetteur et client OAuth : options, sinon annonce de la passerelle.
    let meta = match (&args.issuer, &args.client_id) {
        (Some(_), Some(_)) => ResourceMetadata::default(),
        _ => resource_metadata(&client, &origin)?.with_context(|| {
            format!(
                "{origin} n'annonce pas de configuration OIDC ; précisez --issuer et --client-id"
            )
        })?,
    };
    let issuer = args
        .issuer
        .clone()
        .or_else(|| meta.authorization_servers.first().cloned())
        .context("aucun émetteur OIDC annoncé ; précisez --issuer")?
        .trim_end_matches('/')
        .to_string();
    check_https(&issuer, "émetteur OIDC")?;
    let issuer = sanitize(&issuer);
    let client_id = args
        .client_id
        .clone()
        .or(meta.gitfacet_cli_client_id)
        .context("aucun client OAuth de CLI annoncé par la passerelle ; précisez --client-id")?;
    let client_secret = args
        .client_secret
        .clone()
        .or(meta.gitfacet_cli_client_secret);

    let known = {
        let _lock = Store::lock()?;
        Store::load()?.hosts.contains_key(&origin)
    };
    if !known {
        confirm_first_login(&origin, &issuer, args.yes)?;
    }

    let disco = discovery(&client, &issuer)?;

    // 2. Connexion dans le navigateur, retour sur la boucle locale.
    let listener =
        TcpListener::bind(("127.0.0.1", args.callback_port)).context("port local indisponible")?;
    let redirect_uri = format!(
        "http://127.0.0.1:{}/callback",
        listener.local_addr()?.port()
    );
    let verifier = random_b64(32)?;
    let state = random_b64(16)?;
    let nonce = random_b64(16)?;
    let mut auth = Url::parse(&disco.authorization_endpoint)?;
    {
        let mut q = auth.query_pairs_mut();
        q.append_pair("response_type", "code")
            .append_pair("client_id", &client_id)
            .append_pair("redirect_uri", &redirect_uri)
            .append_pair("state", &state)
            .append_pair("nonce", &nonce)
            .append_pair("code_challenge", &pkce_challenge(&verifier))
            .append_pair("code_challenge_method", "S256");
        if issuer == GOOGLE_ISSUER {
            // Google : pas de scope offline_access, renouvellement par access_type=offline.
            q.append_pair("scope", "openid email")
                .append_pair("access_type", "offline")
                .append_pair("prompt", "consent");
        } else {
            q.append_pair("scope", "openid email profile offline_access");
        }
    }
    eprintln!("Connexion à {origin} via {issuer}");
    eprintln!("Ouvrez cette adresse dans votre navigateur si elle ne s'ouvre pas :\n\n  {auth}\n");
    if !args.no_browser {
        if let Err(e) = open_browser(auth.as_str()) {
            eprintln!("gfct : navigateur non ouvert ({e:#})");
        }
    }
    let code = wait_for_code(&listener, &state, LOGIN_TIMEOUT)?;

    // 3. Échange du code, contrôles du jeton (la passerelle vérifie en plus la signature).
    let mut form = vec![
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("redirect_uri", redirect_uri.as_str()),
        ("client_id", client_id.as_str()),
        ("code_verifier", verifier.as_str()),
    ];
    if let Some(s) = &client_secret {
        form.push(("client_secret", s));
    }
    let tokens = token_request(&client, &disco.token_endpoint, &form)?;
    let id_token = tokens
        .id_token
        .context("l'émetteur n'a pas renvoyé de jeton d'identité (scope openid ?)")?;
    let claims = decode_claims(&id_token)?;
    validate_claims(&claims, &disco.issuer, &client_id, Some(&nonce))?;
    if tokens.refresh_token.is_none() {
        eprintln!("gfct : pas de jeton de renouvellement ; il faudra se reconnecter à l'expiration du jeton (1 h au plus)");
    }

    {
        let _lock = Store::lock()?;
        let mut st = Store::load()?;
        st.hosts.insert(
            origin.clone(),
            Host {
                issuer,
                client_id,
                client_secret,
                token_endpoint: disco.token_endpoint,
                id_token: Some(id_token),
                refresh_token: tokens.refresh_token,
                email: claims.email.clone(),
            },
        );
        st.save()?;
    }

    if !args.skip_git_config {
        configure_git(&origin)?;
    }
    eprintln!(
        "✓ Connecté à {origin}{}",
        claims
            .email
            .map(|e| format!(" en tant que {}", sanitize(&e)))
            .unwrap_or_default()
    );
    if !args.skip_git_config {
        eprintln!("✓ git utilise gfct pour les identifiants de {origin}");
    }
    Ok(())
}

fn open_browser(url: &str) -> Result<()> {
    let mut cmd = if let Some(b) = std::env::var("BROWSER")
        .ok()
        .filter(|b| !b.trim().is_empty())
    {
        let mut parts = b.split_whitespace();
        let mut c = Command::new(parts.next().unwrap());
        c.args(parts);
        c
    } else if cfg!(target_os = "macos") {
        Command::new("open")
    } else if cfg!(windows) {
        let mut c = Command::new("rundll32");
        c.arg("url.dll,FileProtocolHandler");
        c
    } else {
        Command::new("xdg-open")
    };
    cmd.arg(url)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .context("lancement du navigateur")?;
    Ok(())
}

/// Attend `GET /callback?state=…&code=…` jusqu'au délai, et rend le code. Toute autre
/// requête (mal formée, chemin inconnu, `state` faux ou absent, retour sans code) reçoit 400
/// et l'attente continue. Seul un retour d'erreur portant le bon `state` arrête l'attente.
fn wait_for_code(listener: &TcpListener, state: &str, timeout: Duration) -> Result<String> {
    listener.set_nonblocking(true)?;
    let deadline = Instant::now() + timeout;
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                if let Some(result) = handle_callback(stream, state, deadline) {
                    return result;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
        if Instant::now() > deadline {
            bail!("connexion non terminée après {} s", timeout.as_secs());
        }
    }
}

/// Lit au plus 8 Kio jusqu'à la fin des en-têtes ; rend la cible de `GET`, ou `None`.
fn read_request_target(stream: &mut TcpStream, deadline: Instant) -> Option<String> {
    stream.set_nonblocking(false).ok()?;
    let remaining = deadline.saturating_duration_since(Instant::now());
    let wait = CALLBACK_READ_TIMEOUT
        .min(remaining)
        .max(Duration::from_millis(10));
    stream.set_read_timeout(Some(wait)).ok()?;
    let started = Instant::now();
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    loop {
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
        if buf.len() >= CALLBACK_MAX_BYTES || started.elapsed() > CALLBACK_READ_TIMEOUT {
            return None;
        }
        let room = (CALLBACK_MAX_BYTES - buf.len()).min(chunk.len());
        match stream.read(&mut chunk[..room]) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(_) => return None,
        }
    }
    let text = std::str::from_utf8(&buf).ok()?;
    let line = text.split("\r\n").next()?;
    let mut parts = line.split(' ');
    let (method, target, version) = (parts.next()?, parts.next()?, parts.next()?);
    if method != "GET" || !version.starts_with("HTTP/1.") || !target.starts_with('/') {
        return None;
    }
    Some(target.to_string())
}

/// `None` : requête refusée (400), on continue d'attendre.
fn handle_callback(
    mut stream: TcpStream,
    state: &str,
    deadline: Instant,
) -> Option<Result<String>> {
    let Some(target) = read_request_target(&mut stream, deadline) else {
        respond(&mut stream, 400, "Requête invalide.");
        return None;
    };
    let Ok(u) = Url::parse(&format!("http://127.0.0.1{target}")) else {
        respond(&mut stream, 400, "Requête invalide.");
        return None;
    };
    if u.path() != "/callback" {
        respond(&mut stream, 400, "Requête invalide.");
        return None;
    }
    let get = |k: &str| {
        u.query_pairs()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.into_owned())
    };
    // `state` d'abord : sans lui, rien de la requête n'est lu ni affiché.
    let state_ok = get("state").is_some_and(|s| ct_eq(s.as_bytes(), state.as_bytes()));
    if !state_ok {
        respond(
            &mut stream,
            400,
            "Retour de connexion refusé (state invalide).",
        );
        return None;
    }
    if let Some(err) = get("error") {
        let desc = get("error_description")
            .map(|d| format!(" ({})", sanitize(&d)))
            .unwrap_or_default();
        let e = anyhow!("connexion refusée : {}{desc}", sanitize(&err));
        respond(&mut stream, 400, &format!("Échec de la connexion : {e}"));
        return Some(Err(e));
    }
    match get("code").filter(|c| !c.is_empty()) {
        Some(code) => {
            respond(
                &mut stream,
                200,
                "Connexion réussie. Vous pouvez fermer cette fenêtre et revenir au terminal.",
            );
            Some(Ok(code))
        }
        None => {
            respond(&mut stream, 400, "Retour de connexion sans code.");
            None
        }
    }
}

fn respond(stream: &mut TcpStream, status: u16, msg: &str) {
    let reason = match status {
        200 => "OK",
        _ => "Bad Request",
    };
    let body = format!(
        "<!doctype html><meta charset=utf-8><title>GitFacet</title><p style=\"font-family:sans-serif;margin:4em auto;max-width:32em\">{}</p>",
        html_escape(msg)
    );
    let _ = write!(
        stream,
        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.flush();
}

/// Comme `gh auth setup-git` : pour cette seule adresse, vide la liste des assistants hérités
/// puis déclare `gfct`. Le jeton n'est jamais écrit dans la configuration de git.
pub fn configure_git(origin: &str) -> Result<()> {
    let exe = std::env::current_exe().context("chemin de gfct introuvable")?;
    let exe = exe.to_string_lossy();
    let helper = format!("!'{}' auth git-credential", exe.replace('\'', "'\\''"));
    let key = format!("credential.{origin}.helper");
    git(&["config", "--global", "--replace-all", &key, ""])?;
    git(&["config", "--global", "--add", &key, &helper])?;
    Ok(())
}

fn git(args: &[&str]) -> Result<()> {
    let st = Command::new("git")
        .args(args)
        .status()
        .context("git introuvable")?;
    if !st.success() {
        bail!("git {} a échoué", args.join(" "));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claims(json: &str) -> IdClaims {
        let payload = URL_SAFE_NO_PAD.encode(json);
        decode_claims(&format!("h.{payload}.s")).unwrap()
    }

    #[test]
    fn pkce_rfc7636_vector() {
        assert_eq!(
            pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn claims_and_audience() {
        let c = claims(r#"{"email":"alice@acme.test","aud":["gfct"],"nonce":"n","exp":1}"#);
        assert_eq!(c.email.as_deref(), Some("alice@acme.test"));
        assert!(aud_contains(&c.aud, "gfct"));
        assert!(!aud_contains(&c.aud, "other"));
        assert!(decode_claims("pas-un-jwt").is_err());
    }

    /// D6 : iss, exp, aud, nonce contrôlés après l'échange.
    #[test]
    fn d6_validate_claims() {
        let exp = now() + 600;
        let iss = "https://idp.acme.test";
        let ok = claims(&format!(
            r#"{{"iss":"{iss}","aud":"gfct","nonce":"n1","exp":{exp}}}"#
        ));
        validate_claims(&ok, iss, "gfct", Some("n1")).unwrap();
        validate_claims(&ok, "https://idp.acme.test/", "gfct", None).unwrap();
        assert!(validate_claims(&ok, iss, "gfct", Some("n2")).is_err());
        assert!(validate_claims(&ok, iss, "autre", Some("n1")).is_err());
        assert!(validate_claims(&ok, "https://evil.example", "gfct", None).is_err());
        let expired = claims(&format!(
            r#"{{"iss":"{iss}","aud":"gfct","exp":{}}}"#,
            now() - 1
        ));
        assert!(validate_claims(&expired, iss, "gfct", None).is_err());
        let no_iss = claims(&format!(r#"{{"aud":"gfct","exp":{exp}}}"#));
        assert!(validate_claims(&no_iss, iss, "gfct", None).is_err());
        let google = claims(&format!(
            r#"{{"iss":"accounts.google.com","aud":"gfct","exp":{exp}}}"#
        ));
        validate_claims(&google, GOOGLE_ISSUER, "gfct", None).unwrap();
    }

    /// D5 : textes extérieurs filtrés (contrôles, longueur) et HTML échappé complètement.
    #[test]
    fn d5_sanitize_and_escape() {
        assert_eq!(sanitize("a\u{1b}[31mb\nc\r\0d"), "a[31mbcd");
        let long = "x".repeat(500);
        let s = sanitize(&long);
        assert_eq!(s.chars().count(), MAX_FOREIGN_TEXT + 1);
        assert!(s.ends_with('…'));
        assert_eq!(sanitize("court"), "court");
        assert_eq!(
            html_escape(r#"<script>"x"&'y'</script>"#),
            "&lt;script&gt;&quot;x&quot;&amp;&#39;y&#39;&lt;/script&gt;"
        );
    }

    #[test]
    fn constant_time_eq() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"ab"));
    }

    /// D7, D8, D9 : https hors boucle locale, adresses liées à l'origine de l'émetteur.
    #[test]
    fn d8_endpoint_origins() {
        let iss = "https://idp.acme.test";
        endpoint_allowed(iss, "https://idp.acme.test/oauth/token", "t", false).unwrap();
        // T-CLI-04 : http sur un hôte non local refusé, même annoncé par l'émetteur.
        assert!(endpoint_allowed(iss, "http://idp.acme.test/token", "t", true).is_err());
        assert!(endpoint_allowed(iss, "http://evil.example/token", "t", true).is_err());
        // Autre origine https : acceptée seulement si elle vient du document de l'émetteur.
        endpoint_allowed(iss, "https://tokens.acme.test/token", "t", true).unwrap();
        assert!(endpoint_allowed(iss, "https://tokens.acme.test/token", "t", false).is_err());
        // Boucle locale (bancs) : émetteur https et point de jeton http sur un autre port.
        endpoint_allowed(
            "https://127.0.0.1:4443",
            "http://127.0.0.1:4080/oauth/token",
            "t",
            false,
        )
        .unwrap();
        // Émetteur public, point de jeton sur la boucle locale : refusé.
        assert!(endpoint_allowed(iss, "http://127.0.0.1:4080/oauth/token", "t", true).is_err());
        assert!(endpoint_allowed(iss, "http://127.0.0.1:4080/oauth/token", "t", false).is_err());
        // Google : couple connu.
        endpoint_allowed(
            GOOGLE_ISSUER,
            "https://oauth2.googleapis.com/token",
            "t",
            false,
        )
        .unwrap();
        assert!(endpoint_allowed(iss, "pas-une-adresse", "t", true).is_err());
    }

    /// T-CLI-03 : passerelle en http hors boucle locale refusée avant tout appel réseau.
    #[test]
    fn t_cli_03_http_gateway_refused() {
        let err = run(LoginArgs {
            url: "http://exemple.test".into(),
            issuer: None,
            client_id: None,
            client_secret: None,
            callback_port: 0,
            no_browser: true,
            skip_git_config: true,
            yes: true,
        })
        .unwrap_err();
        assert!(format!("{err:#}").contains("https obligatoire"), "{err:#}");
    }

    fn send(addr: std::net::SocketAddr, raw: &[u8]) -> String {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let _ = s.write_all(raw);
        let mut out = String::new();
        let _ = s.read_to_string(&mut out);
        out
    }

    /// D4 / T-CLI-02 : `state` faux, requête mal formée, chemin inconnu, trop gros → 400 sans
    /// interrompre l'attente ; le bon retour ensuite → succès.
    #[test]
    fn d4_bad_requests_do_not_abort_login() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = std::thread::spawn(move || {
            let mut statuses = Vec::new();
            for raw in [
                b"GET /callback?state=faux&code=x HTTP/1.1\r\nHost: x\r\n\r\n".to_vec(),
                b"GET /callback?state=faux&error=%1b%5b31m HTTP/1.1\r\n\r\n".to_vec(),
                b"n'importe quoi\r\n\r\n".to_vec(),
                b"GET /favicon.ico HTTP/1.1\r\n\r\n".to_vec(),
                b"GET /callback?code=x HTTP/1.1\r\n\r\n".to_vec(),
                // 8 Kio sans fin d'en-têtes : refusé.
                format!(
                    "GET /callback?state=bon&code=x HTTP/1.1\r\nX: {}",
                    "a".repeat(8192)
                )
                .into_bytes()[..CALLBACK_MAX_BYTES]
                    .to_vec(),
                b"GET /callback?state=bon HTTP/1.1\r\n\r\n".to_vec(),
                b"GET /callback?state=bon&code=c0de HTTP/1.1\r\nHost: x\r\n\r\n".to_vec(),
            ] {
                let resp = send(addr, &raw);
                statuses.push(resp.split(' ').nth(1).unwrap_or("").to_string());
            }
            statuses
        });
        let code = wait_for_code(&listener, "bon", Duration::from_secs(60)).unwrap();
        assert_eq!(code, "c0de");
        let statuses = client.join().unwrap();
        assert_eq!(
            statuses,
            ["400", "400", "400", "400", "400", "400", "400", "200"]
        );
    }

    /// Un retour d'erreur avec le bon `state` arrête l'attente ; le texte est assaini.
    #[test]
    fn d5_error_with_good_state_is_sanitized() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = std::thread::spawn(move || {
            send(
                addr,
                b"GET /callback?state=bon&error=access_denied%1b%5b2J&error_description=%3Cb%3E%0Aici HTTP/1.1\r\n\r\n",
            )
        });
        let err = wait_for_code(&listener, "bon", Duration::from_secs(60)).unwrap_err();
        let msg = format!("{err:#}");
        assert!(!msg.chars().any(|c| c.is_control()), "{msg:?}");
        assert!(msg.contains("access_denied[2J"), "{msg}");
        let page = client.join().unwrap();
        assert!(page.starts_with("HTTP/1.1 400"));
        assert!(page.contains("&lt;b&gt;"), "{page}");
        assert!(!page.contains("<b>"), "{page}");
    }

    #[test]
    fn wait_times_out() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let err = wait_for_code(&listener, "s", Duration::from_millis(200)).unwrap_err();
        assert!(format!("{err}").contains("non terminée"));
    }
}
