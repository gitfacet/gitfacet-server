//! Chaîne de traitement HTTP (plan §2.4) et relais des lectures : routes fixes, chemin,
//! identité, locataire, bail josh et durcissement, droits, puis annonce épinglée sur la tête H
//! et demande d'objets au même H.

use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::Mutex;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use acl::PeriodError;
use axum::body::Body;
use axum::http::{header, HeaderMap, HeaderName, Method, Request, Response, StatusCode};
use base64::Engine;
use gitacl_core::{
    loggable, parse_git_path, Bounded, IdentityProvider, JoshError, JoshOp, JoshRuntime,
    PolicyStore, RepoKey, RepoSession, RequestTarget, RulesError, TenantError, TenantResolver,
    Verdict, ViewError, JOSH_HARDENED, JOSH_UNKNOWN, JOSH_UNSAFE,
};

use crate::limits::{Limits, READY_TTL};
use crate::pktline::{self, PktError, UploadRequest};
use crate::Gateway;

/// Durée pendant laquelle une annonce faite à une identité reste utilisable pour la demande
/// d'objets qui la suit (un clone ou un fetch : quelques requêtes en quelques secondes).
/// Ce n'est pas une durée de vie des règles : la demande est servie au commit annoncé,
/// avec les règles de ce même commit.
pub const ANNOUNCE_RETENTION: Duration = Duration::from_secs(300);
const ANNOUNCES_KEPT: usize = 4096;
/// Dépôts dont la dernière tête lue est gardée (mémoire de `/ready`).
const HEADS_KEPT: usize = 1024;
/// Taille maximale d'une demande d'objets (liste des `want` et `have`), décompressée.
const MAX_REQUEST_BODY: usize = 32 << 20;
/// Taille maximale d'une annonce de josh (deux références attendues).
const MAX_ADVERTISEMENT: usize = 1 << 20;
/// Attente maximale du corps d'une demande d'objets.
const UPLOAD_BODY_WAIT: Duration = Duration::from_secs(30);
/// Longueur maximale chemin + paramètres (T-DOS-11) : bien au-delà de toute adresse Git.
const MAX_URI_LEN: usize = 8 * 1024;

/// Réponse 404 d'un chemin invalide ou d'une route inconnue (avant toute identification).
pub const NOT_FOUND: &str = "git-acl: introuvable";
/// Réponse 404 d'un dépôt inconnu ou sans accès, identique dans tous les cas.
pub const UNKNOWN_REPO: &str = "git-acl: dépôt introuvable ou accès refusé";
/// Réponse 503 quand le résolveur de locataires ne répond pas.
pub const TENANTS_UNAVAILABLE: &str = "git-acl: service indisponible";

/// Découverte pour la CLI (RFC 9728) : émetteur OIDC et client OAuth de `gfct auth login`.
pub const PROTECTED_RESOURCE_PATH: &str = "/.well-known/oauth-protected-resource";

/// (dépôt, identité, identifiant annoncé).
type AnnounceKey = (RepoKey, String, String);

/// La passerelle en service : les modules, plus l'état partagé par les requêtes.
pub struct App<T, I, P, J> {
    pub gw: Gateway<T, I, P, J>,
    /// (dépôt, identité, identifiant annoncé sous `refs/heads/<branche>`) → (commit H, moment).
    announced: Mutex<Bounded<AnnounceKey, (String, Instant)>>,
    /// Limites de ressources (pushs simultanés, débit, mémoire de `/ready`).
    pub limits: Limits,
    /// Dernière tête lue par une requête, par dépôt : invalide la mémoire de `/ready`.
    last_head: Mutex<Bounded<RepoKey, String>>,
}

/// En-têtes du client transmis à Josh. Ni `Authorization`, ni `Git-Protocol` (josh est
/// toujours interrogé en v0), ni `Content-Encoding` (la passerelle décode le corps).
const REQUEST_HEADERS: &[&str] = &["content-type", "accept", "accept-encoding", "user-agent"];
/// En-têtes de Josh renvoyés au client pour une demande d'objets.
const RESPONSE_HEADERS: &[&str] = &["content-type", "content-encoding"];

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Route {
    /// `GET …/info/refs?service=git-upload-pack`.
    Advertise,
    /// `POST …/git-upload-pack`.
    Upload,
    /// `GET …/info/refs?service=git-receive-pack`.
    ReceiveAdvertise,
    /// `POST …/git-receive-pack`.
    ReceivePack,
    NotFound,
}

/// Route d'après la méthode, le suffixe validé par `parse_git_path` et le paramètre `service`.
pub fn route(method: &Method, suffix: &str, query: Option<&str>) -> Route {
    // Un seul paramètre `service` : en double, la requête est ambiguë (T-URL-05).
    let mut services = query
        .into_iter()
        .flat_map(|q| q.split('&'))
        .filter_map(|kv| kv.strip_prefix("service="));
    let service = match (services.next(), services.next()) {
        (Some(s), None) => Some(s),
        _ => None,
    };
    match (method, suffix, service) {
        (&Method::GET, "/info/refs", Some("git-upload-pack")) => Route::Advertise,
        (&Method::POST, "/git-upload-pack", _) => Route::Upload,
        (&Method::GET, "/info/refs", Some("git-receive-pack")) => Route::ReceiveAdvertise,
        (&Method::POST, "/git-receive-pack", _) => Route::ReceivePack,
        _ => Route::NotFound,
    }
}

/// `(utilisateur, mot de passe)` de `Authorization: Basic`. Le jeton est le mot de passe.
pub fn basic_credentials(headers: &HeaderMap) -> Option<(String, String)> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, b64) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let raw = base64::engine::general_purpose::STANDARD
        .decode(b64.trim())
        .ok()?;
    let raw = String::from_utf8(raw).ok()?;
    let (user, password) = raw.split_once(':').unwrap_or((raw.as_str(), ""));
    Some((user.to_string(), password.to_string()))
}

pub(crate) fn no_store(mut r: Response<Body>) -> Response<Body> {
    let h = r.headers_mut();
    h.insert(header::CACHE_CONTROL, "no-store, private".parse().unwrap());
    h.insert(header::VARY, "Authorization".parse().unwrap());
    r
}

pub(crate) fn text(status: StatusCode, msg: &str) -> Response<Body> {
    no_store(
        Response::builder()
            .status(status)
            .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
            .body(Body::from(format!("{msg}\n")))
            .unwrap(),
    )
}

/// 401 identique octet pour octet, en-tête absent ou jeton refusé.
fn unauthorized() -> Response<Body> {
    let mut r = text(StatusCode::UNAUTHORIZED, "authentification requise");
    r.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        "Basic realm=\"git-acl\"".parse().unwrap(),
    );
    r
}

pub(crate) fn unavailable() -> Response<Body> {
    text(
        StatusCode::SERVICE_UNAVAILABLE,
        "git-acl : règles d'accès indisponibles",
    )
}

pub(crate) fn bad_gateway() -> Response<Body> {
    text(
        StatusCode::BAD_GATEWAY,
        "git-acl : serveur Git indisponible",
    )
}

pub(crate) fn busy() -> Response<Body> {
    let mut r = text(
        StatusCode::SERVICE_UNAVAILABLE,
        "git-acl : serveur Git occupé, réessayez",
    );
    r.headers_mut()
        .insert(header::RETRY_AFTER, "5".parse().unwrap());
    r
}

/// Filtre pour un journal d'information : début de son empreinte SHA-256 (le texte du filtre
/// nomme des chemins ; il n'est journalisé qu'au niveau `debug`).
pub(crate) fn filter_id(filter: &str) -> String {
    let d = ring::digest::digest(&ring::digest::SHA256, filter.as_bytes());
    d.as_ref()[..6].iter().map(|b| format!("{b:02x}")).collect()
}

/// Corps de réponse qui garde la session (bail josh compris) jusqu'à la fin de la
/// transmission : le clone est envoyé après le retour du gestionnaire.
struct HoldSession<S> {
    inner: Pin<Box<S>>,
    _session: RepoSession,
}

impl<S, E> futures_core::Stream for HoldSession<S>
where
    S: futures_core::Stream<Item = Result<axum::body::Bytes, E>>,
{
    type Item = Result<axum::body::Bytes, E>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.inner.as_mut().poll_next(cx)
    }
}

impl<T, I, P, J> App<T, I, P, J>
where
    T: TenantResolver,
    I: IdentityProvider,
    P: PolicyStore,
    J: JoshRuntime,
{
    pub fn new(gw: Gateway<T, I, P, J>) -> Self {
        App {
            limits: Limits::new(gw.cfg.limits),
            gw,
            announced: Mutex::new(Bounded::new(ANNOUNCES_KEPT)),
            last_head: Mutex::new(Bounded::new(HEADS_KEPT)),
        }
    }

    fn remember(&self, s: &RepoSession, user: &str, tip: &str, head: &str) {
        self.announced.lock().unwrap().insert(
            (s.cache_key(), user.to_string(), tip.to_string()),
            (head.to_string(), Instant::now()),
        );
    }

    /// Commit H auquel `want` a été annoncé à `user` dans ce dépôt, s'il l'a été récemment.
    fn announced_head(&self, s: &RepoSession, user: &str, want: &str) -> Option<String> {
        self.announced
            .lock()
            .unwrap()
            .get(&(s.cache_key(), user.to_string(), want.to_string()))
            .filter(|(_, at)| at.elapsed() < ANNOUNCE_RETENTION)
            .map(|(h, _)| h)
    }

    /// Chaîne complète d'une requête.
    pub async fn handle(&self, req: Request<Body>) -> Response<Body> {
        let path = req.uri().path().to_string();
        let query = req.uri().query().map(str::to_string);
        if path.len() + query.as_deref().map_or(0, str::len) > MAX_URI_LEN {
            return text(StatusCode::URI_TOO_LONG, "git-acl : adresse trop longue");
        }

        // 0. Routes fixes.
        if path == "/ready" {
            return self.ready().await;
        }
        if path == "/healthz" {
            // Vivant (le processus répond) ; l'aptitude à servir est `/ready`.
            return text(StatusCode::OK, "ok");
        }
        if path == PROTECTED_RESOURCE_PATH && req.method() == Method::GET {
            return self.protected_resource();
        }

        // 1. Chemin : réponse qui ne dépend d'aucun état (rien n'est révélé).
        let Some((repo_path, suffix)) = parse_git_path(&path) else {
            return text(StatusCode::NOT_FOUND, NOT_FOUND);
        };
        let route = route(req.method(), suffix, query.as_deref());
        if route == Route::NotFound {
            return text(StatusCode::NOT_FOUND, NOT_FOUND);
        }

        // 2. Identité, avant toute question sur le dépôt.
        let Some((basic_user, password)) = basic_credentials(req.headers()) else {
            return unauthorized();
        };
        let identity = match self.gw.identity.identify(&basic_user, &password).await {
            Verdict::Person(id) => id,
            Verdict::Refused(why) => {
                tracing::info!(
                    provider = self.gw.identity.name(),
                    "jeton refusé : {}",
                    loggable(&why, 200)
                );
                return unauthorized();
            }
            Verdict::Unavailable(why) => {
                // Pas de WWW-Authenticate : git ne doit pas effacer le jeton enregistré.
                tracing::error!(
                    provider = self.gw.identity.name(),
                    "identité indisponible : {}",
                    loggable(&why, 200)
                );
                return text(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "git-acl : fournisseur d'identité indisponible",
                );
            }
        };
        let user = identity.person.clone();

        // 3. Locataire.
        let host = req
            .headers()
            .get(header::HOST)
            .and_then(|h| h.to_str().ok())
            .unwrap_or("")
            .to_string();
        let target = RequestTarget {
            host: &host,
            repo_path: &repo_path,
        };
        let resolution = match self.gw.tenants.resolve(&target, &identity).await {
            Ok(r) => r,
            Err(TenantError::Unknown) => {
                tracing::info!(%user, repo = %repo_path.as_str(), "dépôt inconnu ou sans accès");
                return text(StatusCode::NOT_FOUND, UNKNOWN_REPO);
            }
            Err(TenantError::Unavailable(why)) => {
                tracing::error!(
                    tenants = self.gw.tenants.name(),
                    "locataires indisponibles : {}",
                    loggable(&why, 300)
                );
                return text(StatusCode::SERVICE_UNAVAILABLE, TENANTS_UNAVAILABLE);
            }
        };

        // 4. Bail josh, durcissement.
        let op = if route == Route::ReceivePack {
            JoshOp::Write
        } else {
            JoshOp::Read
        };
        let lease = match self.gw.josh.lease(&resolution.tenant, op).await {
            Ok(l) => l,
            Err(JoshError::Busy) => {
                tracing::warn!(tenant = %resolution.tenant.id, "josh occupé (réserve saturée ou entretien des paquets)");
                return busy();
            }
            Err(JoshError::Unavailable(why)) => {
                tracing::error!(tenant = %resolution.tenant.id, "josh indisponible : {}", loggable(&why, 300));
                return unavailable();
            }
        };
        let session = RepoSession {
            tenant: resolution.tenant,
            upstream: resolution.upstream,
            josh: lease,
        };
        match session.josh.hardening.load(Ordering::SeqCst) {
            JOSH_HARDENED => {}
            JOSH_UNKNOWN => {
                // Première utilisation de ce josh : rien n'est relayé avant la vérification.
                if let Err(e) = self.check_josh(&session).await {
                    tracing::warn!(%user, tenant = %session.tenant.id, "durcissement de josh non vérifié : {e}");
                    return unavailable();
                }
            }
            _ => return unavailable(),
        }

        // 5–6. Droits et relais.
        match route {
            Route::Advertise => self.advertise(&session, &user).await,
            Route::Upload => self.upload(session, &user, req).await,
            Route::ReceiveAdvertise => self.receive_advertise(&session, &user).await,
            Route::ReceivePack => self.receive(&session, &user, req).await,
            Route::NotFound => text(StatusCode::NOT_FOUND, NOT_FOUND),
        }
    }

    /// L'adresse annoncée vient de `PUBLIC_URL` (obligatoire en OIDC), jamais de l'en-tête
    /// `Host` (SEC-13). Le contenu vient du module d'identité (`None` → 404, cas de `dev`).
    fn protected_resource(&self) -> Response<Body> {
        let origin = self.gw.cfg.public_url.clone();
        let Some(doc) = self.gw.identity.discovery(origin.as_deref().unwrap_or("")) else {
            return text(StatusCode::NOT_FOUND, NOT_FOUND);
        };
        if origin.is_none() {
            tracing::error!("PUBLIC_URL absent : découverte indisponible");
            return text(
                StatusCode::SERVICE_UNAVAILABLE,
                "git-acl : PUBLIC_URL non configuré",
            );
        }
        let mut body = serde_json::json!({
            "resource": doc.resource,
            "resource_name": "GitFacet",
            "authorization_servers": doc.authorization_servers,
        });
        if let Some(id) = &doc.gitfacet_cli_client_id {
            body["gitfacet_cli_client_id"] = id.clone().into();
        }
        if let Some(secret) = &doc.gitfacet_cli_client_secret {
            body["gitfacet_cli_client_secret"] = secret.clone().into();
        }
        no_store(
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
    }

    /// Aptitude à servir : identité prête, josh prêt, locataires joignables ; avec un dépôt fixe
    /// (mono-locataire), durcissement vérifié et règles lisibles à la tête. Un succès est gardé
    /// `READY_TTL` tant que la tête vue par les requêtes ne change pas ; un échec n'est jamais
    /// gardé. Une seule sonde à la fois (SEC-15).
    async fn ready(&self) -> Response<Body> {
        let not_ready = |why: &str| text(StatusCode::SERVICE_UNAVAILABLE, why);
        if !self.gw.josh.is_ready().await {
            return not_ready("pas prêt");
        }
        let mut cache = self.limits.ready.lock().await;
        if let Some((at, key, head)) = cache.as_ref() {
            let seen = self.last_head.lock().unwrap().get(key);
            if at.elapsed() < READY_TTL && seen.as_deref().is_none_or(|s| s == head) {
                return text(StatusCode::OK, "ok");
            }
        }
        *cache = None;
        if !self.gw.identity.is_ready().await {
            return not_ready("fournisseur d'identité indisponible");
        }
        let resolution = match self.gw.tenants.probe().await {
            Ok(Some(r)) => r,
            Ok(None) => return text(StatusCode::OK, "ok"),
            Err(e) => {
                tracing::warn!("/ready : locataires indisponibles : {e:?}");
                return not_ready("locataires indisponibles");
            }
        };
        let lease = match self.gw.josh.lease(&resolution.tenant, JoshOp::Read).await {
            Ok(l) => l,
            Err(_) => return not_ready("pas prêt"),
        };
        let session = RepoSession {
            tenant: resolution.tenant,
            upstream: resolution.upstream,
            josh: lease,
        };
        if session.josh.hardening.load(Ordering::SeqCst) != JOSH_HARDENED {
            return not_ready("pas prêt");
        }
        let head = match self.current_head(&session).await {
            Ok(h) => h,
            Err(_) => return not_ready("règles indisponibles"),
        };
        if self.gw.policy.rules_at(&session, &head).await.is_ok() {
            *cache = Some((Instant::now(), session.cache_key(), head));
            text(StatusCode::OK, "ok")
        } else {
            not_ready("règles indisponibles")
        }
    }

    /// Tâche de fond de [`crate::serve`] : vérifie le durcissement de josh sur le dépôt fixe
    /// (`tenants.probe()`), une sonde par seconde jusqu'au succès. Un josh non durci arrête le
    /// processus (code 2). Sans dépôt fixe : rien (vérification à la première utilisation).
    pub async fn hardening_probe(&self) {
        let mut warned = false;
        loop {
            let r = match self.gw.tenants.probe().await {
                Ok(None) => return,
                Ok(Some(res)) => match self.gw.josh.lease(&res.tenant, JoshOp::Read).await {
                    Ok(lease) => {
                        let session = RepoSession {
                            tenant: res.tenant,
                            upstream: res.upstream,
                            josh: lease,
                        };
                        match session.josh.hardening.load(Ordering::SeqCst) {
                            JOSH_HARDENED => Ok(()),
                            _ => self.check_josh(&session).await,
                        }
                    }
                    Err(JoshError::Unavailable(why)) if why.contains("non durci") => {
                        Err(PktError::NotHardened(why))
                    }
                    Err(e) => Err(PktError::Encoding(format!("{e:?}"))),
                },
                Err(e) => Err(PktError::Encoding(format!("{e:?}"))),
            };
            match r {
                Ok(()) => {
                    tracing::info!("josh-proxy durci : vérifié");
                    return;
                }
                Err(e @ PktError::NotHardened(_)) => {
                    tracing::error!("{e} ; la passerelle refuse de démarrer");
                    std::process::exit(2);
                }
                Err(e) => {
                    if !warned {
                        tracing::warn!(
                            "josh pas encore vérifié (nouvel essai chaque seconde) : {e}"
                        );
                        warned = true;
                    }
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            }
        }
    }

    /// Vérifie le durcissement du josh de `s` : lit l'annonce de la vue des droits à la tête et
    /// refuse les capacités d'un josh non durci. Écrit le résultat dans
    /// `s.josh.hardening` (un josh non durci coupe le service de ce josh).
    pub async fn check_josh(&self, s: &RepoSession) -> Result<(), PktError> {
        let head = self
            .gw
            .policy
            .head(s)
            .await
            .map_err(|e| PktError::Encoding(e.to_string()))?;
        let url = format!(
            "{}/info/refs?service=git-upload-pack",
            s.pinned_url(&head, acl::ACL_FILTER)
        );
        let mut out = self.gw.http.get(&url);
        if let Some(auth) = &s.upstream.authorization {
            out = out.header("authorization", auth.as_str());
        }
        let resp = out
            .send()
            .await
            .map_err(|e| PktError::Encoding(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(PktError::Encoding(format!(
                "josh a répondu {}",
                resp.status()
            )));
        }
        let body = resp
            .bytes()
            .await
            .map_err(|e| PktError::Encoding(e.to_string()))?;
        let r = pktline::rewrite_advertisement(&body, &head, &s.tenant.branch).map(|_| ());
        josh_checked(s, &r);
        r
    }

    /// Réponse à une erreur de lecture des règles. Refus de l'amont (401/403 de josh) : 502 et
    /// le résolveur de locataires est prévenu (jamais 401 : git effacerait le jeton).
    pub(crate) async fn rules_failure(
        &self,
        s: &RepoSession,
        user: &str,
        e: &RulesError,
    ) -> Response<Body> {
        match e {
            RulesError::UpstreamDenied(code) => {
                self.upstream_read_denied(s, user, *code).await;
                bad_gateway()
            }
            _ => {
                tracing::error!(%user, tenant = %s.tenant.id, "{e}");
                unavailable()
            }
        }
    }

    /// L'amont refuse une lecture avec l'accès fourni.
    pub(crate) async fn upstream_read_denied(&self, s: &RepoSession, user: &str, code: u16) {
        tracing::error!(
            %user, tenant = %s.tenant.id, repo = %s.tenant.repo, status = code,
            "ALERTE configuration amont : l'amont refuse la lecture avec l'accès de service"
        );
        self.gw.tenants.upstream_denied(&s.tenant).await;
    }

    pub(crate) async fn current_head(&self, s: &RepoSession) -> Result<String, Response<Body>> {
        match self.gw.policy.head(s).await {
            Ok(head) => {
                self.last_head
                    .lock()
                    .unwrap()
                    .insert(s.cache_key(), head.clone());
                Ok(head)
            }
            Err(e) => {
                if !matches!(e, RulesError::UpstreamDenied(_)) {
                    tracing::error!(tenant = %s.tenant.id, "tête de {} illisible : {e}", s.tenant.branch);
                }
                Err(self.rules_failure(s, "-", &e).await)
            }
        }
    }

    /// Filtre de `user` au commit `head` (coupure dans le temps comprise), ou la réponse de refus.
    pub(crate) async fn filter_at(
        &self,
        s: &RepoSession,
        user: &str,
        head: &str,
    ) -> Result<String, Response<Body>> {
        match self.gw.policy.view_at(s, head, user).await {
            Ok(Some(v)) => Ok(v.filter),
            Ok(None) => {
                tracing::info!(%user, %head, "aucun accès");
                Err(text(
                    StatusCode::FORBIDDEN,
                    "git-acl : aucun accès à ce dépôt",
                ))
            }
            Err(ViewError::Rules(e)) => Err(self.rules_failure(s, user, &e).await),
            Err(ViewError::Period(PeriodError::Compile(e))) => {
                tracing::error!(%user, %head, "compilation du filtre impossible : {e}");
                Err(text(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "git-acl : règles non compilables",
                ))
            }
            Err(ViewError::Period(e)) => {
                // Journal sans filtre ni chemin : la cause, le nombre de périodes, la longueur.
                tracing::error!(%user, %head, "vue indisponible : {e}");
                Err(text(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "git-acl : vue indisponible : prévenez un super-admin",
                ))
            }
            Err(e @ ViewError::NonLinear { .. }) => {
                tracing::error!(%user, %head, "{e}");
                Err(text(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "git-acl : historique non linéaire sur main : coupure dans le temps non sûre",
                ))
            }
        }
    }

    /// `GET info/refs` : tête H, règles de H, filtre, annonce de la vue de H, réécrite.
    async fn advertise(&self, s: &RepoSession, user: &str) -> Response<Body> {
        let head = match self.current_head(s).await {
            Ok(h) => h,
            Err(r) => return r,
        };
        let filter = match self.filter_at(s, user, &head).await {
            Ok(f) => f,
            Err(r) => return r,
        };
        tracing::info!(%user, tenant = %s.tenant.id, %head, filter_len = filter.len(), filter_sha = %filter_id(&filter), rest = %"info/refs", "fetch");
        tracing::debug!(%user, %head, %filter, "fetch : filtre");
        let adv = match self.pinned_advertisement(s, user, &head, &filter).await {
            Ok(a) => a,
            Err(r) => return r,
        };
        if let Some(tip) = &adv.tip {
            self.remember(s, user, tip, &head);
        }
        no_store(
            Response::builder()
                .status(StatusCode::OK)
                .header(
                    header::CONTENT_TYPE,
                    "application/x-git-upload-pack-advertisement",
                )
                .body(Body::from(adv.body))
                .unwrap(),
        )
    }

    /// Annonce de la vue `filter` au commit `head` lue chez josh, réécrite et contrôlée
    /// (durcissement de josh compris).
    pub(crate) async fn pinned_advertisement(
        &self,
        s: &RepoSession,
        user: &str,
        head: &str,
        filter: &str,
    ) -> Result<pktline::Advertisement, Response<Body>> {
        let url = format!(
            "{}/info/refs?service=git-upload-pack",
            s.pinned_url(head, filter)
        );
        let mut out = self.gw.http.get(&url);
        if let Some(auth) = &s.upstream.authorization {
            out = out.header("authorization", auth.as_str());
        }
        let resp = match out.send().await {
            Ok(r) => r,
            Err(e) => {
                tracing::error!(%user, "josh-proxy injoignable : {e:#}");
                return Err(bad_gateway());
            }
        };
        let status = resp.status();
        if matches!(status.as_u16(), 401 | 403) {
            self.upstream_read_denied(s, user, status.as_u16()).await;
            return Err(bad_gateway());
        }
        let encoding = resp
            .headers()
            .get(header::CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let raw = match resp.bytes().await {
            Ok(b) => b,
            Err(e) => {
                tracing::error!(%user, "annonce de josh interrompue : {e:#}");
                return Err(bad_gateway());
            }
        };
        if !status.is_success() {
            tracing::error!(%user, %head, %status, "josh refuse l'annonce : {}",
                loggable(&String::from_utf8_lossy(&raw), 300));
            return Err(bad_gateway());
        }
        let rewritten = pktline::decode_body(&raw, encoding.as_deref(), MAX_ADVERTISEMENT)
            .and_then(|b| pktline::rewrite_advertisement(&b, head, &s.tenant.branch));
        josh_checked(s, &rewritten.as_ref().map(|_| ()).map_err(Clone::clone));
        match rewritten {
            Ok(a) => Ok(a),
            Err(e @ PktError::NotHardened(_)) => {
                tracing::error!(%user, "{e}");
                Err(unavailable())
            }
            Err(e) => {
                tracing::error!(%user, %head, "annonce de josh refusée : {e}");
                Err(bad_gateway())
            }
        }
    }

    /// `POST git-upload-pack` : servi au commit H auquel l'identifiant demandé a été annoncé à
    /// cette identité ; à défaut, à la tête actuelle. Dans les deux cas, le filtre vient des
    /// règles du même H que l'adresse épinglée. La session vit jusqu'à la fin du corps.
    async fn upload(&self, s: RepoSession, user: &str, req: Request<Body>) -> Response<Body> {
        let (parts, body) = req.into_parts();
        let raw = match tokio::time::timeout(
            UPLOAD_BODY_WAIT,
            axum::body::to_bytes(body, MAX_REQUEST_BODY),
        )
        .await
        {
            Ok(Ok(b)) => b,
            Err(_) => return text(StatusCode::REQUEST_TIMEOUT, "git-acl : demande trop lente"),
            Ok(Err(_)) => {
                return text(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "git-acl : demande trop volumineuse",
                )
            }
        };
        let encoding = parts
            .headers
            .get(header::CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok());
        let plain = match pktline::decode_body(&raw, encoding, MAX_REQUEST_BODY) {
            Ok(b) => b,
            Err(e) => {
                tracing::info!(%user, "demande d'objets illisible : {e}");
                return text(StatusCode::BAD_REQUEST, "git-acl : demande illisible");
            }
        };
        let wants = match pktline::parse_upload_request(&plain) {
            Ok(UploadRequest::V0 { wants }) => wants,
            Ok(UploadRequest::V2) => {
                return text(
                    StatusCode::BAD_REQUEST,
                    "git-acl : protocole v2 non annoncé, utiliser v0",
                )
            }
            Err(e) => {
                tracing::info!(%user, "demande d'objets illisible : {e}");
                return text(StatusCode::BAD_REQUEST, "git-acl : demande illisible");
            }
        };

        // Chaque `want` doit être la pointe de la vue annoncée à cette identité dans ce dépôt :
        // en HTTP (sans état), git upload-pack chez josh sert tout objet atteignable depuis ses
        // références internes, vues non filtrées comprises (SEC-01, mesuré par T-SHA-02).
        let announced = wants
            .first()
            .and_then(|w| self.announced_head(&s, user, w))
            .filter(|h| {
                wants
                    .iter()
                    .all(|w| self.announced_head(&s, user, w).as_ref() == Some(h))
            });
        let (head, pinned, filter) = match announced {
            Some(h) => match self.filter_at(&s, user, &h).await {
                Ok(f) => (h, "annonce", f),
                Err(r) => return r,
            },
            None => {
                let head = match self.current_head(&s).await {
                    Ok(h) => h,
                    Err(r) => return r,
                };
                let filter = match self.filter_at(&s, user, &head).await {
                    Ok(f) => f,
                    Err(r) => return r,
                };
                let adv = match self.pinned_advertisement(&s, user, &head, &filter).await {
                    Ok(a) => a,
                    Err(r) => return r,
                };
                match &adv.tip {
                    Some(tip) if wants.iter().all(|w| w == tip) => {
                        self.remember(&s, user, tip, &head);
                        (head, "tête", filter)
                    }
                    _ => {
                        tracing::warn!(%user, wants = wants.len(), "demande d'objets non annoncés refusée");
                        return text(StatusCode::FORBIDDEN, "git-acl : objet non annoncé");
                    }
                }
            }
        };
        let url = format!("{}/git-upload-pack", s.pinned_url(&head, &filter));
        tracing::info!(%user, tenant = %s.tenant.id, %head, filter_len = filter.len(), filter_sha = %filter_id(&filter), rest = %"git-upload-pack", commit = %pinned, "fetch");
        tracing::debug!(%user, %head, %filter, "fetch : filtre");

        let mut out = self.gw.http.post(&url);
        for name in REQUEST_HEADERS {
            for v in parts.headers.get_all(*name) {
                out = out.header(*name, v.as_bytes());
            }
        }
        if let Some(auth) = &s.upstream.authorization {
            out = out.header("authorization", auth.as_str());
        }
        let resp = match out.body(plain).send().await {
            Ok(r) => r,
            Err(e) => {
                tracing::error!(%user, "josh-proxy injoignable : {e:#}");
                return bad_gateway();
            }
        };
        if resp.status() != reqwest::StatusCode::OK {
            let status = resp.status();
            if matches!(status.as_u16(), 401 | 403) {
                self.upstream_read_denied(&s, user, status.as_u16()).await;
                return bad_gateway();
            }
            let body = resp.bytes().await.unwrap_or_default();
            tracing::error!(%user, %head, %status, "josh refuse la demande d'objets : {}",
                loggable(&String::from_utf8_lossy(&body), 300));
            return bad_gateway();
        }
        let mut builder = Response::builder().status(resp.status().as_u16());
        for name in RESPONSE_HEADERS {
            for v in resp.headers().get_all(*name) {
                builder = builder.header(HeaderName::from_static(name), v.as_bytes());
            }
        }
        let stream = HoldSession {
            inner: Box::pin(resp.bytes_stream()),
            _session: s,
        };
        no_store(builder.body(Body::from_stream(stream)).unwrap())
    }
}

/// Note le résultat du contrôle des capacités de josh dans la session. Un josh non durci coupe
/// le service de ce josh.
fn josh_checked(s: &RepoSession, r: &Result<(), PktError>) {
    match r {
        Ok(()) => {
            let _ = s.josh.hardening.compare_exchange(
                JOSH_UNKNOWN,
                JOSH_HARDENED,
                Ordering::SeqCst,
                Ordering::SeqCst,
            );
        }
        Err(e @ PktError::NotHardened(_)) => {
            if s.josh.hardening.swap(JOSH_UNSAFE, Ordering::SeqCst) != JOSH_UNSAFE {
                tracing::error!("{e} ; service coupé");
            }
        }
        Err(_) => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize};
    use std::sync::Arc;

    use gitacl_core::{
        AclStore, AuthenticatedIdentity, MaintenanceConfig, PackMaintenance,
        ProtectedResourceMetadata, Resolution, TenantContext, UpstreamAccess,
    };

    use crate::pktline::{push_data, push_flush};
    use crate::{GatewayConfig, StaticJosh};

    const REPO: &str = "private/depot";
    const H1: &str = "1111111111111111111111111111111111111111";
    const H2: &str = "2222222222222222222222222222222222222222";
    const HBAD: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const CAPS: &str = "multi_ack thin-pack side-band side-band-64k ofs-delta shallow no-done";

    #[test]
    fn duplicate_service_is_not_routed() {
        let q = Some("service=git-upload-pack&service=git-receive-pack");
        assert_eq!(route(&Method::GET, "/info/refs", q), Route::NotFound);
    }

    #[test]
    fn routes() {
        let (get, post) = (Method::GET, Method::POST);
        let up = Some("service=git-upload-pack");
        let rp = Some("service=git-receive-pack");
        assert_eq!(route(&get, "/info/refs", up), Route::Advertise);
        assert_eq!(route(&post, "/git-upload-pack", None), Route::Upload);
        assert_eq!(route(&get, "/info/refs", rp), Route::ReceiveAdvertise);
        assert_eq!(route(&post, "/git-receive-pack", None), Route::ReceivePack);
        assert_eq!(route(&get, "/info/refs", None), Route::NotFound);
        assert_eq!(route(&get, "/git-upload-pack", None), Route::NotFound);
        assert_eq!(route(&post, "/info/refs", up), Route::NotFound);
        // Filtre ou commit forgé par le client : refusé dès le chemin.
        for p in [
            "/etdej/git-acl-demo.git:/.git/info/refs",
            "/etdej/git-acl-demo.git@0123456789012345678901234567890123456789.git/info/refs",
            "/etdej/git-acl-demo.git/info/lfs",
            "/~/graphql/etdej/git-acl-demo.git/info/refs",
        ] {
            assert!(parse_git_path(p).is_none(), "{p}");
        }
    }

    fn auth(v: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(header::AUTHORIZATION, v.parse().unwrap());
        h
    }

    #[test]
    fn basic_auth_credentials() {
        let enc = |s: &str| {
            format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(s)
            )
        };
        let c = |u: &str, p: &str| Some((u.to_string(), p.to_string()));
        assert_eq!(basic_credentials(&auth(&enc("claire:x"))), c("claire", "x"));
        assert_eq!(basic_credentials(&auth(&enc("claire"))), c("claire", ""));
        assert_eq!(basic_credentials(&auth(&enc("x:a.b:c"))), c("x", "a.b:c"));
        assert_eq!(basic_credentials(&auth("Bearer abc")), None);
        assert_eq!(basic_credentials(&HeaderMap::new()), None);
    }

    // ---- Passerelle complète devant un faux josh (serveur HTTP local) et de faux modules.

    struct Src {
        head: Mutex<String>,
    }
    fn rules(rh: &str) -> Vec<(String, String)> {
        vec![
            (
                ".org/admins.yaml".into(),
                "version: 1\nadmins:\n  - etienne\n".into(),
            ),
            (
                ".org/groups/rh.yaml".into(),
                "version: 1\nmembers:\n  - claire\n".into(),
            ),
            (
                ".permissions".into(),
                "version: 2\ngrants:\n  \"@rh\": read\n".into(),
            ),
            ("rh/.permissions".into(), rh.into()),
        ]
    }
    impl PolicyStore for Src {
        async fn head(&self, _s: &RepoSession) -> anyhow::Result<String> {
            Ok(self.head.lock().unwrap().clone())
        }
        async fn rules_files(
            &self,
            _s: &RepoSession,
            head: &str,
        ) -> anyhow::Result<(String, Vec<(String, String)>)> {
            Ok(match head {
                H1 => (
                    "t1".into(),
                    rules("version: 2\ngrants:\n  \"@rh\": write\n"),
                ),
                H2 => (
                    "t2".into(),
                    rules("version: 2\ninherit: false\ngrants:\n  etienne: admin\n"),
                ),
                HBAD => ("tb".into(), rules("version: 2\nnope: 1\n")),
                _ => anyhow::bail!("inconnu"),
            })
        }
    }

    /// Identité de test : le nom d'utilisateur Basic ; mot de passe `refuse` → 401,
    /// `panne` → 503.
    #[derive(Default)]
    struct Who {
        discovery: Option<ProtectedResourceMetadata>,
    }
    impl IdentityProvider for Who {
        fn name(&self) -> &'static str {
            "test"
        }
        async fn identify(&self, user: &str, secret: &str) -> Verdict {
            match secret {
                "refuse" => Verdict::Refused("jeton refusé".into()),
                "panne" => Verdict::Unavailable("émetteur injoignable".into()),
                _ => Verdict::Person(AuthenticatedIdentity {
                    person: user.into(),
                    external_subject: format!("sub-{user}"),
                }),
            }
        }
        async fn is_ready(&self) -> bool {
            true
        }
        fn discovery(&self, origin: &str) -> Option<ProtectedResourceMetadata> {
            self.discovery.clone().map(|mut d| {
                d.resource = origin.to_string();
                d
            })
        }
    }

    /// Un seul dépôt, `private/depot` ; compte les appels.
    #[derive(Default)]
    struct One {
        resolved: AtomicUsize,
        denied: AtomicUsize,
    }
    fn resolution() -> Resolution {
        Resolution {
            tenant: TenantContext {
                id: "default".into(),
                repo: REPO.into(),
                branch: "main".into(),
            },
            upstream: UpstreamAccess::default(),
        }
    }
    impl TenantResolver for One {
        fn name(&self) -> &'static str {
            "test"
        }
        async fn resolve(
            &self,
            target: &RequestTarget<'_>,
            _identity: &AuthenticatedIdentity,
        ) -> Result<Resolution, TenantError> {
            self.resolved.fetch_add(1, Ordering::SeqCst);
            if target.repo_path.as_str() == REPO {
                Ok(resolution())
            } else {
                Err(TenantError::Unknown)
            }
        }
        async fn upstream_denied(&self, _tenant: &TenantContext) {
            self.denied.fetch_add(1, Ordering::SeqCst);
        }
        async fn probe(&self) -> Result<Option<Resolution>, TenantError> {
            Ok(Some(resolution()))
        }
    }

    type TestApp = App<One, Who, Src, StaticJosh>;

    /// Identifiant de la vue servie par le faux josh pour (commit, filtre).
    fn view_id(head: &str, filter: &str) -> String {
        let mut h = std::collections::hash_map::DefaultHasher::new();
        std::hash::Hash::hash(&(head, filter), &mut h);
        format!("{:040x}", std::hash::Hasher::finish(&h))
    }

    type Seen = Arc<Mutex<Vec<String>>>;

    /// Faux josh : annonce v0 d'une adresse épinglée (avec une étiquette et une autre branche
    /// en plus), et pour une demande d'objets renvoie la liste des `want` et l'adresse. `deny` :
    /// 403 à tout (l'amont refuse l'accès de service).
    async fn fake_josh(unsafe_caps: bool, deny: Arc<AtomicBool>) -> (String, Seen) {
        let seen: Seen = Arc::default();
        let s2 = seen.clone();
        let app = axum::Router::new().fallback(move |req: Request<Body>| {
            let seen = s2.clone();
            let deny = deny.clone();
            async move {
                let path = req.uri().path().to_string();
                seen.lock()
                    .unwrap()
                    .push(format!("{} {}", req.method(), path));
                if deny.load(Ordering::SeqCst) {
                    let mut r = Response::new(Body::from("remote: Permission denied SECRET-X"));
                    *r.status_mut() = StatusCode::FORBIDDEN;
                    return r;
                }
                let (repo_pin, rest) = path.split_once(".git/").unwrap();
                let at = repo_pin.split_once('@').unwrap().1;
                let (head, filter) = at.split_at(40);
                let filter = filter.trim_end_matches(".git");
                let v = view_id(head, filter);
                if rest == "info/refs" {
                    let extra = if unsafe_caps {
                        " allow-tip-sha1-in-want"
                    } else {
                        ""
                    };
                    let mut b = Vec::new();
                    push_data(&mut b, b"# service=git-upload-pack\n");
                    push_flush(&mut b);
                    push_data(
                        &mut b,
                        format!("{v} HEAD\0{CAPS}{extra} symref=HEAD:refs/heads/_{head}\n")
                            .as_bytes(),
                    );
                    push_data(&mut b, format!("{v} refs/heads/_{head}\n").as_bytes());
                    push_data(&mut b, format!("{v} refs/tags/v1\n").as_bytes());
                    push_flush(&mut b);
                    Response::new(Body::from(b))
                } else {
                    let body = axum::body::to_bytes(req.into_body(), 1 << 20)
                        .await
                        .unwrap();
                    let wants = match pktline::parse_upload_request(&body).unwrap() {
                        UploadRequest::V0 { wants } => wants.join(","),
                        UploadRequest::V2 => "v2".into(),
                    };
                    Response::new(Body::from(format!(
                        "pin={head} filter={filter} wants={wants}"
                    )))
                }
            }
        });
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        (format!("http://{addr}"), seen)
    }

    fn test_cfg() -> GatewayConfig {
        GatewayConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            state_dir: "/nonexistent".into(),
            public_url: None,
            max_file_bytes: crate::DEFAULT_MAX_FILE_BYTES,
            max_push_bytes: crate::DEFAULT_MAX_PUSH_BYTES,
            limits: Default::default(),
        }
    }

    async fn gateway_with(
        unsafe_caps: bool,
        who: Who,
        public_url: Option<&str>,
    ) -> (Arc<TestApp>, Seen, Arc<AtomicBool>) {
        let deny = Arc::new(AtomicBool::new(false));
        let (josh, seen) = fake_josh(unsafe_caps, deny.clone()).await;
        let mut cfg = test_cfg();
        cfg.public_url = public_url.map(str::to_string);
        let app = Arc::new(App::new(Gateway {
            cfg,
            tenants: One::default(),
            identity: who,
            policy: AclStore::with_source(Src {
                head: Mutex::new(H1.into()),
            }),
            josh: StaticJosh::new(
                josh,
                None,
                PackMaintenance::new(MaintenanceConfig::default()),
            ),
            http: reqwest::Client::new(),
        }));
        (app, seen, deny)
    }

    async fn gateway(unsafe_caps: bool) -> (Arc<TestApp>, Seen) {
        let (app, seen, _) = gateway_with(unsafe_caps, Who::default(), None).await;
        (app, seen)
    }

    async fn session(app: &TestApp) -> RepoSession {
        let r = resolution();
        RepoSession {
            josh: app.gw.josh.lease(&r.tenant, JoshOp::Read).await.unwrap(),
            tenant: r.tenant,
            upstream: r.upstream,
        }
    }

    async fn check(app: &TestApp) -> Result<(), PktError> {
        let s = session(app).await;
        app.check_josh(&s).await
    }

    fn set_head(app: &TestApp, h: &str) {
        *app.gw.policy.source().head.lock().unwrap() = h.into();
    }

    async fn filter(app: &TestApp, head: &str, user: &str) -> String {
        let s = session(app).await;
        app.gw
            .policy
            .rules_at(&s, head)
            .await
            .unwrap()
            .compile(user)
            .unwrap()
            .unwrap()
    }

    fn basic(user: &str) -> String {
        basic_with(user, "x")
    }

    fn basic_with(user: &str, secret: &str) -> String {
        format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(format!("{user}:{secret}"))
        )
    }

    async fn respond(app: &Arc<TestApp>, req: Request<Body>) -> Response<Body> {
        app.handle(req).await
    }

    async fn call(app: &Arc<TestApp>, req: Request<Body>) -> (StatusCode, Vec<u8>) {
        let r = respond(app, req).await;
        let st = r.status();
        (
            st,
            axum::body::to_bytes(r.into_body(), 1 << 20)
                .await
                .unwrap()
                .to_vec(),
        )
    }

    async fn info_refs(app: &Arc<TestApp>, user: &str) -> (StatusCode, Vec<u8>) {
        call(
            app,
            Request::get("/private/depot.git/info/refs?service=git-upload-pack")
                .header("authorization", basic(user))
                .header("git-protocol", "version=2")
                .body(Body::empty())
                .unwrap(),
        )
        .await
    }

    async fn upload_req(
        app: &Arc<TestApp>,
        user: &str,
        want: &str,
        gzip: bool,
    ) -> (StatusCode, String) {
        let mut b = Vec::new();
        push_data(&mut b, format!("want {want} side-band-64k\n").as_bytes());
        push_flush(&mut b);
        push_data(&mut b, b"done\n");
        let mut req = Request::post("/private/depot.git/git-upload-pack")
            .header("authorization", basic(user))
            .header("content-type", "application/x-git-upload-pack-request");
        if gzip {
            use std::io::Write;
            let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            e.write_all(&b).unwrap();
            b = e.finish().unwrap();
            req = req.header("content-encoding", "gzip");
        }
        let (st, body) = call(app, req.body(Body::from(b)).unwrap()).await;
        (st, String::from_utf8_lossy(&body).into_owned())
    }

    fn adv_refs(body: &[u8]) -> Vec<String> {
        pktline::parse(body)
            .unwrap()
            .into_iter()
            .filter_map(|p| match p {
                pktline::Pkt::Data(d) => {
                    let s = String::from_utf8_lossy(d).into_owned();
                    let s = s.split('\0').next().unwrap().trim_end().to_string();
                    s.split_once(' ').map(|(_, n)| n.to_string())
                }
                _ => None,
            })
            .collect()
    }

    fn get(uri: &str, authorization: Option<&str>) -> Request<Body> {
        let mut r = Request::get(uri);
        if let Some(a) = authorization {
            r = r.header("authorization", a);
        }
        r.body(Body::empty()).unwrap()
    }

    /// Statut, en-têtes et corps d'une réponse, pour comparer octet pour octet.
    async fn snapshot(r: Response<Body>) -> (StatusCode, Vec<(String, Vec<u8>)>, Vec<u8>) {
        let st = r.status();
        let mut h: Vec<(String, Vec<u8>)> = r
            .headers()
            .iter()
            .map(|(k, v)| (k.to_string(), v.as_bytes().to_vec()))
            .collect();
        h.sort();
        let b = axum::body::to_bytes(r.into_body(), 1 << 20)
            .await
            .unwrap()
            .to_vec();
        (st, h, b)
    }

    #[tokio::test]
    async fn anonymous_gets_401_whatever_the_repo_and_resolve_is_not_called() {
        let (app, _) = gateway(false).await;
        let mine = "/private/depot.git/info/refs?service=git-upload-pack";
        let other = "/autre/depot.git/info/refs?service=git-upload-pack";
        let a = snapshot(respond(&app, get(mine, None)).await).await;
        let b = snapshot(respond(&app, get(other, None)).await).await;
        // Jeton refusé : réponse identique, octet pour octet.
        let c =
            snapshot(respond(&app, get(other, Some(&basic_with("claire", "refuse")))).await).await;
        let d = snapshot(respond(&app, get(mine, Some("Bearer abc"))).await).await;
        assert_eq!(a.0, StatusCode::UNAUTHORIZED);
        assert_eq!(a, b);
        assert_eq!(a, c);
        assert_eq!(a, d);
        assert!(a
            .1
            .iter()
            .any(|(k, v)| k == "www-authenticate" && v == b"Basic realm=\"git-acl\""));
        assert_eq!(app.gw.tenants.resolved.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn identity_unavailable_is_503_without_challenge() {
        let (app, _) = gateway(false).await;
        let r = respond(
            &app,
            get(
                "/private/depot.git/info/refs?service=git-upload-pack",
                Some(&basic_with("claire", "panne")),
            ),
        )
        .await;
        assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(r.headers().get(header::WWW_AUTHENTICATE).is_none());
        assert_eq!(app.gw.tenants.resolved.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn unknown_repo_with_credentials_is_a_uniform_404() {
        let (app, seen) = gateway(false).await;
        let (st, body) = call(
            &app,
            get(
                "/autre/depot.git/info/refs?service=git-upload-pack",
                Some(&basic("claire")),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND);
        assert_eq!(body, format!("{UNKNOWN_REPO}\n").as_bytes());
        let (st, body2) = call(
            &app,
            Request::post("/Private/depot.git/git-receive-pack")
                .header("authorization", basic("etienne"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND);
        assert_eq!(body, body2);
        assert_eq!(app.gw.tenants.resolved.load(Ordering::SeqCst), 2);
        // josh n'est jamais appelé pour un dépôt inconnu.
        assert!(seen.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn malformed_path_or_route_is_404_before_identity() {
        let (app, seen) = gateway(false).await;
        for uri in [
            "/private/depot.git@1111111111111111111111111111111111111111.git/info/refs?service=git-upload-pack",
            "/private/depot.git:/rh.git/info/refs?service=git-upload-pack",
            "/private/%64epot.git/info/refs?service=git-upload-pack",
            "/private/depot.git/info/refs",
            "/private/depot.git/HEAD",
            "/",
        ] {
            for authz in [None, Some(basic("claire"))] {
                let (st, body) = call(&app, get(uri, authz.as_deref())).await;
                assert_eq!(st, StatusCode::NOT_FOUND, "{uri}");
                assert_eq!(body, format!("{NOT_FOUND}\n").as_bytes(), "{uri}");
            }
        }
        assert_eq!(app.gw.tenants.resolved.load(Ordering::SeqCst), 0);
        assert!(seen.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn every_response_is_private() {
        let (app, _) = gateway(false).await;
        check(&app).await.unwrap();
        for req in [
            get("/ready", None),
            get("/healthz", None),
            get("/nope", None),
            get("/private/depot.git/info/refs?service=git-upload-pack", None),
            get(
                "/autre/depot.git/info/refs?service=git-upload-pack",
                Some(&basic("claire")),
            ),
            get(
                "/private/depot.git/info/refs?service=git-upload-pack",
                Some(&basic("claire")),
            ),
            get(PROTECTED_RESOURCE_PATH, None),
        ] {
            let r = respond(&app, req).await;
            assert_eq!(
                r.headers().get(header::CACHE_CONTROL).unwrap(),
                "no-store, private"
            );
            assert_eq!(r.headers().get(header::VARY).unwrap(), "Authorization");
        }
    }

    #[tokio::test]
    async fn protected_resource_without_discovery_is_404() {
        let (app, _) = gateway(false).await;
        let (st, _) = call(&app, get(PROTECTED_RESOURCE_PATH, None)).await;
        assert_eq!(st, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn overlong_uri_is_414() {
        let (app, _) = gateway(false).await;
        let uri = format!("/private/depot.git/info/refs?service={}", "a".repeat(9000));
        let (st, _) = call(&app, get(&uri, None)).await;
        assert_eq!(st, StatusCode::URI_TOO_LONG);
    }

    #[tokio::test]
    async fn protected_resource_announces_identity_metadata_at_public_url_only() {
        let meta = ProtectedResourceMetadata {
            resource: String::new(),
            authorization_servers: vec!["https://clerk.acme.test".into()],
            gitfacet_cli_client_id: Some("gfct-cli".into()),
            gitfacet_cli_client_secret: None,
        };
        // Sans PUBLIC_URL : jamais d'adresse tirée de l'en-tête Host (SEC-13).
        let who = Who {
            discovery: Some(meta.clone()),
        };
        let (unset, _, _) = gateway_with(false, who, None).await;
        let req = Request::get(PROTECTED_RESOURCE_PATH)
            .header("host", "evil.example")
            .body(Body::empty())
            .unwrap();
        let (st, body) = call(&unset, req).await;
        assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
        assert!(!String::from_utf8_lossy(&body).contains("evil.example"));
        let who = Who {
            discovery: Some(meta),
        };
        let (app, _, _) = gateway_with(false, who, Some("https://git.acme.test")).await;
        let req = Request::get(PROTECTED_RESOURCE_PATH)
            .header("host", "evil.example")
            .body(Body::empty())
            .unwrap();
        let (st, body) = call(&app, req).await;
        assert_eq!(st, StatusCode::OK);
        let doc: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(doc["resource"], "https://git.acme.test");
        assert!(doc.get("bearer_methods_supported").is_none());
        assert_eq!(doc["authorization_servers"][0], "https://clerk.acme.test");
        assert_eq!(doc["gitfacet_cli_client_id"], "gfct-cli");
        assert!(doc.get("gitfacet_cli_client_secret").is_none());
    }

    #[tokio::test]
    async fn same_commit_for_rules_and_content_and_single_branch() {
        let (app, seen) = gateway(false).await;
        // Avant toute vérification de josh : la première requête la fait, avant de relayer.
        assert_eq!(app.gw.josh.hardening().load(Ordering::SeqCst), JOSH_UNKNOWN);
        assert_eq!(
            upload_req(&app, "claire", H1, false).await.0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            app.gw.josh.hardening().load(Ordering::SeqCst),
            JOSH_HARDENED
        );
        assert!(seen.lock().unwrap()[0].contains(acl::ACL_FILTER));

        let (st, body) = info_refs(&app, "claire").await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            adv_refs(&body),
            vec!["service=git-upload-pack", "HEAD", "refs/heads/main"]
        );
        let s = String::from_utf8_lossy(&body);
        assert!(
            s.contains("symref=HEAD:refs/heads/main")
                && !s.contains("_1111")
                && !s.contains("tags")
        );
        // Annonce et règles lues au même commit H1 (claire lit rh/ à H1).
        let f1 = filter(&app, H1, "claire").await;
        let tip1 = view_id(H1, &f1);
        assert!(s.contains(&tip1));
        assert!(seen
            .lock()
            .unwrap()
            .iter()
            .any(|u| u.contains(&format!("depot.git@{H1}{f1}.git/info/refs"))));

        // main avance (H2 ferme rh/ à claire) entre l'annonce et la demande d'objets :
        // la demande du tip annoncé est servie à H1, avec les règles de H1.
        set_head(&app, H2);
        let (st, out) = upload_req(&app, "claire", &tip1, true).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(out, format!("pin={H1} filter={f1} wants={tip1}"));

        // Une demande qui ne correspond à aucune annonce part à la tête actuelle H2, avec les
        // règles de H2 : jamais le filtre de H1 sur le contenu de H2.
        let f2 = filter(&app, H2, "claire").await;
        assert_ne!(f1, f2);
        let tip2 = view_id(H2, &f2);
        let (st, out) = upload_req(&app, "claire", &tip2, false).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(out, format!("pin={H2} filter={f2} wants={tip2}"));

        // Un identifiant qui n'est pas la pointe annoncée (commit non filtré, objet caché) est
        // refusé : josh servirait tout objet atteignable depuis ses références internes.
        let (st, _) = upload_req(&app, "claire", H2, false).await;
        assert_eq!(st, StatusCode::FORBIDDEN);

        // L'annonce faite à claire ne sert pas à une autre identité : table rangée par identité.
        let (st, _) = upload_req(&app, "etienne", &tip1, false).await;
        assert_eq!(st, StatusCode::FORBIDDEN);

        // Nouvelle annonce : elle suit H2.
        let (_, body) = info_refs(&app, "claire").await;
        assert!(String::from_utf8_lossy(&body).contains(&view_id(H2, &f2)));
        assert!(seen
            .lock()
            .unwrap()
            .iter()
            .all(|u| u.contains("depot.git@")));
    }

    #[tokio::test]
    async fn invalid_rules_at_head_give_503_to_everyone_then_recover() {
        let (app, _) = gateway(false).await;
        check(&app).await.unwrap();
        let ready = || async { call(&app, get("/ready", None)).await.0 };
        assert_eq!(ready().await, StatusCode::OK);
        assert_eq!(info_refs(&app, "claire").await.0, StatusCode::OK);
        set_head(&app, HBAD);
        for who in ["claire", "etienne", "mallory"] {
            assert_eq!(
                info_refs(&app, who).await.0,
                StatusCode::SERVICE_UNAVAILABLE,
                "{who}"
            );
        }
        assert_eq!(
            upload_req(&app, "etienne", HBAD, false).await.0,
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(ready().await, StatusCode::SERVICE_UNAVAILABLE);
        set_head(&app, H2);
        assert_eq!(ready().await, StatusCode::OK);
        assert_eq!(info_refs(&app, "etienne").await.0, StatusCode::OK);
    }

    #[tokio::test]
    async fn unhardened_josh_is_refused() {
        // Première requête sans vérification préalable : vérifiée sur place, refusée.
        let (fresh, _) = gateway(true).await;
        assert_eq!(
            info_refs(&fresh, "etienne").await.0,
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            fresh.gw.josh.hardening().load(Ordering::SeqCst),
            JOSH_UNSAFE
        );

        let (app, _) = gateway(true).await;
        assert!(matches!(check(&app).await, Err(PktError::NotHardened(_))));
        assert_eq!(
            info_refs(&app, "etienne").await.0,
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            upload_req(&app, "etienne", H1, false).await.0,
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            call(&app, get("/ready", None)).await.0,
            StatusCode::SERVICE_UNAVAILABLE
        );
    }

    #[tokio::test]
    async fn upstream_read_denial_is_502_and_tenants_are_told() {
        let (app, _, deny) = gateway_with(false, Who::default(), None).await;
        check(&app).await.unwrap();
        deny.store(true, Ordering::SeqCst);
        let r = respond(
            &app,
            get(
                "/private/depot.git/info/refs?service=git-upload-pack",
                Some(&basic("claire")),
            ),
        )
        .await;
        assert_eq!(r.status(), StatusCode::BAD_GATEWAY);
        assert!(r.headers().get(header::WWW_AUTHENTICATE).is_none());
        let body = axum::body::to_bytes(r.into_body(), 1 << 20).await.unwrap();
        assert!(!String::from_utf8_lossy(&body).contains("SECRET"));
        assert_eq!(app.gw.tenants.denied.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn v2_command_is_refused() {
        let (app, seen) = gateway(false).await;
        check(&app).await.unwrap();
        let n = seen.lock().unwrap().len();
        let mut b = Vec::new();
        push_data(&mut b, b"command=ls-refs\n");
        b.extend_from_slice(b"0001");
        push_data(&mut b, b"ref-prefix refs/tags/\n");
        push_flush(&mut b);
        let (st, _) = call(
            &app,
            Request::post("/private/depot.git/git-upload-pack")
                .header("authorization", basic("etienne"))
                .header("git-protocol", "version=2")
                .body(Body::from(b))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert_eq!(seen.lock().unwrap().len(), n);
    }

    #[tokio::test]
    async fn announced_table_is_per_repo_identity_and_bounded_in_time() {
        let (app, _) = gateway(false).await;
        let s = session(&app).await;
        app.remember(&s, "claire", "aa", H1);
        assert_eq!(app.announced_head(&s, "claire", "aa").as_deref(), Some(H1));
        assert_eq!(app.announced_head(&s, "bob", "aa"), None);
        // Autre dépôt (autre espace de travail) : rien.
        let other = RepoSession {
            tenant: TenantContext {
                id: "autre".into(),
                repo: REPO.into(),
                branch: "main".into(),
            },
            upstream: UpstreamAccess::default(),
            josh: app
                .gw
                .josh
                .lease(&resolution().tenant, JoshOp::Read)
                .await
                .unwrap(),
        };
        assert_eq!(app.announced_head(&other, "claire", "aa"), None);
        app.announced.lock().unwrap().insert(
            (s.cache_key(), "claire".into(), "old".into()),
            (
                H1.into(),
                Instant::now() - ANNOUNCE_RETENTION - Duration::from_secs(1),
            ),
        );
        assert_eq!(app.announced_head(&s, "claire", "old"), None);
    }
}
