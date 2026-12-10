//! Envoi (push) : contrôle complet par la passerelle, puis écriture par josh.
//!
//! `GET info/refs?service=git-receive-pack` annonce la seule branche servie, à l'identifiant de
//! la vue de l'identité au commit H (sans options de push). `POST git-receive-pack` :
//!
//! 1. taille, lecture des commandes ; refus des options de push, de toute référence autre que
//!    la branche servie et de sa suppression (`branche`) ;
//! 2. lecture de H, des règles de H, de la vue de l'identité à H, de tous les chemins amont à H
//!    et des fichiers de droits de H ;
//! 3. dépôt nu temporaire (`state_dir/pushes/`, mode 0700, supprimé à la fin) ;
//! 4. récupération de la vue épinglée sur H (base V) ;
//! 5. ancien identifiant annoncé par le client = V, sinon `avance-rapide` ;
//! 6. lecture du paquet reçu (`git index-pack`) ;
//! 7. le nouveau commit descend de V (`avance-rapide`), un seul parent par commit (`fusion`) ;
//! 8. changements de chaque nouveau commit, du plus ancien au plus récent, contrôlés par
//!    `acl::push_policy::check_push` (tout ou rien) ;
//! 9. écriture : chaque commit est rejoué sur l'arbre complet de H (mêmes auteur, dates et
//!    message ; premier parent H), puis transmis à josh par son adresse sans filtre épinglée sur
//!    H, identifiants de service passés par l'environnement, jamais d'option de push. L'amont
//!    n'accepte qu'une avance rapide : si `main` a bougé depuis H, rien n'est écrit. (Poussé dans
//!    la vue filtrée, josh rattacherait le commit au plus ancien commit amont de même vue, et
//!    tout push suivant un commit invisible pour l'identité échouerait.)
//! 10. relecture de la tête : succès si le commit poussé est la vue de l'identité à la nouvelle
//!     tête ; sinon `amont` (jamais le message de josh ou de l'amont), avec une explication
//!     choisie par `acl::push_policy::classify_upstream_failure` (#23) : conflit, droits du jeton
//!     de service, règle de l'amont ou cause inconnue.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use acl::push_policy::{
    check_push, classify_upstream_failure, needs_text, render_refusals, Change, Code, Entry,
    PushCommit, PushContext, Refusal, UpstreamFailure, MAX_RIGHTS_FILE_BYTES, MODE_GITLINK,
};
use anyhow::{bail, Context, Result};
use axum::body::Body;
use axum::http::{header, Request, Response, StatusCode};
use gitacl_core::gitcmd::{self, Input};
use gitacl_core::{
    mask_credentials, private_dir, IdentityProvider, JoshRuntime, PolicyStore, RepoSession, Secret,
    TenantResolver,
};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

use crate::pktline;
use crate::proxy::{bad_gateway, no_store, text, App};

/// Filtre josh neutre : le dépôt amont tel quel.
const UNFILTERED: &str = ":/";
const ZERO_ID: &str = "0000000000000000000000000000000000000000";
/// Marge pour les commandes au-delà de la taille maximale du paquet.
const COMMANDS_SLACK: usize = 1 << 20;
/// Motif de `ng` affiché par git (`! [remote rejected] main -> main (…)`).
const NG_REASON: &str = "refusé par git-acl";

impl<T, I, P, J> App<T, I, P, J>
where
    T: TenantResolver,
    I: IdentityProvider,
    P: PolicyStore,
    J: JoshRuntime,
{
    /// `GET info/refs?service=git-receive-pack`.
    pub(crate) async fn receive_advertise(&self, s: &RepoSession, user: &str) -> Response<Body> {
        let head = match self.current_head(s).await {
            Ok(h) => h,
            Err(r) => return r,
        };
        let filter = match self.filter_at(s, user, &head).await {
            Ok(f) => f,
            Err(r) => return r,
        };
        let adv = match self.pinned_advertisement(s, user, &head, &filter).await {
            Ok(a) => a,
            Err(r) => return r,
        };
        tracing::info!(%user, tenant = %s.tenant.id, %head, rest = %"info/refs", "push : annonce");
        no_store(
            Response::builder()
                .status(StatusCode::OK)
                .header(
                    header::CONTENT_TYPE,
                    "application/x-git-receive-pack-advertisement",
                )
                .body(Body::from(pktline::build_receive_advertisement(
                    &s.tenant.branch,
                    adv.tip.as_deref(),
                )))
                .unwrap(),
        )
    }

    /// `POST git-receive-pack`.
    pub(crate) async fn receive(
        &self,
        s: &RepoSession,
        user: &str,
        req: Request<Body>,
    ) -> Response<Body> {
        let app = self;
        let branch_ref = format!("refs/heads/{}", s.tenant.branch);
        let limit = app
            .gw
            .cfg
            .max_push_bytes
            .saturating_add(COMMANDS_SLACK as u64);
        let (parts, body) = req.into_parts();
        // (a) Taille annoncée, avant toute lecture.
        let declared = parts
            .headers
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse::<u64>().ok());
        if declared.is_some_and(|n| n > limit) {
            tracing::info!(%user, "push trop gros (taille annoncée)");
            return too_big(&branch_ref);
        }
        let gzip = match parts
            .headers
            .get(header::CONTENT_ENCODING)
            .map(|v| v.to_str().unwrap_or("?").trim().to_ascii_lowercase())
            .as_deref()
        {
            None | Some("") | Some("identity") => false,
            Some("gzip") | Some("x-gzip") => true,
            Some(_) => return text(StatusCode::BAD_REQUEST, "git-acl : demande illisible"),
        };
        // (b) Droits d'écriture à H, avant de lire le corps.
        let head = match app.current_head(s).await {
            Ok(h) => h,
            Err(r) => return r,
        };
        let may_write = match app.gw.policy.rules_at(s, &head).await {
            Ok(acl) => acl.may_write_somewhere(user),
            Err(e) => return app.rules_failure(s, user, &e).await,
        };
        // (c) Permis de traitement, sans attente.
        let Some(_permit) = app.limits.try_push() else {
            tracing::info!(%user, "push refusé : trop de pushs en cours");
            let mut r = text(
                StatusCode::SERVICE_UNAVAILABLE,
                "git-acl : trop de pushs en cours, réessayez",
            );
            r.headers_mut()
                .insert(header::RETRY_AFTER, "5".parse().unwrap());
            return r;
        };
        let work = match Work::new(&app.gw.cfg.state_dir, upstream_secret(s)).await {
            Ok(w) => w,
            Err(e) => {
                tracing::error!(%user, "push impossible : {e:#}");
                return bad_gateway();
            }
        };
        let cap = if may_write {
            limit
        } else {
            limit.min(NO_WRITE_BODY_CAP)
        };
        let refuse_no_write = |branch_ref: &str| {
            text(
                StatusCode::FORBIDDEN,
                &Refusal::new(branch_ref, Code::NonAutorise).line(),
            )
        };
        let raw_path = work.dir.join("incoming");
        match read_body_to_file(body, &raw_path, cap).await {
            Ok(()) => {}
            Err(BodyError::TooBig) if !may_write => {
                tracing::info!(%user, "push refusé : aucun droit d'écriture (corps non lu)");
                return refuse_no_write(&branch_ref);
            }
            Err(BodyError::TooBig) => {
                tracing::info!(%user, "push trop gros");
                return too_big(&branch_ref);
            }
            Err(BodyError::Io(e)) => {
                tracing::info!(%user, "push interrompu : {e}");
                return text(StatusCode::BAD_REQUEST, "git-acl : demande illisible");
            }
        }
        let plain_path = if gzip {
            let plain = work.dir.join("incoming.plain");
            let (src, dst) = (raw_path.clone(), plain.clone());
            match tokio::task::spawn_blocking(move || gunzip_file(&src, &dst, cap)).await {
                Ok(Ok(())) => {}
                Ok(Err(BodyError::TooBig)) if !may_write => return refuse_no_write(&branch_ref),
                Ok(Err(BodyError::TooBig)) => return too_big(&branch_ref),
                Ok(Err(BodyError::Io(e))) => {
                    tracing::info!(%user, "push illisible : {e}");
                    return text(StatusCode::BAD_REQUEST, "git-acl : demande illisible");
                }
                Err(e) => {
                    tracing::error!(%user, "décompression impossible : {e}");
                    return bad_gateway();
                }
            }
            let _ = std::fs::remove_file(&raw_path);
            plain
        } else {
            raw_path
        };
        let total = match std::fs::metadata(&plain_path) {
            Ok(m) => m.len(),
            Err(e) => {
                tracing::error!(%user, "corps du push illisible : {e}");
                return bad_gateway();
            }
        };
        let head_bytes = match read_head(&plain_path, COMMANDS_SLACK) {
            Ok(b) => b,
            Err(e) => {
                tracing::error!(%user, "corps du push illisible : {e}");
                return bad_gateway();
            }
        };
        if head_bytes.as_slice() == b"0000" && total == 4 {
            // Sonde de git avant un gros envoi (corps « 0000 ») : vérifie seulement l'accès.
            return no_store(
                Response::builder()
                    .status(StatusCode::OK)
                    .header(
                        header::CONTENT_TYPE,
                        "application/x-git-receive-pack-result",
                    )
                    .body(Body::empty())
                    .unwrap(),
            );
        }
        let request = match pktline::parse_receive_request(&head_bytes) {
            Ok(r) => r,
            Err(e) => {
                tracing::info!(%user, "push illisible : {e}");
                return text(StatusCode::BAD_REQUEST, "git-acl : demande illisible");
            }
        };
        let offset = (head_bytes.len() - request.pack.len()) as u64;
        let pack = PackFile {
            path: plain_path,
            offset,
            len: total - offset,
        };
        let outcome = Outcome {
            sideband: request.has_cap("side-band-64k"),
            report: request.has_cap("report-status"),
            refs: request.commands.iter().map(|c| c.name.clone()).collect(),
        };
        if pack.len > app.gw.cfg.max_push_bytes {
            let refs: Vec<Refusal> = request
                .commands
                .iter()
                .map(|c| Refusal::new(c.name.clone(), Code::PushTropGros))
                .collect();
            return outcome.respond(&refs);
        }

        // 1. Commandes.
        let mut refusals = Vec::new();
        for c in &request.commands {
            if request.push_options || c.name != branch_ref || c.is_delete() {
                refusals.push(Refusal::new(c.name.clone(), Code::Branche));
            }
        }
        if request.shallow && refusals.is_empty() {
            refusals.push(Refusal::new(branch_ref.clone(), Code::AvanceRapide));
        }
        if !refusals.is_empty() {
            tracing::info!(%user, "push refusé : {}", codes(&refusals));
            return outcome.respond(&refusals);
        }
        let command = request.commands[0].clone();
        if request.commands.len() != 1 {
            // Deux commandes sur la même référence.
            return outcome.respond(&[Refusal::new(branch_ref, Code::Branche)]);
        }
        // Limite par espace de travail et identité (SEC-10, SEC-15), comptée avant tout travail git.
        if !app
            .limits
            .allow_push(&format!("{}\u{0}{user}", s.tenant.id))
        {
            tracing::info!(%user, "push refusé : limite de débit");
            return outcome.respond(&[Refusal::with(branch_ref, Code::Debit, TOO_MANY)]);
        }

        match app.run_push(s, user, &command, work, &pack).await {
            Ok(Verdict::Accepted { head, new }) => {
                tracing::info!(%user, tenant = %s.tenant.id, base = %head, commit = %new, "push accepté");
                outcome.respond(&[])
            }
            Ok(Verdict::Refused(r)) => {
                tracing::info!(%user, "push refusé : {}", codes(&r));
                outcome.respond(&r)
            }
            Ok(Verdict::Http(resp)) => resp,
            Err(e) => {
                tracing::error!(%user, "push impossible : {e:#}");
                bad_gateway()
            }
        }
    }

    async fn run_push(
        &self,
        s: &RepoSession,
        user: &str,
        cmd: &pktline::RefCommand,
        work: Work,
        pack: &PackFile,
    ) -> Result<Verdict> {
        let app = self;
        let branch_ref = cmd.name.clone();
        let refuse = |code: Code| {
            Ok(Verdict::Refused(vec![Refusal::new(
                branch_ref.clone(),
                code,
            )]))
        };

        // 2. Commit de base H, règles, vue, chemins amont, fichiers de droits.
        let head = match app.current_head(s).await {
            Ok(h) => h,
            Err(r) => return Ok(Verdict::Http(r)),
        };
        let acl = match app.gw.policy.rules_at(s, &head).await {
            Ok(a) => a,
            Err(e) => return Ok(Verdict::Http(app.rules_failure(s, user, &e).await)),
        };
        let filter = match app.filter_at(s, user, &head).await {
            Ok(f) => f,
            Err(r) => return Ok(Verdict::Http(r)),
        };
        let upstream_paths = match app.gw.policy.all_paths_at(s, &head).await {
            Ok(p) => p,
            Err(e) => return Ok(Verdict::Http(app.rules_failure(s, user, &e).await)),
        };
        let base_rights = match app.gw.policy.rights_files_at(s, &head).await {
            Ok(f) => f,
            Err(e) => return Ok(Verdict::Http(app.rules_failure(s, user, &e).await)),
        };

        // 3. Dépôt temporaire (créé avant la lecture du corps) : vue de l'identité et objets
        // poussés seulement, jamais H non filtré.
        let pinned = git_url(&s.pinned_url(&head, &filter));

        // 4. Vue de l'identité à H.
        let adv = match app.pinned_advertisement(s, user, &head, &filter).await {
            Ok(a) => a,
            Err(r) => return Ok(Verdict::Http(r)),
        };
        let base = adv.tip.clone();
        if let Some(v) = &base {
            let refspec = format!("+refs/heads/_{head}:refs/heads/base");
            work.run(&[
                "fetch",
                "--quiet",
                "--no-tags",
                "--no-write-fetch-head",
                &pinned,
                &refspec,
            ])
            .await
            .context("récupération de la vue épinglée")?;
            let got = work.run(&["rev-parse", "refs/heads/base"]).await?;
            if got.trim() != v {
                bail!("vue récupérée {} différente de l'annonce {v}", got.trim());
            }
        }

        // 5. Ancien identifiant = vue à H.
        let expected_old = base.clone().unwrap_or_else(|| ZERO_ID.to_string());
        if cmd.old != expected_old {
            return refuse(Code::AvanceRapide);
        }

        // 6. Paquet reçu : objets valides (`--strict`), taille bornée, puis tout ce que le nouveau
        // commit référence doit être présent (SEC-03).
        let bad_pack = || {
            Ok(Verdict::Refused(vec![Refusal::with(
                branch_ref.clone(),
                Code::Format,
                BAD_PACK,
            )]))
        };
        if pack.len > 0 {
            if let Err(e) = work.index_pack(pack, app.gw.cfg.max_push_bytes).await {
                tracing::info!(%user, "paquet refusé : {e:#}");
                return bad_pack();
            }
        }
        if work.object_type(&cmd.new).await.as_deref() != Some("commit") {
            return refuse(Code::AvanceRapide);
        }
        if !work.is_complete(&cmd.new, base.as_deref()).await? {
            tracing::info!(%user, "paquet refusé : objets manquants");
            return bad_pack();
        }

        // 7. Descendance et historique linéaire.
        if let Some(v) = &base {
            if !work.is_ancestor(v, &cmd.new).await? {
                return refuse(Code::AvanceRapide);
            }
        }
        let mut list = vec![
            "rev-list",
            "--reverse",
            "--topo-order",
            "--parents",
            cmd.new.as_str(),
        ];
        let not_base;
        if let Some(v) = &base {
            not_base = format!("^{v}");
            list.push(&not_base);
        }
        let listing = work.run(&list).await?;
        let mut commits: Vec<(String, Option<String>)> = Vec::new();
        for (i, line) in listing.lines().enumerate() {
            let mut ids = line.split(' ');
            let id = ids.next().context("rev-list vide")?.to_string();
            let parents: Vec<&str> = ids.collect();
            match parents.len() {
                1 => commits.push((id, Some(parents[0].to_string()))),
                0 if base.is_none() && i == 0 => commits.push((id, None)),
                _ => return refuse(Code::Fusion),
            }
        }
        if commits.is_empty() {
            // Rien de nouveau : le client annonce déjà la vue.
            return refuse(Code::AvanceRapide);
        }

        // 8. Changements, contrôle tout ou rien.
        let mut pushed = Vec::with_capacity(commits.len());
        for (id, parent) in &commits {
            pushed.push(PushCommit {
                id: id.clone(),
                changes: work.changes(parent.as_deref(), id).await?,
            });
        }
        let ctx = PushContext {
            user,
            base: &acl,
            base_rights: &base_rights,
            upstream_paths: &upstream_paths,
            max_file_bytes: app.gw.cfg.max_file_bytes,
        };
        let refusals = check_push(&ctx, &pushed);
        if !refusals.is_empty() {
            return Ok(Verdict::Refused(refusals));
        }

        // 9. Rejeu sur H dans un second dépôt (SEC-03) : H non filtré n'entre jamais dans le
        // premier. Garde-fou : chaque objet rejoué est présent dans le premier dépôt (vue de
        // l'identité + objets poussés, complet d'après l'étape 6).
        let replayed: Vec<&str> = pushed
            .iter()
            .flat_map(|c| &c.changes)
            .filter_map(|c| c.new.as_ref())
            .filter(|e| e.mode != MODE_GITLINK)
            .map(|e| e.oid.as_str())
            .collect();
        if !work.all_present(&replayed).await? {
            bail!("objet rejoué absent du dépôt du push : rien n'est écrit");
        }
        let replay = Work::new(&app.gw.cfg.state_dir, upstream_secret(s)).await?;
        replay.borrow_objects_of(&work)?;
        // Le premier dépôt reste en vie : le second emprunte ses objets.
        let _first = work;
        let work = replay;
        let upstream = git_url(&s.pinned_url(&head, UNFILTERED));
        let refspec = format!("+refs/heads/_{head}:refs/heads/amont");
        work.run(&[
            "fetch",
            "--quiet",
            "--no-tags",
            "--no-write-fetch-head",
            "--depth=1",
            &upstream,
            &refspec,
        ])
        .await
        .context("récupération de H")?;
        let tip = work.replay_on(&head, &pushed).await?;
        let target = format!("{tip}:refs/heads/{}", s.tenant.branch);
        // Sortie d'erreur complète (classement #23), jamais transmise au client.
        let written = work
            .output(&["push", "--quiet", "--no-verify", &upstream, &target])
            .await?;
        let stderr = String::from_utf8_lossy(&written.stderr).into_owned();
        if !written.status.success() {
            // Au journal d'information, seulement les codes HTTP rapportés par josh : le corps de
            // la réponse de l'amont est un texte libre (T-FUITE-04, SEC-25).
            tracing::warn!(%user, tenant = %s.tenant.id, %head, "écriture refusée par josh : {}", upstream_summary(&stderr));
        }

        // 10. Relecture de la tête.
        let after = match app.gw.policy.head(s).await {
            Ok(h) => h,
            Err(e) => {
                tracing::error!(%user, tenant = %s.tenant.id, "tête illisible après l'écriture : {e}");
                return Ok(Verdict::Refused(vec![Refusal::new(
                    branch_ref,
                    Code::Amont,
                )]));
            }
        };
        if written.status.success() {
            if after != head {
                let view_after = match app.filter_at(s, user, &after).await {
                    Ok(f) => app.pinned_advertisement(s, user, &after, &f).await.ok(),
                    Err(_) => None,
                };
                if after != tip {
                    tracing::warn!(%user, base = %head, %after, %tip, "tête amont différente du commit rejoué");
                }
                if view_after.and_then(|a| a.tip).as_deref() == Some(cmd.new.as_str()) {
                    return Ok(Verdict::Accepted {
                        head,
                        new: cmd.new.clone(),
                    });
                }
            }
            tracing::error!(
                %user, base = %head, %after, commit = %cmd.new,
                "ALERTE : écriture acceptée par josh mais le commit poussé n'est pas la vue à la nouvelle tête"
            );
            return Ok(Verdict::Refused(vec![Refusal::new(
                branch_ref,
                Code::Amont,
            )]));
        }
        // Échec de l'écriture : cause classée (#23), une seule ligne fixe pour le client.
        let failure = classify_upstream_failure(&stderr, after != head);
        let cause = failure.cause();
        match failure {
            UpstreamFailure::Denied => {
                tracing::error!(
                    %user, tenant = %s.tenant.id, repo = %s.tenant.repo, cause,
                    "ALERTE configuration amont : le jeton de service ne peut pas écrire dans le dépôt amont"
                );
                app.gw.tenants.upstream_denied(&s.tenant).await;
            }
            _ => tracing::warn!(
                %user, tenant = %s.tenant.id, repo = %s.tenant.repo, cause,
                "écriture refusée par l'amont"
            ),
        }
        tracing::debug!(
            tenant = %s.tenant.id, cause,
            "sortie de git push : {}",
            mask_credentials(&stderr)
        );
        Ok(Verdict::Refused(vec![Refusal::with(
            branch_ref,
            Code::Amont,
            failure.explanation(),
        )]))
    }
}

/// Accès amont de la session, en valeur secrète (jamais dans les arguments de git).
fn upstream_secret(s: &RepoSession) -> Option<Secret> {
    s.upstream.authorization.clone().map(Secret::new)
}

/// Réponse d'un envoi lu : rapport par référence, messages en bande 2.
struct Outcome {
    sideband: bool,
    report: bool,
    refs: Vec<String>,
}

impl Outcome {
    fn respond(&self, refusals: &[Refusal]) -> Response<Body> {
        let refs: Vec<(String, Result<(), String>)> = self
            .refs
            .iter()
            .map(|r| {
                let res = if refusals.is_empty() {
                    Ok(())
                } else {
                    Err(NG_REASON.to_string())
                };
                (r.clone(), res)
            })
            .collect();
        let body = pktline::receive_result(
            self.sideband,
            self.report,
            &render_refusals(refusals),
            &refs,
        );
        no_store(
            Response::builder()
                .status(StatusCode::OK)
                .header(
                    header::CONTENT_TYPE,
                    "application/x-git-receive-pack-result",
                )
                .body(Body::from(body))
                .unwrap(),
        )
    }
}

/// Délai d'inactivité maximal entre deux blocs du corps d'un push.
const BODY_IDLE: Duration = Duration::from_secs(30);
/// Débit minimal moyen d'un corps de push après [`BODY_IDLE`] (connexions lentes, SEC-05).
const MIN_BODY_RATE: u64 = 1024;
/// Corps lu au plus pour une identité sans aucun droit d'écriture : de quoi rendre le motif
/// par chemin d'un petit push, jamais une bombe de décompression (SEC-04).
const NO_WRITE_BODY_CAP: u64 = 4 << 20;
/// Refus unique d'un paquet invalide ou incomplet (SEC-03) : même message quel que soit
/// l'objet manquant, sans identifiant.
const BAD_PACK: &str = "paquet incomplet ou objet Git invalide";
const TOO_MANY: &str = "trop de pushs, réessayez dans une minute";

/// Résumé journalisable d'un refus d'écriture : les lignes « response status » que josh ajoute,
/// sans le corps de la réponse de l'amont (texte libre, éventuellement sensible).
fn upstream_summary(err: &str) -> String {
    let statuses: Vec<&str> = err
        .lines()
        .filter_map(|l| {
            let i = l.find("response status:")?;
            Some(l[i + "response status:".len()..].trim())
        })
        .collect();
    if statuses.is_empty() {
        "git push a échoué (détail de l'amont non journalisé)".to_string()
    } else {
        format!("statut amont {}", statuses.join(", "))
    }
}

/// Paquet reçu, dans un fichier du dépôt temporaire.
struct PackFile {
    path: PathBuf,
    offset: u64,
    len: u64,
}

impl PackFile {
    fn open(&self) -> Result<std::fs::File> {
        use std::io::{Seek, SeekFrom};
        let mut f = std::fs::File::open(&self.path)?;
        f.seek(SeekFrom::Start(self.offset))?;
        Ok(f)
    }
}

enum BodyError {
    TooBig,
    Io(String),
}

/// Corps lu en flux vers `path` (0600), au plus `cap` octets ; coupé après [`BODY_IDLE`] sans
/// données ou si le débit moyen tombe sous [`MIN_BODY_RATE`].
async fn read_body_to_file(body: Body, path: &Path, cap: u64) -> Result<(), BodyError> {
    use http_body_util::BodyExt;
    use std::os::unix::fs::OpenOptionsExt;
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| BodyError::Io(e.to_string()))?;
    let mut file = tokio::fs::File::from_std(file);
    let mut body = body;
    let started = std::time::Instant::now();
    let mut written: u64 = 0;
    loop {
        let frame = match tokio::time::timeout(BODY_IDLE, body.frame()).await {
            Err(_) => return Err(BodyError::Io("corps inactif".into())),
            Ok(None) => break,
            Ok(Some(Err(e))) => return Err(BodyError::Io(e.to_string())),
            Ok(Some(Ok(f))) => f,
        };
        let Ok(data) = frame.into_data() else {
            continue;
        };
        written += data.len() as u64;
        if written > cap {
            return Err(BodyError::TooBig);
        }
        file.write_all(&data)
            .await
            .map_err(|e| BodyError::Io(e.to_string()))?;
        let elapsed = started.elapsed();
        if elapsed > BODY_IDLE && written < MIN_BODY_RATE * elapsed.as_secs() {
            return Err(BodyError::Io("corps trop lent".into()));
        }
    }
    file.flush()
        .await
        .map_err(|e| BodyError::Io(e.to_string()))?;
    Ok(())
}

/// Décompression gzip en flux de `src` vers `dst`, au plus `cap` octets décompressés.
fn gunzip_file(src: &Path, dst: &Path, cap: u64) -> Result<(), BodyError> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let io = |e: std::io::Error| BodyError::Io(e.to_string());
    let input = std::fs::File::open(src).map_err(io)?;
    let mut out = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dst)
        .map_err(io)?;
    let mut dec = flate2::read::GzDecoder::new(std::io::BufReader::new(input)).take(cap + 1);
    let n = std::io::copy(&mut dec, &mut out).map_err(io)?;
    if n > cap {
        return Err(BodyError::TooBig);
    }
    Ok(())
}

/// Début du fichier (commandes du push), au plus `max` octets.
fn read_head(path: &Path, max: usize) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let mut buf = Vec::new();
    std::fs::File::open(path)?
        .take(max as u64)
        .read_to_end(&mut buf)?;
    Ok(buf)
}

fn codes(r: &[Refusal]) -> String {
    let mut c: Vec<&str> = r.iter().map(|r| r.code.as_str()).collect();
    c.dedup();
    format!("{} motif(s) : {}", r.len(), c.join(", "))
}

fn too_big(branch_ref: &str) -> Response<Body> {
    // Corps non lu en entier : pas de rapport possible, le client affiche la ligne d'erreur.
    text(
        StatusCode::PAYLOAD_TOO_LARGE,
        &Refusal::new(branch_ref, Code::PushTropGros).line(),
    )
}

enum Verdict {
    Accepted { head: String, new: String },
    Refused(Vec<Refusal>),
    Http(Response<Body>),
}

/// Adresse pour la ligne de commande de git : les caractères du filtre que curl refuse dans une
/// URL (guillemets, chevrons, espaces…) sont encodés en `%XX`, comme le fait le client HTTP de
/// la passerelle pour les autres requêtes ; josh les décode.
fn git_url(url: &str) -> String {
    let mut out = String::with_capacity(url.len());
    for c in url.chars() {
        match c {
            ' ' | '"' | '#' | '<' | '>' | '`' | '{' | '}' | '|' | '\\' | '^' => {
                let mut buf = [0u8; 4];
                for b in c.encode_utf8(&mut buf).bytes() {
                    out.push_str(&format!("%{b:02X}"));
                }
            }
            c if c.is_ascii_control() || !c.is_ascii() => {
                let mut buf = [0u8; 4];
                for b in c.encode_utf8(&mut buf).bytes() {
                    out.push_str(&format!("%{b:02X}"));
                }
            }
            c => out.push(c),
        }
    }
    out
}

static WORK_SEQ: AtomicU64 = AtomicU64::new(0);

/// Dépôt nu temporaire d'un push, supprimé à la fin.
struct Work {
    dir: PathBuf,
    upstream_auth: Option<Secret>,
}

impl Drop for Work {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Work {
    async fn new(state_dir: &Path, upstream_auth: Option<Secret>) -> Result<Self> {
        use std::os::unix::fs::DirBuilderExt;
        let root = state_dir.join("pushes");
        private_dir(&root)?;
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let name = format!(
            "{}-{}-{nanos}",
            std::process::id(),
            WORK_SEQ.fetch_add(1, Ordering::SeqCst)
        );
        let dir = root.join(name);
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .with_context(|| format!("création de {}", dir.display()))?;
        let work = Work { dir, upstream_auth };
        work.run(&["init", "--bare", "--quiet"]).await?;
        Ok(work)
    }

    /// `git` isolé (gitcmd) : environnement vidé, aucune configuration globale ou système,
    /// identifiants de service par l'environnement, jamais dans les arguments.
    fn git(&self) -> Command {
        gitcmd::git_command(&self.dir, self.upstream_auth.as_ref())
    }

    async fn run(&self, args: &[&str]) -> Result<String> {
        let out = gitcmd::run(self.git().args(args), Input::None).await?;
        String::from_utf8(out).context("sortie git non UTF-8")
    }

    /// Comme [`Self::run`], avec le code de sortie et la sortie d'erreur complète.
    async fn output(&self, args: &[&str]) -> Result<std::process::Output> {
        gitcmd::output(self.git().args(args), Input::None).await
    }

    async fn run_bytes(&self, args: &[&str], input: &[u8]) -> Result<Vec<u8>> {
        gitcmd::run(self.git().args(args), Input::Bytes(input)).await
    }

    /// `git` avec l'index temporaire du rejeu.
    async fn run_index(&self, args: &[&str], input: &[u8]) -> Result<Vec<u8>> {
        let mut cmd = self.git();
        cmd.env("GIT_INDEX_FILE", self.dir.join("index-rejeu"))
            .args(args);
        gitcmd::run(&mut cmd, Input::Bytes(input)).await
    }

    /// Le second dépôt lit les objets du premier (`objects/info/alternates`), sans transfert
    /// ni protocole `file` (SEC-21).
    fn borrow_objects_of(&self, other: &Work) -> Result<()> {
        let objects = other.dir.join("objects");
        let mut line = objects
            .to_str()
            .context("chemin du dépôt temporaire non UTF-8")?
            .to_string();
        line.push('\n');
        std::fs::write(self.dir.join("objects/info/alternates"), line)?;
        Ok(())
    }

    /// Rejoue les commits poussés sur l'arbre complet de `head` : chaque commit garde ses
    /// en-têtes (auteur, dates, message…) et reçoit l'arbre de son parent rejoué modifié par ses
    /// seuls changements ; le premier a `head` pour unique parent. Les suppressions passent en
    /// premier (un fichier remplacé par un dossier, ou l'inverse) ; un fichier qui prendrait la
    /// place d'un dossier existant, ou l'inverse, fait échouer le rejeu au lieu d'écraser un
    /// contenu de H. Rend le dernier commit.
    async fn replay_on(&self, head: &str, pushed: &[PushCommit]) -> Result<String> {
        self.run_index(&["read-tree", head], b"")
            .await
            .context("lecture de l'arbre de H")?;
        let listing = self.run_index(&["ls-files", "-z"], b"").await?;
        let mut tree = PathSet::default();
        for path in listing.split(|b| *b == 0).filter(|p| !p.is_empty()) {
            tree.insert(&String::from_utf8_lossy(path));
        }
        let mut parent = head.to_string();
        for c in pushed {
            let mut list = Vec::new();
            for ch in c.changes.iter().filter(|ch| ch.new.is_none()) {
                tree.remove(&ch.path);
                list.extend_from_slice(format!("0 {ZERO_ID}\t{}", ch.path).as_bytes());
                list.push(0);
            }
            for ch in &c.changes {
                if let Some(e) = &ch.new {
                    if tree.conflicts(&ch.path) {
                        bail!("rejeu : {} heurte un dossier ou un fichier de H", ch.path);
                    }
                    tree.insert(&ch.path);
                    list.extend_from_slice(
                        format!("{:o} {}\t{}", e.mode, e.oid, ch.path).as_bytes(),
                    );
                    list.push(0);
                }
            }
            if !list.is_empty() {
                self.run_index(&["update-index", "-z", "--index-info"], &list)
                    .await
                    .context("rejeu des changements")?;
            }
            let tree = self.run_index(&["write-tree"], b"").await?;
            let tree = String::from_utf8(tree)?.trim().to_string();
            let raw = self.run_bytes(&["cat-file", "commit", &c.id], b"").await?;
            let object = rewrite_commit(&raw, &tree, &parent)?;
            let id = self
                .run_bytes(&["hash-object", "-t", "commit", "-w", "--stdin"], &object)
                .await?;
            parent = String::from_utf8(id)?.trim().to_string();
        }
        Ok(parent)
    }

    /// Lecture du paquet reçu : objets contrôlés (`--strict`, liens compris), taille bornée.
    async fn index_pack(&self, pack: &PackFile, max_bytes: u64) -> Result<()> {
        let max = format!("--max-input-size={max_bytes}");
        let file = pack.open()?;
        gitcmd::run(
            self.git()
                .args(["index-pack", "--stdin", "--fix-thin", "--strict", &max]),
            Input::File(file),
        )
        .await
        .context("paquet reçu illisible")?;
        Ok(())
    }

    /// Tout objet atteignable depuis `new` (hors vue `base`) est présent (SEC-03).
    async fn is_complete(&self, new: &str, base: Option<&str>) -> Result<bool> {
        let not_base = base.map(|b| format!("^{b}"));
        let mut args = vec!["rev-list", "--objects", "--missing=print", new];
        if let Some(nb) = &not_base {
            args.push(nb);
        }
        let out = gitcmd::output(self.git().args(&args), Input::None).await?;
        if !out.status.success() {
            return Ok(false);
        }
        Ok(!out
            .stdout
            .split(|b| *b == b'\n')
            .any(|l| l.first() == Some(&b'?')))
    }

    /// Tous ces objets sont présents dans ce dépôt (sans emprunt).
    async fn all_present(&self, oids: &[&str]) -> Result<bool> {
        if oids.is_empty() {
            return Ok(true);
        }
        let sizes = self.sizes(oids).await;
        Ok(sizes.is_ok_and(|s| oids.iter().all(|o| s.contains_key(*o))))
    }

    async fn object_type(&self, id: &str) -> Option<String> {
        self.run(&["cat-file", "-t", id])
            .await
            .ok()
            .map(|t| t.trim().to_string())
    }

    async fn is_ancestor(&self, a: &str, b: &str) -> Result<bool> {
        let out = gitcmd::output(
            self.git().args(["merge-base", "--is-ancestor", a, b]),
            Input::None,
        )
        .await?;
        match out.status.code() {
            Some(0) => Ok(true),
            Some(1) => Ok(false),
            _ => bail!("git merge-base a échoué"),
        }
    }

    /// Changements de `commit` par rapport à `parent` (ou à l'arbre vide).
    async fn changes(&self, parent: Option<&str>, commit: &str) -> Result<Vec<Change>> {
        let mut args = vec![
            "diff-tree",
            "-r",
            "-z",
            "--no-renames",
            "--no-commit-id",
            "--raw",
        ];
        match parent {
            Some(p) => {
                args.push(p);
                args.push(commit);
            }
            None => {
                args.push("--root");
                args.push(commit);
            }
        }
        let out = self.run_bytes(&args, b"").await?;
        let raw = parse_raw_diff(&out)?;
        // Tailles par un seul `cat-file --batch-check`.
        let mut oids: Vec<&str> = Vec::new();
        for d in &raw {
            for (mode, oid) in [(d.old_mode, &d.old_oid), (d.new_mode, &d.new_oid)] {
                if mode != 0 && mode != MODE_GITLINK && oid != ZERO_ID {
                    oids.push(oid);
                }
            }
        }
        let sizes = self.sizes(&oids).await?;
        let mut changes = Vec::with_capacity(raw.len());
        for d in raw {
            let old = self.entry(d.old_mode, &d.old_oid, &sizes, None).await?;
            let new = self
                .entry(d.new_mode, &d.new_oid, &sizes, Some(&d.path))
                .await?;
            changes.push(Change {
                path: d.path,
                old,
                new,
            });
        }
        Ok(changes)
    }

    async fn entry(
        &self,
        mode: u32,
        oid: &str,
        sizes: &HashMap<String, u64>,
        text_of: Option<&str>,
    ) -> Result<Option<Entry>> {
        if mode == 0 {
            return Ok(None);
        }
        // Échec fermé : un objet sans taille connue est un objet absent.
        let size = match sizes.get(oid) {
            Some(n) => *n,
            None if mode == MODE_GITLINK => 0,
            None => bail!("objet absent du paquet"),
        };
        let text = match text_of {
            Some(path)
                if needs_text(path) && mode != MODE_GITLINK && size <= MAX_RIGHTS_FILE_BYTES =>
            {
                let bytes = self.run_bytes(&["cat-file", "blob", oid], b"").await?;
                String::from_utf8(bytes).ok()
            }
            _ => None,
        };
        Ok(Some(Entry {
            mode,
            oid: oid.to_string(),
            size,
            text,
        }))
    }

    async fn sizes(&self, oids: &[&str]) -> Result<HashMap<String, u64>> {
        let mut sizes = HashMap::new();
        if oids.is_empty() {
            return Ok(sizes);
        }
        let mut input = String::new();
        for o in oids {
            input.push_str(o);
            input.push('\n');
        }
        let out = self
            .run_bytes(&["cat-file", "--batch-check"], input.as_bytes())
            .await?;
        for line in String::from_utf8_lossy(&out).lines() {
            // "<oid> <type> <taille>" ; "<oid> missing" : échec fermé.
            let mut f = line.split(' ');
            match (f.next(), f.next(), f.next()) {
                (Some(oid), Some(_), Some(size)) => {
                    let n = size.parse().context("taille illisible")?;
                    sizes.insert(oid.to_string(), n);
                }
                _ => bail!("objet absent du paquet"),
            }
        }
        Ok(sizes)
    }
}

/// Fichiers d'un arbre et nombre de fichiers sous chaque dossier, pour refuser qu'un fichier
/// prenne la place d'un dossier (ou l'inverse) pendant le rejeu.
#[derive(Default)]
struct PathSet {
    files: std::collections::HashSet<String>,
    dirs: HashMap<String, usize>,
}

impl PathSet {
    fn parents(path: &str) -> impl Iterator<Item = &str> {
        path.match_indices('/').map(move |(i, _)| &path[..i])
    }

    fn insert(&mut self, path: &str) {
        if self.files.insert(path.to_string()) {
            for d in Self::parents(path) {
                *self.dirs.entry(d.to_string()).or_default() += 1;
            }
        }
    }

    fn remove(&mut self, path: &str) {
        if self.files.remove(path) {
            for d in Self::parents(path) {
                if let Some(n) = self.dirs.get_mut(d) {
                    *n -= 1;
                    if *n == 0 {
                        self.dirs.remove(d);
                    }
                }
            }
        }
    }

    /// `path` est un dossier, ou l'un de ses dossiers parents est un fichier.
    fn conflicts(&self, path: &str) -> bool {
        self.dirs.contains_key(path) || Self::parents(path).any(|d| self.files.contains(d))
    }
}

/// Objet commit `raw` avec un autre arbre et un seul parent ; le reste (auteur, dates, message,
/// autres en-têtes) à l'identique.
fn rewrite_commit(raw: &[u8], tree: &str, parent: &str) -> Result<Vec<u8>> {
    let mut rest = raw;
    loop {
        let end = rest
            .iter()
            .position(|b| *b == b'\n')
            .context("objet commit tronqué")?;
        let line = &rest[..end];
        if line.starts_with(b"tree ") || line.starts_with(b"parent ") {
            rest = &rest[end + 1..];
        } else {
            break;
        }
    }
    let mut out = format!("tree {tree}\nparent {parent}\n").into_bytes();
    out.extend_from_slice(rest);
    Ok(out)
}

/// Une ligne de `git diff-tree --raw -z`.
#[derive(Debug, PartialEq, Eq)]
struct RawDiff {
    old_mode: u32,
    new_mode: u32,
    old_oid: String,
    new_oid: String,
    path: String,
}

/// Lit `:<mode> <mode> <id> <id> <statut>\0<chemin>\0…` (sans renommages).
fn parse_raw_diff(out: &[u8]) -> Result<Vec<RawDiff>> {
    let mut fields = out.split(|b| *b == 0).filter(|f| !f.is_empty());
    let mut diffs = Vec::new();
    while let Some(meta) = fields.next() {
        let meta = std::str::from_utf8(meta).context("sortie diff-tree non UTF-8")?;
        let meta = meta
            .strip_prefix(':')
            .context("sortie diff-tree inattendue")?;
        let parts: Vec<&str> = meta.split(' ').collect();
        if parts.len() != 5 {
            bail!("sortie diff-tree inattendue : {meta}");
        }
        let mode = |s: &str| u32::from_str_radix(s, 8).context("mode illisible");
        let path = fields.next().context("chemin absent")?;
        let path =
            String::from_utf8(path.to_vec()).map_err(|_| anyhow::anyhow!("chemin non UTF-8"))?;
        diffs.push(RawDiff {
            old_mode: mode(parts[0])?,
            new_mode: mode(parts[1])?,
            old_oid: parts[2].to_string(),
            new_oid: parts[3].to_string(),
            path,
        });
    }
    Ok(diffs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upstream_body_is_not_logged() {
        let err = "git push --quiet a échoué : remote: josh-proxy: pre-receive hook\n\
                   remote: upstream: response status: 500 Internal Server Error\n\
                   remote: upstream: response body:\nremote: remote: refusé: SECRET-X\n";
        let s = upstream_summary(err);
        assert_eq!(s, "statut amont 500 Internal Server Error");
        assert!(!upstream_summary("remote: SECRET-X").contains("SECRET"));
    }

    #[test]
    fn git_url_encodes_filter_characters() {
        assert_eq!(
            git_url("http://j/r.git@abc:~(history=\"no-splice\")[:rev(<abc:/,_:/)].git"),
            "http://j/r.git@abc:~(history=%22no-splice%22)[:rev(%3Cabc:/,_:/)].git"
        );
        assert_eq!(
            git_url("http://j/r.git@abc:/:exclude[::a b].git"),
            "http://j/r.git@abc:/:exclude[::a%20b].git"
        );
    }

    #[test]
    fn commit_rewrite_keeps_headers_and_message() {
        let raw = b"tree aaaa\nparent bbbb\nauthor A <a@x> 1 +0000\ncommitter C <c@x> 2 +0100\n\nmessage\n\ncorps\n";
        let out = rewrite_commit(raw, "tttt", "pppp").unwrap();
        assert_eq!(
            out,
            b"tree tttt\nparent pppp\nauthor A <a@x> 1 +0000\ncommitter C <c@x> 2 +0100\n\nmessage\n\ncorps\n"
        );
        let root = b"tree aaaa\nauthor A <a@x> 1 +0000\ncommitter A <a@x> 1 +0000\n\nm\n";
        assert_eq!(
            rewrite_commit(root, "t", "p").unwrap(),
            b"tree t\nparent p\nauthor A <a@x> 1 +0000\ncommitter A <a@x> 1 +0000\n\nm\n"
        );
        assert!(rewrite_commit(b"tree a", "t", "p").is_err());
    }

    #[test]
    fn path_set_detects_file_directory_collisions() {
        let mut t = PathSet::default();
        t.insert("rh/direction/grille.md");
        t.insert("dev/notes.md");
        assert!(t.conflicts("rh/direction"));
        assert!(t.conflicts("rh"));
        assert!(t.conflicts("dev/notes.md/x"));
        assert!(!t.conflicts("dev/notes.md"));
        assert!(!t.conflicts("rh/direction/autre.md"));
        t.remove("rh/direction/grille.md");
        assert!(!t.conflicts("rh/direction"));
        assert!(!t.conflicts("rh"));
    }

    #[test]
    fn raw_diff_parsing() {
        let out = b":000000 100644 0000000000000000000000000000000000000000 \
1111111111111111111111111111111111111111 A\0dev/a b.md\0\
:100644 000000 2222222222222222222222222222222222222222 \
0000000000000000000000000000000000000000 D\0rh/x.md\0\
:000000 160000 0000000000000000000000000000000000000000 \
3333333333333333333333333333333333333333 A\0dev/sm\0";
        let d = parse_raw_diff(out).unwrap();
        assert_eq!(d.len(), 3);
        assert_eq!(d[0].path, "dev/a b.md");
        assert_eq!((d[0].old_mode, d[0].new_mode), (0, 0o100644));
        assert_eq!(d[1].new_mode, 0);
        assert_eq!(d[2].new_mode, MODE_GITLINK);
        assert!(parse_raw_diff(b"garbage\0x\0").is_err());
        assert!(parse_raw_diff(b"").unwrap().is_empty());
    }

    #[tokio::test]
    async fn replay_keeps_hidden_content_and_refuses_collisions() {
        let state = std::env::temp_dir().join(format!("git-acl-replay-{}", std::process::id()));
        let work = Work::new(&state, None).await.unwrap();
        let blob = |t: &'static str| {
            let w = &work;
            async move {
                let id = w
                    .run_bytes(&["hash-object", "-w", "--stdin"], t.as_bytes())
                    .await
                    .unwrap();
                String::from_utf8(id).unwrap().trim().to_string()
            }
        };
        let (secret, notes, new_notes, extra) = (
            blob("secret").await,
            blob("notes").await,
            blob("notes v2").await,
            blob("nouveau").await,
        );
        // H : un dossier caché (rh/direction/) et un fichier visible.
        let index =
            format!("100644 {secret}\trh/direction/grille.md\0100644 {notes}\tdev/notes.md\0");
        work.run_index(
            &["update-index", "-z", "--add", "--index-info"],
            index.as_bytes(),
        )
        .await
        .unwrap();
        let tree = String::from_utf8(work.run_index(&["write-tree"], b"").await.unwrap()).unwrap();
        let commit = |tree: &str, msg: &str| {
            format!(
                "tree {}\nauthor A <a@x> 1 +0000\ncommitter A <a@x> 1 +0000\n\n{msg}\n",
                tree.trim()
            )
        };
        let id = |b: Vec<u8>| String::from_utf8(b).unwrap().trim().to_string();
        let head = id(work
            .run_bytes(
                &["hash-object", "-t", "commit", "-w", "--stdin"],
                commit(&tree, "H").as_bytes(),
            )
            .await
            .unwrap());
        // Commit poussé (vue sans rh/direction/) : dev/notes.md modifié, dev/a.md ajouté.
        let pushed_c = id(work
            .run_bytes(
                &["hash-object", "-t", "commit", "-w", "--stdin"],
                commit(&tree, "push").as_bytes(),
            )
            .await
            .unwrap());
        let entry = |oid: &str| {
            Some(Entry {
                mode: 0o100644,
                oid: oid.to_string(),
                size: 1,
                text: None,
            })
        };
        let change = |path: &str, new: Option<Entry>| Change {
            path: path.into(),
            old: None,
            new,
        };
        let pushed = vec![PushCommit {
            id: pushed_c.clone(),
            changes: vec![
                change("dev/a.md", entry(&extra)),
                change("dev/notes.md", entry(&new_notes)),
            ],
        }];
        let tip = work.replay_on(&head, &pushed).await.unwrap();
        let parent = work.run(&["rev-parse", &format!("{tip}^")]).await.unwrap();
        assert_eq!(parent.trim(), head);
        let files = work
            .run(&["ls-tree", "-r", "--name-only", &tip])
            .await
            .unwrap();
        assert_eq!(files, "dev/a.md\ndev/notes.md\nrh/direction/grille.md\n");
        let msg = work
            .run(&["log", "-1", "--format=%an|%s", &tip])
            .await
            .unwrap();
        assert_eq!(msg.trim(), "A|push");
        // Un fichier à la place du dossier caché : le rejeu échoue, rien n'est écrasé.
        let collide = vec![PushCommit {
            id: pushed_c,
            changes: vec![change("rh/direction", entry(&extra))],
        }];
        assert!(work.replay_on(&head, &collide).await.is_err());
        drop(work);
        let _ = std::fs::remove_dir_all(&state);
    }

    /// Le dépôt temporaire est créé en 0700 et supprimé à la fin.
    #[tokio::test]
    async fn work_dir_is_private_and_removed() {
        use std::os::unix::fs::PermissionsExt;
        let state = std::env::temp_dir().join(format!("git-acl-test-{}", std::process::id()));
        let work = Work::new(&state, Some(Secret::new("Basic secret")))
            .await
            .unwrap();
        let dir = work.dir.clone();
        let mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
        assert!(dir.join("HEAD").exists());
        drop(work);
        assert!(!dir.exists());
        let _ = std::fs::remove_dir_all(&state);
    }
}
