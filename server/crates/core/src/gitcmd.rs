//! Lancement de `git` par la passerelle (SEC-05, SEC-20, SEC-21) : environnement vidé,
//! configuration du poste ignorée, protocoles et redirections bornés, processus tué s'il est
//! abandonné, durée maximale `GITACL_GIT_TIMEOUT_SECS`.

use std::path::Path;
use std::process::{Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

use crate::secret::Secret;

/// Durée maximale d'une commande `git` par défaut (secondes).
pub const DEFAULT_GIT_TIMEOUT_SECS: u64 = 120;
static TIMEOUT_SECS: AtomicU64 = AtomicU64::new(DEFAULT_GIT_TIMEOUT_SECS);

/// Réglée une fois au démarrage depuis la configuration.
pub fn set_timeout(secs: u64) {
    TIMEOUT_SECS.store(secs.max(1), Ordering::SeqCst);
}

pub fn timeout() -> Duration {
    Duration::from_secs(TIMEOUT_SECS.load(Ordering::SeqCst))
}

/// Variables du poste transmises à `git` ; tout le reste est retiré.
const KEPT_ENV: &[&str] = &["PATH", "HOME", "SSL_CERT_FILE", "SSL_CERT_DIR"];

/// Réglages imposés à chaque commande (`GIT_CONFIG_COUNT`).
const HARDENED: &[(&str, &str)] = &[
    ("gc.auto", "0"),
    ("core.fsmonitor", "false"),
    ("core.hooksPath", "/dev/null"),
    ("receive.autogc", "false"),
    ("http.followRedirects", "false"),
    ("protocol.file.allow", "never"),
    ("protocol.ext.allow", "never"),
    ("credential.helper", ""),
];

/// `git --git-dir <dir>` isolé ; `auth` (en-tête `Authorization` vers josh) passe par
/// l'environnement, jamais par les arguments.
pub fn git_command(dir: &Path, auth: Option<&Secret>) -> Command {
    let mut c = Command::new("git");
    c.arg("--git-dir").arg(dir);
    c.env_clear();
    for k in KEPT_ENV {
        if let Some(v) = std::env::var_os(k) {
            c.env(k, v);
        }
    }
    c.env("LANG", "C")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_ALLOW_PROTOCOL", "http:https");
    let mut config: Vec<(String, String)> = HARDENED
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    if let Some(auth) = auth {
        config.push((
            "http.extraHeader".into(),
            format!("Authorization: {}", auth.expose()),
        ));
    }
    c.env("GIT_CONFIG_COUNT", config.len().to_string());
    for (i, (k, v)) in config.into_iter().enumerate() {
        c.env(format!("GIT_CONFIG_KEY_{i}"), k)
            .env(format!("GIT_CONFIG_VALUE_{i}"), v);
    }
    c.stdin(Stdio::null()).kill_on_drop(true);
    c
}

/// Entrée d'une commande.
pub enum Input<'a> {
    None,
    Bytes(&'a [u8]),
    /// Fichier déjà positionné (paquet reçu).
    File(std::fs::File),
}

/// Exécute la commande avec la durée maximale ; au-delà, le processus est tué.
pub async fn output(cmd: &mut Command, input: Input<'_>) -> Result<Output> {
    output_within(cmd, input, timeout()).await
}

async fn output_within(cmd: &mut Command, input: Input<'_>, limit: Duration) -> Result<Output> {
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let bytes = match input {
        Input::None => {
            cmd.stdin(Stdio::null());
            None
        }
        Input::Bytes(b) => {
            cmd.stdin(Stdio::piped());
            Some(b.to_vec())
        }
        Input::File(f) => {
            cmd.stdin(Stdio::from(f));
            None
        }
    };
    let mut child = cmd.spawn().context("lancement de git")?;
    let writer = match (bytes, child.stdin.take()) {
        (Some(b), Some(mut stdin)) => Some(tokio::spawn(async move {
            let r = stdin.write_all(&b).await;
            drop(stdin);
            r
        })),
        _ => None,
    };
    let out = match tokio::time::timeout(limit, child.wait_with_output()).await {
        Ok(r) => r?,
        Err(_) => bail!("git : durée maximale de {limit:?} dépassée"),
    };
    if let Some(w) = writer {
        let _ = w.await;
    }
    Ok(out)
}

/// Comme [`output`], erreur si le code de sortie n'est pas nul (arguments et fin de la sortie
/// d'erreur de git, jamais l'environnement).
pub async fn run(cmd: &mut Command, input: Input<'_>) -> Result<Vec<u8>> {
    let out = output(cmd, input).await?;
    if !out.status.success() {
        let args: Vec<String> = cmd
            .as_std()
            .get_args()
            .skip(2)
            .take(3)
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        bail!(
            "git {} a échoué : {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr)
                .trim()
                .chars()
                .take(300)
                .collect::<String>()
        );
    }
    Ok(out.stdout)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn environment_is_cleared_and_hardened() {
        std::env::set_var("GITACL_TEST_LEAK", "fuite");
        let dir = std::env::temp_dir();
        let mut c = git_command(&dir, Some(&Secret::new("Basic abc")));
        let envs: Vec<(String, Option<String>)> = c
            .as_std()
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|v| v.to_string_lossy().into_owned()),
                )
            })
            .collect();
        assert!(!envs.iter().any(|(k, _)| k == "GITACL_TEST_LEAK"));
        let get = |k: &str| {
            envs.iter()
                .find(|(n, _)| n == k)
                .and_then(|(_, v)| v.clone())
        };
        assert_eq!(get("GIT_ALLOW_PROTOCOL").as_deref(), Some("http:https"));
        let n: usize = get("GIT_CONFIG_COUNT").unwrap().parse().unwrap();
        let keys: Vec<String> = (0..n)
            .map(|i| get(&format!("GIT_CONFIG_KEY_{i}")).unwrap())
            .collect();
        for k in [
            "http.followRedirects",
            "protocol.file.allow",
            "core.hooksPath",
            "core.fsmonitor",
            "http.extraHeader",
        ] {
            assert!(keys.iter().any(|x| x == k), "{k}");
        }
        // Le jeton n'est jamais un argument.
        assert!(!c
            .as_std()
            .get_args()
            .any(|a| a.to_string_lossy().contains("abc")));
        let out = output(c.arg("--version"), Input::None).await.unwrap();
        assert!(out.status.success());
    }

    #[tokio::test]
    async fn timeout_kills_the_process() {
        let mut c = Command::new("sleep");
        c.arg("30").kill_on_drop(true);
        let t = std::time::Instant::now();
        assert!(output_within(&mut c, Input::None, Duration::from_secs(1))
            .await
            .is_err());
        assert!(t.elapsed() < Duration::from_secs(5));
    }
}
