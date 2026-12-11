//! Real `gfct auth login` against the repository's mock OIDC provider
//! (`tests/e2e/oidc/mock-idp.py`): authorization code + PKCE S256, browser replaced by
//! `tests/e2e/live/fake-browser.sh`, TLS issuer signed by a test CA.
//!
//! Proves: succeeds when `SSL_CERT_FILE` trusts the test CA and fails without it
//! (`rustls-tls-native-roots`); directory 0700 and `hosts.json` 0600 (T-CLI-01); first login
//! without TTY or `--yes` is refused (D11).
//!
//! Skipped (with a message) if `python3`, `openssl`, or `curl` is missing.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

fn have(bin: &str) -> bool {
    Command::new(bin)
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok()
        || Command::new(bin)
            .arg("version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok()
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_path_buf()
}

struct Idp {
    child: Child,
    dir: PathBuf,
    issuer: String,
    ca_cert: String,
}

impl Drop for Idp {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn start_idp() -> Idp {
    let dir = std::env::temp_dir().join(format!(
        "gfct-it-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(dir.join("idp")).unwrap();
    let ready = dir.join("idp/ready.json");
    let child = Command::new("python3")
        .arg(repo_root().join("tests/e2e/oidc/mock-idp.py"))
        .arg("serve")
        .arg(dir.join("idp"))
        .arg(&ready)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawning mock-idp.py");
    let deadline = Instant::now() + Duration::from_secs(30);
    while !ready.exists() {
        assert!(Instant::now() < deadline, "mock-idp.py not ready");
        std::thread::sleep(Duration::from_millis(100));
    }
    let v: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&ready).unwrap()).expect("ready.json");
    Idp {
        child,
        issuer: v["issuer"].as_str().unwrap().to_string(),
        ca_cert: v["ca_cert"].as_str().unwrap().to_string(),
        dir,
    }
}

fn login(idp: &Idp, cfg: &Path, user: &str, ssl_cert_file: Option<&str>, yes: bool) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_gfct"));
    cmd.args([
        "auth",
        "login",
        "--url",
        "http://127.0.0.1:9",
        "--issuer",
        &idp.issuer,
        "--client-id",
        "gfct-it",
        "--skip-git-config",
    ]);
    if yes {
        cmd.arg("--yes");
    }
    cmd.env("GF_CONFIG_DIR", cfg)
        .env(
            "BROWSER",
            repo_root().join("tests/e2e/live/fake-browser.sh"),
        )
        .env("FAKE_BROWSER_USER", user)
        .env("FAKE_BROWSER_CA", &idp.ca_cert)
        .env_remove("SSL_CERT_DIR")
        .stdin(Stdio::null());
    match ssl_cert_file {
        Some(f) => cmd.env("SSL_CERT_FILE", f),
        None => cmd.env_remove("SSL_CERT_FILE"),
    };
    cmd.output().expect("running gfct")
}

#[test]
fn pkce_login_against_mock_idp() {
    if !(have("python3") && have("openssl") && have("curl")) {
        eprintln!("test skipped: python3, openssl, or curl not found");
        return;
    }
    let idp = start_idp();

    // Without the test CA: TLS rejected, nothing written.
    let cfg = idp.dir.join("gf-no-ca");
    let out = login(&idp, &cfg, "bob", None, true);
    assert!(
        !out.status.success(),
        "login without test CA unexpectedly succeeded"
    );
    assert!(!cfg.join("hosts.json").exists());

    // D11: first login without TTY or --yes -> refused immediately.
    let cfg = idp.dir.join("gf-no-yes");
    let out = login(&idp, &cfg, "bob", Some(&idp.ca_cert), false);
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("--yes"), "{err}");
    assert!(err.contains(&idp.issuer), "{err}");
    assert!(!cfg.join("hosts.json").exists());

    // With SSL_CERT_FILE: full PKCE flow succeeds.
    let cfg = idp.dir.join("gf-bob");
    let out = login(&idp, &cfg, "bob", Some(&idp.ca_cert), true);
    assert!(
        out.status.success(),
        "gfct auth login: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let hosts: serde_json::Value =
        serde_json::from_slice(&std::fs::read(cfg.join("hosts.json")).unwrap()).unwrap();
    let h = &hosts["hosts"]["http://127.0.0.1:9"];
    assert_eq!(h["email"], "bob@externe.example");
    assert_eq!(h["refresh_token"], "rt-bob");
    assert_eq!(h["issuer"], idp.issuer.as_str());
    assert!(h["id_token"].as_str().is_some_and(|t| t.starts_with("eyJ")));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dm = std::fs::metadata(&cfg).unwrap().permissions().mode() & 0o777;
        let fm = std::fs::metadata(cfg.join("hosts.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!((dm, fm), (0o700, 0o600), "T-CLI-01");
    }

    // Known gateway: no confirmation required (without --yes, without TTY).
    let out = login(&idp, &cfg, "bob", Some(&idp.ca_cert), false);
    assert!(
        out.status.success(),
        "re-login: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}
