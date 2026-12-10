//! `gfct auth git-credential get|store|erase` : assistant d'identifiants appelé par git.
//!
//! - `get` : rend le jeton d'identité seulement si protocole, hôte et port sont exactement
//!   ceux d'une passerelle enregistrée ; le renouvelle s'il expire dans moins de 2 min.
//! - `erase` (git l'appelle après un 401) : efface le jeton d'identité présenté. Git ne
//!   l'appelle pas sur un 503 : le jeton est alors gardé.
//! - `store` : rien à faire, le jeton est déjà enregistré.
//!
//! Lecture, renouvellement et écriture se font sous le verrou exclusif de `hosts.json`.
//! Une valeur contenant un saut de ligne, un retour chariot ou un octet nul n'est jamais
//! écrite vers git (elle permettrait d'injecter un autre champ du protocole).

use std::collections::HashMap;
use std::io::{self, BufRead, Write};

use anyhow::{bail, Result};

use crate::login::{decode_claims, now, refresh};
use crate::store::Store;

/// Marge avant expiration en deçà de laquelle on renouvelle.
const REFRESH_MARGIN: i64 = 120;

fn read_request(input: impl BufRead) -> HashMap<String, String> {
    input
        .lines()
        .map_while(|l| l.ok())
        .take_while(|l| !l.is_empty())
        .filter_map(|l| {
            l.split_once('=')
                .map(|(k, v)| (k.to_string(), v.to_string()))
        })
        .collect()
}

/// Origine demandée par git : `protocole://hôte[:port]` (git met le port dans `host`).
fn requested_origin(req: &HashMap<String, String>) -> Option<String> {
    let protocol = req.get("protocol")?;
    let host = req.get("host")?.to_lowercase();
    if host.is_empty() {
        return None;
    }
    Some(format!("{protocol}://{host}"))
}

pub fn run(operation: &str) -> Result<()> {
    let req = read_request(io::stdin().lock());
    let Some(origin) = requested_origin(&req) else {
        return Ok(());
    };
    match operation {
        "get" => get(&origin, &mut io::stdout()),
        "erase" => erase(&origin, req.get("password").map(String::as_str)),
        _ => Ok(()),
    }
}

/// Refuse une valeur qui casserait le protocole ligne à ligne de git.
fn protocol_safe(field: &str, value: &str) -> Result<()> {
    if value.contains(['\n', '\r', '\0']) {
        bail!("{field} contient un caractère interdit (saut de ligne ou octet nul) : refusé");
    }
    Ok(())
}

fn get(origin: &str, out: &mut impl Write) -> Result<()> {
    let _lock = Store::lock()?;
    let mut st = Store::load()?;
    let Some(host) = st.hosts.get_mut(origin) else {
        return Ok(());
    };
    let fresh = |t: &str| {
        decode_claims(t)
            .ok()
            .and_then(|c| c.exp)
            .is_some_and(|exp| exp > now() + REFRESH_MARGIN)
    };
    let token = match host.id_token.clone().filter(|t| fresh(t)) {
        Some(t) => t,
        None => {
            if host.refresh_token.is_none() {
                eprintln!(
                    "gfct : session expirée pour {origin} ; lancez `gfct auth login --url {origin}`"
                );
                return Ok(());
            }
            match refresh(host) {
                Ok(t) => {
                    let id = t.id_token.unwrap_or_default();
                    host.id_token = Some(id.clone());
                    if t.refresh_token.is_some() {
                        host.refresh_token = t.refresh_token;
                    }
                    st.save()?;
                    id
                }
                Err(e) => {
                    eprintln!("gfct : renouvellement impossible pour {origin} ({e:#}) ; lancez `gfct auth login --url {origin}`");
                    return Ok(());
                }
            }
        }
    };
    let host = &st.hosts[origin];
    let username = host.email.as_deref().unwrap_or("gfct");
    protocol_safe("username", username)?;
    protocol_safe("password", &token)?;
    // Une seule écriture : rien n'est émis si l'une des deux valeurs est refusée.
    out.write_all(format!("username={username}\npassword={token}\n").as_bytes())?;
    Ok(())
}

fn erase(origin: &str, password: Option<&str>) -> Result<()> {
    let _lock = Store::lock()?;
    let mut st = Store::load()?;
    let Some(host) = st.hosts.get_mut(origin) else {
        return Ok(());
    };
    // N'efface que le jeton refusé (un autre a pu le remplacer entre-temps).
    if password.is_none() || host.id_token.as_deref() == password {
        host.id_token = None;
        st.save()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Host;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;

    fn jwt(exp: i64) -> String {
        jwt_iss(exp, "https://idp.acme.test")
    }

    fn jwt_iss(exp: i64, iss: &str) -> String {
        let p = URL_SAFE_NO_PAD.encode(format!(
            r#"{{"iss":"{iss}","email":"alice@acme.test","aud":"gfct","exp":{exp}}}"#
        ));
        format!("h.{p}.s")
    }

    fn with_store<F: FnOnce()>(f: F) {
        let _g = crate::store::tests::env_lock();
        let dir = crate::store::tests::temp_config_dir("cred");
        std::env::set_var("GF_CONFIG_DIR", &dir);
        let mut st = Store::default();
        st.hosts.insert(
            "https://git.acme.test".into(),
            Host {
                issuer: "https://idp.acme.test".into(),
                client_id: "gfct".into(),
                client_secret: None,
                token_endpoint: "https://idp.acme.test/token".into(),
                id_token: Some(jwt(now() + 3000)),
                refresh_token: None,
                email: Some("alice@acme.test".into()),
            },
        );
        st.save().unwrap();
        f();
        let _ = std::fs::remove_dir_all(dir);
    }

    fn req(s: &str) -> HashMap<String, String> {
        read_request(s.as_bytes())
    }

    #[test]
    fn origin_from_git_request() {
        assert_eq!(
            requested_origin(&req("protocol=https\nhost=git.acme.test\n\n")).as_deref(),
            Some("https://git.acme.test")
        );
        assert_eq!(
            requested_origin(&req("protocol=http\nhost=localhost:8080\npath=x.git\n")).as_deref(),
            Some("http://localhost:8080")
        );
        assert_eq!(requested_origin(&req("protocol=https\n")), None);
    }

    #[test]
    fn get_only_for_exact_origin_and_erase() {
        with_store(|| {
            let mut out = Vec::new();
            get("https://git.acme.test", &mut out).unwrap();
            let s = String::from_utf8(out).unwrap();
            assert!(s.contains("username=alice@acme.test\n"));
            assert!(s.contains("\npassword=h."));

            for other in [
                "https://github.com",
                "https://git.acme.test.evil.example",
                "http://git.acme.test",
                "https://git.acme.test:8443",
            ] {
                let mut out = Vec::new();
                get(other, &mut out).unwrap();
                assert!(out.is_empty(), "{other}");
            }

            // erase avec un autre jeton : rien n'est effacé ; avec le bon : effacé.
            erase("https://git.acme.test", Some("autre")).unwrap();
            assert!(Store::load().unwrap().hosts["https://git.acme.test"]
                .id_token
                .is_some());
            let tok = Store::load().unwrap().hosts["https://git.acme.test"]
                .id_token
                .clone();
            erase("https://git.acme.test", tok.as_deref()).unwrap();
            assert!(Store::load().unwrap().hosts["https://git.acme.test"]
                .id_token
                .is_none());
            let mut out = Vec::new();
            get("https://git.acme.test", &mut out).unwrap();
            assert!(out.is_empty());
        });
    }

    #[test]
    fn erase_then_get_refreshes_id_token() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        // Émetteur et point de jeton sur la boucle locale (D9 : même machine, accepté).
        let issuer = format!("http://{addr}");
        let new_tok = jwt_iss(now() + 86_400, &issuer);
        let new_tok_srv = new_tok.clone();
        let srv = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let mut n = 0;
            loop {
                let k = stream.read(&mut buf[n..]).unwrap();
                if k == 0 {
                    break;
                }
                n += k;
                let s = String::from_utf8_lossy(&buf[..n]);
                if let Some((hdr, body)) = s.split_once("\r\n\r\n") {
                    let cl: usize = hdr
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse().ok())?
                        })
                        .unwrap_or(0);
                    if body.len() >= cl {
                        assert!(body.contains("grant_type=refresh_token"), "{body}");
                        assert!(body.contains("refresh_token=rt-init"), "{body}");
                        assert!(body.contains("client_id=gfct"), "{body}");
                        break;
                    }
                }
            }
            let json = format!(r#"{{"id_token":"{new_tok_srv}","refresh_token":"rt-new"}}"#);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                json.len(),
                json
            );
            stream.write_all(resp.as_bytes()).unwrap();
        });

        with_store(|| {
            let mut st = Store::load().unwrap();
            let host = st.hosts.get_mut("https://git.acme.test").unwrap();
            let old_tok = host.id_token.clone().unwrap();
            host.issuer = issuer.clone();
            host.token_endpoint = format!("http://{addr}/oauth/token");
            host.refresh_token = Some("rt-init".into());
            st.save().unwrap();

            // Après un 401, git appelle erase : seul id_token est effacé, refresh_token survit.
            erase("https://git.acme.test", Some(&old_tok)).unwrap();
            let after_erase = &Store::load().unwrap().hosts["https://git.acme.test"];
            assert!(after_erase.id_token.is_none());
            assert_eq!(after_erase.refresh_token.as_deref(), Some("rt-init"));

            // L'appel get suivant renouvelle via refresh_token et persiste le nouveau jeton.
            let mut out = Vec::new();
            get("https://git.acme.test", &mut out).unwrap();
            let s = String::from_utf8(out).unwrap();
            assert_eq!(s, format!("username=alice@acme.test\npassword={new_tok}\n"));

            let after_get = &Store::load().unwrap().hosts["https://git.acme.test"];
            assert_eq!(after_get.id_token.as_deref(), Some(new_tok.as_str()));
            assert_eq!(after_get.refresh_token.as_deref(), Some("rt-new"));
        });
        srv.join().unwrap();
    }

    /// D10 : une valeur contenant \n, \r ou \0 n'est jamais écrite vers git.
    #[test]
    fn d10_refuses_protocol_injection() {
        for bad_email in [
            "alice@acme.test\nhost=evil.example",
            "alice@acme.test\rx",
            "alice\0@acme.test",
        ] {
            with_store(|| {
                let mut st = Store::load().unwrap();
                st.hosts.get_mut("https://git.acme.test").unwrap().email = Some(bad_email.into());
                st.save().unwrap();
                let mut out = Vec::new();
                assert!(get("https://git.acme.test", &mut out).is_err());
                assert!(out.is_empty(), "{:?}", String::from_utf8_lossy(&out));
            });
        }
        with_store(|| {
            let mut st = Store::load().unwrap();
            let h = st.hosts.get_mut("https://git.acme.test").unwrap();
            h.id_token = Some(format!("{}\nprotocol=http", jwt(now() + 3000)));
            st.save().unwrap();
            let mut out = Vec::new();
            assert!(get("https://git.acme.test", &mut out).is_err());
            assert!(out.is_empty());
        });
    }
}
