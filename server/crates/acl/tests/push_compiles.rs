//! Propriété (SEC-14, remediation-plan B2.10) : tout push de fichiers de droits accepté par
//! `check_push` laisse des règles qui se compilent pour chaque identité. Jeu d'essai : les
//! règles de tests/fixtures/company-repo, des noms de dossiers variés (dont exotiques) et plusieurs
//! auteurs.

use std::collections::BTreeMap;
use std::path::Path;

use acl::push_policy::{check_push, Change, Entry, PushCommit, PushContext};
use acl::Acl;

fn walk(dir: &Path, rel: &str, out: &mut BTreeMap<String, String>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let e = e.unwrap();
        let name = e.file_name().into_string().unwrap();
        if name == ".git" {
            continue;
        }
        let p = if rel.is_empty() {
            name.clone()
        } else {
            format!("{rel}/{name}")
        };
        if e.file_type().unwrap().is_dir() {
            walk(&e.path(), &p, out);
        } else {
            out.insert(p, std::fs::read_to_string(e.path()).unwrap_or_default());
        }
    }
}

fn is_rights(p: &str) -> bool {
    p.starts_with(".org/") || p.ends_with(".permissions")
}

#[test]
fn accepted_rights_pushes_always_compile() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/company-repo");
    let mut all = BTreeMap::new();
    walk(&root, "", &mut all);
    let rights: BTreeMap<String, String> = all
        .iter()
        .filter(|(p, _)| is_rights(p))
        .map(|(p, t)| (p.clone(), t.clone()))
        .collect();
    let paths: Vec<String> = all.keys().cloned().collect();
    let base = Acl::from_files(rights.iter().map(|(p, t)| (p.as_str(), t.as_str()))).unwrap();
    let mut users: Vec<String> = base.admins.iter().cloned().collect();
    for m in base.groups.values() {
        users.extend(m.iter().cloned());
    }
    users.extend(["inconnu".to_string()]);
    users.sort();
    users.dedup();

    // Dossiers existants (chaque .permissions) et noms candidats, ordinaires ou exotiques.
    let dirs: Vec<String> = rights
        .keys()
        .filter(|p| p.ends_with(".permissions"))
        .map(|p| {
            p.trim_end_matches(".permissions")
                .trim_end_matches('/')
                .to_string()
        })
        .collect();
    let names = [
        "nouveau",
        "sprint-1",
        "à voir",
        "nom avec espace",
        "a]:[::rh",
        "x,::y",
        "ok.v2",
        "..",
    ];
    let bodies = [
        "version: 2\ngrants:\n  \"@all\": read\n",
        "version: 2\ninherit: false\ngrants:\n  \"@all\": write\n",
    ];
    let mut accepted = 0;
    for user in &users {
        for d in &dirs {
            for n in names {
                for body in bodies {
                    let path = if d.is_empty() {
                        format!("{n}/.permissions")
                    } else {
                        format!("{d}/{n}/.permissions")
                    };
                    let commit = PushCommit {
                        id: "c".into(),
                        changes: vec![Change {
                            path: path.clone(),
                            old: None,
                            new: Some(Entry {
                                mode: 0o100644,
                                oid: "1".repeat(40),
                                size: body.len() as u64,
                                text: Some(body.to_string()),
                            }),
                        }],
                    };
                    let ctx = PushContext {
                        user,
                        base: &base,
                        base_rights: &rights,
                        upstream_paths: &paths,
                        max_file_bytes: 1 << 20,
                    };
                    if !check_push(&ctx, &[commit]).is_empty() {
                        continue;
                    }
                    accepted += 1;
                    let mut after = rights.clone();
                    after.insert(path.clone(), body.to_string());
                    let acl = Acl::from_files(after.iter().map(|(p, t)| (p.as_str(), t.as_str())))
                        .unwrap_or_else(|e| panic!("{path} accepté mais règles invalides : {e}"));
                    for u in &users {
                        assert!(
                            acl.compile(u).is_ok(),
                            "{path} poussé par {user} accepté, filtre de {u} non compilable"
                        );
                    }
                }
            }
        }
    }
    assert!(accepted > 0, "aucun push accepté : jeu d'essai sans valeur");
}
