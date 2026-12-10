//! Valeur secrète (jeton amont, en-tête d'autorisation) : jamais affichée par `Debug` ni
//! `Display` (SEC-25). La valeur ne sort que par [`Secret::expose`], à l'endroit où elle est
//! envoyée.

#[derive(Clone, PartialEq, Eq)]
pub struct Secret(String);

impl Secret {
    pub fn new(value: impl Into<String>) -> Self {
        Secret(value.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("***")
    }
}

impl std::fmt::Display for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("***")
    }
}

/// Texte venu de l'extérieur (jeton, émetteur, josh) pour un journal : échappé (`{:?}`, donc
/// sans retour à la ligne) et tronqué à `max` caractères.
pub fn loggable(text: &str, max: usize) -> String {
    let cut: String = text.chars().take(max).collect();
    if text.chars().count() > max {
        format!("{cut:?}…")
    } else {
        format!("{cut:?}")
    }
}

/// Sortie de `git` destinée au journal de niveau `debug` : identifiants des adresses
/// (`://utilisateur:jeton@` → `://…@`) et valeur de tout en-tête `Authorization` masqués.
pub fn mask_credentials(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for (i, line) in text.split('\n').enumerate() {
        if i > 0 {
            out.push('\n');
        }
        let lower = line.to_ascii_lowercase();
        if let Some(at) = lower.find("authorization") {
            out.push_str(&line[..at]);
            out.push_str("Authorization: ***");
            continue;
        }
        let mut rest = line;
        while let Some(i) = rest.find("://") {
            let (before, after) = rest.split_at(i + 3);
            out.push_str(before);
            let end = after
                .find(|c: char| c == '/' || c.is_whitespace())
                .unwrap_or(after.len());
            match after[..end].rfind('@') {
                Some(at) => {
                    out.push('…');
                    rest = &after[at..];
                }
                None => rest = after,
            }
        }
        out.push_str(rest);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn never_printed() {
        let s = Secret::new("Basic c3ZjOnNlY3JldA==");
        assert_eq!(format!("{s}"), "***");
        assert_eq!(format!("{s:?}"), "***");
        assert_eq!(format!("{:?}", Some(s.clone())), "Some(***)");
        assert_eq!(s.expose(), "Basic c3ZjOnNlY3JldA==");
    }

    #[test]
    fn loggable_escapes_and_truncates() {
        assert_eq!(loggable("k1\r\nINJECTE", 200), "\"k1\\r\\nINJECTE\"");
        assert_eq!(loggable("abcdef", 3), "\"abc\"…");
        assert!(!loggable("a\nb", 10).contains('\n'));
    }

    #[test]
    fn credentials_are_masked() {
        let raw = "fatal: unable to access 'http://svc:jeton-x@127.0.0.1:8000/o/r.git/'\n\
                   > Authorization: Basic c3ZjOmpldG9u\nremote: Write access to repository not granted";
        let m = mask_credentials(raw);
        assert!(!m.contains("jeton-x") && !m.contains("c3ZjOmpldG9u"), "{m}");
        assert!(m.contains("http://…@127.0.0.1:8000/o/r.git/"), "{m}");
        assert!(m.contains("Write access to repository not granted"));
        assert_eq!(
            mask_credentials("https://github.com/o/r"),
            "https://github.com/o/r"
        );
    }
}
