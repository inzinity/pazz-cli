//! Names pazz accepts: store paths, environments, vaults.
use anyhow::{Result, bail};

/// Strips terminal control characters from text that came from the store (names, metadata), which a
/// hostile remote could otherwise use to inject escape sequences or fake output into a transcript.
pub fn clean(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .take(300)
        .collect()
}

/// Lowercase letters, digits, `-` and `_`: names of vaults, environments, deployments.
pub fn check_word(n: &str, what: &str, max: usize) -> Result<()> {
    if n.is_empty()
        || n.len() > max
        || !n
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
    {
        bail!("{what} names are lowercase letters, digits, - and _ (max {max})");
    }
    Ok(())
}

pub fn check_env(e: &str) -> Result<()> {
    if e == "none" {
        bail!("`none` means shared values only; it can't name an environment");
    }
    check_word(e, "environment", 32)
}

/// The environment a store path belongs to, if any.
pub fn env_of(path: &str) -> Option<&str> {
    path.split('/').find_map(|c| c.strip_prefix('@'))
}

/// Dot-components are rejected so a secret can never be named `.identity`, `.git`, or `..`.
pub fn check_name(n: &str) -> Result<()> {
    if n.split('/')
        .filter_map(|c| c.strip_prefix('@'))
        .any(|e| check_env(e).is_err())
    {
        bail!("invalid environment in path {n:?}");
    }
    if n.split('/')
        .any(|c| c.is_empty() || c.starts_with('.') || c.contains(['\\', '\0', ':']))
        && !n.is_empty()
    {
        bail!(
            "invalid path {n:?}: no empty or dot-prefixed parts (a hidden directory like ~/.foo needs `pazz scope set <name>`)"
        );
    }
    Ok(())
}

/// An entry's store path, checked: what a store is asked for and what pazz accepts from one.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Name(String);

impl Name {
    pub fn new(n: &str) -> Result<Name> {
        if n.is_empty() {
            bail!("give the secret a name");
        }
        check_name(n)?;
        Ok(Name(n.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for Name {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// The environment variable a secret's name becomes: `db-url` is `DB_URL`.
pub fn env_name(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect()
}

/// Only the variables named in `only` (secret names or variable names), or all when it's empty.
/// A missing one is an error, so a command never starts without a secret it said it needs.
pub fn select<T>(items: Vec<(String, T)>, only: &[String]) -> Result<Vec<(String, T)>> {
    if only.is_empty() {
        return Ok(items);
    }
    let want: Vec<String> = only.iter().map(|n| env_name(n)).collect();
    if let Some(m) = want.iter().find(|w| !items.iter().any(|(k, _)| k == *w)) {
        bail!("no secret {} in this scope", clean(m));
    }
    Ok(items.into_iter().filter(|(k, _)| want.contains(k)).collect())
}

/// Text an agent influenced, made safe to show in a dialog: no control characters, line or
/// paragraph separators, or invisible formatting (bidi overrides, zero-width), and at most `max`
/// characters, so it can't rearrange or push away what pazz itself says.
pub fn dialog_text(s: &str, max: usize) -> String {
    let invisible = |c: char| {
        matches!(c,
            '\u{00AD}' | '\u{061C}' | '\u{180E}' | '\u{200B}'..='\u{200F}' | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{2069}' | '\u{FEFF}')
    };
    let mut out: String = s
        .chars()
        .map(|c| if c.is_control() || invisible(c) { ' ' } else { c })
        .take(max)
        .collect();
    if s.chars().count() > max {
        out.push('…');
    }
    out
}

/// A new random value: letters and digits, and symbols unless `no_symbols`.
pub fn random_value(len: usize, no_symbols: bool) -> zeroize::Zeroizing<String> {
    use rand::RngExt;
    let alpha: &[u8] = if no_symbols {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    } else {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*()-_=+[]{};:,.<>?"
    };
    let mut rng = rand::rng();
    zeroize::Zeroizing::new(
        (0..len)
            .map(|_| alpha[rng.random_range(0..alpha.len())] as char)
            .collect::<String>(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_names() {
        assert_eq!(env_name("db-url"), "DB_URL");
        assert_eq!(env_name("my.api key"), "MY_API_KEY");
    }
}
