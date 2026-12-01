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
