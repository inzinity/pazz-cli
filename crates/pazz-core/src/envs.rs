//! Environments (dev, test, prod, …): a reserved `@name` level inside a scope.
//!
//! `myapp/DB_URL` is the shared value; `myapp/@prod/DB_URL` overrides it when the `prod` environment is
//! selected. Protected environments (default: prod, production, live) are refused to agents unless a
//! person opens one for a session. The program around the core supplies the lists; the rules are here.
use crate::{Caller, check_env, clean, env_of, policy};
use anyhow::{Result, bail};
use std::path::{Path, PathBuf};

const DEFAULT_PROTECTED: &[&str] = &["prod", "production", "live"];

pub fn defaults() -> Vec<String> {
    DEFAULT_PROTECTED.iter().map(|s| s.to_string()).collect()
}

/// Yours (`own`, the defaults when you set none) and the vault's own list, which binds everyone who
/// uses it.
pub fn protected(own: Option<&[String]>, vault: &[String]) -> Vec<String> {
    let mut list = own.map_or_else(defaults, <[String]>::to_vec);
    for e in vault {
        if !list.contains(e) {
            list.push(e.clone());
        }
    }
    list
}

/// Default environment for a canonical directory, from (directory, environment) pairs; the longest
/// directory wins.
pub fn default_for(defaults: impl IntoIterator<Item = (PathBuf, String)>, dir: &Path) -> Option<String> {
    defaults
        .into_iter()
        .filter_map(|(p, e)| dir.starts_with(&p).then(|| (p.components().count(), e)))
        .max_by_key(|x| x.0)
        .map(|x| x.1)
}

/// The environment a command works in. `explicit`: from `--env`/`PAZZ_ENV`, where `none` (or empty)
/// means the shared values only; without it, the directory's `default`.
pub fn select(
    caller: Caller,
    explicit: Option<&str>,
    default: impl FnOnce() -> Result<Option<String>>,
    is_protected: impl FnOnce(&str) -> bool,
) -> Result<Option<String>> {
    let e = match explicit {
        Some("none") | Some("") => None,
        Some(x) => Some(x.to_string()),
        None => default()?,
    };
    if let Some(e) = &e {
        check_env(e)?;
        policy::check_env(caller, e, is_protected(e), None)?;
    }
    Ok(e)
}

/// A protected environment that would inherit the shared entry `path`, if any: one with an entry at
/// `path`'s level, a parent or a child of it. `names` lists the vault, read only for a shared entry.
pub fn protected_heir(
    path: &str,
    protected: &[String],
    names: impl FnOnce() -> Result<Vec<String>>,
) -> Result<Option<String>> {
    if env_of(path).is_some() {
        return Ok(None);
    }
    let dir = path.rsplit_once('/').map_or("", |x| x.0);
    // `a` is `b` or one of its parents
    let covers = |a: &str, b: &str| a.is_empty() || a == b || b.starts_with(&format!("{a}/"));
    for p in names()? {
        let Some((base, rest)) = p.split_once("/@").or_else(|| p.strip_prefix('@').map(|r| ("", r))) else {
            continue;
        };
        let e = rest.split('/').next().unwrap_or_default();
        if protected.iter().any(|x| x == e) && (covers(base, dir) || covers(dir, base)) {
            return Ok(Some(e.to_string()));
        }
    }
    Ok(None)
}

/// Shared values reach every environment that doesn't override them, protected ones included. So an
/// agent can't create, change or remove a shared entry that a protected environment would inherit:
/// it could otherwise switch off TLS checks or redirect an API for prod runs.
pub fn check_shared_write(path: &str, protected: &[String], names: impl FnOnce() -> Result<Vec<String>>) -> Result<()> {
    if let Some(e) = protected_heir(path, protected, names)? {
        bail!(
            "{} is shared, so protected environment {e:?} would use it too; agents change only environment values here (e.g. --env dev), or ask the user",
            clean(path)
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(n: &[&str]) -> impl FnOnce() -> Result<Vec<String>> {
        let n: Vec<String> = n.iter().map(|s| s.to_string()).collect();
        move || Ok(n)
    }

    #[test]
    fn a_shared_entry_a_protected_environment_inherits_is_found() {
        let prod = ["prod".to_string()];
        let heir = |path, n: &[&str]| protected_heir(path, &prod, names(n)).unwrap();
        assert_eq!(heir("app/key", &["app/@prod/db"]), Some("prod".into()));
        assert_eq!(heir("app/key", &["app/sub/@prod/db"]), Some("prod".into()));
        assert_eq!(heir("app/sub/key", &["@prod/db"]), Some("prod".into()));
        assert_eq!(heir("app/key", &["other/@prod/db", "app/@dev/db"]), None);
        // an environment's own entry has no heirs, and the vault isn't listed for it
        assert_eq!(protected_heir("app/@dev/key", &prod, || unreachable!()).unwrap(), None);
    }
}
