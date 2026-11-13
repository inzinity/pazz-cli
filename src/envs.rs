//! Environments (dev, test, prod, …): a reserved `@name` level inside a scope.
//!
//! `myapp/DB_URL` is the shared value; `myapp/@prod/DB_URL` overrides it when the `prod` environment is
//! selected. The environment comes from `--env`/`PAZZ_ENV`, else the directory's default (`pazz env set`).
//! Protected environments (default: prod, production, live) are refused inside agent sessions.
use crate::{guard, vault};
use anyhow::{Result, bail};
use std::path::Path;
use std::sync::Mutex;

static CURRENT: Mutex<Option<String>> = Mutex::new(None);

const DEFAULT_PROTECTED: &[&str] = &["prod", "production", "live"];

pub fn current() -> Option<String> {
    CURRENT.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

pub fn set(e: Option<String>) {
    *CURRENT.lock().unwrap_or_else(|e| e.into_inner()) = e;
}

pub fn validate(e: &str) -> Result<()> {
    if e.is_empty()
        || e.len() > 32
        || e == "none"
        || !e
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
    {
        bail!("environment names are lowercase letters, digits, - and _ (max 32)");
    }
    Ok(())
}

pub fn protected(cfg: &vault::Config) -> Vec<String> {
    cfg.protected_envs
        .clone()
        .unwrap_or_else(|| DEFAULT_PROTECTED.iter().map(|s| s.to_string()).collect())
}

pub fn is_protected(e: &str) -> bool {
    vault::load()
        .map(|c| protected(&c).iter().any(|p| p == e))
        .unwrap_or(true)
}

/// Default environment for a canonical directory; longest configured path wins.
pub fn default_for(cfg: &vault::Config, dir: &Path) -> Option<String> {
    cfg.envdefault
        .iter()
        .filter_map(|d| {
            let p = vault::expand(&d.path);
            dir.starts_with(&p).then(|| (p.components().count(), d.env.clone()))
        })
        .max_by_key(|x| x.0)
        .map(|x| x.1)
}

/// `explicit`: from `--env`/`PAZZ_ENV`; `none` means the shared values only.
pub fn select(explicit: Option<&str>, dir: &Path) -> Result<Option<String>> {
    let e = match explicit {
        Some("none") | Some("") => None,
        Some(x) => Some(x.to_string()),
        None => default_for(&vault::load()?, dir),
    };
    if let Some(e) = &e {
        validate(e)?;
        if guard::agent_session() && is_protected(e) {
            bail!("environment {e:?} is protected from agents; ask the user (or use the broker with --allow-env)");
        }
    }
    Ok(e)
}

/// The environment a store path belongs to, if any.
pub fn of_path(path: &str) -> Option<&str> {
    path.split('/').find_map(|c| c.strip_prefix('@'))
}

/// Shared values reach every environment that doesn't override them, protected ones included. So an
/// agent can't create, change or remove a shared entry that a protected environment would inherit:
/// it could otherwise switch off TLS checks or redirect an API for prod runs.
pub fn check_shared_write(path: &str) -> Result<()> {
    if of_path(path).is_some() {
        return Ok(());
    }
    let dir = path.rsplit_once('/').map_or("", |x| x.0);
    let protected = protected(&vault::load()?);
    // `a` is `b` or one of its parents
    let covers = |a: &str, b: &str| a.is_empty() || a == b || b.starts_with(&format!("{a}/"));
    for p in crate::store::all_secrets("") {
        let Some((base, rest)) = p.split_once("/@").or_else(|| p.strip_prefix('@').map(|r| ("", r))) else {
            continue;
        };
        let e = rest.split('/').next().unwrap_or_default();
        if protected.iter().any(|x| x == e) && (covers(base, dir) || covers(dir, base)) {
            bail!(
                "{} is shared, so protected environment {e:?} would use it too; agents change only environment values here (e.g. --env dev), or ask the user",
                guard::clean(path)
            );
        }
    }
    Ok(())
}

/// Agents may not touch entries of protected environments, by any path.
pub fn check_agent_path(path: &str) -> Result<()> {
    if guard::agent_session()
        && let Some(e) = of_path(path)
        && is_protected(e)
    {
        bail!(
            "{} belongs to protected environment {e:?}; agents cannot use it",
            guard::clean(path)
        );
    }
    Ok(())
}
