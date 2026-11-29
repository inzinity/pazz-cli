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
// `--env none` given on purpose: a shared write is what the person asked for
static SHARED_CHOSEN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

const DEFAULT_PROTECTED: &[&str] = &["prod", "production", "live"];

pub fn current() -> Option<String> {
    CURRENT.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

pub fn set(e: Option<String>) {
    *CURRENT.lock().unwrap_or_else(|e| e.into_inner()) = e;
}

pub fn validate(e: &str) -> Result<()> {
    if e == "none" {
        bail!("`none` means shared values only; it can't name an environment");
    }
    crate::vault::check_name(e, "environment", 32)
}

/// Yours (the defaults, or what you set with `pazz env protect`) and, once a vault is selected, the
/// vault's own list, which binds everyone who uses it.
pub fn protected(cfg: &vault::Config) -> Vec<String> {
    let mut list = local_protected(cfg);
    if vault::selected().is_some() {
        for e in crate::store::vault_protected() {
            if !list.contains(&e) {
                list.push(e);
            }
        }
    }
    list
}

pub fn local_protected(cfg: &vault::Config) -> Vec<String> {
    cfg.protected_envs
        .clone()
        .unwrap_or_else(|| DEFAULT_PROTECTED.iter().map(|s| s.to_string()).collect())
}

pub fn defaults() -> Vec<String> {
    DEFAULT_PROTECTED.iter().map(|s| s.to_string()).collect()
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
    SHARED_CHOSEN.store(explicit == Some("none"), std::sync::atomic::Ordering::Relaxed);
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
    if let Some(e) = protected_heir(path)? {
        bail!(
            "{} is shared, so protected environment {e:?} would use it too; agents change only environment values here (e.g. --env dev), or ask the user",
            guard::clean(path)
        );
    }
    Ok(())
}

/// A person storing a shared value where protected environments exist: agents and every
/// environment will use it, so a credential that can reach production belongs in that
/// environment (`--env prod`). Asked, unless `--env none` said shared on purpose.
pub fn confirm_shared_write(path: &str) -> Result<()> {
    if SHARED_CHOSEN.load(std::sync::atomic::Ordering::Relaxed) {
        return Ok(());
    }
    let Some(e) = protected_heir(path)? else { return Ok(()) };
    if !crate::ops::confirm(&format!(
        "{} is shared: agents and every environment, {e} included, will use it. A credential that can reach {e} belongs in @{e} (--env {e}). Store it shared?",
        guard::clean(path)
    ))? {
        bail!(
            "not stored: {} would be shared with agents and every environment; use --env <env> for one environment, or --env none to store it shared",
            guard::clean(path)
        );
    }
    Ok(())
}

/// A protected environment that would inherit the shared entry `path`, if any.
fn protected_heir(path: &str) -> Result<Option<String>> {
    if of_path(path).is_some() {
        return Ok(None);
    }
    let dir = path.rsplit_once('/').map_or("", |x| x.0);
    let protected = protected(&vault::load()?);
    // `a` is `b` or one of its parents
    let covers = |a: &str, b: &str| a.is_empty() || a == b || b.starts_with(&format!("{a}/"));
    // a store that can't be listed is an error: an empty list would skip the question
    let all = if crate::store::on_backend() {
        crate::backend::paths()?
    } else {
        crate::store::all_secrets("")
    };
    for p in all {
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
