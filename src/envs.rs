//! Environments from the user's config and the selected vault; the rules are `pazz_core::envs`.
//! The environment comes from `--env`/`PAZZ_ENV`, else the directory's default (`pazz env set`).
use crate::ctx::Ctx;
use crate::vault;
use anyhow::{Result, bail};
use pazz_core::policy;
use std::path::Path;

/// Yours (the defaults, or what you set with `pazz env protect`) and, once a vault is selected, the
/// vault's own list, which binds everyone who uses it.
pub fn protected(cfg: &vault::Config, cx: Option<&Ctx>) -> Result<Vec<String>> {
    let of_vault = cx.map(crate::store::vault_protected).transpose()?.unwrap_or_default();
    Ok(pazz_core::envs::protected(cfg.protected_envs.as_deref(), &of_vault))
}

pub fn is_protected(cx: Option<&Ctx>, e: &str) -> bool {
    vault::load()
        .and_then(|c| protected(&c, cx))
        .map(|p| p.iter().any(|p| p == e))
        .unwrap_or(true)
}

/// `explicit`: from `--env`/`PAZZ_ENV`; `none` means the shared values only.
/// `cx`: the selected vault, whose own protected list counts too.
pub fn select(cx: Option<&Ctx>, explicit: Option<&str>, dir: &Path) -> Result<Option<String>> {
    let caller = cx.map_or_else(crate::ctx::caller, |c| c.caller);
    pazz_core::envs::select(
        caller,
        explicit,
        || {
            let cfg = vault::load()?;
            let defaults = cfg.envdefault.iter().map(|d| (vault::expand(&d.path), d.env.clone()));
            Ok(pazz_core::envs::default_for(defaults, dir))
        },
        |e| is_protected(cx, e),
    )
}

pub fn check_shared_write(cx: &Ctx, path: &str) -> Result<()> {
    pazz_core::envs::check_shared_write(path, &protected(&vault::load()?, Some(cx))?, || listed(cx))
}

/// A person storing a shared value where protected environments exist: agents and every
/// environment will use it, so a credential that can reach production belongs in that
/// environment (`--env prod`). Asked, unless `--env none` said shared on purpose.
pub fn confirm_shared_write(cx: &Ctx, path: &str) -> Result<()> {
    if cx.shared_chosen {
        return Ok(());
    }
    let Some(e) = pazz_core::envs::protected_heir(path, &protected(&vault::load()?, Some(cx))?, || listed(cx))? else {
        return Ok(());
    };
    if !crate::ops::confirm(&format!(
        "{} is shared: agents and every environment, {e} included, will use it. A credential that can reach {e} belongs in @{e} (--env {e}). Store it shared?",
        pazz_core::clean(path)
    ))? {
        bail!(
            "not stored: {} would be shared with agents and every environment; use --env <env> for one environment, or --env none to store it shared",
            pazz_core::clean(path)
        );
    }
    Ok(())
}

/// Every entry in the vault. A store that can't be listed is an error: an empty list would skip
/// the protected-environment question.
fn listed(cx: &Ctx) -> Result<Vec<String>> {
    if crate::store::on_backend(cx) {
        crate::store::guarded(cx).names()
    } else {
        Ok(crate::store::all_secrets(cx, "")?)
    }
}

/// Agents may not touch entries of protected environments, by any path.
pub fn check_agent_path(cx: &Ctx, path: &str) -> Result<()> {
    if let Some(e) = pazz_core::env_of(path) {
        policy::check_env(cx.caller, e, is_protected(Some(cx), e), None)?;
    }
    Ok(())
}
