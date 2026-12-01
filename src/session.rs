//! What an agent session or a container may be served, shared by `pazz claude`, `pazz codex` and
//! `pazz container`.
use crate::ctx::Ctx;
use crate::{envs, store, vault};
use anyhow::{Result, bail};
use pazz_core::{Caller, policy};
use std::path::Path;

pub(crate) fn home_relative(p: &Path) -> String {
    match dirs::home_dir().and_then(|h| {
        p.strip_prefix(h.canonicalize().unwrap_or(h))
            .ok()
            .map(Path::to_path_buf)
    }) {
        Some(r) => format!("~/{}", r.display()),
        None => p.display().to_string(),
    }
}

/// The scope a session for `project` would serve; never the whole vault or an environment level.
pub(crate) fn project_scope(project: &Path) -> Result<String> {
    let scope = store::scope_prefix_at(&vault::project_of(project));
    if scope.is_empty() {
        bail!(
            "{} maps to the whole vault (it is $HOME, or outside $HOME without a scope name). Start from a project directory, or give this one a name first: pazz scope set <name>",
            project.display()
        );
    }
    if pazz_core::env_of(&scope).is_some() {
        bail!("start from the project directory, not from inside an @environment directory");
    }
    Ok(scope)
}

/// `--allow-protected`: environments that are protected, opened for one session or container.
pub(crate) fn check_protected(cx: &Ctx, names: &[String]) -> Result<()> {
    for e in names {
        pazz_core::check_env(e)?;
        if !envs::is_protected(Some(cx), e) {
            bail!("{e} isn't protected; use --allow-env {e}");
        }
    }
    Ok(())
}

/// Every environment in this vault the agent may use: the ones asked for, or all unprotected ones.
pub(crate) fn allowed_envs(cx: &Ctx, explicit: &[String]) -> Result<Vec<String>> {
    let protected = envs::protected(&vault::load()?, Some(cx));
    if !explicit.is_empty() {
        for e in explicit {
            pazz_core::check_env(e)?;
            // `--allow-env` opens nothing: protected ones come only by `--allow-protected`
            policy::check_env(Caller::Session, e, protected.contains(e), Some((explicit, &[])))?;
        }
        return Ok(explicit.to_vec());
    }
    let mut out: Vec<String> = Vec::new();
    for p in store::all_secrets(cx, "") {
        if let Some(e) = pazz_core::env_of(&p)
            && !protected.iter().any(|x| x == e)
            && !out.iter().any(|x| x == e)
        {
            out.push(e.to_string());
        }
    }
    out.sort();
    Ok(out)
}
