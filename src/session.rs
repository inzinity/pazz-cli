//! What an agent session or a container may be served, from this machine's vault and config; the
//! rules are `pazz_core::session`.
use crate::ctx::Ctx;
use crate::{envs, store, vault};
use anyhow::Result;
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

/// The scope a session for `project` would serve.
pub(crate) fn project_scope(project: &Path) -> Result<String> {
    let scope = store::scope_prefix_at(&vault::project_of(project));
    pazz_core::session::check_scope(&scope, project)?;
    Ok(scope)
}

pub(crate) fn check_protected(cx: &Ctx, names: &[String]) -> Result<()> {
    pazz_core::session::check_opened(names, |e| envs::is_protected(Some(cx), e))
}

pub(crate) fn allowed_envs(cx: &Ctx, explicit: &[String]) -> Result<Vec<String>> {
    let protected = envs::protected(&vault::load()?, Some(cx))?;
    pazz_core::session::allowed_envs(explicit, &protected, || store::all_secrets(cx, ""))
}
