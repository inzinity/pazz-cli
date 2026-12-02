//! What an agent session or a container may be served (`pazz claude`, `pazz codex`, `pazz container`):
//! one project's scope and the environments allowed for it.
use crate::{Caller, check_env, env_of, policy};
use anyhow::{Result, bail};
use std::path::Path;

/// The scope a session for `project` serves: never the whole vault or an environment level.
pub fn check_scope(scope: &str, project: &Path) -> Result<()> {
    if scope.is_empty() {
        bail!(
            "{} maps to the whole vault (it is $HOME, or outside $HOME without a scope name). Start from a project directory, or give this one a name first: pazz scope set <name>",
            project.display()
        );
    }
    if env_of(scope).is_some() {
        bail!("start from the project directory, not from inside an @environment directory");
    }
    Ok(())
}

/// `--allow-protected`: environments that are protected, opened for one session or container.
pub fn check_opened(names: &[String], is_protected: impl Fn(&str) -> bool) -> Result<()> {
    for e in names {
        check_env(e)?;
        if !is_protected(e) {
            bail!("{e} isn't protected; use --allow-env {e}");
        }
    }
    Ok(())
}

/// Every environment the agent may use: the ones asked for, or all unprotected ones among the
/// vault's entries (`names`, read only then).
pub fn allowed_envs(
    explicit: &[String],
    protected: &[String],
    names: impl FnOnce() -> Result<Vec<String>>,
) -> Result<Vec<String>> {
    if !explicit.is_empty() {
        for e in explicit {
            check_env(e)?;
            // `--allow-env` opens nothing: protected ones come only by `--allow-protected`
            policy::check_env(Caller::Session, e, protected.contains(e), Some((explicit, &[])))?;
        }
        return Ok(explicit.to_vec());
    }
    let mut out: Vec<String> = Vec::new();
    for p in names()? {
        if let Some(e) = env_of(&p)
            && !protected.iter().any(|x| x == e)
            && !out.iter().any(|x| x == e)
        {
            out.push(e.to_string());
        }
    }
    out.sort();
    Ok(out)
}
