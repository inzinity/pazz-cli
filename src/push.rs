//! `pazz push github`: copy this scope's secrets into a repository's GitHub Actions secrets. The
//! vault stays the place a value is changed; this carries it to CI so a rotation is one command.
use crate::ctx::Ctx;
use crate::{envs, guard, ops, runner, store};
use anyhow::{Context, Result, bail};
use std::io::Write;
use std::process::{Command, Stdio};

/// GitHub's rule for a secret name; `GITHUB_` is reserved.
fn secret_name_ok(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with("GITHUB_")
        && !name.starts_with(|c: char| c.is_ascii_digit())
        && name
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
}

/// A repository or environment name goes to `gh` as an argument, so it must not look like a flag.
fn plain(s: &str, what: &str) -> Result<()> {
    if s.is_empty() || s.starts_with('-') || !s.chars().all(|c| c.is_ascii_alphanumeric() || "-_./".contains(c)) {
        bail!("{what} {:?} is not a plain name", pazz_core::clean(s));
    }
    Ok(())
}

fn repo_name(s: &str) -> Result<()> {
    plain(s, "repository")?;
    if s.matches('/').count() != 1 || s.starts_with('/') || s.ends_with('/') {
        bail!("repository {:?} is not OWNER/REPO", pazz_core::clean(s));
    }
    Ok(())
}

fn gh_error(e: std::io::Error) -> anyhow::Error {
    anyhow::Error::new(e).context("running gh (is the GitHub CLI installed and logged in?)")
}

/// The repository of the current directory, as `gh` sees it.
fn current_repo() -> Result<String> {
    let out = Command::new("gh")
        .args(["repo", "view", "--json", "nameWithOwner", "--jq", ".nameWithOwner"])
        .output()
        .map_err(gh_error)?;
    let repo = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if !out.status.success() || repo.is_empty() {
        bail!("this directory is not a GitHub repository; name one with --repo OWNER/REPO");
    }
    Ok(repo)
}

fn set_secret(name: &str, value: &str, repo: &str, environment: Option<&str>) -> Result<()> {
    let mut c = Command::new("gh");
    c.args(["secret", "set", name, "--repo", repo]);
    if let Some(e) = environment {
        c.args(["--env", e]);
    }
    // on stdin, never as an argument: arguments show up in `ps`
    let mut child = c.stdin(Stdio::piped()).spawn().map_err(gh_error)?;
    // gh may exit without reading (not logged in, no access): its own message is the useful one
    let _ = child
        .stdin
        .take()
        .context("gh has no stdin")?
        .write_all(value.as_bytes());
    if !child.wait()?.success() {
        bail!("gh could not set {name} on {repo}");
    }
    Ok(())
}

pub fn github(
    cx: &Ctx,
    only: &[String],
    repo: Option<&str>,
    environment: Option<&str>,
    dry_run: bool,
    yes: bool,
) -> Result<()> {
    guard::require_human("push github")?;
    if let Some(e) = environment {
        plain(e, "GitHub environment")?;
        if e.contains('/') {
            bail!("GitHub environment {:?} is not a plain name", pazz_core::clean(e));
        }
    }
    let entries = runner::select(runner::scope_entries(cx, &store::scope_prefix(), "")?, only)?;
    if entries.is_empty() {
        bail!("no secrets in this scope to push");
    }
    if let Some((k, _)) = entries.iter().find(|(k, _)| !secret_name_ok(k)) {
        bail!(
            "{} is not a name GitHub accepts for a secret (letters, digits and _, no leading digit, no GITHUB_ prefix); push the others by name",
            pazz_core::clean(k)
        );
    }
    let repo = match repo {
        Some(r) => {
            repo_name(r)?;
            r.to_string()
        }
        None => current_repo()?,
    };
    let target = match environment {
        Some(e) => format!("{repo}, environment {e}"),
        None => format!("{repo} (all environments)"),
    };
    // a repository-level secret feeds every GitHub environment that lacks its own
    if environment.is_none() && cx.env.as_deref().is_some_and(|e| envs::is_protected(Some(cx), e)) {
        eprintln!(
            "[pazz] these are protected-environment values going to a repository-level secret, which every GitHub environment can read; --github-env keeps them to one"
        );
    }
    eprintln!("to {target}:");
    for (k, _) in &entries {
        eprintln!("  {k}");
    }
    if dry_run {
        return Ok(());
    }
    if !yes && !ops::confirm(&format!("set {} secrets on {target}?", entries.len()))? {
        bail!("nothing pushed (confirm on a terminal, or pass --yes)");
    }
    store::prefetch(cx, &entries.iter().map(|(_, p)| p.as_str()).collect::<Vec<_>>())?;
    let mut done = 0;
    for (k, p) in &entries {
        let Some(v) = runner::value_if_readable(cx, p)? else {
            continue;
        };
        if let Err(e) = set_secret(k, &v, &repo, environment) {
            bail!("{e} ({done} of {} set before this)", entries.len());
        }
        done += 1;
    }
    eprintln!("set {done} secrets on {target}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn github_secret_names() {
        assert!(secret_name_ok("FLY_API_TOKEN"));
        assert!(secret_name_ok("DB_2"));
        assert!(!secret_name_ok("GITHUB_TOKEN"));
        assert!(!secret_name_ok("2FA"));
        assert!(!secret_name_ok("A-B"));
        assert!(!secret_name_ok(""));
    }

    #[test]
    fn names_that_look_like_flags_are_refused() {
        assert!(plain("acme/app", "repository").is_ok());
        assert!(plain("--repo", "repository").is_err());
        assert!(plain("a b", "repository").is_err());
    }

    #[test]
    fn a_repository_is_owner_slash_repo() {
        assert!(repo_name("acme/app").is_ok());
        assert!(repo_name("app").is_err());
        assert!(repo_name("a/b/c").is_err());
        assert!(repo_name("/app").is_err());
        assert!(repo_name("acme/").is_err());
    }
}
