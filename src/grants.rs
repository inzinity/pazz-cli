//! Sandbox grants in the user's config: `pazz allow`, and the dialog for `pazz request-access`. The
//! rules are `pazz_core::grants`.
use crate::cli::{AllowCmd, Lifetime};
use crate::ops;
use crate::vault::{self, Config};
use anyhow::{Result, bail};
use pazz_core::approval::{Approval, NO_ANSWER};
use pazz_core::grants::{self, Grant, HOST, LOCAL_PORTS, NEVER, TLS_COMPAT, describe, expired, parse, parse_all};
use pazz_core::{Code, Coded};
use std::path::{Path, PathBuf};

fn expiry(lifetime: Option<&Lifetime>) -> String {
    grants::expiry(lifetime.and_then(|l| l.days), lifetime.is_some_and(|l| l.forever))
}

/// The config, with grants made before expiry existed given the default lifetime from now: they keep
/// working for a while instead of stopping without warning, but no longer last until `allow rm`.
pub fn load() -> Result<Config> {
    let mut cfg = vault::load()?;
    let mut dated = false;
    for g in cfg.grant.iter_mut().filter(|g| g.expires.is_empty()) {
        g.expires = expiry(None);
        dated = true;
    }
    if dated {
        vault::save(&cfg)?;
    }
    Ok(cfg)
}

#[cfg(unix)]
pub fn for_project(cfg: &Config, project: &Path) -> grants::Grants {
    grants::for_project(&cfg.grant, project, vault::expand)
}

fn add(cfg: &mut Config, project: &Path, g: Grant, lifetime: Option<&Lifetime>) {
    grants::add(&mut cfg.grant, project, g, expiry(lifetime));
}

pub fn allow_cmd(cmd: AllowCmd) -> Result<()> {
    let mut cfg = load()?;
    let here = |p: Option<PathBuf>| -> Result<PathBuf> {
        Ok(vault::project_of(
            &p.unwrap_or(std::env::current_dir()?).canonicalize()?,
        ))
    };
    match cmd {
        AllowCmd::Ls => {
            for g in &cfg.grant {
                let until = if g.expires == NEVER {
                    "no expiry".into()
                } else if expired(g) {
                    format!("expired {}", g.expires)
                } else {
                    format!("until {}", g.expires)
                };
                println!("{}  {until}  {}", vault::expand(&g.path).display(), describe(g));
            }
            return Ok(());
        }
        AllowCmd::Host { hosts, path, lifetime } => {
            let p = here(path)?;
            for h in hosts {
                add(&mut cfg, &p, parse(HOST, Some(&h))?, Some(&lifetime));
            }
        }
        AllowCmd::TlsCompat { path, lifetime } => {
            add(&mut cfg, &here(path)?, parse(TLS_COMPAT, None)?, Some(&lifetime));
        }
        AllowCmd::LocalPorts { path, lifetime } => {
            add(&mut cfg, &here(path)?, parse(LOCAL_PORTS, None)?, Some(&lifetime));
        }
        AllowCmd::Rm { kind, value, path } => {
            let p = here(path)?;
            let want = parse(&kind, value.as_deref())?;
            let before = cfg.grant.len();
            cfg.grant
                .retain(|g| !(g.kind == want.kind && g.value == want.value && vault::expand(&g.path) == p));
            if cfg.grant.len() == before {
                bail!("no such grant for {}", p.display());
            }
        }
    }
    vault::save(&cfg)
}

/// The agent asks, from inside a sandboxed session; what the person answers in the dialog is the grant.
/// It always gets the default lifetime: only the person sets another, with `pazz allow`.
pub fn request(project: &Path, words: &[String], why: Option<&str>) -> Result<String> {
    let cfg = load()?;
    let wanted: Vec<Grant> = parse_all(words)?
        .into_iter()
        .filter(|g| !grants::has(&cfg.grant, project, g, vault::expand))
        .collect();
    if wanted.is_empty() {
        return Ok("already allowed".into());
    }
    let list = wanted.iter().map(describe).collect::<Vec<_>>().join("\n  ");
    let msg = format!(
        "An agent session asks to let this project's sandboxed sessions:\n  {list}\n\nProject: {}\n\nIt says this is for (not verified):\n  {}\n\nApplies when you exit this session: `pazz claude` then offers to resume the conversation with it. Lasts until {}; `pazz allow rm` ends it sooner.",
        pazz_core::dialog_text(&project.display().to_string(), 160),
        pazz_core::dialog_text(why.unwrap_or("(no reason given)"), 200),
        expiry(None),
    );
    match ops::ask_choice(&msg, "Allow for this project", None) {
        Approval::Deny => Err(Coded(Code::Declined, "the user declined".into()).into()),
        Approval::NoAnswer => Err(Coded(Code::NoAnswer, NO_ANSWER.into()).into()),
        _ => {
            // read again: the dialog can stay open for minutes, and the config may have changed
            let mut cfg = load()?;
            for g in &wanted {
                add(&mut cfg, project, g.clone(), None);
            }
            vault::save(&cfg)?;
            Ok(format!(
                "allowed for this project: {}; to apply it, the user exits this session (/exit) and pazz offers to resume this conversation with it",
                list.replace("\n  ", ", ")
            ))
        }
    }
}
