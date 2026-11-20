//! Sandbox grants: what a project's `pazz claude` sessions may do beyond the defaults.
//!
//! Two kinds: `host NAME` (reachable when host-tagged secrets limit the network) and `tls-compat`
//! (Claude Code's weaker network isolation, which lets Go programs such as `gh` verify TLS behind its
//! proxy on macOS). They are set by you (`pazz allow`) or approved by you in a dialog when the agent
//! asks (`pazz request-access`), kept in your config, and read when a session starts.
use crate::cli::AllowCmd;
use crate::vault::{self, Config, Grant};
use crate::{guard, ops};
use anyhow::{Result, bail};
use std::path::{Path, PathBuf};

pub const HOST: &str = "host";
pub const TLS_COMPAT: &str = "tls-compat";

#[derive(Default)]
pub struct Grants {
    pub hosts: Vec<String>,
    pub tls_compat: bool,
}

/// A hostname or a `*.` wildcard with at least two labels after it: `*` and `*.com` are too wide to grant.
pub fn check_host(h: &str) -> Result<String> {
    let h = h.trim().to_ascii_lowercase();
    let name = h.strip_prefix("*.").unwrap_or(&h);
    let labels: Vec<&str> = name.split('.').collect();
    let ok = h.len() <= 253
        && labels.len() >= if h.starts_with("*.") { 2 } else { 1 }
        && labels.iter().all(|l| {
            !l.is_empty()
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        });
    if !ok {
        bail!("{h:?} is not a host name; give a name like api.github.com, or *.example.com (not * or *.com)");
    }
    Ok(h)
}

pub fn parse(kind: &str, value: Option<&str>) -> Result<Grant> {
    let (kind, value) = match (kind, value) {
        (HOST, Some(v)) => (HOST, check_host(v)?),
        (HOST, None) => bail!("which host? e.g. `host api.github.com`"),
        (TLS_COMPAT, None) => (TLS_COMPAT, String::new()),
        (TLS_COMPAT, Some(_)) => bail!("`tls-compat` takes no value"),
        _ => bail!("unknown grant {kind:?}; use `host NAME` or `tls-compat`"),
    };
    Ok(Grant {
        path: String::new(),
        kind: kind.into(),
        value,
    })
}

/// `host NAME` (repeatable) and `tls-compat` in any order, as one list.
pub fn parse_all(words: &[String]) -> Result<Vec<Grant>> {
    let mut out: Vec<Grant> = Vec::new();
    let mut w = words.iter();
    while let Some(kind) = w.next() {
        let g = if kind == HOST {
            parse(HOST, w.next().map(String::as_str))?
        } else {
            parse(kind, None)?
        };
        if !out.contains(&g) {
            out.push(g);
        }
    }
    if out.is_empty() {
        bail!("what to allow? e.g. `host api.github.com tls-compat`");
    }
    Ok(out)
}

pub fn describe(g: &Grant) -> String {
    if g.kind == HOST {
        format!("reach {}", g.value)
    } else {
        "weaker network isolation (Go programs such as gh can verify TLS)".into()
    }
}

/// Grants made for `project` or a directory above it.
pub fn for_project(cfg: &Config, project: &Path) -> Grants {
    let mut out = Grants::default();
    for g in cfg.grant.iter().filter(|g| project.starts_with(vault::expand(&g.path))) {
        if g.kind == HOST {
            if !out.hosts.contains(&g.value) {
                out.hosts.push(g.value.clone());
            }
        } else if g.kind == TLS_COMPAT {
            out.tls_compat = true;
        }
    }
    out.hosts.sort();
    out
}

pub fn has(cfg: &Config, project: &Path, g: &Grant) -> bool {
    cfg.grant
        .iter()
        .any(|x| x.kind == g.kind && x.value == g.value && project.starts_with(vault::expand(&x.path)))
}

pub fn add(cfg: &mut Config, project: &Path, mut g: Grant) {
    g.path = project.to_string_lossy().into();
    if !cfg.grant.contains(&g) {
        cfg.grant.push(g);
    }
}

pub fn allow_cmd(cmd: AllowCmd) -> Result<()> {
    let mut cfg = vault::load()?;
    let here = |p: Option<PathBuf>| -> Result<PathBuf> {
        Ok(vault::project_of(
            &p.unwrap_or(std::env::current_dir()?).canonicalize()?,
        ))
    };
    match cmd {
        AllowCmd::Ls => {
            for g in &cfg.grant {
                println!("{}  {}", vault::expand(&g.path).display(), describe(g));
            }
            return Ok(());
        }
        AllowCmd::Host { hosts, path } => {
            guard::require_human("allow host")?;
            let p = here(path)?;
            for h in hosts {
                add(&mut cfg, &p, parse(HOST, Some(&h))?);
            }
        }
        AllowCmd::TlsCompat { path } => {
            guard::require_human("allow tls-compat")?;
            add(&mut cfg, &here(path)?, parse(TLS_COMPAT, None)?);
        }
        AllowCmd::Rm { kind, value, path } => {
            guard::require_human("allow rm")?;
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
pub fn request(project: &Path, words: &[String], why: Option<&str>) -> Result<String> {
    let cfg = vault::load()?;
    let wanted: Vec<Grant> = parse_all(words)?
        .into_iter()
        .filter(|g| !has(&cfg, project, g))
        .collect();
    if wanted.is_empty() {
        return Ok("already allowed".into());
    }
    let list = wanted.iter().map(describe).collect::<Vec<_>>().join("\n  ");
    let msg = format!(
        "An agent session asks to let this project's sandboxed sessions:\n  {list}\n\nProject: {}\n\nIt says this is for (not verified):\n  {}\n\nApplies when you exit this session: `pazz claude` then offers to resume the conversation with it. Lasts until `pazz allow rm`.",
        ops::dialog_text(&project.display().to_string(), 160),
        ops::dialog_text(why.unwrap_or("(no reason given)"), 200),
    );
    match ops::ask_choice(&msg, "Allow for this project", None) {
        ops::Approval::Deny => bail!("the user declined"),
        ops::Approval::NoAnswer => bail!(ops::NO_ANSWER),
        _ => {
            // read again: the dialog can stay open for minutes, and the config may have changed
            let mut cfg = vault::load()?;
            for g in &wanted {
                add(&mut cfg, project, g.clone());
            }
            vault::save(&cfg)?;
            Ok(format!(
                "allowed for this project: {}; to apply it, the user exits this session (/exit) and pazz offers to resume this conversation with it",
                list.replace("\n  ", ", ")
            ))
        }
    }
}
