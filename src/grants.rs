//! Sandbox grants: what a project's `pazz claude` sessions may do beyond the defaults.
//!
//! Three kinds: `host NAME` (reachable when host-tagged secrets limit the network), `tls-compat`
//! (Claude Code's weaker network isolation, which lets Go programs such as `gh` verify TLS behind its
//! proxy on macOS) and `local-ports` (local binding, for a dev server). They are set by you (`pazz allow`) or approved by you in a dialog when the agent
//! asks (`pazz request-access`), kept in your config, and read when a session starts. Each lasts 30
//! days unless the person chose another lifetime; an expired one is not applied, so the agent asks again.
use crate::cli::{AllowCmd, Lifetime};
use crate::vault::{self, Config, Grant};
use crate::{guard, ops};
use anyhow::{Result, bail};
use std::path::{Path, PathBuf};

pub const HOST: &str = "host";
pub const TLS_COMPAT: &str = "tls-compat";
pub const LOCAL_PORTS: &str = "local-ports";
const DAYS: i64 = 30;
const NEVER: &str = "never";

#[derive(Default)]
pub struct Grants {
    pub hosts: Vec<String>,
    pub tls_compat: bool,
    pub local_ports: bool,
}

/// A public host name, or a `*.` wildcard under one. `*`, `*.com` and `*.co.uk` are too wide to grant,
/// and a wildcard over a shared hosting domain (`*.vercel.app`) would take in everyone's sites; local
/// names and IP addresses would open this machine or its network. Without the public suffix list
/// these checks are approximate: the dialog shows the exact name either way.
pub fn check_host(h: &str) -> Result<String> {
    let h = h.trim().to_ascii_lowercase();
    let name = h.strip_prefix("*.").unwrap_or(&h);
    let labels: Vec<&str> = name.split('.').collect();
    let local = ["localhost", "local", "internal", "localdomain", "home", "lan"];
    let ok = h.len() <= 253
        && labels.len() >= 2
        && !(h.starts_with("*.") && shared_suffix(&labels))
        && !labels
            .last()
            .is_some_and(|t| t.chars().all(|c| c.is_ascii_digit()) || local.contains(t))
        && labels.iter().all(|l| {
            !l.is_empty()
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        });
    if !ok {
        bail!(
            "{h:?} can't be granted; give a public host name like api.github.com, or a wildcard under one like *.github.com (not localhost, an IP address, *, *.com, *.co.uk or a shared hosting domain)"
        );
    }
    Ok(h)
}

/// A domain under which anyone can get a name: a country's `co.uk` or `com.au`, or a hosting service.
fn shared_suffix(labels: &[&str]) -> bool {
    const HOSTING: &[&str] = &[
        "vercel.app",
        "netlify.app",
        "pages.dev",
        "workers.dev",
        "herokuapp.com",
        "fly.dev",
        "onrender.com",
        "github.io",
        "gitlab.io",
        "ngrok-free.app",
        "ngrok.io",
        "trycloudflare.com",
        "web.app",
        "firebaseapp.com",
        "appspot.com",
        "azurewebsites.net",
        "cloudfront.net",
        "amazonaws.com",
    ];
    const SECOND: &[&str] = &["co", "com", "net", "org", "gov", "edu", "ac", "or", "ne", "go", "gob"];
    let cc = labels.len() == 2 && labels[1].len() == 2 && SECOND.contains(&labels[0]);
    let joined = labels.join(".");
    // every AWS region and service has its own shared name under amazonaws.com
    cc || HOSTING.contains(&joined.as_str()) || joined.ends_with(".amazonaws.com")
}

pub fn parse(kind: &str, value: Option<&str>) -> Result<Grant> {
    let (kind, value) = match (kind, value) {
        (HOST, Some(v)) => (HOST, check_host(v)?),
        (HOST, None) => bail!("which host? e.g. `host api.github.com`"),
        (TLS_COMPAT, None) => (TLS_COMPAT, String::new()),
        (TLS_COMPAT, Some(_)) => bail!("`tls-compat` takes no value"),
        (LOCAL_PORTS, None) => (LOCAL_PORTS, String::new()),
        (LOCAL_PORTS, Some(_)) => bail!("`local-ports` takes no value"),
        _ => bail!("unknown grant {kind:?}; use `host NAME`, `tls-compat` or `local-ports`"),
    };
    Ok(Grant {
        path: String::new(),
        kind: kind.into(),
        value,
        expires: String::new(),
    })
}

/// `host NAME` (repeatable), `tls-compat` and `local-ports` in any order, as one list.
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
    } else if g.kind == LOCAL_PORTS {
        "use local ports (a dev server): servers can listen, also to other machines on the network, and commands can connect to any port on this machine, including proxies that reach hosts the allowlist blocks".into()
    } else {
        "weaker network isolation (Go programs such as gh can verify TLS); this also lets commands send data to hosts the allowlist blocks, through the system's certificate service".into()
    }
}

fn expiry(lifetime: Option<&Lifetime>) -> String {
    match lifetime {
        Some(l) if l.forever => NEVER.into(),
        _ => pazz_core::date_string(pazz_core::today() + lifetime.and_then(|l| l.days).map_or(DAYS, i64::from)),
    }
}

fn expired(g: &Grant) -> bool {
    pazz_core::parse_date(&g.expires).is_some_and(|d| d < pazz_core::today())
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

/// Unexpired grants made for `project` or a directory above it.
pub fn for_project(cfg: &Config, project: &Path) -> Grants {
    let mut out = Grants::default();
    for g in cfg
        .grant
        .iter()
        .filter(|g| !expired(g) && project.starts_with(vault::expand(&g.path)))
    {
        if g.kind == HOST {
            if !out.hosts.contains(&g.value) {
                out.hosts.push(g.value.clone());
            }
        } else if g.kind == TLS_COMPAT {
            out.tls_compat = true;
        } else if g.kind == LOCAL_PORTS {
            out.local_ports = true;
        }
    }
    out.hosts.sort();
    out
}

pub fn has(cfg: &Config, project: &Path, g: &Grant) -> bool {
    cfg.grant
        .iter()
        .any(|x| x.kind == g.kind && x.value == g.value && !expired(x) && project.starts_with(vault::expand(&x.path)))
}

/// Granting again replaces the lifetime, so an expired grant comes back and a permanent one can be shortened.
pub fn add(cfg: &mut Config, project: &Path, mut g: Grant, lifetime: Option<&Lifetime>) {
    g.path = project.to_string_lossy().into();
    g.expires = expiry(lifetime);
    cfg.grant
        .retain(|x| !(x.path == g.path && x.kind == g.kind && x.value == g.value));
    cfg.grant.push(g);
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
            guard::require_human("allow host")?;
            let p = here(path)?;
            for h in hosts {
                add(&mut cfg, &p, parse(HOST, Some(&h))?, Some(&lifetime));
            }
        }
        AllowCmd::TlsCompat { path, lifetime } => {
            guard::require_human("allow tls-compat")?;
            add(&mut cfg, &here(path)?, parse(TLS_COMPAT, None)?, Some(&lifetime));
        }
        AllowCmd::LocalPorts { path, lifetime } => {
            guard::require_human("allow local-ports")?;
            add(&mut cfg, &here(path)?, parse(LOCAL_PORTS, None)?, Some(&lifetime));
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
/// It always gets the default lifetime: only the person sets another, with `pazz allow`.
pub fn request(project: &Path, words: &[String], why: Option<&str>) -> Result<String> {
    let cfg = load()?;
    let wanted: Vec<Grant> = parse_all(words)?
        .into_iter()
        .filter(|g| !has(&cfg, project, g))
        .collect();
    if wanted.is_empty() {
        return Ok("already allowed".into());
    }
    let list = wanted.iter().map(describe).collect::<Vec<_>>().join("\n  ");
    let msg = format!(
        "An agent session asks to let this project's sandboxed sessions:\n  {list}\n\nProject: {}\n\nIt says this is for (not verified):\n  {}\n\nApplies when you exit this session: `pazz claude` then offers to resume the conversation with it. Lasts until {}; `pazz allow rm` ends it sooner.",
        ops::dialog_text(&project.display().to_string(), 160),
        ops::dialog_text(why.unwrap_or("(no reason given)"), 200),
        expiry(None),
    );
    match ops::ask_choice(&msg, "Allow for this project", None) {
        ops::Approval::Deny => bail!("the user declined"),
        ops::Approval::NoAnswer => bail!(ops::NO_ANSWER),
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
