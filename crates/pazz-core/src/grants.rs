//! Sandbox grants: what a project's `pazz claude` sessions may do beyond the defaults.
//!
//! Three kinds: `host NAME` (reachable when host-tagged secrets limit the network), `tls-compat`
//! (Claude Code's weaker network isolation, which lets Go programs such as `gh` verify TLS behind its
//! proxy on macOS) and `local-ports` (local binding, for a dev server). They are set by the person
//! (`pazz allow`) or approved in a dialog when the agent asks (`pazz request-access`), kept in the
//! user's config, and read when a session starts. Each lasts 30 days unless the person chose another
//! lifetime; an expired one is not applied, so the agent asks again.
use crate::{date_string, parse_date, today};
use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const HOST: &str = "host";
pub const TLS_COMPAT: &str = "tls-compat";
pub const LOCAL_PORTS: &str = "local-ports";
pub const NEVER: &str = "never";
const DAYS: i64 = 30;

/// One widening of the sandbox for a directory tree. Lives in the user's config, never in project
/// files: a cloned repo must not be able to grant itself anything.
#[derive(Serialize, Deserialize, Clone, PartialEq)]
pub struct Grant {
    pub path: String,
    /// `host`, `tls-compat` or `local-ports`
    pub kind: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub value: String,
    /// Last day it applies (`YYYY-MM-DD`), or `never`. Empty only in grants made before expiry
    /// existed, until the first run that sees them dates them.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub expires: String,
}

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

/// The last day a grant made today applies: `days` from now (30 unless given), or never.
pub fn expiry(days: Option<u32>, forever: bool) -> String {
    if forever {
        return NEVER.into();
    }
    date_string(today() + days.map_or(DAYS, i64::from))
}

pub fn expired(g: &Grant) -> bool {
    parse_date(&g.expires).is_some_and(|d| d < today())
}

/// Unexpired grants made for `project` or a directory above it. `expand` turns a grant's stored
/// path into a directory.
pub fn for_project(grants: &[Grant], project: &Path, expand: impl Fn(&str) -> PathBuf) -> Grants {
    let mut out = Grants::default();
    for g in grants
        .iter()
        .filter(|g| !expired(g) && project.starts_with(expand(&g.path)))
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

pub fn has(grants: &[Grant], project: &Path, g: &Grant, expand: impl Fn(&str) -> PathBuf) -> bool {
    grants
        .iter()
        .any(|x| x.kind == g.kind && x.value == g.value && !expired(x) && project.starts_with(expand(&x.path)))
}

/// Granting again replaces the lifetime, so an expired grant comes back and a permanent one can be shortened.
pub fn add(grants: &mut Vec<Grant>, project: &Path, mut g: Grant, expires: String) {
    g.path = project.to_string_lossy().into();
    g.expires = expires;
    grants.retain(|x| !(x.path == g.path && x.kind == g.kind && x.value == g.value));
    grants.push(g);
}
