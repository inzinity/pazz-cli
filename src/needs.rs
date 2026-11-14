//! `.pazz-needs`: the secrets a project needs, by name only, committed with its code. pazz uses it to
//! say what's missing (and an agent to `pazz request` it), never to choose a vault, scope or value.
use crate::{guard, runner};
use anyhow::{Result, bail};
use std::path::PathBuf;

pub const FILE: &str = ".pazz-needs";

pub struct Need {
    pub name: String,
    pub var: String,
    pub description: String,
}

/// The nearest `.pazz-needs` at or above this directory, within the project: the search stops at the
/// git repository's root or $HOME. A file someone else owns (e.g. in a shared /tmp) is ignored.
fn find() -> Option<PathBuf> {
    let home = dirs::home_dir().and_then(|h| h.canonicalize().ok());
    let mut dir = std::env::current_dir().ok()?.canonicalize().ok()?;
    loop {
        let f = dir.join(FILE);
        if f.is_file() && owned_by_me(&f) {
            return Some(f);
        }
        if dir.join(".git").exists() || Some(&dir) == home.as_ref() || !dir.pop() {
            return None;
        }
    }
}

#[cfg(unix)]
fn owned_by_me(f: &std::path::Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(f).is_ok_and(|m| m.uid() == unsafe { libc::getuid() })
}

#[cfg(not(unix))]
fn owned_by_me(_: &std::path::Path) -> bool {
    true
}

/// `name  # what it is for` per line.
fn parse(text: &str) -> Result<Vec<Need>> {
    let mut out = Vec::new();
    for (i, l) in text.lines().enumerate() {
        let (name, description) = l.split_once('#').map_or((l, ""), |(n, d)| (n, d));
        let name = name.trim();
        if name.is_empty() {
            continue;
        }
        // a secret name (db-url) or the variable it becomes (DB_URL)
        if !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
            bail!(
                "{FILE} line {}: {:?} is not a secret name (lowercase, digits, - and _)",
                i + 1,
                guard::clean(name)
            );
        }
        out.push(Need {
            name: crate::dotenv::secret_name(name),
            var: runner::env_name(name),
            description: description.trim().to_string(),
        });
    }
    Ok(out)
}

pub fn read() -> Result<Option<Vec<Need>>> {
    let Some(f) = find() else { return Ok(None) };
    let text = std::fs::read(&f)?;
    if text.len() > 64 << 10 {
        bail!("{} is too large", f.display());
    }
    parse(&String::from_utf8_lossy(&text)).map(Some)
}

/// Needs that neither the vault (`have`, variable names) nor this process's environment provide. A
/// host-tagged secret reaches a Claude Code session as an environment variable, so that counts.
pub fn missing(have: &[String]) -> Result<Vec<Need>> {
    Ok(read()?
        .unwrap_or_default()
        .into_iter()
        .filter(|n| !have.contains(&n.var) && std::env::var_os(&n.var).is_none())
        .collect())
}

/// Before `pazz run`: one line naming what's missing, so a failure has an obvious cause.
pub fn warn(have: &[String]) {
    if let Ok(m) = missing(have)
        && !m.is_empty()
    {
        eprintln!(
            "[pazz] this project needs {} (see `pazz needs`)",
            m.iter().map(|n| n.var.as_str()).collect::<Vec<_>>().join(", ")
        );
    }
}

/// `pazz needs`: each need and whether it's there; how to add what isn't.
pub fn report(have: &[String]) -> Result<()> {
    let Some(needs) = read()? else {
        bail!("no {FILE} here or above; list the secrets this project needs in one, a name per line");
    };
    let mut gone = 0;
    for n in &needs {
        let ok = have.contains(&n.var) || std::env::var_os(&n.var).is_some();
        if !ok {
            gone += 1;
        }
        println!(
            "  {}  {}{}{}",
            if ok { "ok     " } else { "MISSING" },
            n.var,
            if n.description.is_empty() {
                String::new()
            } else {
                format!("  {}", guard::clean(&n.description))
            },
            if ok {
                String::new()
            } else {
                format!("  (pazz request {})", n.name)
            }
        );
    }
    if gone > 0 {
        eprintln!("add them with `pazz insert <name>` in your terminal, or let the agent `pazz request` them");
        std::process::exit(1);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_descriptions() {
        let n = parse("# needed\n\ndb-url   # postgres\nstripe_key\n").unwrap();
        assert_eq!(n.len(), 2);
        assert_eq!((n[0].var.as_str(), n[0].description.as_str()), ("DB_URL", "postgres"));
        assert_eq!(n[1].var, "STRIPE_KEY");
        assert_eq!(parse("DB_URL\n").unwrap()[0].name, "db-url");
        assert!(parse("../etc/passwd\n").is_err());
        assert!(parse("@prod/x\n").is_err());
    }
}
