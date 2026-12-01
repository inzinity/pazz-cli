//! `[needs]` in `pazz.toml`: the secrets a project needs, by name only, committed with its code. pazz
//! uses it to say what's missing (and an agent to `pazz request` it), never to choose a vault, scope or value.
use crate::{runner, settings};
use anyhow::{Result, bail};

pub struct Need {
    pub name: String,
    pub var: String,
    pub description: String,
}

/// A secret name (db-url) or the variable it becomes (DB_URL).
fn need(name: &str, description: &str) -> Result<Need> {
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        bail!(
            "pazz.toml [needs]: {:?} is not a secret name (letters, digits, - and _)",
            pazz_core::clean(name)
        );
    }
    Ok(Need {
        name: crate::dotenv::secret_name(name),
        var: runner::env_name(name),
        description: description.trim().to_string(),
    })
}

pub fn read() -> Result<Option<Vec<Need>>> {
    let Some(doc) = settings::read()? else { return Ok(None) };
    if doc.get("needs").is_none() {
        return Ok(None);
    }
    settings::needs(&doc)?
        .iter()
        .map(|(n, d)| need(n, d))
        .collect::<Result<_>>()
        .map(Some)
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
        bail!(
            "no [needs] in a pazz.toml here or above; list the secrets this project needs there, `name = \"what it is for\"`"
        );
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
                format!("  {}", pazz_core::clean(&n.description))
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
        let n = need("db-url", " postgres ").unwrap();
        assert_eq!((n.var.as_str(), n.description.as_str()), ("DB_URL", "postgres"));
        assert_eq!(need("DB_URL", "").unwrap().name, "db-url");
        assert!(need("../etc/passwd", "").is_err());
        assert!(need("@prod/x", "").is_err());
    }
}
