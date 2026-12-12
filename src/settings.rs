//! `pazz.toml`: what pazz knows about a project besides its secrets, committed with its code.
//! `[settings]` are plain values every `pazz run` gets (ports, URLs, flags), shared or per environment;
//! `[needs]` names the secrets the project needs. Secrets never go here: a value that looks like one is
//! refused when it is set and when it is loaded, so the file stays safe to commit.
use crate::guard;
use anyhow::{Context, Result, bail};
use std::path::{Path, PathBuf};
use toml_edit::{DocumentMut, Item, Table, value};

pub const FILE: &str = "pazz.toml";

/// The nearest `pazz.toml` at or above this directory, within the project: the search stops at the
/// git repository's root or $HOME. A file someone else owns (e.g. in a shared /tmp) is ignored.
pub fn find() -> Option<PathBuf> {
    find_from(std::env::current_dir().ok()?.canonicalize().ok()?)
}

fn find_from(mut dir: PathBuf) -> Option<PathBuf> {
    let home = dirs::home_dir().and_then(|h| h.canonicalize().ok());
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
fn owned_by_me(f: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(f).is_ok_and(|m| m.uid() == unsafe { libc::getuid() })
}

#[cfg(not(unix))]
fn owned_by_me(_: &Path) -> bool {
    true
}

/// Where `pazz set` writes: the project's `pazz.toml`, or a new one at the repository's root.
fn target() -> Result<PathBuf> {
    if let Some(f) = find() {
        return Ok(f);
    }
    let here = std::env::current_dir()?.canonicalize()?;
    let root = here.ancestors().find(|d| d.join(".git").exists()).unwrap_or(&here);
    Ok(root.join(FILE))
}

fn load(f: &Path) -> Result<DocumentMut> {
    parse(f, &read_bytes(f)?)
}

fn read_bytes(f: &Path) -> Result<Vec<u8>> {
    let text = std::fs::read(f)?;
    if text.len() > 64 << 10 {
        bail!("{} is too large", f.display());
    }
    Ok(text)
}

fn parse(f: &Path, text: &[u8]) -> Result<DocumentMut> {
    String::from_utf8_lossy(text)
        .parse()
        .with_context(|| format!("{} is not valid TOML", f.display()))
}

pub fn read() -> Result<Option<DocumentMut>> {
    find().map(|f| load(&f)).transpose()
}

/// A setting is an environment variable: `PORT`, `APP_URL` (`app-url` is taken to mean `APP_URL`).
fn check_name(name: &str) -> Result<String> {
    let n = pazz_core::env_name(name);
    if n.is_empty() || n.starts_with(|c: char| c.is_ascii_digit()) || !guard::env_allowed(&n) {
        bail!("{:?} can't be a setting", pazz_core::clean(name));
    }
    Ok(n)
}

/// Shannon entropy in bits per character.
fn entropy(s: &str) -> f64 {
    let mut counts = std::collections::HashMap::new();
    for c in s.chars() {
        *counts.entry(c).or_insert(0usize) += 1;
    }
    let n = s.chars().count() as f64;
    counts
        .values()
        .map(|&c| {
            let p = c as f64 / n;
            -p * p.log2()
        })
        .sum()
}

/// Whether a value looks like a credential: a key format, a private key, a URL with a password, or a
/// long random-looking token. Conservative on purpose: a setting refused by mistake costs `--force`.
pub fn looks_secret(v: &str) -> bool {
    const PREFIXES: [&str; 22] = [
        "sk_",
        "sk-",
        "rk_",
        "pk_live_",
        "whsec_",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "glpat-",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "xoxs-",
        "AKIA",
        "ASIA",
        "AIza",
        "ya29.",
        "npm_",
        "eyJ",
    ];
    if v.contains("-----BEGIN") {
        return true;
    }
    // scheme://user:password@host
    if let Some((_, rest)) = v.split_once("://")
        && let Some((auth, _)) = rest.split_once('@')
        && !auth.contains('/')
        && auth.contains(':')
    {
        return true;
    }
    v.split(|c: char| !(c.is_ascii_alphanumeric() || "+/=_-.".contains(c)))
        .flat_map(|t| t.split(['/', '.']).chain((!t.split('/').any(is_hostname)).then_some(t)))
        .any(|t| {
            PREFIXES.iter().any(|p| t.starts_with(p) && t.len() >= p.len() + 8)
                || (t.len() >= 20
                    && t.chars().any(|c| c.is_ascii_digit())
                    && t.chars().any(|c| c.is_ascii_alphabetic())
                    && entropy(t) >= 3.5)
        })
}

/// `s08ae.syd6.example.net`: a host name, not a token. Taken whole, its length and mix of letters and
/// digits read as random; its labels are still checked one by one.
fn is_hostname(t: &str) -> bool {
    let labels: Vec<&str> = t.split('.').collect();
    labels.len() >= 2
        && labels.iter().all(|l| {
            !l.is_empty()
                && l.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        })
        && labels
            .last()
            .is_some_and(|l| l.len() >= 2 && l.chars().all(|c| c.is_ascii_lowercase()))
}

fn as_text(v: &toml_edit::Value) -> Option<String> {
    match v {
        toml_edit::Value::String(s) => Some(s.value().clone()),
        toml_edit::Value::Integer(i) => Some(i.value().to_string()),
        toml_edit::Value::Float(f) => Some(f.value().to_string()),
        toml_edit::Value::Boolean(b) => Some(b.value().to_string()),
        _ => None,
    }
}

/// `[settings]` for `env`: the shared values, with that environment's table on top.
fn for_env(doc: &DocumentMut, env: Option<&str>) -> Result<Vec<(String, String)>> {
    let Some(table) = doc.get("settings") else {
        return Ok(Vec::new());
    };
    let table = table
        .as_table_like()
        .context("[settings] in pazz.toml must be a table")?;
    let mut out: Vec<(String, String)> = Vec::new();
    let mut put = |k: &str, v: &toml_edit::Value| -> Result<()> {
        let name = check_name(k)?;
        if name != k {
            bail!("pazz.toml: write {} as {name}", pazz_core::clean(k));
        }
        let v = as_text(v).with_context(|| format!("pazz.toml: {name} must be a string, number or true/false"))?;
        if looks_secret(&v) && !is_forced(&name, &v) {
            bail!(
                "pazz.toml: {name} looks like a secret, so pazz won't load it; secrets go in the vault (`pazz insert`), and its old value should be rotated, since this file is committed"
            );
        }
        out.retain(|(n, _)| *n != name);
        out.push((name, v));
        Ok(())
    };
    let mut envs = Vec::new();
    for (k, item) in table.iter() {
        match item {
            Item::Value(v) if !v.is_inline_table() => put(k, v)?,
            _ => envs.push((k, item)),
        }
    }
    if let Some(e) = env
        && let Some((_, item)) = envs.iter().find(|(k, _)| *k == e)
    {
        let t = item
            .as_table_like()
            .with_context(|| format!("[settings.{e}] in pazz.toml must be a table"))?;
        for (k, item) in t.iter() {
            let v = item
                .as_value()
                .with_context(|| format!("pazz.toml: settings.{e}.{k} must be a value"))?;
            put(k, v)?;
        }
    }
    Ok(out)
}

/// The settings a run gets in `env` (none: the shared ones only), with the file they came from.
pub struct Current {
    pub vars: Vec<(String, String)>,
    // the digest of the very bytes `vars` were parsed from, so a file swapped after reading can't
    // pass the review in their place
    src: Option<(PathBuf, String)>,
}

pub fn current(env: Option<&str>) -> Result<Current> {
    let Some(f) = find() else {
        return Ok(Current {
            vars: Vec::new(),
            src: None,
        });
    };
    let bytes = read_bytes(&f)?;
    let vars = for_env(&parse(&f, &bytes)?, env)?;
    let d = digest(&f, &bytes);
    Ok(Current {
        vars,
        src: Some((f, d)),
    })
}

/// A direct run hands commands real values, and pazz.toml is a file a cloned repo or an agent can
/// write: a setting such as `PGHOST` or `OPENAI_BASE_URL` could send them elsewhere, and no list of
/// names can catch every one. So a direct run uses a pazz.toml only once you have seen this exact
/// content; a sandboxed run doesn't need that, as its command gets placeholders for tagged keys.
pub fn reviewed(cur: &Current) -> Result<()> {
    let (Some((f, d)), settings) = (&cur.src, &cur.vars) else {
        return Ok(());
    };
    if settings.is_empty() || is_pinned(d) {
        return Ok(());
    }
    eprintln!(
        "[pazz] {} is new or has changed since you last ran with it here:",
        f.display()
    );
    for (k, v) in settings {
        eprintln!("  {k}={}", pazz_core::clean(v));
    }
    if !crate::ops::confirm("Give these settings to the command?")? {
        bail!(
            "{} not reviewed: run once in a terminal to accept it, or remove what you don't want",
            f.display()
        );
    }
    pin(d)
}

/// A container gets real values, tagged ones included, so its runs use a pazz.toml only once you
/// have reviewed it with a direct run, as on this machine. Checked by the host for the container's
/// directory `dir`; it can't ask, and names no host path, so a file it can't read counts as not
/// reviewed and the direct run shows why.
pub fn reviewed_at(dir: &Path, env: Option<&str>) -> Result<()> {
    let Some(f) = find_from(dir.to_path_buf()) else {
        return Ok(());
    };
    let ok = read_bytes(&f).and_then(|b| Ok(for_env(&parse(&f, &b)?, env)?.is_empty() || is_pinned(&digest(&f, &b))));
    if ok.unwrap_or(false) {
        return Ok(());
    }
    bail!(
        "this project's {FILE} is new or has changed since you last ran with it; review it first: `pazz run -- true` in the project, in a terminal on the host"
    )
}

fn pins() -> PathBuf {
    crate::vault::config_root().join("settings.reviewed")
}

fn digest(f: &Path, bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(f.as_os_str().as_encoded_bytes());
    h.update([0]);
    h.update(bytes);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// A project's agent config (hooks, MCP servers, sandbox settings) you agreed to start with, by
/// path and content; kept in your config, which a sandboxed agent can't write.
#[cfg(unix)]
fn agent_config_pins() -> PathBuf {
    crate::vault::config_root().join("agent-config.reviewed")
}

#[cfg(unix)]
pub fn file_digest(f: &Path) -> Result<String> {
    Ok(digest(f, &std::fs::read(f)?))
}

#[cfg(unix)]
pub fn agent_config_reviewed(d: &str) -> bool {
    std::fs::read_to_string(agent_config_pins()).is_ok_and(|t| t.lines().any(|l| l == d))
}

#[cfg(unix)]
pub fn mark_agent_config_reviewed(d: &str) -> Result<()> {
    append_line(&agent_config_pins(), d)
}

fn is_pinned(d: &str) -> bool {
    std::fs::read_to_string(pins()).is_ok_and(|t| t.lines().any(|l| l == d))
}

fn pin(d: &str) -> Result<()> {
    append_line(&pins(), d)
}

/// Settings a person kept with `set --force`: a run loads them although they look like secrets.
/// Only a digest of name and value, in your config, which a cloned repo or a sandboxed agent can't
/// write; a value changed in the file by hand is refused again.
fn forced() -> PathBuf {
    crate::vault::config_root().join("settings.forced")
}

fn forced_digest(name: &str, v: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(name.as_bytes());
    h.update([0]);
    h.update(v.as_bytes());
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

fn is_forced(name: &str, v: &str) -> bool {
    let d = forced_digest(name, v);
    std::fs::read_to_string(forced()).is_ok_and(|t| t.lines().any(|l| l == d))
}

fn append_line(p: &Path, line: &str) -> Result<()> {
    use std::io::Write;
    std::fs::create_dir_all(p.parent().context("no config dir")?)?;
    let mut o = std::fs::OpenOptions::new();
    o.create(true).append(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    writeln!(o.open(p)?, "{line}")?;
    Ok(())
}

/// After you change pazz.toml with `pazz set` or `unset`, the file stays reviewed if it was before:
/// the content pazz wrote is pinned, not whatever is in the file by then.
fn write_keeping_review(f: &Path, doc: &DocumentMut, was: bool) -> Result<()> {
    let text = doc.to_string();
    std::fs::write(f, &text)?;
    if was && !crate::ctx::caller().is_agent() {
        pin(&digest(f, text.as_bytes()))?;
    }
    Ok(())
}

/// Settings and secrets go to the same environment: a name in both, or a setting whose value is one
/// of the secrets, means something is in the wrong place.
pub fn check_against<'a>(
    settings: &[(String, String)],
    secrets: impl Iterator<Item = (&'a str, &'a str)>,
) -> Result<()> {
    for (k, v) in secrets {
        if settings.iter().any(|(n, _)| n == k) {
            bail!("{k} is both a setting in pazz.toml and a secret; keep one (`pazz unset {k}` or `pazz rm`)");
        }
        if settings.iter().any(|(_, s)| !v.is_empty() && s == v) {
            bail!(
                "a setting in pazz.toml holds the value of the secret {k}; remove it from the file, and rotate the secret, since the file is committed"
            );
        }
    }
    Ok(())
}

/// `[needs]`: secret name = what it is for.
pub fn needs(doc: &DocumentMut) -> Result<Vec<(String, String)>> {
    let Some(t) = doc.get("needs") else {
        return Ok(Vec::new());
    };
    let t = t.as_table_like().context("[needs] in pazz.toml must be a table")?;
    t.iter()
        .map(|(k, v)| {
            let description = v.as_str().unwrap_or_default().to_string();
            Ok((k.to_string(), description))
        })
        .collect()
}

pub fn set(name: &str, v: &str, env: Option<&str>, force: bool) -> Result<()> {
    let name = check_name(name)?;
    if looks_secret(v) {
        if !force {
            bail!(
                "that value looks like a secret; secrets go in the vault (`pazz insert {}`), never in pazz.toml, which is committed. If it really isn't one: --force",
                name.to_ascii_lowercase().replace('_', "-")
            );
        }
        if !is_forced(&name, v) {
            append_line(&forced(), &forced_digest(&name, v))?;
        }
    }
    let f = target()?;
    let (was, mut doc) = if f.exists() {
        let bytes = read_bytes(&f)?;
        (is_pinned(&digest(&f, &bytes)), parse(&f, &bytes)?)
    } else {
        (true, DocumentMut::new())
    };
    let settings = doc.entry("settings").or_insert(Item::Table(Table::new()));
    let table = match env {
        Some(e) => {
            pazz_core::check_env(e)?;
            let t = settings
                .as_table_mut()
                .context("[settings] in pazz.toml must be a table")?;
            t.set_implicit(true);
            t.entry(e).or_insert(Item::Table(Table::new()))
        }
        None => settings,
    }
    .as_table_mut()
    .context("pazz.toml: that settings table is not a table")?;
    table[&name] = value(v);
    write_keeping_review(&f, &doc, was)?;
    eprintln!(
        "{name} set{} in {} (commit it with your code)",
        env.map(|e| format!(" for {e}")).unwrap_or_default(),
        f.display()
    );
    Ok(())
}

pub fn unset(name: &str, env: Option<&str>) -> Result<()> {
    let name = check_name(name)?;
    let Some(f) = find() else {
        bail!("no {FILE} here or above");
    };
    let bytes = read_bytes(&f)?;
    let was = is_pinned(&digest(&f, &bytes));
    let mut doc = parse(&f, &bytes)?;
    let gone = doc
        .get_mut("settings")
        .and_then(|s| match env {
            Some(e) => s.get_mut(e),
            None => Some(s),
        })
        .and_then(|t| t.as_table_like_mut())
        .and_then(|t| t.remove(&name))
        .is_some();
    if !gone {
        bail!(
            "no setting {name}{}",
            env.map(|e| format!(" for {e}")).unwrap_or_default()
        );
    }
    write_keeping_review(&f, &doc, was)
}

/// `pazz settings`: what a run here gets, and from where.
pub fn list(env: Option<&str>) -> Result<()> {
    let Some(f) = find() else {
        bail!("no {FILE} here or above; `pazz set NAME VALUE` makes one");
    };
    for (k, v) in for_env(&load(&f)?, env)? {
        println!("{k}={}", pazz_core::clean(&v));
    }
    Ok(())
}

/// `.env` files with values in them, in `dir`: templates (`.env.example`) don't count.
pub fn dotenv_files(dir: &Path) -> Vec<String> {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out: Vec<String> = rd
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| {
            (n == ".env" || n.starts_with(".env."))
                && ![".example", ".sample", ".template", ".dist"]
                    .iter()
                    .any(|s| n.ends_with(s))
        })
        .collect();
    out.sort();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_are_told_apart_from_settings() {
        for s in [
            "sk_live_51HxQ2bLkdjf8sdf8",
            "ghp_abcdefghijklmnop1234",
            "AKIAIOSFODNN7EXAMPLE",
            "postgres://app:hunter22@db:5432/app",
            "https://hooks.slack.com/services/T0001/B0001/XyZ12abcDEF34ghiJKL56mno",
            "-----BEGIN PRIVATE KEY-----",
            "fal_k9Qx2LmP4vT8nR1sW6yZ3bC7",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig",
            "k9qx2lmp4vt8nr1sw6yz3bc7xd.example.com",
        ] {
            assert!(looks_secret(s), "{s}");
        }
        for s in [
            "3000",
            "true",
            "development",
            "http://localhost:3000",
            "https://example.com/app/feature-flags",
            "postgres://localhost:5432/app",
            "info",
            "us-east-1",
            "my-bucket-name-for-uploads",
            "s08ae.syd6.hostingplatform.net.au",
            "my-lb-1234567890.ap-southeast-2.elb.amazonaws.com",
            "ftp://s08ae.syd6.hostingplatform.net.au:21/public_html",
        ] {
            assert!(!looks_secret(s), "{s}");
        }
    }

    #[test]
    fn an_environment_overrides_the_shared_settings() {
        let doc: DocumentMut = "[settings]\nPORT = 3000\nAPP_URL = \"http://localhost:3000\"\n\n[settings.prod]\nAPP_URL = \"https://example.com\"\n"
            .parse()
            .unwrap();
        let shared = for_env(&doc, None).unwrap();
        assert_eq!(shared.len(), 2);
        let prod = for_env(&doc, Some("prod")).unwrap();
        assert!(prod.contains(&("APP_URL".into(), "https://example.com".into())));
        assert!(prod.contains(&("PORT".into(), "3000".into())));
        let bad: DocumentMut = "[settings]\nTOKEN = \"ghp_abcdefghijklmnop1234\"\n".parse().unwrap();
        assert!(for_env(&bad, None).is_err());
        let lower: DocumentMut = "[settings]\nport = 1\n".parse().unwrap();
        assert!(for_env(&lower, None).is_err());
        let path: DocumentMut = "[settings]\nPATH = \"/tmp\"\n".parse().unwrap();
        assert!(for_env(&path, None).is_err());
    }
}
