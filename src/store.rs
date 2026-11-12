use crate::{agent, crypto};
use age::secrecy::SecretString;
use age::x25519;
use anyhow::{Context, Result, anyhow, bail};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub fn store_dir() -> PathBuf {
    crate::vault::current().store
}

pub fn identity_path() -> PathBuf {
    crate::vault::current().identity
}

pub const STORE_IDENTITY: &str = ".identity.age";
pub const STORE_PUBKEY: &str = ".identity.pub";

pub fn pubkey_path() -> PathBuf {
    crate::vault::current().pubkey
}
pub const RECIPIENTS: &str = ".age-recipients";

/// Store-relative prefix for the current directory. A `.pazz` marker file
/// (containing a scope name) pins a project to a name that is stable across machines.
pub fn scope_prefix() -> String {
    let Ok(cwd) = std::env::current_dir() else { return String::new() };
    for dir in cwd.ancestors() {
        if let Ok(name) = fs::read_to_string(dir.join(".pazz")) {
            let rel = cwd.strip_prefix(dir).unwrap();
            return join(name.trim(), &slash(rel));
        }
    }
    dirs::home_dir().and_then(|h| cwd.strip_prefix(h).ok().map(slash)).unwrap_or_default()
}

fn slash(p: &Path) -> String {
    p.components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect::<Vec<_>>().join("/")
}

fn join(a: &str, b: &str) -> String {
    match (a.is_empty(), b.is_empty()) {
        (true, _) => b.to_string(),
        (_, true) => a.to_string(),
        _ => format!("{a}/{b}"),
    }
}

/// Write target: `/x` is store-absolute, anything else is relative to the scope.
pub fn target(name: &str) -> Result<String> {
    let n = if let Some(abs) = name.strip_prefix('/') { abs.to_string() } else { join(&scope_prefix(), name) };
    let n = n.trim_end_matches('/').to_string();
    check_name(&n)?;
    Ok(n)
}

/// Read lookup: nearest scope wins, falling back through parent scopes to the store root.
pub fn resolve(name: &str) -> Result<String> {
    if name.starts_with('/') {
        let t = target(name)?;
        return if exists(&t) { Ok(t) } else { Err(anyhow!("{name} not found")) };
    }
    let mut prefix = scope_prefix();
    loop {
        let cand = target_in(&prefix, name)?;
        if exists(&cand) {
            return Ok(cand);
        }
        if prefix.is_empty() {
            bail!("{name} not found");
        }
        prefix = prefix.rsplit_once('/').map(|x| x.0.to_string()).unwrap_or_default();
    }
}

fn target_in(prefix: &str, name: &str) -> Result<String> {
    let name = name.trim_end_matches('/');
    check_name(name)?;
    Ok(join(prefix, name))
}

/// Dot-components are rejected so a secret can never be named `.identity`, `.git`, or `..`.
fn check_name(n: &str) -> Result<()> {
    if n.split('/').any(|c| c.is_empty() || c.starts_with('.') || c.contains(['\\', '\0', ':'])) && !n.is_empty() {
        bail!("invalid path");
    }
    Ok(())
}

pub fn file(path: &str) -> PathBuf {
    store_dir().join(format!("{path}.age"))
}

pub fn exists(path: &str) -> bool {
    file(path).is_file()
}

pub fn is_dir(path: &str) -> bool {
    store_dir().join(path).is_dir()
}

fn recipients_digest() -> String {
    use sha2::{Digest, Sha256};
    let root = store_dir();
    let mut files: Vec<(String, Vec<u8>)> = walkdir::WalkDir::new(&root)
        .into_iter()
        .filter_entry(|e| e.file_name() != ".git")
        .flatten()
        .filter(|e| e.file_name() == RECIPIENTS)
        .map(|e| (slash(e.path().strip_prefix(&root).unwrap()), fs::read(e.path()).unwrap_or_default()))
        .collect();
    files.sort();
    let mut h = Sha256::new();
    for (p, c) in files {
        h.update(p.as_bytes());
        h.update([0]);
        h.update(&c);
        h.update([0]);
    }
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

fn pin_path() -> PathBuf {
    crate::vault::current().identity.with_file_name("recipients.pin")
}

pub fn set_pin() -> Result<()> {
    write_private(&pin_path(), recipients_digest().as_bytes())
}

pub fn pin_matches() -> bool {
    fs::read_to_string(pin_path()).map(|p| p.trim() == recipients_digest()).unwrap_or(true)
}

/// Secrets are encrypted to whoever `.age-recipients` lists. If that file changes outside pazz
/// (e.g. a pull from a compromised remote adds a stranger's key), refuse to encrypt new secrets.
fn check_pin() -> Result<()> {
    if !pin_path().exists() {
        return set_pin();
    }
    if !pin_matches() {
        bail!("recipients changed since you last trusted them (a pull or manual edit?). Review with `pazz git log -p -- '*{RECIPIENTS}'`, then run `pazz trust`");
    }
    Ok(())
}

pub fn recipients_for(path: &str) -> Result<Vec<x25519::Recipient>> {
    check_pin()?;
    let root = store_dir();
    let mut dir = file(path).parent().unwrap().to_path_buf();
    loop {
        let f = dir.join(RECIPIENTS);
        if f.is_file() {
            return fs::read_to_string(f)?
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .map(crypto::parse_recipient)
                .collect();
        }
        if dir == root || !dir.pop() {
            bail!("no {RECIPIENTS} found; run `pazz init`");
        }
    }
}

pub fn write(path: &str, plaintext: &[u8]) -> Result<()> {
    let ct = crypto::encrypt(&recipients_for(path)?, plaintext)?;
    let f = file(path);
    fs::create_dir_all(f.parent().unwrap())?;
    write_private(&f, &ct)
}

pub fn write_private(p: &Path, data: &[u8]) -> Result<()> {
    let tmp = p.with_extension("tmp");
    fs::write(&tmp, data)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
    }
    fs::rename(tmp, p)?;
    Ok(())
}

pub fn read(path: &str) -> Result<Zeroizing<Vec<u8>>> {
    let ct = fs::read(file(path)).with_context(|| format!("reading {path}"))?;
    decrypt(&ct)
}

pub fn prompt_passphrase(prompt: &str) -> Result<SecretString> {
    // an agent session must never be able to feed a passphrase through its own stdin
    if std::env::var_os("PAZZ_PASSPHRASE_STDIN").is_some() && !crate::guard::agent_session() {
        let mut l = String::new();
        std::io::stdin().read_line(&mut l)?;
        return Ok(SecretString::from(l.trim_end_matches(['\r', '\n']).to_string()));
    }
    let p = rpassword::prompt_password(prompt).map_err(|_| anyhow!("locked: no terminal to ask for the passphrase; run `pazz unlock` in a terminal"))?;
    Ok(SecretString::from(p))
}

pub fn load_identity() -> Result<x25519::Identity> {
    let wrapped = fs::read(identity_path()).context("no identity; run `pazz init`")?;
    crypto::unwrap_identity(&wrapped, prompt_passphrase(&format!("Passphrase ({}): ", crate::vault::current().name))?)
}

pub fn decrypt(ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if agent::is_unlocked() {
        return agent::decrypt(ct);
    }
    crypto::decrypt(&load_identity()?, ct)
}

pub fn all_secrets(prefix: &str) -> Vec<String> {
    let root = store_dir();
    let base = if prefix.is_empty() { root.clone() } else { root.join(prefix) };
    let mut v: Vec<String> = walkdir::WalkDir::new(&base)
        .into_iter()
        .filter_entry(|e| e.file_name() != ".git")
        .flatten()
        .filter(|e| e.file_type().is_file() && e.path().extension().is_some_and(|x| x == "age"))
        .filter_map(|e| {
            let rel = e.path().strip_prefix(&root).ok()?.with_extension("");
            let s = slash(&rel);
            (!s.starts_with(".identity")).then_some(s)
        })
        .collect();
    v.sort();
    v
}

pub fn print_tree(prefix: &str) {
    let secrets = all_secrets(prefix);
    println!("{}", if prefix.is_empty() { "Password Store" } else { prefix });
    let strip = if prefix.is_empty() { 0 } else { prefix.len() + 1 };
    let rels: Vec<&str> = secrets.iter().map(|s| &s[strip.min(s.len())..]).collect();
    tree(&rels, "");
}

fn tree(paths: &[&str], indent: &str) {
    let mut groups: Vec<(&str, Vec<&str>)> = Vec::new();
    for p in paths {
        let (head, rest) = p.split_once('/').map_or((*p, None), |(h, r)| (h, Some(r)));
        match groups.iter_mut().find(|(h, _)| *h == head) {
            Some(g) => g.1.extend(rest),
            None => groups.push((head, rest.into_iter().collect())),
        }
    }
    let n = groups.len();
    for (i, (name, children)) in groups.iter().enumerate() {
        let (branch, next) = if i + 1 == n { ("└── ", "    ") } else { ("├── ", "│   ") };
        println!("{indent}{branch}{name}");
        tree(children, &format!("{indent}{next}"));
    }
}

pub fn git(args: &[&str]) -> Result<bool> {
    Ok(Command::new("git").arg("-C").arg(store_dir()).args(args).status()?.success())
}

pub fn commit(msg: &str) {
    if store_dir().join(".git").exists() {
        let q = |a: &[&str]| {
            let _ = Command::new("git").arg("-C").arg(store_dir()).args(a).stdout(std::process::Stdio::null()).status();
        };
        q(&["add", "-A"]);
        q(&["commit", "-q", "-m", msg]);
    }
}

/// Plaintext sidecar (`<name>.meta`) so agents can discover secrets without decrypting.
/// Never put secret material in it.
#[derive(Default, Serialize, Deserialize)]
pub struct Meta {
    #[serde(default)]
    pub keywords: Vec<String>,
    #[serde(default)]
    pub description: String,
}

pub fn meta_file(path: &str) -> PathBuf {
    store_dir().join(format!("{path}.meta"))
}

pub fn read_meta(path: &str) -> Meta {
    fs::read(meta_file(path)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

pub fn write_meta(path: &str, m: &Meta) -> Result<()> {
    if m.keywords.is_empty() && m.description.is_empty() {
        let _ = fs::remove_file(meta_file(path));
        return Ok(());
    }
    fs::create_dir_all(meta_file(path).parent().unwrap())?;
    write_private(&meta_file(path), serde_json::to_string_pretty(m)?.as_bytes())
}

pub fn split_keywords(raw: &[String]) -> Vec<String> {
    raw.iter()
        .flat_map(|k| k.split(','))
        .map(|k| k.trim().to_lowercase())
        .filter(|k| !k.is_empty())
        .collect()
}

pub fn matches(path: &str, query: &str) -> bool {
    let q = query.to_lowercase();
    let m = read_meta(path);
    path.to_lowercase().contains(&q) || m.description.to_lowercase().contains(&q) || m.keywords.iter().any(|k| k.contains(&q))
}

fn visible_depth(path: &str) -> Option<usize> {
    // Visible = in an ancestor scope (inherited) or below the current scope.
    let scope = scope_prefix();
    let dir = path.rsplit_once('/').map_or("", |x| x.0);
    let under = |a: &str, b: &str| a.is_empty() || b == a || b.starts_with(&format!("{a}/"));
    if under(dir, &scope) {
        Some(dir.len())
    } else if under(&scope, dir) {
        Some(scope.len())
    } else {
        None
    }
}

/// Exact name (walking up scopes) first, then keyword lookup among visible secrets.
pub fn resolve_any(query: &str) -> Result<String> {
    if let Ok(p) = resolve(query) {
        return Ok(p);
    }
    let q = query.to_lowercase();
    let mut hits: Vec<(usize, String)> = all_secrets("")
        .into_iter()
        .filter(|p| read_meta(p).keywords.contains(&q))
        .filter_map(|p| visible_depth(&p).map(|d| (d, p)))
        .collect();
    hits.sort_by(|a, b| b.0.cmp(&a.0));
    match hits.as_slice() {
        [] => bail!("{query} not found (no name or keyword match)"),
        [(_, p)] => Ok(p.clone()),
        [(d0, p), (d1, _), ..] if d0 != d1 => Ok(p.clone()),
        many => bail!(
            "keyword {query:?} is ambiguous: {}",
            many.iter().map(|(_, p)| p.as_str()).collect::<Vec<_>>().join(", ")
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keywords_split_trim_lowercase() {
        let raw = vec!["DB, Postgres".to_string(), " prod ".to_string(), ",".to_string()];
        assert_eq!(split_keywords(&raw), vec!["db", "postgres", "prod"]);
    }

    #[test]
    fn join_handles_empty_sides() {
        assert_eq!(join("", "b"), "b");
        assert_eq!(join("a", ""), "a");
        assert_eq!(join("a", "b"), "a/b");
    }
}
