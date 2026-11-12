use crate::{agent, crypto};
use age::secrecy::SecretString;
use age::x25519;
use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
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
pub const SIGNERS: &str = ".pazz-signers";

/// Secrets are small; refuse anything big a hostile remote might plant to exhaust memory.
const MAX_SECRET_FILE: u64 = 1 << 20;

/// Store-relative prefix for the current directory: a scope alias from the user's config if one
/// covers it, otherwise the path relative to $HOME.
pub fn scope_prefix() -> String {
    let Ok(cwd) = std::env::current_dir() else {
        return String::new();
    };
    if let Ok(cfg) = crate::vault::load()
        && let Some((root, name)) = crate::vault::scope_alias(&cfg, &cwd)
    {
        let cwd = cwd.canonicalize().unwrap_or(cwd.clone());
        if let Ok(rel) = cwd.strip_prefix(&root)
            && check_name(&name).is_ok()
        {
            return join(&name, &slash(rel));
        }
    }
    dirs::home_dir()
        .and_then(|h| cwd.strip_prefix(h).ok().map(slash))
        .unwrap_or_default()
}

fn slash(p: &Path) -> String {
    p.components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/")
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
    let n = if let Some(abs) = name.strip_prefix('/') {
        abs.to_string()
    } else {
        join(&scope_prefix(), name)
    };
    let n = n.trim_end_matches('/').to_string();
    check_name(&n)?;
    Ok(n)
}

/// Read lookup: nearest scope wins, falling back through parent scopes to the store root.
pub fn resolve(name: &str) -> Result<String> {
    if name.starts_with('/') {
        let t = target(name)?;
        return if exists(&t) {
            Ok(t)
        } else {
            Err(anyhow!("{name} not found"))
        };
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

pub fn check_scope_name(n: &str) -> Result<()> {
    if n.is_empty() {
        bail!("empty scope name");
    }
    check_name(n)
}

/// Dot-components are rejected so a secret can never be named `.identity`, `.git`, or `..`.
fn check_name(n: &str) -> Result<()> {
    if n.split('/')
        .any(|c| c.is_empty() || c.starts_with('.') || c.contains(['\\', '\0', ':']))
        && !n.is_empty()
    {
        bail!(
            "invalid path {n:?}: no empty or dot-prefixed parts (a hidden directory like ~/.foo needs `pazz scope set <name>`)"
        );
    }
    Ok(())
}

pub fn file(path: &str) -> PathBuf {
    store_dir().join(format!("{path}.age"))
}

pub fn exists(path: &str) -> bool {
    // symlink_metadata: a symlinked entry (from a hostile remote) is never treated as a secret
    fs::symlink_metadata(file(path)).is_ok_and(|m| m.is_file())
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
        .filter(|e| e.file_name() == RECIPIENTS || e.file_name() == SIGNERS)
        .map(|e| {
            let content = if e.path_is_symlink() {
                b"<symlink>".to_vec()
            } else {
                fs::read(e.path()).unwrap_or_default()
            };
            (slash(e.path().strip_prefix(&root).unwrap_or(e.path())), content)
        })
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

/// A missing pin is only acceptable for an empty store; otherwise someone must review and `pazz trust`.
pub fn pin_matches() -> bool {
    match fs::read_to_string(pin_path()) {
        Ok(p) => p.trim() == recipients_digest(),
        Err(_) => all_secrets("").is_empty(),
    }
}

/// Who can read (`.age-recipients`) and who can write (`.pazz-signers`) are trust decisions. If either
/// changes outside pazz (e.g. a pull from a compromised remote), refuse to use the store until reviewed.
pub fn check_pin() -> Result<()> {
    if !pin_matches() {
        bail!(
            "who can read or sign this vault changed since you last trusted it (a pull or manual edit?), or it was never trusted on this machine. Review with `pazz git log -p -- '*{RECIPIENTS}' '*{SIGNERS}'`, then run `pazz trust`"
        );
    }
    if !pin_path().exists() {
        set_pin()?;
    }
    Ok(())
}

/// Lines of the nearest `name` file at or above the secret's directory.
fn nearest_list(path: &str, name: &str) -> Result<Vec<String>> {
    let root = store_dir();
    let mut dir = file(path).parent().context("bad path")?.to_path_buf();
    loop {
        let f = dir.join(name);
        if fs::symlink_metadata(&f).is_ok() {
            reject_symlinks(&f)?;
            return Ok(fs::read_to_string(f)?
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .map(String::from)
                .collect());
        }
        if dir == root || !dir.pop() {
            bail!("no {name} found; run `pazz init` (or `pazz resign` for a store made before signing)");
        }
    }
}

pub fn recipients_for(path: &str) -> Result<Vec<x25519::Recipient>> {
    check_pin()?;
    nearest_list(path, RECIPIENTS)?
        .iter()
        .map(|l| crypto::parse_recipient(l))
        .collect()
}

fn signers_for(path: &str) -> Result<Vec<ed25519_dalek::VerifyingKey>> {
    check_pin()?;
    nearest_list(path, SIGNERS)?
        .iter()
        .map(|l| crypto::parse_signer(l))
        .collect()
}

pub fn sig_file(path: &str) -> PathBuf {
    store_dir().join(format!("{path}.sig"))
}

fn read_capped(p: &Path, cap: u64) -> Result<Vec<u8>> {
    reject_symlinks(p)?;
    let m = fs::symlink_metadata(p).with_context(|| format!("{} missing", p.display()))?;
    if m.len() > cap {
        bail!("{} is larger than {cap} bytes; refusing", p.display());
    }
    Ok(fs::read(p)?)
}

/// What a signature covers: the store path (so files can't be moved), the ciphertext, and the
/// plaintext metadata (so keywords/descriptions can't be swapped to redirect lookups).
fn signed_message(path: &str, ct: &[u8], meta: &[u8]) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    let mut m = b"pazz-sig-v1\0".to_vec();
    m.extend_from_slice(path.as_bytes());
    m.push(0);
    m.extend_from_slice(&Sha256::digest(ct));
    m.extend_from_slice(&Sha256::digest(meta));
    m
}

fn meta_bytes(path: &str) -> Result<Vec<u8>> {
    match fs::symlink_metadata(meta_file(path)) {
        Ok(_) => read_capped(&meta_file(path), 64 << 10),
        Err(_) => Ok(Vec::new()),
    }
}

pub fn own_signer() -> Result<String> {
    if agent::is_unlocked() {
        agent::signer_public()
    } else {
        Ok(crypto::signer_public(&identity()?))
    }
}

fn sign_msg(msg: &[u8]) -> Result<[u8; 64]> {
    if agent::is_unlocked() {
        agent::sign(msg)
    } else {
        Ok(crypto::sign(&identity()?, msg))
    }
}

fn write_sig(path: &str, sig: &[u8; 64]) -> Result<()> {
    use base64::Engine;
    write_private(
        &sig_file(path),
        base64::engine::general_purpose::STANDARD.encode(sig).as_bytes(),
    )
}

/// Signs what is on disk for `path`. Needs the key (agent or passphrase).
pub fn sign_entry(path: &str) -> Result<()> {
    let ct = read_capped(&file(path), MAX_SECRET_FILE)?;
    write_sig(path, &sign_msg(&signed_message(path, &ct, &meta_bytes(path)?))?)
}

/// Rejects anything not signed by a trusted signer: a remote can't inject, swap, move or relabel secrets.
pub fn verify_entry(path: &str) -> Result<Vec<u8>> {
    use base64::Engine;
    let ct = read_capped(&file(path), MAX_SECRET_FILE)?;
    let sig = read_capped(&sig_file(path), 1024)
        .ok()
        .and_then(|b| base64::engine::general_purpose::STANDARD.decode(b.trim_ascii()).ok())
        .unwrap_or_default();
    let msg = signed_message(path, &ct, &meta_bytes(path)?);
    if !crypto::verify(&signers_for(path)?, &msg, &sig) {
        bail!(
            "{path}: missing or invalid signature; it was not written by a trusted key (tampered remote?). Inspect with `pazz git log -p -- '{path}.*'`"
        );
    }
    Ok(ct)
}

pub fn write(path: &str, plaintext: &[u8]) -> Result<()> {
    signers_for(path)?;
    let ct = crypto::encrypt(&recipients_for(path)?, plaintext)?;
    let f = file(path);
    reject_symlinks(&f)?;
    fs::create_dir_all(f.parent().context("bad path")?)?;
    reject_symlinks(&f)?;
    // sign before writing anything, so a missing key never leaves an unsigned file behind
    let sig = sign_msg(&signed_message(path, &ct, &meta_bytes(path)?))?;
    write_private(&f, &ct)?;
    write_sig(path, &sig)
}

pub fn remove(path: &str) -> Result<()> {
    reject_symlinks(&file(path))?;
    fs::remove_file(file(path))?;
    let _ = fs::remove_file(meta_file(path));
    let _ = fs::remove_file(sig_file(path));
    Ok(())
}

/// Writes via an exclusively-created random temp file (0600) and renames over the target, so a
/// pre-planted symlink at a predictable temp name cannot redirect the write.
pub fn write_private(p: &Path, data: &[u8]) -> Result<()> {
    let dir = p.parent().context("no parent directory")?;
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    tmp.write_all(data)?;
    tmp.persist(p)?;
    Ok(())
}

/// Refuses to touch anything below the store root that is a symlink.
fn reject_symlinks(path: &Path) -> Result<()> {
    let root = store_dir();
    let Ok(rel) = path.strip_prefix(&root) else {
        return Ok(());
    };
    let mut cur = root;
    for c in rel.components() {
        cur.push(c);
        if fs::symlink_metadata(&cur).is_ok_and(|m| m.file_type().is_symlink()) {
            bail!("{} is a symlink; refusing to follow it out of the store", cur.display());
        }
    }
    Ok(())
}

pub fn read(path: &str) -> Result<Zeroizing<Vec<u8>>> {
    let ct = verify_entry(path)?;
    decrypt(&ct)
}

pub fn prompt_passphrase(prompt: &str) -> Result<SecretString> {
    // an agent session must never be able to feed a passphrase through its own stdin
    if std::env::var_os("PAZZ_PASSPHRASE_STDIN").is_some() && !crate::guard::agent_session() {
        let mut l = String::new();
        std::io::stdin().read_line(&mut l)?;
        return Ok(SecretString::from(l.trim_end_matches(['\r', '\n']).to_string()));
    }
    let p = rpassword::prompt_password(prompt)
        .map_err(|_| anyhow!("locked: no terminal to ask for the passphrase; run `pazz unlock` in a terminal"))?;
    Ok(SecretString::from(p))
}

pub fn load_identity() -> Result<x25519::Identity> {
    let wrapped = fs::read(identity_path()).context("no identity; run `pazz init`")?;
    crypto::unwrap_identity(
        &wrapped,
        prompt_passphrase(&format!("Passphrase ({}): ", crate::vault::current().name))?,
    )
}

static LOCAL_IDENTITY: std::sync::Mutex<Option<(String, x25519::Identity)>> = std::sync::Mutex::new(None);

/// The key for this vault when no agent is running: asks once per process.
pub fn identity() -> Result<x25519::Identity> {
    let name = crate::vault::current().name;
    let mut g = LOCAL_IDENTITY.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((n, id)) = g.as_ref()
        && *n == name
    {
        return Ok(id.clone());
    }
    let id = load_identity()?;
    *g = Some((name, id.clone()));
    Ok(id)
}

pub fn decrypt(ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if agent::is_unlocked() {
        return agent::decrypt(ct);
    }
    crypto::decrypt(&identity()?, ct)
}

pub fn all_secrets(prefix: &str) -> Vec<String> {
    let root = store_dir();
    let base = if prefix.is_empty() {
        root.clone()
    } else {
        root.join(prefix)
    };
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
    println!(
        "{}",
        if prefix.is_empty() {
            "Password Store".to_string()
        } else {
            crate::guard::clean(prefix)
        }
    );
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
        let (branch, next) = if i + 1 == n {
            ("└── ", "    ")
        } else {
            ("├── ", "│   ")
        };
        println!("{indent}{branch}{}", crate::guard::clean(name));
        tree(children, &format!("{indent}{next}"));
    }
}

pub fn git(args: &[&str]) -> Result<bool> {
    Ok(Command::new("git")
        .arg("-C")
        .arg(store_dir())
        .args(args)
        .status()?
        .success())
}

pub fn commit(msg: &str) {
    if store_dir().join(".git").exists() {
        let q = |a: &[&str]| {
            let _ = Command::new("git")
                .arg("-C")
                .arg(store_dir())
                .args(a)
                .stdout(std::process::Stdio::null())
                .status();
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

/// Metadata only counts if the entry's signature covers it; tampered metadata reads as empty.
pub fn read_meta(path: &str) -> Meta {
    if verify_entry(path).is_err() {
        return Meta::default();
    }
    meta_bytes(path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

pub fn write_meta(path: &str, m: &Meta) -> Result<()> {
    reject_symlinks(&meta_file(path))?;
    if m.keywords.is_empty() && m.description.is_empty() {
        let _ = fs::remove_file(meta_file(path));
    } else {
        fs::create_dir_all(meta_file(path).parent().context("bad path")?)?;
        write_private(&meta_file(path), serde_json::to_string_pretty(m)?.as_bytes())?;
    }
    sign_entry(path)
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
    path.to_lowercase().contains(&q)
        || m.description.to_lowercase().contains(&q)
        || m.keywords.iter().any(|k| k.contains(&q))
}

/// `prefix` is the current scope or below it.
pub fn within_scope(prefix: &str) -> bool {
    let scope = scope_prefix();
    scope.is_empty() || prefix == scope || prefix.starts_with(&format!("{scope}/"))
}

pub fn is_visible(path: &str) -> bool {
    visible_depth(path).is_some()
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
