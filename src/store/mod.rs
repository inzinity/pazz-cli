use crate::ctx::Ctx;
use crate::{agent, crypto, manifest};
use age::secrecy::SecretString;
use age::x25519;
use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use zeroize::Zeroizing;

mod git;
mod meta;
mod names;
mod trust;

pub use git::*;
pub use meta::*;
pub use names::*;
pub use trust::*;

pub fn store_dir(cx: &Ctx) -> PathBuf {
    cx.vault.store.clone()
}

pub fn identity_path(cx: &Ctx) -> PathBuf {
    cx.vault.identity.clone()
}

pub const STORE_IDENTITY: &str = ".identity.age";
pub const STORE_PUBKEY: &str = ".identity.pub";

pub fn pubkey_path(cx: &Ctx) -> PathBuf {
    cx.vault.pubkey.clone()
}
pub const RECIPIENTS: &str = ".age-recipients";
/// Largest recipients or signers file read; they come from the remote, so they're bounded.
pub const TRUST_CAP: u64 = 1 << 20;
pub const SIGNERS: &str = ".pazz-signers";
/// Environments protected from agents for everyone who uses the vault; a trust file like the signers.
pub const PROTECTED: &str = ".pazz-protected";

/// Secrets are small; refuse anything big a hostile remote might plant to exhaust memory.
const MAX_SECRET_FILE: u64 = 1 << 20;

pub fn file(cx: &Ctx, path: &str) -> PathBuf {
    store_dir(cx).join(format!("{path}.age"))
}

/// Reads these entries' values and metadata in one go where that saves round trips (a backend).
pub fn prefetch(cx: &Ctx, paths: &[&str]) -> Result<()> {
    if on_backend(cx) {
        crate::backend::prefetch(cx, &paths.iter().map(|p| p.to_string()).collect::<Vec<_>>())?;
    }
    Ok(())
}

/// Reads these entries' metadata now, failing if the store can't say: whether a secret is host-tagged
/// decides whether an agent gets it as a placeholder.
pub fn prefetch_meta(cx: &Ctx, paths: &[&str]) -> Result<()> {
    if on_backend(cx) {
        crate::backend::prefetch_meta(cx, &paths.iter().map(|p| p.to_string()).collect::<Vec<_>>())?;
    }
    Ok(())
}

pub fn on_backend(cx: &Ctx) -> bool {
    cx.vault.backend.is_some()
}

pub fn exists(cx: &Ctx, path: &str) -> bool {
    if on_backend(cx) {
        return crate::backend::paths(cx).is_ok_and(|p| p.iter().any(|x| x == path));
    }
    // symlink_metadata: a symlinked entry (from a hostile remote) is never treated as a secret
    fs::symlink_metadata(file(cx, path)).is_ok_and(|m| m.is_file())
}

pub fn is_dir(cx: &Ctx, path: &str) -> bool {
    if on_backend(cx) {
        let d = format!("{path}/");
        return crate::backend::paths(cx).is_ok_and(|p| path.is_empty() || p.iter().any(|x| x.starts_with(&d)));
    }
    store_dir(cx).join(path).is_dir()
}

pub fn read_capped(cx: &Ctx, p: &Path, cap: u64) -> Result<Vec<u8>> {
    reject_symlinks(cx, p)?;
    let m = fs::symlink_metadata(p).with_context(|| format!("{} missing", p.display()))?;
    if m.len() > cap {
        bail!("{} is larger than {cap} bytes; refusing", p.display());
    }
    Ok(fs::read(p)?)
}

/// One change at a time per vault, across processes: a scheduled sync and a write by you or an
/// agent would otherwise interleave, and the sync would reset away the write as "unexpected".
/// Held for each write and commit, and for a whole sync; nested calls with one context share it.
/// Each context opens the file itself, so two requests a broker answers at once take turns.
pub struct VaultLock<'a>(Option<&'a Ctx>);

pub fn vault_lock(cx: &Ctx) -> VaultLock<'_> {
    let path = cx.vault.identity.with_file_name("vault.lock");
    let mut g = cx.lock.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((_, depth)) = g.as_mut() {
        *depth += 1;
        return VaultLock(Some(cx));
    }
    let _ = fs::create_dir_all(path.parent().unwrap_or(Path::new("/")));
    let Ok(f) = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&path)
    else {
        return VaultLock(None);
    };
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) };
    }
    // whoever held the lock before may have changed the manifest: build on what's on disk now,
    // never on a copy a long-running broker read earlier
    crate::manifest::invalidate(cx);
    *g = Some((f, 1));
    VaultLock(Some(cx))
}

impl Drop for VaultLock<'_> {
    fn drop(&mut self) {
        let Some(cx) = self.0 else {
            return;
        };
        let mut g = cx.lock.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((_, depth)) = g.as_mut() {
            *depth -= 1;
            if *depth == 0 {
                // closing the file releases the lock
                *g = None;
            }
        }
    }
}

pub fn write(cx: &Ctx, path: &str, plaintext: &[u8]) -> Result<()> {
    if on_backend(cx) {
        return crate::backend::put(cx, path, plaintext);
    }
    let _lock = vault_lock(cx);
    let ct = crypto::encrypt(&recipients_for(cx, path)?, plaintext)?;
    let f = file(cx, path);
    reject_symlinks(cx, &f)?;
    // signing the new value also signs its metadata: only metadata the vault already vouched for
    // carries over. Anything else (e.g. `hosts` pushed by someone else) is dropped, not adopted.
    let meta = if verify_entry(cx, path).is_ok() {
        meta_bytes(cx, path)?
    } else {
        let _ = fs::remove_file(meta_file(cx, path));
        Vec::new()
    };
    let mut m = manifest::load(cx)?;
    m.entries.insert(path.to_string(), manifest::entry_hash(&ct, &meta));
    let sealed = manifest::seal(cx, m)?;
    fs::create_dir_all(f.parent().context("bad path")?)?;
    reject_symlinks(cx, &f)?;
    write_private(&f, &ct)?;
    manifest::store_sealed(cx, sealed)
}

pub fn remove(cx: &Ctx, path: &str) -> Result<()> {
    if on_backend(cx) {
        return crate::backend::delete(cx, path);
    }
    let _lock = vault_lock(cx);
    remove_many(cx, &[path.to_string()])
}

/// Removes every entry below `prefix` (never the vault root).
pub fn remove_dir(cx: &Ctx, prefix: &str) -> Result<()> {
    let _lock = vault_lock(cx);
    if prefix.is_empty() {
        bail!("refusing to remove the whole vault");
    }
    if on_backend(cx) {
        for p in all_secrets(cx, prefix) {
            crate::backend::delete(cx, &p)?;
        }
        return Ok(());
    }
    // the folder may hold its own recipient list: removing it is your change, not a stranger's
    let trusted = pin_matches(cx);
    remove_many(cx, &all_secrets(cx, prefix))?;
    let dir = store_dir(cx).join(prefix);
    reject_symlinks(cx, &dir)?;
    let _ = fs::remove_dir_all(dir);
    if trusted {
        trust_and_reseal(cx)?;
    }
    Ok(())
}

fn remove_many(cx: &Ctx, paths: &[String]) -> Result<()> {
    let mut m = manifest::load(cx)?;
    for p in paths {
        reject_symlinks(cx, &file(cx, p))?;
        m.entries.remove(p);
    }
    let sealed = manifest::seal(cx, m)?;
    for p in paths {
        fs::remove_file(file(cx, p))?;
        let _ = fs::remove_file(meta_file(cx, p));
    }
    manifest::store_sealed(cx, sealed)
}

/// Re-signs the vault as it is on disk now. Only after a human has reviewed it.
pub fn reseal_from_disk(cx: &Ctx) -> Result<()> {
    let cur = manifest::load_for_reseal(cx).unwrap_or_default();
    let mut m = manifest::Manifest {
        clock: manifest::merge_clocks(&cur.clock, &manifest::acked(cx)),
        vault: cur.vault,
        window: cur.window,
        ..Default::default()
    };
    for p in disk_entries(cx, "") {
        m.entries.insert(p.clone(), entry_hash_on_disk(cx, &p)?);
    }
    manifest::invalidate(cx);
    manifest::store_sealed(cx, manifest::seal(cx, m)?)
}

/// Trusts the trust files as they are now and signs them into the manifest: after pazz changed one
/// itself, or a human reviewed the change with `pazz trust`.
pub fn trust_and_reseal(cx: &Ctx) -> Result<()> {
    set_pin(cx)?;
    let m = manifest::load_for_reseal(cx)?;
    manifest::store_sealed(cx, manifest::seal(cx, m)?)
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
fn reject_symlinks(cx: &Ctx, path: &Path) -> Result<()> {
    let root = store_dir(cx);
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

pub fn read(cx: &Ctx, path: &str) -> Result<Zeroizing<Vec<u8>>> {
    if on_backend(cx) {
        return Ok(Zeroizing::new(crate::backend::get(cx, path)?.as_bytes().to_vec()));
    }
    let ct = verify_entry(cx, path)?;
    decrypt(cx, &ct)
}

static NO_PROMPTS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// For long-running services: fail instead of waiting for a passphrase.
pub fn forbid_prompts() {
    NO_PROMPTS.store(true, std::sync::atomic::Ordering::SeqCst);
}

pub fn prompt_passphrase(prompt: &str) -> Result<SecretString> {
    if NO_PROMPTS.load(std::sync::atomic::Ordering::SeqCst) {
        bail!("vault is locked; run `pazz unlock` (the broker never asks for passphrases)");
    }
    // an agent session must never be able to feed a passphrase through its own stdin
    if std::env::var_os("PAZZ_PASSPHRASE_STDIN").is_some() && !crate::guard::agent_session() {
        let mut l = Zeroizing::new(String::new());
        std::io::stdin().read_line(&mut l)?;
        return Ok(SecretString::from(l.trim_end_matches(['\r', '\n']).to_string()));
    }
    let p = rpassword::prompt_password(prompt)
        .map_err(|_| anyhow!("locked: no terminal to ask for the passphrase; run `pazz unlock` in a terminal"))?;
    Ok(SecretString::from(p))
}

pub fn load_identity(cx: &Ctx) -> Result<x25519::Identity> {
    let wrapped = fs::read(identity_path(cx)).context("no identity; run `pazz init`")?;
    let id = crypto::unwrap_identity(
        &wrapped,
        prompt_passphrase(&format!("Passphrase ({}): ", cx.vault.name))?,
    )?;
    // the wrapped key came from the remote at clone; a format 1 manifest doesn't sign it
    if fs::read_to_string(pubkey_path(cx)).is_ok_and(|p| p.trim() != id.to_public().to_string()) {
        bail!(
            "the wrapped key ({}) is not the key of this vault's public key; it was swapped on the remote. Not using it",
            identity_path(cx).display()
        );
    }
    Ok(id)
}

static LOCAL_IDENTITY: std::sync::Mutex<Option<(String, x25519::Identity)>> = std::sync::Mutex::new(None);

/// Lets `init` use the identity it just created without asking for the passphrase again.
pub fn cache_identity(cx: &Ctx, id: &x25519::Identity) {
    *LOCAL_IDENTITY.lock().unwrap_or_else(|e| e.into_inner()) = Some((cx.vault.name.clone(), id.clone()));
}

/// The key for this vault when no agent is running: asks once per process.
pub fn identity(cx: &Ctx) -> Result<x25519::Identity> {
    // inside a sandbox the running agent refuses us; say so rather than ask for a passphrase
    if let Some(e) = agent::refusal(cx) {
        bail!("{e}");
    }
    let name = cx.vault.name.clone();
    let mut g = LOCAL_IDENTITY.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((n, id)) = g.as_ref()
        && *n == name
    {
        return Ok(id.clone());
    }
    let id = load_identity(cx)?;
    *g = Some((name, id.clone()));
    Ok(id)
}

pub fn decrypt(cx: &Ctx, ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    // a process that holds its own key (a deployment, or right after init) uses that key, never an
    // unlock agent that happens to run on the same machine
    if let Some((n, id)) = LOCAL_IDENTITY.lock().unwrap_or_else(|e| e.into_inner()).as_ref()
        && *n == cx.vault.name
    {
        return crypto::decrypt(id, ct);
    }
    if agent::is_unlocked(cx) {
        return agent::decrypt(cx, ct);
    }
    crypto::decrypt(&identity(cx)?, ct)
}

/// Secret files on disk under `prefix`, trusted or not.
pub fn disk_entries(cx: &Ctx, prefix: &str) -> Vec<String> {
    if on_backend(cx) {
        return all_secrets(cx, prefix);
    }
    let root = store_dir(cx);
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

/// Entries under `prefix` that the signed manifest vouches for and that exist on disk.
pub fn all_secrets(cx: &Ctx, prefix: &str) -> Vec<String> {
    if on_backend(cx) {
        let under = |p: &str| prefix.is_empty() || p.starts_with(&format!("{prefix}/"));
        return crate::backend::paths(cx)
            .map(|v| v.into_iter().filter(|p| under(p)).collect())
            .unwrap_or_else(|e| {
                eprintln!("[pazz] {e:#}");
                Vec::new()
            });
    }
    let Ok(m) = manifest::load(cx) else {
        return Vec::new();
    };
    let under = |p: &str| prefix.is_empty() || p.starts_with(&format!("{prefix}/"));
    m.entries
        .keys()
        .filter(|p| under(p) && exists(cx, p))
        .cloned()
        .collect()
}

pub fn print_tree(cx: &Ctx, prefix: &str) {
    let secrets = all_secrets(cx, prefix);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_round_trip_and_reject_nonsense() {
        assert_eq!(parse_date("1970-01-01"), Some(0));
        assert_eq!(parse_date("2000-03-01"), Some(11017));
        for d in [0, 59, 60, 11016, 11017, 20406, 47482] {
            assert_eq!(parse_date(&date_string(d)), Some(d), "{}", date_string(d));
        }
        assert_eq!(date_string(20406), "2025-11-14");
        for bad in ["", "2026-13-01", "2026-00-10", "2026-1-1", "soon", "2026-02-32"] {
            assert_eq!(parse_date(bad), None, "{bad}");
        }
    }

    #[test]
    fn fingerprints_compare_however_they_are_pasted() {
        assert!(same_fingerprint("3f2a 9c1d", "SHA256:3F2A9C1D"));
        assert!(same_fingerprint(" 3f2a9c1d\n", "3f2a 9c1d"));
        assert!(!same_fingerprint("3f2a 9c1e", "3f2a 9c1d"));
        assert!(!same_fingerprint("", ""));
    }

    #[test]
    fn deploy_markers_apply_to_the_next_key_only() {
        let (m, d) = parse_recipients("age1member\n# pazz deploy ci\n\nage1deploy\nage1other\n");
        assert_eq!(m, vec!["age1member", "age1other"]);
        assert_eq!(d, vec!["age1deploy"]);
    }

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
