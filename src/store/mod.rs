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
/// Largest recipients or signers file read; they come from the remote, so they're bounded.
pub const TRUST_CAP: u64 = 1 << 20;
pub const SIGNERS: &str = ".pazz-signers";
/// Environments protected from agents for everyone who uses the vault; a trust file like the signers.
pub const PROTECTED: &str = ".pazz-protected";

/// Secrets are small; refuse anything big a hostile remote might plant to exhaust memory.
const MAX_SECRET_FILE: u64 = 1 << 20;

pub fn file(path: &str) -> PathBuf {
    store_dir().join(format!("{path}.age"))
}

/// Reads these entries' values and metadata in one go where that saves round trips (a backend).
pub fn prefetch(paths: &[&str]) -> Result<()> {
    if on_backend() {
        crate::backend::prefetch(&paths.iter().map(|p| p.to_string()).collect::<Vec<_>>())?;
    }
    Ok(())
}

/// Reads these entries' metadata now, failing if the store can't say: whether a secret is host-tagged
/// decides whether an agent gets it as a placeholder.
pub fn prefetch_meta(paths: &[&str]) -> Result<()> {
    if on_backend() {
        crate::backend::prefetch_meta(&paths.iter().map(|p| p.to_string()).collect::<Vec<_>>())?;
    }
    Ok(())
}

pub fn on_backend() -> bool {
    crate::vault::current().backend.is_some()
}

pub fn exists(path: &str) -> bool {
    if on_backend() {
        return crate::backend::paths().is_ok_and(|p| p.iter().any(|x| x == path));
    }
    // symlink_metadata: a symlinked entry (from a hostile remote) is never treated as a secret
    fs::symlink_metadata(file(path)).is_ok_and(|m| m.is_file())
}

pub fn is_dir(path: &str) -> bool {
    if on_backend() {
        let d = format!("{path}/");
        return crate::backend::paths().is_ok_and(|p| path.is_empty() || p.iter().any(|x| x.starts_with(&d)));
    }
    store_dir().join(path).is_dir()
}

pub fn read_capped(p: &Path, cap: u64) -> Result<Vec<u8>> {
    reject_symlinks(p)?;
    let m = fs::symlink_metadata(p).with_context(|| format!("{} missing", p.display()))?;
    if m.len() > cap {
        bail!("{} is larger than {cap} bytes; refusing", p.display());
    }
    Ok(fs::read(p)?)
}

/// One change at a time per vault, across processes: a scheduled sync and a write by you or an
/// agent would otherwise interleave, and the sync would reset away the write as "unexpected".
/// Held for each write and commit, and for a whole sync; nested calls in one process share it.
pub struct VaultLock(bool);

static VAULT_LOCK: std::sync::Mutex<Option<(PathBuf, fs::File, usize)>> = std::sync::Mutex::new(None);

pub fn vault_lock() -> VaultLock {
    let path = crate::vault::current().identity.with_file_name("vault.lock");
    let mut g = VAULT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    match g.as_mut() {
        Some((p, _, depth)) if *p == path => {
            *depth += 1;
            return VaultLock(true);
        }
        Some(_) => return VaultLock(false),
        None => {}
    }
    let _ = fs::create_dir_all(path.parent().unwrap_or(Path::new("/")));
    let Ok(f) = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&path)
    else {
        return VaultLock(false);
    };
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) };
    }
    // whoever held the lock before may have changed the manifest: build on what's on disk now,
    // never on a copy a long-running broker read earlier
    crate::manifest::invalidate();
    *g = Some((path, f, 1));
    VaultLock(true)
}

impl Drop for VaultLock {
    fn drop(&mut self) {
        if !self.0 {
            return;
        }
        let mut g = VAULT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((_, _, depth)) = g.as_mut() {
            *depth -= 1;
            if *depth == 0 {
                // closing the file releases the lock
                *g = None;
            }
        }
    }
}

pub fn write(path: &str, plaintext: &[u8]) -> Result<()> {
    if on_backend() {
        return crate::backend::put(path, plaintext);
    }
    let _lock = vault_lock();
    let ct = crypto::encrypt(&recipients_for(path)?, plaintext)?;
    let f = file(path);
    reject_symlinks(&f)?;
    // signing the new value also signs its metadata: only metadata the vault already vouched for
    // carries over. Anything else (e.g. `hosts` pushed by someone else) is dropped, not adopted.
    let meta = if verify_entry(path).is_ok() {
        meta_bytes(path)?
    } else {
        let _ = fs::remove_file(meta_file(path));
        Vec::new()
    };
    let mut m = manifest::load()?;
    m.entries.insert(path.to_string(), manifest::entry_hash(&ct, &meta));
    let sealed = manifest::seal(m)?;
    fs::create_dir_all(f.parent().context("bad path")?)?;
    reject_symlinks(&f)?;
    write_private(&f, &ct)?;
    manifest::store_sealed(sealed)
}

pub fn remove(path: &str) -> Result<()> {
    if on_backend() {
        return crate::backend::delete(path);
    }
    let _lock = vault_lock();
    remove_many(&[path.to_string()])
}

/// Removes every entry below `prefix` (never the vault root).
pub fn remove_dir(prefix: &str) -> Result<()> {
    let _lock = vault_lock();
    if prefix.is_empty() {
        bail!("refusing to remove the whole vault");
    }
    if on_backend() {
        for p in all_secrets(prefix) {
            crate::backend::delete(&p)?;
        }
        return Ok(());
    }
    // the folder may hold its own recipient list: removing it is your change, not a stranger's
    let trusted = pin_matches();
    remove_many(&all_secrets(prefix))?;
    let dir = store_dir().join(prefix);
    reject_symlinks(&dir)?;
    let _ = fs::remove_dir_all(dir);
    if trusted {
        trust_and_reseal()?;
    }
    Ok(())
}

fn remove_many(paths: &[String]) -> Result<()> {
    let mut m = manifest::load()?;
    for p in paths {
        reject_symlinks(&file(p))?;
        m.entries.remove(p);
    }
    let sealed = manifest::seal(m)?;
    for p in paths {
        fs::remove_file(file(p))?;
        let _ = fs::remove_file(meta_file(p));
    }
    manifest::store_sealed(sealed)
}

/// Re-signs the vault as it is on disk now. Only after a human has reviewed it.
pub fn reseal_from_disk() -> Result<()> {
    let cur = manifest::load_for_reseal().unwrap_or_default();
    let mut m = manifest::Manifest {
        clock: manifest::merge_clocks(&cur.clock, &manifest::acked()),
        vault: cur.vault,
        window: cur.window,
        ..Default::default()
    };
    for p in disk_entries("") {
        m.entries.insert(p.clone(), entry_hash_on_disk(&p)?);
    }
    manifest::invalidate();
    manifest::store_sealed(manifest::seal(m)?)
}

/// Trusts the trust files as they are now and signs them into the manifest: after pazz changed one
/// itself, or a human reviewed the change with `pazz trust`.
pub fn trust_and_reseal() -> Result<()> {
    set_pin()?;
    let m = manifest::load_for_reseal()?;
    manifest::store_sealed(manifest::seal(m)?)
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
    if on_backend() {
        return Ok(Zeroizing::new(crate::backend::get(path)?.as_bytes().to_vec()));
    }
    let ct = verify_entry(path)?;
    decrypt(&ct)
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

pub fn load_identity() -> Result<x25519::Identity> {
    let wrapped = fs::read(identity_path()).context("no identity; run `pazz init`")?;
    let id = crypto::unwrap_identity(
        &wrapped,
        prompt_passphrase(&format!("Passphrase ({}): ", crate::vault::current().name))?,
    )?;
    // the wrapped key came from the remote at clone; a format 1 manifest doesn't sign it
    if fs::read_to_string(pubkey_path()).is_ok_and(|p| p.trim() != id.to_public().to_string()) {
        bail!(
            "the wrapped key ({}) is not the key of this vault's public key; it was swapped on the remote. Not using it",
            identity_path().display()
        );
    }
    Ok(id)
}

static LOCAL_IDENTITY: std::sync::Mutex<Option<(String, x25519::Identity)>> = std::sync::Mutex::new(None);

/// Lets `init` use the identity it just created without asking for the passphrase again.
pub fn cache_identity(id: &x25519::Identity) {
    *LOCAL_IDENTITY.lock().unwrap_or_else(|e| e.into_inner()) = Some((crate::vault::current().name, id.clone()));
}

/// The key for this vault when no agent is running: asks once per process.
pub fn identity() -> Result<x25519::Identity> {
    // inside a sandbox the running agent refuses us; say so rather than ask for a passphrase
    if let Some(e) = agent::refusal() {
        bail!("{e}");
    }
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
    // a process that holds its own key (a deployment, or right after init) uses that key, never an
    // unlock agent that happens to run on the same machine
    if let Some((n, id)) = LOCAL_IDENTITY.lock().unwrap_or_else(|e| e.into_inner()).as_ref()
        && *n == crate::vault::current().name
    {
        return crypto::decrypt(id, ct);
    }
    if agent::is_unlocked() {
        return agent::decrypt(ct);
    }
    crypto::decrypt(&identity()?, ct)
}

/// Secret files on disk under `prefix`, trusted or not.
pub fn disk_entries(prefix: &str) -> Vec<String> {
    if on_backend() {
        return all_secrets(prefix);
    }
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

/// Entries under `prefix` that the signed manifest vouches for and that exist on disk.
pub fn all_secrets(prefix: &str) -> Vec<String> {
    if on_backend() {
        let under = |p: &str| prefix.is_empty() || p.starts_with(&format!("{prefix}/"));
        return crate::backend::paths()
            .map(|v| v.into_iter().filter(|p| under(p)).collect())
            .unwrap_or_else(|e| {
                eprintln!("[pazz] {e:#}");
                Vec::new()
            });
    }
    let Ok(m) = manifest::load() else {
        return Vec::new();
    };
    let under = |p: &str| prefix.is_empty() || p.starts_with(&format!("{prefix}/"));
    m.entries.keys().filter(|p| under(p) && exists(p)).cloned().collect()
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
