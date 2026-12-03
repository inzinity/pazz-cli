//! pazz's own vault: age files in a git repo, each signed into the manifest, with who may read and
//! sign it pinned on each machine (docs/spec/age-git-format.md). `AgeGit` is the vault as a `Store`;
//! what only this store has (sync, history, trust, deployments) stays plain functions on it, not
//! the trait. It never prompts: the key comes from whoever holds it, through `Keys`.
use anyhow::{Context, Result, bail};
use pazz_core::{Caps, Meta, Name, Store};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use zeroize::Zeroizing;

pub mod crypto;
mod git;
pub mod manifest;
mod trust;

pub use git::*;
pub use trust::*;

/// The vault key, wherever it is held: in this process, in an unlock agent, or behind a
/// passphrase the caller asks for. The store only ever decrypts entries and signs manifests.
pub trait Keys: Send + Sync {
    fn decrypt(&self, ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>>;
    /// Called only with a message in the manifest domain (`sign_msg`).
    fn sign(&self, msg: &[u8]) -> Result<[u8; 64]>;
    /// This key's signer string (`pazzsig1:…`).
    fn signer(&self) -> Result<String>;
}

/// One git vault as one command or broker request works on it.
pub struct AgeGit {
    /// For messages only.
    pub name: String,
    /// The checkout.
    pub store: PathBuf,
    /// This machine's state for the vault: the trust pin, acked clock, device and vault ids, lock.
    pub state: PathBuf,
    keys: Box<dyn Keys>,
    /// The verified manifest, once loaded.
    manifest: Mutex<Option<manifest::Manifest>>,
    /// The vault lock held here and how deeply it is nested (`vault_lock`).
    lock: Mutex<Option<(fs::File, usize)>>,
}

impl AgeGit {
    pub fn new(name: &str, store: PathBuf, state: PathBuf, keys: Box<dyn Keys>) -> AgeGit {
        AgeGit {
            name: name.into(),
            store,
            state,
            keys,
            manifest: Default::default(),
            lock: Default::default(),
        }
    }
}

pub fn store_dir(g: &AgeGit) -> PathBuf {
    g.store.clone()
}

pub const STORE_IDENTITY: &str = ".identity.age";
pub const STORE_PUBKEY: &str = ".identity.pub";
pub const RECIPIENTS: &str = ".age-recipients";
/// Largest recipients or signers file read; they come from the remote, so they're bounded.
pub const TRUST_CAP: u64 = 1 << 20;
pub const SIGNERS: &str = ".pazz-signers";
/// Environments protected from agents for everyone who uses the vault; a trust file like the signers.
pub const PROTECTED: &str = ".pazz-protected";

/// Secrets are small; refuse anything big a hostile remote might plant to exhaust memory.
pub const MAX_SECRET_FILE: u64 = 1 << 20;
pub const MAX_META_FILE: u64 = 64 << 10;

pub fn file(g: &AgeGit, path: &str) -> PathBuf {
    store_dir(g).join(format!("{path}.age"))
}

pub fn meta_file(g: &AgeGit, path: &str) -> PathBuf {
    store_dir(g).join(format!("{path}.meta"))
}

fn meta_bytes(g: &AgeGit, path: &str) -> Result<Vec<u8>> {
    match fs::symlink_metadata(meta_file(g, path)) {
        Ok(_) => read_capped(g, &meta_file(g, path), MAX_META_FILE),
        Err(_) => Ok(Vec::new()),
    }
}

pub fn exists(g: &AgeGit, path: &str) -> bool {
    // symlink_metadata: a symlinked entry (from a hostile remote) is never treated as a secret
    fs::symlink_metadata(file(g, path)).is_ok_and(|m| m.is_file())
}

pub fn read_capped(g: &AgeGit, p: &Path, cap: u64) -> Result<Vec<u8>> {
    reject_symlinks(g, p)?;
    let m = fs::symlink_metadata(p).with_context(|| format!("{} missing", p.display()))?;
    if m.len() > cap {
        bail!("{} is larger than {cap} bytes; refusing", p.display());
    }
    Ok(fs::read(p)?)
}

/// One change at a time per vault, across processes: a scheduled sync and a write by you or an
/// agent would otherwise interleave, and the sync would reset away the write as "unexpected".
/// Held for each write and commit, and for a whole sync; nested calls on one `AgeGit` share it.
/// Each `AgeGit` opens the file itself, so two requests a broker answers at once take turns.
pub struct VaultLock<'a>(Option<&'a AgeGit>);

pub fn vault_lock(g: &AgeGit) -> VaultLock<'_> {
    let path = g.state.join("vault.lock");
    let mut l = g.lock.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((_, depth)) = l.as_mut() {
        *depth += 1;
        return VaultLock(Some(g));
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
    manifest::invalidate(g);
    *l = Some((f, 1));
    VaultLock(Some(g))
}

impl Drop for VaultLock<'_> {
    fn drop(&mut self) {
        let Some(g) = self.0 else {
            return;
        };
        let mut l = g.lock.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((_, depth)) = l.as_mut() {
            *depth -= 1;
            if *depth == 0 {
                // closing the file releases the lock
                *l = None;
            }
        }
    }
}

fn write_age(g: &AgeGit, path: &str, plaintext: &[u8]) -> Result<()> {
    let _lock = vault_lock(g);
    let ct = crypto::encrypt(&recipients_for(g, path)?, plaintext)?;
    let f = file(g, path);
    reject_symlinks(g, &f)?;
    // signing the new value also signs its metadata: only metadata the vault already vouched for
    // carries over. Anything else (e.g. `hosts` pushed by someone else) is dropped, not adopted.
    let meta = if verify_entry(g, path).is_ok() {
        meta_bytes(g, path)?
    } else {
        let _ = fs::remove_file(meta_file(g, path));
        Vec::new()
    };
    let mut m = manifest::load(g)?;
    m.entries.insert(path.to_string(), manifest::entry_hash(&ct, &meta));
    let sealed = manifest::seal(g, m)?;
    fs::create_dir_all(f.parent().context("bad path")?)?;
    reject_symlinks(g, &f)?;
    write_private(&f, &ct)?;
    manifest::store_sealed(g, sealed)
}

/// Removes these entries and their metadata under one seal.
pub fn remove_many(g: &AgeGit, paths: &[String]) -> Result<()> {
    let mut m = manifest::load(g)?;
    for p in paths {
        reject_symlinks(g, &file(g, p))?;
        m.entries.remove(p);
    }
    let sealed = manifest::seal(g, m)?;
    for p in paths {
        fs::remove_file(file(g, p))?;
        let _ = fs::remove_file(meta_file(g, p));
    }
    manifest::store_sealed(g, sealed)
}

/// Re-signs the vault as it is on disk now. Only after a human has reviewed it.
pub fn reseal_from_disk(g: &AgeGit) -> Result<()> {
    let cur = manifest::load_for_reseal(g).unwrap_or_default();
    let mut m = manifest::Manifest {
        clock: manifest::merge_clocks(&cur.clock, &manifest::acked(g)?),
        vault: cur.vault,
        window: cur.window,
        ..Default::default()
    };
    for p in disk_entries(g, "") {
        m.entries.insert(p.clone(), entry_hash_on_disk(g, &p)?);
    }
    manifest::invalidate(g);
    manifest::store_sealed(g, manifest::seal(g, m)?)
}

/// Trusts the trust files as they are now and signs them into the manifest: after pazz changed one
/// itself, or a human reviewed the change with `pazz trust`.
pub fn trust_and_reseal(g: &AgeGit) -> Result<()> {
    set_pin(g)?;
    let m = manifest::load_for_reseal(g)?;
    manifest::store_sealed(g, manifest::seal(g, m)?)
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
pub fn reject_symlinks(g: &AgeGit, path: &Path) -> Result<()> {
    let root = store_dir(g);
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

/// Secret files on disk under `prefix`, trusted or not.
pub fn disk_entries(g: &AgeGit, prefix: &str) -> Vec<String> {
    let root = store_dir(g);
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

/// A relative path as a store path: `/`-separated on every platform.
pub fn slash(p: &Path) -> String {
    p.components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/")
}

impl Store for &AgeGit {
    fn caps(&self) -> Result<Caps> {
        Ok(Caps {
            write: true,
            meta: true,
            history: true,
            uncached: true,
            ..Default::default()
        })
    }

    /// Entries the signed manifest vouches for and that exist on disk.
    fn list(&self) -> Result<Vec<String>> {
        let g = *self;
        Ok(manifest::load(g)?
            .entries
            .keys()
            .filter(|p| exists(g, p))
            .cloned()
            .collect())
    }

    fn get(&self, names: &[Name]) -> Result<BTreeMap<Name, Zeroizing<Vec<u8>>>> {
        let g = *self;
        let signed = manifest::load(g)?;
        let mut out = BTreeMap::new();
        for n in names {
            // what is neither on disk nor signed is missing; anything else must verify
            if !exists(g, n.as_str()) && !signed.entries.contains_key(n.as_str()) {
                continue;
            }
            let ct = verify_entry(g, n.as_str())?;
            out.insert(n.clone(), g.keys.decrypt(&ct)?);
        }
        Ok(out)
    }

    fn put(&self, name: &Name, value: &[u8]) -> Result<()> {
        write_age(self, name.as_str(), value)
    }

    fn delete(&self, name: &Name) -> Result<()> {
        let _lock = vault_lock(self);
        remove_many(self, &[name.to_string()])
    }

    /// Metadata only counts if the entry's signature covers it; tampered metadata reads as empty.
    /// Signed metadata that doesn't parse is an error: read as empty it would release a host-tagged
    /// secret as a value, and written back it would strip its hosts.
    fn meta_get(&self, names: &[Name]) -> Result<BTreeMap<Name, Meta>> {
        let g = *self;
        let mut out = BTreeMap::new();
        for n in names {
            let path = n.as_str();
            if verify_entry(g, path).is_err() {
                continue;
            }
            let b = meta_bytes(g, path)?;
            if b.is_empty() {
                continue;
            }
            let m = serde_json::from_slice(&b)
                .with_context(|| format!("the metadata of {} is malformed", pazz_core::clean(path)))?;
            out.insert(n.clone(), m);
        }
        Ok(out)
    }

    fn meta_put(&self, name: &Name, meta: &Meta) -> Result<()> {
        let (g, path) = (*self, name.as_str());
        let _lock = vault_lock(g);
        reject_symlinks(g, &meta_file(g, path))?;
        let bytes = if meta.is_empty() {
            Vec::new()
        } else {
            serde_json::to_vec_pretty(meta)?
        };
        // re-signing must never vouch for a ciphertext the vault didn't sign: a planted value would
        // become trusted through a metadata change
        let ct = verify_entry(g, path)?;
        let mut m = manifest::load(g)?;
        m.entries.insert(path.to_string(), manifest::entry_hash(&ct, &bytes));
        let sealed = manifest::seal(g, m)?;
        if bytes.is_empty() {
            let _ = fs::remove_file(meta_file(g, path));
        } else {
            write_private(&meta_file(g, path), &bytes)?;
        }
        manifest::store_sealed(g, sealed)
    }
}
