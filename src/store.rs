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

/// Secrets are small; refuse anything big a hostile remote might plant to exhaust memory.
const MAX_SECRET_FILE: u64 = 1 << 20;

/// Store-relative prefix for the current directory: a scope alias from the user's config if one
/// covers it, otherwise the path relative to $HOME.
pub fn scope_prefix() -> String {
    crate::vault::cwd().map(|d| scope_prefix_at(&d)).unwrap_or_default()
}

/// Scope for a canonical directory, computed lexically from that one path.
pub fn scope_prefix_at(dir: &Path) -> String {
    if let Ok(cfg) = crate::vault::load()
        && let Some((root, name)) = crate::vault::scope_alias(&cfg, dir)
        && let Ok(rel) = dir.strip_prefix(&root)
        && check_name(&name).is_ok()
    {
        return join(&name, &slash(rel));
    }
    // HOME may be a symlink (e.g. /home -> /var/home); compare canonical forms
    dirs::home_dir()
        .map(|h| h.canonicalize().unwrap_or(h))
        .and_then(|h| dir.strip_prefix(h).ok().map(slash))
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

/// Write target: `/x` is store-absolute, anything else is relative to the scope (inside the selected
/// environment, unless the name already names one).
pub fn target(name: &str) -> Result<String> {
    let n = if let Some(abs) = name.strip_prefix('/') {
        abs.to_string()
    } else if let Some(e) = crate::envs::current()
        && crate::envs::of_path(name).is_none()
    {
        join(&join(&scope_prefix(), &format!("@{e}")), name)
    } else {
        join(&scope_prefix(), name)
    };
    let n = n.trim_end_matches('/').to_string();
    // the root is a folder, never an entry: a secret named "" would break the manifest
    if n.is_empty() {
        bail!("give the secret a name");
    }
    check_name(&n)?;
    Ok(n)
}

/// A directory name: with an environment selected, the folder itself unless only its `@env`
/// level exists (`ls sub`, `rm -r sub` mean the folder, not `sub/@dev`).
pub fn target_dir(name: &str) -> Result<String> {
    let t = target(name)?;
    if exists(&t) || is_dir(&t) {
        return Ok(t);
    }
    let plain = target_without_env(name)?;
    Ok(if exists(&plain) || is_dir(&plain) { plain } else { t })
}

/// Like `target`, but never puts the entry under the directory's default environment: for folders
/// (`deploy add --path`, `init -p`), where an environment must be explicit.
pub fn target_without_env(name: &str) -> Result<String> {
    let saved = crate::envs::current();
    crate::envs::set(None);
    let t = target(name);
    crate::envs::set(saved);
    t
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
    let env = crate::envs::current().filter(|_| crate::envs::of_path(name).is_none());
    loop {
        if let Some(e) = &env {
            let cand = target_in(&join(&prefix, &format!("@{e}")), name)?;
            if exists(&cand) {
                return Ok(cand);
            }
        }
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
pub fn check_name(n: &str) -> Result<()> {
    if n.split('/')
        .filter_map(|c| c.strip_prefix('@'))
        .any(|e| crate::envs::validate(e).is_err())
    {
        bail!("invalid environment in path {n:?}");
    }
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

fn on_backend() -> bool {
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

/// Files that decide who can read and sign the vault, and how git merges it.
fn trust_files() -> std::collections::BTreeMap<String, Vec<u8>> {
    let root = store_dir();
    walkdir::WalkDir::new(&root)
        .into_iter()
        .filter_entry(|e| e.file_name() != ".git")
        .flatten()
        .filter(|e| {
            e.file_name() == RECIPIENTS
                || e.file_name() == SIGNERS
                // the vault's own public key: `init -p` keeps it as a reader, so swapping it
                // would add a reader
                || (e.depth() == 1 && (e.file_name() == ".gitattributes" || e.file_name() == STORE_PUBKEY))
        })
        .map(|e| {
            let size = e.metadata().map(|m| m.len()).unwrap_or(0);
            let content = if e.path_is_symlink() {
                b"<symlink>".to_vec()
            } else if size > TRUST_CAP {
                // never loaded; its size alone is enough to change the pin
                format!("<{size} bytes>").into_bytes()
            } else {
                // the same on every machine, whatever line endings a checkout uses
                let b = fs::read(e.path()).unwrap_or_default();
                String::from_utf8_lossy(&b).replace("\r\n", "\n").into_bytes()
            };
            (slash(e.path().strip_prefix(&root).unwrap_or(e.path())), content)
        })
        .collect()
}

/// Who can read and sign this vault, as a short code to compare between machines: identical on
/// every machine that trusts the same signers and recipients.
pub fn fingerprint() -> String {
    let d = digest(&trust_files());
    (0..32).step_by(4).map(|i| &d[i..i + 4]).collect::<Vec<_>>().join(" ")
}

/// A fingerprint as typed or pasted: case, spaces and a `SHA256:` prefix don't matter.
pub fn same_fingerprint(a: &str, b: &str) -> bool {
    let norm = |s: &str| {
        s.trim()
            .trim_start_matches("SHA256:")
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect::<String>()
            .to_ascii_lowercase()
    };
    !norm(a).is_empty() && norm(a) == norm(b)
}

fn digest(files: &std::collections::BTreeMap<String, Vec<u8>>) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    for (p, c) in files {
        h.update(p.as_bytes());
        h.update([0]);
        h.update(c);
        h.update([0]);
    }
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Serialize, Deserialize, Default)]
struct Pin {
    digest: String,
    /// what was trusted, so `pazz trust` can show exactly what changed
    files: std::collections::BTreeMap<String, String>,
}

fn pin_path() -> PathBuf {
    crate::vault::current().identity.with_file_name("recipients.pin")
}

fn read_pin() -> Option<Pin> {
    let raw = fs::read_to_string(pin_path()).ok()?;
    serde_json::from_str(&raw).ok().or(Some(Pin {
        digest: raw.trim().to_string(),
        files: Default::default(),
    }))
}

pub fn set_pin() -> Result<()> {
    let files = trust_files();
    let pin = Pin {
        digest: digest(&files),
        files: files
            .iter()
            .map(|(k, v)| (k.clone(), String::from_utf8_lossy(v).into_owned()))
            .collect(),
    };
    write_private(&pin_path(), &serde_json::to_vec_pretty(&pin)?)
}

/// A missing pin is only acceptable for an empty store; otherwise someone must review and `pazz trust`.
pub fn pin_matches() -> bool {
    if on_backend() {
        return true;
    }
    match read_pin() {
        Some(p) => p.digest == digest(&trust_files()),
        None => disk_entries("").is_empty(),
    }
}

/// Line-level changes since the last trusted state, with control characters neutralised.
pub fn trust_diff() -> Vec<String> {
    let old = read_pin().map(|p| p.files).unwrap_or_default();
    let new: std::collections::BTreeMap<String, String> = trust_files()
        .into_iter()
        .map(|(k, v)| (k, String::from_utf8_lossy(&v).into_owned()))
        .collect();
    let mut out = Vec::new();
    for path in old.keys().chain(new.keys()).collect::<std::collections::BTreeSet<_>>() {
        let o: Vec<&str> = old.get(path).map(|s| s.lines().collect()).unwrap_or_default();
        let n: Vec<&str> = new.get(path).map(|s| s.lines().collect()).unwrap_or_default();
        for l in n.iter().filter(|l| !o.contains(l)) {
            out.push(format!("+ {}: {}", crate::guard::clean(path), crate::guard::clean(l)));
        }
        for l in o.iter().filter(|l| !n.contains(l)) {
            out.push(format!("- {}: {}", crate::guard::clean(path), crate::guard::clean(l)));
        }
    }
    out
}

/// Who can read (`.age-recipients`) and who can write (`.pazz-signers`) are trust decisions. If either
/// changes outside pazz (e.g. a pull from a compromised remote), refuse to use the store until reviewed.
pub fn check_pin() -> Result<()> {
    // the store keeps its own access rules; there are no recipient files to pin
    if on_backend() {
        return Ok(());
    }
    if !pin_matches() {
        bail!(
            "who can read or sign this vault (or its .gitattributes) changed since you last trusted it, or it was never trusted on this machine. Run `pazz trust` to see exactly what changed"
        );
    }
    if !pin_path().exists() {
        set_pin()?;
    }
    Ok(())
}

/// Marks a deployment's key in a recipients file: `# pazz deploy <name>` on the line before it.
pub const DEPLOY_MARK: &str = "# pazz deploy ";

/// (member keys, deployment keys) listed in a recipients file.
fn parse_recipients(text: &str) -> (Vec<String>, Vec<String>) {
    let (mut members, mut deploys) = (Vec::new(), Vec::new());
    let mut marked = false;
    // a marker applies to the next non-blank line, as `pazz deploy ls` and `rm` read it
    for l in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let deploy = std::mem::take(&mut marked);
        if l.starts_with(DEPLOY_MARK) {
            marked = true;
        } else if !l.is_empty() && !l.starts_with('#') {
            if deploy { &mut deploys } else { &mut members }.push(l.to_string());
        }
    }
    (members, deploys)
}

/// The deployment lines (marker and key) of `folder`'s own recipients file, if it has one.
pub fn own_deploy_lines(folder: &str) -> String {
    let text = fs::read_to_string(store_dir().join(folder).join(RECIPIENTS)).unwrap_or_default();
    let mut out = String::new();
    let mut lines = text.lines().map(str::trim).filter(|l| !l.is_empty());
    while let Some(l) = lines.next() {
        if l.starts_with(DEPLOY_MARK) {
            out += &format!("{l}\n{}\n", lines.next().unwrap_or_default());
        }
    }
    out
}

/// Keys a secret is encrypted to. Members come from the nearest recipients file at or above its
/// directory that lists any; deployment keys only from its own directory's file. So a deployment
/// reads exactly its folder, not the environments and subfolders below it, and a folder whose file
/// only adds deployments still follows its parent's members as they change.
fn recipient_lines(path: &str) -> Result<Vec<String>> {
    let root = store_dir();
    let mut dir = file(path).parent().context("bad path")?.to_path_buf();
    let mut out = Vec::new();
    let mut own = true;
    loop {
        let f = dir.join(RECIPIENTS);
        if fs::symlink_metadata(&f).is_ok() {
            reject_symlinks(&f)?;
            let (members, deploys) = parse_recipients(&String::from_utf8(read_capped(&f, TRUST_CAP)?)?);
            if own {
                out.extend(deploys);
            }
            if !members.is_empty() {
                out.extend(members);
                return Ok(out);
            }
        }
        own = false;
        if dir == root || !dir.pop() {
            bail!("no {RECIPIENTS} found; run `pazz init`");
        }
    }
}

/// The recipients file that applies to `folder` (its own, or the nearest parent's) and its text,
/// comments included.
pub fn folder_recipients(folder: &str) -> Result<(PathBuf, String)> {
    let root = store_dir();
    let mut dir = root.join(folder);
    loop {
        let f = dir.join(RECIPIENTS);
        if fs::symlink_metadata(&f).is_ok() {
            reject_symlinks(&f)?;
            return Ok((f.clone(), fs::read_to_string(f)?));
        }
        if dir == root || !dir.pop() {
            bail!("no {RECIPIENTS} found; run `pazz init`");
        }
    }
}

/// Gives `folder` its own recipients file with `text` and re-encrypts everything under it that
/// uses that file. Decrypts first, so the change can't lock anyone out midway.
pub fn set_folder_recipients(folder: &str, text: &str) -> Result<()> {
    check_pin()?;
    for l in text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        crypto::parse_recipient(l)?;
    }
    let secrets = all_secrets(folder);
    let plain: Vec<_> = secrets.iter().map(|s| read(s)).collect::<Result<_>>()?;
    let dir = store_dir().join(folder);
    let (members, deploys) = parse_recipients(text);
    if members.is_empty() && deploys.is_empty() {
        // nothing left of its own: the folder follows its parent again
        let _ = fs::remove_file(dir.join(RECIPIENTS));
    } else {
        fs::create_dir_all(&dir)?;
        write_private(&dir.join(RECIPIENTS), text.as_bytes())?;
    }
    set_pin()?;
    for (s, p) in secrets.iter().zip(plain) {
        write(s, &p)?;
    }
    Ok(())
}

pub fn recipients_for(path: &str) -> Result<Vec<x25519::Recipient>> {
    // reading the list first only so an uninitialised store says "run `pazz init`"; nothing uses it
    // before the pin is checked
    let list = recipient_lines(path)?;
    check_pin()?;
    list.iter().map(|l| crypto::parse_recipient(l)).collect()
}

/// Signers fixed by a deployment token. A deployment trusts these, not whatever `.pazz-signers` the
/// checked-out repo carries, so a compromised repo cannot sign itself in.
static PINNED_SIGNERS: std::sync::Mutex<Option<Vec<ed25519_dalek::VerifyingKey>>> = std::sync::Mutex::new(None);

pub fn pin_signers(keys: Vec<ed25519_dalek::VerifyingKey>) {
    *PINNED_SIGNERS.lock().unwrap_or_else(|e| e.into_inner()) = Some(keys);
}

/// Keys allowed to sign this vault's manifest (root `.pazz-signers`, covered by the trust pin).
pub fn root_signers() -> Result<Vec<ed25519_dalek::VerifyingKey>> {
    if let Some(keys) = PINNED_SIGNERS.lock().unwrap_or_else(|e| e.into_inner()).clone() {
        return Ok(keys);
    }
    check_pin()?;
    let f = store_dir().join(SIGNERS);
    let text = String::from_utf8(read_capped(&f, TRUST_CAP).context("vault has no .pazz-signers; run `pazz resign`")?)?;
    let keys: Vec<_> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(crypto::parse_signer)
        .collect::<Result<_>>()?;
    if keys.is_empty() {
        bail!("no trusted signers in .pazz-signers");
    }
    Ok(keys)
}

pub fn read_capped(p: &Path, cap: u64) -> Result<Vec<u8>> {
    reject_symlinks(p)?;
    let m = fs::symlink_metadata(p).with_context(|| format!("{} missing", p.display()))?;
    if m.len() > cap {
        bail!("{} is larger than {cap} bytes; refusing", p.display());
    }
    Ok(fs::read(p)?)
}

fn meta_bytes(path: &str) -> Result<Vec<u8>> {
    match fs::symlink_metadata(meta_file(path)) {
        Ok(_) => read_capped(&meta_file(path), 64 << 10),
        Err(_) => Ok(Vec::new()),
    }
}

pub fn entry_hash_on_disk(path: &str) -> Result<String> {
    let ct = read_capped(&file(path), MAX_SECRET_FILE)?;
    Ok(manifest::entry_hash(&ct, &meta_bytes(path)?))
}

pub fn own_signer() -> Result<String> {
    if agent::is_unlocked() {
        agent::signer_public()
    } else {
        Ok(crypto::signer_public(&identity()?))
    }
}

pub fn sign_msg(msg: &[u8]) -> Result<[u8; 64]> {
    if !msg.starts_with(manifest::DOMAIN) {
        bail!("refusing to sign anything but a vault manifest");
    }
    if agent::is_unlocked() {
        agent::sign(msg)
    } else {
        Ok(crypto::sign(&identity()?, msg))
    }
}

/// Only entries recorded in the signed manifest, with matching content, are ever used.
pub fn verify_entry(path: &str) -> Result<Vec<u8>> {
    let ct = read_capped(&file(path), MAX_SECRET_FILE)?;
    let m = manifest::load()?;
    match m.entries.get(path) {
        Some(want) if *want == manifest::entry_hash(&ct, &meta_bytes(path)?) => Ok(ct),
        Some(_) => {
            bail!("{path}: content does not match the signed manifest (tampered or rolled back?); see `pazz verify`")
        }
        None => bail!("{path}: not in the signed manifest (not written by a trusted key); see `pazz verify`"),
    }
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
        set_pin()?;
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
    let mut m = manifest::Manifest {
        clock: manifest::load().map(|m| m.clock).unwrap_or_default(),
        ..Default::default()
    };
    m.clock = manifest::merge_clocks(&m.clock, &manifest::acked());
    for p in disk_entries("") {
        m.entries.insert(p.clone(), entry_hash_on_disk(&p)?);
    }
    manifest::invalidate();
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
    crypto::unwrap_identity(
        &wrapped,
        prompt_passphrase(&format!("Passphrase ({}): ", crate::vault::current().name))?,
    )
}

static LOCAL_IDENTITY: std::sync::Mutex<Option<(String, x25519::Identity)>> = std::sync::Mutex::new(None);

/// The key for this vault when no agent is running: asks once per process.
/// Lets `init` use the identity it just created without asking for the passphrase again.
pub fn cache_identity(id: &x25519::Identity) {
    *LOCAL_IDENTITY.lock().unwrap_or_else(|e| e.into_inner()) = Some((crate::vault::current().name, id.clone()));
}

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

/// Concurrent edits on two machines both change the manifest; let git keep either side, because
/// `pazz sync` rebuilds and re-signs it from what both sides signed.
pub fn git_setup() -> Result<()> {
    let attrs = store_dir().join(".gitattributes");
    reject_symlinks(&attrs)?;
    let cur = fs::read_to_string(&attrs).unwrap_or_default();
    if !cur.contains(".pazz-manifest merge=pazz-manifest") {
        let trusted = pin_matches();
        let line = ".pazz-manifest merge=pazz-manifest\n.pazz-manifest.sig merge=pazz-manifest\n";
        write_private(&attrs, (cur + line).as_bytes())?;
        if trusted {
            set_pin()?;
        }
    }
    if store_dir().join(".git").exists() {
        let set = |k: &str, v: &str| {
            Command::new("git")
                .arg("-C")
                .arg(store_dir())
                .args(["config", k, v])
                .status()
        };
        set("merge.pazz-manifest.name", "pazz manifest (rebuilt by pazz sync)")?;
        ensure_git_identity();
        set("merge.pazz-manifest.driver", "true")?;
    }
    Ok(())
}

pub fn git(args: &[&str]) -> Result<bool> {
    Ok(Command::new("git")
        .arg("-C")
        .arg(store_dir())
        .args(args)
        .status()?
        .success())
}

/// Commits whatever changed. The change itself is already on disk and signed; a failed commit
/// (e.g. a git hook or commit signing that can't run) is reported, and `sync` commits it later.
pub fn commit(msg: &str) {
    if !store_dir().join(".git").exists() {
        return;
    }
    let _lock = vault_lock();
    let git = |a: &[&str]| Command::new("git").arg("-C").arg(store_dir()).args(a).output();
    let _ = git(&["add", "-A"]);
    if pending_changes() {
        ensure_git_identity();
        match git(&["commit", "-q", "-m", msg]) {
            Ok(o) if o.status.success() => {}
            Ok(o) => eprintln!(
                "pazz: the change is saved but git could not commit it ({}); `pazz sync` will commit it, or see `pazz git status`",
                crate::guard::clean(String::from_utf8_lossy(&o.stderr).trim())
            ),
            Err(e) => eprintln!("pazz: the change is saved but git could not commit it ({e})"),
        }
    }
}

/// A machine with no git identity (a fresh server or container) commits and rebases as "pazz":
/// set in the vault repository only, and only for what isn't set already.
pub fn ensure_git_identity() {
    let git = |a: &[&str]| Command::new("git").arg("-C").arg(store_dir()).args(a).output();
    for (key, fallback) in [("user.name", "pazz"), ("user.email", "pazz@localhost")] {
        if git(&["config", key]).is_ok_and(|o| o.stdout.is_empty()) {
            let _ = git(&["config", key, fallback]);
        }
    }
}

/// Changes in the vault's working tree that aren't committed yet.
pub fn pending_changes() -> bool {
    Command::new("git")
        .arg("-C")
        .arg(store_dir())
        .args(["status", "--porcelain"])
        .output()
        .is_ok_and(|o| !o.stdout.is_empty())
}

/// Plaintext sidecar (`<name>.meta`) so agents can discover secrets without decrypting.
/// Never put secret material in it.
#[derive(Default, Serialize, Deserialize)]
pub struct Meta {
    #[serde(default)]
    pub keywords: Vec<String>,
    #[serde(default)]
    pub description: String,
    /// Hosts a sandbox proxy may send this secret to (`pazz claude` masks it everywhere else)
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<String>,
    /// `YYYY-MM-DD` the credential stops working (set by you; pazz warns ahead of it)
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub expires: String,
    /// Where and when the value was exposed; cleared when a new value is stored
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub exposed: String,
}

impl Meta {
    pub fn is_empty(&self) -> bool {
        self.keywords.is_empty()
            && self.description.is_empty()
            && self.hosts.is_empty()
            && self.expires.is_empty()
            && self.exposed.is_empty()
    }
}

/// Days since 1970-01-01 of a `YYYY-MM-DD` date.
pub fn parse_date(s: &str) -> Option<i64> {
    let mut it = s.splitn(3, '-').map(|p| p.parse::<i64>().ok());
    let (y, m, d) = (it.next()??, it.next()??, it.next()??);
    if s.len() != 10 || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146097 + doe - 719468)
}

pub fn date_string(days: i64) -> String {
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    format!("{:04}-{m:02}-{d:02}", yoe + era * 400 + i64::from(m <= 2))
}

pub fn today() -> i64 {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    (secs / 86400) as i64
}

/// What to tell whoever uses this secret: exposed, expired, or expiring within two weeks. Names only.
pub fn warnings(path: &str, var: &str) -> Vec<String> {
    let m = read_meta(path);
    let mut out = Vec::new();
    if !m.exposed.is_empty() {
        out.push(format!(
            "{var} was exposed ({}); rotate it and store the new value",
            crate::guard::clean(&m.exposed)
        ));
    }
    if let Some(day) = parse_date(&m.expires) {
        let left = day - today();
        if left < 0 {
            out.push(format!("{var} expired on {}", m.expires));
        } else if left <= 14 {
            out.push(format!("{var} expires on {} ({left} days)", m.expires));
        }
    }
    out
}

/// A new value was stored, so whatever exposure was recorded is over.
pub fn rotated(path: &str) -> Result<()> {
    let mut m = read_meta(path);
    if !m.exposed.is_empty() {
        m.exposed.clear();
        write_meta(path, &m)?;
    }
    Ok(())
}

pub fn meta_file(path: &str) -> PathBuf {
    store_dir().join(format!("{path}.meta"))
}

/// Metadata only counts if the entry's signature covers it; tampered metadata reads as empty.
pub fn read_meta(path: &str) -> Meta {
    if on_backend() {
        return crate::backend::meta_get(path);
    }
    if verify_entry(path).is_err() {
        return Meta::default();
    }
    meta_bytes(path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

pub fn write_meta(path: &str, meta: &Meta) -> Result<()> {
    if on_backend() {
        return crate::backend::meta_put(path, meta);
    }
    let _lock = vault_lock();
    reject_symlinks(&meta_file(path))?;
    let bytes = if meta.keywords.is_empty()
        && meta.description.is_empty()
        && meta.hosts.is_empty()
        && meta.expires.is_empty()
        && meta.exposed.is_empty()
    {
        Vec::new()
    } else {
        serde_json::to_vec_pretty(meta)?
    };
    // re-signing must never vouch for a ciphertext the vault didn't sign: a planted value would
    // become trusted through a metadata change
    let ct = verify_entry(path)?;
    let mut m = manifest::load()?;
    m.entries.insert(path.to_string(), manifest::entry_hash(&ct, &bytes));
    let sealed = manifest::seal(m)?;
    if bytes.is_empty() {
        let _ = fs::remove_file(meta_file(path));
    } else {
        write_private(&meta_file(path), &bytes)?;
    }
    manifest::store_sealed(sealed)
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
    hits.sort_by_key(|h| std::cmp::Reverse(h.0));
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
