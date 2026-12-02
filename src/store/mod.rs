//! The vault as the rest of pazz uses it: pazz's own git vault (`pazz_store_age`) or another store
//! through a helper (`pazz_store_helper`), always behind `Guarded`. What differs between the two
//! is decided here, and so are the key and the passphrase prompt, which the git vault never asks for.
use crate::agent;
use crate::ctx::Ctx;
use crate::vault::Vault;
use age::secrecy::SecretString;
use age::x25519;
use anyhow::{Context, Result, anyhow, bail};
use pazz_store_age::{crypto, manifest};
use std::fs;
use std::path::PathBuf;
use zeroize::Zeroizing;

mod meta;
mod names;

pub use meta::*;
pub use names::*;
#[cfg(unix)]
pub use pazz_store_age::{DEPLOY_MARK, folder_recipients, pin_signers};
pub use pazz_store_age::{
    Keys, PROTECTED, RECIPIENTS, SIGNERS, STORE_IDENTITY, STORE_PUBKEY, TRUST_CAP, commit, entry_hash_on_disk,
    fingerprint, fingerprint_matches, git, git_setup, keep_bytes_exact, own_deploy_lines, own_signer, pending_changes,
    read_capped, readers_of, reseal_from_disk, set_pin, set_vault_protected, trust_and_reseal, trust_diff, trust_map,
    vault_lock, write_private,
};

use pazz_core::{Guarded, Store};

pub fn store_dir(cx: &Ctx) -> PathBuf {
    cx.vault.store.clone()
}

pub fn identity_path(v: &Vault) -> PathBuf {
    v.identity.clone()
}

pub fn pubkey_path(v: &Vault) -> PathBuf {
    v.pubkey.clone()
}

/// The vault's store as the rest of pazz uses it: its own git vault, or another store through a
/// helper. Every read and write goes through `Guarded`, which also holds the agent write rules.
pub fn guarded(cx: &Ctx) -> Guarded<'_, Box<dyn Store + '_>> {
    let store: Box<dyn Store + '_> = match &cx.vault.backend {
        Some(b) => Box::new(pazz_store_helper::Helper {
            vault: &cx.vault.name,
            backend: b,
            markers: crate::agents::markers(),
        }),
        None => Box::new(&cx.age),
    };
    Guarded::new(store, cx.caller, &cx.store)
}

/// Reads these entries' values and metadata in one go where that saves round trips (a backend).
pub fn prefetch(cx: &Ctx, paths: &[&str]) -> Result<()> {
    guarded(cx).prefetch(paths)
}

/// Reads these entries' metadata now, failing if the store can't say: whether a secret is host-tagged
/// decides whether an agent gets it as a placeholder.
#[cfg(unix)]
pub fn prefetch_meta(cx: &Ctx, paths: &[&str]) -> Result<()> {
    guarded(cx).prefetch_meta(paths)
}

pub fn on_backend(cx: &Ctx) -> bool {
    cx.vault.backend.is_some()
}

pub fn exists(cx: &Ctx, path: &str) -> bool {
    if on_backend(cx) {
        return guarded(cx).names().is_ok_and(|p| p.iter().any(|x| x == path));
    }
    pazz_store_age::exists(&cx.age, path)
}

pub fn is_dir(cx: &Ctx, path: &str) -> bool {
    if on_backend(cx) {
        let d = format!("{path}/");
        return guarded(cx)
            .names()
            .is_ok_and(|p| path.is_empty() || p.iter().any(|x| x.starts_with(&d)));
    }
    store_dir(cx).join(path).is_dir()
}

pub fn write(cx: &Ctx, path: &str, plaintext: &[u8]) -> Result<()> {
    guarded(cx).put(path, plaintext)
}

pub fn remove(cx: &Ctx, path: &str) -> Result<()> {
    guarded(cx).delete(path)
}

/// Removes every entry below `prefix` (never the vault root).
pub fn remove_dir(cx: &Ctx, prefix: &str) -> Result<()> {
    let _lock = vault_lock(&cx.age);
    if prefix.is_empty() {
        bail!("refusing to remove the whole vault");
    }
    if on_backend(cx) {
        for p in all_secrets(cx, prefix) {
            guarded(cx).delete(&p)?;
        }
        return Ok(());
    }
    // the folder may hold its own recipient list: removing it is your change, not a stranger's
    let trusted = pin_matches(cx);
    pazz_store_age::remove_many(&cx.age, &all_secrets(cx, prefix))?;
    let dir = store_dir(cx).join(prefix);
    pazz_store_age::reject_symlinks(&cx.age, &dir)?;
    let _ = fs::remove_dir_all(dir);
    if trusted {
        trust_and_reseal(&cx.age)?;
    }
    Ok(())
}

pub fn read(cx: &Ctx, path: &str) -> Result<Zeroizing<Vec<u8>>> {
    guarded(cx).get(path)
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
    if std::env::var_os("PAZZ_PASSPHRASE_STDIN").is_some() && !crate::ctx::caller().is_agent() {
        let mut l = Zeroizing::new(String::new());
        std::io::stdin().read_line(&mut l)?;
        return Ok(SecretString::from(l.trim_end_matches(['\r', '\n']).to_string()));
    }
    let p = rpassword::prompt_password(prompt)
        .map_err(|_| anyhow!("locked: no terminal to ask for the passphrase; run `pazz unlock` in a terminal"))?;
    Ok(SecretString::from(p))
}

pub fn load_identity(v: &Vault) -> Result<x25519::Identity> {
    let wrapped = fs::read(identity_path(v)).context("no identity; run `pazz init`")?;
    let id = crypto::unwrap_identity(&wrapped, prompt_passphrase(&format!("Passphrase ({}): ", v.name))?)?;
    // the wrapped key came from the remote at clone; a format 1 manifest doesn't sign it
    if fs::read_to_string(pubkey_path(v)).is_ok_and(|p| p.trim() != id.to_public().to_string()) {
        bail!(
            "the wrapped key ({}) is not the key of this vault's public key; it was swapped on the remote. Not using it",
            identity_path(v).display()
        );
    }
    Ok(id)
}

static LOCAL_IDENTITY: std::sync::Mutex<Option<(String, x25519::Identity)>> = std::sync::Mutex::new(None);

/// Lets `init` use the identity it just created without asking for the passphrase again.
pub fn cache_identity(v: &Vault, id: &x25519::Identity) {
    *LOCAL_IDENTITY.lock().unwrap_or_else(|e| e.into_inner()) = Some((v.name.clone(), id.clone()));
}

/// The key for this vault when no agent is running: asks once per process.
pub fn identity(v: &Vault) -> Result<x25519::Identity> {
    // inside a sandbox the running agent refuses us; say so rather than ask for a passphrase
    if let Some(e) = agent::refusal(v) {
        bail!("{e}");
    }
    let name = v.name.clone();
    let mut g = LOCAL_IDENTITY.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((n, id)) = g.as_ref()
        && *n == name
    {
        return Ok(id.clone());
    }
    let id = load_identity(v)?;
    *g = Some((name, id.clone()));
    Ok(id)
}

pub fn decrypt(v: &Vault, ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    // a process that holds its own key (a deployment, or right after init) uses that key, never an
    // unlock agent that happens to run on the same machine
    if let Some((n, id)) = LOCAL_IDENTITY.lock().unwrap_or_else(|e| e.into_inner()).as_ref()
        && *n == v.name
    {
        return crypto::decrypt(id, ct);
    }
    if agent::is_unlocked(v) {
        return agent::decrypt(v, ct);
    }
    crypto::decrypt(&identity(v)?, ct)
}

/// The git vault's key: this process's own, the unlock agent's, or asked for.
pub struct VaultKeys(pub Vault);

impl Keys for VaultKeys {
    fn decrypt(&self, ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        decrypt(&self.0, ct)
    }

    fn sign(&self, msg: &[u8]) -> Result<[u8; 64]> {
        if agent::is_unlocked(&self.0) {
            agent::sign(&self.0, msg)
        } else {
            Ok(crypto::sign(&identity(&self.0)?, msg))
        }
    }

    fn signer(&self) -> Result<String> {
        if agent::is_unlocked(&self.0) {
            agent::signer_public(&self.0)
        } else {
            Ok(crypto::signer_public(&identity(&self.0)?))
        }
    }
}

/// Secret files on disk under `prefix`, trusted or not.
pub fn disk_entries(cx: &Ctx, prefix: &str) -> Vec<String> {
    if on_backend(cx) {
        return all_secrets(cx, prefix);
    }
    pazz_store_age::disk_entries(&cx.age, prefix)
}

/// The current, verified manifest. A vault in another store has none: the store vouches for its
/// own values, but an unreachable store must be an error, never an empty vault.
pub fn manifest(cx: &Ctx) -> Result<manifest::Manifest> {
    if on_backend(cx) {
        guarded(cx).names()?;
        return Ok(manifest::Manifest::default());
    }
    manifest::load(&cx.age)
}

/// A missing pin is only acceptable for an empty store; otherwise someone must review and `pazz trust`.
pub fn pin_matches(cx: &Ctx) -> bool {
    on_backend(cx) || pazz_store_age::pin_matches(&cx.age)
}

/// Refuses a git vault whose readers or signers changed since they were last trusted.
pub fn check_pin(cx: &Ctx) -> Result<()> {
    // the store keeps its own access rules; there are no recipient files to pin
    if on_backend(cx) {
        return Ok(());
    }
    pazz_store_age::check_pin(&cx.age)
}

/// The vault's protected environments; a vault in another store has none of its own.
pub fn vault_protected(cx: &Ctx) -> Vec<String> {
    if on_backend(cx) {
        return Vec::new();
    }
    pazz_store_age::vault_protected(&cx.age)
}

/// Gives `folder` its own recipients file with `text` and re-encrypts everything under it that
/// uses that file. Decrypts first, so the change can't lock anyone out midway.
pub fn set_folder_recipients(cx: &Ctx, folder: &str, text: &str) -> Result<()> {
    let g = &cx.age;
    pazz_store_age::check_pin(g)?;
    for l in text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        crypto::parse_recipient(l)?;
    }
    let secrets = all_secrets(cx, folder);
    let plain: Vec<_> = secrets.iter().map(|s| read(cx, s)).collect::<Result<_>>()?;
    let dir = store_dir(cx).join(folder);
    let (members, deploys) = pazz_store_age::parse_recipients(text);
    if members.is_empty() && deploys.is_empty() {
        // nothing left of its own: the folder follows its parent again
        let _ = fs::remove_file(dir.join(RECIPIENTS));
    } else {
        fs::create_dir_all(&dir)?;
        write_private(&dir.join(RECIPIENTS), text.as_bytes())?;
    }
    trust_and_reseal(g)?;
    for (s, p) in secrets.iter().zip(plain) {
        write(cx, s, &p)?;
    }
    Ok(())
}

/// Commands that work on the git repo itself have nothing to do in a backend vault.
pub fn refuse(cx: &Ctx, what: &str) -> Result<()> {
    if cx.vault.backend.is_some() {
        bail!(
            "`pazz {what}` works on pazz's own git vault; {} keeps its values in another store, which owns versions, access and sync",
            cx.vault.name
        );
    }
    Ok(())
}

/// Entries under `prefix` that the signed manifest vouches for and that exist on disk.
pub fn all_secrets(cx: &Ctx, prefix: &str) -> Vec<String> {
    let under = |p: &str| prefix.is_empty() || p.starts_with(&format!("{prefix}/"));
    match guarded(cx).names() {
        Ok(v) => v.into_iter().filter(|p| under(p)).collect(),
        // a git vault that can't be verified lists nothing; whoever needs to know loads the manifest
        Err(e) => {
            if on_backend(cx) {
                eprintln!("[pazz] {e:#}");
            }
            Vec::new()
        }
    }
}

pub fn print_tree(cx: &Ctx, prefix: &str) {
    let secrets = all_secrets(cx, prefix);
    println!(
        "{}",
        if prefix.is_empty() {
            "Password Store".to_string()
        } else {
            pazz_core::clean(prefix)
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
        println!("{indent}{branch}{}", pazz_core::clean(name));
        tree(children, &format!("{indent}{next}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The fast work factor exists for the test suite only; the pazz binary, as built without the
    /// feature, must never link a store that uses it.
    #[cfg(not(feature = "fast-kdf"))]
    #[test]
    fn release_builds_use_the_full_work_factor() {
        assert_eq!(pazz_store_age::crypto::WORK_FACTOR, 18);
    }

    #[test]
    fn join_handles_empty_sides() {
        assert_eq!(join("", "b"), "b");
        assert_eq!(join("a", ""), "a");
        assert_eq!(join("a", "b"), "a/b");
    }
}
