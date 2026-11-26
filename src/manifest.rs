//! Signed vault manifest: the single source of truth for which entries exist and what they contain.
//!
//! Each entry maps its store path to `SHA-256(ciphertext) ‖ SHA-256(metadata)`. The manifest carries a
//! version clock with one counter per device, and the whole document is signed with the vault key. This
//! gives:
//! - authenticity: a remote cannot inject, replace, move or relabel entries (no key to re-sign);
//! - deletion detection: an entry listed in the manifest but missing on disk is an error;
//! - rollback detection: each machine remembers the highest clock it has seen on the remote ("acked");
//!   a manifest whose counters are lower than that is a replay of an older state.
use crate::{crypto, store, vault};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;

pub const FILE: &str = ".pazz-manifest";
pub const SIG: &str = ".pazz-manifest.sig";
pub const DOMAIN: &[u8] = b"pazz-manifest-v1\0";

pub type Clock = BTreeMap<String, u64>;

#[derive(Serialize, Deserialize, Default, Clone, PartialEq, Debug)]
pub struct Manifest {
    pub clock: Clock,
    pub entries: BTreeMap<String, String>,
}

static CACHE: Mutex<Option<(PathBuf, Manifest)>> = Mutex::new(None);

pub fn entry_hash(ct: &[u8], meta: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    format!("{}{}", hex(&Sha256::digest(ct)), hex(&Sha256::digest(meta)))
}

fn message(json: &[u8]) -> Vec<u8> {
    [DOMAIN, json].concat()
}

/// Verifies `json` against `sig` with the vault's trusted signers and parses it.
pub fn parse_verified(json: &[u8], sig_b64: &[u8]) -> Result<Manifest> {
    use base64::Engine;
    let sig = base64::engine::general_purpose::STANDARD
        .decode(sig_b64.trim_ascii())
        .unwrap_or_default();
    if !crypto::verify(&store::root_signers()?, &message(json), &sig) {
        bail!("the vault manifest is not signed by a trusted key (tampered remote?); see `pazz trust verify`");
    }
    let m: Manifest = serde_json::from_slice(json).context("malformed vault manifest")?;
    for k in m.entries.keys() {
        if k.is_empty() || k.starts_with(".identity") || store::check_name(k).is_err() {
            bail!("vault manifest lists an invalid path {:?}", crate::guard::clean(k));
        }
    }
    Ok(m)
}

fn state_dir() -> PathBuf {
    vault::current()
        .identity
        .parent()
        .map(PathBuf::from)
        .unwrap_or_default()
}

/// A random id for this machine, so concurrent writers on different machines don't collide.
pub fn device_id() -> Result<String> {
    let p = state_dir().join("device.id");
    if let Ok(s) = fs::read_to_string(&p)
        && !s.trim().is_empty()
    {
        return Ok(s.trim().to_string());
    }
    let id: String = (0..8).map(|_| format!("{:02x}", rand::random::<u8>())).collect();
    fs::create_dir_all(state_dir())?;
    store::write_private(&p, id.as_bytes())?;
    Ok(id)
}

fn acked_path() -> PathBuf {
    state_dir().join("manifest.acked")
}

/// Highest clock this machine has confirmed on the remote.
pub fn acked() -> Clock {
    fs::read(acked_path())
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

pub fn ack(clock: &Clock) -> Result<()> {
    let merged = merge_clocks(&acked(), clock);
    fs::create_dir_all(state_dir())?;
    store::write_private(&acked_path(), &serde_json::to_vec(&merged)?)
}

pub fn merge_clocks(a: &Clock, b: &Clock) -> Clock {
    let mut out = a.clone();
    for (k, v) in b {
        let e = out.entry(k.clone()).or_insert(0);
        *e = (*e).max(*v);
    }
    out
}

pub fn covers(a: &Clock, b: &Clock) -> bool {
    b.iter().all(|(k, v)| a.get(k).copied().unwrap_or(0) >= *v)
}

pub fn check_not_rolled_back(m: &Manifest) -> Result<()> {
    let seen = acked();
    if !covers(&m.clock, &seen) {
        bail!(
            "the vault manifest is older than one this machine already saw on the remote (rollback?). Inspect `pazz git log`; restore the newer state or run `pazz trust resign` after review"
        );
    }
    Ok(())
}

/// The current, verified manifest of the selected vault.
pub fn load() -> Result<Manifest> {
    // a backend vault has no manifest: the store vouches for its own values
    if crate::vault::current().backend.is_some() {
        // but an unreachable store must be an error, never an empty vault
        crate::backend::paths()?;
        return Ok(Manifest::default());
    }
    let dir = store::store_dir();
    if let Some((d, m)) = CACHE.lock().unwrap_or_else(|e| e.into_inner()).as_ref()
        && *d == dir
    {
        return Ok(m.clone());
    }
    let json = match store::read_capped(&dir.join(FILE), 16 << 20) {
        Ok(j) => j,
        // a machine that has seen a signed manifest here must never accept losing it, even with
        // every entry gone too
        Err(_) if store::disk_entries("").is_empty() && acked().is_empty() => return Ok(Manifest::default()),
        Err(_) => bail!("this vault has no signed manifest; review it, then run `pazz trust resign`"),
    };
    let sig = store::read_capped(&dir.join(SIG), 1024).unwrap_or_default();
    let m = parse_verified(&json, &sig)?;
    check_not_rolled_back(&m)?;
    *CACHE.lock().unwrap_or_else(|e| e.into_inner()) = Some((dir, m.clone()));
    Ok(m)
}

/// Signed, serialised form of `m` with this device's counter advanced. Signing happens before anything
/// is written, so a missing key never leaves the vault half-updated.
pub struct Sealed {
    manifest: Manifest,
    json: Vec<u8>,
    sig: String,
}

pub fn seal(mut m: Manifest) -> Result<Sealed> {
    use base64::Engine;
    *m.clock.entry(device_id()?).or_insert(0) += 1;
    let json = serde_json::to_vec_pretty(&m)?;
    let sig = base64::engine::general_purpose::STANDARD.encode(store::sign_msg(&message(&json))?);
    Ok(Sealed { manifest: m, json, sig })
}

pub fn store_sealed(s: Sealed) -> Result<()> {
    let dir = store::store_dir();
    store::write_private(&dir.join(FILE), &s.json)?;
    store::write_private(&dir.join(SIG), s.sig.as_bytes())?;
    *CACHE.lock().unwrap_or_else(|e| e.into_inner()) = Some((dir, s.manifest));
    Ok(())
}

pub fn invalidate() {
    *CACHE.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

/// Three-way merge of entry maps. An entry changed on only one side takes that side's value; changed
/// identically on both is fine; changed differently on both is a conflict. Deletion is a change.
pub fn merge3(
    base: &BTreeMap<String, String>,
    local: &BTreeMap<String, String>,
    remote: &BTreeMap<String, String>,
) -> std::result::Result<BTreeMap<String, String>, Vec<String>> {
    merge3_with(base, local, remote, None)
}

/// `prefer_local`: how to settle entries changed differently on both sides; `None` reports them.
pub fn merge3_with(
    base: &BTreeMap<String, String>,
    local: &BTreeMap<String, String>,
    remote: &BTreeMap<String, String>,
    prefer_local: Option<bool>,
) -> std::result::Result<BTreeMap<String, String>, Vec<String>> {
    let keys: std::collections::BTreeSet<&String> = base.keys().chain(local.keys()).chain(remote.keys()).collect();
    let mut out = BTreeMap::new();
    let mut conflicts = Vec::new();
    for k in keys {
        let (b, l, r) = (base.get(k), local.get(k), remote.get(k));
        let pick = if l == r {
            l
        } else if l == b {
            r
        } else if r == b {
            l
        } else {
            match prefer_local {
                Some(true) => l,
                Some(false) => r,
                None => {
                    conflicts.push(k.clone());
                    continue;
                }
            }
        };
        if let Some(h) = pick {
            out.insert(k.clone(), h.clone());
        }
    }
    if conflicts.is_empty() { Ok(out) } else { Err(conflicts) }
}

/// What a sync must end with: the dominating side's entries, or a three-way merge if both moved.
pub fn expected_after_sync(
    base: &Manifest,
    local: &Manifest,
    remote: &Manifest,
) -> std::result::Result<BTreeMap<String, String>, Vec<String>> {
    if covers(&remote.clock, &local.clock) {
        Ok(remote.entries.clone())
    } else if covers(&local.clock, &remote.clock) {
        Ok(local.entries.clone())
    } else {
        merge3(&base.entries, &local.entries, &remote.entries)
    }
}

/// Problems between the manifest and what is on disk; empty means consistent.
pub fn audit(m: &Manifest) -> Vec<String> {
    let mut problems = Vec::new();
    let disk = store::disk_entries("");
    for p in &disk {
        match (m.entries.get(p), store::entry_hash_on_disk(p)) {
            (None, _) => problems.push(format!("{p}: on disk but not in the signed manifest")),
            (Some(want), Ok(have)) if *want != have => {
                problems.push(format!("{p}: content differs from the signed manifest"))
            }
            (_, Err(e)) => problems.push(format!("{p}: {e}")),
            _ => {}
        }
    }
    for p in m.entries.keys() {
        if !disk.contains(p) {
            problems.push(format!("{p}: in the signed manifest but missing on disk"));
        }
    }
    problems
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    #[test]
    fn one_sided_changes_win() {
        let b = m(&[("a", "1"), ("b", "1"), ("c", "1")]);
        let l = m(&[("a", "2"), ("b", "1"), ("c", "1"), ("new_l", "1")]);
        let r = m(&[("a", "1"), ("c", "1"), ("new_r", "1")]); // r deleted b
        assert_eq!(
            merge3(&b, &l, &r).unwrap(),
            m(&[("a", "2"), ("c", "1"), ("new_l", "1"), ("new_r", "1")])
        );
    }

    #[test]
    fn conflicting_changes_are_reported() {
        let b = m(&[("a", "1"), ("d", "1")]);
        let l = m(&[("a", "2")]); // deleted d
        let r = m(&[("a", "3"), ("d", "2")]); // changed d
        assert_eq!(merge3(&b, &l, &r).unwrap_err(), vec!["a".to_string(), "d".to_string()]);
    }

    #[test]
    fn identical_changes_merge() {
        let b = m(&[("a", "1")]);
        let both = m(&[("a", "9")]);
        assert_eq!(merge3(&b, &both, &both).unwrap(), both);
    }

    #[test]
    fn dominating_clock_wins_entirely() {
        let clock = |pairs: &[(&str, u64)]| pairs.iter().map(|(k, v)| (k.to_string(), *v)).collect::<Clock>();
        let base = Manifest::default();
        let local = Manifest {
            clock: clock(&[("A", 1)]),
            entries: m(&[("x", "old")]),
        };
        let remote = Manifest {
            clock: clock(&[("A", 1), ("B", 3)]),
            entries: m(&[("x", "new")]),
        };
        assert_eq!(expected_after_sync(&base, &local, &remote).unwrap(), remote.entries);
        assert_eq!(expected_after_sync(&base, &remote, &local).unwrap(), remote.entries);
    }

    #[test]
    fn clocks_cover() {
        let a: Clock = [("x".into(), 2), ("y".into(), 1)].into();
        let b: Clock = [("x".into(), 1)].into();
        assert!(covers(&a, &b) && !covers(&b, &a) && covers(&a, &a));
    }
}
