//! Signed vault manifest: the single source of truth for which entries exist and what they contain.
//!
//! Each entry maps its store path to `SHA-256(ciphertext) ‖ SHA-256(metadata)`. The manifest carries a
//! version clock with one counter per device, and the whole document is signed with the vault key. This
//! gives:
//! - authenticity: a remote cannot inject, replace, move or relabel entries (no key to re-sign);
//! - deletion detection: an entry listed in the manifest but missing on disk is an error;
//! - rollback detection: each machine remembers the highest clock it has seen on the remote ("acked");
//!   a manifest whose counters are lower than that is a replay of an older state.
use crate::{AgeGit, crypto};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

pub const FILE: &str = ".pazz-manifest";
pub const SIG: &str = ".pazz-manifest.sig";
pub const DOMAIN: &[u8] = b"pazz-manifest-v1\0";

pub type Clock = BTreeMap<String, u64>;

/// Written since format 2. A manifest without `format` is format 1 and has none of the fields below
/// up to `clock`; older pazz reads format 2 and ignores what it doesn't know. Format 3 has the same
/// fields and marks a vault whose keys are post-quantum (`crate::is_pq`): pazz before it refuses
/// the vault rather than fail on keys it can't read.
pub const FORMAT: u32 = 3;
pub const DEFAULT_WINDOW: u32 = 14;

#[derive(Serialize, Deserialize, Default, Clone, PartialEq, Debug)]
pub struct Manifest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<u32>,
    /// Names the vault, so another vault's signed state can't stand in for this one
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault: Option<String>,
    /// UTC, `YYYY-MM-DDTHH:MM:SSZ`: deployments won't start from this state afterwards
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<String>,
    /// Days each seal stays valid
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window: Option<u32>,
    /// SHA-256 of every trust file and the wrapped key, as `crate::trust_map` computes them
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust: Option<BTreeMap<String, String>>,
    pub clock: Clock,
    pub entries: BTreeMap<String, String>,
}

pub fn entry_hash(ct: &[u8], meta: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    format!("{}{}", hex(&Sha256::digest(ct)), hex(&Sha256::digest(meta)))
}

fn message(json: &[u8]) -> Vec<u8> {
    [DOMAIN, json].concat()
}

/// Verifies `json` against `sig` with the vault's trusted signers and parses it.
pub fn parse_verified(g: &AgeGit, json: &[u8], sig_b64: &[u8]) -> Result<Manifest> {
    use base64::Engine;
    let sig = base64::engine::general_purpose::STANDARD
        .decode(sig_b64.trim_ascii())
        .unwrap_or_default();
    if !crypto::verify(&crate::root_signers(g)?, &message(json), &sig) {
        bail!("the vault manifest is not signed by a trusted key (tampered remote?); see `pazz trust verify`");
    }
    let m: Manifest = serde_json::from_slice(json).context("malformed vault manifest")?;
    check_shape(&m)?;
    for k in m.entries.keys() {
        if k.is_empty() || k.starts_with(".identity") || pazz_core::check_name(k).is_err() {
            bail!("vault manifest lists an invalid path {:?}", pazz_core::clean(k));
        }
    }
    Ok(m)
}

fn state_dir(g: &AgeGit) -> PathBuf {
    g.state.clone()
}

/// A random id for this machine, so concurrent writers on different machines don't collide.
pub fn device_id(g: &AgeGit) -> Result<String> {
    let p = state_dir(g).join("device.id");
    if let Ok(s) = fs::read_to_string(&p)
        && !s.trim().is_empty()
    {
        return Ok(s.trim().to_string());
    }
    let id: String = (0..8).map(|_| format!("{:02x}", rand::random::<u8>())).collect();
    fs::create_dir_all(state_dir(g))?;
    crate::write_private(&p, id.as_bytes())?;
    Ok(id)
}

/// Format 1 has none of the format 2 fields; formats 2 and 3 have all of them. A later format is
/// refused rather than read as one of these.
fn check_shape(m: &Manifest) -> Result<()> {
    let v2_fields = [
        m.vault.is_some(),
        m.expires.is_some(),
        m.window.is_some(),
        m.trust.is_some(),
    ];
    match m.format {
        None if v2_fields.iter().all(|f| !f) => {}
        Some(2..=FORMAT) if v2_fields.iter().all(|f| *f) => {}
        Some(n) if n > FORMAT => bail!(
            "the vault manifest is format {n}, made by a newer pazz than this one (format {FORMAT}); upgrade pazz"
        ),
        _ => bail!("malformed vault manifest (format fields missing or out of place)"),
    }
    if m.expires.as_deref().is_some_and(|e| parse_time(e).is_none())
        || m.window.is_some_and(|w| !(1..=365).contains(&w))
        || m.vault
            .as_deref()
            .is_some_and(|v| v.len() != 32 || !v.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        bail!("malformed vault manifest");
    }
    Ok(())
}

fn vault_path(g: &AgeGit) -> PathBuf {
    state_dir(g).join("vault.id")
}

/// Local state that guards against a swapped or rolled-back vault. Missing is first use; unreadable
/// is an error, since reading it as missing would drop the guard.
fn read_state<T>(path: &Path, parse: impl FnOnce(&[u8]) -> Option<T>) -> Result<Option<T>> {
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };
    match parse(&bytes) {
        Some(v) => Ok(Some(v)),
        None => bail!(
            "{} is damaged. If you trust the vault as it is on the remote now, delete that file: this machine then accepts the vault's current signed state as on first use",
            path.display()
        ),
    }
}

/// The vault id this machine has seen in a signed manifest here, if any.
pub fn recorded_vault(g: &AgeGit) -> Result<Option<String>> {
    read_state(&vault_path(g), |b| {
        let id = std::str::from_utf8(b).ok()?.trim();
        (id.len() == 32 && id.bytes().all(|c| c.is_ascii_hexdigit())).then(|| id.to_string())
    })
}

/// A manifest naming another vault is another vault's state. One naming none was sealed by a pazz
/// older than format 2 (or before this vault upgraded), which the rollback rule judges on its own.
pub fn check_vault(g: &AgeGit, m: &Manifest) -> Result<()> {
    if let (Some(want), Some(have)) = (recorded_vault(g)?, &m.vault)
        && want != *have
    {
        bail!(
            "this vault's manifest belongs to another vault (id {have}, this machine uses {want}); someone swapped it in. Not using it"
        );
    }
    Ok(())
}

fn record_vault(g: &AgeGit, m: &Manifest) -> Result<()> {
    if let Some(v) = &m.vault
        && recorded_vault(g)?.is_none()
    {
        fs::create_dir_all(state_dir(g))?;
        crate::write_private(&vault_path(g), v.as_bytes())?;
    }
    Ok(())
}

/// Every machine upgrading the same vault must arrive at the same id, or their next sync would see
/// two vaults: an existing vault takes it from its first commit. Only a new one is random.
fn new_vault_id(g: &AgeGit) -> String {
    use sha2::{Digest, Sha256};
    let root = std::process::Command::new("git")
        .arg("-C")
        .arg(crate::store_dir(g))
        .args(["rev-list", "--max-parents=0", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8_lossy(&o.stdout).lines().map(String::from).min());
    match root {
        Some(r) => hex(&Sha256::digest([b"pazz-vault-id\0", r.as_bytes()].concat()))[..32].to_string(),
        None => hex(&rand::random::<[u8; 16]>()),
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Seconds since 1970, UTC. Test builds can move it, to reach an expiry without waiting.
pub fn now() -> i64 {
    #[cfg(feature = "fast-kdf")]
    if let Some(t) = std::env::var("PAZZ_TEST_NOW").ok().and_then(|t| t.parse().ok()) {
        return t;
    }
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn time_string(secs: i64) -> String {
    let t = secs.rem_euclid(86400);
    format!(
        "{}T{:02}:{:02}:{:02}Z",
        pazz_core::date_string(secs.div_euclid(86400)),
        t / 3600,
        t % 3600 / 60,
        t % 60
    )
}

pub fn parse_time(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() != 20 || b[10] != b'T' || b[13] != b':' || b[16] != b':' || b[19] != b'Z' {
        return None;
    }
    let n = |r: std::ops::Range<usize>, max: i64| s.get(r)?.parse::<i64>().ok().filter(|v| (0..=max).contains(v));
    let day = pazz_core::parse_date(&s[..10])?;
    Some(day * 86400 + n(11..13, 23)? * 3600 + n(14..16, 59)? * 60 + n(17..19, 59)?)
}

pub fn expires_at(m: &Manifest) -> Option<i64> {
    m.expires.as_deref().and_then(parse_time)
}

pub fn expired(m: &Manifest) -> bool {
    expires_at(m).is_some_and(|e| now() >= e)
}

/// Past half its window, or from before manifests expired: the next sync that can sign renews it.
pub fn needs_renewal(m: &Manifest) -> bool {
    let window = i64::from(m.window.unwrap_or(DEFAULT_WINDOW)) * 86400;
    expires_at(m).is_none_or(|e| e - now() < window / 2)
}

/// Fewer than three days left, or already expired: said by status, doctor, sync and a sidecar.
pub fn expiry_warning(g: &AgeGit, m: &Manifest) -> Option<String> {
    let left = expires_at(m)? - now();
    if left >= 3 * 86400 {
        return None;
    }
    let when = m.expires.clone().unwrap_or_default();
    Some(if left <= 0 {
        format!(
            "vault {}: its signed state expired at {when}; deployments won't start from it. `pazz sync` on an unlocked machine renews it",
            g.name
        )
    } else {
        format!(
            "vault {}: its signed state expires at {when} ({}h left); `pazz sync` on an unlocked machine renews it",
            g.name,
            left / 3600
        )
    })
}

fn acked_path(g: &AgeGit) -> PathBuf {
    state_dir(g).join("manifest.acked")
}

/// Highest clock this machine has confirmed on the remote.
pub fn acked(g: &AgeGit) -> Result<Clock> {
    Ok(read_state(&acked_path(g), |b| serde_json::from_slice(b).ok())?.unwrap_or_default())
}

pub fn ack(g: &AgeGit, clock: &Clock) -> Result<()> {
    let merged = merge_clocks(&acked(g)?, clock);
    fs::create_dir_all(state_dir(g))?;
    crate::write_private(&acked_path(g), &serde_json::to_vec(&merged)?)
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

pub fn check_not_rolled_back(g: &AgeGit, m: &Manifest) -> Result<()> {
    let seen = acked(g)?;
    if !covers(&m.clock, &seen) {
        bail!(
            "the vault manifest is older than one this machine already saw on the remote (rollback?). Inspect `pazz git log`; restore the newer state or run `pazz trust resign` after review"
        );
    }
    Ok(())
}

/// The current, verified manifest of the selected vault.
pub fn load(g: &AgeGit) -> Result<Manifest> {
    load_checked(g, true)
}

/// For re-signing after pazz itself changed a trust file (or a human reviewed the change): the
/// signed list of trust files is the one thing that may differ from the disk.
pub fn load_for_reseal(g: &AgeGit) -> Result<Manifest> {
    invalidate(g);
    load_checked(g, false)
}

fn load_checked(g: &AgeGit, check_trust: bool) -> Result<Manifest> {
    let dir = crate::store_dir(g);
    if let Some(m) = g.manifest.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
        return Ok(m.clone());
    }
    let json = match crate::read_capped(g, &dir.join(FILE), 16 << 20) {
        Ok(j) => j,
        // a machine that has seen a signed manifest here must never accept losing it, even with
        // every entry gone too
        Err(_) if crate::disk_entries(g, "").is_empty() && acked(g)?.is_empty() => return Ok(Manifest::default()),
        Err(_) => bail!("this vault has no signed manifest; review it, then run `pazz trust resign`"),
    };
    let sig = crate::read_capped(g, &dir.join(SIG), 1024).unwrap_or_default();
    let m = parse_verified(g, &json, &sig)?;
    check_not_rolled_back(g, &m)?;
    check_vault(g, &m)?;
    if !check_trust {
        return Ok(m);
    }
    if m.trust.as_ref().is_some_and(|t| *t != crate::trust_map(g)) {
        bail!(
            "who can read or sign this vault (or its wrapped key) differs from what its manifest signs: changed without pazz, or by someone without the key. Review with `pazz trust`"
        );
    }
    record_vault(g, &m)?;
    *g.manifest.lock().unwrap_or_else(|e| e.into_inner()) = Some(m.clone());
    Ok(m)
}

/// Signed, serialised form of `m` with this device's counter advanced. Signing happens before anything
/// is written, so a missing key never leaves the vault half-updated.
pub struct Sealed {
    manifest: Manifest,
    json: Vec<u8>,
    sig: String,
}

pub fn seal(g: &AgeGit, mut m: Manifest) -> Result<Sealed> {
    use base64::Engine;
    let n = m.clock.entry(device_id(g)?).or_insert(0);
    *n = n
        .checked_add(1)
        .context("this device's manifest clock is at its maximum")?;
    m.format = Some(if crate::is_pq(g) { FORMAT } else { 2 });
    m.vault = match m.vault {
        Some(v) => Some(v),
        None => Some(recorded_vault(g)?.unwrap_or_else(|| new_vault_id(g))),
    };
    let window = m.window.unwrap_or(DEFAULT_WINDOW);
    m.window = Some(window);
    m.expires = Some(time_string(now() + i64::from(window) * 86400));
    m.trust = Some(crate::trust_map(g));
    let json = serde_json::to_vec_pretty(&m)?;
    let sig = base64::engine::general_purpose::STANDARD.encode(crate::sign_msg(g, &message(&json))?);
    Ok(Sealed { manifest: m, json, sig })
}

pub fn store_sealed(g: &AgeGit, s: Sealed) -> Result<()> {
    let dir = crate::store_dir(g);
    crate::write_private(&dir.join(FILE), &s.json)?;
    crate::write_private(&dir.join(SIG), s.sig.as_bytes())?;
    record_vault(g, &s.manifest)?;
    *g.manifest.lock().unwrap_or_else(|e| e.into_inner()) = Some(s.manifest);
    Ok(())
}

pub fn invalidate(g: &AgeGit) {
    *g.manifest.lock().unwrap_or_else(|e| e.into_inner()) = None;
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
    // equal clocks with different entries come from two machines sharing a device id: concurrent
    let same = remote.clock == local.clock;
    if (same && remote.entries == local.entries) || (!same && covers(&remote.clock, &local.clock)) {
        Ok(remote.entries.clone())
    } else if !same && covers(&local.clock, &remote.clock) {
        Ok(local.entries.clone())
    } else {
        merge3(&base.entries, &local.entries, &remote.entries)
    }
}

/// Problems between the manifest and what is on disk; empty means consistent.
pub fn audit(g: &AgeGit, m: &Manifest) -> Vec<String> {
    let mut problems = Vec::new();
    let disk = crate::disk_entries(g, "");
    for p in &disk {
        match (m.entries.get(p), crate::entry_hash_on_disk(g, p)) {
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
            ..Default::default()
        };
        let remote = Manifest {
            clock: clock(&[("A", 1), ("B", 3)]),
            entries: m(&[("x", "new")]),
            ..Default::default()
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

    #[test]
    fn equal_clocks_with_different_entries_are_concurrent() {
        let clock: Clock = [("A".into(), 2)].into();
        let side = |x: &str| Manifest {
            clock: clock.clone(),
            entries: m(&[("base", "1"), (x, "1")]),
            ..Default::default()
        };
        let base = Manifest {
            entries: m(&[("base", "1")]),
            ..Default::default()
        };
        assert_eq!(
            expected_after_sync(&base, &side("l"), &side("r")).unwrap(),
            m(&[("base", "1"), ("l", "1"), ("r", "1")])
        );
        assert_eq!(
            expected_after_sync(&base, &side("l"), &side("l")).unwrap(),
            side("l").entries
        );
    }

    #[test]
    fn manifest_signature_vector() {
        let v: serde_json::Value = serde_json::from_str(include_str!("../../../tests/vectors/signing.json")).unwrap();
        let json = v["manifest"].as_str().unwrap().as_bytes();
        let id = crypto::VaultKey::from_text(v["identity"].as_str().unwrap()).unwrap();
        use base64::Engine;
        let sig = base64::engine::general_purpose::STANDARD.encode(crypto::sign(&id, &message(json)));
        assert_eq!(sig, v["sig"]);
        let signer = crypto::parse_signer(v["signer"].as_str().unwrap()).unwrap();
        let raw = base64::engine::general_purpose::STANDARD.decode(&sig).unwrap();
        assert!(crypto::verify(&[signer], &message(json), &raw));
        // the bytes are signed, not their meaning: a re-serialised manifest doesn't verify
        let compact = serde_json::to_vec(&serde_json::from_slice::<Manifest>(json).unwrap()).unwrap();
        assert!(!crypto::verify(&[signer], &message(&compact), &raw));
        let m: Manifest = serde_json::from_slice(json).unwrap();
        check_shape(&m).unwrap();
        assert_eq!(serde_json::to_vec_pretty(&m).unwrap(), json);
    }

    #[test]
    fn a_manifest_is_wholly_format_1_or_wholly_format_2_or_3_and_never_a_later_one() {
        let v: serde_json::Value = serde_json::from_str(include_str!("../../../tests/vectors/signing.json")).unwrap();
        let full: Manifest = serde_json::from_str(v["manifest"].as_str().unwrap()).unwrap();
        check_shape(&Manifest::default()).unwrap();
        check_shape(&full).unwrap();
        check_shape(&Manifest {
            format: Some(3),
            ..full.clone()
        })
        .unwrap();
        let later = Manifest {
            format: Some(4),
            ..full.clone()
        };
        assert!(check_shape(&later).unwrap_err().to_string().contains("newer pazz"));
        for broken in [
            Manifest {
                trust: None,
                ..full.clone()
            },
            Manifest {
                format: None,
                ..full.clone()
            },
            Manifest {
                expires: Some("2026-12-15 00:00:00".into()),
                ..full.clone()
            },
            Manifest {
                window: Some(0),
                ..full.clone()
            },
        ] {
            assert!(check_shape(&broken).is_err(), "{broken:?}");
        }
    }

    struct NoKeys;
    impl crate::Keys for NoKeys {
        fn decrypt(&self, _: &[u8]) -> Result<zeroize::Zeroizing<Vec<u8>>> {
            bail!("no key")
        }
        fn sign(&self, _: &[u8]) -> Result<[u8; 64]> {
            bail!("no key")
        }
        fn signer(&self) -> Result<String> {
            bail!("no key")
        }
    }

    #[test]
    fn a_clock_at_its_maximum_is_an_error_not_a_wrap() {
        let d = tempfile::tempdir().unwrap();
        let g = AgeGit::new("t", d.path().join("store"), d.path().join("state"), Box::new(NoKeys));
        let full = Manifest {
            clock: [(device_id(&g).unwrap(), u64::MAX)].into(),
            ..Default::default()
        };
        assert!(seal(&g, full).err().unwrap().to_string().contains("maximum"));
    }

    #[test]
    fn times_round_trip() {
        for t in [0, 1_765_000_000, 4_102_444_799] {
            assert_eq!(parse_time(&time_string(t)), Some(t));
        }
        assert_eq!(time_string(1_765_756_800), "2025-12-15T00:00:00Z");
        for bad in [
            "2026-12-15T24:00:00Z",
            "2026-12-15T00:00:00",
            "2026-12-15t00:00:00Z",
            "",
        ] {
            assert_eq!(parse_time(bad), None, "{bad}");
        }
    }
}
