//! Who can read and sign a git vault: recipients, signers, the trust pin and the fingerprint.
use super::*;
use std::collections::BTreeMap;

const TRUST_NAMES: [&str; 5] = [RECIPIENTS, SIGNERS, ".gitattributes", STORE_PUBKEY, PROTECTED];

/// A trust file as the pin and the signed manifest see it.
#[derive(Clone, PartialEq, Debug)]
pub(crate) enum TrustFile {
    Bytes(Vec<u8>),
    Symlink,
    /// never loaded; its size alone is enough to change the pin
    Oversize(u64),
}

impl TrustFile {
    fn read(p: &Path) -> TrustFile {
        let Ok(m) = fs::symlink_metadata(p) else {
            return TrustFile::Bytes(Vec::new());
        };
        if m.file_type().is_symlink() {
            TrustFile::Symlink
        } else if m.len() > TRUST_CAP {
            TrustFile::Oversize(m.len())
        } else {
            TrustFile::bytes(&fs::read(p).unwrap_or_default())
        }
    }

    /// The same on every machine, whatever line endings a checkout uses.
    fn bytes(b: &[u8]) -> TrustFile {
        let mut out = Vec::with_capacity(b.len());
        for (i, c) in b.iter().enumerate() {
            if !(*c == b'\r' && b.get(i + 1) == Some(&b'\n')) {
                out.push(*c);
            }
        }
        TrustFile::Bytes(out)
    }

    /// The legacy (v1) text form, also kept in the pin to show what changed.
    pub(crate) fn text(&self) -> String {
        match self {
            TrustFile::Bytes(b) => String::from_utf8_lossy(b).into_owned(),
            TrustFile::Symlink => "<symlink>".into(),
            TrustFile::Oversize(n) => format!("<{n} bytes>"),
        }
    }

    /// Tag and length-prefixed body: no file set can be re-split into another (spec P2).
    pub(crate) fn item(&self) -> Vec<u8> {
        let (tag, body) = match self {
            TrustFile::Bytes(b) => (0u8, b.clone()),
            TrustFile::Symlink => (1, Vec::new()),
            TrustFile::Oversize(n) => (2, n.to_be_bytes().to_vec()),
        };
        let mut out = vec![tag];
        out.extend((body.len() as u64).to_be_bytes());
        out.extend(body);
        out
    }
}

/// Files that decide who can read and sign the vault, and how git merges it. Names are compared as a
/// case-insensitive, Unicode-folding filesystem (macOS, Windows) compares them: there a lookalike
/// such as `.Age-Recipients` or `.age-recipient\u{17f}` is what opening `.age-recipients` reads, so
/// it must change the pin too.
pub(crate) fn trust_files(cx: &Ctx) -> BTreeMap<String, TrustFile> {
    let root = store_dir(cx);
    walkdir::WalkDir::new(&root)
        .into_iter()
        .filter_entry(|e| e.file_name() != ".git")
        .flatten()
        .filter(|e| {
            let n = e.file_name().to_string_lossy().to_uppercase().to_lowercase();
            n == RECIPIENTS
                || n == SIGNERS
                // the vault's own public key: `init -p` keeps it as a reader, so swapping it
                // would add a reader
                || (e.depth() == 1 && (n == ".gitattributes" || n == STORE_PUBKEY || n == PROTECTED))
        })
        .map(|e| {
            (
                slash(e.path().strip_prefix(&root).unwrap_or(e.path())),
                TrustFile::read(e.path()),
            )
        })
        .collect()
}

/// What the signed manifest vouches for besides entries: every trust file and the wrapped key.
pub fn trust_map(cx: &Ctx) -> BTreeMap<String, String> {
    let mut files = trust_files(cx);
    let id = store_dir(cx).join(STORE_IDENTITY);
    if fs::symlink_metadata(&id).is_ok() {
        files.insert(STORE_IDENTITY.into(), TrustFile::read(&id));
    }
    files.into_iter().map(|(k, f)| (k, trust_item_hash(&f))).collect()
}

pub(crate) fn trust_item_hash(f: &TrustFile) -> String {
    use sha2::{Digest, Sha256};
    hex(&Sha256::digest(f.item()))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Who can read and sign this vault, as a short code to compare between machines: identical on
/// every machine that trusts the same signers and recipients.
pub fn fingerprint(cx: &Ctx) -> String {
    format!("v2:{}", short(&digest(&trust_files(cx))))
}

pub(crate) fn short(d: &str) -> String {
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

/// Whether the vault on disk matches a fingerprint from another machine. One without the `v2:`
/// prefix comes from an older pazz and is checked against the old digest, for one release.
pub fn fingerprint_matches(cx: &Ctx, want: &str) -> bool {
    let files = trust_files(cx);
    if want.trim().to_ascii_lowercase().starts_with("v2:") {
        same_fingerprint(want, &format!("v2:{}", short(&digest(&files))))
    } else {
        same_fingerprint(want, &short(&digest_v1(&files)))
    }
}

pub(crate) fn digest(files: &BTreeMap<String, TrustFile>) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"pazz-trust-v2\0");
    for (p, f) in files {
        h.update((p.len() as u64).to_be_bytes());
        h.update(p.as_bytes());
        h.update(f.item());
    }
    hex(&h.finalize())
}

/// The pre-v2 digest: not injective (spec W1). Only to recognise and replace an old pin.
pub(crate) fn digest_v1(files: &BTreeMap<String, TrustFile>) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    for (p, f) in files {
        h.update(p.as_bytes());
        h.update([0]);
        h.update(f.text().as_bytes());
        h.update([0]);
    }
    hex(&h.finalize())
}

#[derive(Serialize, Deserialize, Default)]
pub(super) struct Pin {
    /// `v2:<hex>`; a bare hex digest is a pin from an older pazz
    digest: String,
    /// what was trusted, so `pazz trust` can show exactly what changed
    files: BTreeMap<String, String>,
}

pub(super) fn pin_path(cx: &Ctx) -> PathBuf {
    cx.vault.identity.with_file_name("recipients.pin")
}

pub(super) fn read_pin(cx: &Ctx) -> Option<Pin> {
    let raw = fs::read_to_string(pin_path(cx)).ok()?;
    serde_json::from_str(&raw).ok().or(Some(Pin {
        digest: raw.trim().to_string(),
        files: Default::default(),
    }))
}

pub fn set_pin(cx: &Ctx) -> Result<()> {
    let files = trust_files(cx);
    // never pinned, so every pin check keeps refusing while one exists
    let lookalikes: Vec<_> = files
        .keys()
        .filter(|k| !TRUST_NAMES.contains(&k.rsplit('/').next().unwrap_or(k)))
        .map(|k| crate::guard::clean(k))
        .collect();
    if !lookalikes.is_empty() {
        bail!(
            "{}: named like a file that decides who can read or sign the vault, but not exactly; this filesystem may read it as that file. Remove or rename it",
            lookalikes.join(", ")
        );
    }
    let pin = Pin {
        digest: format!("v2:{}", digest(&files)),
        files: files.iter().map(|(k, v)| (k.clone(), v.text())).collect(),
    };
    write_private(&pin_path(cx), &serde_json::to_vec_pretty(&pin)?)
}

/// A missing pin is only acceptable for an empty store; otherwise someone must review and `pazz trust`.
pub fn pin_matches(cx: &Ctx) -> bool {
    if on_backend(cx) {
        return true;
    }
    let Some(p) = read_pin(cx) else {
        return disk_entries(cx, "").is_empty();
    };
    let files = trust_files(cx);
    match p.digest.strip_prefix("v2:") {
        Some(d) => d == digest(&files),
        // trusted before the digest changed: the same files are still trusted, now under the new one
        None => p.digest == digest_v1(&files) && set_pin(cx).is_ok(),
    }
}

/// The vault's protected environments: what was last trusted here and what is on disk now. A change
/// from the remote that drops one counts only once someone has reviewed it with `pazz trust`.
pub fn vault_protected(cx: &Ctx) -> Vec<String> {
    if on_backend(cx) {
        return Vec::new();
    }
    let disk = read_capped(cx, &store_dir(cx).join(PROTECTED), TRUST_CAP)
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_default();
    let pinned = read_pin(cx)
        .and_then(|p| p.files.get(PROTECTED).cloned())
        .unwrap_or_default();
    let mut out: Vec<String> = Vec::new();
    for l in disk.lines().chain(pinned.lines()).map(str::trim) {
        if !l.is_empty() && !l.starts_with('#') && !out.iter().any(|o| o == l) {
            out.push(l.to_string());
        }
    }
    out
}

/// Writes the vault's protected list and trusts it: the change is yours, and teammates review it
/// with `pazz trust` when it reaches them.
pub fn set_vault_protected(cx: &Ctx, list: &[String]) -> Result<()> {
    check_pin(cx)?;
    let f = store_dir(cx).join(PROTECTED);
    if list.is_empty() {
        let _ = fs::remove_file(&f);
    } else {
        write_private(&f, (list.join("\n") + "\n").as_bytes())?;
    }
    trust_and_reseal(cx)
}

/// Line-level changes since the last trusted state, with control characters neutralised.
pub fn trust_diff(cx: &Ctx) -> Vec<String> {
    let old = read_pin(cx).map(|p| p.files).unwrap_or_default();
    let new: BTreeMap<String, String> = trust_files(cx).into_iter().map(|(k, v)| (k, v.text())).collect();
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
pub fn check_pin(cx: &Ctx) -> Result<()> {
    // the store keeps its own access rules; there are no recipient files to pin
    if on_backend(cx) {
        return Ok(());
    }
    if !pin_matches(cx) {
        bail!(
            "who can read or sign this vault (or its .gitattributes) changed since you last trusted it, or it was never trusted on this machine. Run `pazz trust` to see exactly what changed"
        );
    }
    if !pin_path(cx).exists() {
        set_pin(cx)?;
    }
    Ok(())
}

/// Marks a deployment's key in a recipients file: `# pazz deploy <name>` on the line before it.
pub const DEPLOY_MARK: &str = "# pazz deploy ";

/// (member keys, deployment keys) listed in a recipients file.
pub(super) fn parse_recipients(text: &str) -> (Vec<String>, Vec<String>) {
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
pub fn own_deploy_lines(cx: &Ctx, folder: &str) -> String {
    let text = fs::read_to_string(store_dir(cx).join(folder).join(RECIPIENTS)).unwrap_or_default();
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
pub(super) fn recipient_lines(cx: &Ctx, path: &str) -> Result<Vec<String>> {
    let root = store_dir(cx);
    let mut dir = file(cx, path).parent().context("bad path")?.to_path_buf();
    let mut out = Vec::new();
    let mut own = true;
    loop {
        let f = dir.join(RECIPIENTS);
        if fs::symlink_metadata(&f).is_ok() {
            reject_symlinks(cx, &f)?;
            let (members, deploys) = parse_recipients(&String::from_utf8(read_capped(cx, &f, TRUST_CAP)?)?);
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
pub fn folder_recipients(cx: &Ctx, folder: &str) -> Result<(PathBuf, String)> {
    let root = store_dir(cx);
    let mut dir = root.join(folder);
    loop {
        let f = dir.join(RECIPIENTS);
        if fs::symlink_metadata(&f).is_ok() {
            reject_symlinks(cx, &f)?;
            return Ok((f.clone(), fs::read_to_string(f)?));
        }
        if dir == root || !dir.pop() {
            bail!("no {RECIPIENTS} found; run `pazz init`");
        }
    }
}

/// The folder whose recipients file applies to `folder`, and how many member keys it lists.
pub fn readers_of(cx: &Ctx, folder: &str) -> Result<(String, usize)> {
    let (f, text) = folder_recipients(cx, folder)?;
    let dir = f
        .parent()
        .and_then(|d| d.strip_prefix(store_dir(cx)).ok())
        .map(slash)
        .unwrap_or_default();
    Ok((dir, parse_recipients(&text).0.len()))
}

/// Gives `folder` its own recipients file with `text` and re-encrypts everything under it that
/// uses that file. Decrypts first, so the change can't lock anyone out midway.
pub fn set_folder_recipients(cx: &Ctx, folder: &str, text: &str) -> Result<()> {
    check_pin(cx)?;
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
    let (members, deploys) = parse_recipients(text);
    if members.is_empty() && deploys.is_empty() {
        // nothing left of its own: the folder follows its parent again
        let _ = fs::remove_file(dir.join(RECIPIENTS));
    } else {
        fs::create_dir_all(&dir)?;
        write_private(&dir.join(RECIPIENTS), text.as_bytes())?;
    }
    trust_and_reseal(cx)?;
    for (s, p) in secrets.iter().zip(plain) {
        write(cx, s, &p)?;
    }
    Ok(())
}

pub fn recipients_for(cx: &Ctx, path: &str) -> Result<Vec<x25519::Recipient>> {
    // reading the list first only so an uninitialised store says "run `pazz init`"; nothing uses it
    // before the pin is checked
    let list = recipient_lines(cx, path)?;
    check_pin(cx)?;
    list.iter().map(|l| crypto::parse_recipient(l)).collect()
}

/// Signers fixed by a deployment token. A deployment trusts these, not whatever `.pazz-signers` the
/// checked-out repo carries, so a compromised repo cannot sign itself in.
pub(super) static PINNED_SIGNERS: std::sync::Mutex<Option<Vec<ed25519_dalek::VerifyingKey>>> =
    std::sync::Mutex::new(None);

pub fn pin_signers(keys: Vec<ed25519_dalek::VerifyingKey>) {
    *PINNED_SIGNERS.lock().unwrap_or_else(|e| e.into_inner()) = Some(keys);
}

/// Keys allowed to sign this vault's manifest (root `.pazz-signers`, covered by the trust pin).
pub fn root_signers(cx: &Ctx) -> Result<Vec<ed25519_dalek::VerifyingKey>> {
    if let Some(keys) = PINNED_SIGNERS.lock().unwrap_or_else(|e| e.into_inner()).clone() {
        return Ok(keys);
    }
    check_pin(cx)?;
    let f = store_dir(cx).join(SIGNERS);
    let text = String::from_utf8(
        read_capped(cx, &f, TRUST_CAP).context("vault has no .pazz-signers; run `pazz trust resign`")?,
    )?;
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

pub fn entry_hash_on_disk(cx: &Ctx, path: &str) -> Result<String> {
    let ct = read_capped(cx, &file(cx, path), MAX_SECRET_FILE)?;
    Ok(manifest::entry_hash(&ct, &meta_bytes(cx, path)?))
}

pub fn own_signer(cx: &Ctx) -> Result<String> {
    if agent::is_unlocked(cx) {
        agent::signer_public(cx)
    } else {
        Ok(crypto::signer_public(&identity(cx)?))
    }
}

pub fn sign_msg(cx: &Ctx, msg: &[u8]) -> Result<[u8; 64]> {
    if !msg.starts_with(manifest::DOMAIN) {
        bail!("refusing to sign anything but a vault manifest");
    }
    if agent::is_unlocked(cx) {
        agent::sign(cx, msg)
    } else {
        Ok(crypto::sign(&identity(cx)?, msg))
    }
}

/// Only entries recorded in the signed manifest, with matching content, are ever used.
pub fn verify_entry(cx: &Ctx, path: &str) -> Result<Vec<u8>> {
    let ct = read_capped(cx, &file(cx, path), MAX_SECRET_FILE)?;
    let m = manifest::load(cx)?;
    match m.entries.get(path) {
        Some(want) if *want == manifest::entry_hash(&ct, &meta_bytes(cx, path)?) => Ok(ct),
        Some(_) => {
            bail!(
                "{path}: content does not match the signed manifest (tampered or rolled back?); see `pazz trust verify`"
            )
        }
        None => bail!("{path}: not in the signed manifest (not written by a trusted key); see `pazz trust verify`"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trust_digest_vectors_including_the_w1_collision() {
        let v: serde_json::Value = serde_json::from_str(include_str!("../../tests/vectors/trust-digest.json")).unwrap();
        let mut v2 = Vec::new();
        for c in v["cases"].as_array().unwrap() {
            let files: BTreeMap<String, TrustFile> = c["files"]
                .as_object()
                .unwrap()
                .iter()
                .map(|(k, f)| {
                    let f = match (f.as_str(), f.get("oversize")) {
                        (Some(s), _) => TrustFile::bytes(s.as_bytes()),
                        (None, Some(n)) => TrustFile::Oversize(n.as_u64().unwrap()),
                        (None, None) => TrustFile::Symlink,
                    };
                    (k.clone(), f)
                })
                .collect();
            if let Some(d) = c.get("v1") {
                assert_eq!(digest_v1(&files), *d, "{}", c["name"]);
            }
            assert_eq!(digest(&files), c["v2"], "{}", c["name"]);
            assert_eq!(format!("v2:{}", short(&digest(&files))), c["fingerprint"]);
            v2.push(digest(&files));
        }
        // the W1 pair: one digest under v1, two under v2
        let cases = v["cases"].as_array().unwrap();
        assert_eq!(cases[3]["v1"], cases[4]["v1"]);
        assert_ne!(v2[3], v2[4]);
    }
}
