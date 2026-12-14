use age::armor::{ArmoredReader, ArmoredWriter, Format};
use age::secrecy::{ExposeSecret, SecretString};
use age::{pq, x25519};
use anyhow::{Context, Result, anyhow, bail};
use std::io::{Read, Write};
use std::str::FromStr;
use zeroize::Zeroizing;

/// An age key pazz holds: the vault's own or a deployment's. Format 2 vaults use classic X25519
/// keys, format 3 vaults hybrid post-quantum ones; age never mixes the two in one file.
#[derive(Clone)]
pub enum Identity {
    Classic(x25519::Identity),
    Pq(pq::Identity),
}

impl Identity {
    pub fn generate_pq() -> Identity {
        Identity::Pq(pq::Identity::generate())
    }

    #[expect(deprecated, reason = "format 2 vaults and their deployments keep classic keys")]
    pub fn generate_classic() -> Identity {
        Identity::Classic(x25519::Identity::generate())
    }

    pub fn to_string(&self) -> SecretString {
        match self {
            Identity::Classic(i) => i.to_string(),
            Identity::Pq(i) => i.to_string(),
        }
    }

    pub fn to_public(&self) -> String {
        match self {
            Identity::Classic(i) => i.to_public().to_string(),
            Identity::Pq(i) => i.to_public().to_string(),
        }
    }

    fn as_dyn(&self) -> &dyn age::Identity {
        match self {
            Identity::Classic(i) => i,
            Identity::Pq(i) => i,
        }
    }
}

impl FromStr for Identity {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Identity> {
        let s = s.trim();
        if s.starts_with("AGE-SECRET-KEY-PQ-") {
            pq::Identity::from_str(s).map(Identity::Pq).map_err(|e| anyhow!("{e}"))
        } else {
            x25519::Identity::from_str(s)
                .map(Identity::Classic)
                .map_err(|e| anyhow!("{e}"))
        }
    }
}

#[derive(Clone)]
#[expect(deprecated, reason = "format 2 vaults keep classic keys")]
pub enum Recipient {
    Classic(x25519::Recipient),
    Pq(pq::Recipient),
}

impl Recipient {
    pub fn is_pq(&self) -> bool {
        matches!(self, Recipient::Pq(_))
    }

    fn as_dyn(&self) -> &dyn age::Recipient {
        match self {
            Recipient::Classic(r) => r,
            Recipient::Pq(r) => r,
        }
    }
}

impl std::fmt::Display for Recipient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Recipient::Classic(r) => r.fmt(f),
            Recipient::Pq(r) => r.fmt(f),
        }
    }
}

pub fn is_pq_recipient(s: &str) -> bool {
    s.trim().starts_with("age1pq1")
}

#[expect(deprecated, reason = "format 2 vaults keep classic keys")]
pub fn parse_recipient(s: &str) -> Result<Recipient> {
    let t = s.trim();
    if is_pq_recipient(t) {
        pq::Recipient::from_str(t).map(Recipient::Pq)
    } else {
        x25519::Recipient::from_str(t).map(Recipient::Classic)
    }
    .map_err(|e| anyhow!("bad recipient {}: {e}", short_key(t)))
    .context("recipient")
}

/// Post-quantum recipients are about 2000 characters: enough of one to tell keys apart.
pub fn short_key(s: &str) -> String {
    // the text can come from a pulled recipients file: never print control characters
    let s = &pazz_core::clean(s);
    let n = s.chars().count();
    if n <= 40 {
        return s.to_string();
    }
    let head: String = s.chars().take(24).collect();
    let tail: String = s.chars().skip(n - 8).collect();
    format!("{head}…{tail}")
}

/// Encrypted to classic X25519 keys: an entry written before `pazz vault upgrade`. Read from the
/// age header alone, so it needs no key.
pub fn is_classic(ciphertext: &[u8]) -> bool {
    let mut raw = Vec::new();
    let _ = ArmoredReader::new(ciphertext).take(64 << 10).read_to_end(&mut raw);
    raw.split(|b| *b == b'\n')
        .take_while(|l| !l.starts_with(b"---"))
        .any(|l| l.starts_with(b"-> X25519 "))
}

pub fn encrypt(recipients: &[Recipient], plaintext: &[u8]) -> Result<Vec<u8>> {
    let enc = age::Encryptor::with_recipients(recipients.iter().map(Recipient::as_dyn)).map_err(|e| match e {
        age::EncryptError::IncompatibleRecipients { .. } => {
            anyhow!("post-quantum (age1pq1…) and classic (age1…) keys can't read the same secret; use one kind")
        }
        e => e.into(),
    })?;
    let mut out = Vec::new();
    let mut w = enc.wrap_output(&mut out)?;
    w.write_all(plaintext)?;
    w.finish()?;
    Ok(out)
}

pub fn decrypt(identity: &Identity, ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let dec = age::Decryptor::new_buffered(ArmoredReader::new(ciphertext))?;
    let mut r = dec.decrypt(std::iter::once(identity.as_dyn()))?;
    let mut out = Zeroizing::new(Vec::new());
    r.read_to_end(&mut out)?;
    Ok(out)
}

/// The vault key: its age identity and the Ed25519 key that signs the manifest. The signing key is
/// derived from the identity, except after `upgrade`, which keeps the old one so every machine and
/// deployment that pinned it still verifies; its seed then sits in the wrapped key as an age
/// comment, which the age tool ignores when it reads the identity.
#[derive(Clone)]
pub struct VaultKey {
    pub age: Identity,
    seed: Option<Zeroizing<[u8; 32]>>,
}

const SEED_LINE: &str = "# pazz-sign-seed: ";

impl VaultKey {
    pub fn new(age: Identity) -> VaultKey {
        VaultKey { age, seed: None }
    }

    /// A post-quantum key that signs as this one did.
    pub fn upgrade(&self) -> VaultKey {
        VaultKey {
            age: Identity::generate_pq(),
            seed: Some(Zeroizing::new(signing_key(self).to_bytes())),
        }
    }

    pub fn to_text(&self) -> Zeroizing<String> {
        use base64::Engine;
        let mut s = Zeroizing::new(String::new());
        if let Some(seed) = &self.seed {
            s.push_str(SEED_LINE);
            s.push_str(&base64::engine::general_purpose::STANDARD.encode(seed.as_slice()));
            s.push('\n');
        }
        s.push_str(self.age.to_string().expose_secret());
        s
    }

    pub fn from_text(s: &str) -> Result<VaultKey> {
        use base64::Engine;
        let mut seed = None;
        let mut age = None;
        for l in s.lines().map(str::trim).filter(|l| !l.is_empty()) {
            if let Some(b) = l.strip_prefix(SEED_LINE.trim_end()) {
                let b = Zeroizing::new(
                    base64::engine::general_purpose::STANDARD
                        .decode(b.trim())
                        .unwrap_or_default(),
                );
                seed = Some(Zeroizing::new(
                    <[u8; 32]>::try_from(&b[..]).map_err(|_| anyhow!("malformed vault key"))?,
                ));
            } else if !l.starts_with('#') {
                if age.is_some() {
                    bail!("malformed vault key (more than one identity)");
                }
                age = Some(Identity::from_str(l)?);
            }
        }
        Ok(VaultKey {
            age: age.ok_or_else(|| anyhow!("malformed vault key (no identity)"))?,
            seed,
        })
    }
}

/// scrypt log2(N). age would calibrate to ~1s with no upper bound: on a fast CPU that exceeds the cap
/// below (the key could never be unwrapped again) and needs more memory than a small machine has.
/// 18 is 256 MiB, age's own default when it cannot measure.
#[cfg(not(feature = "fast-kdf"))]
pub const WORK_FACTOR: u8 = 18;
#[cfg(feature = "fast-kdf")]
pub const WORK_FACTOR: u8 = 10;
const MAX_WORK_FACTOR: u8 = 20;

pub fn wrap_identity(key: &VaultKey, passphrase: SecretString) -> Result<Vec<u8>> {
    if cfg!(feature = "fast-kdf") {
        eprintln!("pazz: WARNING: test build (fast-kdf): this key is wrapped with a weak passphrase work factor");
    }
    let mut r = age::scrypt::Recipient::new(passphrase);
    r.set_work_factor(WORK_FACTOR);
    let enc = age::Encryptor::with_recipients(std::iter::once(&r as &dyn age::Recipient))?;
    let mut out = Vec::new();
    let armored = ArmoredWriter::wrap_output(&mut out, Format::AsciiArmor)?;
    let mut w = enc.wrap_output(armored)?;
    w.write_all(key.to_text().as_bytes())?;
    w.finish()?.finish()?;
    Ok(out)
}

pub fn unwrap_identity(wrapped: &[u8], passphrase: SecretString) -> Result<VaultKey> {
    let dec = age::Decryptor::new_buffered(ArmoredReader::new(wrapped))?;
    let mut id = age::scrypt::Identity::new(passphrase);
    // the wrapped key can come from a remote; don't let it demand unbounded scrypt memory/time
    id.set_max_work_factor(MAX_WORK_FACTOR);
    let mut r = dec
        .decrypt(std::iter::once(&id as &dyn age::Identity))
        .map_err(|e| match e {
            age::DecryptError::ExcessiveWork { required, .. } => {
                anyhow!("the key is wrapped with scrypt work factor {required} (max {MAX_WORK_FACTOR}); refusing")
            }
            _ => anyhow!("wrong passphrase"),
        })?;
    let mut s = Zeroizing::new(String::new());
    r.read_to_string(&mut s)?;
    VaultKey::from_text(&s)
}

fn signing_key(key: &VaultKey) -> ed25519_dalek::SigningKey {
    use sha2::{Digest, Sha256};
    if let Some(seed) = &key.seed {
        return ed25519_dalek::SigningKey::from_bytes(seed);
    }
    let mut h = Sha256::new();
    h.update(b"pazz-sign-v1\0");
    h.update(key.age.to_string().expose_secret().as_bytes());
    let seed: Zeroizing<[u8; 32]> = Zeroizing::new(h.finalize().into());
    ed25519_dalek::SigningKey::from_bytes(&seed)
}

pub fn sign(key: &VaultKey, msg: &[u8]) -> [u8; 64] {
    use ed25519_dalek::Signer;
    signing_key(key).sign(msg).to_bytes()
}

const SIGNER_PREFIX: &str = "pazzsig1:";

pub fn signer_public(key: &VaultKey) -> String {
    use base64::Engine;
    let vk = signing_key(key).verifying_key();
    format!(
        "{SIGNER_PREFIX}{}",
        base64::engine::general_purpose::STANDARD.encode(vk.to_bytes())
    )
}

pub fn parse_signer(s: &str) -> Result<ed25519_dalek::VerifyingKey> {
    use base64::Engine;
    let b = s
        .trim()
        .strip_prefix(SIGNER_PREFIX)
        .and_then(|b| base64::engine::general_purpose::STANDARD.decode(b).ok())
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
        .ok_or_else(|| anyhow!("bad signer key {s:?}"))?;
    ed25519_dalek::VerifyingKey::from_bytes(&b).map_err(|e| anyhow!("bad signer key: {e}"))
}

pub fn verify(keys: &[ed25519_dalek::VerifyingKey], msg: &[u8], sig: &[u8]) -> bool {
    let Ok(sig) = ed25519_dalek::Signature::from_slice(sig) else {
        return false;
    };
    keys.iter().any(|k| k.verify_strict(msg, &sig).is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pq() -> VaultKey {
        VaultKey::new(Identity::generate_pq())
    }

    fn recipient(k: &VaultKey) -> Recipient {
        parse_recipient(&k.age.to_public()).unwrap()
    }

    #[test]
    fn roundtrip_with_multiple_recipients() {
        for make in [Identity::generate_pq, Identity::generate_classic] {
            let (a, b) = (VaultKey::new(make()), VaultKey::new(make()));
            let ct = encrypt(&[recipient(&a), recipient(&b)], b"hello").unwrap();
            assert_eq!(&**decrypt(&a.age, &ct).unwrap(), b"hello");
            assert_eq!(&**decrypt(&b.age, &ct).unwrap(), b"hello");
            assert!(decrypt(&make(), &ct).is_err());
        }
    }

    #[test]
    fn classic_and_post_quantum_keys_never_share_a_file() {
        let (a, b) = (pq(), VaultKey::new(Identity::generate_classic()));
        let e = encrypt(&[recipient(&a), recipient(&b)], b"x").unwrap_err();
        assert!(e.to_string().contains("use one kind"), "{e}");
        assert!(recipient(&a).is_pq() && !recipient(&b).is_pq());
    }

    #[test]
    fn ciphertext_hides_plaintext() {
        let a = pq();
        let ct = encrypt(&[recipient(&a)], b"visible-marker").unwrap();
        assert!(!String::from_utf8_lossy(&ct).contains("visible-marker"));
    }

    #[test]
    fn wrapped_identity_needs_right_passphrase() {
        let id = pq();
        let w = wrap_identity(&id, SecretString::from("pw".to_string())).unwrap();
        let back = unwrap_identity(&w, SecretString::from("pw".to_string())).unwrap();
        assert_eq!(back.age.to_public(), id.age.to_public());
        assert!(unwrap_identity(&w, SecretString::from("bad".to_string())).is_err());
    }

    #[test]
    fn wrapped_identity_uses_the_fixed_work_factor() {
        let w = wrap_identity(&pq(), SecretString::from("pw".to_string())).unwrap();
        let mut raw = Vec::new();
        ArmoredReader::new(&w[..]).read_to_end(&mut raw).unwrap();
        let header = String::from_utf8_lossy(&raw);
        let stanza = header.lines().find(|l| l.starts_with("-> scrypt ")).unwrap();
        assert!(stanza.ends_with(&format!(" {WORK_FACTOR}")), "{stanza}");
    }

    /// The fast work factor exists for the test suite only; a normal build must never use it.
    #[cfg(not(feature = "fast-kdf"))]
    #[test]
    fn release_builds_use_the_full_work_factor() {
        assert_eq!(WORK_FACTOR, 18);
    }

    #[test]
    fn signatures_bind_key_and_message() {
        let (a, b) = (pq(), pq());
        let pa = parse_signer(&signer_public(&a)).unwrap();
        let pb = parse_signer(&signer_public(&b)).unwrap();
        let sig = sign(&a, b"msg");
        assert!(verify(&[pa], b"msg", &sig));
        assert!(!verify(&[pa], b"msg2", &sig));
        assert!(!verify(&[pb], b"msg", &sig));
        assert!(verify(&[pb, pa], b"msg", &sig));
        assert!(!verify(&[pa], b"msg", &[0u8; 10]));
    }

    #[test]
    fn signer_key_is_stable_per_identity() {
        let a = pq();
        assert_eq!(signer_public(&a), signer_public(&a));
        assert!(parse_signer("age1nope").is_err());
    }

    #[test]
    fn signing_key_vector() {
        let v: serde_json::Value = serde_json::from_str(include_str!("../../../tests/vectors/signing.json")).unwrap();
        let id = VaultKey::from_text(v["identity"].as_str().unwrap()).unwrap();
        let seed: String = signing_key(&id).to_bytes().iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(seed, v["seed"]);
        assert_eq!(signer_public(&id), v["signer"]);
    }

    #[test]
    fn an_upgraded_key_is_post_quantum_and_signs_as_before() {
        let old = VaultKey::new(Identity::generate_classic());
        let new = old.upgrade();
        assert!(matches!(new.age, Identity::Pq(_)));
        assert_ne!(new.age.to_public(), old.age.to_public());
        assert_eq!(signer_public(&new), signer_public(&old));
        let w = wrap_identity(&new, SecretString::from("pw".to_string())).unwrap();
        let back = unwrap_identity(&w, SecretString::from("pw".to_string())).unwrap();
        assert_eq!(signer_public(&back), signer_public(&old));
        assert_eq!(back.age.to_public(), new.age.to_public());
        // what the age tool reads as an identity file: one key, the seed a comment
        let text = new.to_text();
        assert_eq!(text.lines().filter(|l| !l.starts_with('#')).count(), 1);
    }

    #[test]
    fn a_vault_key_has_exactly_one_identity() {
        let a = pq().to_text();
        assert!(VaultKey::from_text(&format!("{}\n{}", *a, *a)).is_err());
        assert!(VaultKey::from_text("# pazz-sign-seed: AAAA\n").is_err());
        assert!(VaultKey::from_text(&format!("# pazz-sign-seed: AAAA\n{}", *a)).is_err());
    }

    #[test]
    fn short_keys_are_cut_on_characters() {
        assert_eq!(short_key("age1abc"), "age1abc");
        let k = "é".repeat(50);
        assert_eq!(short_key(&k).chars().count(), 33);
    }

    #[test]
    fn classic_ciphertext_is_told_from_its_header() {
        let c = VaultKey::new(Identity::generate_classic());
        let p = pq();
        assert!(is_classic(&encrypt(&[recipient(&c)], b"x").unwrap()));
        assert!(!is_classic(&encrypt(&[recipient(&p)], b"x").unwrap()));
    }

    #[test]
    fn bad_recipient_rejected() {
        assert!(parse_recipient("not-a-key").is_err());
        assert!(parse_recipient("age1pq1nope").is_err());
    }
}
