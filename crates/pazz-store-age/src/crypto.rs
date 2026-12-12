use age::armor::{ArmoredReader, ArmoredWriter, Format};
use age::secrecy::{ExposeSecret, SecretString};
use age::x25519;
use anyhow::{Context, Result, anyhow};
use std::io::{Read, Write};
use std::str::FromStr;
use zeroize::Zeroizing;

#[expect(deprecated, reason = "classic X25519 keys until vault format 3 (#103)")]
pub fn encrypt(recipients: &[x25519::Recipient], plaintext: &[u8]) -> Result<Vec<u8>> {
    let enc = age::Encryptor::with_recipients(recipients.iter().map(|r| r as &dyn age::Recipient))?;
    let mut out = Vec::new();
    let mut w = enc.wrap_output(&mut out)?;
    w.write_all(plaintext)?;
    w.finish()?;
    Ok(out)
}

pub fn decrypt(identity: &x25519::Identity, ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let dec = age::Decryptor::new_buffered(ArmoredReader::new(ciphertext))?;
    let mut r = dec.decrypt(std::iter::once(identity as &dyn age::Identity))?;
    let mut out = Zeroizing::new(Vec::new());
    r.read_to_end(&mut out)?;
    Ok(out)
}

/// scrypt log2(N). age would calibrate to ~1s with no upper bound: on a fast CPU that exceeds the cap
/// below (the key could never be unwrapped again) and needs more memory than a small machine has.
/// 18 is 256 MiB, age's own default when it cannot measure.
#[cfg(not(feature = "fast-kdf"))]
pub const WORK_FACTOR: u8 = 18;
#[cfg(feature = "fast-kdf")]
pub const WORK_FACTOR: u8 = 10;
const MAX_WORK_FACTOR: u8 = 20;

pub fn wrap_identity(identity: &x25519::Identity, passphrase: SecretString) -> Result<Vec<u8>> {
    if cfg!(feature = "fast-kdf") {
        eprintln!("pazz: WARNING: test build (fast-kdf): this key is wrapped with a weak passphrase work factor");
    }
    let mut r = age::scrypt::Recipient::new(passphrase);
    r.set_work_factor(WORK_FACTOR);
    let enc = age::Encryptor::with_recipients(std::iter::once(&r as &dyn age::Recipient))?;
    let mut out = Vec::new();
    let armored = ArmoredWriter::wrap_output(&mut out, Format::AsciiArmor)?;
    let mut w = enc.wrap_output(armored)?;
    w.write_all(identity.to_string().expose_secret().as_bytes())?;
    w.finish()?.finish()?;
    Ok(out)
}

pub fn unwrap_identity(wrapped: &[u8], passphrase: SecretString) -> Result<x25519::Identity> {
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
    x25519::Identity::from_str(s.trim()).map_err(|e| anyhow!("{e}"))
}

/// The signing key is derived from the age identity, so there is nothing extra to store or sync.
fn signing_key(identity: &x25519::Identity) -> ed25519_dalek::SigningKey {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"pazz-sign-v1\0");
    h.update(identity.to_string().expose_secret().as_bytes());
    let seed: Zeroizing<[u8; 32]> = Zeroizing::new(h.finalize().into());
    ed25519_dalek::SigningKey::from_bytes(&seed)
}

pub fn sign(identity: &x25519::Identity, msg: &[u8]) -> [u8; 64] {
    use ed25519_dalek::Signer;
    signing_key(identity).sign(msg).to_bytes()
}

const SIGNER_PREFIX: &str = "pazzsig1:";

pub fn signer_public(identity: &x25519::Identity) -> String {
    use base64::Engine;
    let vk = signing_key(identity).verifying_key();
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

#[expect(deprecated, reason = "classic X25519 keys until vault format 3 (#103)")]
pub fn parse_recipient(s: &str) -> Result<x25519::Recipient> {
    x25519::Recipient::from_str(s.trim())
        .map_err(|e| anyhow!("bad recipient {s:?}: {e}"))
        .context("recipient")
}

#[cfg(test)]
#[expect(deprecated, reason = "classic X25519 keys until vault format 3 (#103)")]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_with_multiple_recipients() {
        let (a, b) = (x25519::Identity::generate(), x25519::Identity::generate());
        let ct = encrypt(&[a.to_public(), b.to_public()], b"hello").unwrap();
        assert_eq!(&**decrypt(&a, &ct).unwrap(), b"hello");
        assert_eq!(&**decrypt(&b, &ct).unwrap(), b"hello");
        assert!(decrypt(&x25519::Identity::generate(), &ct).is_err());
    }

    #[test]
    fn ciphertext_hides_plaintext() {
        let a = x25519::Identity::generate();
        let ct = encrypt(&[a.to_public()], b"visible-marker").unwrap();
        assert!(!String::from_utf8_lossy(&ct).contains("visible-marker"));
    }

    #[test]
    fn wrapped_identity_needs_right_passphrase() {
        let id = x25519::Identity::generate();
        let w = wrap_identity(&id, SecretString::from("pw".to_string())).unwrap();
        let back = unwrap_identity(&w, SecretString::from("pw".to_string())).unwrap();
        assert_eq!(back.to_public().to_string(), id.to_public().to_string());
        assert!(unwrap_identity(&w, SecretString::from("bad".to_string())).is_err());
    }

    #[test]
    fn wrapped_identity_uses_the_fixed_work_factor() {
        let w = wrap_identity(&x25519::Identity::generate(), SecretString::from("pw".to_string())).unwrap();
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
        let (a, b) = (x25519::Identity::generate(), x25519::Identity::generate());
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
        let a = x25519::Identity::generate();
        assert_eq!(signer_public(&a), signer_public(&a));
        assert!(parse_signer("age1nope").is_err());
    }

    #[test]
    fn signing_key_vector() {
        let v: serde_json::Value = serde_json::from_str(include_str!("../../../tests/vectors/signing.json")).unwrap();
        let id = x25519::Identity::from_str(v["identity"].as_str().unwrap()).unwrap();
        let seed: String = signing_key(&id).to_bytes().iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(seed, v["seed"]);
        assert_eq!(signer_public(&id), v["signer"]);
    }

    #[test]
    fn bad_recipient_rejected() {
        assert!(parse_recipient("not-a-key").is_err());
    }
}
