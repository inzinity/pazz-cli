use age::armor::{ArmoredReader, ArmoredWriter, Format};
use age::secrecy::{ExposeSecret, SecretString};
use age::x25519;
use anyhow::{Context, Result, anyhow};
use std::io::{Read, Write};
use std::str::FromStr;
use zeroize::Zeroizing;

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

pub fn wrap_identity(identity: &x25519::Identity, passphrase: SecretString) -> Result<Vec<u8>> {
    let enc = age::Encryptor::with_user_passphrase(passphrase);
    let mut out = Vec::new();
    let armored = ArmoredWriter::wrap_output(&mut out, Format::AsciiArmor)?;
    let mut w = enc.wrap_output(armored)?;
    w.write_all(identity.to_string().expose_secret().as_bytes())?;
    w.finish()?.finish()?;
    Ok(out)
}

pub fn unwrap_identity(wrapped: &[u8], passphrase: SecretString) -> Result<x25519::Identity> {
    let dec = age::Decryptor::new_buffered(ArmoredReader::new(wrapped))?;
    let id = age::scrypt::Identity::new(passphrase);
    let mut r = dec
        .decrypt(std::iter::once(&id as &dyn age::Identity))
        .map_err(|_| anyhow!("wrong passphrase"))?;
    let mut s = Zeroizing::new(String::new());
    r.read_to_string(&mut s)?;
    x25519::Identity::from_str(s.trim()).map_err(|e| anyhow!("{e}"))
}

pub fn parse_recipient(s: &str) -> Result<x25519::Recipient> {
    x25519::Recipient::from_str(s.trim()).map_err(|e| anyhow!("bad recipient {s:?}: {e}")).context("recipient")
}

#[cfg(test)]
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
    fn bad_recipient_rejected() {
        assert!(parse_recipient("not-a-key").is_err());
    }
}
