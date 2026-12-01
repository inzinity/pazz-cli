//! pazz's own vault as a `Store`: age files in a git repo, each signed into the manifest. What only
//! this store has (sync, history, trust, deployments) stays plain functions on it, not the trait.
use super::*;
use pazz_core::{Caps, Meta, Name};
use std::collections::BTreeMap;

pub struct AgeGit<'a>(pub &'a Ctx);

impl Store for AgeGit<'_> {
    fn caps(&self) -> Result<Caps> {
        Ok(Caps {
            write: true,
            meta: true,
            history: true,
            ..Default::default()
        })
    }

    /// Entries the signed manifest vouches for and that exist on disk.
    fn list(&self) -> Result<Vec<String>> {
        let cx = self.0;
        Ok(manifest::load(cx)?
            .entries
            .keys()
            .filter(|p| exists(cx, p))
            .cloned()
            .collect())
    }

    fn get(&self, names: &[Name]) -> Result<BTreeMap<Name, Zeroizing<Vec<u8>>>> {
        let cx = self.0;
        let signed = manifest::load(cx)?;
        let mut out = BTreeMap::new();
        for n in names {
            // what is neither on disk nor signed is missing; anything else must verify
            if !exists(cx, n.as_str()) && !signed.entries.contains_key(n.as_str()) {
                continue;
            }
            let ct = verify_entry(cx, n.as_str())?;
            out.insert(n.clone(), decrypt(cx, &ct)?);
        }
        Ok(out)
    }

    fn put(&self, name: &Name, value: &[u8]) -> Result<()> {
        write_age(self.0, name.as_str(), value)
    }

    fn delete(&self, name: &Name) -> Result<()> {
        let _lock = vault_lock(self.0);
        remove_many(self.0, &[name.to_string()])
    }

    /// Metadata only counts if the entry's signature covers it; tampered metadata reads as empty.
    /// Signed metadata that doesn't parse is an error: read as empty it would release a host-tagged
    /// secret as a value, and written back it would strip its hosts.
    fn meta_get(&self, names: &[Name]) -> Result<BTreeMap<Name, Meta>> {
        let cx = self.0;
        let mut out = BTreeMap::new();
        for n in names {
            let path = n.as_str();
            if verify_entry(cx, path).is_err() {
                continue;
            }
            let b = meta_bytes(cx, path)?;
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
        let (cx, path) = (self.0, name.as_str());
        let _lock = vault_lock(cx);
        reject_symlinks(cx, &meta_file(cx, path))?;
        let bytes = if meta.is_empty() {
            Vec::new()
        } else {
            serde_json::to_vec_pretty(meta)?
        };
        // re-signing must never vouch for a ciphertext the vault didn't sign: a planted value would
        // become trusted through a metadata change
        let ct = verify_entry(cx, path)?;
        let mut m = manifest::load(cx)?;
        m.entries.insert(path.to_string(), manifest::entry_hash(&ct, &bytes));
        let sealed = manifest::seal(cx, m)?;
        if bytes.is_empty() {
            let _ = fs::remove_file(meta_file(cx, path));
        } else {
            write_private(&meta_file(cx, path), &bytes)?;
        }
        manifest::store_sealed(cx, sealed)
    }
}
