//! Keywords, descriptions, hosts and dates kept next to each secret.
use super::*;

pub(super) fn meta_bytes(cx: &Ctx, path: &str) -> Result<Vec<u8>> {
    match fs::symlink_metadata(meta_file(cx, path)) {
        Ok(_) => read_capped(cx, &meta_file(cx, path), 64 << 10),
        Err(_) => Ok(Vec::new()),
    }
}

/// What to tell whoever uses this secret: exposed, expired, or expiring within two weeks. Names only.
pub fn warnings(cx: &Ctx, path: &str, var: &str) -> Vec<String> {
    let m = read_meta(cx, path);
    let mut out = Vec::new();
    if !m.exposed.is_empty() {
        out.push(format!(
            "{var} was exposed ({}); rotate it and store the new value",
            pazz_core::clean(&m.exposed)
        ));
    }
    if let Some(day) = pazz_core::parse_date(&m.expires) {
        let left = day - pazz_core::today();
        if left < 0 {
            out.push(format!("{var} expired on {}", m.expires));
        } else if left <= 14 {
            out.push(format!("{var} expires on {} ({left} days)", m.expires));
        }
    }
    out
}

/// A new value was stored, so whatever exposure was recorded is over.
pub fn rotated(cx: &Ctx, path: &str) -> Result<()> {
    let mut m = try_read_meta(cx, path)?;
    if !m.exposed.is_empty() {
        m.exposed.clear();
        write_meta(cx, path, &m)?;
    }
    Ok(())
}

pub fn meta_file(cx: &Ctx, path: &str) -> PathBuf {
    store_dir(cx).join(format!("{path}.meta"))
}

/// For display: metadata a store failed to give reads as empty. Never write this back, or decide
/// placeholder-vs-value with it unless the store's metadata was prefetched (which fails closed).
pub fn read_meta(cx: &Ctx, path: &str) -> pazz_core::Meta {
    try_read_meta(cx, path).unwrap_or_default()
}

/// Metadata only counts if the entry's signature covers it; tampered metadata reads as empty. A
/// store that fails to answer, or signed metadata that doesn't parse, is an error: read as empty it
/// would release a host-tagged secret as a value, and written back it would strip its hosts.
pub fn try_read_meta(cx: &Ctx, path: &str) -> Result<pazz_core::Meta> {
    if on_backend(cx) {
        return crate::backend::meta_get(cx, path);
    }
    if verify_entry(cx, path).is_err() {
        return Ok(pazz_core::Meta::default());
    }
    let b = meta_bytes(cx, path)?;
    if b.is_empty() {
        return Ok(pazz_core::Meta::default());
    }
    let m = serde_json::from_slice(&b)
        .with_context(|| format!("the metadata of {} is malformed", pazz_core::clean(path)))?;
    pazz_core::check_hosts(&m)?;
    Ok(m)
}

pub fn write_meta(cx: &Ctx, path: &str, meta: &pazz_core::Meta) -> Result<()> {
    if on_backend(cx) {
        return crate::backend::meta_put(cx, path, meta);
    }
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

pub fn matches(cx: &Ctx, path: &str, query: &str) -> bool {
    let q = query.to_lowercase();
    let m = read_meta(cx, path);
    path.to_lowercase().contains(&q)
        || m.description.to_lowercase().contains(&q)
        || m.keywords.iter().any(|k| k.contains(&q))
}
