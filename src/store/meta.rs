//! Keywords, descriptions, hosts and dates kept next to each secret.
use super::*;
use pazz_core::Meta;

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
pub fn read_meta(cx: &Ctx, path: &str) -> Meta {
    try_read_meta(cx, path).unwrap_or_default()
}

/// Metadata only counts if the entry's signature covers it; tampered metadata reads as empty. A
/// store that fails to answer, or signed metadata that doesn't parse, is an error: read as empty it
/// would release a host-tagged secret as a value, and written back it would strip its hosts.
pub fn try_read_meta(cx: &Ctx, path: &str) -> Result<Meta> {
    guarded(cx).meta(path)
}

pub fn write_meta(cx: &Ctx, path: &str, meta: &Meta) -> Result<()> {
    guarded(cx).meta_put(path, meta)
}

pub fn matches(cx: &Ctx, path: &str, query: &str) -> bool {
    let q = query.to_lowercase();
    let m = read_meta(cx, path);
    path.to_lowercase().contains(&q)
        || m.description.to_lowercase().contains(&q)
        || m.keywords.iter().any(|k| k.contains(&q))
}
