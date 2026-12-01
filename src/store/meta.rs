//! Keywords, descriptions, hosts and dates kept next to each secret.
use super::*;
use pazz_core::Meta;

/// A new value was stored, so whatever exposure was recorded is over.
pub fn rotated(cx: &Ctx, path: &str) -> Result<()> {
    let mut m = try_read_meta(cx, path)?;
    if !m.exposed.is_empty() {
        m.exposed.clear();
        write_meta(cx, path, &m)?;
    }
    Ok(())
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
