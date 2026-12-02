//! The hand-written parsers, reachable from the fuzz targets in `fuzz/` and nothing else.
use super::gateway::{self, EchoMask};
use anyhow::Result;

pub fn parse_head(raw: &[u8]) -> Result<()> {
    gateway::parse_head(raw).map(drop)
}

/// The body as the host would get it, for a request with this head.
pub fn copy_body(head: &[u8], body: &[u8]) -> Result<Vec<u8>> {
    let head = gateway::parse_head(head)?;
    let mut out = Vec::new();
    gateway::copy_body(&head, &mut &body[..], &mut out)?;
    Ok(out)
}

/// What the client would get for this response from the host.
pub fn respond(response: &[u8], value: &str) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    gateway::respond(&mut &response[..], &mut out, value)?;
    Ok(out)
}

/// `data` masked as it would stream past in reads cut at `cuts`.
pub fn mask(value: &str, data: &[u8], cuts: &[usize]) -> Vec<u8> {
    let mut m = EchoMask::new(value);
    let mut out = Vec::new();
    let mut at = 0;
    for &c in cuts {
        let c = c.clamp(at, data.len());
        out.extend(m.push(&data[at..c]));
        at = c;
    }
    out.extend(m.push(&data[at..]));
    out.extend(m.finish());
    out
}
