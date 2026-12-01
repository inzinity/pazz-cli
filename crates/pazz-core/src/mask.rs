//! Hiding values in output: of a command `pazz run` started, and in what an upstream echoes back.

/// Everything we will hide: each secret, each line of a multi-line secret, and its common encodings.
pub fn mask_needles<'a>(values: impl Iterator<Item = &'a str>) -> Vec<Vec<u8>> {
    use base64::Engine;
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
    let mut set = std::collections::BTreeSet::new();
    for v in values {
        for piece in std::iter::once(v).chain(v.lines()) {
            let piece = piece.trim();
            if piece.len() < 4 {
                continue;
            }
            let b = piece.as_bytes();
            set.insert(b.to_vec());
            set.insert(piece.chars().rev().collect::<String>().into_bytes());
            for e in [
                STANDARD.encode(b),
                STANDARD_NO_PAD.encode(b),
                URL_SAFE.encode(b),
                URL_SAFE_NO_PAD.encode(b),
            ] {
                set.insert(e.into_bytes());
            }
            // URL-encoded every common way: either case, with or without `/` left as it is
            let pct = |upper: bool, slash: bool| {
                b.iter()
                    .map(|c| match c {
                        b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (*c as char).to_string(),
                        b'/' if slash => "/".to_string(),
                        _ if upper => format!("%{c:02X}"),
                        _ => format!("%{c:02x}"),
                    })
                    .collect::<String>()
            };
            for (upper, slash) in [(true, false), (false, false), (true, true), (false, true)] {
                set.insert(pct(upper, slash).into_bytes());
            }
            set.insert(b.iter().map(|c| format!("{c:02x}")).collect::<String>().into_bytes());
            set.insert(b.iter().map(|c| format!("{c:02X}")).collect::<String>().into_bytes());
            if let Ok(j) = serde_json::to_string(piece) {
                let inner = &j[1..j.len() - 1];
                set.insert(inner.as_bytes().to_vec());
                // some JSON writers (PHP) escape `/` too
                set.insert(inner.replace('/', "\\/").into_bytes());
            }
        }
    }
    let mut v: Vec<Vec<u8>> = set.into_iter().filter(|n| n.len() >= 4).collect();
    v.sort_by_key(|n| std::cmp::Reverse(n.len()));
    v
}

/// Masks a stream as it arrives, so a prompt without a newline shows at once. Only a tail that
/// could be the start of a secret is held back until the next read decides it.
pub struct Masker {
    needles: Vec<Vec<u8>>,
    pending: Vec<u8>,
}

impl Masker {
    pub fn new(needles: Vec<Vec<u8>>) -> Self {
        Self {
            needles,
            pending: Vec::new(),
        }
    }

    pub fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
        self.pending.extend_from_slice(chunk);
        // whole secrets go first, so a tail held back is never part of one already complete
        let mut out = mask_bytes(&self.pending, &self.needles);
        let longest = self.needles.first().map_or(0, Vec::len);
        let hold = (1..longest.min(out.len() + 1))
            .rev()
            .find(|&k| {
                let tail = &out[out.len() - k..];
                self.needles.iter().any(|n| n.len() > k && n.starts_with(tail))
            })
            .unwrap_or(0);
        self.pending = out.split_off(out.len() - hold);
        out
    }

    pub fn finish(&mut self) -> Vec<u8> {
        mask_bytes(&std::mem::take(&mut self.pending), &self.needles)
    }
}

pub fn mask_bytes(input: &[u8], needles: &[Vec<u8>]) -> Vec<u8> {
    let mut out = input.to_vec();
    for n in needles {
        let mut i = 0;
        let mut next = Vec::with_capacity(out.len());
        while i < out.len() {
            if out[i..].starts_with(n) {
                next.extend_from_slice(b"***");
                i += n.len();
            } else {
                next.push(out[i]);
                i += 1;
            }
        }
        out = next;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn streamed_output_shows_prompts_at_once_and_masks_split_secrets() {
        let mut m = Masker::new(mask_needles(["hunter22"].into_iter()));
        assert_eq!(m.push(b"Password: "), b"Password: ");
        let mut out = m.push(b"got hun");
        assert_eq!(out, b"got ");
        out.extend(m.push(b"ter22 ok\n"));
        out.extend(m.finish());
        assert_eq!(out, b"got *** ok\n");
        assert_eq!(m.push(b"hunt"), b"");
        assert_eq!(m.finish(), b"hunt");
        // a whole secret whose end could also start another needle (here its reverse)
        let mut m = Masker::new(mask_needles(["Tok3n/with+chars=="].into_iter()));
        let mut out = m.push(b"Tok3n/with+chars==");
        out.extend(m.finish());
        assert_eq!(out, b"***");
    }
}
