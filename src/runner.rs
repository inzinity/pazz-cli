use crate::ctx::Ctx;
use crate::{guard, store, vault};
use anyhow::{Context, Result, bail};
use std::io::{Read, Write};
use std::process::{Command, Stdio};
use zeroize::Zeroizing;

pub fn env_name(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect()
}

/// Only the variables named in `only` (secret names or variable names), or all when it's empty.
/// A missing one is an error, so a command never starts without a secret it said it needs.
pub fn select<T>(items: Vec<(String, T)>, only: &[String]) -> Result<Vec<(String, T)>> {
    if only.is_empty() {
        return Ok(items);
    }
    let want: Vec<String> = only.iter().map(|n| env_name(n)).collect();
    if let Some(m) = want.iter().find(|w| !items.iter().any(|(k, _)| k == *w)) {
        bail!("no secret {} in this scope", guard::clean(m));
    }
    Ok(items.into_iter().filter(|(k, _)| want.contains(k)).collect())
}

/// A value, or none for an entry another store lists but holds nothing pazz can read (a soft-deleted
/// secret, one with several fields): that one is skipped with a warning, the rest still run.
pub fn value_if_readable(cx: &Ctx, path: &str) -> Result<Option<Zeroizing<String>>> {
    if cx.vault.backend.is_some() && !crate::backend::readable(cx, path)? {
        eprintln!(
            "[pazz] {} is listed in the store but has no value pazz can read (it reads the field `value`, or the only field); skipped",
            guard::clean(path)
        );
        return Ok(None);
    }
    value(cx, path).map(Some)
}

pub fn value(cx: &Ctx, path: &str) -> Result<Zeroizing<String>> {
    Ok(Zeroizing::new(
        String::from_utf8_lossy(&store::read(cx, path)?)
            .trim_end_matches('\n')
            .to_string(),
    ))
}

/// Exactly the secrets directly in `folder`, as a deployment sees them: no parents, no environment
/// overlay, nothing below. Decrypted with whatever identity is in use.
pub fn folder_secrets(cx: &Ctx, folder: &str) -> Result<Vec<(String, Zeroizing<String>)>> {
    folder_entries(cx, folder)?
        .into_iter()
        .map(|(k, p)| Ok((k, value(cx, &p)?)))
        .collect()
}

/// (variable, store path) for each secret directly in `folder`; nothing decrypted yet.
pub fn folder_entries(cx: &Ctx, folder: &str) -> Result<Vec<(String, String)>> {
    // an untrusted or tampered manifest must be an error, never an empty set of secrets; so must a
    // signed entry missing from the checkout, which could otherwise drop a setting the app needs
    let m = crate::manifest::load(cx)?;
    if let Some(gone) = m
        .entries
        .keys()
        .find(|p| p.starts_with(&format!("{folder}/")) && !store::exists(cx, p))
    {
        bail!(
            "{} is signed into the vault but missing here; the checkout is incomplete or was tampered with",
            guard::clean(gone)
        );
    }
    let mut out = Vec::new();
    for s in store::all_secrets(cx, folder) {
        let rest = &s[folder.len() + 1..];
        if rest.contains('/') {
            continue;
        }
        let k = env_name(rest);
        if !guard::env_allowed(&k) {
            eprintln!(
                "[pazz] not exporting {}: that variable name can change how programs run",
                guard::clean(&k)
            );
            continue;
        }
        out.push((k, s));
    }
    Ok(out)
}

/// (env var name, store path) for each secret directly in `scope` and each parent down to `floor`;
/// deeper wins. Nothing is decrypted.
pub fn scope_entries(cx: &Ctx, scope: &str, floor: &str) -> Result<Vec<(String, String)>> {
    crate::manifest::load(cx)?;
    // a directory named `@prod` would otherwise make its environment level the scope, selecting a
    // (possibly protected) environment without --env and past the broker's --allow-env
    if crate::envs::of_path(scope).is_some() {
        bail!(
            "scope {} contains an @environment level; run from the project directory and choose the environment with --env",
            guard::clean(scope)
        );
    }
    let mut prefixes = vec![String::new()];
    let mut acc = String::new();
    for part in scope.split('/').filter(|p| !p.is_empty()) {
        acc = if acc.is_empty() {
            part.into()
        } else {
            format!("{acc}/{part}")
        };
        prefixes.push(acc.clone());
    }
    prefixes.retain(|p| floor.is_empty() || p == floor || p.starts_with(&format!("{floor}/")));
    // at each level the selected environment overrides the shared values
    if let Some(e) = &cx.env {
        prefixes = prefixes
            .into_iter()
            .flat_map(|p| {
                let env = if p.is_empty() {
                    format!("@{e}")
                } else {
                    format!("{p}/@{e}")
                };
                [p, env]
            })
            .collect();
    }
    let mut out: Vec<(String, String)> = Vec::new();
    for p in prefixes {
        for s in store::all_secrets(cx, &p) {
            let rest = if p.is_empty() { &s[..] } else { &s[p.len() + 1..] };
            if rest.contains('/') {
                continue;
            }
            if !guard::env_allowed(&env_name(rest)) {
                eprintln!(
                    "[pazz] not exporting {}: that variable name can change how programs run",
                    guard::clean(&env_name(rest))
                );
                continue;
            }
            let k = env_name(rest);
            out.retain(|(e, _)| *e != k);
            out.push((k, s.clone()));
        }
    }
    Ok(out)
}

pub fn run_with_secrets(cx: &Ctx, cmd: &[String], mask: bool, only: &[String]) -> Result<()> {
    // an unreadable store would otherwise look empty and run the command with no secrets
    if let Err(e) = std::fs::read_dir(store::store_dir(cx))
        && e.kind() == std::io::ErrorKind::PermissionDenied
    {
        bail!(
            "cannot read the vault ({e}); inside an agent sandbox pazz works through the session's broker (PAZZ_BROKER)"
        );
    }
    let all = scope_entries(cx, &store::scope_prefix(), "")?;
    if only.is_empty() {
        crate::needs::warn(&all.iter().map(|(k, _)| k.clone()).collect::<Vec<_>>());
    }
    let entries = select(all, only)?;
    store::prefetch(cx, &entries.iter().map(|(_, p)| p.as_str()).collect::<Vec<_>>())?;
    for (k, p) in &entries {
        for w in store::warnings(cx, p, k) {
            eprintln!("[pazz] {w}");
        }
    }
    let secrets: Vec<(String, Zeroizing<String>)> = entries
        .into_iter()
        .filter_map(|(k, p)| value_if_readable(cx, &p).transpose().map(|v| v.map(|v| (k, v))))
        .collect::<Result<_>>()?;
    let settings = crate::settings::current(cx.env.as_deref())?;
    crate::settings::check_against(&settings.vars, secrets.iter().map(|(k, v)| (k.as_str(), v.as_str())))?;
    crate::settings::reviewed(&settings)?;
    let plain: Vec<(String, Zeroizing<String>)> =
        settings.vars.into_iter().map(|(k, v)| (k, Zeroizing::new(v))).collect();
    if vault::is_multi() {
        eprintln!("[pazz] vault: {}", cx.vault.name);
    }
    std::process::exit(exec(cmd, &secrets, &plain, mask)?)
}

/// Runs `cmd` with `secrets` in its environment, masking them in its output, and `plain` variables
/// (settings, and placeholders and their addresses, worthless elsewhere) unmasked; returns its exit code.
pub fn exec(
    cmd: &[String],
    secrets: &[(String, Zeroizing<String>)],
    plain: &[(String, Zeroizing<String>)],
    mask: bool,
) -> Result<i32> {
    let mut c = Command::new(&cmd[0]);
    // a deployment's token is the long-lived key to its whole folder; the command gets the values
    c.args(&cmd[1..])
        .env_remove("PAZZ_DEPLOY")
        .env_remove("PAZZ_DEPLOY_FILE");
    for (k, v) in secrets.iter().chain(plain) {
        c.env(k, v.as_str());
    }
    if !mask {
        guard::require_reveal("run --no-mask")?;
        return Ok(c.status()?.code().unwrap_or(1));
    }
    c.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = c.spawn().with_context(|| format!("running {}", cmd[0]))?;
    let needles = mask_needles(secrets.iter().map(|(_, v)| v.as_str()));
    let pump = |mut r: Box<dyn Read + Send>, err: bool| {
        let mut m = Masker::new(needles.clone());
        std::thread::spawn(move || {
            let mut chunk = [0u8; 8192];
            loop {
                let n = r.read(&mut chunk).unwrap_or(0);
                let out = if n == 0 { m.finish() } else { m.push(&chunk[..n]) };
                if err {
                    let _ = std::io::stderr().write_all(&out);
                } else {
                    let _ = std::io::stdout().write_all(&out);
                    let _ = std::io::stdout().flush();
                }
                if n == 0 {
                    break;
                }
            }
        })
    };
    let t1 = pump(Box::new(child.stdout.take().unwrap()), false);
    let t2 = pump(Box::new(child.stderr.take().unwrap()), true);
    let status = child.wait()?;
    let _ = (t1.join(), t2.join());
    Ok(status.code().unwrap_or(1))
}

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
struct Masker {
    needles: Vec<Vec<u8>>,
    pending: Vec<u8>,
}

impl Masker {
    fn new(needles: Vec<Vec<u8>>) -> Self {
        Self {
            needles,
            pending: Vec::new(),
        }
    }

    fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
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

    fn finish(&mut self) -> Vec<u8> {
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

    #[test]
    fn env_names() {
        assert_eq!(env_name("db-url"), "DB_URL");
        assert_eq!(env_name("my.api key"), "MY_API_KEY");
    }
}
