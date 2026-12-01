//! `pazz scan`: finds your stored values where they shouldn't be: in project files, in what you're
//! about to commit, or in coding agents' transcripts. Pattern scanners guess what looks like a
//! secret; pazz knows the actual values, so a hit is real. Reports names and places, never values.
use crate::ctx::Ctx;
use crate::{guard, runner, store};
use anyhow::{Result, bail};
use memchr::memmem::Finder;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Shorter values (and encodings of them) match by chance too often to be worth reporting.
const MIN_LEN: usize = 8;
const MAX_FILE: u64 = 64 << 20;

/// Reads one place to scan, lazily, so only one file is in memory at a time.
type Source = Box<dyn Fn() -> Option<Vec<u8>>>;

pub struct Opts {
    pub paths: Vec<PathBuf>,
    pub staged: bool,
    pub agents: bool,
}

/// git in a directory pazz doesn't trust, while every value is decrypted in memory: a repo's own
/// config could otherwise run commands (`core.fsmonitor` runs on `ls-files` and `diff`).
fn git(dir: &Path, args: &[&str]) -> Option<Vec<u8>> {
    let o = Command::new("git")
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.untrackedCache=false",
        ])
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .stdin(std::process::Stdio::null())
        .output()
        .ok()?;
    o.status.success().then_some(o.stdout)
}

/// Files under `p`: what git would consider (tracked and untracked, minus ignored) in a repo,
/// every file otherwise.
fn files(p: &Path) -> Vec<PathBuf> {
    if p.is_file() {
        return vec![p.to_path_buf()];
    }
    if let Some(out) = git(p, &["ls-files", "-z", "-co", "--exclude-standard"]) {
        return out
            .split(|b| *b == 0)
            .filter(|s| !s.is_empty())
            .map(|s| p.join(String::from_utf8_lossy(s).as_ref()))
            .collect();
    }
    walk(p)
}

fn walk(p: &Path) -> Vec<PathBuf> {
    walkdir::WalkDir::new(p)
        .into_iter()
        .filter_entry(|e| e.file_name() != ".git")
        .flatten()
        .filter(|e| e.file_type().is_file())
        .map(|e| e.into_path())
        .collect()
}

pub fn scan(cx: &Ctx, o: Opts) -> Result<()> {
    if guard::agent_session() {
        bail!("`pazz scan` decrypts every secret, so only you can run it, outside agent sessions");
    }
    let mut secrets: Vec<(String, Vec<Finder<'static>>)> = Vec::new();
    for s in store::all_secrets(cx, "") {
        // one damaged entry must not switch off the scan for all the others
        let v = match runner::value(cx, &s) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("[pazz] not scanning for {}: {e:#}", pazz_core::clean(&s));
                continue;
            }
        };
        let finders: Vec<Finder<'static>> = pazz_core::mask_needles(std::iter::once(v.as_str()))
            .into_iter()
            .filter(|n| n.len() >= MIN_LEN)
            .map(|n| Finder::new(&n).into_owned())
            .collect();
        if !finders.is_empty() {
            secrets.push((s, finders));
        }
    }
    let store = store::store_dir(cx)
        .canonicalize()
        .unwrap_or_else(|_| store::store_dir(cx));
    // (label, reader, an agent transcript?): what's in a transcript was sent to a model
    let mut sources: Vec<(String, Source, bool)> = Vec::new();
    if o.staged {
        let here = std::env::current_dir()?;
        let names = git(&here, &["diff", "--cached", "--name-only", "-z", "--diff-filter=ACMR"])
            .ok_or_else(|| anyhow::anyhow!("not in a git repository"))?;
        for n in names.split(|b| *b == 0).filter(|s| !s.is_empty()) {
            let n = String::from_utf8_lossy(n).into_owned();
            let here = here.clone();
            let spec = format!(":{n}");
            sources.push((n, Box::new(move || git(&here, &["cat-file", "blob", &spec])), false));
        }
    }
    let mut paths = o.paths;
    if paths.is_empty() && !o.staged && !o.agents {
        paths.push(".".into());
    }
    let mut list: Vec<(PathBuf, bool)> = paths.iter().flat_map(|p| files(p)).map(|f| (f, false)).collect();
    if o.agents {
        let home = dirs::home_dir().unwrap_or_default();
        for d in [".claude/projects", ".codex/sessions"] {
            if home.join(d).is_dir() {
                list.extend(walk(&home.join(d)).into_iter().map(|f| (f, true)));
            }
        }
    }
    for (f, transcript) in list {
        if f.canonicalize().is_ok_and(|c| c.starts_with(&store)) {
            continue;
        }
        let label = f.display().to_string();
        sources.push((
            label,
            Box::new(move || {
                let m = std::fs::symlink_metadata(&f).ok()?;
                if m.is_file() && m.len() > MAX_FILE {
                    eprintln!("[pazz] skipped {} (larger than 64 MiB)", f.display());
                }
                (m.is_file() && m.len() <= MAX_FILE).then(|| std::fs::read(&f).ok())?
            }),
            transcript,
        ));
    }
    let mut hits = 0;
    let mut sent: Vec<String> = Vec::new();
    for (label, read, transcript) in &sources {
        let Some(bytes) = read() else { continue };
        let found: Vec<&str> = secrets
            .iter()
            .filter(|(_, fs)| fs.iter().any(|f| f.find(&bytes).is_some()))
            .map(|(n, _)| n.as_str())
            .collect();
        if *transcript {
            sent.extend(found.iter().map(|n| n.to_string()));
        }
        if !found.is_empty() {
            hits += 1;
            println!("{}: {}", pazz_core::clean(label), found.join(", "));
        }
    }
    eprintln!(
        "[pazz] scanned {} files for {} secrets: {}",
        sources.len(),
        secrets.len(),
        if hits == 0 {
            "nothing found".to_string()
        } else {
            format!("{hits} contain{} stored values", if hits == 1 { "s" } else { "" })
        }
    );
    sent.sort();
    sent.dedup();
    for n in &sent {
        let mut m = store::try_read_meta(cx, n)?;
        if m.exposed.is_empty() {
            m.exposed = format!(
                "{}: found in an agent transcript",
                pazz_core::date_string(pazz_core::today())
            );
            store::write_meta(cx, n, &m)?;
        }
    }
    if !sent.is_empty() {
        store::commit(cx, "mark secrets found in agent transcripts as exposed");
        eprintln!(
            "  marked {} as exposed: `pazz run` warns until you store a new value",
            sent.join(", ")
        );
    }
    if hits > 0 {
        eprintln!("  remove the values from those files; rotate any that were committed, shared or sent to a model");
        std::process::exit(1);
    }
    Ok(())
}
