//! `pazz doctor`: checks, in one place, what the other commands would only discover one at a time.
use crate::ctx::Ctx;
use crate::{agent, envs, store, vault};
use anyhow::Result;
use pazz_store_age::manifest;
use std::path::Path;
use std::process::{Command, Stdio};

struct Report {
    problems: usize,
}

impl Report {
    fn ok(&self, what: &str) {
        println!("  ok    {what}");
    }
    fn warn(&self, what: &str) {
        println!("  warn  {what}");
    }
    fn fail(&mut self, what: &str) {
        self.problems += 1;
        println!("  FAIL  {what}");
    }
}

fn version(cmd: &str) -> Option<String> {
    let o = Command::new(cmd).arg("--version").stderr(Stdio::null()).output().ok()?;
    o.status.success().then(|| {
        String::from_utf8_lossy(&o.stdout)
            .lines()
            .next()
            .unwrap_or("")
            .trim()
            .to_string()
    })
}

fn on_path(cmd: &str) -> bool {
    std::env::var_os("PATH").is_some_and(|p| std::env::split_paths(&p).any(|d| d.join(cmd).is_file()))
}

pub fn doctor(cx: &Ctx) -> Result<()> {
    let mut r = Report { problems: 0 };
    let v = cx.vault.clone();
    println!("vault {}", v.name);
    if let Some(b) = &v.backend {
        // another store: reaching it is the check; its own tools cover versions and access
        match crate::store::guarded(cx).names() {
            Ok(p) => r.ok(&format!("backend {} reachable, {} secrets", b.command, p.len())),
            Err(e) => {
                r.fail(&format!("backend {}: {e:#}", b.command));
                return finish(r);
            }
        }
    } else {
        if !store::store_dir(cx).exists() {
            r.fail("no store; run `pazz init` (or `pazz init --remote <url>` on another machine)");
            return finish(r);
        }
        r.ok(&format!("store at {}", store::store_dir(cx).display()));
        match agent::remaining(&cx.vault) {
            Some(d) => r.ok(&format!("unlocked, {} min left", d.as_secs() / 60)),
            None => r.warn("locked: commands will ask for the passphrase (`pazz unlock`)"),
        }
        if store::pin_matches(cx) {
            r.ok("who can read and sign the vault is as you last trusted it");
        } else {
            r.fail("recipients or signers changed since you last trusted them; review with `pazz trust`");
        }
        match store::manifest(cx) {
            Ok(m) => {
                match manifest::audit(cx.age()?, &m).len() {
                    0 => r.ok(&format!("{} entries, all match the signed manifest", m.entries.len())),
                    n => r.fail(&format!(
                        "{n} entries differ from the signed manifest; see `pazz trust verify`"
                    )),
                }
                match (&m.expires, manifest::expiry_warning(cx.age()?, &m)) {
                    (_, Some(w)) => r.warn(&w),
                    (Some(e), None) => r.ok(&format!("signed state valid until {e}; sync renews it")),
                    (None, None) => r.warn(
                        "the manifest is in the format before 2 (no expiry, vault id or signed trust files); the next change, or a sync while unlocked, upgrades it",
                    ),
                }
            }
            Err(e) => r.fail(&format!("{e:#}")),
        }
        audit_protected(cx, &r);
    }
    let today = pazz_core::today();
    // a vault that can't be listed has failed above; the checks that remain still run
    for s in store::all_secrets(cx, "").unwrap_or_default() {
        let m = store::read_meta(cx, &s);
        if !m.exposed.is_empty() {
            r.warn(&format!(
                "{} was exposed ({}): rotate it",
                pazz_core::clean(&s),
                pazz_core::clean(&m.exposed)
            ));
        }
        match pazz_core::parse_date(&m.expires).map(|d| d - today) {
            Some(left) if left < 0 => r.warn(&format!("{} expired on {}", pazz_core::clean(&s), m.expires)),
            Some(left) if left <= 30 => r.warn(&format!(
                "{} expires on {} ({left} days)",
                pazz_core::clean(&s),
                m.expires
            )),
            _ => {}
        }
    }
    match (crate::autosync::installed(), crate::autosync::last_problem()) {
        (true, Some(p)) => r.warn(&format!(
            "autosync needs a look: {p} (`pazz autosync status`, then `pazz sync`)"
        )),
        (true, None) => r.ok("autosync on"),
        _ => {}
    }
    // a store keeps every machine in step by itself; only a git vault has a remote to check
    if v.backend.is_none() {
        let remote = crate::admin::sync::git_out(cx, &["remote"]).unwrap_or_default();
        if remote.trim().is_empty() {
            r.warn("no remote: the vault lives only on this machine (`pazz git remote add origin <url>`)");
        } else {
            r.ok("remote configured; `pazz sync` keeps machines in step");
        }
    }

    let here = vault::cwd()?;
    println!("this directory");
    let project = vault::project_of(&here);
    if project != here {
        let shown = crate::session::home_relative(&project);
        r.ok(&format!(
            "a git worktree of {}: its vault and scope apply here",
            pazz_core::clean(&shown)
        ));
    }
    let scope = store::scope_prefix_at(&project);
    if scope.is_empty() {
        r.warn("maps to the whole vault ($HOME, or outside it without a name): agent sessions start from a project directory");
    } else {
        r.ok(&format!("scope {}", pazz_core::clean(&scope)));
    }
    let protected = envs::protected(&vault::load()?, Some(cx))?;
    r.ok(&format!("protected environments: {}", protected.join(", ")));
    for f in [
        ".env",
        ".env.local",
        ".env.development",
        ".env.production",
        ".env.dev",
        ".env.prod",
        ".env.test",
    ] {
        if here.join(f).is_file() {
            r.warn(&format!(
                "{f} holds plaintext secrets an agent can read; `pazz import {f}`, then delete it"
            ));
        }
    }

    println!("agents");
    #[cfg(unix)]
    for cmd in ["claude", "codex"] {
        if let Some(p) = crate::launch::windows_program(cmd) {
            r.fail(&format!(
                "{cmd} is the Windows program {}: no Linux sandbox can contain it; install the Linux build inside WSL2",
                p.display()
            ));
        }
    }
    #[cfg(unix)]
    match version("claude") {
        Some(ver) => {
            if pazz_agents::claude::masking_ok().unwrap_or(false) {
                r.ok(&format!("Claude Code {ver}: `pazz claude` with host masking"));
            } else {
                let (a, b, c) = pazz_agents::claude::MASKING;
                r.warn(&format!(
                    "Claude Code {ver}: update for host-tagged secrets (needs {a}.{b}.{c} or later)"
                ));
            }
        }
        None => r.ok("Claude Code not installed"),
    }
    #[cfg(unix)]
    match version("codex") {
        Some(ver) => r.ok(&format!("{ver}: `pazz codex`")),
        None => r.ok("Codex not installed"),
    }
    // on Windows the agents pazz starts run in a container; one installed here runs as you
    #[cfg(not(unix))]
    for cmd in ["claude", "codex"] {
        if let Some(ver) = version(cmd) {
            r.warn(&format!(
                "`{cmd}` ({ver}) is installed on Windows itself: started directly, it runs as you and can use an unlocked vault; start it with `pazz {cmd}`, which runs it in a container"
            ));
        }
    }
    if cfg!(target_os = "linux") && version("claude").is_some() {
        for tool in ["bwrap", "socat"] {
            if !on_path(tool) {
                r.fail(&format!("{tool} not found: Claude Code's sandbox needs it on Linux"));
            }
        }
    }
    if cfg!(target_os = "macos") && !Path::new("/usr/bin/sandbox-exec").exists() {
        r.fail("sandbox-exec missing: agent sandboxes can't start");
    }
    #[cfg(unix)]
    match ["docker", "podman"].iter().find_map(|e| version(e)) {
        Some(ver) => r.ok(&format!("{ver}: `pazz container` serves dev containers")),
        None => r.ok("no container engine; `pazz container` not available"),
    }
    // a CLI that answers says nothing of its engine: Docker Desktop's answers while its engine is stuck
    #[cfg(not(unix))]
    {
        let engines: Vec<(&str, bool)> = ["podman", "docker"]
            .into_iter()
            .filter(|e| version(e).is_some())
            .map(|e| (e, pazz_sandbox_container::serving(e)))
            .collect();
        match engines.iter().find(|(_, up)| *up) {
            Some((e, _)) => r.ok(&format!(
                "{e} answers: `pazz claude`, `pazz codex` and `pazz container` run agents in containers"
            )),
            None if engines.is_empty() => r.fail(
                "no container engine: install podman or Docker Desktop for `pazz claude`, `pazz codex` and `pazz container`",
            ),
            None => r.fail("no container engine answers: start Docker Desktop, or `podman machine start`"),
        }
        for (e, _) in engines.iter().filter(|(_, up)| !*up) {
            r.warn(&format!("{e} is installed but its engine doesn't answer"));
        }
    }
    let guarded = Path::new(".claude/settings.json").is_file()
        && std::fs::read_to_string(".claude/settings.json").is_ok_and(|s| s.contains("pazz hook"));
    if guarded {
        r.ok("this project's Claude Code settings run the pazz hook");
    } else if cfg!(unix) {
        r.ok(
            "tip: `pazz claude` / `pazz codex` start the agent sandboxed, with the hooks and rules set up per session",
        );
    } else {
        r.ok("tip: `pazz claude` / `pazz codex` start the agent in a container that sees only this project");
    }
    finish(r)
}

/// Unchanged this long, a value in a protected environment is due for rotation.
const STALE_DAYS: i64 = 180;

/// What an auditor asks of production: who besides its operators can decrypt it, and when its
/// values were last rotated.
fn audit_protected(cx: &Ctx, r: &Report) {
    let protected = match envs::protected(&vault::load().unwrap_or_default(), Some(cx)) {
        Ok(p) => p,
        Err(e) => {
            r.warn(&format!("protected environments can't be read: {e:#}"));
            return;
        }
    };
    let in_protected = |s: &str| {
        pazz_core::env_of(s)
            .filter(|e| protected.iter().any(|p| p == e))
            .map(String::from)
    };
    let mut folders: Vec<String> = Vec::new();
    for s in store::all_secrets(cx, "").unwrap_or_default() {
        if in_protected(&s).is_some()
            && let Some((dir, _)) = s.rsplit_once('/')
            && !folders.iter().any(|f| f == dir)
        {
            folders.push(dir.to_string());
        }
    }
    for f in &folders {
        if let Some(g) = cx.git()
            && let Ok((from, n)) = store::readers_of(g, f)
            && from != *f
            && n > 1
        {
            r.warn(&format!(
                "{} can be decrypted by all {n} keys that read {}: protection keeps agents out, not people; to limit it: `pazz init -p /{} -r <key> …`",
                pazz_core::clean(f),
                if from.is_empty() { "the vault".to_string() } else { pazz_core::clean(&from) },
                pazz_core::clean(f)
            ));
        }
    }
    // newest change per entry, from one pass over history
    // a commit that only re-encrypted (new readers, an upgrade) didn't rotate anything
    let log = crate::admin::sync::git_out(
        cx,
        &[
            "log",
            "--format=%x00%ct",
            "--name-only",
            "-F",
            "--invert-grep",
            &format!("--grep={}", store::REENCRYPTED),
        ],
    )
    .unwrap_or_default();
    let mut changed: std::collections::HashMap<String, i64> = std::collections::HashMap::new();
    let mut when = 0;
    for l in log.lines() {
        if let Some(t) = l.strip_prefix('\0') {
            when = t.parse::<i64>().unwrap_or(0) / 86400;
        } else if let Some(p) = l.strip_suffix(".age") {
            changed.entry(p.to_string()).or_insert(when);
        }
    }
    let today = pazz_core::today();
    for s in store::all_secrets(cx, "").unwrap_or_default() {
        let Some(e) = in_protected(&s) else { continue };
        if !store::read_meta(cx, &s).expires.is_empty() {
            continue;
        }
        if let Some(days) = changed.get(&s).map(|d| today - d)
            && days > STALE_DAYS
        {
            r.warn(&format!(
                "{} ({e}) unchanged for {days} days: rotate it, or record when it runs out with `pazz tag --expires`",
                pazz_core::clean(&s)
            ));
        }
    }
}

fn finish(r: Report) -> Result<()> {
    if r.problems > 0 {
        println!("{} problem(s)", r.problems);
        std::process::exit(1);
    }
    println!("no problems");
    Ok(())
}
