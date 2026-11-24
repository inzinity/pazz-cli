//! `pazz doctor`: checks, in one place, what the other commands would only discover one at a time.
use crate::{agent, envs, guard, manifest, store, vault};
use anyhow::Result;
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

pub fn doctor() -> Result<()> {
    let mut r = Report { problems: 0 };
    let v = vault::current();
    println!("vault {}", v.name);
    if let Some(b) = &v.backend {
        // another store: reaching it is the check; its own tools cover versions and access
        match crate::backend::paths() {
            Ok(p) => r.ok(&format!("backend {} reachable, {} secrets", b.command, p.len())),
            Err(e) => {
                r.fail(&format!("backend {}: {e:#}", b.command));
                return finish(r);
            }
        }
    } else {
        if !store::store_dir().exists() {
            r.fail("no store; run `pazz init` (or `pazz init --remote <url>` on another machine)");
            return finish(r);
        }
        r.ok(&format!("store at {}", store::store_dir().display()));
        match agent::remaining() {
            Some(d) => r.ok(&format!("unlocked, {} min left", d.as_secs() / 60)),
            None => r.warn("locked: commands will ask for the passphrase (`pazz unlock`)"),
        }
        if store::pin_matches() {
            r.ok("who can read and sign the vault is as you last trusted it");
        } else {
            r.fail("recipients or signers changed since you last trusted them; review with `pazz trust`");
        }
        match manifest::load() {
            Ok(m) => match manifest::audit(&m).len() {
                0 => r.ok(&format!("{} entries, all match the signed manifest", m.entries.len())),
                n => r.fail(&format!(
                    "{n} entries differ from the signed manifest; see `pazz trust verify`"
                )),
            },
            Err(e) => r.fail(&format!("{e:#}")),
        }
    }
    let today = store::today();
    for s in store::all_secrets("") {
        let m = store::read_meta(&s);
        if !m.exposed.is_empty() {
            r.warn(&format!(
                "{} was exposed ({}): rotate it",
                guard::clean(&s),
                guard::clean(&m.exposed)
            ));
        }
        match store::parse_date(&m.expires).map(|d| d - today) {
            Some(left) if left < 0 => r.warn(&format!("{} expired on {}", guard::clean(&s), m.expires)),
            Some(left) if left <= 30 => r.warn(&format!("{} expires on {} ({left} days)", guard::clean(&s), m.expires)),
            _ => {}
        }
    }
    #[cfg(unix)]
    match (crate::autosync::installed(), crate::autosync::last_problem()) {
        (true, Some(p)) => r.warn(&format!(
            "autosync needs a look: {p} (`pazz autosync status`, then `pazz sync`)"
        )),
        (true, None) => r.ok("autosync on"),
        _ => {}
    }
    // a store keeps every machine in step by itself; only a git vault has a remote to check
    if v.backend.is_none() {
        let remote = crate::admin::git_out(&["remote"]).unwrap_or_default();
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
        #[cfg(unix)]
        let shown = crate::launch::home_relative(&project);
        #[cfg(not(unix))]
        let shown = project.display().to_string();
        r.ok(&format!(
            "a git worktree of {}: its vault and scope apply here",
            guard::clean(&shown)
        ));
    }
    let scope = store::scope_prefix_at(&project);
    if scope.is_empty() {
        r.warn("maps to the whole vault ($HOME, or outside it without a name): agent sessions start from a project directory");
    } else {
        r.ok(&format!("scope {}", guard::clean(&scope)));
    }
    let protected = envs::protected(&vault::load()?);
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
    match version("claude") {
        Some(ver) => {
            #[cfg(unix)]
            if crate::launch::claude_version_ok().unwrap_or(false) {
                r.ok(&format!("Claude Code {ver}: `pazz claude` with host masking"));
            } else {
                r.warn(&format!(
                    "Claude Code {ver}: update for host-tagged secrets (needs 2.1.224 or later)"
                ));
            }
            #[cfg(not(unix))]
            r.ok(&format!("Claude Code {ver}"));
        }
        None => r.ok("Claude Code not installed"),
    }
    match version("codex") {
        Some(ver) => r.ok(&format!("{ver}: `pazz codex`")),
        None => r.ok("Codex not installed"),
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
    match ["docker", "podman"].iter().find_map(|e| version(e)) {
        Some(ver) => r.ok(&format!("{ver}: `pazz container` serves dev containers")),
        None => r.ok("no container engine; `pazz container` not available"),
    }
    let guarded = Path::new(".claude/settings.json").is_file()
        && std::fs::read_to_string(".claude/settings.json").is_ok_and(|s| s.contains("pazz hook"));
    if guarded {
        r.ok("this project's Claude Code settings run the pazz hook");
    } else {
        r.ok(
            "tip: `pazz claude` / `pazz codex` start the agent sandboxed, with the hooks and rules set up per session",
        );
    }
    finish(r)
}

fn finish(r: Report) -> Result<()> {
    if r.problems > 0 {
        println!("{} problem(s)", r.problems);
        std::process::exit(1);
    }
    println!("no problems");
    Ok(())
}
