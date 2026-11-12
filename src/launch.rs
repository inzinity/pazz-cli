//! `pazz claude` / `pazz codex`: start a coding agent inside its own OS sandbox, with a private broker
//! as the only way to this directory's secrets.
//!
//! The sandbox is what holds the line: the agent's commands cannot read the store, the config or the
//! unlock socket directory, and the unlock agent refuses sandboxed peers. pazz inside the sandbox talks
//! to the broker (`PAZZ_BROKER`), which releases only this directory's scope and unprotected
//! environments. For Claude Code, secrets tagged with `--host` never enter the sandbox at all: commands
//! see a placeholder that the sandbox proxy replaces on requests to those hosts.
use crate::{agent, envs, guard, runner, store, vault};
use anyhow::{Context, Result, bail};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use zeroize::Zeroizing;

#[derive(Clone, Copy, PartialEq)]
pub enum Kind {
    Claude,
    Codex,
}

struct Hosted {
    var: String,
    value: Zeroizing<String>,
    hosts: Vec<String>,
}

/// Paths the agent's commands must never read: every vault's store and pazz's config and sockets.
fn private_paths() -> Result<Vec<PathBuf>> {
    let mut v: Vec<PathBuf> = Vec::new();
    for vt in vault::all()? {
        for p in [
            vt.store,
            vt.identity.parent().context("bad identity path")?.to_path_buf(),
        ] {
            let p = p.canonicalize().unwrap_or(p);
            if !v.contains(&p) {
                v.push(p);
            }
        }
    }
    let s = agent::sock_dir();
    v.push(s.canonicalize().unwrap_or(s));
    Ok(v)
}

/// Every environment in this vault the agent may use: the ones asked for, or all unprotected ones.
fn allowed_envs(explicit: &[String]) -> Result<Vec<String>> {
    if !explicit.is_empty() {
        for e in explicit {
            envs::validate(e)?;
        }
        return Ok(explicit.to_vec());
    }
    let protected = envs::protected(&vault::load()?);
    let mut out: Vec<String> = Vec::new();
    for p in store::all_secrets("") {
        if let Some(e) = envs::of_path(&p)
            && !protected.iter().any(|x| x == e)
            && !out.iter().any(|x| x == e)
        {
            out.push(e.to_string());
        }
    }
    Ok(out)
}

fn hosted_secrets() -> Result<Vec<Hosted>> {
    let mut out = Vec::new();
    for (var, path) in runner::scope_entries(&store::scope_prefix(), "")? {
        let hosts = store::read_meta(&path).hosts;
        if !hosts.is_empty() {
            out.push(Hosted {
                var,
                value: runner::value(&path)?,
                hosts,
            });
        }
    }
    Ok(out)
}

fn start_broker(project: &Path, envs: &[String], no_hosted: bool, sock: &Path, log: &Path) -> Result<Child> {
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::process::CommandExt;
    let mut c = Command::new(std::env::current_exe()?);
    c.args(["broker", "--for", &unsafe { libc::getuid() }.to_string(), "--allow"])
        .arg(project)
        .arg("--socket")
        .arg(sock);
    for e in envs {
        c.args(["--allow-env", e]);
    }
    if no_hosted {
        c.arg("--no-hosted");
    }
    let out = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(log)?;
    c.stdin(Stdio::null()).stdout(Stdio::null()).stderr(out);
    // Ctrl-C in the agent's UI must not stop the broker; closing the terminal (SIGHUP) still does
    unsafe {
        c.pre_exec(|| {
            libc::signal(libc::SIGINT, libc::SIG_IGN);
            Ok(())
        });
    }
    let mut child = c.spawn()?;
    for _ in 0..100 {
        if sock.exists() {
            return Ok(child);
        }
        if child.try_wait()?.is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = child.kill();
    bail!("the pazz broker did not start; see {}", log.display())
}

/// `pazz hook` as a shell command, with this binary's path quoted.
fn hook_command() -> String {
    let exe = std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or("pazz".into());
    format!("'{}' hook", exe.replace('\'', "'\\''"))
}

fn toml_str(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

fn claude_settings(private: &[PathBuf], sock: &Path, hosted: &[Hosted]) -> serde_json::Value {
    let deny_read: Vec<String> = private.iter().map(|p| p.display().to_string()).collect();
    // Read/Edit/Grep run outside the sandbox, so they need permission rules as well (`//` = absolute)
    let deny_tools: Vec<String> = private
        .iter()
        .flat_map(|p| {
            let p = p.display().to_string();
            [format!("Read(/{p}/**)"), format!("Edit(/{p}/**)")]
        })
        .collect();
    let mut network = json!({ "allowUnixSockets": [sock.display().to_string()] });
    let mut credentials = Vec::new();
    if !hosted.is_empty() {
        let mut domains: Vec<&str> = hosted.iter().flat_map(|h| h.hosts.iter().map(String::as_str)).collect();
        domains.sort();
        domains.dedup();
        network["tlsTerminate"] = json!({});
        network["allowedDomains"] = json!(domains);
        for h in hosted {
            credentials.push(json!({"name": h.var, "mode": "mask", "injectHosts": h.hosts}));
        }
    }
    json!({
        "sandbox": {
            "enabled": true,
            "failIfUnavailable": true,
            "allowUnsandboxedCommands": false,
            "filesystem": { "denyRead": deny_read },
            "network": network,
            "credentials": { "envVars": credentials },
        },
        "permissions": {
            "allow": [
                "Bash(pazz run:*)",
                "Bash(pazz ls:*)",
                "Bash(pazz find:*)",
                "Bash(pazz info:*)",
                "Bash(pazz generate:*)",
                "Bash(pazz insert:*)",
                "Bash(pazz tag:*)",
                "Bash(pazz rm:*)",
                "Bash(pazz --env:*)",
            ],
            "deny": deny_tools,
        },
        "hooks": {
            "PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": hook_command()}]}]
        },
    })
}

fn codex_args(private: &[PathBuf], project: &Path, sock: &Path, env: Option<&str>) -> Vec<String> {
    let mut fs = vec![
        format!("{}=\"read\"", toml_str("/")),
        format!("{}=\"write\"", toml_str(":workspace_roots")),
        format!("{}=\"write\"", toml_str(&project.display().to_string())),
    ];
    for t in ["/tmp", "/private/tmp"]
        .into_iter()
        .map(String::from)
        .chain(std::env::var("TMPDIR").ok())
    {
        fs.push(format!("{}=\"write\"", toml_str(t.trim_end_matches('/'))));
    }
    for p in private {
        fs.push(format!("{}=\"deny\"", toml_str(&p.display().to_string())));
    }
    let mut set = vec![format!("PAZZ_BROKER={}", toml_str(&sock.display().to_string()))];
    if let Some(e) = env {
        set.push(format!("PAZZ_ENV={}", toml_str(e)));
    }
    [
        "default_permissions=\"pazz\"".to_string(),
        format!("permissions.pazz.filesystem={{{}}}", fs.join(", ")),
        // Codex only lets sandboxed commands reach a unix socket (the broker) with networking on
        "permissions.pazz.network.enabled=true".to_string(),
        format!("shell_environment_policy.set={{{}}}", set.join(", ")),
        "shell_environment_policy.ignore_default_excludes=false".to_string(),
        format!(
            "hooks.PreToolUse=[{{matcher=\"*\", hooks=[{{type=\"command\", command={}}}]}}]",
            toml_str(&hook_command())
        ),
    ]
    .into_iter()
    .flat_map(|c| ["-c".to_string(), c])
    .collect()
}

pub fn run(kind: Kind, allow_env: &[String], args: &[String]) -> Result<()> {
    guard::require_human(match kind {
        Kind::Claude => "claude",
        Kind::Codex => "codex",
    })?;
    let project = std::env::current_dir()?.canonicalize()?;
    if !agent::is_unlocked() {
        // the broker never prompts; unlock now, while there is a terminal
        let id = store::load_identity()?;
        agent::unlock(&id, Duration::from_secs(8 * 3600))?;
    }
    let envs_ok = allowed_envs(allow_env)?;
    // the directory's default environment carries over when the agent may use it
    let env = envs::current().filter(|e| envs_ok.contains(e));
    let hosted = if kind == Kind::Claude {
        hosted_secrets()?
    } else {
        Vec::new()
    };
    let private = private_paths()?;
    let pid = std::process::id();
    let sock = crate::broker::default_socket().with_file_name(format!("agent-{pid}.sock"));
    let state = vault::current().identity.with_file_name("");
    let log = state.join("broker.log");
    let mut broker = start_broker(&project, &envs_ok, kind == Kind::Claude, &sock, &log)?;

    let settings = state.join(format!("claude-{pid}.json"));
    let mut c = match kind {
        Kind::Claude => {
            store::write_private(
                &settings,
                &serde_json::to_vec_pretty(&claude_settings(&private, &sock, &hosted))?,
            )?;
            let mut c = Command::new("claude");
            c.arg("--settings").arg(&settings);
            c.env("PAZZ_BROKER", &sock);
            if let Some(e) = &env {
                c.env("PAZZ_ENV", e);
            }
            // the real values stay in Claude Code's own process; its sandbox proxy swaps them in
            for h in &hosted {
                c.env(&h.var, h.value.as_str());
            }
            c.args(args);
            c
        }
        Kind::Codex => {
            let mut c = Command::new("codex");
            // Codex drops every top-level -c once a subcommand has a -c of its own (seen in 0.159),
            // so the overrides go after the subcommand, where they merge with the user's
            let sub = args
                .first()
                .filter(|a| ["exec", "e", "review", "resume", "fork"].contains(&a.as_str()));
            c.args(sub);
            c.args(codex_args(&private, &project, &sock, env.as_deref()));
            c.args(&args[sub.map_or(0, |_| 1)..]);
            c
        }
    };
    c.env("PAZZ_AGENT", "1");
    eprintln!(
        "[pazz] {} sandboxed in {}; secrets via broker (environments: {}){}; log: {}",
        match kind {
            Kind::Claude => "claude",
            Kind::Codex => "codex",
        },
        project.display(),
        if envs_ok.is_empty() {
            "shared only".to_string()
        } else {
            envs_ok.join(", ")
        },
        if hosted.is_empty() {
            String::new()
        } else {
            format!(
                "; masked: {}",
                hosted.iter().map(|h| h.var.as_str()).collect::<Vec<_>>().join(", ")
            )
        },
        log.display()
    );
    let status = c.spawn().and_then(|mut ch| {
        // the agent handles Ctrl-C itself; this process only has to outlive it and clean up
        unsafe { libc::signal(libc::SIGINT, libc::SIG_IGN) };
        ch.wait()
    });
    let _ = broker.kill();
    let _ = broker.wait();
    let _ = std::fs::remove_file(&sock);
    let _ = std::fs::remove_file(&settings);
    let status = status.with_context(|| {
        format!(
            "could not start {}",
            match kind {
                Kind::Claude => "claude",
                Kind::Codex => "codex",
            }
        )
    })?;
    std::process::exit(status.code().unwrap_or(1))
}
