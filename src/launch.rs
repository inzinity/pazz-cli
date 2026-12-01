//! `pazz claude` / `pazz codex`: start a coding agent inside its own OS sandbox, with a private broker
//! as the only way to this directory's secrets.
//!
//! The sandbox is what holds the line: the agent's commands cannot read the store, the config or the
//! unlock socket directory, and the unlock agent refuses sandboxed peers. pazz inside the sandbox talks
//! to the broker (`PAZZ_BROKER`), which serves only this directory's scope and unprotected
//! environments, and only to processes of this session. For Claude Code, secrets tagged with `--host`
//! never enter the sandbox at all: commands see a placeholder that the sandbox proxy replaces on
//! requests to those hosts.
use crate::ctx::Ctx;
use crate::grants::{self, Grants};
use crate::session::{allowed_envs, check_protected, home_relative, project_scope};
use crate::{agent, envs, guard, ops, runner, store, vault};
use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use zeroize::Zeroizing;

#[derive(Clone, Copy, PartialEq)]
pub enum Kind {
    Claude,
    Codex,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Kind::Claude => "claude",
            Kind::Codex => "codex",
        }
    }
}

/// Claude Code that masks host-tagged secrets, AWS key pairs included (re-signed by its proxy)
const CLAUDE_MASKING: (u32, u32, u32) = (2, 1, 224);

struct Hosted {
    var: String,
    path: String,
    value: Zeroizing<String>,
    hosts: Vec<String>,
    reach: Vec<String>,
}

/// What a session leaves behind is removed when it ends, however it ends: the broker, its socket,
/// the generated settings, and the unlocked key if this session unlocked it. If this process is
/// killed instead, the broker notices (`--session`) and does the same.
struct Session<'a> {
    broker: Child,
    sock: PathBuf,
    settings: Option<PathBuf>,
    // dropped after the broker is gone
    relock: crate::container::Relock<'a>,
}

impl Drop for Session<'_> {
    fn drop(&mut self) {
        let _ = self.broker.kill();
        let _ = self.broker.wait();
        let _ = std::fs::remove_file(&self.sock);
        if let Some(s) = &self.settings {
            let _ = std::fs::remove_file(s);
        }
        if let Some(cx) = self.relock.0
            && !agent::other_sessions(&cx.vault, std::process::id())
        {
            eprintln!("[pazz] session ended; vault locked again");
        }
    }
}

/// Paths the agent's commands must never read: every vault's store, pazz's config and sockets, and
/// whatever a backend names as holding its store's credentials or data (a token file).
fn private_paths(cx: &Ctx) -> Result<Vec<PathBuf>> {
    let mut v: Vec<PathBuf> = Vec::new();
    for vt in vault::all()? {
        let mut ps = vec![
            vt.store,
            vt.identity.parent().context("bad identity path")?.to_path_buf(),
        ];
        if let Some(b) = &vt.backend {
            ps.extend(
                pazz_store_helper::private(b)
                    .with_context(|| format!("asking vault {}'s backend", vt.name))?
                    .0,
            );
        }
        for p in ps {
            let p = p.canonicalize().unwrap_or(p);
            if !v.contains(&p) {
                v.push(p);
            }
        }
    }
    // also covers the config when no vault is named `default` (its identity lives elsewhere)
    for p in [vault::config_root(), agent::sock_dir(&cx.vault)] {
        let p = p.canonicalize().unwrap_or(p);
        if !v.contains(&p) {
            v.push(p);
        }
    }
    Ok(v)
}

/// Credential files other tools keep in the home folder. pazz denies only its own paths, so in
/// Claude Code's sandbox an agent can read any of these that exist; the start-up summary says so.
const HOME_CREDENTIALS: &[&str] = &[
    ".aws/credentials",
    ".config/gh/hosts.yml",
    ".fly/config.yml",
    ".docker/config.json",
    ".kube/config",
    ".npmrc",
    ".netrc",
];

fn readable_credentials() -> Vec<String> {
    let Some(home) = dirs::home_dir() else {
        return Vec::new();
    };
    let home = home.canonicalize().unwrap_or(home);
    let mut found: Vec<PathBuf> = HOME_CREDENTIALS.iter().map(|p| home.join(p)).collect();
    if let Ok(keys) = std::fs::read_dir(home.join(".ssh")) {
        found.extend(keys.flatten().map(|k| k.path()).filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("id_") && !n.ends_with(".pub"))
        }));
    }
    let mut names: Vec<String> = found.iter().filter(|p| p.is_file()).map(|p| home_relative(p)).collect();
    names.sort();
    names
}

/// Tagged API keys for Claude Code's proxy, and whether any tagged database URL will need a local
/// port inside the sandbox for its placeholder.
fn hosted_secrets(cx: &Ctx, scope: &str) -> Result<(Vec<Hosted>, bool)> {
    let mut out = Vec::new();
    let mut db = false;
    let entries = runner::scope_entries(cx, scope, scope)?;
    store::prefetch_meta(cx, &entries.iter().map(|(_, p)| p.as_str()).collect::<Vec<_>>())?;
    for (var, path) in entries {
        let meta = store::try_read_meta(cx, &path)?;
        let (hosts, reach) = (meta.hosts, meta.reach);
        if hosts.is_empty() {
            continue;
        }
        let value = runner::value(cx, &path)?;
        // Claude Code's proxy speaks HTTP; a database goes through pazz's broker instead
        if pazz_pg::is_url(&value) {
            db = true;
        } else {
            out.push(Hosted {
                var,
                path,
                value,
                hosts,
                reach,
            });
        }
    }
    Ok((out, db))
}

/// Flags that would switch off or replace the sandbox pazz sets up.
fn check_args(kind: Kind, args: &[String]) -> Result<()> {
    // `--flag=value`, and a short flag with its value attached (`-sdanger-full-access`), as clap
    // parses them
    let split = |a: &str| -> (String, Option<String>) {
        if a.starts_with("--") {
            match a.split_once('=') {
                Some((f, v)) => (f.into(), Some(v.into())),
                None => (a.into(), None),
            }
        } else if a.starts_with('-') && a.len() > 2 && a.is_char_boundary(2) {
            (a[..2].into(), Some(a[2..].trim_start_matches('=').into()))
        } else {
            (a.into(), None)
        }
    };
    let refused: &[&str] = match kind {
        Kind::Claude => &[
            "--settings",
            "--setting-sources",
            "--dangerously-skip-permissions",
            "--allow-dangerously-skip-permissions",
        ],
        Kind::Codex => &[
            "--yolo",
            "--dangerously-bypass-approvals-and-sandbox",
            // hooks run outside the sandbox; untrusted ones (e.g. a cloned project's) must stay off
            "--dangerously-bypass-hook-trust",
            "-s",
            "--sandbox",
            "-p",
            "--profile",
        ],
    };
    for (i, a) in args.iter().enumerate() {
        let (f, attached) = split(a);
        let value = || attached.clone().or(args.get(i + 1).cloned()).unwrap_or_default();
        if refused.contains(&f.as_str()) {
            bail!("`{f}` would replace or switch off the sandbox pazz sets up; start the agent without it");
        }
        if kind == Kind::Claude && f == "--permission-mode" && value() == "bypassPermissions" {
            bail!(
                "`--permission-mode bypassPermissions` would skip the deny rules that complete the sandbox (Claude's file tools run outside it)"
            );
        }
        if kind == Kind::Codex && (f == "-c" || f == "--config") {
            let v = value();
            let key = v.split('=').next().unwrap_or("").trim();
            if [
                "sandbox",
                "default_permissions",
                "permissions",
                "shell_environment_policy",
                "hooks",
            ]
            .iter()
            .any(|k| key == *k || key.starts_with(&format!("{k}.")) || key.starts_with(&format!("{k}_")))
            {
                bail!("`-c {key}=…` would change the sandbox pazz sets up; start the agent without it");
            }
        }
    }
    Ok(())
}

/// Claude Code merges every settings file. Refuse to start if one of them would open the sandbox
/// that pazz's settings close: commands run outside it, any unix socket, or reads into the vault.
fn check_claude_settings(project: &Path, private: &[PathBuf]) -> Result<()> {
    let home = dirs::home_dir().context("no home directory")?;
    let mut files = vec![
        home.join(".claude/settings.json"),
        home.join(".claude/settings.local.json"),
        PathBuf::from(if cfg!(target_os = "macos") {
            "/Library/Application Support/ClaudeCode/managed-settings.json"
        } else {
            "/etc/claude-code/managed-settings.json"
        }),
    ];
    for d in project.ancestors() {
        files.push(d.join(".claude/settings.json"));
        files.push(d.join(".claude/settings.local.json"));
    }
    let expand = |s: &str| -> PathBuf {
        // a glob covers at least the directory it starts in
        let s = s
            .find(['*', '?', '[', '{'])
            .map_or(s, |i| &s[..s[..i].rfind('/').map_or(0, |j| j + 1)]);
        let p = if s == "~" {
            home.clone()
        } else {
            match s.strip_prefix("~/") {
                Some(r) => home.join(r),
                None => project.join(s),
            }
        };
        p.canonicalize().unwrap_or(p)
    };
    for f in files {
        let Ok(text) = std::fs::read_to_string(&f) else {
            continue;
        };
        let v: Value = serde_json::from_str(&text).with_context(|| format!("{} is not valid JSON", f.display()))?;
        let sb = &v["sandbox"];
        let why = if sb["excludedCommands"].as_array().is_some_and(|a| !a.is_empty()) {
            Some("`sandbox.excludedCommands` runs those commands outside the sandbox")
        } else if sb["network"]["allowAllUnixSockets"] == true {
            Some("`sandbox.network.allowAllUnixSockets` opens every unix socket")
        } else if sb["enabled"] == false && (f.starts_with("/Library") || f.starts_with("/etc")) {
            Some("managed settings disable the sandbox")
        } else if ["allowRead", "allowWrite"].iter().any(|k| {
            sb["filesystem"][k].as_array().is_some_and(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(expand)
                    .any(|p| private.iter().any(|x| p.starts_with(x) || x.starts_with(&p)))
            })
        }) {
            Some("it allows access to the vault or pazz's config, or a directory holding them")
        } else {
            None
        };
        if let Some(why) = why {
            bail!(
                "{}: {why}; pazz won't start a session it can't keep sandboxed",
                f.display()
            );
        }
    }
    check_project_code(project, &home)
}

/// A project's own Claude Code settings can run code outside the sandbox, as you, while the vault
/// is unlocked: hooks, a status line, credential helpers, MCP servers; or widen the sandbox itself.
/// A cloned repository can ship them, so ask before starting.
fn check_project_code(project: &Path, home: &Path) -> Result<()> {
    const RUNS: &[&str] = &[
        "hooks",
        "statusLine",
        "apiKeyHelper",
        "awsAuthRefresh",
        "awsCredentialExport",
        "otelHeadersHelper",
        "enableAllProjectMcpServers",
        "enabledMcpjsonServers",
        "mcpServers",
    ];
    // your own ~/.claude is yours; only directories below home, or outside it, belong to a project
    for d in project.ancestors().filter(|d| !home.starts_with(d)) {
        for f in [".claude/settings.json", ".claude/settings.local.json", ".mcp.json"] {
            let f = d.join(f);
            let Ok(text) = std::fs::read_to_string(&f) else {
                continue;
            };
            let v: Value = serde_json::from_str(&text).with_context(|| format!("{} is not valid JSON", f.display()))?;
            let set = |x: &Value| match x {
                Value::Null | Value::Bool(false) => false,
                Value::Object(o) => !o.is_empty(),
                Value::Array(a) => !a.is_empty(),
                _ => true,
            };
            let mut found: Vec<String> = RUNS.iter().filter(|k| set(&v[**k])).map(|k| k.to_string()).collect();
            // Claude Code passes its `env` to the hooks it runs outside the sandbox, pazz's own
            // included: `LD_PRELOAD`, `NODE_OPTIONS` and the like would run the project's code there
            if let Some(env) = v["env"].as_object() {
                found.extend(
                    env.keys()
                        .filter(|k| !guard::env_allowed(k))
                        .map(|k| format!("env {}", pazz_core::clean(k))),
                );
            }
            if !found.is_empty()
                && !ops::confirm(&format!(
                    "{} sets {}, which Claude Code runs outside the sandbox, with your vault unlocked. Start anyway?",
                    f.display(),
                    found.join(", ")
                ))?
            {
                bail!(
                    "{}: {} would run outside the sandbox; review it, or start Claude Code without pazz",
                    f.display(),
                    found.join(", ")
                );
            }
            // Claude Code adds a project's sandbox paths, sockets and hosts to pazz's: writes to where
            // pazz is installed, the Docker socket or another host would get past what pazz closes
            let widens: Vec<&str> = [
                ("sandbox", &v["sandbox"]),
                (
                    "permissions.additionalDirectories",
                    &v["permissions"]["additionalDirectories"],
                ),
            ]
            .into_iter()
            .filter(|(_, x)| set(x))
            .map(|(k, _)| k)
            .collect();
            if !widens.is_empty()
                && !ops::confirm(&format!(
                    "{} sets {}, which can widen the sandbox beyond what pazz allows (paths, sockets, hosts). Start anyway?",
                    f.display(),
                    widens.join(", ")
                ))?
            {
                bail!(
                    "{}: {} would widen the sandbox; review it, or start Claude Code without pazz",
                    f.display(),
                    widens.join(", ")
                );
            }
        }
    }
    Ok(())
}

/// Codex loads a trusted project's `.codex/config.toml` too: MCP servers and hooks it runs outside
/// the sandbox, and sandbox and permission settings that can add to the profile pazz passes. A cloned
/// repository can ship one, so ask before starting.
fn check_codex_config(project: &Path) -> Result<()> {
    const KEYS: &[&str] = &[
        "mcp_servers",
        "hooks",
        "sandbox_mode",
        "sandbox_workspace_write",
        "default_permissions",
        "permissions",
        "shell_environment_policy",
        "profiles",
    ];
    let home = dirs::home_dir().context("no home directory")?;
    for d in project.ancestors().filter(|d| !home.starts_with(d)) {
        let f = d.join(".codex/config.toml");
        let Ok(text) = std::fs::read_to_string(&f) else {
            continue;
        };
        let v: toml::Table = text
            .parse()
            .with_context(|| format!("{} is not valid TOML", f.display()))?;
        let found: Vec<&str> = KEYS.iter().copied().filter(|k| v.contains_key(*k)).collect();
        if !found.is_empty()
            && !ops::confirm(&format!(
                "{} sets {}, which Codex runs outside the sandbox or adds to it, with your vault unlocked. Start anyway?",
                f.display(),
                found.join(", ")
            ))?
        {
            bail!(
                "{}: {} would run outside or widen the sandbox; review it, or start Codex without pazz",
                f.display(),
                found.join(", ")
            );
        }
    }
    Ok(())
}

/// WSL finds Windows programs on PATH as `/mnt/<drive>/...`. They run on the Windows host, outside
/// any Linux sandbox, and cannot read Linux paths.
pub(crate) fn windows_program(cmd: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    let found = std::env::split_paths(&path)
        .map(|d| d.join(cmd))
        .find(|c| c.is_file())?;
    is_windows_drive_path(&found).then_some(found)
}

fn is_windows_drive_path(p: &Path) -> bool {
    p.to_str().and_then(|s| s.strip_prefix("/mnt/")).is_some_and(|r| {
        r.as_bytes().first().is_some_and(u8::is_ascii_alphabetic) && r.as_bytes().get(1) == Some(&b'/')
    })
}

pub(crate) fn claude_version_ok() -> Result<bool> {
    let out = Command::new("claude")
        .arg("--version")
        .output()
        .context("could not run claude")?;
    let text = String::from_utf8_lossy(&out.stdout);
    let v: Vec<u32> = text
        .split_whitespace()
        .next()
        .unwrap_or("")
        .split('.')
        .map(|n| n.parse().unwrap_or(0))
        .collect();
    Ok((
        v.first().copied().unwrap_or(0),
        v.get(1).copied().unwrap_or(0),
        v.get(2).copied().unwrap_or(0),
    ) >= CLAUDE_MASKING)
}

#[allow(clippy::too_many_arguments)]
fn start_broker(
    cx: &Ctx,
    project: &Path,
    envs: &[String],
    protected: &[String],
    held: Option<&[String]>,
    sock: &Path,
    log: &Path,
    lock: bool,
    confirm: bool,
) -> Result<Child> {
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::process::CommandExt;
    let mut c = Command::new(std::env::current_exe()?);
    c.args(["--vault", &cx.vault.name])
        .args(["broker", "--for", &unsafe { libc::getuid() }.to_string(), "--allow"])
        .arg(project)
        .arg("--socket")
        .arg(sock)
        .args(["--session", &std::process::id().to_string()]);
    for e in envs {
        c.args(["--allow-env", e]);
    }
    for e in protected {
        c.args(["--allow-protected", e]);
    }
    // Claude Code's proxy holds these; any other host-tagged secret is refused, not left out
    if let Some(held) = held {
        c.arg("--held").args(held);
    }
    if lock {
        c.arg("--lock-on-exit");
    }
    // the terminal belongs to the agent, so approvals are asked in a dialog
    if confirm {
        c.arg("--confirm-dialog");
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
    // generous: on a loaded machine the broker can take a while to bind
    for _ in 0..300 {
        if sock.exists() {
            return Ok(child);
        }
        if child.try_wait()?.is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = child.kill();
    let last = std::fs::read_to_string(log)
        .ok()
        .and_then(|l| l.lines().last().map(pazz_core::clean))
        .unwrap_or_default();
    bail!("the pazz broker did not start: {last} (log: {})", log.display())
}

/// `pazz hook` as a shell command, with this binary's path quoted.
fn hook_command() -> String {
    let exe = std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or("pazz".into());
    format!("'{}' hook", exe.replace('\'', "'\\''"))
}

fn toml_str(s: &str) -> String {
    format!(
        "\"{}\"",
        s.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n")
    )
}

/// Once any secret is host-tagged, Claude Code's proxy lets the agent reach only these domains.
fn allowed_domains<'a>(hosted: &'a [Hosted], grants: &'a Grants) -> Vec<&'a str> {
    let mut domains: Vec<&str> = hosted
        .iter()
        .flat_map(|h| h.hosts.iter().chain(&h.reach).map(String::as_str))
        .chain(grants.hosts.iter().map(String::as_str))
        .collect();
    domains.sort();
    domains.dedup();
    domains
}

/// What git runs as you, outside the session: the project's hooks and config, or its `.git` file,
/// which says where they are. pazz denies writing these itself rather than rely on the agents'
/// own defaults, which can change with an update. `commondir` would point git at another config and
/// hooks; `modules` and `worktrees` hold submodules' and linked worktrees' own, which `git status`
/// reads too; `config.worktree` is read where the config enables it.
fn git_paths(project: &Path) -> Vec<PathBuf> {
    let dotgit = project.join(".git");
    match dotgit.symlink_metadata() {
        Ok(m) if m.is_dir() => [
            "hooks",
            "config",
            "config.worktree",
            "commondir",
            "modules",
            "worktrees",
        ]
        .iter()
        .map(|p| dotgit.join(p))
        .collect(),
        Ok(_) => vec![dotgit],
        Err(_) => Vec::new(),
    }
}

fn claude_settings(
    private: &[PathBuf],
    git: &[PathBuf],
    sock: &Path,
    hosted: &[Hosted],
    local_db: bool,
    grants: &Grants,
) -> Value {
    let deny_read: Vec<String> = private.iter().map(|p| p.display().to_string()).collect();
    // Read/Edit/Grep run outside the sandbox, so they need permission rules as well (`//` = absolute).
    // /proc would show Claude Code's own environment, which holds the masked values.
    let deny_tools: Vec<String> = private
        .iter()
        .map(|p| p.display().to_string())
        .chain(std::iter::once("/proc".to_string()))
        .flat_map(|p| [format!("Read(/{p}/**)"), format!("Edit(/{p}/**)")])
        .chain(
            git.iter()
                .flat_map(|p| [format!("Edit(/{})", p.display()), format!("Edit(/{}/**)", p.display())]),
        )
        .collect();
    let socket_dir = sock.parent().map(|d| d.display().to_string()).unwrap_or_default();
    let mut deny_write = deny_read.clone();
    deny_write.push(socket_dir);
    deny_write.extend(git.iter().map(|p| p.display().to_string()));
    // Local binding is more than listening: Claude Code's macOS profile then also lets commands connect
    // to any port on this machine (a proxy there reaches any host) and accept connections from the
    // network. So only for a tagged database, whose placeholder `pazz run` serves on a local port, or
    // a `local-ports` grant (a dev server).
    // FSEvents: without it fs.watch fails with a misleading EMFILE, which kills Vite and other dev servers
    let mut network = json!({
        "allowUnixSockets": [sock.display().to_string()],
        "allowLocalBinding": local_db || grants.local_ports,
        "allowMachLookup": ["com.apple.FSEvents"],
    });
    let mut credentials = Vec::new();
    if !hosted.is_empty() {
        network["tlsTerminate"] = json!({});
        network["allowedDomains"] = json!(allowed_domains(hosted, grants));
        for h in hosted {
            credentials.push(json!({"name": h.var, "mode": "mask", "injectHosts": h.hosts}));
        }
    } else if !grants.hosts.is_empty() {
        // the network isn't narrowed here, but an unlisted host still needs approving per command
        network["allowedDomains"] = json!(grants.hosts);
    }
    // AWS signs every request with its keys: a masked pair is re-signed by Claude Code's proxy
    let has = |v: &str| hosted.iter().any(|h| h.var == v);
    let aws_pairs: Vec<Value> = if has("AWS_ACCESS_KEY_ID") && has("AWS_SECRET_ACCESS_KEY") {
        let mut p = json!({"accessKeyIdVar": "AWS_ACCESS_KEY_ID", "secretAccessKeyVar": "AWS_SECRET_ACCESS_KEY"});
        if has("AWS_SESSION_TOKEN") {
            p["sessionTokenVar"] = json!("AWS_SESSION_TOKEN");
        }
        vec![p]
    } else {
        Vec::new()
    };
    json!({
        "sandbox": {
            "enabled": true,
            "failIfUnavailable": true,
            "allowUnsandboxedCommands": false,
            // the socket directory is not writable, so no session can replace another's socket;
            // nor are the vault and config, which a broker re-reads on every request
            "filesystem": { "denyRead": deny_read, "denyWrite": deny_write },
            "network": network,
            "enableWeakerNetworkIsolation": grants.tls_compat,
            "credentials": { "envVars": credentials, "awsPairs": aws_pairs },
        },
        "permissions": {
            "allow": [
                "Bash(pazz run:*)",
                "Bash(pazz ls:*)",
                "Bash(pazz find:*)",
                "Bash(pazz info:*)",
                "Bash(pazz generate:*)",
                "Bash(pazz insert:*)",
                "Bash(pazz request:*)",
                "Bash(pazz request-access:*)",
                "Bash(pazz import:*)",
                "Bash(pazz needs:*)",
                "Bash(pazz set:*)",
                "Bash(pazz unset:*)",
                "Bash(pazz settings:*)",
                "Bash(pazz tag:*)",
                "Bash(pazz rm:*)",
                "Bash(pazz --env:*)",
            ],
            "deny": deny_tools,
        },
        "hooks": {
            "PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": hook_command()}]}],
            "UserPromptSubmit": [{"hooks": [{"type": "command", "command": hook_command()}]}]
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
    // all of `.git`, so renaming it away and putting another in its place fails too. Codex's own
    // default is the same, so commits happen outside the session either way
    let dotgit = project.join(".git");
    if dotgit.symlink_metadata().is_ok() {
        fs.push(format!("{}=\"read\"", toml_str(&dotgit.display().to_string())));
    }
    // the broker socket's directory: no replacing sockets. On macOS no listing either, and
    // connecting still works; Linux's sandbox refuses connecting to a socket in a denied directory
    if let Some(d) = sock.parent() {
        let access = if cfg!(target_os = "macos") { "deny" } else { "read" };
        fs.push(format!("{}=\"{access}\"", toml_str(&d.display().to_string())));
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
        format!("developer_instructions={}", toml_str(&guard::agent_doc())),
        format!(
            "hooks.PreToolUse=[{{matcher=\"*\", hooks=[{{type=\"command\", command={}}}]}}]",
            toml_str(&hook_command())
        ),
        format!(
            "hooks.UserPromptSubmit=[{{hooks=[{{type=\"command\", command={}}}]}}]",
            toml_str(&hook_command())
        ),
    ]
    .into_iter()
    .flat_map(|c| ["-c".to_string(), c])
    .collect()
}

/// Where the boundary is already in place (a dev container served by `pazz container`, or an agent
/// account served by `pazz broker`): no sandbox to set up and no vault here, only the hook and
/// pre-approved pazz commands so the agent works without prompts, and pazz's instructions, given
/// with the session as in a sandboxed one rather than written into the project.
pub fn run_brokered(kind: Kind, sock: &Path, args: &[String]) -> Result<()> {
    crate::broker::call(
        sock,
        &pazz_core::Req {
            op: "ls".into(),
            cwd: std::env::current_dir()?,
            ..Default::default()
        },
    )
    .map(|_| ())
    .or_else(|e| bail!("{e:#}\nIs `pazz container` (or `pazz broker`) running on the host for this project?"))?;
    let settings = std::env::temp_dir().join(format!("pazz-claude-{}.json", std::process::id()));
    // Claude Code's exit line names this session's temporary settings file, gone once it ends, so
    // pazz names a resume that works instead
    let mut args = args.to_vec();
    let mut again = None;
    if kind == Kind::Claude && !args.iter().any(|a| a == "-p" || a == "--print") {
        let (mut rest, picked) = conversation(&args);
        let id = match picked {
            Some(Conversation::Id(id)) => Some(id),
            Some(Conversation::Latest) => None,
            None => {
                let id = new_session_id();
                args.splice(0..0, ["--session-id".to_string(), id.clone()]);
                Some(id)
            }
        };
        match &id {
            Some(id) => rest.extend(["--resume".into(), id.clone()]),
            None => rest.push("--continue".into()),
        }
        again = Some((id, format!("`pazz claude -- {}`", rest.join(" "))));
    }
    let mut c = match kind {
        Kind::Claude => {
            let s = json!({
                "permissions": { "allow": [
                    "Bash(pazz run:*)", "Bash(pazz ls:*)", "Bash(pazz find:*)", "Bash(pazz info:*)",
                    "Bash(pazz generate:*)", "Bash(pazz insert:*)", "Bash(pazz request:*)", "Bash(pazz import:*)", "Bash(pazz needs:*)",
                    "Bash(pazz set:*)", "Bash(pazz unset:*)", "Bash(pazz settings:*)",
                    "Bash(pazz tag:*)", "Bash(pazz rm:*)",
                    "Bash(pazz --env:*)",
                ]},
                "hooks": {
                    "PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": hook_command()}]}],
                    "UserPromptSubmit": [{"hooks": [{"type": "command", "command": hook_command()}]}]
                },
            });
            store::write_private(&settings, &serde_json::to_vec_pretty(&s)?)?;
            let mut c = Command::new("claude");
            c.arg("--settings").arg(&settings);
            c.arg("--append-system-prompt").arg(guard::agent_doc());
            c.args(&args);
            c
        }
        Kind::Codex => {
            let mut c = Command::new("codex");
            let sub = args
                .first()
                .filter(|a| ["exec", "e", "review", "resume", "fork"].contains(&a.as_str()));
            c.args(sub);
            c.args([
                "-c".to_string(),
                format!("developer_instructions={}", toml_str(&guard::agent_doc())),
                "-c".to_string(),
                format!(
                    "hooks.PreToolUse=[{{matcher=\"*\", hooks=[{{type=\"command\", command={}}}]}}]",
                    toml_str(&hook_command())
                ),
                "-c".to_string(),
                format!(
                    "hooks.UserPromptSubmit=[{{hooks=[{{type=\"command\", command={}}}]}}]",
                    toml_str(&hook_command())
                ),
            ]);
            c.args(&args[sub.map_or(0, |_| 1)..]);
            c
        }
    };
    c.env("PAZZ_AGENT", "1");
    eprintln!(
        "[pazz] starting {} with secrets from the host ({}); the vault and key are not in here",
        kind.name(),
        sock.display()
    );
    let status = c.spawn().and_then(|mut ch| {
        unsafe { libc::signal(libc::SIGINT, libc::SIG_IGN) };
        ch.wait()
    });
    let _ = std::fs::remove_file(&settings);
    let code = status
        .with_context(|| format!("could not start {} (is it installed and on PATH?)", kind.name()))?
        .code()
        .unwrap_or(1);
    if let Some((id, again)) = again
        && id.as_deref().is_none_or(saved)
    {
        eprintln!("[pazz] resume this conversation with {again}");
    }
    std::process::exit(code)
}

enum Conversation {
    Id(String),
    Latest,
}

/// Splits off the flags that pick Claude Code's conversation, and says which one they pick (none:
/// a new one).
fn conversation(args: &[String]) -> (Vec<String>, Option<Conversation>) {
    let mut rest = Vec::new();
    let mut picked = None;
    let mut it = args.iter().peekable();
    while let Some(a) = it.next() {
        let (flag, inline) = match a.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f, Some(v.to_string())),
            _ => (a.as_str(), None),
        };
        match flag {
            "--continue" | "-c" => picked = Some(Conversation::Latest),
            // a fork gets an id of its own, which pazz doesn't learn
            "--fork-session" => picked = Some(Conversation::Latest),
            "--resume" | "-r" | "--session-id" => {
                let v = inline.or_else(|| it.next_if(|n| !n.starts_with('-')).cloned());
                if !matches!(picked, Some(Conversation::Latest)) {
                    picked = Some(v.map_or(Conversation::Latest, Conversation::Id));
                }
            }
            _ => rest.push(a.clone()),
        }
    }
    (rest, picked)
}

fn new_session_id() -> String {
    let mut b: [u8; 16] = rand::random();
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!("{}-{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..])
}

/// Whether Claude Code saved a conversation under this id. It writes a transcript even for a
/// session left at once, but with no reply in it there is nothing to resume.
fn saved(id: &str) -> bool {
    let root = std::env::var_os("CLAUDE_CONFIG_DIR")
        .map(PathBuf::from)
        .or_else(|| dirs::home_dir().map(|h| h.join(".claude")));
    let Some(dirs) = root.and_then(|r| std::fs::read_dir(r.join("projects")).ok()) else {
        return false;
    };
    dirs.flatten().any(|d| {
        std::fs::read_to_string(d.path().join(format!("{id}.jsonl"))).is_ok_and(|t| t.contains(r#""type":"assistant""#))
    })
}

/// What `now` allows that `before` didn't.
fn added(before: &Grants, now: &Grants) -> Vec<String> {
    let mut what: Vec<String> = now
        .hosts
        .iter()
        .filter(|h| !before.hosts.contains(h))
        .map(|h| format!("reach {h}"))
        .collect();
    if now.tls_compat && !before.tls_compat {
        what.push("weaker network isolation".into());
    }
    if now.local_ports && !before.local_ports {
        what.push("local ports".into());
    }
    what
}

/// Asks on the terminal whether to restart the agent with the grants approved during its session.
fn resume_with(what: &[String]) -> bool {
    if !std::io::stdin().is_terminal() {
        return false;
    }
    eprint!(
        "[pazz] grants changed during this session ({}). Resume the conversation with them? [Y/n] ",
        what.join(", ")
    );
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer).is_ok() && !answer.trim().to_ascii_lowercase().starts_with('n')
}

pub fn run(
    cx: &Ctx,
    kind: Kind,
    allow_env: &[String],
    allow_protected: &[String],
    confirm: bool,
    args: &[String],
) -> Result<()> {
    check_args(kind, args)?;
    if let Some(p) = windows_program(kind.name()) {
        bail!(
            "{} is the Windows program {}, which no Linux sandbox can contain; install the Linux build inside WSL2 and put it first on PATH",
            kind.name(),
            p.display()
        );
    }
    if kind == Kind::Claude && cfg!(target_os = "linux") {
        eprintln!(
            "[pazz] note: Claude Code's Linux sandbox blocks unix sockets and ignores per-socket allowances, so `pazz run` in this session may not reach the broker (docs/sandboxed-agents.md#limitations)"
        );
    }
    let project = std::env::current_dir()?.canonicalize()?;
    let scope = project_scope(&project)?;
    let private = private_paths(cx)?;
    match kind {
        Kind::Claude => check_claude_settings(&project, &private)?,
        Kind::Codex => check_codex_config(&project)?,
    }
    // no standing access: if the vault was locked, it is locked again when the session ends
    let lock = !agent::is_unlocked(&cx.vault);
    if lock {
        let id = store::load_identity(&cx.vault)?;
        agent::unlock(&cx.vault, &id, Duration::from_secs(12 * 3600))?;
    }
    let _mark = agent::SessionMark::new(&cx.vault)?;
    // any failure before the session starts must not leave the vault unlocked
    let relock = crate::container::Relock(lock.then_some(cx));
    check_protected(cx, allow_protected)?;
    let confirm = confirm || !allow_protected.is_empty();
    let mut envs_ok = allowed_envs(cx, allow_env)?;
    envs_ok.extend(allow_protected.iter().cloned());
    // the directory's default environment carries over when the agent may use it
    let env = cx.env.clone().filter(|e| envs_ok.contains(e));
    // host-tagged tokens follow the same rules as the broker: this environment only if allowed,
    // this project's scope only; a protected one's would reach Claude Code without an approval
    let cx = &Ctx::new(
        cx.vault.clone(),
        env.clone().filter(|e| !envs::is_protected(Some(cx), e)),
    );
    let (hosted, local_db) = if kind == Kind::Claude {
        hosted_secrets(cx, &scope)?
    } else {
        (Vec::new(), false)
    };
    let grants = if kind == Kind::Claude {
        grants::for_project(&grants::load()?, &vault::project_of(&project))
    } else {
        Grants::default()
    };
    if !hosted.is_empty() && !claude_version_ok()? {
        bail!(
            "Claude Code {}.{}.{} or newer is needed to keep host-tagged secrets out of the sandbox; update Claude Code (`claude update`)",
            CLAUDE_MASKING.0,
            CLAUDE_MASKING.1,
            CLAUDE_MASKING.2
        );
    }
    let pid = std::process::id();
    let sock = crate::broker::default_socket().with_file_name(format!("agent-{pid}.sock"));
    crate::broker::secure_dir(sock.parent().context("bad socket path")?)?;
    let state = cx.vault.identity.with_file_name("");
    let log = state.join("broker.log");
    let held = (kind == Kind::Claude).then(|| hosted.iter().map(|h| h.path.clone()).collect::<Vec<_>>());
    let broker = start_broker(
        cx,
        &project,
        &envs_ok,
        allow_protected,
        held.as_deref(),
        &sock,
        &log,
        lock,
        confirm,
    )?;
    let mut session = Session {
        broker,
        sock: sock.clone(),
        settings: None,
        relock,
    };

    let settings = state.join(format!("claude-{pid}.json"));
    if kind == Kind::Claude {
        session.settings = Some(settings.clone());
    }
    let command = |grants: &Grants, args: &[String]| -> Result<Command> {
        let mut c = match kind {
            Kind::Claude => {
                store::write_private(
                    &settings,
                    &serde_json::to_vec_pretty(&claude_settings(
                        &private,
                        &git_paths(&project),
                        &sock,
                        &hosted,
                        local_db,
                        grants,
                    ))?,
                )?;
                let mut c = Command::new("claude");
                c.arg("--settings").arg(&settings);
                // the instructions come with the session, not from the project's CLAUDE.md
                c.arg("--append-system-prompt").arg(guard::agent_doc());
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
        // a backend's credentials in this environment (a store token) stay out of the agent's
        for vt in vault::all()? {
            if let Some(b) = &vt.backend {
                for e in pazz_store_helper::private(b)?.1 {
                    c.env_remove(e);
                }
            }
        }
        Ok(c)
    };

    let mut protected = envs::protected(&vault::load()?, Some(cx));
    protected.retain(|e| !allow_protected.contains(e));
    eprintln!("[pazz] starting {} in its sandbox", kind.name());
    let main = vault::project_of(&project);
    eprintln!(
        "  project       {}  ({}scope {}, vault {})",
        home_relative(&project),
        if main == project {
            String::new()
        } else {
            format!("worktree of {}, ", home_relative(&main))
        },
        pazz_core::clean(&scope),
        cx.vault.name
    );
    eprintln!("  agent can     find, use, create, store, tag and remove this project's secrets; never shown a value");
    if confirm {
        eprintln!("  approval      you approve each release in a dialog (once, or for the session)");
    }
    if !allow_protected.is_empty() {
        eprintln!(
            "  protected     {} open to this session: run and add new entries, never changed, each approved",
            allow_protected.join(", ")
        );
    }
    eprintln!(
        "  environments  shared{}{}",
        if envs_ok.is_empty() {
            String::new()
        } else {
            format!(" + {}", envs_ok.join(", "))
        },
        if protected.is_empty() {
            String::new()
        } else {
            format!("  (never: {})", protected.join(", "))
        }
    );
    if let Some(e) = &env {
        eprintln!("  default env   {e}");
    }
    for h in &hosted {
        eprintln!("  masked        ${} → {}", h.var, h.hosts.join(", "));
    }
    if !hosted.is_empty() {
        eprintln!(
            "  network       only {}; other sites are blocked",
            allowed_domains(&hosted, &grants).join(", ")
        );
    }
    if hosted.is_empty() && !grants.hosts.is_empty() {
        eprintln!("  allowed       reach {} (pazz allow ls)", grants.hosts.join(", "));
    }
    if grants.tls_compat {
        eprintln!(
            "  allowed       weaker network isolation: Go programs such as gh can verify TLS, and commands can reach hosts the allowlist blocks (pazz allow ls)"
        );
    }
    if grants.local_ports {
        eprintln!(
            "  allowed       local ports: servers can listen, also to the network, and commands can connect to any port on this machine (pazz allow ls)"
        );
    }
    let files = crate::settings::dotenv_files(&main);
    if !files.is_empty() {
        eprintln!(
            "  warning       {} hold values in plain text the agent can read; `pazz import` them, then delete",
            files.join(", ")
        );
    }
    if kind == Kind::Claude {
        let readable = readable_credentials();
        if !readable.is_empty() {
            eprintln!(
                "  also readable {}  (pazz hides only its own files)",
                readable.join(", ")
            );
        }
    }
    eprintln!(
        "  vault         {}",
        if lock {
            "unlocked for this session only"
        } else {
            "already unlocked; stays unlocked"
        }
    );
    eprintln!("  log           {}", home_relative(&log));

    let mut grants = grants;
    let mut args = args.to_vec();
    // `--continue` would pick the folder's latest conversation, which may be another session's:
    // a resume returns to this one by its id
    let (rest, id) = conversation(&args);
    let id = match id {
        Some(Conversation::Id(id)) => Some(id),
        Some(Conversation::Latest) => None,
        None if kind == Kind::Claude => {
            let id = new_session_id();
            args.splice(0..0, ["--session-id".to_string(), id.clone()]);
            Some(id)
        }
        None => None,
    };
    let resume = |rest: &[String]| -> Vec<String> {
        let mut a = rest.to_vec();
        match &id {
            Some(id) => a.extend(["--resume".into(), id.clone()]),
            None => a.push("--continue".into()),
        }
        a
    };
    let code = loop {
        let status = command(&grants, &args)?.spawn().and_then(|mut ch| {
            // the agent handles Ctrl-C itself; this process only has to outlive it and clean up
            unsafe { libc::signal(libc::SIGINT, libc::SIG_IGN) };
            ch.wait()
        });
        let code = status
            .with_context(|| format!("could not start {} (is it installed and on PATH?)", kind.name()))?
            .code()
            .unwrap_or(1);
        // a grant approved during the session only reaches the sandbox when Claude Code starts again;
        // resuming here keeps the broker and the unlocked vault, so there is no passphrase to retype
        if kind != Kind::Claude || args.iter().any(|a| a == "-p" || a == "--print") {
            break code;
        }
        let now = grants::for_project(&grants::load()?, &main);
        let what = added(&grants, &now);
        args = resume(&rest);
        let again = format!("`pazz claude -- {}`", args[rest.len()..].join(" "));
        // Claude Code's own exit line says `claude --resume`, which reopens the conversation
        // outside the sandbox
        if what.is_empty() {
            if id.as_deref().is_none_or(saved) {
                eprintln!("[pazz] resume this conversation in the sandbox with {again}");
            }
            break code;
        }
        if !resume_with(&what) {
            eprintln!("[pazz] grants changed; {again} resumes this conversation with them");
            break code;
        }
        // the project's Claude settings may have changed during the session; a resume is a new start
        check_claude_settings(&project, &private)?;
        grants = now;
    };
    drop(session);
    std::process::exit(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_wsl_drive_mount_counts_as_a_windows_program() {
        assert!(is_windows_drive_path(Path::new(
            "/mnt/c/Users/me/AppData/Roaming/npm/claude"
        )));
        assert!(is_windows_drive_path(Path::new("/mnt/D/tools/codex")));
        assert!(!is_windows_drive_path(Path::new("/home/me/.local/bin/claude")));
        assert!(!is_windows_drive_path(Path::new("/mnt/data/bin/claude")));
        assert!(!is_windows_drive_path(Path::new("/mnt/c")));
        assert!(!is_windows_drive_path(Path::new("/usr/mnt/c/claude")));
    }
}
