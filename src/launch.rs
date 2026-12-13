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
use crate::grants;
use crate::session::{allowed_envs, check_protected, home_relative, project_scope};
use crate::{agent, envs, guard, ops, runner, store, vault};
use anyhow::{Context, Result, bail};
use pazz_core::agent::{Agent, Finding, Held, Launch, Plan, Sandbox};
use pazz_core::grants::Grants;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

/// Host-tagged secrets for the agent's own proxy.
#[derive(Default)]
struct Hosted {
    held: Vec<Held>,
    /// Their store paths, which the broker withholds
    paths: Vec<String>,
    /// Hosts they also need to reach (`--reach`)
    reach: Vec<String>,
    /// A tagged database URL, whose placeholder needs a local port inside the sandbox
    db: bool,
}

/// What a session leaves behind is removed when it ends, however it ends: the broker, its socket,
/// the generated settings, and the unlocked key if this session unlocked it. If this process is
/// killed instead, the broker notices (`--session`) and does the same.
struct Session<'a> {
    broker: Child,
    sock: PathBuf,
    /// The sandbox's config file, if it has one
    settings: PathBuf,
    // dropped after the broker is gone
    relock: crate::container::Relock<'a>,
}

impl Drop for Session<'_> {
    fn drop(&mut self) {
        let _ = self.broker.kill();
        let _ = self.broker.wait();
        let _ = std::fs::remove_file(&self.sock);
        let _ = std::fs::remove_file(&self.settings);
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
                pazz_store_helper::private(&vt.name, b, &crate::agents::markers())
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

/// Credential files other tools keep in the home folder. Claude Code's sandbox allows reads by
/// default; hiding these would break the tools that need them (`npm install`, `aws`), so they stay
/// readable and the start-up summary names those that hold a secret.
const HOME_CREDENTIALS: &[&str] = &[
    ".aws/credentials",
    ".config/gh/hosts.yml",
    ".fly/config.yml",
    ".docker/config.json",
    ".kube/config",
    ".npmrc",
    ".netrc",
];

/// A file without any of these only points elsewhere (gh and docker keeping the token in the
/// keychain, an `.npmrc` naming a registry).
const SECRET_MARKERS: &[&str] = &[
    "oauth_token",
    "\"auth\"",
    "_auth",
    "access_token",
    "token:",
    "password",
    "aws_secret_access_key",
    "client-key-data",
];

/// SSH private keys to hide, and the other credential files that hold a secret. Git over SSH can't
/// resolve hosts in Claude Code's sandbox, so hiding the keys breaks nothing.
fn home_credentials() -> (Vec<PathBuf>, Vec<PathBuf>) {
    let Some(home) = dirs::home_dir() else {
        return (Vec::new(), Vec::new());
    };
    let home = home.canonicalize().unwrap_or(home);
    let mut keys: Vec<PathBuf> = std::fs::read_dir(home.join(".ssh"))
        .map(|d| {
            d.flatten()
                .map(|k| k.path())
                .filter(|p| {
                    p.is_file()
                        && p.file_name()
                            .and_then(|n| n.to_str())
                            .is_some_and(|n| n.starts_with("id_") && !n.ends_with(".pub"))
                })
                .collect()
        })
        .unwrap_or_default();
    keys.sort();
    let readable = HOME_CREDENTIALS
        .iter()
        .map(|p| home.join(p))
        .filter(|p| match std::fs::read_to_string(p) {
            Ok(t) => SECRET_MARKERS.iter().any(|m| t.contains(m)),
            Err(_) => p.is_file(),
        })
        .collect();
    (keys, readable)
}

/// Tagged API keys for the agent's own proxy, and whether any tagged database URL will need a local
/// port inside the sandbox for its placeholder.
fn hosted_secrets(cx: &Ctx, scope: &str) -> Result<Hosted> {
    let mut out = Hosted::default();
    let entries = runner::scope_entries(cx, scope, scope)?;
    store::prefetch_meta(cx, &entries.iter().map(|(_, p)| p.as_str()).collect::<Vec<_>>())?;
    for (var, path) in entries {
        let meta = store::try_read_meta(cx, &path)?;
        let (hosts, reach) = (meta.hosts, meta.reach);
        if hosts.is_empty() {
            continue;
        }
        let value = runner::value(cx, &path)?;
        // the agent's proxy speaks HTTP; a database goes through pazz's broker instead
        if pazz_pg::is_url(&value) {
            out.db = true;
        } else {
            out.held.push(Held { var, value, hosts });
            out.paths.push(path);
            out.reach.extend(reach);
        }
    }
    Ok(out)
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
        .args(["broker", "--for", &unsafe { libc::getuid() }.to_string(), "--dir"])
        .arg(project)
        .arg("--socket")
        .arg(sock)
        .args(["--session", &std::process::id().to_string()]);
    for e in envs {
        c.args(["--allow-env", e]);
    }
    for e in protected {
        c.args(["--allow", e]);
    }
    // the agent's proxy holds these; any other host-tagged secret is refused, not left out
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
    crate::session::rotate_log(log, crate::session::AUDIT_LOG_MAX);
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

/// Once any secret is host-tagged, the agent's proxy lets it reach only these domains.
fn allowed_domains(hosted: &Hosted, grants: &Grants) -> Vec<String> {
    let mut domains: Vec<String> = hosted
        .held
        .iter()
        .flat_map(|h| &h.hosts)
        .chain(&hosted.reach)
        .chain(&grants.hosts)
        .cloned()
        .collect();
    domains.sort();
    domains.dedup();
    domains
}

/// Refuses a session the agent's own config files would open, and asks before one whose files run
/// code outside the sandbox or widen it: a cloned repository can ship them.
fn check_config(agent: &dyn Agent, sandbox: &dyn Sandbox, project: &Path, deny: &[PathBuf]) -> Result<()> {
    let product = agent.product();
    let refuse = |file: &Path, why: &str| -> Result<()> {
        bail!(
            "{}: {why}; pazz won't start a session it can't keep sandboxed",
            file.display()
        )
    };
    let mut asks: Vec<(PathBuf, Vec<String>, String, &str)> = Vec::new();
    let mut ask = |file: &Path, found: &[String], which: &str, would: &'static str| -> Result<()> {
        if !found.is_empty() {
            asks.push((file.to_path_buf(), found.to_vec(), which.to_string(), would));
        }
        Ok(())
    };
    sandbox.check_project(project, &mut |f| match f {
        Finding::Opens { file, why } => refuse(&file, why),
        Finding::Allows { file, paths } => {
            if paths
                .iter()
                .any(|p| deny.iter().any(|x| p.starts_with(x) || x.starts_with(p)))
            {
                refuse(
                    &file,
                    "it allows access to the vault or pazz's config, or a directory holding them",
                )
            } else {
                Ok(())
            }
        }
        Finding::Runs { file, keys, env } => {
            let mut found = keys;
            // the agent passes its `env` to what it runs outside the sandbox, pazz's hook included:
            // `LD_PRELOAD`, `NODE_OPTIONS` and the like would run the project's code there
            found.extend(
                env.iter()
                    .filter(|k| !guard::env_allowed(k))
                    .map(|k| format!("env {}", pazz_core::clean(k))),
            );
            ask(
                &file,
                &found,
                &format!("which {product} runs outside the sandbox, with your vault unlocked"),
                "would run outside the sandbox",
            )
        }
        // the agent adds a project's sandbox paths, sockets and hosts to pazz's: writes to where pazz
        // is installed, the Docker socket or another host would get past what pazz closes
        Finding::Widens { file, keys } => ask(
            &file,
            &keys,
            "which can widen the sandbox beyond what pazz allows (paths, sockets, hosts)",
            "would widen the sandbox",
        ),
        Finding::RunsOrWidens { file, keys } => ask(
            &file,
            &keys,
            &format!("which {product} runs outside the sandbox or adds to it, with your vault unlocked"),
            "would run outside or widen the sandbox",
        ),
    })?;
    // asked once per file content: a file that changes is asked about again
    let mut new = Vec::new();
    for (file, found, which, would) in &asks {
        let d = crate::settings::file_digest(file)?;
        if !crate::settings::agent_config_reviewed(&d) {
            new.push((file, found, which, would, d));
        }
    }
    if new.is_empty() {
        return Ok(());
    }
    for (file, found, which, ..) in &new {
        eprintln!("{} sets {}, {which}.", file.display(), found.join(", "));
    }
    if !ops::confirm("Start anyway? (asked again only if these files change)")? {
        let (file, found, _, would, _) = &new[0];
        bail!(
            "{}: {} {would}; review it, or start {product} without pazz",
            file.display(),
            found.join(", ")
        );
    }
    for (.., d) in &new {
        crate::settings::mark_agent_config_reviewed(d)?;
    }
    Ok(())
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

/// The agents' project config: hooks, MCP servers and status lines it names, and the scripts kept
/// beside it, run outside the sandbox as you, and the next session would ask about a change the
/// agent made as if a cloned repo had made it.
fn agent_config(project: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = [".claude", ".mcp.json", ".codex"]
        .iter()
        .map(|p| project.join(p))
        .collect();
    v.extend(config_scripts(project));
    v
}

/// Files in the project that the agents' project config names in a command (`./scripts/hook.sh`,
/// `node mcp/server.js`): Claude Code and Codex read them each time they run one, outside the
/// sandbox, so the agent rewriting one would get its code run there. What such a file loads in
/// turn (imports, `npm run` scripts) isn't followed.
fn config_scripts(project: &Path) -> Vec<PathBuf> {
    let home = dirs::home_dir().unwrap_or_default();
    let mut words = Vec::new();
    for d in project.ancestors().filter(|d| !home.starts_with(d)) {
        for f in [".claude/settings.json", ".claude/settings.local.json", ".mcp.json"] {
            if let Some(v) = std::fs::read_to_string(d.join(f))
                .ok()
                .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
            {
                for k in [
                    "hooks",
                    "statusLine",
                    "apiKeyHelper",
                    "awsAuthRefresh",
                    "awsCredentialExport",
                    "otelHeadersHelper",
                    "mcpServers",
                ] {
                    json_strings(&v[k], &mut words);
                }
            }
        }
        if let Some(v) = std::fs::read_to_string(d.join(".codex/config.toml"))
            .ok()
            .and_then(|t| t.parse::<toml::Table>().ok())
        {
            for k in ["mcp_servers", "hooks"] {
                if let Some(x) = v.get(k) {
                    toml_strings(x, &mut words);
                }
            }
        }
    }
    let dir = project.to_string_lossy();
    let mut out: Vec<PathBuf> = words
        .iter()
        .map(|w| {
            w.replace(['"', '\''], "")
                .replace("${CLAUDE_PROJECT_DIR}", &dir)
                .replace("$CLAUDE_PROJECT_DIR", &dir)
        })
        .collect::<Vec<_>>()
        .iter()
        .flat_map(|w| w.split(|c: char| c.is_whitespace() || ";&|()`<>=".contains(c)))
        .filter(|t| !t.is_empty())
        .flat_map(|t| {
            let named = project.join(t);
            let target = named
                .canonicalize()
                .ok()
                .filter(|p| p.starts_with(project) && p != project && p.is_file());
            // a link is locked itself as well: replacing it would point the command elsewhere
            let link = named
                .symlink_metadata()
                .is_ok_and(|m| m.file_type().is_symlink())
                .then(|| Some(named.parent()?.canonicalize().ok()?.join(named.file_name()?)))
                .flatten()
                .filter(|p| p.starts_with(project));
            target.into_iter().chain(link)
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

fn json_strings(v: &serde_json::Value, out: &mut Vec<String>) {
    match v {
        serde_json::Value::String(s) => out.push(s.clone()),
        serde_json::Value::Array(a) => a.iter().for_each(|x| json_strings(x, out)),
        serde_json::Value::Object(o) => o.values().for_each(|x| json_strings(x, out)),
        _ => {}
    }
}

fn toml_strings(v: &toml::Value, out: &mut Vec<String>) {
    match v {
        toml::Value::String(s) => out.push(s.clone()),
        toml::Value::Array(a) => a.iter().for_each(|x| toml_strings(x, out)),
        toml::Value::Table(t) => t.values().for_each(|x| toml_strings(x, out)),
        _ => {}
    }
}

/// Where the boundary is already in place (a dev container served by `pazz container`, or an agent
/// account served by `pazz broker`): no sandbox to set up and no vault here, only the hook and
/// pre-approved pazz commands so the agent works without prompts, and pazz's instructions, given
/// with the session as in a sandboxed one rather than written into the project.
pub fn run_brokered(agent: &dyn Agent, sock: &Path, args: &[String]) -> Result<()> {
    crate::broker::call(
        sock,
        pazz_core::Req {
            op: "ls".into(),
            cwd: std::env::current_dir()?,
            ..Default::default()
        },
    )
    .map(|_| ())
    .or_else(|e| bail!("{e:#}\nIs `pazz container` (or `pazz broker`) running on the host for this project?"))?;
    let settings = std::env::temp_dir().join(format!("pazz-{}-{}.json", agent.name(), std::process::id()));
    // Claude Code's exit line names this session's temporary settings file, gone once it ends, so
    // pazz names a resume that works instead
    let mut args = args.to_vec();
    let mut again = None;
    if !agent.one_shot(&args)
        && let Some((pinned, conv)) = agent.pin(&args)
    {
        again = Some((
            conv.id.clone(),
            format!("`pazz {} -- {}`", agent.name(), agent.resume_args(&conv).join(" ")),
        ));
        args = pinned;
    }
    let Launch { command: mut c, config } = agent.brokered(&guard::agent_doc(), &hook_command(), &settings, &args)?;
    if let Some(config) = config {
        store::write_private(&settings, &config)?;
    }
    c.env("PAZZ_AGENT", "1");
    eprintln!(
        "[pazz] starting {} with secrets from the host ({}); the vault and key are not in here",
        agent.name(),
        sock.display()
    );
    let status = c.spawn().and_then(|mut ch| {
        unsafe { libc::signal(libc::SIGINT, libc::SIG_IGN) };
        ch.wait()
    });
    let _ = std::fs::remove_file(&settings);
    let code = status
        .with_context(|| format!("could not start {} (is it installed and on PATH?)", agent.name()))?
        .code()
        .unwrap_or(1);
    if let Some((id, again)) = again
        && id.as_deref().is_none_or(|id| agent.saved(id))
    {
        eprintln!("[pazz] resume this conversation with {again}");
    }
    std::process::exit(code)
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

/// `pazz claude` / `pazz codex`: `agent` in its own native sandbox, which renders the plan decided
/// here.
pub fn run<T: Agent + Sandbox>(
    cx: &Ctx,
    agent: &T,
    allow_env: &[String],
    allow_protected: &[String],
    confirm: bool,
    args: &[String],
) -> Result<()> {
    pazz_core::agent::check_args(agent, args)?;
    if let Some(p) = windows_program(agent.program()) {
        bail!(
            "{} is the Windows program {}, which no Linux sandbox can contain; install the Linux build inside WSL2 and put it first on PATH",
            agent.name(),
            p.display()
        );
    }
    if let Some(note) = agent.note() {
        eprintln!("[pazz] {note}");
    }
    let project = std::env::current_dir()?.canonicalize()?;
    let scope = project_scope(&project)?;
    let private = private_paths(cx)?;
    check_config(agent, agent, &project, &private)?;
    let (hidden, readable) = if agent.name() == "claude" {
        home_credentials()
    } else {
        (Vec::new(), Vec::new())
    };
    let deny: Vec<PathBuf> = private.iter().chain(&hidden).cloned().collect();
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
    // this project's scope only; a protected one's would reach the agent without an approval
    let cx = &Ctx::new(
        cx.vault.clone(),
        env.clone().filter(|e| !envs::is_protected(Some(cx), e)),
    );
    let native = agent.native_credentials();
    let hosted = if native.is_some() {
        hosted_secrets(cx, &scope)?
    } else {
        Hosted::default()
    };
    let grants = if agent.takes_grants() {
        grants::for_project(&grants::load()?, &vault::project_of(&project))
    } else {
        Grants::default()
    };
    if let Some(n) = &native
        && !hosted.held.is_empty()
        && agent.version()? < n.min_version
    {
        bail!(
            "{} {}.{}.{} or newer is needed to keep host-tagged secrets out of the sandbox; update {} (`{} update`)",
            agent.product(),
            n.min_version.0,
            n.min_version.1,
            n.min_version.2,
            agent.product(),
            agent.program()
        );
    }
    let pid = std::process::id();
    let sock = pazz_broker::default_socket().with_file_name(format!("agent-{pid}.sock"));
    pazz_broker::secure_dir(sock.parent().context("bad socket path")?)?;
    let state = cx.vault.identity.with_file_name("");
    let log = state.join("broker.log");
    // the agent's proxy holds these; any other host-tagged secret is refused, not left out
    let held = native.is_some().then_some(hosted.paths.as_slice());
    let broker = start_broker(
        cx,
        &project,
        &envs_ok,
        allow_protected,
        held,
        &sock,
        &log,
        lock,
        confirm,
    )?;
    let settings = state.join(format!("{}-{pid}.json", agent.name()));
    let session = Session {
        broker,
        sock: sock.clone(),
        settings: settings.clone(),
        relock,
    };

    let instructions = guard::agent_doc();
    let hook = hook_command();
    let command = |grants: &Grants, args: &[String]| -> Result<Command> {
        let readonly: Vec<PathBuf> = git_paths(&project).into_iter().chain(agent_config(&project)).collect();
        let domains = if !hosted.held.is_empty() {
            Some(allowed_domains(&hosted, grants))
        } else if !grants.hosts.is_empty() {
            // the network isn't narrowed here, but an unlisted host still needs approving per command
            Some(grants.hosts.clone())
        } else {
            None
        };
        let plan = Plan {
            project: &project,
            deny: &deny,
            readonly: &readonly,
            broker_socket: &sock,
            env: env.as_deref(),
            held: &hosted.held,
            allowed_domains: domains.as_deref(),
            // local binding is more than listening: Claude Code's macOS profile then also lets
            // commands connect to any port on this machine (a proxy there reaches any host) and
            // accept connections from the network. So only for a tagged database, whose placeholder
            // `pazz run` serves on a local port, or a `local-ports` grant (a dev server)
            local_binding: hosted.db || grants.local_ports,
            tls_compat: grants.tls_compat,
            instructions: &instructions,
            hook_command: &hook,
            config_file: &settings,
        };
        if let Some(mut probe) = agent.probe(&plan)? {
            let status = probe
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .status()
                .with_context(|| format!("could not start {} (is it installed and on PATH?)", agent.name()))?;
            if !status.success() {
                bail!(
                    "{}'s sandbox didn't keep pazz's files from a test command; pazz won't start a session it can't keep sandboxed",
                    agent.product()
                );
            }
        }
        let Launch { command: mut c, config } = agent.launch(&plan, args)?;
        if let Some(config) = config {
            store::write_private(&settings, &config)?;
        }
        c.env("PAZZ_AGENT", "1");
        // a backend's credentials in this environment (a store token) stay out of the agent's
        for vt in vault::all()? {
            if let Some(b) = &vt.backend {
                for e in pazz_store_helper::private(&vt.name, b, &crate::agents::markers())?.1 {
                    c.env_remove(e);
                }
            }
        }
        Ok(c)
    };

    let mut protected = envs::protected(&vault::load()?, Some(cx))?;
    protected.retain(|e| !allow_protected.contains(e));
    eprintln!("[pazz] starting {} in its sandbox", agent.name());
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
        eprintln!("  approval      you approve each use of a secret in a dialog (once, or for the session)");
    }
    if !allow_protected.is_empty() {
        eprintln!(
            "  protected     {} open to this session: each use and new entry approved; its saved secrets are never changed, but what commands reach with them (a database) can be: prefer a read-only login",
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
    for h in &hosted.held {
        eprintln!("  masked        ${} → {}", h.var, h.hosts.join(", "));
    }
    if !hosted.held.is_empty() {
        eprintln!(
            "  network       only {}; other sites are blocked",
            allowed_domains(&hosted, &grants).join(", ")
        );
    }
    if hosted.held.is_empty() && !grants.hosts.is_empty() {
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
    let names = |ps: &[PathBuf]| ps.iter().map(|p| home_relative(p)).collect::<Vec<_>>().join(", ");
    if !hidden.is_empty() {
        eprintln!("  hidden        {}", names(&hidden));
    }
    if !readable.is_empty() {
        eprintln!(
            "  also readable {}  (a token stored in pazz, tagged to its host, is kept from agents)",
            names(&readable)
        );
    }
    eprintln!(
        "  vault         {}",
        if lock {
            "unlocked for this session only"
        } else {
            "already unlocked; stays unlocked"
        }
    );
    // a Remote Control server outlives any one session: say how long it keeps the vault open
    if lock && args.first().is_some_and(|a| a == "remote-control") {
        eprintln!(
            "  remote        sessions started from claude.ai or your phone can use this vault until you stop the server, at most 12 hours; then `pazz unlock`"
        );
    }
    eprintln!("  log           {}", home_relative(&log));

    let mut grants = grants;
    // `--continue` would pick the folder's latest conversation, which may be another session's:
    // a resume returns to this one by its id
    let (mut args, conv) = match agent.pin(args) {
        Some((args, conv)) => (args, Some(conv)),
        None => (args.to_vec(), None),
    };
    let code = loop {
        let status = command(&grants, &args)?.spawn().and_then(|mut ch| {
            // the agent handles Ctrl-C itself; this process only has to outlive it and clean up
            unsafe { libc::signal(libc::SIGINT, libc::SIG_IGN) };
            ch.wait()
        });
        let code = status
            .with_context(|| format!("could not start {} (is it installed and on PATH?)", agent.name()))?
            .code()
            .unwrap_or(1);
        // a grant approved during the session only reaches the sandbox when the agent starts again;
        // resuming here keeps the broker and the unlocked vault, so there is no passphrase to retype
        let Some(conv) = &conv else {
            break code;
        };
        if agent.one_shot(&args) {
            break code;
        }
        let now = grants::for_project(&grants::load()?, &main);
        let what = added(&grants, &now);
        args = agent.resume_args(conv);
        let again = format!("`pazz {} -- {}`", agent.name(), args[conv.rest.len()..].join(" "));
        // the agent's own exit line names its own resume, which reopens the conversation outside
        // the sandbox
        if what.is_empty() {
            if conv.id.as_deref().is_none_or(|id| agent.saved(id)) {
                eprintln!("[pazz] resume this conversation in the sandbox with {again}");
            }
            break code;
        }
        if !resume_with(&what) {
            eprintln!("[pazz] grants changed; {again} resumes this conversation with them");
            break code;
        }
        // the project's settings may have changed during the session; a resume is a new start
        check_config(agent, agent, &project, &private)?;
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
