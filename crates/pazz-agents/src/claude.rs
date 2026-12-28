//! Claude Code: the agent adapter and its native sandbox, which share one settings file (sandbox,
//! permissions, hooks and the proxy's credentials). Everything here renders what pazz decided or
//! reports what Claude Code's own files say; whether a session may start is pazz's call.
use anyhow::{Context, Result};
use pazz_core::agent::{Agent, Conversation, Finding, Launch, NativeCredentials, Plan, Sandbox};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::Command;

pub struct Claude;

/// Claude Code that masks host-tagged secrets, AWS key pairs included (re-signed by its proxy)
pub const MASKING: (u32, u32, u32) = (2, 1, 224);

/// Whether the installed Claude Code masks host-tagged secrets.
pub fn masking_ok() -> Result<bool> {
    Ok(Claude.version()? >= MASKING)
}

impl Agent for Claude {
    fn name(&self) -> &'static str {
        "claude"
    }

    fn product(&self) -> &'static str {
        "Claude Code"
    }

    fn program(&self) -> &'static str {
        "claude"
    }

    fn session_markers(&self) -> &'static [&'static str] {
        &["CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT"]
    }

    fn transcript_dirs(&self) -> &'static [&'static str] {
        &[".claude/projects"]
    }

    fn refused_flags(&self) -> &'static [&'static str] {
        &[
            "--settings",
            "--setting-sources",
            "--dangerously-skip-permissions",
            "--allow-dangerously-skip-permissions",
            // more writable directories for the sandbox and the file tools
            "--add-dir",
        ]
    }

    fn refused_value(&self, flag: &str, value: &str) -> Option<String> {
        (flag == "--permission-mode" && value == "bypassPermissions").then(|| {
            "`--permission-mode bypassPermissions` would skip the deny rules that complete the sandbox (Claude's file tools run outside it)".into()
        })
    }

    fn pin(&self, args: &[String]) -> Option<(Vec<String>, Conversation)> {
        // Remote Control's `--session-id` reattaches to a running session; its sessions are resumed
        // from the phone, not here
        if remote_control(args) {
            return None;
        }
        let (rest, picked) = conversation(args);
        let mut args = args.to_vec();
        let id = match picked {
            Some(Picked::Id(id)) => Some(id),
            Some(Picked::Latest) => None,
            None => {
                let id = new_session_id();
                args.splice(0..0, ["--session-id".to_string(), id.clone()]);
                Some(id)
            }
        };
        Some((args, Conversation { rest, id }))
    }

    fn one_shot(&self, args: &[String]) -> bool {
        args.iter().any(|a| a == "-p" || a == "--print")
    }

    fn resume_args(&self, c: &Conversation) -> Vec<String> {
        let mut a = c.rest.clone();
        match &c.id {
            Some(id) => a.extend(["--resume".into(), id.clone()]),
            None => a.push("--continue".into()),
        }
        a
    }

    /// Claude Code writes a transcript even for a session left at once, but with no reply in it there
    /// is nothing to resume.
    fn saved(&self, id: &str) -> bool {
        let Some(dirs) = config_dir().and_then(|r| std::fs::read_dir(r.join("projects")).ok()) else {
            return false;
        };
        dirs.flatten().any(|d| {
            std::fs::read_to_string(d.path().join(format!("{id}.jsonl")))
                .is_ok_and(|t| t.contains(r#""type":"assistant""#))
        })
    }

    fn resumed(&self, args: &[String]) -> Option<String> {
        let mut it = args.iter();
        while let Some(a) = it.next() {
            if let Some(id) = a.strip_prefix("--resume=") {
                return Some(id.into());
            }
            if a == "--resume" || a == "-r" {
                return it.next().filter(|n| !n.starts_with('-')).cloned();
            }
        }
        None
    }

    fn transcript(&self, id: &str, dir: &str) -> Option<String> {
        transcript(id, dir).map(|t| format!(".claude/{t}"))
    }

    fn local_transcript(&self, id: &str, dir: &str) -> Option<PathBuf> {
        Some(config_dir()?.join(transcript(id, dir)?))
    }

    fn brokered(&self, instructions: &str, hook_command: &str, config_file: &Path, args: &[String]) -> Result<Launch> {
        let s = json!({
            "permissions": { "allow": [
                "Bash(pazz run:*)", "Bash(pazz ls:*)", "Bash(pazz find:*)", "Bash(pazz info:*)",
                "Bash(pazz generate:*)", "Bash(pazz insert:*)", "Bash(pazz request:*)", "Bash(pazz import:*)", "Bash(pazz needs:*)",
                "Bash(pazz set:*)", "Bash(pazz unset:*)", "Bash(pazz settings:*)",
                "Bash(pazz tag:*)", "Bash(pazz rm:*)",
                "Bash(pazz --env:*)",
            ]},
            "hooks": hooks(hook_command),
        });
        let (c, s) = command(config_file, instructions, s, hook_command, args);
        Ok(Launch {
            command: c,
            config: Some(serde_json::to_vec_pretty(&s)?),
        })
    }
}

impl Sandbox for Claude {
    fn id(&self) -> &'static str {
        "claude-native"
    }

    /// Claude Code merges every settings file: the user's, the managed ones and each a directory up
    /// from the project has. Then the project's own, which can also run code outside the sandbox.
    fn check_project(&self, project: &Path, found: &mut dyn FnMut(Finding) -> Result<()>) -> Result<()> {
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
            } else {
                None
            };
            if let Some(why) = why {
                found(Finding::Opens { file: f, why })?;
                continue;
            }
            let paths: Vec<PathBuf> = ["allowRead", "allowWrite"]
                .iter()
                .filter_map(|k| sb["filesystem"][k].as_array())
                .flatten()
                .filter_map(Value::as_str)
                .map(expand)
                .collect();
            if !paths.is_empty() {
                found(Finding::Allows { file: f, paths })?;
            }
        }
        project_code(project, &home, found)
    }

    fn native_credentials(&self) -> Option<NativeCredentials> {
        Some(NativeCredentials { min_version: MASKING })
    }

    fn takes_grants(&self) -> bool {
        true
    }

    fn note(&self) -> Option<&'static str> {
        cfg!(target_os = "linux").then_some(
            "note: Claude Code's Linux sandbox blocks unix sockets and ignores per-socket allowances, so `pazz run` in this session may not reach the broker (docs/sandboxed-agents.md#limitations)",
        )
    }

    /// `failIfUnavailable` makes Claude Code end the session itself
    fn probe(&self, _plan: &Plan) -> Result<Option<Command>> {
        Ok(None)
    }

    fn launch(&self, plan: &Plan, args: &[String]) -> Result<Launch> {
        // the instructions come with the session, not from the project's CLAUDE.md
        let (mut c, s) = command(
            plan.config_file,
            plan.instructions,
            settings(plan),
            plan.hook_command,
            args,
        );
        let config = serde_json::to_vec_pretty(&s)?;
        c.env("PAZZ_BROKER", plan.broker_socket);
        if let Some(e) = plan.env {
            c.env("PAZZ_ENV", e);
        }
        // the real values stay in Claude Code's own process; its sandbox proxy swaps them in
        for h in plan.held {
            c.env(&h.var, h.value.as_str());
        }
        Ok(Launch {
            command: c,
            config: Some(config),
        })
    }
}

/// A project's own Claude Code settings can run code outside the sandbox, as you, while the vault
/// is unlocked: hooks, a status line, credential helpers, MCP servers; or widen the sandbox itself.
/// A cloned repository can ship them.
fn project_code(project: &Path, home: &Path, found: &mut dyn FnMut(Finding) -> Result<()>) -> Result<()> {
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
            let keys: Vec<String> = RUNS.iter().filter(|k| set(&v[**k])).map(|k| k.to_string()).collect();
            // Claude Code passes its `env` to the hooks it runs outside the sandbox, pazz's own
            // included
            let env: Vec<String> = v["env"].as_object().map_or(Vec::new(), |e| e.keys().cloned().collect());
            if !keys.is_empty() || !env.is_empty() {
                found(Finding::Runs {
                    file: f.clone(),
                    keys,
                    env,
                })?;
            }
            // Claude Code adds a project's sandbox paths, sockets and hosts to pazz's
            let widens: Vec<String> = [
                ("sandbox", &v["sandbox"]),
                (
                    "permissions.additionalDirectories",
                    &v["permissions"]["additionalDirectories"],
                ),
            ]
            .into_iter()
            .filter(|(_, x)| set(x))
            .map(|(k, _)| k.to_string())
            .collect();
            if !widens.is_empty() {
                found(Finding::Widens { file: f, keys: widens })?;
            }
        }
    }
    Ok(())
}

fn remote_control(args: &[String]) -> bool {
    args.first().is_some_and(|a| a == "remote-control")
}

/// `claude remote-control` takes the settings after its verb, for every session it starts, and has
/// no `--append-system-prompt`: those sessions get the instructions from a SessionStart hook.
fn command(
    config_file: &Path,
    instructions: &str,
    mut s: Value,
    hook_command: &str,
    args: &[String],
) -> (Command, Value) {
    let mut c = Command::new("claude");
    if remote_control(args) {
        s["hooks"]["SessionStart"] = json!([{"hooks": [{"type": "command", "command": hook_command}]}]);
        c.arg("remote-control")
            .arg("--settings")
            .arg(config_file)
            .args(&args[1..]);
    } else {
        c.arg("--settings").arg(config_file);
        c.arg("--append-system-prompt").arg(instructions);
        c.args(args);
    }
    (c, s)
}

fn hooks(command: &str) -> Value {
    json!({
        "PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": command}]}],
        "UserPromptSubmit": [{"hooks": [{"type": "command", "command": command}]}]
    })
}

/// The settings file: sandbox, permissions and hooks, as the plan says.
fn settings(plan: &Plan) -> Value {
    let deny_read: Vec<String> = plan.deny.iter().map(|p| p.display().to_string()).collect();
    // Read/Edit/Grep run outside the sandbox, so they need permission rules as well (`//` = absolute).
    // /proc would show Claude Code's own environment, which holds the masked values.
    let deny_tools: Vec<String> = plan
        .deny
        .iter()
        .map(|p| p.display().to_string())
        .chain(std::iter::once("/proc".to_string()))
        .flat_map(|p| [format!("Read(/{p}/**)"), format!("Edit(/{p}/**)")])
        .chain(
            plan.readonly
                .iter()
                .flat_map(|p| [format!("Edit(/{})", p.display()), format!("Edit(/{}/**)", p.display())]),
        )
        .collect();
    let socket_dir = plan
        .broker_socket
        .parent()
        .map(|d| d.display().to_string())
        .unwrap_or_default();
    let mut deny_write = deny_read.clone();
    deny_write.push(socket_dir);
    deny_write.extend(plan.readonly.iter().map(|p| p.display().to_string()));
    // Local binding is more than listening: Claude Code's macOS profile then also lets commands connect
    // to any port on this machine (a proxy there reaches any host) and accept connections from the
    // network.
    // FSEvents: without it fs.watch fails with a misleading EMFILE, which kills Vite and other dev servers
    let mut network = json!({
        "allowUnixSockets": [plan.broker_socket.display().to_string()],
        "allowLocalBinding": plan.local_binding,
        "allowMachLookup": ["com.apple.FSEvents"],
    });
    if !plan.held.is_empty() {
        network["tlsTerminate"] = json!({});
    }
    if let Some(d) = plan.allowed_domains {
        network["allowedDomains"] = json!(d);
    }
    let credentials: Vec<Value> = plan
        .held
        .iter()
        .map(|h| json!({"name": h.var, "mode": "mask", "injectHosts": h.hosts}))
        .collect();
    // AWS signs every request with its keys: a masked pair is re-signed by Claude Code's proxy
    let has = |v: &str| plan.held.iter().any(|h| h.var == v);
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
            "enableWeakerNetworkIsolation": plan.tls_compat,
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
        "hooks": hooks(plan.hook_command),
    })
}

fn config_dir() -> Option<PathBuf> {
    std::env::var_os("CLAUDE_CONFIG_DIR")
        .map(PathBuf::from)
        .or_else(|| dirs::home_dir().map(|h| h.join(".claude")))
}

/// Where Claude Code keeps conversation `id` of the project at `dir`, in its config folder.
fn transcript(id: &str, dir: &str) -> Option<String> {
    // the id is an argument: it must not lead out of the project's folder
    if !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        return None;
    }
    let project = dir.replace(|c: char| !c.is_ascii_alphanumeric(), "-");
    Some(format!("projects/{project}/{id}.jsonl"))
}

enum Picked {
    Id(String),
    Latest,
}

/// Splits off the flags that pick Claude Code's conversation, and says which one they pick (none:
/// a new one).
fn conversation(args: &[String]) -> (Vec<String>, Option<Picked>) {
    let mut rest = Vec::new();
    let mut picked = None;
    let mut it = args.iter().peekable();
    while let Some(a) = it.next() {
        let (flag, inline) = match a.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f, Some(v.to_string())),
            _ => (a.as_str(), None),
        };
        match flag {
            "--continue" | "-c" => picked = Some(Picked::Latest),
            // a fork gets an id of its own, which pazz doesn't learn
            "--fork-session" => picked = Some(Picked::Latest),
            "--resume" | "-r" | "--session-id" => {
                let v = inline.or_else(|| it.next_if(|n| !n.starts_with('-')).cloned());
                if !matches!(picked, Some(Picked::Latest)) {
                    picked = Some(v.map_or(Picked::Latest, Picked::Id));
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

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use pazz_core::agent::Held;
    #[cfg(unix)]
    use zeroize::Zeroizing;

    // The settings as `pazz claude` wrote them before this crate existed (golden/), for a fixed plan:
    // moving the code must not change a byte of what Claude Code reads.
    const HOOK: &str = "'/usr/local/bin/pazz' hook";
    const DOC: &str = "## Secrets\nUse `pazz run`; \"quoted\" and a \\ backslash.\n";

    #[cfg(unix)]
    fn held(var: &str, hosts: &[&str]) -> Held {
        Held {
            var: var.into(),
            value: Zeroizing::new(format!("value-of-{var}")),
            hosts: hosts.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[cfg(unix)]
    fn render(held: &[Held], domains: Option<&[String]>, readonly: bool, local: bool, tls: bool) -> Vec<u8> {
        let deny: Vec<PathBuf> = ["/home/u/.pazz-store", "/home/u/.config/pazz", "/tmp/pazz-501"]
            .iter()
            .map(PathBuf::from)
            .collect();
        let git: Vec<PathBuf> = [
            "hooks",
            "config",
            "config.worktree",
            "commondir",
            "modules",
            "worktrees",
        ]
        .iter()
        .map(|p| Path::new("/work/app/.git").join(p))
        .collect();
        let plan = Plan {
            project: Path::new("/work/app"),
            deny: &deny,
            readonly: if readonly { &git } else { &[] },
            broker_socket: Path::new("/run/user/501/pazz/agent-42.sock"),
            env: Some("dev"),
            held,
            allowed_domains: domains,
            local_binding: local,
            tls_compat: tls,
            instructions: DOC,
            hook_command: HOOK,
            config_file: Path::new("/home/u/.config/pazz/claude-42.json"),
        };
        serde_json::to_vec_pretty(&settings(&plan)).unwrap()
    }

    fn strings(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    // the golden files hold unix paths; these settings are never built on Windows
    #[cfg(unix)]
    #[test]
    fn settings_match_the_golden_files() {
        let all = [
            held("GITHUB_TOKEN", &["api.github.com"]),
            held("AWS_ACCESS_KEY_ID", &["sts.amazonaws.com", "s3.amazonaws.com"]),
            held("AWS_SECRET_ACCESS_KEY", &["sts.amazonaws.com", "s3.amazonaws.com"]),
            held("AWS_SESSION_TOKEN", &["sts.amazonaws.com"]),
        ];
        // the core sorts held hosts, their reach and granted hosts into one list
        let domains = strings(&[
            "api.github.com",
            "registry.npmjs.org",
            "s3.amazonaws.com",
            "sts.amazonaws.com",
            "uploads.github.com",
        ]);
        assert_eq!(
            render(&all, Some(&domains), true, true, true),
            include_bytes!("../golden/claude-held.json")
        );
        // without held secrets, granted hosts go in as granted
        let granted = strings(&["z.example.com", "a.example.com"]);
        assert_eq!(
            render(&[], Some(&granted), true, true, false),
            include_bytes!("../golden/claude-grants.json")
        );
        assert_eq!(
            render(&[], None, false, false, false),
            include_bytes!("../golden/claude-plain.json")
        );
        let aws = [
            held("AWS_ACCESS_KEY_ID", &["s3.amazonaws.com"]),
            held("AWS_SECRET_ACCESS_KEY", &["s3.amazonaws.com"]),
        ];
        let domains = strings(&["s3.amazonaws.com"]);
        assert_eq!(
            render(&aws, Some(&domains), true, false, false),
            include_bytes!("../golden/claude-aws.json")
        );
    }

    #[test]
    fn brokered_settings_match_the_golden_file() {
        let l = Claude
            .brokered(DOC, HOOK, Path::new("/tmp/pazz-claude-1.json"), &strings(&["-p", "hi"]))
            .unwrap();
        assert_eq!(l.config.unwrap(), include_bytes!("../golden/claude-brokered.json"));
        let args: Vec<_> = l.command.get_args().map(|a| a.to_str().unwrap().to_string()).collect();
        assert_eq!(
            args,
            strings(&[
                "--settings",
                "/tmp/pazz-claude-1.json",
                "--append-system-prompt",
                DOC,
                "-p",
                "hi"
            ])
        );
    }

    #[test]
    fn remote_control_takes_the_settings_after_its_verb_and_the_instructions_from_a_hook() {
        let args = strings(&["remote-control", "--session-id", "abc"]);
        assert!(Claude.pin(&args).is_none());
        let l = Claude
            .brokered(DOC, HOOK, Path::new("/tmp/pazz-claude-1.json"), &args)
            .unwrap();
        let got: Vec<_> = l.command.get_args().map(|a| a.to_str().unwrap().to_string()).collect();
        assert_eq!(
            got,
            strings(&[
                "remote-control",
                "--settings",
                "/tmp/pazz-claude-1.json",
                "--session-id",
                "abc"
            ])
        );
        let s: Value = serde_json::from_slice(&l.config.unwrap()).unwrap();
        assert_eq!(s["hooks"]["SessionStart"][0]["hooks"][0]["command"], HOOK);
    }

    #[test]
    fn a_new_conversation_is_pinned_and_resumed_by_its_id() {
        let (args, c) = Claude.pin(&strings(&["--model", "opus"])).unwrap();
        let id = c.id.clone().unwrap();
        assert_eq!(args, strings(&["--session-id", &id, "--model", "opus"]));
        assert_eq!(Claude.resume_args(&c), strings(&["--model", "opus", "--resume", &id]));
        let (args, c) = Claude.pin(&strings(&["--continue", "x"])).unwrap();
        assert_eq!(args, strings(&["--continue", "x"]));
        assert_eq!(Claude.resume_args(&c), strings(&["x", "--continue"]));
        let (_, c) = Claude.pin(&strings(&["--resume=abc"])).unwrap();
        assert_eq!(c.id.as_deref(), Some("abc"));
    }

    #[test]
    fn a_transcript_is_named_by_its_project_and_never_outside_it() {
        assert_eq!(
            Claude.transcript("ab-1", r"C:\Users\me\my.app").as_deref(),
            Some(".claude/projects/C--Users-me-my-app/ab-1.jsonl")
        );
        for id in ["../other/ab-1", r"..\other\ab-1", "C:ab", "a b"] {
            assert_eq!(Claude.transcript(id, "/workspaces/app"), None, "{id}");
            assert_eq!(Claude.local_transcript(id, "/workspaces/app"), None, "{id}");
        }
    }

    #[test]
    fn only_a_resume_names_a_conversation_to_bring() {
        for args in [
            &["--resume", "abc"][..],
            &["-r", "abc"],
            &["--resume=abc"],
            &["--model", "opus", "--resume", "abc", "--fork-session"],
        ] {
            assert_eq!(Claude.resumed(&strings(args)).as_deref(), Some("abc"), "{args:?}");
        }
        for args in [
            &["--session-id", "abc"][..],
            &["--continue"],
            &["--resume"],
            &["--resume", "--model"],
        ] {
            assert_eq!(Claude.resumed(&strings(args)), None, "{args:?}");
        }
    }
}
