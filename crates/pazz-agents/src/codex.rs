//! Codex: the agent adapter and its native sandbox, which share one list of `-c` overrides (a
//! permissions profile, the commands' environment, instructions and hooks). Everything here renders
//! what pazz decided or reports what Codex's own files say; whether a session may start is pazz's
//! call.
use anyhow::{Context, Result};
use pazz_core::agent::{Agent, Finding, Launch, NativeCredentials, Plan, Sandbox};
use std::path::Path;
use std::process::Command;

pub struct Codex;

/// Subcommands whose own `-c` would make Codex drop every top-level one (seen in 0.159), so the
/// overrides go after the subcommand, where they merge with the user's.
const SUBCOMMANDS: &[&str] = &["exec", "e", "review", "resume", "fork"];

impl Agent for Codex {
    fn name(&self) -> &'static str {
        "codex"
    }

    fn product(&self) -> &'static str {
        "Codex"
    }

    fn program(&self) -> &'static str {
        "codex"
    }

    fn session_markers(&self) -> &'static [&'static str] {
        &["CODEX_SANDBOX", "CODEX_SANDBOX_NETWORK_DISABLED"]
    }

    fn transcript_dirs(&self) -> &'static [&'static str] {
        &[".codex/sessions"]
    }

    fn refused_flags(&self) -> &'static [&'static str] {
        &[
            "--yolo",
            "--dangerously-bypass-approvals-and-sandbox",
            // hooks run outside the sandbox; untrusted ones (e.g. a cloned project's) must stay off
            "--dangerously-bypass-hook-trust",
            "-s",
            "--sandbox",
            "-p",
            "--profile",
            // both make another directory a writable workspace root
            "--add-dir",
            "-C",
            "--cd",
        ]
    }

    fn refused_value(&self, flag: &str, value: &str) -> Option<String> {
        if flag != "-c" && flag != "--config" {
            return None;
        }
        let key = value.split('=').next().unwrap_or("").trim();
        [
            "sandbox",
            "default_permissions",
            "permissions",
            "shell_environment_policy",
            "hooks",
            // `--profile` by another name; Codex 0.159 rejects it, earlier versions honour it
            "profile",
            "profiles",
        ]
        .iter()
        .any(|k| key == *k || key.starts_with(&format!("{k}.")) || key.starts_with(&format!("{k}_")))
        .then(|| format!("`-c {key}=…` would change the sandbox pazz sets up; start the agent without it"))
    }

    fn brokered(&self, instructions: &str, hook_command: &str, _config_file: &Path, args: &[String]) -> Result<Launch> {
        Ok(Launch {
            command: command(args, guidance(instructions, hook_command)),
            config: None,
        })
    }
}

impl Sandbox for Codex {
    fn id(&self) -> &'static str {
        "codex-native"
    }

    /// Codex loads a trusted project's `.codex/config.toml` too: MCP servers and hooks it runs outside
    /// the sandbox, and sandbox and permission settings that can add to the profile pazz passes.
    fn check_project(&self, project: &Path, found: &mut dyn FnMut(Finding) -> Result<()>) -> Result<()> {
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
            let keys: Vec<String> = KEYS
                .iter()
                .filter(|k| v.contains_key(**k))
                .map(|k| k.to_string())
                .collect();
            if !keys.is_empty() {
                found(Finding::RunsOrWidens { file: f, keys })?;
            }
        }
        Ok(())
    }

    fn native_credentials(&self) -> Option<NativeCredentials> {
        None
    }

    fn takes_grants(&self) -> bool {
        false
    }

    fn note(&self) -> Option<&'static str> {
        None
    }

    fn launch(&self, plan: &Plan, args: &[String]) -> Result<Launch> {
        Ok(Launch {
            command: command(args, local_overrides(plan)),
            config: None,
        })
    }

    /// Codex has no counterpart to `failIfUnavailable` (0.159), so `codex sandbox` runs a command
    /// under the same overrides first, which must fail to read a denied path that exists.
    fn probe(&self, plan: &Plan) -> Result<Option<Command>> {
        let denied = plan
            .deny
            .iter()
            .find(|p| p.exists())
            .context("none of the paths the sandbox denies exist to check it with")?;
        let mut c = Command::new("codex");
        c.arg("sandbox")
            .args(local_overrides(plan))
            .args(["--", "/bin/sh", "-c", PROBE, "sh"])
            .arg(denied)
            .current_dir(plan.project);
        Ok(Some(c))
    }
}

/// Exits 0 only when `$1` can't be read.
const PROBE: &str = r#"if [ -d "$1" ]; then ls -- "$1"; else cat -- "$1"; fi >/dev/null 2>&1 && exit 3; exit 0"#;

fn local_overrides(plan: &Plan) -> Vec<String> {
    let tmp: Vec<String> = ["/tmp", "/private/tmp"]
        .into_iter()
        .map(String::from)
        .chain(std::env::var("TMPDIR").ok())
        .collect();
    // On macOS denying the socket's directory stops listing it, and connecting still works;
    // Linux's sandbox refuses connecting to a socket in a denied directory
    let socket_dir = if cfg!(target_os = "macos") { "deny" } else { "read" };
    overrides(plan, &tmp, socket_dir)
}

/// `codex [subcommand] -c … [args]`
fn command(args: &[String], overrides: Vec<String>) -> Command {
    let mut c = Command::new("codex");
    let sub = args.first().filter(|a| SUBCOMMANDS.contains(&a.as_str()));
    c.args(sub);
    c.args(overrides);
    c.args(&args[sub.map_or(0, |_| 1)..]);
    c
}

fn toml_str(s: &str) -> String {
    format!(
        "\"{}\"",
        s.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n")
    )
}

fn flags(overrides: Vec<String>) -> Vec<String> {
    overrides.into_iter().flat_map(|c| ["-c".to_string(), c]).collect()
}

/// Instructions and hooks, as `-c` overrides.
fn guidance(instructions: &str, hook_command: &str) -> Vec<String> {
    flags(guidance_overrides(instructions, hook_command))
}

fn guidance_overrides(instructions: &str, hook_command: &str) -> Vec<String> {
    vec![
        format!("developer_instructions={}", toml_str(instructions)),
        format!(
            "hooks.PreToolUse=[{{matcher=\"*\", hooks=[{{type=\"command\", command={}}}]}}]",
            toml_str(hook_command)
        ),
        format!(
            "hooks.UserPromptSubmit=[{{hooks=[{{type=\"command\", command={}}}]}}]",
            toml_str(hook_command)
        ),
    ]
}

/// The permissions profile, the commands' environment, instructions and hooks. `tmp` are the
/// temporary directories commands may write to, `socket_dir` the access to the broker socket's
/// directory.
fn overrides(plan: &Plan, tmp: &[String], socket_dir: &str) -> Vec<String> {
    let mut fs = vec![
        format!("{}=\"read\"", toml_str("/")),
        format!("{}=\"write\"", toml_str(":workspace_roots")),
        format!("{}=\"write\"", toml_str(&plan.project.display().to_string())),
    ];
    for t in tmp {
        fs.push(format!("{}=\"write\"", toml_str(t.trim_end_matches('/'))));
    }
    for p in plan.deny {
        fs.push(format!("{}=\"deny\"", toml_str(&p.display().to_string())));
    }
    // all of `.git` where any of it must not be written, so renaming it away and putting another in
    // its place fails too. Codex's own default is the same, so commits happen outside the session
    // either way
    let dotgit = plan.project.join(".git");
    if plan.readonly.iter().any(|p| p.starts_with(&dotgit)) {
        fs.push(format!("{}=\"read\"", toml_str(&dotgit.display().to_string())));
    }
    for p in plan.readonly.iter().filter(|p| !p.starts_with(&dotgit)) {
        fs.push(format!("{}=\"read\"", toml_str(&p.display().to_string())));
    }
    // the broker socket's directory: no replacing sockets
    if let Some(d) = plan.broker_socket.parent() {
        fs.push(format!("{}=\"{socket_dir}\"", toml_str(&d.display().to_string())));
    }
    let mut set = vec![format!(
        "PAZZ_BROKER={}",
        toml_str(&plan.broker_socket.display().to_string())
    )];
    if let Some(e) = plan.env {
        set.push(format!("PAZZ_ENV={}", toml_str(e)));
    }
    let mut all = vec![
        "default_permissions=\"pazz\"".to_string(),
        format!("permissions.pazz.filesystem={{{}}}", fs.join(", ")),
        // Codex only lets sandboxed commands reach a unix socket (the broker) with networking on
        "permissions.pazz.network.enabled=true".to_string(),
        format!("shell_environment_policy.set={{{}}}", set.join(", ")),
        "shell_environment_policy.ignore_default_excludes=false".to_string(),
    ];
    all.extend(guidance_overrides(plan.instructions, plan.hook_command));
    flags(all)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::path::PathBuf;

    // The overrides as `pazz codex` passed them before this crate existed (golden/), for a fixed
    // plan: moving the code must not change a byte of what Codex reads.
    const HOOK: &str = "'/usr/local/bin/pazz' hook";
    const DOC: &str = "## Secrets\nUse `pazz run`; \"quoted\" and a \\ backslash.\n";

    fn strings(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    fn lines(v: Vec<String>) -> String {
        v.join("\n") + "\n"
    }

    #[cfg(unix)]
    fn render(project: &str, env: Option<&str>, readonly: &[PathBuf], socket_dir: &str) -> String {
        let deny: Vec<PathBuf> = ["/home/u/.pazz-store", "/home/u/.config/pazz", "/tmp/pazz-501"]
            .iter()
            .map(PathBuf::from)
            .collect();
        let plan = Plan {
            project: Path::new(project),
            deny: &deny,
            readonly,
            broker_socket: Path::new("/run/user/501/pazz/agent-42.sock"),
            env,
            held: &[],
            allowed_domains: None,
            local_binding: false,
            tls_compat: false,
            instructions: DOC,
            hook_command: HOOK,
            config_file: Path::new("/unused"),
        };
        let tmp = strings(&["/tmp", "/private/tmp", "/var/folders/xx/T/"]);
        lines(overrides(&plan, &tmp, socket_dir))
    }

    // the golden files hold unix paths; these settings are never built on Windows
    #[cfg(unix)]
    #[test]
    fn overrides_match_the_golden_files() {
        let git = [PathBuf::from("/work/app/.git/hooks")];
        assert_eq!(
            render("/work/app", Some("dev"), &git, "deny"),
            include_str!("../golden/codex-dev.txt")
        );
        assert_eq!(
            render("/work/app2", None, &[], "deny"),
            include_str!("../golden/codex-plain.txt")
        );
        // Linux: the socket's directory stays readable, or connecting to the socket fails
        assert_eq!(
            render("/work/app2", None, &[], "read"),
            include_str!("../golden/codex-plain.txt")
                .replace(r#""/run/user/501/pazz"="deny""#, r#""/run/user/501/pazz"="read""#)
        );
    }

    #[test]
    fn brokered_overrides_match_the_golden_file() {
        let l = Codex
            .brokered(DOC, HOOK, Path::new("/unused"), &strings(&["exec", "hi"]))
            .unwrap();
        let args: Vec<String> = l.command.get_args().map(|a| a.to_str().unwrap().to_string()).collect();
        assert_eq!(args[0], "exec");
        assert_eq!(args.last().unwrap(), "hi");
        assert_eq!(
            lines(args[1..args.len() - 1].to_vec()),
            include_str!("../golden/codex-brokered.txt")
        );
        assert!(l.config.is_none());
    }

    #[test]
    fn overrides_go_after_a_subcommand() {
        let c = command(&strings(&["resume", "--last"]), strings(&["-c", "x=1"]));
        let args: Vec<_> = c.get_args().map(|a| a.to_str().unwrap()).collect();
        assert_eq!(args, ["resume", "-c", "x=1", "--last"]);
        let c = command(&strings(&["hello"]), strings(&["-c", "x=1"]));
        let args: Vec<_> = c.get_args().map(|a| a.to_str().unwrap()).collect();
        assert_eq!(args, ["-c", "x=1", "hello"]);
    }
}
