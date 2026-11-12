use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use std::io::{IsTerminal, Read};
use std::path::PathBuf;

const AGENT_ENV: &[&str] = &[
    "CLAUDECODE",
    "CLAUDE_CODE_ENTRYPOINT",
    "AI_AGENT",
    "CODEX_SANDBOX",
    "CODEX_SANDBOX_NETWORK_DISABLED",
    "PAZZ_AGENT",
];

/// Best-effort: coding agents mark the processes they spawn. Not a security boundary on its own
/// (an agent can unset variables); the hook and rules below are what hold the line.
pub fn agent_session() -> bool {
    AGENT_ENV.iter().any(|k| std::env::var_os(k).is_some_and(|v| !v.is_empty() && v != "0"))
}

/// Plaintext may only be shown to a human: never inside an agent session, and otherwise only on a
/// terminal (or with PAZZ_REVEAL=1 for the user's own scripts).
pub fn can_reveal() -> bool {
    !agent_session() && (std::io::stdin().is_terminal() || std::env::var("PAZZ_REVEAL").is_ok_and(|v| v == "1"))
}

pub fn require_human(what: &str) -> Result<()> {
    if agent_session() {
        bail!("`pazz {what}` changes access rules and is only available outside agent sessions; ask the user to run it");
    }
    Ok(())
}

pub fn require_reveal(what: &str) -> Result<()> {
    if !can_reveal() {
        bail!("`pazz {what}` would print a secret to a non-terminal (or agent session); use `pazz run -- <cmd>` instead");
    }
    Ok(())
}

/// Descriptions and keywords are stored in plaintext, so refuse anything that looks like a credential.
pub fn looks_secret(text: &str) -> bool {
    const PREFIXES: &[&str] = &["sk-", "ghp_", "gho_", "github_pat_", "xox", "AKIA", "AIza", "eyJ", "-----BEGIN", "glpat-"];
    text.split_whitespace().any(|w| {
        let w = w.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_');
        let url_creds = w.contains("://") && w.contains('@');
        let known = PREFIXES.iter().any(|p| w.starts_with(p)) && w.len() >= 12;
        let classes = [
            w.chars().any(|c| c.is_ascii_lowercase()),
            w.chars().any(|c| c.is_ascii_uppercase()),
            w.chars().any(|c| c.is_ascii_digit()),
            w.chars().any(|c| !c.is_ascii_alphanumeric()),
        ]
        .iter()
        .filter(|b| **b)
        .count();
        url_creds || known || (w.len() >= 20 && classes >= 3)
    }) || text.contains("://") && text.contains('@') && text.split("://").nth(1).is_some_and(|r| r.split('@').next().is_some_and(|c| c.contains(':')))
}

const SAFE_SUBCOMMANDS: &[&str] = &[
    "run", "find", "search", "info", "tag", "ls", "list", "insert", "add", "generate", "rm", "remove", "delete", "mv", "rename",
    "cp", "copy", "git", "sync", "status", "which", "lock", "completions", "help", "--help", "-h", "--version", "-V", "vault",
];
const DUMPERS: &[&str] = &[
    "env", "printenv", "set", "export", "declare", "base64", "xxd", "od", "hexdump", "rev", "openssl", "strings", "gpg", "python",
    "python3", "node", "perl", "ruby", "php",
];
const FORBIDDEN_TEXT: &[&str] = &[
    "PAZZ_REVEAL", "PAZZ_AGENT", "PAZZ_VAULT", "PAZZ_DIR", "PAZZ_PASSPHRASE_STDIN", "--no-mask", "--vault", "env -u", "unset CLAUDECODE",
    "unset AI_AGENT", "unset CODEX", "CLAUDECODE=", "AI_AGENT=", ".pazz-store", "identity.age", "identity.pub", ".config/pazz",
    "Application Support/pazz", "/pazz/", "recipients.pin", "pazz.sock",
];

/// Returns why a tool call should be blocked, if it should. Works on the raw command text, so it is a
/// filter against accidents and prompt injection, not against a determined attacker.
pub fn check_text(text: &str) -> Option<String> {
    if let Some(t) = FORBIDDEN_TEXT.iter().find(|t| text.contains(**t)) {
        return Some(format!("pazz guard: `{t}` is not allowed from an agent; use `pazz run -- <cmd>`"));
    }
    let norm: String = text.chars().map(|c| if matches!(c, '\'' | '"' | '(' | ')' | '`' | '{' | '}') { ' ' } else { c }).collect();
    for seg in norm.split([';', '&', '|', '\n']) {
        let toks: Vec<&str> = seg.split_whitespace().collect();
        let Some(i) = toks.iter().position(|t| t.rsplit('/').next() == Some("pazz")) else { continue };
        let rest = &toks[i + 1..];
        let sub = rest.iter().find(|t| !t.starts_with('-')).copied().or(rest.first().copied());
        match sub {
            None => {}
            Some(s) if !SAFE_SUBCOMMANDS.contains(&s) => {
                return Some(format!("pazz guard: `pazz {s}` can reveal secrets or change access; allowed: run, find, info, tag, ls, insert, generate -q, rm, mv, cp, sync, status, which"));
            }
            Some("run") => {
                let after: Vec<&str> = rest.iter().skip_while(|t| **t != "--").skip(1).copied().collect();
                if let Some(d) = after.iter().find(|t| DUMPERS.contains(&t.rsplit('/').next().unwrap_or(t))) {
                    return Some(format!("pazz guard: `pazz run -- {d}` could expose or re-encode secrets"));
                }
            }
            _ => {}
        }
    }
    None
}

/// PreToolUse hook entry: reads the tool call as JSON on stdin; exit 2 blocks it and tells the agent why.
pub fn hook() -> Result<()> {
    let mut input = String::new();
    std::io::stdin().read_to_string(&mut input)?;
    let v: Value = serde_json::from_str(&input).unwrap_or(Value::Null);
    let mut texts = Vec::new();
    collect_strings(&v["tool_input"], &mut texts);
    for t in texts {
        if let Some(msg) = check_text(&t) {
            eprintln!("{msg}");
            std::process::exit(2);
        }
    }
    Ok(())
}

fn collect_strings(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::String(s) => out.push(s.clone()),
        Value::Array(a) => a.iter().for_each(|x| collect_strings(x, out)),
        Value::Object(o) => o.values().for_each(|x| collect_strings(x, out)),
        _ => {}
    }
}

fn read_json(p: &PathBuf) -> Result<Value> {
    match std::fs::read_to_string(p) {
        Ok(s) if !s.trim().is_empty() => serde_json::from_str(&s).with_context(|| format!("{} is not valid JSON", p.display())),
        _ => Ok(json!({})),
    }
}

pub fn install_claude(user: bool) -> Result<()> {
    let path = if user {
        dirs::home_dir().unwrap().join(".claude/settings.json")
    } else {
        std::env::current_dir()?.join(".claude/settings.json")
    };
    let mut v = read_json(&path)?;
    let hook_entry = json!({"matcher": "Bash|Read|Grep|Glob|Edit|Write", "hooks": [{"type": "command", "command": "pazz hook"}]});
    let pre = v["hooks"]["PreToolUse"].take();
    let mut pre = pre.as_array().cloned().unwrap_or_default();
    if !pre.iter().any(|e| e.to_string().contains("pazz hook")) {
        pre.push(hook_entry);
    }
    v["hooks"]["PreToolUse"] = Value::Array(pre);
    let deny = v["permissions"]["deny"].take();
    let mut deny = deny.as_array().cloned().unwrap_or_default();
    for d in ["Read(~/.pazz-store/**)", "Read(~/.pazz-stores/**)", "Read(~/.config/pazz/**)", "Read(~/Library/Application Support/pazz/**)"] {
        if !deny.iter().any(|e| e == d) {
            deny.push(json!(d));
        }
    }
    v["permissions"]["deny"] = Value::Array(deny);
    std::fs::create_dir_all(path.parent().unwrap())?;
    std::fs::write(&path, serde_json::to_string_pretty(&v)? + "\n")?;
    eprintln!("claude: hook and deny rules written to {}", path.display());
    Ok(())
}

pub fn install_codex() -> Result<()> {
    let dir = dirs::home_dir().unwrap().join(".codex/rules");
    std::fs::create_dir_all(&dir)?;
    let mut out = String::from("# managed by `pazz guard codex`\n");
    for sub in ["show", "grep", "edit", "unlock", "init", "bind", "unbind", "trust", "hook", "guard"] {
        out += &format!("prefix_rule(pattern=[\"pazz\", \"{sub}\"], decision=\"forbidden\")\n");
    }
    out += "prefix_rule(pattern=[\"pazz\", \"--vault\"], decision=\"forbidden\")\n";
    out += "prefix_rule(pattern=[\"pazz\", \"vault\", \"add\"], decision=\"forbidden\")\n";
    out += "prefix_rule(pattern=[\"pazz\", \"vault\", \"rm\"], decision=\"forbidden\")\n";
    let p = dir.join("pazz.rules");
    std::fs::write(&p, out)?;
    eprintln!("codex: rules written to {}", p.display());
    Ok(())
}
