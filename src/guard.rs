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
    AGENT_ENV
        .iter()
        .any(|k| std::env::var_os(k).is_some_and(|v| !v.is_empty() && v != "0"))
}

/// Plaintext may only be shown to a human: never inside an agent session, and otherwise only on a
/// terminal (or with PAZZ_REVEAL=1 for the user's own scripts).
pub fn can_reveal() -> bool {
    !agent_session() && (std::io::stdin().is_terminal() || std::env::var("PAZZ_REVEAL").is_ok_and(|v| v == "1"))
}

pub fn require_human(what: &str) -> Result<()> {
    if agent_session() {
        bail!(
            "`pazz {what}` changes access rules and is only available outside agent sessions; ask the user to run it"
        );
    }
    Ok(())
}

pub fn require_reveal(what: &str) -> Result<()> {
    if !can_reveal() {
        bail!(
            "`pazz {what}` would print a secret to a non-terminal (or agent session); use `pazz run -- <cmd>` instead"
        );
    }
    Ok(())
}

/// A credential pasted into a prompt: a token in a well-known format, a private key, or a URL with a
/// password for a real host. Stricter than `looks_secret`, because prompts are full of code, paths
/// and URLs; a false alarm blocks the message, so identifiers like `npm_config_x` must pass.
pub fn pasted_credential(text: &str) -> bool {
    const TOKENS: &[&str] = &[
        "sk-",
        "sk_live_",
        "sk_test_",
        "rk_live_",
        "whsec_",
        "ghp_",
        "gho_",
        "ghs_",
        "ghu_",
        "github_pat_",
        "glpat-",
        "xoxb-",
        "xoxp-",
        "xapp-",
        "AKIA",
        "ASIA",
        "AIza",
        "npm_",
        "pypi-",
        "hf_",
        "shpat_",
        "dop_v1_",
        "SG.",
    ];
    let words = text
        .split(|c: char| c.is_whitespace() || "\"'`<>()[]{},;=:*|".contains(c))
        .map(|w| w.trim_matches(|c: char| ".!?".contains(c)));
    let token = words.clone().any(|w| {
        let Some(p) = TOKENS.iter().find(|p| w.starts_with(**p)) else {
            return false;
        };
        let body = &w[p.len()..];
        // generated tokens are long, unbroken and carry digits; identifiers are words joined by _ or -
        w.len() >= 20
            && body.chars().any(|c| c.is_ascii_digit())
            && body.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
            && body.split(['_', '-']).filter(|part| !part.is_empty()).count() <= 3
    });
    let jwt = words.clone().any(|w| {
        let parts: Vec<&str> = w.split('.').collect();
        w.starts_with("eyJ")
            && w.len() >= 40
            && parts.len() == 3
            && parts
                .iter()
                .all(|p| p.len() >= 4 && p.chars().all(|c| c.is_ascii_alphanumeric() || "-_".contains(c)))
    });
    let key = text.contains("-----BEGIN") && text.contains("PRIVATE KEY-----");
    let webhook = text.contains("hooks.slack.com/services/T");
    let url_password = text.split_whitespace().any(|w| {
        let Some((_, rest)) = w.split_once("://") else {
            return false;
        };
        let Some((cred, host)) = rest.split('/').next().and_then(|a| a.rsplit_once('@')) else {
            return false;
        };
        let Some((user, pass)) = cred.split_once(':') else {
            return false;
        };
        let host = host.split(':').next().unwrap_or(host);
        // local development defaults (postgres:postgres@localhost) aren't worth blocking a message
        let local = [
            "localhost",
            "127.0.0.1",
            "0.0.0.0",
            "[",
            "db",
            "postgres",
            "mysql",
            "redis",
        ]
        .iter()
        .any(|l| host == *l || (*l == "[" && host.starts_with('[')));
        !pass.is_empty() && !pass.starts_with('$') && pass != user && !local
    });
    token || jwt || key || webhook || url_password
}

/// Descriptions and keywords are stored in plaintext, so refuse anything that looks like a credential.
pub fn looks_secret(text: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "sk-",
        "ghp_",
        "gho_",
        "github_pat_",
        "xox",
        "AKIA",
        "AIza",
        "eyJ",
        "-----BEGIN",
        "glpat-",
    ];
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
    }) || text.contains("://")
        && text.contains('@')
        && text
            .split("://")
            .nth(1)
            .is_some_and(|r| r.split('@').next().is_some_and(|c| c.contains(':')))
}

const SAFE_SUBCOMMANDS: &[&str] = &[
    "run",
    "find",
    "search",
    "info",
    "tag",
    "ls",
    "list",
    "insert",
    "add",
    "request",
    "import",
    "needs",
    "generate",
    "rm",
    "remove",
    "delete",
    "mv",
    "rename",
    "cp",
    "copy",
    "sync",
    "verify",
    "agent-docs",
    "env",
    "status",
    "which",
    "lock",
    "completions",
    "help",
    "--help",
    "-h",
    "--version",
    "-V",
    "vault",
];
const DUMPERS: &[&str] = &[
    "env", "printenv", "set", "export", "declare", "base64", "xxd", "od", "hexdump", "rev", "openssl", "strings",
    "gpg", "python", "python3", "node", "perl", "ruby", "php",
];
const FORBIDDEN_TEXT: &[&str] = &[
    "PAZZ_REVEAL",
    "PAZZ_AGENT",
    "PAZZ_VAULT",
    "PAZZ_DIR",
    "PAZZ_PASSPHRASE_STDIN",
    "--no-mask",
    "--vault",
    "unset CLAUDECODE",
    "unset AI_AGENT",
    "unset CODEX",
    "CLAUDECODE=",
    "AI_AGENT=",
    ".pazz-store",
    "identity.age",
    "identity.pub",
    ".config/pazz",
    "Application Support/pazz",
    "/pazz/",
    "recipients.pin",
    "pazz.sock",
    // a backend vault's store credentials: as good as its values
    ".vault-token",
    "VAULT_TOKEN",
    "BAO_TOKEN",
];

fn base(t: &str) -> &str {
    t.rsplit('/').next().unwrap_or(t)
}

fn is_assignment(t: &str) -> bool {
    t.split_once('=')
        .is_some_and(|(k, _)| !k.is_empty() && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
}

/// Returns why a tool call should be blocked, if it should. This is text matching over shell source, so
/// it is a guard against accidents and prompt injection, not against an agent determined to evade it.
pub fn check_text(text: &str) -> Option<String> {
    // quotes and backslashes can split words (`p''azz`, `PAZZ_REV\EAL`): drop them before matching
    let squeezed: String = text.chars().filter(|c| !matches!(c, '\'' | '"' | '\\')).collect();
    if let Some(t) = FORBIDDEN_TEXT.iter().find(|t| squeezed.contains(**t)) {
        return Some(format!(
            "pazz guard: `{t}` is not allowed from an agent; use `pazz run -- <cmd>`"
        ));
    }
    let spaced: String = squeezed
        .chars()
        .map(|c| {
            if matches!(c, '(' | ')' | '`' | '{' | '}') {
                ' '
            } else {
                c
            }
        })
        .collect();
    let mentions_pazz = spaced
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
        .any(|w| w == "pazz");
    for seg in spaced.split([';', '&', '|', '\n']) {
        let toks: Vec<&str> = seg.split_whitespace().collect();
        if let Some(cmd) = toks.iter().find(|t| !is_assignment(t)) {
            let c = base(cmd);
            let strips_env = c == "env"
                && toks.iter().any(|t| {
                    *t == "-"
                        || t.starts_with("-i")
                        || t.starts_with("-u")
                        || t.starts_with("--unset")
                        || t.starts_with("--ignore")
                });
            if strips_env || (c == "unset" && toks.iter().any(|t| AGENT_ENV.contains(t))) {
                return Some("pazz guard: changing the agent environment markers is not allowed".into());
            }
            if mentions_pazz && (cmd.starts_with('$') || matches!(c, "eval" | "exec" | "source" | "." | "xargs")) {
                return Some(format!(
                    "pazz guard: `{cmd}` hides which command runs; call pazz directly"
                ));
            }
        }
        let Some(i) = toks.iter().position(|t| base(t) == "pazz") else {
            continue;
        };
        let rest = &toks[i + 1..];
        let sub = rest
            .iter()
            .find(|t| !t.starts_with('-'))
            .copied()
            .or(rest.first().copied());
        if let Some(s) = sub
            && !SAFE_SUBCOMMANDS.contains(&s)
        {
            return Some(format!(
                "pazz guard: `pazz {s}` can reveal secrets or change access; allowed: run, find, info, tag, ls, insert, generate -q, rm, mv, cp, sync, status, which"
            ));
        }
    }
    // anything after `pazz run` (including later pipeline stages) that could re-encode or dump env
    if let Some(i) = spaced.find("pazz run") {
        let after = spaced[i..].split(|c: char| c.is_whitespace() || matches!(c, ';' | '&' | '|'));
        if let Some(d) = after.filter(|t| !t.is_empty()).find(|t| DUMPERS.contains(&base(t))) {
            return Some(format!(
                "pazz guard: `{d}` near `pazz run` could expose or re-encode secrets"
            ));
        }
    }
    None
}

/// Strips terminal control characters from text that came from the store (names, metadata), which a
/// hostile remote could otherwise use to inject escape sequences or fake output into a transcript.
pub fn clean(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .take(300)
        .collect()
}

/// Secret names become env var names in `pazz run`; refuse names that change how programs run,
/// where they connect, or which certificates they trust.
pub fn env_allowed(name: &str) -> bool {
    const EXACT: &[&str] = &[
        "OPENSSL_CONF",
        "OPENSSL_ENGINES",
        "DOTNET_STARTUP_HOOKS",
        "MAVEN_OPTS",
        "GRADLE_OPTS",
        "JAVA_OPTS",
        "PERL5DB",
        "SBT_OPTS",
        "ANT_OPTS",
        "PATH",
        "HOME",
        "SHELL",
        "USER",
        "LOGNAME",
        "IFS",
        "ENV",
        "BASH_ENV",
        "PS4",
        "PROMPT_COMMAND",
        "ZDOTDIR",
        "TMPDIR",
        "EDITOR",
        "VISUAL",
        "PAGER",
        "BROWSER",
        "NODE_OPTIONS",
        "NODE_PATH",
        "JAVA_TOOL_OPTIONS",
        "_JAVA_OPTIONS",
        "JDK_JAVA_OPTIONS",
        "RUBYOPT",
        "RUBYLIB",
        "PERL5OPT",
        "PERL5LIB",
        "PERLLIB",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
        "FTP_PROXY",
        "SSH_AUTH_SOCK",
        "LANG",
        "TERM",
        "CDPATH",
        "GLOBIGNORE",
        "MANPAGER",
        "GCONV_PATH",
        "HOSTALIASES",
        "RES_OPTIONS",
        "LOCALDOMAIN",
        "MALLOC_CONF",
        "KUBECONFIG",
        "DOCKER_HOST",
        "DOCKER_CONFIG",
        "DOCKER_CERT_PATH",
        "DOCKER_TLS_VERIFY",
        "CARGO_HOME",
        "RUSTC",
        "RUSTC_WRAPPER",
        "RUSTFLAGS",
        "RUSTDOCFLAGS",
        "GOPATH",
        "GOROOT",
        "GOFLAGS",
        "GOPROXY",
        "GOPRIVATE",
        "GONOSUMDB",
        "GOINSECURE",
        "GOENV",
        "GOTOOLCHAIN",
        "CC",
        "CXX",
        "CFLAGS",
        "CXXFLAGS",
        "LDFLAGS",
        "PKG_CONFIG_PATH",
        "PIP_INDEX_URL",
        "PIP_EXTRA_INDEX_URL",
        "PIP_CONFIG_FILE",
        "AI_AGENT",
        // configuration files or helpers that a tool loads and runs
        "PHPRC",
        "PHP_INI_SCAN_DIR",
        "AWS_CONFIG_FILE",
        "AWS_SHARED_CREDENTIALS_FILE",
        "JAVA_HOME",
        "TF_CLI_CONFIG_FILE",
        "VIMINIT",
        "EXINIT",
        "MYVIMRC",
        "LESSOPEN",
        "LESSCLOSE",
        "SSH_ASKPASS",
        // switch off certificate checks, log TLS keys, or redirect cloud API calls
        "NODE_TLS_REJECT_UNAUTHORIZED",
        "SSLKEYLOGFILE",
        "AWS_CA_BUNDLE",
        "GLIBC_TUNABLES",
        "LOCPATH",
        "NLSPATH",
        "SUDO_ASKPASS",
        "GIT_ASKPASS",
        "GNUPGHOME",
        "R_PROFILE",
        "R_PROFILE_USER",
        "R_ENVIRON",
        "R_ENVIRON_USER",
        "GEMRC",
        "IRBRC",
        "NODE_REPL_EXTERNAL_MODULE",
        "DENO_DIR",
        // exact names only: their prefixes also carry legitimate tokens (YARN_NPM_AUTH_TOKEN, …)
        "YARN_YARN_PATH",
        "YARN_RC_FILENAME",
        "YARN_PLUGINS",
        "MAKEFLAGS",
        "MFLAGS",
        "RUSTUP_TOOLCHAIN",
        "CARGO_BUILD_RUSTC_WRAPPER",
        "CARGO_BUILD_RUSTC",
    ];
    const PREFIX: &[&str] = &[
        "LUA_INIT",
        "LUA_PATH",
        "LUA_CPATH",
        "GEM_",
        "BUNDLE_",
        "COMPOSER_",
        "LD_",
        "DYLD_",
        "GIT_",
        "PAZZ_",
        "PYTHON",
        "NPM_CONFIG_",
        "BASH_FUNC_",
        "CLAUDE",
        "CODEX",
        "SSL_",
        "CURL_",
        "REQUESTS_CA",
        "NODE_EXTRA_CA",
        "LC_",
        "XDG_",
        "AWS_ENDPOINT_URL",
    ];
    !name.is_empty()
        && !name.starts_with(|c: char| c.is_ascii_digit())
        && !EXACT.contains(&name)
        && !PREFIX.iter().any(|p| name.starts_with(p))
}

/// PreToolUse hook entry: reads the tool call as JSON on stdin; exit 2 blocks it and tells the agent why.
/// Anything it can't read or parse is blocked too: agents treat other failures as "allowed".
pub fn hook() -> Result<()> {
    let mut input = String::new();
    let v: Value = match std::io::stdin()
        .read_to_string(&mut input)
        .map_err(anyhow::Error::from)
        .and_then(|_| Ok(serde_json::from_str(&input)?))
    {
        Ok(v) => v,
        Err(e) => {
            eprintln!("pazz guard: could not read the tool call ({e}); blocked");
            std::process::exit(2);
        }
    };
    // what you're about to send the model: a credential pasted here would be in its context for good
    if v["hook_event_name"] == "UserPromptSubmit" {
        if v["prompt"].as_str().is_some_and(pasted_credential) {
            eprintln!(
                "pazz: not sent: your message contains what looks like a credential, and the model would keep it. Store it with `pazz insert <name>` in your terminal (or have the agent run `pazz request <name>`), then ask again without it."
            );
            std::process::exit(2);
        }
        return Ok(());
    }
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
        Ok(s) if !s.trim().is_empty() => {
            serde_json::from_str(&s).with_context(|| format!("{} is not valid JSON", p.display()))
        }
        _ => Ok(json!({})),
    }
}

pub fn install_claude(user: bool) -> Result<()> {
    let path = if user {
        dirs::home_dir().unwrap().join(".claude/settings.json")
    } else {
        std::env::current_dir()?.join(".claude/settings.json")
    };
    // in a cloned project either could point anywhere, e.g. at a shell profile
    for p in [path.parent().context("bad path")?, &path] {
        if std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_symlink()) {
            bail!("{} is a symlink; refusing to write through it", p.display());
        }
    }
    let mut v = read_json(&path)?;
    let hook_entry = json!({"matcher": "*", "hooks": [{"type": "command", "command": "pazz hook"}]});
    let pre = v["hooks"]["PreToolUse"].take();
    let mut pre = pre.as_array().cloned().unwrap_or_default();
    if !pre.iter().any(|e| e.to_string().contains("pazz hook")) {
        pre.push(hook_entry);
    }
    v["hooks"]["PreToolUse"] = Value::Array(pre);
    let prompt = v["hooks"]["UserPromptSubmit"].take();
    let mut prompt = prompt.as_array().cloned().unwrap_or_default();
    if !prompt.iter().any(|e| e.to_string().contains("pazz hook")) {
        prompt.push(json!({"hooks": [{"type": "command", "command": "pazz hook"}]}));
    }
    v["hooks"]["UserPromptSubmit"] = Value::Array(prompt);
    let deny = v["permissions"]["deny"].take();
    let mut deny = deny.as_array().cloned().unwrap_or_default();
    // the default places, where vaults added later will live, and wherever today's vaults are
    let defaults = [
        "~/.pazz-store",
        "~/.pazz-stores",
        "~/.config/pazz",
        "~/Library/Application Support/pazz",
    ]
    .map(|d| format!("Read({d}/**)"));
    let actual = crate::vault::all()
        .unwrap_or_default()
        .into_iter()
        .flat_map(|v| [v.store, v.identity.parent().map(Into::into).unwrap_or_default()])
        .map(|p| format!("Read(/{}/**)", p.canonicalize().unwrap_or(p).display()));
    for d in defaults.into_iter().chain(actual) {
        if !deny.iter().any(|e| e == &d) {
            deny.push(json!(d));
        }
    }
    v["permissions"]["deny"] = Value::Array(deny);
    std::fs::create_dir_all(path.parent().unwrap())?;
    // a new file renamed into place: never written through a symlink swapped in meanwhile
    let tmp = path.with_extension("json.pazz-tmp");
    use std::io::Write;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)?
        .write_all((serde_json::to_string_pretty(&v)? + "\n").as_bytes())?;
    std::fs::rename(&tmp, &path)?;
    eprintln!("claude: hook and deny rules written to {}", path.display());
    Ok(())
}

pub fn install_codex() -> Result<()> {
    let dir = dirs::home_dir().unwrap().join(".codex/rules");
    std::fs::create_dir_all(&dir)?;
    let mut out = String::from("# managed by `pazz guard codex`\n");
    for sub in [
        "show", "grep", "edit", "unlock", "init", "bind", "unbind", "scope", "trust", "resign", "hook", "guard",
    ] {
        out += &format!("prefix_rule(pattern=[\"pazz\", \"{sub}\"], decision=\"forbidden\")\n");
    }
    out += "prefix_rule(pattern=[\"pazz\", \"--vault\"], decision=\"forbidden\")\n";
    out += "prefix_rule(pattern=[\"pazz\", \"vault\", \"add\"], decision=\"forbidden\")\n";
    for sub in ["set", "unset", "protect", "unprotect"] {
        out += &format!("prefix_rule(pattern=[\"pazz\", \"env\", \"{sub}\"], decision=\"forbidden\")\n");
    }
    out += "prefix_rule(pattern=[\"pazz\", \"vault\", \"rm\"], decision=\"forbidden\")\n";
    let p = dir.join("pazz.rules");
    std::fs::write(&p, out)?;
    eprintln!("codex: rules written to {}", p.display());
    Ok(())
}

const DOC_BEGIN: &str = "<!-- pazz:begin (managed by `pazz agent-docs`; edits inside are replaced) -->";
const DOC_END: &str = "<!-- pazz:end -->";

pub const AGENT_DOC: &str = r#"## Secrets (pazz)

Secrets for this project are managed by `pazz`. Never print, echo, log or ask for secret values, and never put them in code, commits or chat.

- Find: `pazz find <word>` (searches names, keywords, descriptions), `pazz info <name-or-keyword>`, `pazz ls`
- Use: `pazz run -- <command>` puts this directory's secrets in the command's environment (names uppercased: `db-url` → `$DB_URL`) and masks them in output
- Environments: values can differ per environment (`dev`, `test`, …). `pazz run --env test -- <command>` picks one; without `--env` the directory's default is used (`pazz env ls`). `pazz info <name>` lists which environments a secret exists in. Protected environments such as `prod` are refused for agents: ask the user
- Create: `pazz generate -q <name> -k <keywords> -d "<what it is for>"` (never prints the value; add `--env dev` to create it for one environment only)
- Need a value only the user has (an API key, a password): `pazz request <name> -d "<what it is for>"` shows the user a dialog; what they type goes straight to the vault and you never see it. Then use it through `pazz run`
- What this project needs: `pazz needs` lists the secrets named in its `.pazz-needs` file and which are missing; `pazz request` the missing ones
- Project has a `.env` file: `pazz import` moves its values into the vault (`.env.<env>` files into that environment) without you reading them; then suggest deleting the file
- Check (outside sandboxed sessions): `pazz verify`, `pazz status`

Sandboxed sessions (`PAZZ_BROKER` is set): `run`, `ls`, `find`, `info`, `generate`, `insert`, `request`, `import`, `needs`, `tag` and `rm` work for this directory and the environments you may use; names are relative to this directory. When the user gives you a value to keep, store it at once with `printf '%s' '<value>' | pazz insert <name>` and from then on use it only through `pazz run`. Variables that hold a placeholder instead of a value are swapped for the real value on requests to their hosts: use them in requests as normal, don't try to print or decode them. Where `pazz run` also sets `<NAME>_BASE_URL`, send that API's requests to it instead of the API's own address (same path and query); pazz forwards them to the right host with the real value. `OPENAI_BASE_URL` and `ANTHROPIC_BASE_URL` are set for you when those keys are placeholders.

Rules: stay in this directory (pazz picks the vault and scope from it); never pass `--vault`, `--no-mask`, or `PAZZ_*` variables; don't use `pazz show`, `grep` or `edit` (they are refused for agents). If pazz says "locked", ask the user to run `pazz unlock`. If a secret is missing, `pazz request` it; don't invent placeholders. Where the project has protected environments such as `prod`, write environment values (`--env dev`), not shared ones.
"#;

/// Writes the pazz section into AGENTS.md (creating it if needed) and makes CLAUDE.md point at the same
/// instructions: a symlink if it doesn't exist yet, otherwise the same section inside it. Symlinks are
/// never written through: in a cloned project they could point anywhere, e.g. at a shell profile.
pub fn write_agent_docs(dir: &std::path::Path) -> Result<()> {
    use std::io::Write;
    let block = format!("{DOC_BEGIN}\n{AGENT_DOC}{DOC_END}\n");
    let upsert = |p: &std::path::Path| -> Result<()> {
        let (cur, perms) = match std::fs::symlink_metadata(p) {
            Ok(m) if !m.is_file() => {
                eprintln!("{} is not a regular file; left as is", p.display());
                return Ok(());
            }
            Ok(m) if m.len() > 1 << 20 => bail!("{} is larger than 1 MiB; refusing", p.display()),
            Ok(m) => (
                String::from_utf8(std::fs::read(p)?).with_context(|| format!("{} is not UTF-8", p.display()))?,
                Some(m.permissions()),
            ),
            Err(_) => (String::new(), None),
        };
        let new = match (cur.find(DOC_BEGIN), cur.find(DOC_END)) {
            (Some(a), Some(b)) if b > a => format!(
                "{}{block}{}",
                &cur[..a],
                cur[b + DOC_END.len()..].trim_start_matches('\n')
            ),
            _ if cur.is_empty() => block.clone(),
            _ => format!("{}\n\n{block}", cur.trim_end()),
        };
        // a new file renamed into place replaces the directory entry, so a symlink swapped in after
        // the check above is replaced rather than followed
        let tmp = p.with_extension("md.pazz-tmp");
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        let written = f
            .write_all(new.as_bytes())
            .and_then(|_| perms.map_or(Ok(()), |m| f.set_permissions(m)))
            .and_then(|_| std::fs::rename(&tmp, p));
        if written.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        written?;
        eprintln!("updated {}", p.display());
        Ok(())
    };
    upsert(&dir.join("AGENTS.md"))?;
    let claude = dir.join("CLAUDE.md");
    match std::fs::symlink_metadata(&claude) {
        Ok(_) => upsert(&claude)?,
        Err(_) => {
            #[cfg(unix)]
            {
                std::os::unix::fs::symlink("AGENTS.md", &claude)?;
                eprintln!("created CLAUDE.md -> AGENTS.md");
            }
            #[cfg(not(unix))]
            upsert(&claude)?;
        }
    }
    Ok(())
}
