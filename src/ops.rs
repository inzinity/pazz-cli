use crate::ctx::Ctx;
use crate::{guard, store, vault};
use anyhow::{Result, bail};
use std::io::{BufRead, IsTerminal, Read, Write};
use std::process::{Command, Stdio};
use zeroize::Zeroizing;

pub fn ls(cx: &Ctx, path: Option<String>) -> Result<()> {
    let prefix = match path.as_deref() {
        None => store::scope_prefix(),
        Some("/") => String::new(),
        Some(p) => store::target_dir(cx, p)?,
    };
    if guard::agent_session() && !store::within_scope(&prefix) {
        bail!("agents can only list this scope and below; run `pazz ls` without a path");
    }
    // a vault that can't be verified must say so, not list as empty
    crate::manifest::load(cx)?;
    store::print_tree(cx, &prefix);
    Ok(())
}

pub fn show(cx: &Ctx, name: &str) -> Result<()> {
    guard::require_reveal("show")?;
    let path = match store::resolve_any(cx, name) {
        Ok(p) => p,
        Err(e) => {
            let t = store::target(cx, name)?;
            if store::is_dir(cx, &t) {
                store::print_tree(cx, &t);
                return Ok(());
            }
            return Err(e);
        }
    };
    let pt = store::read(cx, &scoped(cx, path)?)?;
    std::io::stdout().write_all(&pt)?;
    if !pt.ends_with(b"\n") && std::io::stdout().is_terminal() {
        println!();
    }
    Ok(())
}

pub fn read_value(multiline: bool, echo: bool) -> Result<Zeroizing<String>> {
    let mut s = Zeroizing::new(String::new());
    if !std::io::stdin().is_terminal() {
        std::io::stdin().read_to_string(&mut s)?;
        if s.ends_with('\n') {
            s.pop();
            if s.ends_with('\r') {
                s.pop();
            }
        }
    } else if multiline {
        eprintln!("Enter contents, finish with Ctrl-D:");
        std::io::stdin().read_to_string(&mut s)?;
    } else if echo {
        eprint!("Value: ");
        std::io::stdin().lock().read_line(&mut s)?;
        let n = s.trim_end_matches(['\r', '\n']).len();
        s.truncate(n);
    } else {
        let a = Zeroizing::new(rpassword::prompt_password("Value: ")?);
        if *a != *Zeroizing::new(rpassword::prompt_password("Repeat: ")?) {
            bail!("values differ");
        }
        s.push_str(&a);
    }
    if s.is_empty() {
        bail!("no value given; nothing stored");
    }
    Ok(s)
}

pub fn confirm(q: &str) -> Result<bool> {
    if !std::io::stdin().is_terminal() || guard::agent_session() {
        return Ok(false);
    }
    eprint!("{q} [y/N] ");
    let mut l = String::new();
    std::io::stdin().read_line(&mut l)?;
    Ok(l.trim().eq_ignore_ascii_case("y"))
}

/// Agents may only reach the current scope, its parents and its children, never sibling projects,
/// even with store-absolute `/paths`. Humans are unrestricted.
pub fn scoped(cx: &Ctx, path: String) -> Result<String> {
    crate::envs::check_agent_path(cx, &path)?;
    if guard::agent_session() && !store::is_visible(&path) {
        bail!(
            "{} is outside this directory's scope; agents can only reach secrets of this scope, its parents and its children",
            guard::clean(&path)
        );
    }
    Ok(path)
}

pub fn describe(cx: &Ctx, path: &str) -> String {
    let m = store::read_meta(cx, path);
    let mut out = String::new();
    if !m.keywords.is_empty() {
        out += &format!("  [{}]", guard::clean(&m.keywords.join(", ")));
    }
    if !m.description.is_empty() {
        out += &format!("  {}", guard::clean(&m.description));
    }
    if !m.hosts.is_empty() {
        out += &format!("  (sent to {})", guard::clean(&m.hosts.join(", ")));
    }
    if !m.reach.is_empty() {
        out += &format!("  (reaches {})", guard::clean(&m.reach.join(", ")));
    }
    if !m.expires.is_empty() {
        out += &format!("  (expires {})", guard::clean(&m.expires));
    }
    if !m.exposed.is_empty() {
        out += &format!("  (EXPOSED: {})", guard::clean(&m.exposed));
    }
    out
}

/// Metadata is plaintext in git: never let a secret slip into it.
pub fn check_meta(keywords: &[String], description: Option<&str>, value: Option<&str>) -> Result<()> {
    for t in keywords.iter().map(String::as_str).chain(description) {
        let leaks_value = value.is_some_and(|v| v.len() >= 4 && t.contains(v));
        if leaks_value || guard::looks_secret(t) {
            bail!("keywords and descriptions are stored in plaintext; that text looks like a secret");
        }
    }
    Ok(())
}

pub fn apply_meta(
    cx: &Ctx,
    path: &str,
    keywords: &[String],
    description: Option<String>,
    value: Option<&str>,
) -> Result<()> {
    if keywords.is_empty() && description.is_none() {
        return Ok(());
    }
    check_meta(keywords, description.as_deref(), value)?;
    let mut m = store::try_read_meta(cx, path)?;
    for k in store::split_keywords(keywords) {
        if !m.keywords.contains(&k) {
            m.keywords.push(k);
        }
    }
    if let Some(d) = description {
        m.description = d;
    }
    store::write_meta(cx, path, &m)
}

/// A hostname, optionally with a leading `*.` wildcard.
pub fn check_host(h: &str) -> Result<()> {
    let name = h.strip_prefix("*.").unwrap_or(h);
    if name.is_empty()
        || name.len() > 253
        || !name.contains('.')
        || name.starts_with(['.', '-'])
        || !name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '-')
    {
        bail!(
            "{} is not a hostname (lowercase, like api.example.com or *.example.com)",
            guard::clean(h)
        );
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn tag(
    cx: &Ctx,
    name: &str,
    keywords: &[String],
    description: Option<String>,
    remove: bool,
    hosts: &[String],
    reach: &[String],
    expires: Option<String>,
    exposed: Option<String>,
) -> Result<()> {
    let p = scoped(cx, store::resolve_any(cx, name)?)?;
    // validate everything before writing, so a refused tag changes nothing
    if let Some(d) = &expires
        && d != "none"
        && store::parse_date(d).is_none()
    {
        bail!("{} is not a date (YYYY-MM-DD)", guard::clean(d));
    }
    if let Some(w) = &exposed {
        check_meta(&[], Some(w), None)?;
    }
    if !hosts.is_empty() {
        // where a masked secret may be sent is an access decision
        guard::require_human("tag --host")?;
        for h in hosts {
            check_host(h)?;
        }
    }
    let mut m = store::try_read_meta(cx, &p)?;
    if !reach.is_empty() {
        // letting the sandbox connect somewhere new is an access decision too
        guard::require_human("tag --reach")?;
        if store::on_backend(cx) {
            bail!("this vault's backend keeps no reach hosts");
        }
        for h in reach {
            check_host(h)?;
        }
        // reach extends a host-tagged secret's network; on its own it would do nothing, silently
        if !remove && hosts.is_empty() && m.hosts.is_empty() {
            bail!("--reach needs a host: tag {name} with --host first");
        }
    }
    if !remove {
        check_meta(keywords, description.as_deref(), None)?;
    }
    let changed = remove
        || expires.is_some()
        || exposed.is_some()
        || !hosts.is_empty()
        || !reach.is_empty()
        || !keywords.is_empty()
        || description.is_some();
    if let Some(d) = expires {
        m.expires = if d == "none" { String::new() } else { d };
    }
    if let Some(w) = exposed {
        m.exposed = format!("{}: {}", store::date_string(store::today()), w);
    }
    if remove {
        let drop = store::split_keywords(keywords);
        m.keywords.retain(|k| !drop.contains(k));
        m.hosts.retain(|h| !hosts.contains(h));
        m.reach.retain(|h| !reach.contains(h));
        if m.hosts.is_empty() {
            m.reach.clear();
        }
    } else {
        for k in store::split_keywords(keywords) {
            if !m.keywords.contains(&k) {
                m.keywords.push(k);
            }
        }
        if let Some(d) = description {
            m.description = d;
        }
        for h in hosts {
            if !m.hosts.contains(h) {
                m.hosts.push(h.clone());
            }
        }
        for h in reach {
            if !m.reach.contains(h) {
                m.reach.push(h.clone());
            }
        }
    }
    if changed {
        store::write_meta(cx, &p, &m)?;
    }
    store::commit(cx, &format!("tag {p}"));
    Ok(())
}

pub fn insert(
    cx: &Ctx,
    name: &str,
    multiline: bool,
    echo: bool,
    force: bool,
    keywords: &[String],
    description: Option<String>,
) -> Result<()> {
    let t = scoped(cx, store::target(cx, name)?)?;
    if guard::agent_session() {
        crate::envs::check_shared_write(cx, &t)?;
    } else {
        crate::envs::confirm_shared_write(cx, &t)?;
    }
    if store::exists(cx, &t) && !force && !confirm(&format!("{t} exists, overwrite?"))? {
        bail!("not overwritten (use -f)");
    }
    let v = read_value(multiline, echo)?;
    store_value(cx, &t, &v, keywords, description, "add")?;
    if let Some(h) = host_hint(cx, &t, &v) {
        eprintln!("[pazz] {h}");
    }
    Ok(())
}

/// API keys recognisable by their prefix, and the host each is for. AWS keys sign each request, so
/// they get their own hint below.
const KNOWN_KEYS: &[(&str, &str, &str)] = &[
    ("sk-ant-", "Anthropic", "api.anthropic.com"),
    ("sk_live_", "Stripe", "api.stripe.com"),
    ("sk_test_", "Stripe", "api.stripe.com"),
    ("rk_live_", "Stripe", "api.stripe.com"),
    ("sk-", "OpenAI", "api.openai.com"),
    ("ghp_", "GitHub", "api.github.com"),
    ("github_pat_", "GitHub", "api.github.com"),
    ("glpat-", "GitLab", "gitlab.com"),
    ("xoxb-", "Slack", "slack.com"),
    ("xoxp-", "Slack", "slack.com"),
    ("SG.", "SendGrid", "api.sendgrid.com"),
];

/// For a value that looks like a known API key not yet tied to a host: how to make agents get it
/// only as a placeholder.
pub fn host_hint(cx: &Ctx, t: &str, v: &str) -> Option<String> {
    if !store::read_meta(cx, t).hosts.is_empty() {
        return None;
    }
    if v.trim().starts_with("AKIA") || v.trim().starts_with("ASIA") {
        return Some(format!(
            "{} looks like an AWS access key; tag it and its secret key with the AWS hosts you call (`pazz tag {} --host s3.amazonaws.com`) and Claude Code sessions get placeholders it re-signs with",
            guard::clean(t),
            guard::clean(t),
        ));
    }
    let (_, who, host) = KNOWN_KEYS.iter().find(|(p, _, _)| v.trim().starts_with(p))?;
    Some(format!(
        "{} looks like a {who} key; `pazz tag {} --host {host}` gives agents only a placeholder that works with {host}",
        guard::clean(t),
        guard::clean(t),
    ))
}

pub fn edit(cx: &Ctx, name: &str) -> Result<()> {
    guard::require_reveal("edit")?;
    let t = scoped(cx, store::resolve(cx, name).or_else(|_| store::target(cx, name))?)?;
    if guard::agent_session() {
        crate::envs::check_shared_write(cx, &t)?;
    }
    let old = if store::exists(cx, &t) {
        store::read(cx, &t)?
    } else {
        Zeroizing::new(Vec::new())
    };
    // tmpfs where available so plaintext never reaches disk; the dir is random and 0700
    #[cfg(unix)]
    let base = if std::path::Path::new("/dev/shm").is_dir() {
        std::path::PathBuf::from("/dev/shm")
    } else {
        std::env::temp_dir()
    };
    #[cfg(not(unix))]
    let base = std::env::temp_dir();
    let tmpdir = tempfile::Builder::new().prefix("pazz-").tempdir_in(base)?;
    let tmp = tmpdir.path().join("secret.txt");
    store::write_private(&tmp, &old)?;
    let editor = std::env::var("EDITOR").unwrap_or_else(|_| if cfg!(windows) { "notepad".into() } else { "vi".into() });
    let mut parts = editor.split_whitespace();
    let Some(prog) = parts.next() else {
        bail!("EDITOR is empty")
    };
    let status = Command::new(prog).args(parts).arg(&tmp).status();
    let new = std::fs::read(&tmp).map(Zeroizing::new);
    drop(tmpdir);
    if !status?.success() {
        bail!("editor failed");
    }
    let new = new?;
    if *new == *old {
        eprintln!("no changes");
        return Ok(());
    }
    store::write(cx, &t, &new)?;
    store::rotated(cx, &t)?;
    store::commit(cx, &format!("edit {t}"));
    Ok(())
}

pub fn random_value(len: usize, no_symbols: bool) -> Zeroizing<String> {
    use rand::RngExt;
    let alpha: &[u8] = if no_symbols {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    } else {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*()-_=+[]{};:,.<>?"
    };
    let mut rng = rand::rng();
    Zeroizing::new(
        (0..len)
            .map(|_| alpha[rng.random_range(0..alpha.len())] as char)
            .collect::<String>(),
    )
}

/// Asks the person at this machine for a value in a native dialog. The dialog belongs to pazz, which
/// runs outside the agent's sandbox, so the value goes from the person to the vault without passing
/// through the agent. Errors when there is no desktop to show it on.
pub fn ask_human(path: &str, description: Option<&str>) -> Result<Zeroizing<String>> {
    let msg = format!(
        "A coding agent asks you for a secret.\n\nName: {}{}\n\nWhat you type is stored under that name, and the agent's commands can use it. Never enter your pazz passphrase or any password you wouldn't give the agent. Cancel if you didn't expect this.",
        dialog_text(path, 120),
        description
            .map(|d| format!("\nThe agent says it's for: {}", dialog_text(d, 120)))
            .unwrap_or_default()
    );
    let unavailable = || {
        anyhow::anyhow!(
            "no desktop to ask on; ask the user to run `pazz insert {}` in their terminal",
            guard::clean(path)
        )
    };
    // the message travels as an argument, never as script text, so a name can't inject AppleScript
    let mut c = if cfg!(target_os = "macos") {
        let mut c = Command::new("osascript");
        c.args([
            "-e",
            "on run argv",
            "-e",
            "set r to display dialog (item 1 of argv) default answer \"\" with hidden answer with title \"pazz\" buttons {\"Cancel\", \"Store\"} default button \"Store\" giving up after 300",
            "-e",
            "if gave up of r then error number -128",
            "-e",
            "return text returned of r",
            "-e",
            "end run",
            &msg,
        ]);
        c
    } else if std::env::var_os("DISPLAY").is_some() || std::env::var_os("WAYLAND_DISPLAY").is_some() {
        let mut c = Command::new("zenity");
        // no Pango markup: the text includes what the agent wrote
        c.args(["--entry", "--hide-text", "--no-markup", "--title=pazz", "--timeout=300"])
            .arg(format!("--text={msg}"));
        c
    } else {
        return Err(unavailable());
    };
    let out = c
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map_err(|_| unavailable())?;
    let value = Zeroizing::new(String::from_utf8(out.stdout).unwrap_or_default());
    if !out.status.success() {
        bail!("the user cancelled");
    }
    let value = Zeroizing::new(value.trim_end_matches('\n').to_string());
    if value.is_empty() {
        bail!("no value given");
    }
    // the agent wrote the question, so it could ask for the passphrase: that is never stored
    for v in crate::vault::all()? {
        if let Ok(wrapped) = std::fs::read(&v.identity)
            && crate::crypto::unwrap_identity(&wrapped, age::secrecy::SecretString::from(value.to_string())).is_ok()
        {
            bail!("that is a pazz vault passphrase; not stored. Change it if you think the agent learnt it");
        }
    }
    Ok(value)
}

/// Text an agent influenced, made safe to show in a dialog: no control characters, line or
/// paragraph separators, or invisible formatting (bidi overrides, zero-width), and at most `max`
/// characters, so it can't rearrange or push away what pazz itself says.
pub fn dialog_text(s: &str, max: usize) -> String {
    let invisible = |c: char| {
        matches!(c,
            '\u{00AD}' | '\u{061C}' | '\u{180E}' | '\u{200B}'..='\u{200F}' | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{2069}' | '\u{FEFF}')
    };
    let mut out: String = s
        .chars()
        .map(|c| if c.is_control() || invisible(c) { ' ' } else { c })
        .take(max)
        .collect();
    if s.chars().count() > max {
        out.push('…');
    }
    out
}

pub enum Approval {
    Deny,
    Once,
    Session,
    /// the dialog timed out: the person may be away, which is not a "no"
    NoAnswer,
}

/// How long an approval dialog waits; long enough to come back to the desk.
pub const DIALOG_SECS: u32 = 300;

/// What the agent is told when a dialog times out, so it neither reads it as a "no" nor gives up.
pub const NO_ANSWER: &str = "no answer: the dialog closed unanswered after 5 minutes; ask again when the user is back";

/// Asks the person to approve a release, in a dialog outside the agent's reach. Anything but a clear
/// yes (no desktop, closed, timed out) releases nothing.
/// `session`: also offer to allow the same secrets for the rest of the session.
pub fn ask_approval(msg: &str, session_ok: bool) -> Approval {
    ask_choice(msg, "Allow once", session_ok.then_some("Allow for session"))
}

/// A dialog with Deny and one or two ways to say yes; the first yes is `Once`, the second `Session`.
pub fn ask_choice(msg: &str, once: &str, session: Option<&str>) -> Approval {
    let buttons = match session {
        Some(s) => format!(r#"{{"Deny", "{once}", "{s}"}}"#),
        None => format!(r#"{{"Deny", "{once}"}}"#),
    };
    let mut c = if cfg!(target_os = "macos") {
        let mut c = Command::new("osascript");
        c.args([
            "-e",
            "on run argv",
            "-e",
            &format!("set r to display dialog (item 1 of argv) with title \"pazz\" buttons {buttons} default button \"Deny\" cancel button \"Deny\" giving up after {DIALOG_SECS}"),
            "-e",
            "if gave up of r then return \"NoAnswer\"",
            "-e",
            "return button returned of r",
            "-e",
            "end run",
            msg,
        ]);
        c
    } else if cfg!(windows) {
        // the text and labels travel as variables, never as script text, so a name can't inject
        // PowerShell; named by full path, as PATH may hold directories the agent can write
        let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
        let mut c = Command::new(std::path::Path::new(&root).join(r"System32\WindowsPowerShell\v1.0\powershell.exe"));
        c.args(["-NoProfile", "-NonInteractive", "-Command", WINDOWS_CHOICE])
            .env("PAZZ_DIALOG_TEXT", msg)
            .env("PAZZ_DIALOG_ONCE", once)
            .env("PAZZ_DIALOG_SESSION", session.unwrap_or(""))
            .env("PAZZ_DIALOG_SECS", DIALOG_SECS.to_string());
        c
    } else if std::env::var_os("DISPLAY").is_some() || std::env::var_os("WAYLAND_DISPLAY").is_some() {
        let mut c = Command::new("zenity");
        c.args(["--question", "--no-markup", "--title=pazz", "--cancel-label=Deny"])
            .arg(format!("--timeout={DIALOG_SECS}"))
            .arg(format!("--ok-label={once}"))
            .arg(format!("--text={msg}"));
        if let Some(s) = session {
            c.arg(format!("--extra-button={s}"));
        }
        c
    } else {
        return Approval::Deny;
    };
    let Ok(out) = c.stdin(Stdio::null()).stderr(Stdio::null()).output() else {
        return Approval::Deny;
    };
    let answer = String::from_utf8_lossy(&out.stdout).trim().to_string();
    // zenity exits 5 on its timeout
    let yes = if answer == "NoAnswer" || out.status.code() == Some(5) {
        return Approval::NoAnswer;
    } else if session.is_some_and(|s| answer == s) {
        Approval::Session
    } else if answer == once || (out.status.success() && answer.is_empty() && !cfg!(windows)) {
        // zenity says the ok label by exiting 0 with nothing on stdout; on Windows nothing is a no
        Approval::Once
    } else {
        return Approval::Deny;
    };
    if !cfg!(target_os = "macos") {
        return yes;
    }
    // a process allowed to drive the desktop could click the button, but can't give Touch ID or
    // the login password
    match owner_check(&format!("confirm \"{answer}\" in the pazz dialog")).as_str() {
        "yes" => yes,
        "timeout" => Approval::NoAnswer,
        _ => Approval::Deny,
    }
}

/// Touch ID, or the login password where there is none, through LocalAuthentication; prints `yes`,
/// `no` or `timeout`.
fn owner_check(reason: &str) -> String {
    let out = Command::new("osascript")
        .args(["-l", "JavaScript", "-e", OWNER_CHECK, reason])
        .arg(DIALOG_SECS.to_string())
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output();
    out.map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default()
}

const OWNER_CHECK: &str = r#"
ObjC.import('LocalAuthentication');
function run(argv) {
  var done = false, ok = false;
  // 2: LAPolicyDeviceOwnerAuthentication, biometrics or the login password
  $.LAContext.alloc.init.evaluatePolicyLocalizedReasonReply(2, argv[0], function (s) { ok = s; done = true; });
  var until = $.NSDate.dateWithTimeIntervalSinceNow(Number(argv[1]));
  while (!done && until.timeIntervalSinceNow > 0)
    $.NSRunLoop.currentRunLoop.runUntilDate($.NSDate.dateWithTimeIntervalSinceNow(0.1));
  return done ? (ok ? 'yes' : 'no') : 'timeout';
}
"#;

/// `ask_choice` on Windows: prints the label of the button pressed, `NoAnswer` on the timeout, and
/// `Deny` when the window is closed, so closing it never reads as a yes.
const WINDOWS_CHOICE: &str = r#"
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
[Windows.Forms.Application]::EnableVisualStyles()
$f = New-Object Windows.Forms.Form
$f.Text = 'pazz'
$f.TopMost = $true
$f.FormBorderStyle = 'FixedDialog'
$f.MinimizeBox = $false
$f.MaximizeBox = $false
$f.StartPosition = 'CenterScreen'
$f.AutoSize = $true
$f.AutoSizeMode = 'GrowAndShrink'
$f.Padding = New-Object Windows.Forms.Padding 12
$col = New-Object Windows.Forms.FlowLayoutPanel
$col.FlowDirection = 'TopDown'
$col.AutoSize = $true
$l = New-Object Windows.Forms.Label
$l.Text = $env:PAZZ_DIALOG_TEXT
$l.UseMnemonic = $false
$l.AutoSize = $true
$l.MaximumSize = New-Object Drawing.Size 560, 0
$col.Controls.Add($l)
$row = New-Object Windows.Forms.FlowLayoutPanel
$row.AutoSize = $true
$script:answer = 'Deny'
foreach ($t in @('Deny', $env:PAZZ_DIALOG_ONCE, $env:PAZZ_DIALOG_SESSION)) {
    if (-not $t) { continue }
    $b = New-Object Windows.Forms.Button
    $b.Text = $t
    $b.UseMnemonic = $false
    $b.AutoSize = $true
    $b.Add_Click({ $script:answer = $this.Text; $f.Close() })
    $row.Controls.Add($b)
    if ($t -eq 'Deny') { $f.AcceptButton = $b; $f.CancelButton = $b }
}
$col.Controls.Add($row)
$f.Controls.Add($col)
$timer = New-Object Windows.Forms.Timer
$timer.Interval = [int]$env:PAZZ_DIALOG_SECS * 1000
$timer.Add_Tick({ $script:answer = 'NoAnswer'; $f.Close() })
$timer.Start()
[void]$f.ShowDialog()
$script:answer
"#;

/// Asks the person for `t` and stores what they type. The agent chose the keywords and description,
/// so they are checked before the dialog and never compared with the value: an answer that depended
/// on the value would let the agent test guesses of it.
fn request_into(cx: &Ctx, t: &str, keywords: &[String], description: Option<String>) -> Result<()> {
    check_meta(keywords, description.as_deref(), None)?;
    let v = ask_human(t, description.as_deref())?;
    store_requested(cx, t, &v, keywords, description)
}

/// Stores what the person typed. The agent's keywords are never compared with it: an answer would
/// tell the agent whether it guessed the value.
pub fn store_requested(cx: &Ctx, t: &str, v: &str, keywords: &[String], description: Option<String>) -> Result<()> {
    store::write(cx, t, v.as_bytes())?;
    store::rotated(cx, t)?;
    apply_meta(cx, t, keywords, description, None)?;
    store::commit(cx, &format!("add {t}"));
    Ok(())
}

/// `pazz request`: an agent asks for a value it needs; the person types it into a dialog.
pub fn request(cx: &Ctx, name: &str, force: bool, keywords: &[String], description: Option<String>) -> Result<()> {
    let t = scoped(cx, store::target(cx, name)?)?;
    if guard::agent_session() {
        crate::envs::check_shared_write(cx, &t)?;
    } else {
        crate::envs::confirm_shared_write(cx, &t)?;
    }
    if store::exists(cx, &t) && !force {
        bail!("{t} exists (use -f to ask for a new value)");
    }
    request_into(cx, &t, keywords, description)?;
    eprintln!("stored {t}");
    Ok(())
}

/// Writes a new value with its metadata and commits; the caller has checked the path and overwrite.
pub fn store_value(
    cx: &Ctx,
    t: &str,
    value: &str,
    keywords: &[String],
    description: Option<String>,
    verb: &str,
) -> Result<()> {
    check_meta(keywords, description.as_deref(), Some(value))?;
    store::write(cx, t, value.as_bytes())?;
    store::rotated(cx, t)?;
    apply_meta(cx, t, keywords, description, Some(value))?;
    store::commit(cx, &format!("{verb} {t}"));
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn generate(
    cx: &Ctx,
    name: &str,
    len: usize,
    no_symbols: bool,
    in_place: bool,
    force: bool,
    quiet: bool,
    keywords: &[String],
    description: Option<String>,
) -> Result<()> {
    if !(1..=1024).contains(&len) {
        bail!("length must be between 1 and 1024");
    }
    let t = scoped(cx, store::target(cx, name)?)?;
    if guard::agent_session() {
        crate::envs::check_shared_write(cx, &t)?;
    } else {
        crate::envs::confirm_shared_write(cx, &t)?;
    }
    let exists = store::exists(cx, &t);
    if exists && !force && !in_place && !confirm(&format!("{t} exists, overwrite?"))? {
        bail!("not overwritten (use -f)");
    }
    let pw = random_value(len, no_symbols);
    let content = if in_place && exists {
        let old = store::read(cx, &t)?;
        let old = Zeroizing::new(String::from_utf8_lossy(&old).to_string());
        let rest = old.split_once('\n').map(|x| x.1).unwrap_or("");
        Zeroizing::new(format!("{}\n{rest}", *pw))
    } else {
        Zeroizing::new(pw.to_string())
    };
    check_meta(keywords, description.as_deref(), Some(&pw))?;
    store::write(cx, &t, content.as_bytes())?;
    store::rotated(cx, &t)?;
    apply_meta(cx, &t, keywords, description, Some(&pw))?;
    store::commit(cx, &format!("generate {t}"));
    if !quiet {
        if guard::can_reveal() {
            println!("{}", *pw);
        } else {
            eprintln!("stored {t}; value not printed (no terminal or agent session)");
        }
    }
    Ok(())
}

/// The entry a destructive command acts on: exactly this scope's, never a parent's that `show` or
/// `run` would fall back to (other projects inherit it). A parent's needs its /absolute path.
fn here(cx: &Ctx, name: &str) -> Result<String> {
    let t = store::target_dir(cx, name)?;
    if !store::exists(cx, &t)
        && !store::is_dir(cx, &t)
        && let Ok(found) = store::resolve(cx, name)
    {
        bail!(
            "{} isn't in this scope; the one in use here is {}, which other directories may share. To change it, name it: /{}",
            guard::clean(name),
            guard::clean(&found),
            guard::clean(&found)
        );
    }
    Ok(t)
}

pub fn rm(cx: &Ctx, name: &str, recursive: bool, force: bool) -> Result<()> {
    if name.trim_matches('/').is_empty() {
        bail!("refusing to remove the whole vault");
    }
    let t = scoped(cx, here(cx, name)?)?;
    if guard::agent_session() {
        crate::envs::check_shared_write(cx, &t)?;
    }
    if !force && !confirm(&format!("remove {t}?"))? {
        bail!("aborted (use -f)");
    }
    if store::exists(cx, &t) {
        store::remove(cx, &t)?;
    } else if store::is_dir(cx, &t) {
        if !recursive {
            bail!("{t} is a directory (use -r)");
        }
        if guard::agent_session() {
            bail!("agents cannot remove directories; ask the user");
        }
        store::remove_dir(cx, &t)?;
    } else {
        bail!("{name} not found");
    }
    store::commit(cx, &format!("remove {t}"));
    Ok(())
}

pub fn split_spec(s: &str) -> (Option<vault::Vault>, String) {
    if let Some((v, rest)) = s.split_once(':')
        && let Ok(found) = vault::by_name(v)
    {
        return (Some(found), rest.to_string());
    }
    (None, s.to_string())
}

/// A move onto itself would write and then delete the same entry; an existing destination is
/// only replaced with `-f`, like `insert`.
fn check_destinations<'a>(cx: &Ctx, pairs: impl Iterator<Item = (&'a str, &'a str)>, force: bool) -> Result<()> {
    for (s, d) in pairs {
        if s == d {
            bail!("{} is already there", guard::clean(d));
        }
        if !force && store::exists(cx, d) {
            bail!("{} exists (use -f to replace it)", guard::clean(d));
        }
    }
    Ok(())
}

pub fn transfer(cx: &Ctx, from: &str, to: &str, remove: bool, force: bool) -> Result<()> {
    let (sv, from_p) = split_spec(from);
    let (dv, to_p) = split_spec(to);
    let cur = cx.vault.clone();
    // naming another vault is choosing it, which needs you, as `--vault` does
    if (sv.as_ref().is_some_and(|v| v.name != cur.name) || dv.as_ref().is_some_and(|v| v.name != cur.name))
        && guard::agent_session()
    {
        bail!("agents use the vault this directory is bound to; copying from or into another one is for you");
    }
    let (sv, dv) = (sv.unwrap_or(cur.clone()), dv.unwrap_or(cur));
    // another vault named here gets its own context; the environment stays the one selected
    let own = |v: &vault::Vault| (v.name != cx.vault.name).then(|| Ctx::new(v.clone(), cx.env.clone()));
    let src_own = own(&sv);
    let selected = cx;
    let scx = src_own.as_ref().unwrap_or(selected);
    if sv.name == dv.name {
        return transfer_within(scx, &from_p, &to_p, remove, force);
    }
    let verb = if remove { "move" } else { "copy" };
    if !confirm(&format!("{verb} from vault {} to vault {}?", sv.name, dv.name))? {
        bail!("cross-vault {verb} needs a terminal and your confirmation");
    }
    let cx = scx;
    let src = if from_p.trim_matches('/').is_empty() {
        String::new()
    } else {
        store::resolve(cx, &from_p).unwrap_or(store::target(cx, &from_p)?)
    };
    let mut items: Vec<(String, Zeroizing<Vec<u8>>, store::Meta)> = Vec::new();
    if store::exists(cx, &src) {
        items.push((String::new(), store::read(cx, &src)?, store::try_read_meta(cx, &src)?));
    } else if store::is_dir(cx, &src) {
        for s in store::all_secrets(cx, &src) {
            items.push((
                rel(&s, &src).to_string(),
                store::read(cx, &s)?,
                store::try_read_meta(cx, &s)?,
            ));
        }
    } else {
        bail!("{from_p} not found in vault {}", sv.name);
    }
    let dst_own = own(&dv);
    let cx = dst_own.as_ref().unwrap_or(selected);
    let dst = store::target(cx, &to_p)?;
    let dests: Vec<String> = items
        .iter()
        .map(|(suffix, _, _)| match (suffix.is_empty(), store::is_dir(cx, &dst)) {
            (true, true) => format!("{dst}/{}", src.rsplit('/').next().unwrap()),
            (true, false) => dst.clone(),
            _ => format!("{dst}/{suffix}"),
        })
        .collect();
    // different vaults: the same path is a different entry, so only existence matters
    check_destinations(cx, dests.iter().map(|d| ("", d.as_str())), force)?;
    // a host tag that couldn't follow would turn a placeholder-only key into a plain value
    if dv.backend.is_some() && items.iter().any(|(_, _, m)| !m.is_empty()) && !crate::backend::caps(cx)?.meta {
        bail!(
            "vault {} keeps no keywords, descriptions or hosts; these secrets have some",
            dv.name
        );
    }
    for ((_, pt, meta), d) in items.iter().zip(&dests) {
        store::write(cx, d, pt)?;
        if !meta.is_empty()
            && let Err(e) = store::write_meta(cx, d, meta)
        {
            let _ = store::remove(cx, d);
            return Err(e.context(format!(
                "{d}: its metadata couldn't be stored, so the value was taken out again"
            )));
        }
    }
    store::commit(cx, &format!("import from vault {}", sv.name));
    if remove {
        let cx = scx;
        if store::exists(cx, &src) {
            store::remove(cx, &src)?;
        } else if !src.is_empty() {
            store::remove_dir(cx, &src)?;
        }
        store::commit(cx, &format!("move {src} out"));
    }
    Ok(())
}

/// `s` relative to the directory `dir` it was listed from (the store root is "").
fn rel<'a>(s: &'a str, dir: &str) -> &'a str {
    if dir.is_empty() { s } else { &s[dir.len() + 1..] }
}

pub fn transfer_within(cx: &Ctx, from: &str, to: &str, remove: bool, force: bool) -> Result<()> {
    // copying from a parent scope is fine; moving one away would take it from everyone
    let src = scoped(
        cx,
        if remove {
            here(cx, from)?
        } else if from.trim_matches('/').is_empty() {
            // the whole vault, copied somewhere
            String::new()
        } else {
            store::resolve(cx, from).unwrap_or(store::target(cx, from)?)
        },
    )?;
    let dst = scoped(cx, store::target(cx, to)?)?;
    if guard::agent_session() {
        crate::envs::check_shared_write(cx, &dst)?;
        if remove {
            crate::envs::check_shared_write(cx, &src)?;
        }
    }
    let pairs: Vec<(String, String)> = if store::exists(cx, &src) {
        let d = if store::is_dir(cx, &dst) {
            format!("{dst}/{}", src.rsplit('/').next().unwrap())
        } else {
            dst.clone()
        };
        vec![(src.clone(), d)]
    } else if store::is_dir(cx, &src) {
        store::all_secrets(cx, &src)
            .into_iter()
            .map(|s| (s.clone(), format!("{dst}/{}", rel(&s, &src))))
            .collect()
    } else {
        bail!("{from} not found");
    };
    check_destinations(cx, pairs.iter().map(|(s, d)| (s.as_str(), d.as_str())), force)?;
    if guard::agent_session() && remove && !store::exists(cx, &src) {
        bail!("agents cannot move directories; ask the user");
    }
    // a move removes the original, which agents may not do in another store
    if guard::agent_session() && remove && cx.vault.backend.is_some() {
        bail!("moving within {}'s store is for you, not an agent", cx.vault.name);
    }
    // a directory names only its top: every entry it carries (sibling projects under a shared
    // parent, environment levels) must be reachable too
    for (s, d) in &pairs {
        scoped(cx, s.clone())?;
        scoped(cx, d.clone())?;
    }
    for (s, d) in &pairs {
        let pt = store::read(cx, s)?;
        store::write(cx, d, &pt)?;
        let m = store::try_read_meta(cx, s)?;
        // a store without metadata has none to carry over, and would refuse the write
        if !m.is_empty() {
            store::write_meta(cx, d, &m)?;
        }
    }
    if remove {
        for (s, _) in &pairs {
            store::remove(cx, s)?;
        }
    }
    store::commit(cx, &format!("{} {src} to {dst}", if remove { "move" } else { "copy" }));
    Ok(())
}
