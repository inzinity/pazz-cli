mod agent;
mod crypto;
mod guard;
mod store;
mod vault;

use age::secrecy::ExposeSecret;
use anyhow::{Context, Result, bail};
use clap::{CommandFactory, Parser, Subcommand};
use std::io::{BufRead, IsTerminal, Read, Write};
use std::process::{Command, Stdio};
use std::time::Duration;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(name = "pazz", version, about = "Directory-scoped secrets, safe for local AI agents")]
struct Cli {
    /// Vault to use. Without a terminal this must be the vault bound to the current directory.
    #[arg(long, global = true, env = "PAZZ_VAULT")]
    vault: Option<String>,
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create a store, or clone one with --remote; -p sets recipients for a subfolder
    Init {
        #[arg(long)]
        remote: Option<String>,
        /// Extra age recipients (public keys)
        #[arg(short, long)]
        recipient: Vec<String>,
        #[arg(short, long)]
        path: Option<String>,
        /// Create a private GitHub repo via gh and push (name defaults to pazz-store)
        #[arg(long, num_args = 0..=1, default_missing_value = "pazz-store", value_name = "REPO")]
        github: Option<String>,
    },
    /// Decrypt identity once and keep it in a background agent
    Unlock {
        /// e.g. 30m, 8h, 3600
        #[arg(long, default_value = "8h")]
        ttl: String,
        /// Unlock every vault (asks for each passphrase)
        #[arg(long)]
        all: bool,
    },
    /// Stop the agent and discard the key from memory
    Lock {
        #[arg(long)]
        all: bool,
    },
    /// Show which vaults are unlocked
    Status,
    /// Manage vaults (separate repo, identity and passphrase each)
    Vault {
        #[command(subcommand)]
        cmd: VaultCmd,
    },
    /// Bind a directory (and everything below it) to a vault
    Bind { vault: String, path: Option<std::path::PathBuf> },
    /// Remove a directory binding
    Unbind { path: Option<std::path::PathBuf> },
    /// Print the vault that applies to the current directory
    Which,
    /// List secrets in the current scope (use / for the whole store)
    #[command(alias = "list")]
    Ls { path: Option<String> },
    /// Print a secret; walks up parent scopes to find it
    Show {
        name: String,
        #[arg(short, long)]
        clip: bool,
    },
    /// Find secrets by name, keyword or description (never decrypts)
    #[command(alias = "search")]
    Find { pattern: String },
    /// Search decrypted secret contents
    Grep { pattern: String },
    /// Add a secret (stdin if piped, hidden prompt on a terminal)
    #[command(alias = "add")]
    Insert {
        name: String,
        #[arg(short, long)]
        multiline: bool,
        #[arg(short, long)]
        echo: bool,
        #[arg(short, long)]
        force: bool,
        /// Keywords for lookup, comma-separated or repeated
        #[arg(short, long)]
        keyword: Vec<String>,
        /// Plaintext description; never put secrets here
        #[arg(short, long)]
        description: Option<String>,
    },
    /// Edit a secret in $EDITOR
    Edit { name: String },
    /// Generate a random secret
    Generate {
        name: String,
        length: Option<usize>,
        #[arg(short, long)]
        no_symbols: bool,
        #[arg(short, long)]
        clip: bool,
        /// Replace only the first line, keep the rest
        #[arg(short, long)]
        in_place: bool,
        #[arg(short, long)]
        force: bool,
        /// Do not print the value
        #[arg(short, long)]
        quiet: bool,
        #[arg(short, long)]
        keyword: Vec<String>,
        #[arg(short, long)]
        description: Option<String>,
    },
    /// Add keywords/description to a secret (metadata only, no decryption)
    Tag {
        name: String,
        keywords: Vec<String>,
        #[arg(short, long)]
        description: Option<String>,
        /// Remove the given keywords instead of adding
        #[arg(short, long)]
        remove: bool,
    },
    /// Show a secret's path, keywords and description without revealing it
    Info { name: String },
    /// Remove a secret or directory
    #[command(alias = "remove", alias = "delete")]
    Rm {
        name: String,
        #[arg(short, long)]
        recursive: bool,
        #[arg(short, long)]
        force: bool,
    },
    #[command(alias = "rename")]
    Mv { from: String, to: String },
    #[command(alias = "copy")]
    Cp { from: String, to: String },
    /// Run git in the store
    Git {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Pull (rebase) then push the store; --all syncs every vault
    Sync {
        #[arg(long)]
        all: bool,
    },
    /// Accept the current recipient lists after reviewing a change
    Trust,
    /// Install leak guards for a coding agent (claude or codex)
    Guard {
        target: GuardTarget,
        /// claude: write to ~/.claude/settings.json instead of this project
        #[arg(long)]
        user: bool,
    },
    /// PreToolUse hook: reads a tool call as JSON on stdin and blocks risky pazz usage
    Hook,
    /// Run a command with this scope's secrets as env vars; output is masked
    Run {
        #[arg(long)]
        no_mask: bool,
        #[arg(trailing_var_arg = true, required = true, allow_hyphen_values = true)]
        cmd: Vec<String>,
    },
    Completions { shell: clap_complete::Shell },
    #[command(hide = true, name = "__agent")]
    AgentServe { ttl: u64, vault: String },
    #[command(hide = true, name = "__clip")]
    ClipHold { secs: u64 },
    #[command(external_subcommand)]
    External(Vec<String>),
}

#[derive(clap::ValueEnum, Clone)]
enum GuardTarget {
    Claude,
    Codex,
}

#[derive(Subcommand)]
enum VaultCmd {
    /// Register a vault before `pazz init --vault NAME`
    Add {
        name: String,
        /// Store location (default ~/.pazz-stores/NAME)
        #[arg(long)]
        path: Option<String>,
    },
    Ls,
    /// Forget a vault (its repo and identity files are left in place)
    Rm { name: String },
}

fn main() {
    if let Err(e) = run() {
        eprintln!("pazz: {e:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    let v = cli.vault.as_deref();
    match &cli.cmd {
        Some(Cmd::Completions { .. } | Cmd::Vault { .. } | Cmd::Bind { .. } | Cmd::Unbind { .. } | Cmd::Status | Cmd::AgentServe { .. } | Cmd::ClipHold { .. } | Cmd::Guard { .. } | Cmd::Hook | Cmd::Sync { all: true }) => {}
        Some(Cmd::Unlock { all: true, .. } | Cmd::Lock { all: true }) => {}
        Some(Cmd::Init { .. }) => select_for_init(v)?,
        // unlocking needs the passphrase and locking only reduces access, so neither needs the terminal guard
        Some(Cmd::Unlock { .. } | Cmd::Lock { .. } | Cmd::Which) => vault::use_vault(vault::resolve(v, false)?),
        _ => vault::use_vault(vault::resolve(v, true)?),
    }
    match cli.cmd {
        None => ls(None),
        Some(Cmd::Init { remote, recipient, path, github }) => init(remote, recipient, path, github),
        Some(Cmd::Unlock { ttl, all }) => {
            let ttl_d = parse_ttl(&ttl)?;
            let targets = if all { vault::all()? } else { vec![vault::current()] };
            for t in targets {
                vault::use_vault(t);
                let id = store::load_identity()?;
                agent::unlock(&id, ttl_d)?;
                eprintln!("unlocked {} for {ttl}", vault::current().name);
            }
            Ok(())
        }
        Some(Cmd::Lock { all }) => {
            let targets = if all { vault::all()? } else { vec![vault::current()] };
            for t in targets {
                vault::use_vault(t);
                let _ = agent::lock();
            }
            eprintln!("locked");
            Ok(())
        }
        Some(Cmd::Status) => status(),
        Some(Cmd::Vault { cmd }) => vault_cmd(cmd),
        Some(Cmd::Bind { vault: name, path }) => {
            guard::require_human("bind")?;
            vault::by_name(&name)?;
            let p = path.unwrap_or(std::env::current_dir()?).canonicalize()?;
            let mut cfg = vault::load()?;
            cfg.bind.retain(|b| std::path::Path::new(&b.path) != p);
            cfg.bind.push(vault::Bind { path: p.to_string_lossy().into(), vault: name.clone() });
            vault::save(&cfg)?;
            eprintln!("{} -> {name}", p.display());
            Ok(())
        }
        Some(Cmd::Unbind { path }) => {
            guard::require_human("unbind")?;
            let p = path.unwrap_or(std::env::current_dir()?).canonicalize()?;
            let mut cfg = vault::load()?;
            cfg.bind.retain(|b| std::path::Path::new(&b.path) != p);
            vault::save(&cfg)
        }
        Some(Cmd::Which) => {
            println!("{}", vault::current().name);
            Ok(())
        }
        Some(Cmd::Ls { path }) => ls(path),
        Some(Cmd::Show { name, clip }) => show(&name, clip),
        Some(Cmd::External(a)) => show(&a[0], false),
        Some(Cmd::Find { pattern }) => {
            for s in store::all_secrets("").into_iter().filter(|s| store::matches(s, &pattern)) {
                println!("{s}{}", describe(&s));
            }
            Ok(())
        }
        Some(Cmd::Grep { pattern }) => {
            guard::require_reveal("grep")?;
            let p = pattern.to_lowercase();
            for s in store::all_secrets("") {
                let pt = store::read(&s)?;
                for line in String::from_utf8_lossy(&pt).lines().filter(|l| l.to_lowercase().contains(&p)) {
                    println!("{s}: {line}");
                }
            }
            Ok(())
        }
        Some(Cmd::Insert { name, multiline, echo, force, keyword, description }) => {
            insert(&name, multiline, echo, force, &keyword, description)
        }
        Some(Cmd::Tag { name, keywords, description, remove }) => tag(&name, &keywords, description, remove),
        Some(Cmd::Info { name }) => {
            let p = store::resolve_any(&name)?;
            println!("{p}{}", describe(&p));
            Ok(())
        }
        Some(Cmd::Edit { name }) => edit(&name),
        Some(Cmd::Generate { name, length, no_symbols, clip, in_place, force, quiet, keyword, description }) => {
            generate(&name, length.unwrap_or(25), no_symbols, clip, in_place, force, quiet, &keyword, description)
        }
        Some(Cmd::Rm { name, recursive, force }) => rm(&name, recursive, force),
        Some(Cmd::Mv { from, to }) => transfer(&from, &to, true),
        Some(Cmd::Cp { from, to }) => transfer(&from, &to, false),
        Some(Cmd::Git { args }) => {
            let a: Vec<&str> = args.iter().map(String::as_str).collect();
            if !store::git(&a)? {
                std::process::exit(1);
            }
            Ok(())
        }
        Some(Cmd::Sync { all }) => sync(all),
        Some(Cmd::Trust) => {
            guard::require_human("trust")?;
            for f in walkdir::WalkDir::new(store::store_dir()).into_iter().filter_entry(|e| e.file_name() != ".git").flatten() {
                if f.file_name() == store::RECIPIENTS {
                    println!("{}:", f.path().strip_prefix(store::store_dir())?.display());
                    print!("{}", std::fs::read_to_string(f.path())?);
                }
            }
            store::set_pin()?;
            eprintln!("recipients trusted");
            Ok(())
        }
        Some(Cmd::Guard { target, user }) => match target {
            GuardTarget::Claude => guard::install_claude(user),
            GuardTarget::Codex => guard::install_codex(),
        },
        Some(Cmd::Hook) => guard::hook(),
        Some(Cmd::Run { no_mask, cmd }) => run_with_secrets(&cmd, !no_mask),
        Some(Cmd::Completions { shell }) => {
            clap_complete::generate(shell, &mut Cli::command(), "pazz", &mut std::io::stdout());
            Ok(())
        }
        Some(Cmd::AgentServe { ttl, vault: name }) => {
            vault::use_vault(vault::by_name(&name)?);
            agent::serve(Duration::from_secs(ttl))
        }
        Some(Cmd::ClipHold { secs }) => clip_hold(secs),
    }
}

fn select_for_init(v: Option<&str>) -> Result<()> {
    match v {
        Some(n) if n != vault::DEFAULT || !vault::load()?.vaults.is_empty() => {
            vault::register(n, vault::VaultCfg::default())?;
            vault::use_vault(vault::by_name(n)?);
        }
        _ => vault::use_vault(vault::resolve(v, false)?),
    }
    Ok(())
}

fn status() -> Result<()> {
    let vaults = vault::all()?;
    let multi = vaults.len() > 1;
    let here = vault::resolve(None, false).ok().map(|v| v.name);
    for v in vaults {
        let name = v.name.clone();
        vault::use_vault(v);
        let state = match agent::remaining() {
            Some(d) => format!("unlocked ({}m left)", d.as_secs() / 60),
            None => "locked".to_string(),
        };
        if multi {
            let mark = if here.as_deref() == Some(&name) { "  <- this directory" } else { "" };
            println!("{name}: {state}{mark}");
        } else {
            println!("{state}");
        }
    }
    Ok(())
}

fn vault_cmd(cmd: VaultCmd) -> Result<()> {
    if !matches!(cmd, VaultCmd::Ls) {
        guard::require_human("vault")?;
    }
    match cmd {
        VaultCmd::Add { name, path } => {
            vault::validate_name(&name)?;
            if vault::load()?.vaults.contains_key(&name) {
                bail!("vault {name} already exists");
            }
            vault::register(&name, vault::VaultCfg { path })?;
            eprintln!("registered {name}; create it with `pazz init --vault {name}`");
        }
        VaultCmd::Ls => {
            let cfg = vault::load()?;
            for v in vault::all()? {
                println!("{}  {}", v.name, v.store.display());
                for b in cfg.bind.iter().filter(|b| b.vault == v.name) {
                    println!("  bound: {}", b.path);
                }
            }
        }
        VaultCmd::Rm { name } => {
            let mut cfg = vault::load()?;
            if cfg.vaults.remove(&name).is_none() {
                bail!("unknown vault {name}");
            }
            cfg.bind.retain(|b| b.vault != name);
            vault::save(&cfg)?;
            eprintln!("forgot {name}; its repo and identity files were left in place");
        }
    }
    Ok(())
}

fn parse_ttl(s: &str) -> Result<Duration> {
    let (n, unit) = s.split_at(s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len()));
    let n: u64 = n.parse().context("bad ttl")?;
    let mult = match unit {
        "" | "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86400,
        _ => bail!("bad ttl unit"),
    };
    Ok(Duration::from_secs(n * mult))
}

fn init(remote: Option<String>, recipients: Vec<String>, path: Option<String>, github: Option<String>) -> Result<()> {
    guard::require_human("init")?;
    let dir = store::store_dir();
    if let Some(url) = remote {
        let ok = Command::new("git").arg("clone").arg(&url).arg(&dir).status()?.success();
        if !ok {
            bail!("clone failed");
        }
        let wrapped = std::fs::read(dir.join(store::STORE_IDENTITY)).context("remote store has no identity")?;
        let idp = store::identity_path();
        std::fs::create_dir_all(idp.parent().unwrap())?;
        store::write_private(&idp, &wrapped)?;
        std::fs::copy(dir.join(store::STORE_PUBKEY), store::pubkey_path()).context("remote store has no public key")?;
        store::set_pin()?;
        eprintln!("store cloned; run `pazz unlock`");
        return Ok(());
    }

    if let Some(sub) = path {
        if recipients.is_empty() {
            bail!("-p requires --recipient");
        }
        let sub = store::target(&sub)?;
        // always keep our own key so re-encrypting can't lock us out
        let own = std::fs::read_to_string(store::pubkey_path()).context("no identity; run `pazz init`")?;
        let mut all = vec![crypto::parse_recipient(&own)?.to_string()];
        for r in &recipients {
            let r = crypto::parse_recipient(r)?.to_string();
            if !all.contains(&r) {
                all.push(r);
            }
        }
        // decrypt with the old recipient set before changing it
        let secrets = store::all_secrets(&sub);
        let plain: Vec<_> = secrets.iter().map(|s| store::read(s)).collect::<Result<_>>()?;
        std::fs::create_dir_all(dir.join(&sub))?;
        std::fs::write(dir.join(&sub).join(store::RECIPIENTS), all.join("\n") + "\n")?;
        store::set_pin()?;
        for (s, p) in secrets.iter().zip(plain) {
            store::write(s, &p)?;
        }
        store::commit(&format!("set recipients for {sub}"));
        return Ok(());
    }

    let idp = store::identity_path();
    if idp.exists() {
        bail!("identity already exists at {}", idp.display());
    }
    let id = age::x25519::Identity::generate();
    let pass = store::prompt_passphrase("New passphrase: ")?;
    if pass.expose_secret().chars().count() < 12 {
        eprintln!("warning: the wrapped key is stored in your repo, so a short passphrase can be brute-forced offline; use 12+ characters");
    }
    if store::prompt_passphrase("Repeat passphrase: ")?.expose_secret() != pass.expose_secret() {
        bail!("passphrases differ");
    }
    let wrapped = crypto::wrap_identity(&id, pass)?;
    std::fs::create_dir_all(idp.parent().unwrap())?;
    store::write_private(&idp, &wrapped)?;
    std::fs::create_dir_all(&dir)?;
    store::write_private(&dir.join(store::STORE_IDENTITY), &wrapped)?;
    let public = id.to_public().to_string();
    store::write_private(&dir.join(store::STORE_PUBKEY), public.as_bytes())?;
    store::write_private(&store::pubkey_path(), public.as_bytes())?;
    let mut recips = vec![public];
    recips.extend(recipients);
    std::fs::write(dir.join(store::RECIPIENTS), recips.join("\n") + "\n")?;
    if !dir.join(".git").exists() {
        store::git(&["init", "-q", "-b", "main"])?;
    }
    store::set_pin()?;
    store::commit("init pazz store");
    if let Some(repo) = github {
        let ok = Command::new("gh")
            .args(["repo", "create", &repo, "--private", "--source"])
            .arg(&dir)
            .args(["--remote", "origin", "--push"])
            .status()?
            .success();
        if !ok {
            bail!("gh repo create failed");
        }
    }
    eprintln!("store ready at {}", dir.display());
    Ok(())
}

fn ls(path: Option<String>) -> Result<()> {
    let prefix = match path.as_deref() {
        None => store::scope_prefix(),
        Some("/") => String::new(),
        Some(p) => store::target(p)?,
    };
    store::print_tree(&prefix);
    Ok(())
}

fn show(name: &str, clip: bool) -> Result<()> {
    guard::require_reveal("show")?;
    let path = match store::resolve_any(name) {
        Ok(p) => p,
        Err(e) => {
            let t = store::target(name)?;
            if store::is_dir(&t) {
                store::print_tree(&t);
                return Ok(());
            }
            return Err(e);
        }
    };
    let pt = store::read(&path)?;
    if clip {
        let first = String::from_utf8_lossy(&pt).lines().next().unwrap_or("").to_string();
        return clip_spawn(&first);
    }
    std::io::stdout().write_all(&pt)?;
    if !pt.ends_with(b"\n") && std::io::stdout().is_terminal() {
        println!();
    }
    Ok(())
}

fn read_value(multiline: bool, echo: bool) -> Result<Zeroizing<String>> {
    let mut s = Zeroizing::new(String::new());
    if !std::io::stdin().is_terminal() {
        std::io::stdin().read_to_string(&mut s)?;
        if s.ends_with('\n') {
            s.pop();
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
    Ok(s)
}

fn confirm(q: &str) -> Result<bool> {
    if !std::io::stdin().is_terminal() || guard::agent_session() {
        return Ok(false);
    }
    eprint!("{q} [y/N] ");
    let mut l = String::new();
    std::io::stdin().read_line(&mut l)?;
    Ok(l.trim().eq_ignore_ascii_case("y"))
}

fn describe(path: &str) -> String {
    let m = store::read_meta(path);
    let mut out = String::new();
    if !m.keywords.is_empty() {
        out += &format!("  [{}]", m.keywords.join(", "));
    }
    if !m.description.is_empty() {
        out += &format!("  {}", m.description);
    }
    out
}

/// Metadata is plaintext in git: never let a secret slip into it.
fn check_meta(keywords: &[String], description: Option<&str>, value: Option<&str>) -> Result<()> {
    for t in keywords.iter().map(String::as_str).chain(description) {
        let leaks_value = value.is_some_and(|v| v.len() >= 4 && t.contains(v));
        if leaks_value || guard::looks_secret(t) {
            bail!("keywords and descriptions are stored in plaintext; that text looks like a secret");
        }
    }
    Ok(())
}

fn apply_meta(path: &str, keywords: &[String], description: Option<String>, value: Option<&str>) -> Result<()> {
    if keywords.is_empty() && description.is_none() {
        return Ok(());
    }
    check_meta(keywords, description.as_deref(), value)?;
    let mut m = store::read_meta(path);
    for k in store::split_keywords(keywords) {
        if !m.keywords.contains(&k) {
            m.keywords.push(k);
        }
    }
    if let Some(d) = description {
        m.description = d;
    }
    store::write_meta(path, &m)
}

fn tag(name: &str, keywords: &[String], description: Option<String>, remove: bool) -> Result<()> {
    let p = store::resolve_any(name)?;
    if remove {
        let mut m = store::read_meta(&p);
        let drop = store::split_keywords(keywords);
        m.keywords.retain(|k| !drop.contains(k));
        store::write_meta(&p, &m)?;
    } else {
        apply_meta(&p, keywords, description, None)?;
    }
    store::commit(&format!("tag {p}"));
    Ok(())
}

fn insert(name: &str, multiline: bool, echo: bool, force: bool, keywords: &[String], description: Option<String>) -> Result<()> {
    let t = store::target(name)?;
    if store::exists(&t) && !force && !confirm(&format!("{t} exists, overwrite?"))? {
        bail!("not overwritten (use -f)");
    }
    let v = read_value(multiline, echo)?;
    check_meta(keywords, description.as_deref(), Some(&v))?;
    store::write(&t, v.as_bytes())?;
    apply_meta(&t, keywords, description, Some(&v))?;
    store::commit(&format!("add {t}"));
    Ok(())
}

fn edit(name: &str) -> Result<()> {
    guard::require_reveal("edit")?;
    let t = store::resolve(name).or_else(|_| store::target(name))?;
    let old = if store::exists(&t) { store::read(&t)? } else { Zeroizing::new(Vec::new()) };
    // tmpfs where available so plaintext never reaches disk; the dir is random and 0700
    #[cfg(unix)]
    let base = if std::path::Path::new("/dev/shm").is_dir() { std::path::PathBuf::from("/dev/shm") } else { std::env::temp_dir() };
    #[cfg(not(unix))]
    let base = std::env::temp_dir();
    let tmpdir = tempfile::Builder::new().prefix("pazz-").tempdir_in(base)?;
    let tmp = tmpdir.path().join("secret.txt");
    store::write_private(&tmp, &old)?;
    let editor = std::env::var("EDITOR").unwrap_or_else(|_| if cfg!(windows) { "notepad".into() } else { "vi".into() });
    let mut parts = editor.split_whitespace();
    let status = Command::new(parts.next().unwrap()).args(parts).arg(&tmp).status();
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
    store::write(&t, &new)?;
    store::commit(&format!("edit {t}"));
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn generate(name: &str, len: usize, no_symbols: bool, clip: bool, in_place: bool, force: bool, quiet: bool, keywords: &[String], description: Option<String>) -> Result<()> {
    use rand::RngExt;
    let t = store::target(name)?;
    let exists = store::exists(&t);
    if exists && !force && !in_place && !confirm(&format!("{t} exists, overwrite?"))? {
        bail!("not overwritten (use -f)");
    }
    let alpha: &[u8] = if no_symbols {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    } else {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*()-_=+[]{};:,.<>?"
    };
    let mut rng = rand::rng();
    let pw = Zeroizing::new((0..len).map(|_| alpha[rng.random_range(0..alpha.len())] as char).collect::<String>());
    let content = if in_place && exists {
        let old = store::read(&t)?;
        let old = String::from_utf8_lossy(&old).to_string();
        let rest = old.split_once('\n').map(|x| x.1).unwrap_or("");
        Zeroizing::new(format!("{}\n{rest}", *pw))
    } else {
        Zeroizing::new(pw.to_string())
    };
    check_meta(keywords, description.as_deref(), Some(&pw))?;
    store::write(&t, content.as_bytes())?;
    apply_meta(&t, keywords, description, Some(&pw))?;
    store::commit(&format!("generate {t}"));
    if clip {
        guard::require_reveal("generate -c")?;
        clip_spawn(&pw)?;
    } else if !quiet {
        if guard::can_reveal() {
            println!("{}", *pw);
        } else {
            eprintln!("stored {t}; value not printed (no terminal or agent session)");
        }
    }
    Ok(())
}

fn rm(name: &str, recursive: bool, force: bool) -> Result<()> {
    let t = store::resolve(name).unwrap_or(store::target(name)?);
    if !force && !confirm(&format!("remove {t}?"))? {
        bail!("aborted (use -f)");
    }
    if store::exists(&t) {
        std::fs::remove_file(store::file(&t))?;
        let _ = std::fs::remove_file(store::meta_file(&t));
    } else if store::is_dir(&t) {
        if !recursive {
            bail!("{t} is a directory (use -r)");
        }
        std::fs::remove_dir_all(store::store_dir().join(&t))?;
    } else {
        bail!("{name} not found");
    }
    store::commit(&format!("remove {t}"));
    Ok(())
}

fn split_spec(s: &str) -> (Option<vault::Vault>, String) {
    if let Some((v, rest)) = s.split_once(':')
        && let Ok(found) = vault::by_name(v) {
            return (Some(found), rest.to_string());
        }
    (None, s.to_string())
}

fn transfer(from: &str, to: &str, remove: bool) -> Result<()> {
    let (sv, from_p) = split_spec(from);
    let (dv, to_p) = split_spec(to);
    let cur = vault::current();
    let (sv, dv) = (sv.unwrap_or(cur.clone()), dv.unwrap_or(cur));
    if sv.name == dv.name {
        vault::use_vault(sv);
        return transfer_within(&from_p, &to_p, remove);
    }
    let verb = if remove { "move" } else { "copy" };
    if !confirm(&format!("{verb} from vault {} to vault {}?", sv.name, dv.name))? {
        bail!("cross-vault {verb} needs a terminal and your confirmation");
    }
    vault::use_vault(sv.clone());
    let src = store::resolve(&from_p).unwrap_or(store::target(&from_p)?);
    let mut items: Vec<(String, Zeroizing<Vec<u8>>, store::Meta)> = Vec::new();
    if store::exists(&src) {
        items.push((String::new(), store::read(&src)?, store::read_meta(&src)));
    } else if store::is_dir(&src) {
        for s in store::all_secrets(&src) {
            items.push((s[src.len() + 1..].to_string(), store::read(&s)?, store::read_meta(&s)));
        }
    } else {
        bail!("{from_p} not found in vault {}", sv.name);
    }
    vault::use_vault(dv);
    let dst = store::target(&to_p)?;
    for (suffix, pt, meta) in &items {
        let d = match (suffix.is_empty(), store::is_dir(&dst)) {
            (true, true) => format!("{dst}/{}", src.rsplit('/').next().unwrap()),
            (true, false) => dst.clone(),
            _ => format!("{dst}/{suffix}"),
        };
        store::write(&d, pt)?;
        store::write_meta(&d, meta)?;
    }
    store::commit(&format!("import from vault {}", sv.name));
    if remove {
        vault::use_vault(sv);
        if store::exists(&src) {
            std::fs::remove_file(store::file(&src))?;
            let _ = std::fs::remove_file(store::meta_file(&src));
        } else {
            std::fs::remove_dir_all(store::store_dir().join(&src))?;
        }
        store::commit(&format!("move {src} out"));
    }
    Ok(())
}

fn transfer_within(from: &str, to: &str, remove: bool) -> Result<()> {
    let src = store::resolve(from).unwrap_or(store::target(from)?);
    let dst = store::target(to)?;
    let pairs: Vec<(String, String)> = if store::exists(&src) {
        let d = if store::is_dir(&dst) { format!("{dst}/{}", src.rsplit('/').next().unwrap()) } else { dst.clone() };
        vec![(src.clone(), d)]
    } else if store::is_dir(&src) {
        store::all_secrets(&src).into_iter().map(|s| (s.clone(), format!("{dst}/{}", &s[src.len() + 1..]))).collect()
    } else {
        bail!("{from} not found");
    };
    for (s, d) in &pairs {
        let pt = store::read(s)?;
        store::write(d, &pt)?;
        store::write_meta(d, &store::read_meta(s))?;
    }
    if remove {
        for (s, _) in &pairs {
            std::fs::remove_file(store::file(s))?;
            let _ = std::fs::remove_file(store::meta_file(s));
        }
    }
    store::commit(&format!("{} {src} to {dst}", if remove { "move" } else { "copy" }));
    Ok(())
}

fn env_name(s: &str) -> String {
    s.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_uppercase() } else { '_' }).collect()
}

/// Secrets directly in the scope dir and each parent; deeper scopes override.
fn scope_secrets() -> Result<Vec<(String, Zeroizing<String>)>> {
    let mut prefixes = vec![String::new()];
    let mut acc = String::new();
    for part in store::scope_prefix().split('/').filter(|p| !p.is_empty()) {
        acc = if acc.is_empty() { part.into() } else { format!("{acc}/{part}") };
        prefixes.push(acc.clone());
    }
    let mut out: Vec<(String, Zeroizing<String>)> = Vec::new();
    for p in prefixes {
        for s in store::all_secrets(&p) {
            let rest = if p.is_empty() { &s[..] } else { &s[p.len() + 1..] };
            if rest.contains('/') {
                continue;
            }
            let v = Zeroizing::new(String::from_utf8_lossy(&store::read(&s)?).trim_end_matches('\n').to_string());
            let k = env_name(rest);
            out.retain(|(e, _)| *e != k);
            out.push((k, v));
        }
    }
    Ok(out)
}

fn run_with_secrets(cmd: &[String], mask: bool) -> Result<()> {
    let secrets = scope_secrets()?;
    if vault::is_multi() {
        eprintln!("[pazz] vault: {}", vault::current().name);
    }
    let mut c = Command::new(&cmd[0]);
    c.args(&cmd[1..]);
    for (k, v) in &secrets {
        c.env(k, v.as_str());
    }
    if !mask {
        guard::require_reveal("run --no-mask")?;
        std::process::exit(c.status()?.code().unwrap_or(1));
    }
    c.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = c.spawn().with_context(|| format!("running {}", cmd[0]))?;
    let needles = mask_needles(secrets.iter().map(|(_, v)| v.as_str()));
    let pump = |mut r: Box<dyn Read + Send>, err: bool| {
        let needles = needles.clone();
        std::thread::spawn(move || {
            let mut br = std::io::BufReader::new(&mut r);
            let mut buf = Vec::new();
            while br.read_until(b'\n', &mut buf).unwrap_or(0) > 0 {
                let out = mask_bytes(&buf, &needles);
                if err {
                    let _ = std::io::stderr().write_all(&out);
                } else {
                    let _ = std::io::stdout().write_all(&out);
                    let _ = std::io::stdout().flush();
                }
                buf.clear();
            }
        })
    };
    let t1 = pump(Box::new(child.stdout.take().unwrap()), false);
    let t2 = pump(Box::new(child.stderr.take().unwrap()), true);
    let status = child.wait()?;
    let _ = (t1.join(), t2.join());
    std::process::exit(status.code().unwrap_or(1));
}

/// Everything we will hide: each secret, each line of a multi-line secret, and its common encodings.
fn mask_needles<'a>(values: impl Iterator<Item = &'a str>) -> Vec<Vec<u8>> {
    use base64::Engine;
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
    let mut set = std::collections::BTreeSet::new();
    for v in values {
        for piece in std::iter::once(v).chain(v.lines()) {
            let piece = piece.trim();
            if piece.len() < 4 {
                continue;
            }
            let b = piece.as_bytes();
            set.insert(b.to_vec());
            for e in [STANDARD.encode(b), STANDARD_NO_PAD.encode(b), URL_SAFE.encode(b), URL_SAFE_NO_PAD.encode(b)] {
                set.insert(e.into_bytes());
            }
            let pct = |upper: bool| {
                b.iter()
                    .map(|c| match c {
                        b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (*c as char).to_string(),
                        _ if upper => format!("%{c:02X}"),
                        _ => format!("%{c:02x}"),
                    })
                    .collect::<String>()
            };
            set.insert(pct(true).into_bytes());
            set.insert(pct(false).into_bytes());
            set.insert(b.iter().map(|c| format!("{c:02x}")).collect::<String>().into_bytes());
            if let Ok(j) = serde_json::to_string(piece) {
                set.insert(j.as_bytes()[1..j.len() - 1].to_vec());
            }
        }
    }
    let mut v: Vec<Vec<u8>> = set.into_iter().filter(|n| n.len() >= 4).collect();
    v.sort_by_key(|n| std::cmp::Reverse(n.len()));
    v
}

fn mask_bytes(input: &[u8], needles: &[Vec<u8>]) -> Vec<u8> {
    let mut out = input.to_vec();
    for n in needles {
        let mut i = 0;
        let mut next = Vec::with_capacity(out.len());
        while i < out.len() {
            if out[i..].starts_with(n) {
                next.extend_from_slice(b"***");
                i += n.len();
            } else {
                next.push(out[i]);
                i += 1;
            }
        }
        out = next;
    }
    out
}

fn sync(all: bool) -> Result<()> {
    let targets = if all { vault::all()? } else { vec![vault::current()] };
    let mut failed = Vec::new();
    for t in targets {
        let name = t.name.clone();
        vault::use_vault(t);
        if !store::store_dir().join(".git").exists() {
            continue;
        }
        if let Err(e) = sync_one() {
            eprintln!("{name}: {e:#}");
            failed.push(name);
        } else if all {
            eprintln!("{name}: synced");
        }
    }
    if !failed.is_empty() {
        bail!("sync failed for: {}", failed.join(", "));
    }
    Ok(())
}

fn sync_one() -> Result<()> {
    let git = |a: &[&str]| -> Result<String> {
        let o = Command::new("git").arg("-C").arg(store::store_dir()).args(a).output()?;
        if !o.status.success() {
            bail!("git {}: {}", a.join(" "), String::from_utf8_lossy(&o.stderr).trim());
        }
        Ok(String::from_utf8_lossy(&o.stdout).into_owned())
    };
    if git(&["remote"])?.trim().is_empty() {
        bail!("no remote; add one with `pazz git remote add origin <url>`");
    }
    if git(&["pull", "--rebase"]).is_err() {
        let files = git(&["diff", "--name-only", "--diff-filter=U"]).unwrap_or_default();
        let _ = git(&["rebase", "--abort"]);
        bail!("pull conflicted (the same secret changed on two machines); nothing was lost. Conflicting files:\n{}\nResolve with `pazz git ...`, or re-enter one version with `pazz insert -f`", files.trim());
    }
    if !store::pin_matches() {
        bail!("pulled changes alter who can read new secrets (.age-recipients). Not pushing. Review with `pazz git log -p`, then `pazz trust` if expected");
    }
    git(&["push"])?;
    Ok(())
}

fn clip_spawn(text: &str) -> Result<()> {
    let mut c = Command::new(std::env::current_exe()?)
        .arg("__clip")
        .arg("45")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    c.stdin.take().unwrap().write_all(text.as_bytes())?;
    eprintln!("copied; clears in 45s");
    Ok(())
}

fn clip_hold(secs: u64) -> Result<()> {
    let mut text = String::new();
    std::io::stdin().read_to_string(&mut text)?;
    let mut cb = arboard::Clipboard::new()?;
    cb.set_text(text.clone())?;
    std::thread::sleep(Duration::from_secs(secs));
    if cb.get_text().is_ok_and(|t| t == text) {
        cb.clear()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ttl_units() {
        assert_eq!(parse_ttl("90").unwrap().as_secs(), 90);
        assert_eq!(parse_ttl("30m").unwrap().as_secs(), 1800);
        assert_eq!(parse_ttl("8h").unwrap().as_secs(), 28800);
        assert_eq!(parse_ttl("2d").unwrap().as_secs(), 172800);
        assert!(parse_ttl("5x").is_err());
        assert!(parse_ttl("h").is_err());
    }

    #[test]
    fn env_names() {
        assert_eq!(env_name("db-url"), "DB_URL");
        assert_eq!(env_name("my.api key"), "MY_API_KEY");
    }
}
