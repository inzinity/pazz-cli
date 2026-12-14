//! Deployed agents: an agent running on a server, in CI or in a cloud dev environment uses the secrets
//! of one folder, with no human there to unlock anything.
//!
//! On your machine, `pazz deploy add` makes a machine key, adds it as a recipient of exactly one
//! folder (re-encrypting it) and gives you a token: the key, the folder, and the signer keys the
//! deployment will trust. In the deployment, `pazz deploy serve` (a sidecar the agent talks to) or
//! `pazz deploy run` (a CI step) reads a checkout of the vault with that key. It is read-only: it has
//! no signing key, and it trusts the signers pinned in its token rather than whatever the checked-out
//! repo lists, so a compromised repo cannot change what it believes.
use crate::ctx::Ctx;
use crate::{broker, runner, store, vault};
use age::secrecy::ExposeSecret;
use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use pazz_store_age::crypto;
use serde::{Deserialize, Serialize};
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use zeroize::Zeroizing;

const TOKEN_PREFIX: &str = "pazzdeploy2_";
/// Tokens from before vault format 2: no vault id, no expiry requirement. Still accepted.
const TOKEN_PREFIX_V1: &str = "pazzdeploy1_";
use store::DEPLOY_MARK as MARK;

#[derive(Serialize, Deserialize)]
struct Token {
    name: String,
    folder: String,
    key: String,
    signers: Vec<String>,
    /// The vault's version clock when the token was made: a checkout older than this is a rollback
    floor: pazz_store_age::manifest::Clock,
    /// Last day (days since 1970) the token is used; none means it never expires
    until: Option<i64>,
    /// The vault the token was made for (v2 tokens): another vault's signed state is refused
    #[serde(default, skip_serializing_if = "Option::is_none")]
    vault: Option<String>,
    /// The vault's manifests carried an expiry when the token was made: one without is a downgrade
    #[serde(default)]
    requires_expiry: bool,
}

fn check_name(n: &str) -> Result<()> {
    pazz_core::check_word(n, "deployment", 40)
}

/// Every deployment in this vault: (name, folder, public key), once per folder it can read.
fn list(cx: &Ctx) -> Result<Vec<(String, String, String)>> {
    let g = cx.age()?;
    let root = store::store_dir(cx);
    let mut out = Vec::new();
    for e in walkdir::WalkDir::new(&root)
        .into_iter()
        .filter_entry(|e| e.file_name() != ".git")
        .flatten()
        .filter(|e| e.file_name() == store::RECIPIENTS && e.file_type().is_file())
    {
        let folder = e
            .path()
            .parent()
            .and_then(|p| p.strip_prefix(&root).ok())
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_default();
        let text = store::read_capped(g, e.path(), store::TRUST_CAP)
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_default();
        let mut lines = text.lines().map(str::trim).filter(|l| !l.is_empty());
        while let Some(l) = lines.next() {
            if let Some(name) = l.strip_prefix(MARK) {
                let key = lines.next().unwrap_or_default().to_string();
                out.push((name.trim().to_string(), folder.clone(), key));
            }
        }
    }
    out.sort();
    Ok(out)
}

pub fn ls(cx: &Ctx) -> Result<()> {
    for (name, folder, key) in list(cx)? {
        println!(
            "{}  {}  {}…",
            pazz_core::clean(&name),
            pazz_core::clean(&folder),
            pazz_core::clean(&key.chars().take(16).collect::<String>())
        );
    }
    Ok(())
}

pub fn add(cx: &Ctx, name: &str, path: &str, out: Option<PathBuf>, days: u32) -> Result<()> {
    check_name(name)?;
    if list(cx)?.iter().any(|(n, _, _)| n == name) {
        bail!("deployment {name} exists; remove it first with `pazz deploy rm {name}`");
    }
    if path.trim_matches('/').is_empty() {
        bail!("a deployment gets one folder, never the whole vault");
    }
    let folder = store::target_without_env(path)?;
    // where the token goes is settled before anything changes
    if out.is_none() && !std::io::stdout().is_terminal() {
        bail!("give --out <file> for the token (it is printed only to a terminal)");
    }
    // the token file is created before the vault changes: a deployment whose token couldn't be
    // written would exist with no way to use it
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut token_file = match &out {
        Some(o) => Some(
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(o)
                .with_context(|| format!("can't create {} for the token (it must not exist yet)", o.display()))?,
        ),
        None => None,
    };
    let made = (|| -> Result<Zeroizing<String>> {
        // age never mixes key kinds in one file: a deployment's key is the vault's kind
        let id = if store::is_pq(cx.age()?) {
            crypto::Identity::generate_pq()
        } else {
            crypto::Identity::generate_classic()
        };
        // its own file, if it has one; otherwise a file with just this key, so the folder keeps
        // following its parent's members (see pazz_store_age::recipient_lines)
        let (file, text) = store::folder_recipients(cx.age()?, &folder)?;
        let text = if file == store::store_dir(cx).join(&folder).join(store::RECIPIENTS) {
            text.trim_end().to_string() + "\n"
        } else {
            String::new()
        };
        let text = format!("{text}{MARK}{name}\n{}\n", id.to_public());
        store::set_folder_recipients(cx, &folder, &text)?;
        store::commit(cx, &format!("deploy {name}: may read {folder}{}", store::REENCRYPTED));
        issue(cx, name, &folder, &id, days)
    })();
    let token = match made {
        Ok(t) => t,
        Err(e) => {
            if let Some(o) = &out {
                let _ = std::fs::remove_file(o);
            }
            return Err(e);
        }
    };
    match (&mut token_file, &out) {
        (Some(f), Some(o)) => {
            f.write_all(token.as_bytes())?;
            eprintln!(
                "[pazz] token for {name} written to {} (shown nowhere else)",
                o.display()
            );
        }
        _ => println!("{}", token.as_str()),
    }
    eprintln!(
        "[pazz] deployment {name} may read {folder}, and nothing else{}. Next:",
        if days > 0 {
            format!(
                ", until {}",
                pazz_core::date_string(pazz_core::today() + i64::from(days))
            )
        } else {
            String::new()
        }
    );
    eprintln!("  1. pazz sync                     publish the re-encrypted folder");
    eprintln!("  2. store the token as a secret   PAZZ_DEPLOY (or a file named by PAZZ_DEPLOY_FILE)");
    eprintln!("  3. give the deployment a read-only checkout of the vault repo, as PAZZ_DIR");
    eprintln!("  4. run `pazz deploy serve` next to the agent, or `pazz deploy run -- <cmd>` in CI");
    eprintln!("  revoke: pazz deploy rm {name}, then rotate the values it could read");
    Ok(())
}

/// A token for a deployment whose key the vault, as signed now, already lists.
pub fn issue(cx: &Ctx, name: &str, folder: &str, id: &crypto::Identity, days: u32) -> Result<Zeroizing<String>> {
    let signers = std::fs::read_to_string(store::store_dir(cx).join(store::SIGNERS))?
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(String::from)
        .collect();
    let m = crate::store::manifest(cx)?;
    Ok(Zeroizing::new(format!(
        "{TOKEN_PREFIX}{}",
        B64.encode(serde_json::to_vec(&Token {
            name: name.into(),
            folder: folder.into(),
            key: id.to_string().expose_secret().to_string(),
            signers,
            floor: m.clock,
            until: (days > 0).then(|| pazz_core::today() + i64::from(days)),
            vault: m.vault,
            requires_expiry: m.expires.is_some(),
        })?)
    )))
}

pub fn rm(cx: &Ctx, name: &str) -> Result<()> {
    let folders: Vec<String> = list(cx)?
        .into_iter()
        .filter(|(n, _, _)| n == name)
        .map(|(_, f, _)| f)
        .collect();
    if folders.is_empty() {
        bail!("no deployment named {}", pazz_core::clean(name));
    }
    let root = store::store_dir(cx);
    let mut readable = Vec::new();
    for folder in &folders {
        let text = std::fs::read_to_string(root.join(folder).join(store::RECIPIENTS))?;
        let mut kept = Vec::new();
        let mut lines = text.lines().filter(|l| !l.trim().is_empty());
        while let Some(l) = lines.next() {
            if l.trim().strip_prefix(MARK).map(str::trim) == Some(name) {
                lines.next();
            } else {
                kept.push(l);
            }
        }
        readable.extend(
            store::all_secrets(cx, folder)?
                .into_iter()
                .filter(|s| !s[folder.len() + 1..].contains('/')),
        );
        store::set_folder_recipients(cx, folder, &(kept.join("\n") + "\n"))?;
    }
    store::commit(cx, &format!("deploy {name}: revoked{}", store::REENCRYPTED));
    eprintln!("[pazz] revoked {name}; run `pazz sync`. It could read, so rotate:");
    for s in readable {
        eprintln!("  {}", pazz_core::clean(&s));
    }
    Ok(())
}

fn token() -> Result<Token> {
    let raw = Zeroizing::new(
        match (std::env::var("PAZZ_DEPLOY"), std::env::var("PAZZ_DEPLOY_FILE")) {
            (Ok(t), _) => t,
            (_, Ok(f)) => {
                if std::fs::metadata(&f).with_context(|| format!("{f} missing"))?.len() > 64 << 10 {
                    bail!("{f} is too large to be a deployment token");
                }
                std::fs::read_to_string(&f)?
            }
            _ => bail!("set PAZZ_DEPLOY (the token from `pazz deploy add`) or PAZZ_DEPLOY_FILE"),
        },
    );
    let (v2, body) = match raw.trim().strip_prefix(TOKEN_PREFIX) {
        Some(b) => (true, b),
        None => (
            false,
            raw.trim()
                .strip_prefix(TOKEN_PREFIX_V1)
                .context("not a pazz deployment token")?,
        ),
    };
    let json = Zeroizing::new(B64.decode(body).context("damaged deployment token")?);
    let t: Token = serde_json::from_slice(&json).context("damaged deployment token")?;
    if v2 && t.vault.is_none() {
        bail!("damaged deployment token");
    }
    Ok(t)
}

/// Sets this process up as the deployment: the vault checkout in PAZZ_DIR, the machine key, and
/// only the signers pinned in the token.
fn machine(allow_expired: bool) -> Result<(Token, Ctx)> {
    let t = token()?;
    let ctx = Ctx::new(vault::resolve(None, false)?, None);
    let cx = &ctx;
    store::forbid_prompts();
    store::pin_signers(
        t.signers
            .iter()
            .map(|s| crypto::parse_signer(s))
            .collect::<Result<_>>()?,
    );
    let id = crypto::Identity::from_str(&t.key).context("deployment key")?;
    store::cache_identity(&cx.vault, &crypto::VaultKey::new(id));
    check_name(&t.name)?;
    if t.folder.is_empty() {
        bail!("damaged deployment token");
    }
    pazz_core::check_name(&t.folder)?;
    // verify the checkout against the pinned signers now: a vault it can't trust, or a checkout
    // with its manifest deleted, must stop the deployment, not look like an empty folder
    if !store::store_dir(cx).join(pazz_store_age::manifest::FILE).exists() {
        bail!(
            "{} has no signed manifest; is PAZZ_DIR a checkout of the vault?",
            store::store_dir(cx).display()
        );
    }
    still_valid(cx, &t)?;
    let m = crate::store::manifest(cx)?;
    // a fresh container remembers no newer state: only a signature that expires says this one isn't
    // an old one served again
    if pazz_store_age::manifest::expired(&m) {
        let when = m.expires.clone().unwrap_or_default();
        if !allow_expired {
            bail!(
                "the vault's signed state expired at {when}: it may be an old state served again, or no one has synced the vault for its whole window. Run `pazz sync` on a machine with the key; in an emergency a person can start `pazz deploy serve --allow-expired`"
            );
        }
        eprintln!("[pazz deploy] WARNING: serving a vault state that expired at {when} (--allow-expired)");
    }
    warn_expiry(cx, &m);
    Ok((t, ctx))
}

/// Not about time, so checked on every request too: the vault the token is for, and no state from
/// before the vault's manifests expired.
fn check_state(t: &Token, m: &pazz_store_age::manifest::Manifest) -> Result<()> {
    if (t.vault.is_some() || t.requires_expiry) && m.format.is_none() {
        bail!(
            "this checkout's manifest is in the format before vault format 2 (no expiry, no vault id), though the vault's had them when the token was made: an older state served again, or one signed by an older pazz on a machine that writes to the vault (upgrade it, then `pazz sync`); not using it"
        );
    }
    if let Some(v) = &t.vault
        && m.vault.as_ref() != Some(v)
    {
        bail!("this checkout is not the vault the token was made for; not using it");
    }
    Ok(())
}

/// At most once an hour, so a sidecar refreshing every minute doesn't flood its log.
fn warn_expiry(cx: &Ctx, m: &pazz_store_age::manifest::Manifest) {
    static LAST: std::sync::Mutex<i64> = std::sync::Mutex::new(i64::MIN);
    let Some(w) = cx.git().and_then(|g| pazz_store_age::manifest::expiry_warning(g, m)) else {
        return;
    };
    let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
    let now = pazz_store_age::manifest::now();
    if now.saturating_sub(*last) >= 3600 {
        *last = now;
        eprintln!("[pazz deploy] {w}");
    }
}

/// The token's expiry and rollback floor, against the checkout as it is now: checked at start and
/// again on every request a long-running sidecar answers, since the pod and the checkout outlive
/// the moment it started. The newest state used is remembered, as on a developer's machine, so a
/// restart can't be served an older one: `manifest::load` refuses anything below it.
fn still_valid(cx: &Ctx, t: &Token) -> Result<()> {
    let m = crate::store::manifest(cx)?;
    check_state(t, &m)?;
    if !pazz_store_age::manifest::covers(&pazz_store_age::manifest::acked(cx.age()?)?, &m.clock) {
        pazz_store_age::manifest::ack(cx.age()?, &m.clock).context("recording the vault state this deployment uses")?;
    }
    // the checkout must be at least as new as the vault was when the token was made: someone who
    // can push can't serve the deployment a state from before it existed (e.g. a value since rotated)
    if t.floor
        .iter()
        .any(|(dev, n)| m.clock.get(dev).copied().unwrap_or(0) < *n)
    {
        bail!("this checkout is older than the vault was when the token was made (rolled back?); not using it");
    }
    if t.until.is_some_and(|d| pazz_core::today() > d) {
        bail!(
            "deployment token {} expired on {}; issue a new one with `pazz deploy add` and `pazz deploy rm` the old one",
            pazz_core::clean(&t.name),
            pazz_core::date_string(t.until.unwrap_or_default())
        );
    }
    Ok(())
}

static SERVING: std::sync::OnceLock<Token> = std::sync::OnceLock::new();

/// For the sidecar's broker, before each release.
pub fn serving_still_valid(cx: &Ctx) -> Result<()> {
    SERVING.get().map_or(Ok(()), |t| still_valid(cx, t))
}

/// CI and scripts: run one command with the folder's secrets, masked in its output.
pub fn run(cmd: &[String]) -> Result<()> {
    let (t, cx) = machine(false)?;
    let secrets = runner::folder_secrets(&cx, &t.folder)?;
    std::process::exit(runner::exec(cmd, &secrets, &[], true)?)
}

/// Fetches the vault repo and moves the checkout to it, but only to a state whose manifest the
/// token's signers signed and that is no older than the one served now: whoever can push can't
/// serve a running deployment an earlier state (a value since rotated).
fn refresh_checkout(cx: &Ctx) -> Result<()> {
    let dir = store::store_dir(cx);
    let git = |args: &[&str]| -> Result<Vec<u8>> {
        let o = std::process::Command::new("git")
            .arg("-C")
            .arg(&dir)
            .args(args)
            .output()?;
        if !o.status.success() {
            bail!(
                "git {}: {}",
                args[0],
                pazz_core::clean(String::from_utf8_lossy(&o.stderr).trim())
            );
        }
        Ok(o.stdout)
    };
    git(&["fetch", "-q", "origin", "HEAD"])?;
    for (f, cap) in [(".pazz-manifest", 16 << 20), (".pazz-manifest.sig", 1024)] {
        let size = git(&["cat-file", "-s", &format!("FETCH_HEAD:{f}")])?;
        if String::from_utf8_lossy(&size).trim().parse::<u64>()? > cap {
            bail!("the fetched manifest is too large");
        }
    }
    let json = git(&["show", "FETCH_HEAD:.pazz-manifest"])?;
    let sig = git(&["show", "FETCH_HEAD:.pazz-manifest.sig"])?;
    let new = pazz_store_age::manifest::parse_verified(cx.age()?, &json, &sig)?;
    let current = crate::store::manifest(cx)?;
    if new.clock == current.clock && new.entries == current.entries {
        warn_expiry(cx, &current);
        return Ok(());
    }
    // equal clocks with different entries are concurrent states, neither newer
    if new.clock == current.clock || !pazz_store_age::manifest::covers(&new.clock, &current.clock) {
        bail!("the remote's vault is older than the one served (rolled back?); not using it");
    }
    check_state(SERVING.get().context("deployment token")?, &new)?;
    if pazz_store_age::manifest::expired(&new) {
        bail!(
            "the remote's vault state expired at {}; still serving the one verified before",
            new.expires.unwrap_or_default()
        );
    }
    warn_expiry(cx, &new);
    let _moving = pazz_broker::CHECKOUT.write().unwrap_or_else(|e| e.into_inner());
    let before = git(&["rev-parse", "HEAD"])?;
    let before = String::from_utf8_lossy(&before).trim().to_string();
    git(&["reset", "-q", "--hard", "FETCH_HEAD"])?;
    pazz_store_age::manifest::invalidate(cx.age()?);
    // the files must match the manifest just verified; checked while no request can read them, so a
    // tampered tree is never served and the last good one stays
    let problems = match crate::store::manifest(cx) {
        Ok(m) => pazz_store_age::manifest::audit(cx.age()?, &m),
        Err(e) => vec![format!("{e:#}")],
    };
    if !problems.is_empty() {
        git(&["reset", "-q", "--hard", &before])?;
        pazz_store_age::manifest::invalidate(cx.age()?);
        bail!(
            "the remote's files don't match its signed manifest ({}); not using it",
            pazz_core::clean(&problems.join("; "))
        );
    }
    eprintln!("[pazz deploy] serving the vault repo as it is now");
    Ok(())
}

/// Next to an agent: serve the folder on a socket the agent's container shares (e.g. a pod volume).
/// The agent sets PAZZ_BROKER to it and uses `pazz run` / `pazz ls`; it never holds the key.
pub fn serve(socket: &Path, users: &[String], refresh: Option<std::time::Duration>, allow_expired: bool) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;
    let (t, cx) = machine(allow_expired)?;
    let _ = SERVING.set(t);
    let t = SERVING.get().context("deployment token")?;
    if let Some(every) = refresh {
        if !store::store_dir(&cx).join(".git").exists() {
            bail!("--refresh needs the checkout to be a git clone of the vault repo");
        }
        // its own context: what it caches is the state it last moved the checkout to
        let refresher = Ctx::new(cx.vault.clone(), None);
        std::thread::spawn(move || {
            loop {
                std::thread::sleep(every);
                if let Err(e) = refresh_checkout(&refresher) {
                    eprintln!("[pazz deploy] refresh: {e:#}; still serving the checkout as it was");
                }
            }
        });
    }
    let uids = if users.is_empty() {
        vec![unsafe { libc::getuid() }]
    } else {
        users.iter().map(|u| pazz_broker::uid_of(u)).collect::<Result<_>>()?
    };
    let policy = pazz_broker::Policy {
        uids,
        allow: Vec::new(),
        confirm: pazz_broker::Confirm::Off,
        approvals: Default::default(),
        include_parents: false,
        envs: Vec::new(),
        opened: Vec::new(),
        no_hosted: false,
        held: None,
        session: None,
        map: Vec::new(),
        fixed: Some(t.folder.clone()),
        homes: Vec::new(),
        vault: None,
        placeholders: Some(Default::default()),
        host: broker::Cli {
            deployment: Some(cx.vault.clone()),
        },
    };
    let dir = socket.parent().context("bad socket path")?;
    pazz_broker::secure_dir(dir)?;
    // replace a stale socket, never anything else someone put at that path
    if let Ok(m) = std::fs::symlink_metadata(socket) {
        use std::os::unix::fs::FileTypeExt;
        if !m.file_type().is_socket() {
            bail!("{} exists and is not a socket", socket.display());
        }
        std::fs::remove_file(socket)?;
    }
    let listener = UnixListener::bind(socket).with_context(|| format!("listening on {}", socket.display()))?;
    // the agent's container often runs as another user (named with --for), so anyone may connect;
    // the kernel-reported uid decides who gets an answer
    std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o666))?;
    eprintln!(
        "[pazz deploy] {} serving {} (read-only) on {} for uid {:?}",
        pazz_core::clean(&t.name),
        pazz_core::clean(&t.folder),
        socket.display(),
        policy.uids
    );
    pazz_broker::serve_connections(&listener, &policy, "deploy");
    Ok(())
}
