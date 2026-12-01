//! Broker for running a coding agent as a separate OS user.
//!
//! Running the agent under its own account is the only real boundary against an agent that runs code:
//! it cannot read your vaults, config, unlock socket or other projects, because the kernel says no.
//! The broker runs as you, listens on a socket the agent's account may connect to, checks the peer's
//! uid with the kernel (not anything the client says), and releases only the secrets of directories you
//! allowed — never the key, other scopes or other vaults. Every request is logged; `--confirm` asks you
//! on the broker's terminal first.
//!
//! What the agent account still gets: the values of the allowed scopes, as env vars in a process it
//! controls. That is inherent to letting code use a secret.
use crate::ctx::Ctx;
use crate::proxy::Placeholder;
use crate::{guard, ops, runner, store, vault};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
#[cfg(unix)]
use std::io::{BufRead, BufReader, Read, Write};
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

#[derive(Serialize, Deserialize, Default)]
pub struct Req {
    pub op: String,
    pub cwd: PathBuf,
    #[serde(default)]
    pub argv: Vec<String>,
    #[serde(default)]
    pub env: Option<String>,
    /// secret name (relative to the scope) or search pattern
    #[serde(default)]
    pub name: String,
    /// value for `insert`; never sent back
    #[serde(default)]
    pub value: Option<Zeroizing<String>>,
    #[serde(default)]
    pub keywords: Vec<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub length: Option<usize>,
    #[serde(default)]
    pub no_symbols: bool,
    #[serde(default)]
    pub force: bool,
    /// `run --only`: release just these
    #[serde(default)]
    pub only: Vec<String>,
}

#[derive(Serialize, Deserialize, Default)]
pub struct Resp {
    pub ok: bool,
    #[serde(default)]
    pub err: String,
    #[serde(default)]
    pub env: Vec<(String, Zeroizing<String>)>,
    #[serde(default)]
    pub names: Vec<String>,
    /// Exposed or expiring secrets among those released: names and dates only
    #[serde(default)]
    pub notes: Vec<String>,
    /// Host-tagged secrets as tokens, for `pazz run` to serve through its local port
    #[serde(default)]
    pub placeholders: Vec<crate::proxy::Placeholder>,
}

#[cfg(unix)]
pub fn default_socket() -> PathBuf {
    PathBuf::from(format!("/tmp/pazz-broker-{}", unsafe { libc::getuid() })).join("broker.sock")
}

#[cfg(unix)]
pub(crate) fn uid_of(user: &str) -> Result<u32> {
    if let Ok(n) = user.parse() {
        return Ok(n);
    }
    let c = std::ffi::CString::new(user)?;
    let pw = unsafe { libc::getpwnam(c.as_ptr()) };
    if pw.is_null() {
        bail!("no such user {user:?}");
    }
    Ok(unsafe { (*pw).pw_uid })
}

#[cfg(target_os = "macos")]
fn peer_uid(s: &UnixStream) -> Result<u32> {
    use std::os::fd::AsRawFd;
    let (mut uid, mut gid) = (0, 0);
    if unsafe { libc::getpeereid(s.as_raw_fd(), &mut uid, &mut gid) } != 0 {
        bail!("getpeereid failed");
    }
    Ok(uid)
}

#[cfg(target_os = "linux")]
fn peer_uid(s: &UnixStream) -> Result<u32> {
    use std::os::fd::AsRawFd;
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            s.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 {
        bail!("SO_PEERCRED failed");
    }
    Ok(cred.uid)
}

/// Whether releases wait for the person: on the broker's terminal (`pazz broker --confirm`), or in a
/// dialog when a terminal is busy with the agent (`pazz claude --confirm`, `pazz container --confirm`).
#[derive(Clone, Copy, PartialEq)]
pub enum Confirm {
    Off,
    #[cfg(unix)]
    Terminal,
    Dialog,
}

pub struct Policy {
    #[cfg(unix)]
    pub uids: Vec<u32>,
    pub allow: Vec<PathBuf>,
    pub confirm: Confirm,
    /// Entries (store paths, so environment and scope included) approved "for this session" in the
    /// dialog; a release of only these needs no new answer.
    pub approved: std::sync::Mutex<Vec<String>>,
    /// After a "no" (denied, cancelled, timed out), no new dialog until then: an agent can't wear the
    /// person down with repeated prompts.
    pub quiet_until: std::sync::Mutex<Option<Instant>>,
    /// Also release secrets from scopes above the allowed directories (e.g. shared parent credentials).
    pub include_parents: bool,
    /// Environments the agent may ask for; none means shared values only.
    pub envs: Vec<String>,
    /// Withhold secrets tagged with hosts: the agent's sandbox proxy injects them instead.
    pub no_hosted: bool,
    /// In a `pazz claude` session, the host-tagged entries Claude Code's proxy holds: those are
    /// withheld, and any other host-tagged one is refused rather than silently missing.
    pub held: Option<Vec<String>>,
    /// Agent session (`pazz claude`/`pazz codex`): only processes descending from this pid are
    /// answered, so one session cannot use another session's broker.
    #[cfg(unix)]
    pub session: Option<libc::pid_t>,
    /// Container mounts as (path inside the container, canonical path on this host). When set,
    /// request directories are container paths and must lie under one of these mounts.
    pub map: Vec<(PathBuf, PathBuf)>,
    /// A deployment: serve exactly this folder, read-only, wherever the caller is.
    #[cfg(unix)]
    pub fixed: Option<(String, vault::Vault)>,
    /// Allowed directories that are linked git worktrees, as (worktree, main project). Settled when
    /// the broker starts, before any agent runs, and never read from the disk again: a session
    /// that rewrites its own `.git` file changes nothing.
    pub homes: Vec<(PathBuf, PathBuf)>,
    /// The vault chosen when the broker started (`pazz --vault work claude`); otherwise each
    /// request uses the vault bound to its directory.
    pub vault: Option<String>,
    /// Host-tagged secrets go out as placeholders that this broker swaps for the value on the way
    /// to their host; none means they are released like any other (a container relay).
    pub placeholders: Option<std::sync::Arc<crate::proxy::Registry>>,
}

#[cfg(unix)]
pub struct Options {
    pub users: Vec<String>,
    pub allow: Vec<PathBuf>,
    pub confirm: Confirm,
    /// Protected environments allowed anyway, only with approval of each release
    pub allow_protected: Vec<String>,
    pub include_parents: bool,
    pub allow_env: Vec<String>,
    pub socket: Option<PathBuf>,
    pub no_hosted: bool,
    pub held: Option<Vec<String>>,
    pub session: Option<libc::pid_t>,
    pub lock_on_exit: bool,
    pub vault: Option<String>,
}

/// Creates (if missing) and checks a directory the broker's socket lives in: ours, and not
/// writable by anyone else, so nobody can swap the socket.
#[cfg(unix)]
pub fn secure_dir(dir: &Path) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    if !dir.exists() {
        std::fs::DirBuilder::new().mode(0o711).create(dir)?;
    }
    let m = std::fs::symlink_metadata(dir)?;
    if !m.is_dir() || m.uid() != unsafe { libc::getuid() } || m.mode() & 0o022 != 0 {
        bail!(
            "{} must be a directory owned by you and not writable by others",
            dir.display()
        );
    }
    Ok(())
}

/// The broker runs backend helpers and git outside the sandbox. A helper is named by absolute path,
/// but its `#!/usr/bin/env python3` and the broker's `git` are looked up on PATH, and a PATH entry
/// in a directory the agent works in (a project's `.venv/bin`, direnv's `bin`) would run its code as
/// you. So the broker keeps only absolute PATH entries outside the directories it serves.
pub fn trust_path_only(served: &[PathBuf]) {
    let Some(path) = std::env::var_os("PATH") else { return };
    if let Ok(p) = std::env::join_paths(trusted_path(&path, served)) {
        // SAFETY: called before the broker starts any thread
        unsafe { std::env::set_var("PATH", p) };
    }
}

fn trusted_path(path: &std::ffi::OsStr, writable: &[PathBuf]) -> Vec<PathBuf> {
    std::env::split_paths(path)
        .filter(|d| d.is_absolute())
        .filter_map(|d| d.canonicalize().ok())
        .filter(|d| !writable.iter().any(|w| d.starts_with(w)))
        .collect()
}

#[cfg(unix)]
pub fn serve(o: Options) -> Result<()> {
    // first: the watchdog below locks this vault, and its own protected environments count from
    // the start
    let started = vault::resolve(o.vault.as_deref(), false)
        .ok()
        .map(|v| Ctx::new(v, None));
    let protected = crate::envs::protected(&vault::load()?, started.as_ref());
    if !o.allow_protected.is_empty() && o.confirm == Confirm::Off {
        bail!("--allow-protected needs --confirm: every release of a protected environment is approved");
    }
    for e in &o.allow_env {
        crate::envs::validate(e)?;
        if protected.contains(e) && !o.allow_protected.contains(e) {
            bail!(
                "{e} is a protected environment; agents never get it (`--allow-protected {e}` for one session, or `pazz env unprotect {e}`)"
            );
        }
    }
    guard::require_human("broker")?;
    if o.users.is_empty() || o.allow.is_empty() {
        bail!("give the agent's account with --for and at least one directory with --allow");
    }
    let allow: Vec<PathBuf> = o
        .allow
        .iter()
        .map(|d| d.canonicalize().with_context(|| format!("{}", d.display())))
        .collect::<Result<_>>()?;
    let homes = worktree_homes(&allow);
    trust_path_only(&allow);
    let policy = Policy {
        uids: o.users.iter().map(|u| uid_of(u)).collect::<Result<_>>()?,
        allow,
        homes,
        confirm: o.confirm,
        approved: Default::default(),
        quiet_until: Default::default(),
        include_parents: o.include_parents,
        // a protected environment opened for this broker is one it serves, as in `pazz claude`
        envs: o.allow_env.iter().chain(&o.allow_protected).cloned().collect(),
        no_hosted: o.no_hosted,
        held: o.held,
        session: o.session,
        map: Vec::new(),
        fixed: None,
        vault: o.vault.clone(),
        // even a Claude session, whose own proxy injects tagged API keys: databases go through here
        placeholders: Some(Default::default()),
    };
    // the broker must never block on a passphrase prompt: vaults it serves must already be unlocked
    store::forbid_prompts();
    let sock = o.socket.clone().unwrap_or_else(default_socket);
    let dir = sock.parent().context("bad socket path")?;
    secure_dir(dir)?;
    if let Some(pid) = o.session {
        // a session broker must not outlive its session, even if the launcher is killed
        let (sock, lock) = (sock.clone(), o.lock_on_exit);
        std::thread::spawn(move || {
            while unsafe { libc::kill(pid, 0) } == 0
                || std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
            {
                std::thread::sleep(Duration::from_millis(500));
            }
            let _ = std::fs::remove_file(&sock);
            if lock
                && let Some(cx) = &started
                && !crate::agent::other_sessions(cx, pid as u32)
            {
                let _ = crate::agent::lock(cx);
            }
            std::process::exit(0);
        });
    }
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock)?;
        // anyone may connect; the kernel-reported uid decides who gets an answer
        std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o666))?;
        eprintln!(
            "[pazz broker] listening on {} for uid {:?}, allowed: {}",
            sock.display(),
            policy.uids,
            policy
                .allow
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        );
        serve_connections(&listener, &policy, "broker");
    }
    Ok(())
}

/// Each connection on its own thread, so a slow client, an open dialog or a long upstream request
/// doesn't hold up the rest; answers themselves still run one at a time (see `ANSWER`).
#[cfg(unix)]
pub(crate) fn serve_connections(listener: &UnixListener, policy: &Policy, who: &str) {
    std::thread::scope(|s| {
        for conn in listener.incoming().flatten() {
            s.spawn(move || {
                if let Err(e) = handle(conn, policy) {
                    eprintln!("[pazz {who}] error: {e:#}");
                }
            });
        }
    });
}

/// Answers never overlap, except while one waits for the person (`dialog`).
static ANSWER: std::sync::Mutex<()> = std::sync::Mutex::new(());

thread_local! {
    static HELD: std::cell::RefCell<Option<std::sync::MutexGuard<'static, ()>>> = const { std::cell::RefCell::new(None) };
}

/// Runs `f`, a dialog that may take minutes, without holding up other answers, then takes the
/// answer lock back. The vault may change meanwhile (a sync, another answer's write), so what
/// this answer read before is read again afterwards.
fn dialog<T>(cx: &Ctx, f: impl FnOnce() -> T) -> T {
    let held = HELD.with(|h| h.borrow_mut().take()).is_some();
    let out = f();
    if held {
        let g = ANSWER.lock().unwrap_or_else(|e| e.into_inner());
        HELD.with(|h| *h.borrow_mut() = Some(g));
    }
    cx.forget();
    out
}

/// Reads one request line within an overall deadline, so a slow client cannot hold the broker.
#[cfg(unix)]
pub(crate) fn read_request(conn: &mut UnixStream, deadline: Instant, max: usize) -> Result<Zeroizing<String>> {
    // an `insert` carries a value: sized up front so no reallocation leaves a copy behind. The
    // unlock agent's larger requests carry only ciphertext or a manifest
    let mut buf = Zeroizing::new(Vec::with_capacity(max.min(MAX_REQUEST) + 4096));
    let mut chunk = Zeroizing::new([0u8; 4096]);
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            bail!("request timed out");
        }
        conn.set_read_timeout(Some(left))?;
        let n = conn.read(&mut *chunk)?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if chunk[..n].contains(&b'\n') {
            break;
        }
        if buf.len() > max {
            bail!("request too large");
        }
    }
    match String::from_utf8(std::mem::take(&mut *buf)) {
        Ok(s) => Ok(Zeroizing::new(s)),
        Err(e) => {
            drop(Zeroizing::new(e.into_bytes()));
            bail!("request is not UTF-8")
        }
    }
}

#[cfg(unix)]
pub(crate) const MAX_REQUEST: usize = 64 << 10;
/// What a client reads at most, as through a container's pipe: a broker refuses a larger reply.
#[cfg(unix)]
const MAX_RESPONSE: usize = 1 << 20;

#[cfg(unix)]
pub(crate) fn handle(mut conn: UnixStream, policy: &Policy) -> Result<()> {
    conn.set_write_timeout(Some(Duration::from_secs(5)))?;
    // decide on the kernel-reported uid before reading anything from the peer
    let uid = peer_uid(&conn)?;
    let peer = crate::peer::peer(&conn);
    // placeholders go to the `pazz run` that asked, and only its tunnels may use them
    let owner = (uid, peer.as_ref().map(|p| p.pid));
    let in_session = policy
        .session
        // the ancestry is walked by pid, so the peer must still be the one that connected afterwards
        .is_none_or(|s| {
            peer.as_ref()
                .is_some_and(|p| crate::peer::descends_from(p.pid, s) && p.still_running())
        });
    let result = if !in_session {
        eprintln!("[pazz broker] refused uid {uid}: not part of this agent session");
        Err(anyhow::anyhow!(
            "this broker serves another agent session; a process detached from it (`( cmd &)`, `nohup`, `setsid`) is refused too, so start a long-running command with the tool's own background mode"
        ))
    } else if policy.uids.is_empty() || policy.uids.contains(&uid) {
        match read_request(&mut conn, Instant::now() + Duration::from_secs(5), MAX_REQUEST)
            .and_then(|line| serde_json::from_str::<Req>(&line).context("bad request"))
        {
            Ok(req) if req.op == "proxy" || req.op == "pg" => return proxy(conn, policy, &req.op, owner),
            Ok(req) => {
                let g = ANSWER.lock().unwrap_or_else(|e| e.into_inner());
                HELD.with(|h| *h.borrow_mut() = Some(g));
                let r = answer(&format!("uid {uid}"), req, policy);
                HELD.with(|h| h.borrow_mut().take());
                r
            }
            Err(e) => Err(e),
        }
    } else {
        eprintln!("[pazz broker] refused uid {uid}: not allowed");
        Err(anyhow::anyhow!("uid {uid} is not allowed by this broker"))
    };
    let resp = result.unwrap_or_else(|e| Resp {
        ok: false,
        err: format!("{e:#}"),
        ..Default::default()
    });
    let mut tokens: Vec<String> = resp.placeholders.iter().map(|p| p.token.clone()).collect();
    let mut out = Zeroizing::new(serde_json::to_string(&resp)?);
    if out.len() >= MAX_RESPONSE {
        if let Some(reg) = &policy.placeholders {
            reg.revoke(&tokens);
        }
        tokens.clear();
        out = Zeroizing::new(serde_json::to_string(&Resp {
            ok: false,
            err: format!(
                "reply too large ({} bytes, limit {MAX_RESPONSE}); ask for fewer secrets (`pazz run --only`)",
                out.len()
            ),
            ..Default::default()
        })?);
    }
    out.push('\n');
    if let Some(reg) = &policy.placeholders {
        reg.bind(&tokens, owner);
    }
    let sent = conn.write_all(out.as_bytes());
    // placeholders live exactly as long as the run they were issued to: it keeps this connection
    // open, and however it ends (exit, Ctrl-C, kill -9) the connection closes and they're revoked
    if let (Some(reg), false) = (policy.placeholders.clone(), tokens.is_empty()) {
        if sent.is_err() {
            reg.revoke(&tokens);
        } else {
            std::thread::spawn(move || {
                let _ = conn.set_read_timeout(None);
                let mut buf = [0u8; 64];
                while matches!(conn.read(&mut buf), Ok(n) if n > 0) {}
                reg.revoke(&tokens);
            });
        }
    }
    sent?;
    Ok(())
}

/// A connection from `pazz run`'s local port: accepted, then served on its own thread so a slow
/// upstream never holds up other requests.
#[cfg(unix)]
fn proxy(mut conn: UnixStream, policy: &Policy, op: &str, owner: crate::proxy::Owner) -> Result<()> {
    let refuse = |conn: &mut UnixStream, why: &str| -> Result<()> {
        let r = Resp {
            ok: false,
            err: why.into(),
            ..Default::default()
        };
        conn.write_all((serde_json::to_string(&r)? + "\n").as_bytes())?;
        Ok(())
    };
    let Some(reg) = policy.placeholders.clone() else {
        return refuse(&mut conn, "this broker issues no placeholders");
    };
    // an expired or rolled-back deployment stops here as it does for `run`
    if let Some((_, v)) = &policy.fixed
        && let Err(e) = crate::deploy::serving_still_valid(&Ctx::new(v.clone(), None))
    {
        return refuse(&mut conn, &format!("{e:#}"));
    }
    let pool = if op == "pg" {
        &crate::proxy::DATABASE
    } else {
        &crate::proxy::HTTP
    };
    let Some(slot) = crate::proxy::Slot::take(pool) else {
        return refuse(&mut conn, "too many requests in flight; try again");
    };
    conn.write_all(b"{\"ok\":true}\n")?;
    let pg = op == "pg";
    std::thread::spawn(move || {
        let _slot = slot;
        let r = if pg {
            crate::pg::serve(conn, &reg, owner)
        } else {
            crate::proxy::serve(conn, &reg, owner)
        };
        if let Err(e) = r {
            eprintln!("[pazz broker] placeholder request: {e:#}");
        }
    });
    Ok(())
}

/// The served directories that are linked git worktrees, each with its project. Settled once when
/// serving starts, before any agent runs.
pub fn worktree_homes(allow: &[PathBuf]) -> Vec<(PathBuf, PathBuf)> {
    allow
        .iter()
        .filter_map(|a| Some(vault::project_of(a)).filter(|p| p != a).map(|p| (a.clone(), p)))
        .collect()
}

/// Decides one request. `who` names the caller in the log. Shared by the local socket and the
/// container relay, so both enforce exactly the same rules.
pub fn answer(who: &str, req: Req, policy: &Policy) -> Result<Resp> {
    // a new context for every request: the vault may have changed since the last one (written by
    // you, pulled by a sync, rotated or newly tagged in another store)
    #[cfg(unix)]
    if let Some((folder, v)) = &policy.fixed {
        return answer_fixed(&Ctx::new(v.clone(), None), who, &req, folder, policy);
    }
    let requested = if policy.map.is_empty() {
        req.cwd.clone()
    } else {
        map_path(&req.cwd, &policy.map)?
    };
    // resolve the path exactly once; everything after works on this string and never resolves the
    // path again, so swapping a directory for a symlink mid-request changes nothing
    // a container learns nothing about the host's directories: whether a path is missing or
    // outside the project, it gets the same answer
    let outside = || {
        anyhow::anyhow!(
            "{} is not inside the project this host serves",
            guard::clean(&req.cwd.display().to_string())
        )
    };
    let cwd = match requested.canonicalize() {
        Ok(c) => c,
        Err(e) if !policy.map.is_empty() => {
            eprintln!("[pazz broker] refused {who}: {}: {e}", requested.display());
            return Err(outside());
        }
        Err(e) => return Err(e).context("directory not accessible to the broker"),
    };
    let Some(root) = policy.allow.iter().find(|a| cwd.starts_with(a)) else {
        eprintln!("[pazz broker] refused {who}: {} is not allowed", cwd.display());
        if !policy.map.is_empty() {
            return Err(outside());
        }
        bail!("{} is not a directory this broker serves", cwd.display());
    };
    // a served worktree counts as its main project, as settled when the broker started
    let project_of = |p: &Path| match policy.homes.iter().find(|(wt, _)| p.starts_with(wt)) {
        Some((wt, main)) => main.join(p.strip_prefix(wt).unwrap_or(Path::new(""))),
        None => p.to_path_buf(),
    };
    let v = vault::resolve_at(policy.vault.as_deref(), false, &project_of(&cwd))?;
    // only environments explicitly allowed on the broker; directory defaults are ignored here
    if let Some(e) = &req.env
        && !policy.envs.contains(e)
    {
        bail!("environment {e:?} is not allowed by this broker");
    }
    let cx = &Ctx::new(v, req.env.clone());
    // a protected environment opened to this session (`--allow-protected`) is for running with. It
    // may gain new entries the user approves one by one, so credentials can get into it, but nothing
    // in it is replaced or removed: that would let an agent quietly redirect production
    let protected_env = cx.env.clone().filter(|e| crate::envs::is_protected(Some(cx), e));
    // the start-up check knew only the vault resolved there, if any; a request's vault may protect
    // more. `--allow-protected` forces approval on, so without it this one came in by `--allow-env`
    if let Some(e) = &protected_env
        && policy.confirm == Confirm::Off
    {
        bail!("environment {e:?} is protected in this vault; agents get it only with `--allow-protected {e}`");
    }
    if let Some(e) = &protected_env
        && (matches!(req.op.as_str(), "generate" | "tag" | "rm")
            || (matches!(req.op.as_str(), "insert" | "request") && req.force))
    {
        bail!(
            "{e} is protected: this session may run with it and add new entries the user approves, not change existing ones"
        );
    }
    // every operation stays inside the served directory's scope, in the requested environment
    let served = store::scope_prefix_at(&project_of(root));
    if served.is_empty() {
        bail!(
            "{} maps to the whole vault (it is $HOME, or outside $HOME without a scope name); run `pazz scope set <name>` there first",
            root.display()
        );
    }
    let scope = store::scope_prefix_at(&project_of(&cwd));
    if crate::envs::of_path(&scope).is_some() {
        bail!(
            "scope {} contains an @environment level; work from the project directory and choose the environment with --env",
            guard::clean(&scope)
        );
    }
    if scope != served && !scope.starts_with(&format!("{served}/")) {
        bail!(
            "scope {} is outside the served scope {}",
            guard::clean(&scope),
            guard::clean(&served)
        );
    }
    let floor = if policy.include_parents {
        String::new()
    } else {
        served.clone()
    };
    match req.op.as_str() {
        "env" => {
            let all = runner::scope_entries(cx, &scope, &floor)?;
            store::prefetch_meta(cx, &all.iter().map(|(_, p)| p.as_str()).collect::<Vec<_>>())?;
            let entries = runner::select(all, &req.only)?;
            let names: Vec<&str> = entries.iter().map(|(k, _)| k.as_str()).collect();
            let paths: Vec<&str> = entries.iter().map(|(_, p)| p.as_str()).collect();
            // where tagged keys are placeholders, a setting can't send them elsewhere; untagged ones
            // the command could send anywhere itself
            if policy.placeholders.is_none() {
                crate::settings::reviewed_at(&cwd, cx.env.as_deref())?;
            }
            // decided before anything is decrypted
            if !approved(cx, policy, who, &scope, &req.argv, &names, &paths)? {
                bail!("the user declined");
            }
            store::prefetch(cx, &paths)?;
            let notes: Vec<String> = entries.iter().flat_map(|(k, p)| store::warnings(cx, p, k)).collect();
            let (secrets, placeholders) = release(cx, &entries, policy, &req.only)?;
            eprintln!(
                "[pazz broker] {who} vault {} scope {scope:?} env {:?} run {:?}: released {}",
                cx.vault.name,
                cx.env.clone().unwrap_or_default(),
                log_argv(&req.argv),
                names.join(", ")
            );
            Ok(Resp {
                ok: true,
                env: secrets,
                notes,
                placeholders,
                ..Default::default()
            })
        }
        // the variables `env` would release, without values: for `pazz needs`
        "names" => {
            let all = runner::scope_entries(cx, &scope, &floor)?;
            Ok(Resp {
                ok: true,
                names: all
                    .into_iter()
                    // in a Claude session its proxy holds tagged API keys; databases still come from
                    // here. Known by path, as `pazz claude` settled it: nothing is decrypted unapproved
                    .filter(|(_, p)| !policy.held.as_ref().is_some_and(|h| h.contains(p)))
                    .map(|(k, _)| k)
                    .collect(),
                ..Default::default()
            })
        }
        "ls" => Ok(Resp {
            ok: true,
            names: store::all_secrets(cx, &scope),
            ..Default::default()
        }),
        // what this session may use, and what exists here that it may not
        "envs" => {
            let mut names = vec![format!(
                "current  {}",
                cx.env
                    .clone()
                    .unwrap_or_else(|| "shared values only (choose one with --env)".into())
            )];
            for e in &policy.envs {
                let note = if crate::envs::is_protected(Some(cx), e) {
                    " (run, and add new entries; each approved)"
                } else {
                    ""
                };
                names.push(format!("allowed  {e}{note}"));
            }
            let present: std::collections::BTreeSet<String> = store::all_secrets(cx, &scope)
                .iter()
                .filter_map(|p| crate::envs::of_path(p).map(String::from))
                .collect();
            for e in present.iter().filter(|e| !policy.envs.contains(e)) {
                names.push(format!("refused  {e}"));
            }
            Ok(Resp {
                ok: true,
                names,
                ..Default::default()
            })
        }
        "find" => Ok(Resp {
            ok: true,
            names: store::all_secrets(cx, &scope)
                .into_iter()
                .filter(|s| store::matches(cx, s, &req.name))
                .map(|s| format!("{}{}", guard::clean(&s), ops::describe(cx, &s)))
                .collect(),
            ..Default::default()
        }),
        "info" => {
            let p = existing(cx, &scope, &req.name)?;
            let leaf = p.rsplit('/').next().unwrap_or(&p).to_string();
            let mut names = vec![format!("{}{}", guard::clean(&p), ops::describe(cx, &p))];
            for o in store::all_secrets(cx, &scope) {
                if o != p && o.ends_with(&format!("/{leaf}")) && strip_env(&o) == strip_env(&p) {
                    names.push(format!("  also: {}", guard::clean(&o)));
                }
            }
            Ok(Resp {
                ok: true,
                names,
                ..Default::default()
            })
        }
        "request" => {
            let t = target(cx.env.as_deref(), &scope, &req.name)?;
            crate::envs::check_shared_write(cx, &t)?;
            if store::exists(cx, &t) && !req.force {
                bail!("{} exists (use -f to ask for a new value)", guard::clean(&t));
            }
            if protected_env.is_some() {
                still_free(cx, &scope, &req.name, &t)?;
            }
            check_quiet(policy)?;
            eprintln!("[pazz broker] {who} asks the user for {}", guard::clean(&t));
            ops::check_meta(&req.keywords, req.description.as_deref(), None)?;
            let v = match dialog(cx, || ops::ask_human(&t, req.description.as_deref())) {
                Ok(v) => v,
                Err(e) => {
                    set_quiet(policy);
                    return Err(e);
                }
            };
            if protected_env.is_some() {
                still_free(cx, &scope, &req.name, &t)?;
            }
            ops::store_requested(cx, &t, &v, &req.keywords, req.description.clone())?;
            eprintln!("[pazz broker] {who} request {}: stored", guard::clean(&t));
            Ok(Resp {
                ok: true,
                names: vec![format!("stored {}", guard::clean(&t))],
                ..Default::default()
            })
        }
        "access" => {
            // grants widen your own `pazz claude` sessions: a container, another account's agent or a
            // Codex session must not ask for them in that session's name
            #[cfg(unix)]
            let in_session = policy.session.is_some();
            #[cfg(not(unix))]
            let in_session = false;
            if policy.held.is_none() || !in_session || !policy.map.is_empty() {
                bail!("`request-access` works only inside `pazz claude`");
            }
            // a malformed ask is the agent's mistake, not the user's "no": it doesn't silence asking
            crate::grants::parse_all(&req.argv)?;
            check_quiet(policy)?;
            eprintln!(
                "[pazz broker] {who} asks for access: {:?}",
                req.argv.iter().map(|a| guard::clean(a)).collect::<Vec<_>>()
            );
            let granted = dialog(cx, || {
                crate::grants::request(&project_of(&cwd), &req.argv, req.description.as_deref())
            });
            let msg = match granted {
                Ok(m) => m,
                Err(e) if e.to_string() == ops::NO_ANSWER => return Err(e),
                Err(e) => {
                    set_quiet(policy);
                    return Err(e);
                }
            };
            Ok(Resp {
                ok: true,
                names: vec![msg],
                ..Default::default()
            })
        }
        "generate" | "insert" => {
            let t = target(cx.env.as_deref(), &scope, &req.name)?;
            crate::envs::check_shared_write(cx, &t)?;
            if store::exists(cx, &t) && !req.force {
                bail!("{} exists (use -f to overwrite)", guard::clean(&t));
            }
            // another store may keep no earlier version to go back to
            if cx.vault.backend.is_some() && crate::backend::taken(cx, &t)? {
                bail!(
                    "replacing a value in {}'s store is for the user, not an agent",
                    cx.vault.name
                );
            }
            let value = if req.op == "generate" {
                let len = req.length.unwrap_or(25);
                if !(1..=1024).contains(&len) {
                    bail!("length must be between 1 and 1024");
                }
                ops::random_value(len, req.no_symbols)
            } else {
                req.value.clone().context("no value given")?
            };
            if let Some(e) = &protected_env {
                still_free(cx, &scope, &req.name, &t)?;
                if !approved_write(cx, policy, who, e, &t)? {
                    bail!("the user declined");
                }
                still_free(cx, &scope, &req.name, &t)?;
            }
            ops::store_value(cx, &t, &value, &req.keywords, req.description.clone(), &req.op)?;
            eprintln!("[pazz broker] {who} {} {}", req.op, guard::clean(&t));
            Ok(Resp {
                ok: true,
                names: vec![format!("stored {}", guard::clean(&t))],
                ..Default::default()
            })
        }
        "tag" => {
            let p = existing(cx, &scope, &req.name)?;
            ops::apply_meta(cx, &p, &req.keywords, req.description.clone(), None)?;
            store::commit(cx, &format!("tag {p}"));
            eprintln!("[pazz broker] {who} tag {}", guard::clean(&p));
            Ok(Resp {
                ok: true,
                ..Default::default()
            })
        }
        "rm" => {
            if cx.vault.backend.is_some() {
                bail!("removing from {}'s store is for the user, not an agent", cx.vault.name);
            }
            let p = existing(cx, &scope, &req.name)?;
            crate::envs::check_shared_write(cx, &p)?;
            store::remove(cx, &p)?;
            store::commit(cx, &format!("remove {p}"));
            eprintln!("[pazz broker] {who} rm {}", guard::clean(&p));
            Ok(Resp {
                ok: true,
                ..Default::default()
            })
        }
        _ => bail!("unsupported request"),
    }
}

/// A deployment: one folder, read-only. It has no signing key, so it couldn't write anyway; refusing
/// up front gives a clear answer instead of a failed signature.
#[cfg(unix)]
fn answer_fixed(cx: &Ctx, who: &str, req: &Req, folder: &str, policy: &Policy) -> Result<Resp> {
    let _checkout = crate::deploy::CHECKOUT.read().unwrap_or_else(|e| e.into_inner());
    crate::deploy::serving_still_valid(cx)?;
    if req.env.is_some() {
        bail!(
            "this deployment serves exactly one folder ({}); --env doesn't apply",
            guard::clean(folder)
        );
    }
    match req.op.as_str() {
        "env" => {
            let entries = runner::select(runner::folder_entries(cx, folder)?, &req.only)?;
            eprintln!(
                "[pazz deploy] {who} folder {folder:?} run {:?}: released {}",
                log_argv(&req.argv),
                entries.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>().join(", ")
            );
            let (env, placeholders) = release(cx, &entries, policy, &req.only)?;
            Ok(Resp {
                ok: true,
                env,
                placeholders,
                ..Default::default()
            })
        }
        // exactly what `env` would release
        "names" => Ok(Resp {
            ok: true,
            names: runner::folder_entries(cx, folder)?
                .into_iter()
                .map(|(k, _)| k)
                .collect(),
            ..Default::default()
        }),
        "ls" => Ok(Resp {
            ok: true,
            names: store::all_secrets(cx, folder)
                .into_iter()
                .filter(|s| !s[folder.len() + 1..].contains('/'))
                .collect(),
            ..Default::default()
        }),
        "find" | "info" => bail!("a deployment can only run with and list its secrets"),
        _ => bail!("a deployment is read-only; change secrets from a machine that holds the vault"),
    }
}

/// A container path on this host: the longest mount destination it lies under, with the rest
/// appended. `..` is resolved afterwards by canonicalising on this host, and the result must still
/// lie under an allowed directory, so it cannot escape the mount.
type Released = (Vec<(String, Zeroizing<String>)>, Vec<Placeholder>);

/// Values for `(variable, store path)` entries; host-tagged ones as placeholders where this broker
/// issues them.
fn release(cx: &Ctx, entries: &[(String, String)], policy: &Policy, only: &[String]) -> Result<Released> {
    store::prefetch_meta(cx, &entries.iter().map(|(_, p)| p.as_str()).collect::<Vec<_>>())?;
    let (mut env, mut issue, mut withheld) = (Vec::new(), Vec::new(), Vec::new());
    // every check first; tokens are issued only once nothing can fail
    for (k, p) in entries {
        let hosts = store::try_read_meta(cx, p)?.hosts;
        // in a Claude session its own proxy holds tagged API keys; only databases come from here
        if (policy.no_hosted || policy.held.is_some()) && !hosts.is_empty() {
            match runner::value_if_readable(cx, p)? {
                Some(v) if crate::pg::is_url(&v) => {}
                _ if policy.held.as_ref().is_some_and(|h| !h.contains(p)) => bail!(
                    "{} is tagged with a host, and Claude Code holds only the host-tagged secrets of this project's own scope and the session's environment; start `pazz claude` with that environment, or from that directory",
                    guard::clean(p)
                ),
                _ => {
                    withheld.push(k.clone());
                    continue;
                }
            }
        }
        match &policy.placeholders {
            // AWS signs each request with its keys: only Claude Code's proxy re-signs them so far
            Some(_) if !hosts.is_empty() && k.starts_with("AWS_") => bail!(
                "{k} is tagged with a host, and AWS keys can only be placeholders in `pazz claude` sessions, whose proxy re-signs requests; untag it (`pazz tag -r {} --host …`) to use it here",
                guard::clean(p)
            ),
            Some(_) if !hosts.is_empty() => {
                // the proxy connects to one named host; a wildcard can't be dialled
                let Some(host) = hosts.iter().find(|h| !h.contains('*')) else {
                    bail!(
                        "{} is tagged only with wildcard hosts; tag it with the exact host its requests go to",
                        guard::clean(p)
                    );
                };
                if let Some(v) = runner::value_if_readable(cx, p)? {
                    if crate::pg::is_url(&v) && crate::pg::parse(&v)?.host != *host {
                        bail!(
                            "{} connects to another host than the one it is tagged with",
                            guard::clean(p)
                        );
                    }
                    issue.push((k.clone(), v, host.clone()));
                }
            }
            _ => env.extend(runner::value_if_readable(cx, p)?.map(|v| (k.clone(), v))),
        }
    }
    // asked for by name, a secret Claude Code holds is reported, not silently left out
    if let Some(w) = withheld
        .iter()
        .find(|w| only.iter().any(|o| runner::env_name(o) == **w))
    {
        bail!(
            "no secret {} here: Claude Code holds it as a placeholder; use ${} directly in this session",
            guard::clean(w),
            guard::clean(w)
        );
    }
    let mut ph: Vec<Placeholder> = Vec::new();
    if let Some(reg) = &policy.placeholders {
        for (k, v, host) in issue {
            match reg.issue(&k, v, &host) {
                Ok(t) => ph.push(t),
                Err(e) => {
                    reg.revoke(&ph.iter().map(|p| p.token.clone()).collect::<Vec<_>>());
                    return Err(e);
                }
            }
        }
    }
    Ok((env, ph))
}

fn map_path(path: &Path, map: &[(PathBuf, PathBuf)]) -> Result<PathBuf> {
    // a container has no business climbing out of its mount; refusing `..` also keeps it from
    // probing which directories exist on the host
    if path.components().any(|c| matches!(c, std::path::Component::ParentDir)) {
        bail!("paths with `..` are not accepted from a container");
    }
    // on Windows a part like `C:` would start a new path on another drive when joined
    #[cfg(windows)]
    if path.components().any(|c| match c {
        std::path::Component::Prefix(_) => true,
        std::path::Component::Normal(n) => n.to_string_lossy().contains(':'),
        _ => false,
    }) {
        bail!("paths with a drive are not accepted from a container");
    }
    map.iter()
        .filter_map(|(inside, host)| {
            path.strip_prefix(inside)
                .ok()
                .map(|rest| (inside, host_join(host, rest)))
        })
        .max_by_key(|(inside, _)| inside.components().count())
        .map(|(_, p)| p)
        .with_context(|| {
            format!(
                "{} is not inside the project mounted from this host",
                guard::clean(&path.display().to_string())
            )
        })
}

#[cfg(unix)]
fn host_join(host: &Path, rest: &Path) -> PathBuf {
    host.join(rest)
}

/// A container path's rest joined part by part: a canonical Windows path (`\\?\C:\…`) takes no `/`.
#[cfg(windows)]
fn host_join(host: &Path, rest: &Path) -> PathBuf {
    rest.components().fold(host.to_path_buf(), |p, c| p.join(c))
}

/// A command line as logged: each argument cleaned and shortened, and only the first 20, so a caller
/// can't fill the host's disk through the log.
fn log_argv(argv: &[String]) -> Vec<String> {
    argv.iter().take(20).map(|a| guard::clean(a)).collect()
}

fn strip_env(p: &str) -> String {
    p.split('/')
        .filter(|c| !c.starts_with('@'))
        .collect::<Vec<_>>()
        .join("/")
}

/// Where a name lives in this scope (and the requested environment). Names are always relative:
/// no `/` prefix, no `@env` part (the environment comes only from the allowed `--env`).
fn target(env: Option<&str>, scope: &str, name: &str) -> Result<String> {
    let name = name.trim_end_matches('/');
    if name.is_empty() || name.starts_with('/') || name.split('/').any(|c| c.starts_with('@')) {
        bail!("give a name relative to this directory; choose the environment with --env");
    }
    let mut parts: Vec<String> = scope.split('/').filter(|p| !p.is_empty()).map(String::from).collect();
    if let Some(e) = env {
        parts.push(format!("@{e}"));
    }
    parts.push(name.to_string());
    let t = parts.join("/");
    store::check_name(&t)?;
    Ok(t)
}

/// An existing entry: the selected environment's first, then the shared one.
fn existing(cx: &Ctx, scope: &str, name: &str) -> Result<String> {
    let t = target(cx.env.as_deref(), scope, name)?;
    if store::exists(cx, &t) {
        return Ok(t);
    }
    if cx.env.is_some() {
        let shared = target(None, scope, name)?;
        if store::exists(cx, &shared) {
            return Ok(shared);
        }
    }
    bail!("{} not found in this directory's scope", guard::clean(name))
}

/// Refuses a new dialog while the person's last "no" is recent.
fn check_quiet(policy: &Policy) -> Result<()> {
    if policy
        .quiet_until
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .is_some_and(|t| Instant::now() < t)
    {
        bail!("the user declined a moment ago; wait a minute before asking again");
    }
    Ok(())
}

fn set_quiet(policy: &Policy) {
    *policy.quiet_until.lock().unwrap_or_else(|e| e.into_inner()) = Some(Instant::now() + Duration::from_secs(60));
}

/// `paths` are what would be released (their names shown as `names`).
#[cfg_attr(not(unix), allow(unused_variables))]
fn approved(
    cx: &Ctx,
    policy: &Policy,
    who: &str,
    scope: &str,
    argv: &[String],
    names: &[&str],
    paths: &[&str],
) -> Result<bool> {
    let protected = policy.confirm != Confirm::Off
        && cx
            .env
            .as_deref()
            .is_some_and(|e| crate::envs::is_protected(Some(cx), e));
    approve(policy, paths, protected, |session_ok| match policy.confirm {
        Confirm::Off => Ok(ops::Approval::Once),
        #[cfg(unix)]
        Confirm::Terminal => dialog(cx, || ask(cx, who, scope, argv, names, session_ok)),
        Confirm::Dialog => {
            // names first: they're what's at stake; the command is only what the agent says
            let msg = format!(
                "An agent session asks for these secrets:\n  {}\n\nEnvironment: {}\nScope: {}\n\nIt says they are for (not verified):\n  {}\n\nAllowing releases the values to the agent's process.",
                ops::dialog_text(&names.join(", "), 400),
                cx.env.clone().unwrap_or_else(|| "shared values only".into()),
                ops::dialog_text(scope, 120),
                ops::dialog_text(
                    &argv.iter().take(12).map(String::as_str).collect::<Vec<_>>().join(" "),
                    160
                ),
            );
            Ok(dialog(cx, || ops::ask_approval(&msg, session_ok)))
        }
    })
}

/// The rules every way of asking shares: entries allowed for the session pass, no asking again
/// soon after a "no", and never for the session in a protected environment.
fn approve(
    policy: &Policy,
    paths: &[&str],
    protected: bool,
    ask: impl FnOnce(bool) -> Result<ops::Approval>,
) -> Result<bool> {
    if policy.confirm == Confirm::Off {
        return Ok(true);
    }
    {
        let ok = policy.approved.lock().unwrap_or_else(|e| e.into_inner());
        if paths.iter().all(|p| ok.iter().any(|a| a == p)) {
            return Ok(true);
        }
    }
    check_quiet(policy)?;
    Ok(match ask(!protected)? {
        ops::Approval::Session => {
            let mut ok = policy.approved.lock().unwrap_or_else(|e| e.into_inner());
            ok.extend(paths.iter().map(|p| p.to_string()));
            true
        }
        ops::Approval::Once => true,
        ops::Approval::Deny => {
            set_quiet(policy);
            false
        }
        ops::Approval::NoAnswer => bail!(ops::NO_ANSWER),
    })
}

/// An agent adding the new entry `path` to protected environment `env`, opened to this session:
/// asked every time, never for the rest of the session.
#[cfg_attr(not(unix), allow(unused_variables))]
fn approved_write(cx: &Ctx, policy: &Policy, who: &str, env: &str, path: &str) -> Result<bool> {
    check_quiet(policy)?;
    let answer = match policy.confirm {
        // unreachable: `--allow-protected` forces approval on
        Confirm::Off => return Ok(false),
        #[cfg(unix)]
        Confirm::Terminal => {
            let yes = dialog(cx, || ask_write(who, env, path))?;
            if !yes {
                set_quiet(policy);
            }
            return Ok(yes);
        }
        Confirm::Dialog => {
            let msg = format!(
                "An agent session wants to add a new secret to protected environment {}:\n  {}\n\nThe agent supplies the value, so treat it as seen by the agent. It adds a variable runs didn't have, overriding nothing, but code that reads it will use the agent's value: allow it only if you expect it.\n\nAllowing stores it in the vault.",
                ops::dialog_text(env, 40),
                ops::dialog_text(path, 160),
            );
            dialog(cx, || ops::ask_approval(&msg, false))
        }
    };
    match answer {
        ops::Approval::Once | ops::Approval::Session => Ok(true),
        ops::Approval::Deny => {
            set_quiet(policy);
            Ok(false)
        }
        ops::Approval::NoAnswer => bail!(ops::NO_ANSWER),
    }
}

/// A new entry in a protected environment adds a variable, never replaces one: its name must be
/// free, and so must the variable it becomes wherever it would be run, since a new `database-url`
/// would override `DATABASE_URL`, and a new `@prod` entry the shared or parent value prod used
/// until then. Checked before the dialog and again after: other requests run while it is open.
fn still_free(cx: &Ctx, scope: &str, name: &str, path: &str) -> Result<()> {
    if store::exists(cx, path) || (cx.vault.backend.is_some() && crate::backend::taken(cx, path)?) {
        bail!("{} exists; nothing replaced", guard::clean(path));
    }
    let (sub, leaf) = name.trim_end_matches('/').rsplit_once('/').unwrap_or(("", name));
    let at = [scope, sub]
        .iter()
        .filter(|p| !p.is_empty())
        .copied()
        .collect::<Vec<_>>()
        .join("/");
    let var = runner::env_name(leaf);
    if let Some((_, used)) = runner::scope_entries(cx, &at, "")?.into_iter().find(|(k, _)| *k == var) {
        bail!(
            "{} would override {var}, which runs here already use from {}; nothing replaced",
            guard::clean(path),
            guard::clean(&used)
        );
    }
    Ok(())
}

#[cfg(unix)]
fn ask_write(who: &str, env: &str, path: &str) -> Result<bool> {
    let mut tty = std::fs::OpenOptions::new().read(true).write(true).open("/dev/tty")?;
    write!(
        tty,
        "[pazz broker] {who} wants to add {} to protected environment {env:?}; the agent supplies the value. Allow? [y/N] ",
        guard::clean(path)
    )?;
    let mut l = String::new();
    BufReader::new(tty).read_line(&mut l)?;
    Ok(l.trim().eq_ignore_ascii_case("y"))
}

#[cfg(unix)]
fn ask(cx: &Ctx, who: &str, scope: &str, argv: &[String], names: &[&str], session_ok: bool) -> Result<ops::Approval> {
    let mut tty = std::fs::OpenOptions::new().read(true).write(true).open("/dev/tty")?;
    write!(
        tty,
        "[pazz broker] {who} wants {} for scope {scope:?} env {:?} to run {:?}. Allow? [y/N{}] ",
        names.join(", "),
        cx.env.clone().unwrap_or_else(|| "none".into()),
        argv.iter().map(|a| guard::clean(a)).collect::<Vec<_>>(),
        if session_ok { ", a = for this session" } else { "" }
    )?;
    let mut l = String::new();
    BufReader::new(tty).read_line(&mut l)?;
    Ok(match l.trim() {
        a if a.eq_ignore_ascii_case("y") => ops::Approval::Once,
        a if session_ok && a.eq_ignore_ascii_case("a") => ops::Approval::Session,
        _ => ops::Approval::Deny,
    })
}

/// EPERM, not ENOENT or ECONNREFUSED: the broker is there and the caller's sandbox refuses the socket.
/// Linux only: macOS's sandbox also answers EPERM, but it honours the per-socket allowance.
#[cfg(unix)]
fn connect_hint(e: &std::io::Error) -> &'static str {
    if cfg!(target_os = "linux") && e.raw_os_error() == Some(libc::EPERM) {
        " (the sandbox refuses unix sockets; Claude Code's Linux sandbox ignores per-socket allowances, see docs/sandboxed-agents.md#limitations)"
    } else {
        ""
    }
}

#[cfg(unix)]
pub(crate) fn call(sock: &Path, req: &Req) -> Result<Resp> {
    Ok(call_open(sock, req)?.0)
}

/// A request whose connection stays open: the broker revokes the placeholders it answered with
/// when this end closes.
#[cfg(unix)]
fn call_open(sock: &Path, req: &Req) -> Result<(Resp, UnixStream)> {
    let mut s = UnixStream::connect(sock).map_err(|e| {
        let hint = connect_hint(&e);
        anyhow::Error::new(e).context(format!("cannot reach the pazz broker at {}{hint}", sock.display()))
    })?;
    let mut line = Zeroizing::new(serde_json::to_string(req)?);
    line.push('\n');
    // a broker that refuses us answers with the reason and closes without reading the request,
    // so a failed write still leaves that reason to read
    let sent = s.write_all(line.as_bytes());
    let mut buf = Zeroizing::new(String::new());
    let _ = BufReader::new((&s).take(MAX_RESPONSE as u64)).read_line(&mut buf);
    if buf.len() >= MAX_RESPONSE {
        bail!("the pazz broker's answer is too large");
    }
    let r: Resp = match serde_json::from_str(&buf) {
        Ok(r) => r,
        Err(e) => {
            sent?;
            return Err(e).context("no answer from the pazz broker");
        }
    };
    if !r.ok {
        bail!("broker: {}", r.err);
    }
    Ok((r, s))
}

/// Client side, used when `PAZZ_BROKER` is set (the agent's account has no vaults of its own).
#[cfg(unix)]
pub fn client_run(sock: &Path, cmd: &[String], mask: bool, env: Option<&str>, only: Vec<String>) -> Result<()> {
    let req_only_empty = only.is_empty();
    let (r, held) = call_open(
        sock,
        &Req {
            op: "env".into(),
            cwd: std::env::current_dir()?,
            argv: cmd.to_vec(),
            env: env.filter(|e| *e != "none").map(String::from),
            only,
            ..Default::default()
        },
    )?;
    for n in &r.notes {
        eprintln!("[pazz] {}", guard::clean(n));
    }
    if req_only_empty {
        let got: Vec<String> = r
            .env
            .iter()
            .map(|(k, _)| k.clone())
            .chain(r.placeholders.iter().map(|p| p.var.clone()))
            .collect();
        crate::needs::warn(&got);
    }
    let local = if r.placeholders.is_empty() {
        None
    } else {
        Some(crate::proxy::listen(sock, &r.placeholders)?)
    };
    let settings = crate::settings::current(env.filter(|e| *e != "none"))?.vars;
    crate::settings::check_against(
        &settings,
        r.env
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .chain(r.placeholders.iter().map(|p| (p.var.as_str(), ""))),
    )?;
    let mut plain: Vec<(String, Zeroizing<String>)> =
        settings.into_iter().map(|(k, v)| (k, Zeroizing::new(v))).collect();
    plain.extend(
        local
            .as_ref()
            .map(|l| crate::proxy::command_env(&r.placeholders, l))
            .unwrap_or_default(),
    );
    let code = runner::exec(cmd, &r.env, &plain, mask)?;
    // the run's CA goes with it
    drop(local);
    // closing the connection revokes this run's placeholders; the OS does it too if we're killed
    drop(held);
    std::process::exit(code)
}

/// Any request other than `run`: prints what comes back (names and metadata, never values).
#[cfg(unix)]
pub fn client(sock: &Path, mut req: Req) -> Result<()> {
    req.cwd = std::env::current_dir()?;
    req.env = req.env.filter(|e| e != "none");
    for n in call(sock, &req)?.names {
        println!("{}", guard::clean(&n));
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod hint_tests {
    use super::connect_hint;

    #[test]
    fn only_a_refused_socket_gets_the_sandbox_hint() {
        let eperm = std::io::Error::from_raw_os_error(libc::EPERM);
        assert_eq!(
            connect_hint(&eperm).contains("sandbox refuses unix sockets"),
            cfg!(target_os = "linux")
        );
        for e in [libc::ENOENT, libc::ECONNREFUSED] {
            assert_eq!(connect_hint(&std::io::Error::from_raw_os_error(e)), "");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helpers_never_run_from_a_path_the_agent_can_write() {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().canonicalize().unwrap();
        let (proj, sys) = (root.join("proj"), root.join("sys"));
        for d in [proj.join(".venv/bin"), sys.clone()] {
            std::fs::create_dir_all(d).unwrap();
        }
        let path = std::env::join_paths([proj.join(".venv/bin"), PathBuf::from("rel"), sys.clone()]).unwrap();
        assert_eq!(trusted_path(&path, &[proj]), vec![sys]);
    }

    #[cfg(unix)]
    #[test]
    fn terminal_approvals_keep_the_quiet_period_and_the_session_list() {
        let p = Policy {
            uids: Vec::new(),
            allow: Vec::new(),
            confirm: Confirm::Terminal,
            approved: Default::default(),
            quiet_until: Default::default(),
            include_parents: false,
            envs: Vec::new(),
            no_hosted: false,
            held: None,
            session: None,
            map: Vec::new(),
            fixed: None,
            homes: Vec::new(),
            vault: None,
            placeholders: None,
        };
        let never = |_| -> Result<ops::Approval> { panic!("asked again") };
        assert!(!approve(&p, &["a"], false, |_| Ok(ops::Approval::Deny)).unwrap());
        let e = approve(&p, &["a"], false, never).unwrap_err();
        assert!(e.to_string().contains("declined a moment ago"), "{e}");
        *p.quiet_until.lock().unwrap() = None;
        assert!(
            approve(&p, &["a"], false, |session_ok| {
                assert!(session_ok);
                Ok(ops::Approval::Session)
            })
            .unwrap()
        );
        assert!(approve(&p, &["a"], false, never).unwrap());
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;

    #[test]
    fn a_container_path_maps_onto_a_canonical_windows_path() {
        let t = tempfile::tempdir().unwrap();
        let host = t.path().canonicalize().unwrap();
        std::fs::create_dir_all(host.join("api").join("src")).unwrap();
        let map = vec![(PathBuf::from("/workspaces/app"), host.clone())];
        let mapped = map_path(Path::new("/workspaces/app/api/src"), &map).unwrap();
        assert_eq!(mapped.canonicalize().unwrap(), host.join("api").join("src"));
        assert!(map_path(Path::new("/workspaces/app/../other"), &map).is_err());
        assert!(map_path(Path::new("/elsewhere"), &map).is_err());
        for drive in [
            "/workspaces/app/C:/Windows",
            r"/workspaces/app/?\C:\x",
            "/workspaces/app/a/D:",
        ] {
            assert!(map_path(Path::new(drive), &map).is_err(), "{drive}");
        }
    }
}
