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
//!
//! The same rules answer every brokered caller: an agent session, another account's agent, a
//! container (through `pazz container`'s relay) and a deployment's sidecar. What the broker needs
//! from the program around it (the stores, the user's config, the person's dialogs) comes through
//! `Host`.
#[cfg(all(test, unix))]
mod answer_tests;
mod host;
#[cfg(unix)]
pub mod peer;

pub use host::{Approval, Host, NO_ANSWER, Vault};

use anyhow::{Context, Result, bail};
use pazz_core::{Caller, Code, Coded, Meta, Placeholder, Req, Resp};
use pazz_proxy::Relay;
#[cfg(unix)]
use std::io::{BufRead, BufReader, Read, Write};
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// Fails the request with its wire code.
macro_rules! refuse {
    ($code:ident, $($msg:tt)+) => {
        return Err(Coded(Code::$code, format!($($msg)+)).into())
    };
}

#[cfg(unix)]
pub fn default_socket() -> PathBuf {
    PathBuf::from(format!("/tmp/pazz-broker-{}", unsafe { libc::getuid() })).join("broker.sock")
}

#[cfg(unix)]
pub fn uid_of(user: &str) -> Result<u32> {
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

pub struct Policy<H> {
    /// Kernel uids answered on the socket; none answers nobody (a container relay never comes
    /// through the socket).
    #[cfg(unix)]
    pub uids: Vec<u32>,
    pub allow: Vec<PathBuf>,
    pub confirm: Confirm,
    /// Entries (store paths, so environment and scope included) approved "for this session" in the
    /// dialog; a release of only these needs no new answer.
    pub approved: std::sync::Mutex<Vec<String>>,
    /// After a "no" (denied or cancelled; not a dialog left unanswered), no new dialog until then: an agent can't wear the
    /// person down with repeated prompts.
    pub quiet_until: std::sync::Mutex<Option<Instant>>,
    /// Also release secrets from scopes above the allowed directories (e.g. shared parent credentials).
    pub include_parents: bool,
    /// Environments the agent may ask for; none means shared values only.
    pub envs: Vec<String>,
    /// Of those, the protected ones a person opened for this broker (`--allow-protected`): every
    /// release and new entry is approved, and nothing in them changes.
    pub opened: Vec<String>,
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
    pub fixed: Option<String>,
    /// Allowed directories that are linked git worktrees, as (worktree, main project). Settled when
    /// the broker starts, before any agent runs, and never read from the disk again: a session
    /// that rewrites its own `.git` file changes nothing.
    pub homes: Vec<(PathBuf, PathBuf)>,
    /// The vault chosen when the broker started (`pazz --vault work claude`); otherwise each
    /// request uses the vault bound to its directory.
    pub vault: Option<String>,
    /// Host-tagged secrets go out as placeholders that this broker swaps for the value on the way
    /// to their host; none means they are released like any other (a container relay).
    pub placeholders: Option<std::sync::Arc<pazz_proxy::Registry>>,
    pub host: H,
}

impl<H> Policy<H> {
    /// Who this broker answers, from how it was started (core-policy §2): every request it takes
    /// is for that caller.
    pub fn caller(&self) -> Caller {
        #[cfg(unix)]
        if self.fixed.is_some() {
            return Caller::Deployment;
        }
        #[cfg(unix)]
        let session = self.session.is_some();
        #[cfg(not(unix))]
        let session = false;
        if !self.map.is_empty() {
            Caller::Container
        } else if session {
            Caller::Session
        } else {
            Caller::BrokerClient
        }
    }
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

/// Each connection on its own thread, so a slow client, an open dialog or a long upstream request
/// doesn't hold up the rest. Each answer opens its own view of the vault, so answers may overlap.
#[cfg(unix)]
pub fn serve_connections<H: Host>(listener: &UnixListener, policy: &Policy<H>, who: &str) {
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

/// Runs `f`, a dialog that may take minutes. The vault may change meanwhile (a sync, another
/// answer's write), so what this answer read before is read again afterwards.
fn dialog<T>(cx: &impl Vault, f: impl FnOnce() -> T) -> T {
    let out = f();
    cx.forget();
    out
}

/// Reads one request line within an overall deadline, so a slow client cannot hold the broker.
#[cfg(unix)]
pub fn read_request(conn: &mut UnixStream, deadline: Instant, max: usize) -> Result<Zeroizing<String>> {
    // an `insert` carries a value: sized up front so no reallocation leaves a copy behind. The
    // unlock agent's larger requests carry only ciphertext or a manifest
    let mut buf = Zeroizing::new(Vec::with_capacity(max.min(MAX_REQUEST) + 4096));
    let mut chunk = Zeroizing::new([0u8; 4096]);
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            bail!("request timed out");
        }
        // macOS refuses socket options once the peer has closed, though what it sent is still
        // there to read
        if let Err(e) = conn.set_read_timeout(Some(left))
            && e.raw_os_error() != Some(libc::EINVAL)
        {
            return Err(e.into());
        }
        let n = conn.read(&mut *chunk)?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > max {
            bail!("request too large");
        }
        if chunk[..n].contains(&b'\n') {
            break;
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
pub const MAX_REQUEST: usize = 64 << 10;
/// What a client reads at most, as through a container's pipe: a broker refuses a larger reply.
#[cfg(unix)]
pub const MAX_RESPONSE: usize = 1 << 20;

#[cfg(unix)]
fn handle<H: Host>(mut conn: UnixStream, policy: &Policy<H>) -> Result<()> {
    conn.set_write_timeout(Some(Duration::from_secs(5)))?;
    // decide on the kernel-reported uid before reading anything from the peer
    let uid = peer_uid(&conn)?;
    let peer = peer::peer(&conn);
    // placeholders go to the `pazz run` that asked, and only its tunnels may use them
    let owner = (uid, peer.as_ref().map(|p| p.pid));
    let in_session = policy
        .session
        // the ancestry is walked by pid, so the peer must still be the one that connected afterwards
        .is_none_or(|s| {
            peer.as_ref()
                .is_some_and(|p| peer::descends_from(p.pid, s) && p.still_running())
        });
    let result = if !in_session {
        eprintln!("[pazz broker] refused uid {uid}: not part of this agent session");
        Err(Coded(
            Code::Refused,
            "this broker serves another agent session; a process detached from it (`( cmd &)`, `nohup`, `setsid`) is refused too, so start a long-running command with the tool's own background mode".into(),
        ).into())
    } else if policy.uids.contains(&uid) {
        match read_request(&mut conn, Instant::now() + Duration::from_secs(5), MAX_REQUEST)
            .and_then(|line| serde_json::from_str::<Req>(&line).context("bad request"))
            .map_err(|e| Code::BadRequest.on(e))
        {
            Ok(req) => match RELAYS.iter().find(|r| r.op() == req.op) {
                Some(relay) => match check_version(&req) {
                    Ok(()) => return proxy(conn, policy, *relay, owner),
                    Err(e) => Err(e),
                },
                None => answer(&format!("uid {uid}"), req, policy),
            },
            Err(e) => Err(e),
        }
    } else {
        eprintln!("[pazz broker] refused uid {uid}: not allowed");
        Err(Coded(Code::Refused, format!("uid {uid} is not allowed by this broker")).into())
    };
    let resp = result.unwrap_or_else(|e| Resp::failed(&e));
    let mut tokens: Vec<String> = resp.placeholders.iter().map(|p| p.token.clone()).collect();
    let mut out = Zeroizing::new(serde_json::to_string(&resp)?);
    if out.len() >= MAX_RESPONSE {
        if let Some(reg) = &policy.placeholders {
            reg.revoke(&tokens);
        }
        tokens.clear();
        out = Zeroizing::new(serde_json::to_string(&Resp::failed(
            &Coded(
                Code::TooLarge,
                format!(
                    "reply too large ({} bytes, limit {MAX_RESPONSE}); ask for fewer secrets (`pazz run --only`)",
                    out.len()
                ),
            )
            .into(),
        ))?);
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

/// The placeholder protocols this broker relays. A tagged value goes to the first that claims it;
/// HTTP, last, claims any.
static RELAYS: [&dyn Relay; 2] = [&pazz_pg::Postgres, &pazz_proxy::Http];

/// The relay a placeholder came from: the wire names no relay, and only a database's carries a
/// database name.
#[cfg(unix)]
pub fn relay_of(p: &Placeholder) -> &'static dyn Relay {
    if p.pg_database.is_some() {
        &pazz_pg::Postgres
    } else {
        &pazz_proxy::Http
    }
}

/// A connection from `pazz run`'s local port: accepted, then served on its own thread so a slow
/// upstream never holds up other requests.
#[cfg(unix)]
fn proxy<H: Host>(
    mut conn: UnixStream,
    policy: &Policy<H>,
    relay: &'static dyn Relay,
    owner: pazz_proxy::Owner,
) -> Result<()> {
    let refuse = |conn: &mut UnixStream, code: Code, why: String| -> Result<()> {
        let r = Resp::failed(&Coded(code, why).into());
        conn.write_all((serde_json::to_string(&r)? + "\n").as_bytes())?;
        Ok(())
    };
    let Some(reg) = policy.placeholders.clone() else {
        return refuse(
            &mut conn,
            Code::Unsupported,
            "this broker issues no placeholders".into(),
        );
    };
    // an expired or rolled-back deployment stops here as it does for `run`
    if policy.fixed.is_some()
        && let Err(e) = policy
            .host
            .open(Caller::Deployment, None, Path::new(""), None)
            .and_then(|cx| policy.host.still_serving(&cx))
    {
        return refuse(&mut conn, Code::Refused, format!("{e:#}"));
    }
    let Some(slot) = pazz_proxy::Slot::take(relay.pool()) else {
        return refuse(&mut conn, Code::Busy, "too many requests in flight; try again".into());
    };
    conn.write_all(b"{\"ok\":true}\n")?;
    std::thread::spawn(move || {
        let _slot = slot;
        if let Err(e) = relay.serve(conn, &reg, owner) {
            eprintln!("[pazz broker] placeholder request: {e:#}");
        }
    });
    Ok(())
}

/// Decides one request. `who` names the caller in the log. Shared by the local socket and the
/// container relay, so both enforce exactly the same rules.
pub fn answer<H: Host>(who: &str, req: Req, policy: &Policy<H>) -> Result<Resp> {
    check_version(&req)?;
    if req.op == "hello" {
        return Ok(Resp {
            ok: true,
            version: Some(pazz_core::VERSION),
            ..Default::default()
        });
    }
    // a new context for every request: the vault may have changed since the last one (written by
    // you, pulled by a sync, rotated or newly tagged in another store)
    #[cfg(unix)]
    if let Some(folder) = &policy.fixed {
        return answer_fixed(
            &policy.host.open(Caller::Deployment, None, Path::new(""), None)?,
            who,
            &req,
            folder,
            policy,
        );
    }
    // what a broker takes is the policy table's
    if !pazz_core::policy::by_op(&req.op).is_some_and(|c| pazz_core::policy::allows(policy.caller(), c)) {
        refuse!(Unsupported, "unsupported request");
    }
    let requested = if policy.map.is_empty() {
        req.cwd.clone()
    } else {
        map_path(&req.cwd, &policy.map).map_err(|e| Code::Refused.on(e))?
    };
    // resolve the path exactly once; everything after works on this string and never resolves the
    // path again, so swapping a directory for a symlink mid-request changes nothing
    // a container learns nothing about the host's directories: whether a path is missing or
    // outside the project, it gets the same answer
    let outside = || -> anyhow::Error {
        Coded(
            Code::Refused,
            format!(
                "{} is not inside the project this host serves",
                pazz_core::clean(&req.cwd.display().to_string())
            ),
        )
        .into()
    };
    let cwd = match requested.canonicalize() {
        Ok(c) => c,
        Err(e) if !policy.map.is_empty() => {
            eprintln!("[pazz broker] refused {who}: {}: {e}", requested.display());
            return Err(outside());
        }
        Err(e) => refuse!(Refused, "directory not accessible to the broker: {e}"),
    };
    let Some(root) = policy.allow.iter().find(|a| cwd.starts_with(a)) else {
        eprintln!("[pazz broker] refused {who}: {} is not allowed", cwd.display());
        if !policy.map.is_empty() {
            return Err(outside());
        }
        refuse!(Refused, "{} is not a directory this broker serves", cwd.display());
    };
    // a served worktree counts as its main project, as settled when the broker started
    let project_of = |p: &Path| match policy.homes.iter().find(|(wt, _)| p.starts_with(wt)) {
        Some((wt, main)) => main.join(p.strip_prefix(wt).unwrap_or(Path::new(""))),
        None => p.to_path_buf(),
    };
    // only environments allowed on the broker; directory defaults are ignored here
    let cx = &policy.host.open(
        policy.caller(),
        policy.vault.as_deref(),
        &project_of(&cwd),
        req.env.clone(),
    )?;
    // a protected environment opened to this session (`--allow-protected`) is for running with. It
    // may gain new entries the user approves one by one, so credentials can get into it, but nothing
    // in it is replaced or removed: that would let an agent quietly redirect production. Checked
    // against this request's vault: the start-up check knew only the vault resolved there, if any
    let protected = cx.protected()?;
    let protected_env = match cx.env() {
        Some(e) => pazz_core::policy::check_env(
            policy.caller(),
            e,
            protected.iter().any(|p| p == e),
            Some((&policy.envs, &policy.opened)),
        )
        .map_err(|e| Code::Refused.on(e))?
        .then(|| e.to_string()),
        None => None,
    };
    if let Some(e) = &protected_env
        && (matches!(req.op.as_str(), "generate" | "tag" | "rm")
            || (matches!(req.op.as_str(), "insert" | "request") && req.force))
    {
        refuse!(
            Refused,
            "{e} is protected: this session may run with it and add new entries the user approves, not change existing ones"
        );
    }
    // every operation stays inside the served directory's scope, in the requested environment
    let served = policy.host.scope_of(&project_of(root));
    if served.is_empty() {
        refuse!(
            Refused,
            "{} maps to the whole vault (it is $HOME, or outside $HOME without a scope name); run `pazz scope set <name>` there first",
            root.display()
        );
    }
    let scope = policy.host.scope_of(&project_of(&cwd));
    if pazz_core::env_of(&scope).is_some() {
        refuse!(
            Refused,
            "scope {} contains an @environment level; work from the project directory and choose the environment with --env",
            pazz_core::clean(&scope)
        );
    }
    if scope != served && !scope.starts_with(&format!("{served}/")) {
        refuse!(
            Refused,
            "scope {} is outside the served scope {}",
            pazz_core::clean(&scope),
            pazz_core::clean(&served)
        );
    }
    let floor = pazz_core::policy::floor(policy.caller(), &served, policy.include_parents);
    match req.op.as_str() {
        "env" => {
            let all = cx.scope_entries(&scope, floor)?;
            cx.guarded()
                .prefetch_meta(&all.iter().map(|(_, p)| p.as_str()).collect::<Vec<_>>())?;
            let entries = pazz_core::select(all, &req.only).map_err(|e| Code::NotFound.on(e))?;
            let names: Vec<&str> = entries.iter().map(|(k, _)| k.as_str()).collect();
            let paths: Vec<&str> = entries.iter().map(|(_, p)| p.as_str()).collect();
            // where tagged keys are placeholders, a setting can't send them elsewhere; untagged ones
            // the command could send anywhere itself
            if policy.placeholders.is_none() {
                policy
                    .host
                    .settings_reviewed(&cwd, cx.env())
                    .map_err(|e| Code::Refused.on(e))?;
            }
            // decided before anything is decrypted
            if !approved(
                cx,
                policy,
                who,
                &scope,
                &req.argv,
                &names,
                &paths,
                protected_env.is_some(),
            )? {
                refuse!(Declined, "the user declined");
            }
            cx.guarded().prefetch(&paths)?;
            let notes: Vec<String> = entries.iter().flat_map(|(k, p)| read_meta(cx, p).warnings(k)).collect();
            let (secrets, placeholders) = release(cx, &entries, policy, &req.only)?;
            eprintln!(
                "[pazz broker] {who} vault {} scope {scope:?} env {:?} run {:?}: released {}",
                cx.name(),
                cx.env().unwrap_or_default(),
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
            let all = cx.scope_entries(&scope, floor)?;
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
            names: listed(cx, &scope),
            ..Default::default()
        }),
        // what this session may use, and what exists here that it may not
        "envs" => {
            let mut names = vec![format!(
                "current  {}",
                cx.env().unwrap_or("shared values only (choose one with --env)")
            )];
            for e in &policy.envs {
                let note = if protected.contains(e) {
                    " (run, and add new entries; each approved)"
                } else {
                    ""
                };
                names.push(format!("allowed  {e}{note}"));
            }
            let present: std::collections::BTreeSet<String> = listed(cx, &scope)
                .iter()
                .filter_map(|p| pazz_core::env_of(p).map(String::from))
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
            names: listed(cx, &scope)
                .into_iter()
                .filter(|s| read_meta(cx, s).matches(s, &req.name))
                .map(|s| format!("{}{}", pazz_core::clean(&s), read_meta(cx, &s).describe()))
                .collect(),
            ..Default::default()
        }),
        "info" => {
            let p = existing(cx, &scope, &req.name)?;
            let leaf = p.rsplit('/').next().unwrap_or(&p).to_string();
            let mut names = vec![format!("{}{}", pazz_core::clean(&p), read_meta(cx, &p).describe())];
            for o in listed(cx, &scope) {
                if o != p && o.ends_with(&format!("/{leaf}")) && strip_env(&o) == strip_env(&p) {
                    names.push(format!("  also: {}", pazz_core::clean(&o)));
                }
            }
            Ok(Resp {
                ok: true,
                names,
                ..Default::default()
            })
        }
        "request" => {
            let t = target(cx.env(), &scope, &req.name)?;
            pazz_core::envs::check_shared_write(&t, &protected, || cx.guarded().names())
                .map_err(|e| Code::Refused.on(e))?;
            if cx.exists(&t) && !req.force {
                refuse!(
                    Exists,
                    "{} exists (use -f to ask for a new value)",
                    pazz_core::clean(&t)
                );
            }
            if protected_env.is_some() {
                still_free(cx, &scope, &req.name, &t)?;
            }
            pazz_core::check_meta(&req.keywords, req.description.as_deref(), None)
                .map_err(|e| Code::BadRequest.on(e))?;
            check_quiet(policy)?;
            eprintln!("[pazz broker] {who} asks the user for {}", pazz_core::clean(&t));
            let v = dialog(cx, || policy.host.ask_value(&t, req.description.as_deref()))
                .inspect_err(|e| quiet_after(policy, e))?;
            if protected_env.is_some() {
                still_free(cx, &scope, &req.name, &t)?;
            }
            cx.write(&t, &v, &req.keywords, req.description.clone(), "add")?;
            eprintln!("[pazz broker] {who} request {}: stored", pazz_core::clean(&t));
            Ok(Resp {
                ok: true,
                names: vec![format!("stored {}", pazz_core::clean(&t))],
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
                refuse!(Unsupported, "`request-access` works only inside `pazz claude`");
            }
            // a malformed ask is the agent's mistake, not the user's "no": it doesn't silence asking
            pazz_core::grants::parse_all(&req.argv).map_err(|e| Code::BadRequest.on(e))?;
            check_quiet(policy)?;
            eprintln!(
                "[pazz broker] {who} asks for access: {:?}",
                req.argv.iter().map(|a| pazz_core::clean(a)).collect::<Vec<_>>()
            );
            let granted = dialog(cx, || {
                policy
                    .host
                    .request_grants(&project_of(&cwd), &req.argv, req.description.as_deref())
            });
            let msg = granted.inspect_err(|e| quiet_after(policy, e))?;
            Ok(Resp {
                ok: true,
                names: vec![msg],
                ..Default::default()
            })
        }
        "generate" | "insert" => {
            let t = target(cx.env(), &scope, &req.name)?;
            pazz_core::envs::check_shared_write(&t, &protected, || cx.guarded().names())
                .map_err(|e| Code::Refused.on(e))?;
            if cx.exists(&t) && !req.force {
                refuse!(Exists, "{} exists (use -f to overwrite)", pazz_core::clean(&t));
            }
            let value = if req.op == "generate" {
                let len = req.length.unwrap_or(25);
                if !(1..=1024).contains(&len) {
                    refuse!(BadRequest, "length must be between 1 and 1024");
                }
                pazz_core::random_value(len, req.no_symbols)
            } else {
                let Some(v) = req.value.clone() else {
                    refuse!(BadRequest, "no value given");
                };
                v
            };
            pazz_core::check_meta(&req.keywords, req.description.as_deref(), Some(&value))
                .map_err(|e| Code::BadRequest.on(e))?;
            if let Some(e) = &protected_env {
                still_free(cx, &scope, &req.name, &t)?;
                if !approved_write(cx, policy, who, e, &t)? {
                    refuse!(Declined, "the user declined");
                }
                still_free(cx, &scope, &req.name, &t)?;
            }
            cx.write(&t, &value, &req.keywords, req.description.clone(), &req.op)?;
            eprintln!("[pazz broker] {who} {} {}", req.op, pazz_core::clean(&t));
            Ok(Resp {
                ok: true,
                names: vec![format!("stored {}", pazz_core::clean(&t))],
                ..Default::default()
            })
        }
        "tag" => {
            let p = existing(cx, &scope, &req.name)?;
            pazz_core::check_meta(&req.keywords, req.description.as_deref(), None)
                .map_err(|e| Code::BadRequest.on(e))?;
            cx.tag(&p, &req.keywords, req.description.clone())?;
            eprintln!("[pazz broker] {who} tag {}", pazz_core::clean(&p));
            Ok(Resp {
                ok: true,
                ..Default::default()
            })
        }
        "rm" => {
            let p = existing(cx, &scope, &req.name)?;
            pazz_core::envs::check_shared_write(&p, &protected, || cx.guarded().names())
                .map_err(|e| Code::Refused.on(e))?;
            cx.remove(&p)?;
            eprintln!("[pazz broker] {who} rm {}", pazz_core::clean(&p));
            Ok(Resp {
                ok: true,
                ..Default::default()
            })
        }
        _ => refuse!(Unsupported, "unsupported request"),
    }
}

/// Refuses a client speaking another major version: what it sends may mean something else here.
/// A client from before v1 sends none and is answered as v1, which only added to v0.
fn check_version(req: &Req) -> Result<()> {
    match req.version {
        None | Some(pazz_core::VERSION) => Ok(()),
        Some(v) => refuse!(
            UnsupportedVersion,
            "this pazz broker speaks broker protocol {}, the client {v}; use a pazz of the same major version on both sides",
            pazz_core::VERSION
        ),
    }
}

/// Entries under `prefix`. A store that can't be listed lists nothing: whoever must know, such as
/// a release, reads the store itself and fails.
fn listed(cx: &impl Vault, prefix: &str) -> Vec<String> {
    match cx.guarded().names() {
        Ok(v) => v
            .into_iter()
            .filter(|p| prefix.is_empty() || p.starts_with(&format!("{prefix}/")))
            .collect(),
        Err(e) => {
            eprintln!("[pazz broker] {e:#}");
            Vec::new()
        }
    }
}

/// A value, or none for an entry the store lists but holds nothing readable.
fn value(cx: &impl Vault, path: &str) -> Result<Option<Zeroizing<String>>> {
    let v = cx.guarded().text(path)?;
    if v.is_none() {
        eprintln!(
            "[pazz broker] {} is listed in the store but has no value pazz can read (it reads the field `value`, or the only field); skipped",
            pazz_core::clean(path)
        );
    }
    Ok(v)
}

/// For display: metadata a store failed to give reads as empty.
fn read_meta(cx: &impl Vault, path: &str) -> Meta {
    cx.guarded().meta(path).unwrap_or_default()
}

/// A deployment's checkout: held to read while a request is answered, to write while a refresh
/// moves it, so no request sees half of one state and half of another.
#[cfg(unix)]
pub static CHECKOUT: std::sync::RwLock<()> = std::sync::RwLock::new(());

/// A deployment: one folder, read-only. It has no signing key, so it couldn't write anyway; refusing
/// up front gives a clear answer instead of a failed signature.
#[cfg(unix)]
fn answer_fixed<H: Host>(cx: &H::Vault, who: &str, req: &Req, folder: &str, policy: &Policy<H>) -> Result<Resp> {
    let _checkout = CHECKOUT.read().unwrap_or_else(|e| e.into_inner());
    policy.host.still_serving(cx).map_err(|e| Code::Refused.on(e))?;
    if req.env.is_some() {
        refuse!(
            Refused,
            "this deployment serves exactly one folder ({}); --env doesn't apply",
            pazz_core::clean(folder)
        );
    }
    if !pazz_core::policy::by_op(&req.op).is_some_and(|c| pazz_core::policy::allows(policy.caller(), c)) {
        if matches!(req.op.as_str(), "find" | "info") {
            refuse!(Unsupported, "a deployment can only run with and list its secrets");
        }
        refuse!(
            Unsupported,
            "a deployment is read-only; change secrets from a machine that holds the vault"
        );
    }
    match req.op.as_str() {
        "env" => {
            let entries = pazz_core::select(cx.folder_entries(folder)?, &req.only).map_err(|e| Code::NotFound.on(e))?;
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
            names: cx.folder_entries(folder)?.into_iter().map(|(k, _)| k).collect(),
            ..Default::default()
        }),
        "ls" => Ok(Resp {
            ok: true,
            names: listed(cx, folder)
                .into_iter()
                .filter(|s| !s[folder.len() + 1..].contains('/'))
                .collect(),
            ..Default::default()
        }),
        _ => refuse!(Unsupported, "unsupported request"),
    }
}

/// A container path on this host: the longest mount destination it lies under, with the rest
/// appended. `..` is resolved afterwards by canonicalising on this host, and the result must still
/// lie under an allowed directory, so it cannot escape the mount.
type Released = (Vec<(String, Zeroizing<String>)>, Vec<Placeholder>);

/// Values for `(variable, store path)` entries; host-tagged ones as placeholders where this broker
/// issues them.
fn release<H: Host>(
    cx: &H::Vault,
    entries: &[(String, String)],
    policy: &Policy<H>,
    only: &[String],
) -> Result<Released> {
    cx.guarded()
        .prefetch_meta(&entries.iter().map(|(_, p)| p.as_str()).collect::<Vec<_>>())?;
    let (mut env, mut issue, mut withheld) = (Vec::new(), Vec::new(), Vec::new());
    // every check first; tokens are issued only once nothing can fail
    for (k, p) in entries {
        let hosts = cx.guarded().meta(p)?.hosts;
        // in a Claude session its own proxy holds tagged API keys; only databases come from here
        if (policy.no_hosted || policy.held.is_some()) && !hosts.is_empty() {
            match value(cx, p)? {
                Some(v) if pazz_pg::is_url(&v) => {}
                _ if policy.held.as_ref().is_some_and(|h| !h.contains(p)) => refuse!(
                    Refused,
                    "{} is tagged with a host, and Claude Code holds only the host-tagged secrets of this project's own scope and the session's environment; start `pazz claude` with that environment, or from that directory",
                    pazz_core::clean(p)
                ),
                _ => {
                    withheld.push(k.clone());
                    continue;
                }
            }
        }
        match &policy.placeholders {
            // AWS signs each request with its keys: only Claude Code's proxy re-signs them so far
            Some(_) if !hosts.is_empty() && k.starts_with("AWS_") => refuse!(
                Refused,
                "{k} is tagged with a host, and AWS keys can only be placeholders in `pazz claude` sessions, whose proxy re-signs requests; untag it (`pazz tag -r {} --host …`) to use it here",
                pazz_core::clean(p)
            ),
            Some(_) if !hosts.is_empty() => {
                // the proxy connects to one named host; a wildcard can't be dialled
                let Some(host) = hosts.iter().find(|h| !h.contains('*')) else {
                    refuse!(
                        Refused,
                        "{} is tagged only with wildcard hosts; tag it with the exact host its requests go to",
                        pazz_core::clean(p)
                    );
                };
                if let Some(v) = value(cx, p)? {
                    let relay = *RELAYS
                        .iter()
                        .find(|r| r.claims(&v))
                        .context("no relay carries this value")?;
                    if relay.value_host(&v)?.is_some_and(|h| h != *host) {
                        refuse!(
                            Refused,
                            "{} connects to another host than the one it is tagged with",
                            pazz_core::clean(p)
                        );
                    }
                    issue.push((k.clone(), v, host.clone(), relay));
                }
            }
            _ => env.extend(value(cx, p)?.map(|v| (k.clone(), v))),
        }
    }
    // asked for by name, a secret Claude Code holds is reported, not silently left out
    if let Some(w) = withheld
        .iter()
        .find(|w| only.iter().any(|o| pazz_core::env_name(o) == **w))
    {
        refuse!(
            NotFound,
            "no secret {} here: Claude Code holds it as a placeholder; use ${} directly in this session",
            pazz_core::clean(w),
            pazz_core::clean(w)
        );
    }
    let ph = match &policy.placeholders {
        Some(reg) => reg.issue_all(issue)?,
        None => Vec::new(),
    };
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
                pazz_core::clean(&path.display().to_string())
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
    argv.iter().take(20).map(|a| pazz_core::clean(a)).collect()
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
        refuse!(
            BadRequest,
            "give a name relative to this directory; choose the environment with --env"
        );
    }
    let mut parts: Vec<String> = scope.split('/').filter(|p| !p.is_empty()).map(String::from).collect();
    if let Some(e) = env {
        parts.push(format!("@{e}"));
    }
    parts.push(name.to_string());
    let t = parts.join("/");
    pazz_core::check_name(&t).map_err(|e| Code::BadRequest.on(e))?;
    Ok(t)
}

/// An existing entry: the selected environment's first, then the shared one.
fn existing(cx: &impl Vault, scope: &str, name: &str) -> Result<String> {
    let t = target(cx.env(), scope, name)?;
    if cx.exists(&t) {
        return Ok(t);
    }
    if cx.env().is_some() {
        let shared = target(None, scope, name)?;
        if cx.exists(&shared) {
            return Ok(shared);
        }
    }
    refuse!(
        NotFound,
        "{} not found in this directory's scope",
        pazz_core::clean(name)
    )
}

/// Refuses a new dialog while the person's last "no" is recent.
fn check_quiet<H>(policy: &Policy<H>) -> Result<()> {
    if policy
        .quiet_until
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .is_some_and(|t| Instant::now() < t)
    {
        refuse!(
            Declined,
            "the user declined a moment ago; wait a minute before asking again"
        );
    }
    Ok(())
}

/// Only a "no" silences asking: no answer (the person away) or no desktop is not one.
fn quiet_after<H>(policy: &Policy<H>, e: &anyhow::Error) {
    if Code::of(e) == Code::Declined {
        set_quiet(policy);
    }
}

fn set_quiet<H>(policy: &Policy<H>) {
    *policy.quiet_until.lock().unwrap_or_else(|e| e.into_inner()) = Some(Instant::now() + Duration::from_secs(60));
}

/// `paths` are what would be released (their names shown as `names`); `protected`: from an opened
/// protected environment, so never for the session.
#[cfg_attr(not(unix), allow(unused_variables))]
#[allow(clippy::too_many_arguments)]
fn approved<H: Host>(
    cx: &H::Vault,
    policy: &Policy<H>,
    who: &str,
    scope: &str,
    argv: &[String],
    names: &[&str],
    paths: &[&str],
    protected: bool,
) -> Result<bool> {
    approve(policy, paths, protected, |session_ok| match policy.confirm {
        Confirm::Off => Ok(Approval::Once),
        #[cfg(unix)]
        Confirm::Terminal => dialog(cx, || ask(cx, who, scope, argv, names, session_ok)),
        Confirm::Dialog => {
            // names first: they're what's at stake; the command is only what the agent says
            let msg = format!(
                "An agent session asks for these secrets:\n  {}\n\nEnvironment: {}\nScope: {}\n\nIt says they are for (not verified):\n  {}\n\nAllowing releases the values to the agent's process.",
                pazz_core::dialog_text(&names.join(", "), 400),
                cx.env().unwrap_or("shared values only"),
                pazz_core::dialog_text(scope, 120),
                pazz_core::dialog_text(
                    &argv.iter().take(12).map(String::as_str).collect::<Vec<_>>().join(" "),
                    160
                ),
            );
            Ok(dialog(cx, || policy.host.ask_approval(&msg, session_ok)))
        }
    })
}

/// The rules every way of asking shares: entries allowed for the session pass, no asking again
/// soon after a "no", and never for the session in a protected environment.
fn approve<H>(
    policy: &Policy<H>,
    paths: &[&str],
    protected: bool,
    ask: impl FnOnce(bool) -> Result<Approval>,
) -> Result<bool> {
    if policy.confirm == Confirm::Off {
        return Ok(true);
    }
    // a protected environment's runs inherit shared entries, which may have been allowed for the
    // session elsewhere: they are asked all the same
    if !protected {
        let ok = policy.approved.lock().unwrap_or_else(|e| e.into_inner());
        if paths.iter().all(|p| ok.iter().any(|a| a == p)) {
            return Ok(true);
        }
    }
    check_quiet(policy)?;
    Ok(match ask(!protected)? {
        Approval::Session => {
            let mut ok = policy.approved.lock().unwrap_or_else(|e| e.into_inner());
            ok.extend(paths.iter().map(|p| p.to_string()));
            true
        }
        Approval::Once => true,
        Approval::Deny => {
            set_quiet(policy);
            false
        }
        Approval::NoAnswer => refuse!(NoAnswer, "{NO_ANSWER}"),
    })
}

/// An agent adding the new entry `path` to protected environment `env`, opened to this session:
/// asked every time, never for the rest of the session.
#[cfg_attr(not(unix), allow(unused_variables))]
fn approved_write<H: Host>(cx: &H::Vault, policy: &Policy<H>, who: &str, env: &str, path: &str) -> Result<bool> {
    check_quiet(policy)?;
    let answer = match policy.confirm {
        // unreachable: `--allow-protected` forces approval on
        Confirm::Off => return Ok(false),
        #[cfg(unix)]
        Confirm::Terminal => dialog(cx, || ask_write(who, env, path))?,
        Confirm::Dialog => {
            let msg = format!(
                "An agent session wants to add a new secret to protected environment {}:\n  {}\n\nThe agent supplies the value, so treat it as seen by the agent. It adds a variable runs didn't have, overriding nothing, but code that reads it will use the agent's value: allow it only if you expect it.\n\nAllowing stores it in the vault.",
                pazz_core::dialog_text(env, 40),
                pazz_core::dialog_text(path, 160),
            );
            dialog(cx, || policy.host.ask_approval(&msg, false))
        }
    };
    match answer {
        Approval::Once | Approval::Session => Ok(true),
        Approval::Deny => {
            set_quiet(policy);
            Ok(false)
        }
        Approval::NoAnswer => refuse!(NoAnswer, "{NO_ANSWER}"),
    }
}

/// A new entry in a protected environment adds a variable, never replaces one: its name must be
/// free, and so must the variable it becomes wherever it would be run, since a new `database-url`
/// would override `DATABASE_URL`, and a new `@prod` entry the shared or parent value prod used
/// until then. Checked before the dialog and again after: other requests run while it is open.
fn still_free(cx: &impl Vault, scope: &str, name: &str, path: &str) -> Result<()> {
    if cx.exists(path) || cx.guarded().taken(path)? {
        refuse!(Exists, "{} exists; nothing replaced", pazz_core::clean(path));
    }
    let (sub, leaf) = name.trim_end_matches('/').rsplit_once('/').unwrap_or(("", name));
    let at = [scope, sub]
        .iter()
        .filter(|p| !p.is_empty())
        .copied()
        .collect::<Vec<_>>()
        .join("/");
    let var = pazz_core::env_name(leaf);
    if let Some((_, used)) = cx.scope_entries(&at, "")?.into_iter().find(|(k, _)| *k == var) {
        refuse!(
            Refused,
            "{} would override {var}, which runs here already use from {}; nothing replaced",
            pazz_core::clean(path),
            pazz_core::clean(&used)
        );
    }
    Ok(())
}

#[cfg(unix)]
fn ask_write(who: &str, env: &str, path: &str) -> Result<Approval> {
    let mut tty = std::fs::OpenOptions::new().read(true).write(true).open("/dev/tty")?;
    write!(
        tty,
        "[pazz broker] {who} wants to add {} to protected environment {env:?}; the agent supplies the value. Allow? [y/N] ",
        pazz_core::clean(path)
    )?;
    Ok(match tty_line(tty, TTY_WAIT)? {
        Some(l) if l.trim().eq_ignore_ascii_case("y") => Approval::Once,
        Some(_) => Approval::Deny,
        None => Approval::NoAnswer,
    })
}

/// As long as a dialog waits (`NO_ANSWER`).
#[cfg(unix)]
const TTY_WAIT: Duration = Duration::from_secs(300);

/// A line typed at the broker's terminal, or none once `wait` has passed.
#[cfg(unix)]
fn tty_line(tty: std::fs::File, wait: Duration) -> Result<Option<String>> {
    use std::os::fd::AsRawFd;
    let mut fd = libc::pollfd {
        fd: tty.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    match unsafe { libc::poll(&mut fd, 1, wait.as_millis() as libc::c_int) } {
        0 => return Ok(None),
        n if n < 0 => return Err(std::io::Error::last_os_error().into()),
        _ => {}
    }
    let mut l = String::new();
    BufReader::new(tty).read_line(&mut l)?;
    Ok(Some(l))
}

#[cfg(unix)]
fn ask(cx: &impl Vault, who: &str, scope: &str, argv: &[String], names: &[&str], session_ok: bool) -> Result<Approval> {
    let mut tty = std::fs::OpenOptions::new().read(true).write(true).open("/dev/tty")?;
    write!(
        tty,
        "[pazz broker] {who} wants {} for scope {scope:?} env {:?} to run {:?}. Allow? [y/N{}] ",
        names.join(", "),
        cx.env().unwrap_or("none"),
        argv.iter().map(|a| pazz_core::clean(a)).collect::<Vec<_>>(),
        if session_ok { ", a = for this session" } else { "" }
    )?;
    let Some(l) = tty_line(tty, TTY_WAIT)? else {
        return Ok(Approval::NoAnswer);
    };
    Ok(match l.trim() {
        a if a.eq_ignore_ascii_case("y") => Approval::Once,
        a if session_ok && a.eq_ignore_ascii_case("a") => Approval::Session,
        _ => Approval::Deny,
    })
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
            opened: Vec::new(),
            no_hosted: false,
            held: None,
            session: None,
            map: Vec::new(),
            fixed: None,
            homes: Vec::new(),
            vault: None,
            placeholders: None,
            host: (),
        };
        let never = |_| -> Result<Approval> { panic!("asked again") };
        assert!(!approve(&p, &["a"], false, |_| Ok(Approval::Deny)).unwrap());
        let e = approve(&p, &["a"], false, never).unwrap_err();
        assert!(e.to_string().contains("declined a moment ago"), "{e}");
        *p.quiet_until.lock().unwrap() = None;
        assert!(
            approve(&p, &["a"], false, |session_ok| {
                assert!(session_ok);
                Ok(Approval::Session)
            })
            .unwrap()
        );
        assert!(approve(&p, &["a"], false, never).unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn a_request_line_over_the_limit_is_refused_even_with_its_newline_in_the_last_chunk() {
        for (len, ok) in [(MAX_REQUEST, true), (MAX_REQUEST + 1, false)] {
            let (mut a, mut b) = UnixStream::pair().unwrap();
            let line = format!("{}\n", "a".repeat(len - 1));
            let w = std::thread::spawn(move || {
                let _ = b.write_all(line.as_bytes());
            });
            let r = read_request(&mut a, Instant::now() + Duration::from_secs(5), MAX_REQUEST);
            assert_eq!(r.is_ok(), ok, "{len}: {:?}", r.err());
            drop(a);
            w.join().unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    fn the_terminal_stops_waiting_as_a_dialog_does() {
        let mut fds = [0; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let (r, mut w) = unsafe {
            use std::os::fd::FromRawFd;
            (std::fs::File::from_raw_fd(fds[0]), std::fs::File::from_raw_fd(fds[1]))
        };
        let r2 = r.try_clone().unwrap();
        assert_eq!(tty_line(r, Duration::from_millis(50)).unwrap(), None);
        w.write_all(b"y\n").unwrap();
        assert_eq!(tty_line(r2, Duration::from_millis(50)).unwrap().as_deref(), Some("y\n"));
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
