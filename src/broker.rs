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
use crate::{guard, runner, store, vault};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

#[derive(Serialize, Deserialize)]
struct Req {
    op: String,
    cwd: PathBuf,
    #[serde(default)]
    argv: Vec<String>,
    #[serde(default)]
    env: Option<String>,
}

#[derive(Serialize, Deserialize, Default)]
struct Resp {
    ok: bool,
    #[serde(default)]
    err: String,
    #[serde(default)]
    env: Vec<(String, Zeroizing<String>)>,
    #[serde(default)]
    names: Vec<String>,
}

pub fn default_socket() -> PathBuf {
    PathBuf::from(format!("/tmp/pazz-broker-{}", unsafe { libc::getuid() })).join("broker.sock")
}

fn uid_of(user: &str) -> Result<u32> {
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

pub struct Policy {
    pub uids: Vec<u32>,
    pub allow: Vec<PathBuf>,
    pub confirm: bool,
    /// Also release secrets from scopes above the allowed directories (e.g. shared parent credentials).
    pub include_parents: bool,
    /// Environments the agent may ask for; none means shared values only.
    pub envs: Vec<String>,
}

pub fn serve(
    users: &[String],
    allow: &[PathBuf],
    confirm: bool,
    include_parents: bool,
    allow_env: &[String],
    socket: Option<PathBuf>,
) -> Result<()> {
    for e in allow_env {
        crate::envs::validate(e)?;
    }
    guard::require_human("broker")?;
    if users.is_empty() || allow.is_empty() {
        bail!("give the agent's account with --for and at least one directory with --allow");
    }
    let policy = Policy {
        uids: users.iter().map(|u| uid_of(u)).collect::<Result<_>>()?,
        allow: allow
            .iter()
            .map(|d| d.canonicalize().with_context(|| format!("{}", d.display())))
            .collect::<Result<_>>()?,
        confirm,
        include_parents,
        envs: allow_env.to_vec(),
    };
    // the broker must never block on a passphrase prompt: vaults it serves must already be unlocked
    store::forbid_prompts();
    let sock = socket.unwrap_or_else(default_socket);
    let dir = sock.parent().context("bad socket path")?;
    {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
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
        for conn in listener.incoming().flatten() {
            if let Err(e) = handle(conn, &policy) {
                eprintln!("[pazz broker] error: {e:#}");
            }
        }
    }
    Ok(())
}

/// Reads one request line within an overall deadline, so a slow client cannot hold the broker.
fn read_request(conn: &mut UnixStream, deadline: Instant) -> Result<String> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            bail!("request timed out");
        }
        conn.set_read_timeout(Some(left))?;
        let n = conn.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.contains(&b'\n') {
            break;
        }
        if buf.len() > 64 << 10 {
            bail!("request too large");
        }
    }
    Ok(String::from_utf8(buf)?)
}

fn handle(mut conn: UnixStream, policy: &Policy) -> Result<()> {
    conn.set_write_timeout(Some(Duration::from_secs(5)))?;
    // decide on the kernel-reported uid before reading anything from the peer
    let uid = peer_uid(&conn)?;
    let result = if policy.uids.contains(&uid) {
        read_request(&mut conn, Instant::now() + Duration::from_secs(5)).and_then(|line| answer(uid, &line, policy))
    } else {
        eprintln!("[pazz broker] refused uid {uid}: not allowed");
        Err(anyhow::anyhow!("uid {uid} is not allowed by this broker"))
    };
    let resp = result.unwrap_or_else(|e| Resp {
        ok: false,
        err: format!("{e:#}"),
        ..Default::default()
    });
    let mut out = Zeroizing::new(serde_json::to_string(&resp)?);
    out.push('\n');
    conn.write_all(out.as_bytes())?;
    Ok(())
}

fn answer(uid: u32, line: &str, policy: &Policy) -> Result<Resp> {
    let req: Req = serde_json::from_str(line).context("bad request")?;
    // resolve the path exactly once; everything after works on this string and never resolves the
    // path again, so swapping a directory for a symlink mid-request changes nothing
    let cwd = req
        .cwd
        .canonicalize()
        .context("directory not accessible to the broker")?;
    let Some(root) = policy.allow.iter().find(|a| cwd.starts_with(a)) else {
        eprintln!("[pazz broker] refused uid {uid}: {} is not allowed", cwd.display());
        bail!("{} is not a directory this broker serves", cwd.display());
    };
    vault::use_vault(vault::resolve_at(None, false, &cwd)?);
    // only environments explicitly allowed on the broker; directory defaults are ignored here
    match &req.env {
        Some(e) if !policy.envs.contains(e) => bail!("environment {e:?} is not allowed by this broker"),
        e => crate::envs::set(e.clone()),
    }
    let scope = store::scope_prefix_at(&cwd);
    let floor = if policy.include_parents {
        String::new()
    } else {
        store::scope_prefix_at(root)
    };
    match req.op.as_str() {
        "env" => {
            let secrets = runner::scope_secrets_for(&scope, &floor)?;
            let names: Vec<&str> = secrets.iter().map(|(k, _)| k.as_str()).collect();
            if policy.confirm && !ask(uid, &scope, &req.argv, &names)? {
                bail!("the user declined");
            }
            eprintln!(
                "[pazz broker] uid {uid} vault {} scope {scope:?} env {:?} run {:?}: released {}",
                vault::current().name,
                crate::envs::current().unwrap_or_default(),
                req.argv.iter().map(|a| guard::clean(a)).collect::<Vec<_>>(),
                names.join(", ")
            );
            Ok(Resp {
                ok: true,
                env: secrets,
                ..Default::default()
            })
        }
        "ls" => Ok(Resp {
            ok: true,
            names: store::all_secrets(&scope),
            ..Default::default()
        }),
        _ => bail!("unsupported request"),
    }
}

fn ask(uid: u32, scope: &str, argv: &[String], names: &[&str]) -> Result<bool> {
    let mut tty = std::fs::OpenOptions::new().read(true).write(true).open("/dev/tty")?;
    write!(
        tty,
        "[pazz broker] uid {uid} wants {} for scope {scope:?} env {:?} to run {:?}. Allow? [y/N] ",
        names.join(", "),
        crate::envs::current().unwrap_or_else(|| "none".into()),
        argv.iter().map(|a| guard::clean(a)).collect::<Vec<_>>()
    )?;
    let mut l = String::new();
    BufReader::new(tty).read_line(&mut l)?;
    Ok(l.trim().eq_ignore_ascii_case("y"))
}

fn call(sock: &Path, req: &Req) -> Result<Resp> {
    let mut s =
        UnixStream::connect(sock).with_context(|| format!("cannot reach the pazz broker at {}", sock.display()))?;
    let mut line = serde_json::to_string(req)?;
    line.push('\n');
    s.write_all(line.as_bytes())?;
    let mut buf = Zeroizing::new(String::new());
    BufReader::new(s).read_line(&mut buf)?;
    let r: Resp = serde_json::from_str(&buf)?;
    if !r.ok {
        bail!("broker: {}", r.err);
    }
    Ok(r)
}

/// Client side, used when `PAZZ_BROKER` is set (the agent's account has no vaults of its own).
pub fn client_run(sock: &Path, cmd: &[String], mask: bool, env: Option<&str>) -> Result<()> {
    let r = call(
        sock,
        &Req {
            op: "env".into(),
            cwd: std::env::current_dir()?,
            argv: cmd.to_vec(),
            env: env.filter(|e| *e != "none").map(String::from),
        },
    )?;
    runner::exec(cmd, &r.env, mask)
}

pub fn client_ls(sock: &Path) -> Result<()> {
    let r = call(
        sock,
        &Req {
            op: "ls".into(),
            cwd: std::env::current_dir()?,
            argv: Vec::new(),
            env: None,
        },
    )?;
    for n in r.names {
        println!("{}", guard::clean(&n));
    }
    Ok(())
}
