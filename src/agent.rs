use crate::crypto;
use age::x25519;
use anyhow::{Context, Result, anyhow, bail};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
#[cfg(windows)]
use interprocess::local_socket::ListenerOptions;
use interprocess::local_socket::{Stream, prelude::*};
use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader, Read, Write};
#[cfg(unix)]
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::str::FromStr;
use std::time::{Duration, SystemTime};
use zeroize::Zeroizing;

#[derive(Serialize, Deserialize)]
struct Req {
    op: String,
    #[serde(default)]
    data: String,
}

#[derive(Serialize, Deserialize)]
struct Resp {
    ok: bool,
    #[serde(default)]
    data: Zeroizing<String>,
    #[serde(default)]
    err: String,
}

// Kept short and outside $HOME: unix socket paths are capped at ~104 bytes on macOS.
#[cfg(unix)]
fn sock_path() -> PathBuf {
    let base = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(format!("/tmp/pazz-{}", unsafe { libc::getuid() })));
    base.join("pazz").join(format!("{}.sock", crate::vault::current().name))
}

/// Where unlock sockets live; sandboxed agents are denied this directory.
#[cfg(unix)]
pub fn sock_dir() -> PathBuf {
    sock_path().parent().unwrap().to_path_buf()
}

/// Whether a peer process runs inside an OS sandbox (Claude Code, Codex, bubblewrap, landlock). The
/// key is never used for sandboxed processes: an agent sandbox may allow socket connections even to
/// paths it cannot read, so the unlock socket's file permissions alone don't keep it out. Unknown
/// counts as sandboxed.
#[cfg(target_os = "macos")]
pub fn sandboxed(pid: libc::pid_t) -> bool {
    unsafe extern "C" {
        fn sandbox_check(pid: libc::pid_t, operation: *const libc::c_char, filter: libc::c_int, ...) -> libc::c_int;
    }
    unsafe { sandbox_check(pid, std::ptr::null(), 0) != 0 }
}

#[cfg(target_os = "linux")]
pub fn sandboxed(pid: libc::pid_t) -> bool {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
    let no_new_privs = status
        .lines()
        .find_map(|l| l.strip_prefix("NoNewPrivs:"))
        .map(str::trim);
    let ns_differs = ["mnt", "net", "user"].iter().any(|ns| {
        std::fs::read_link(format!("/proc/{pid}/ns/{ns}")).ok()
            != std::fs::read_link(format!("/proc/self/ns/{ns}")).ok()
    });
    no_new_privs != Some("0") || ns_differs
}

#[cfg(unix)]
fn name() -> Result<interprocess::local_socket::Name<'static>> {
    use interprocess::local_socket::GenericFilePath;
    Ok(sock_path().to_fs_name::<GenericFilePath>()?)
}

#[cfg(windows)]
fn name() -> Result<interprocess::local_socket::Name<'static>> {
    use interprocess::local_socket::GenericNamespaced;
    let user = std::env::var("USERNAME").unwrap_or_default();
    Ok(format!("pazz-agent-{user}-{}", crate::vault::current().name).to_ns_name::<GenericNamespaced>()?)
}

/// The socket's directories must belong to us and not be writable by others, or another user
/// could pre-create them and impersonate the agent.
#[cfg(unix)]
fn secure_dirs(create: bool) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    let uid = unsafe { libc::getuid() };
    let leaf = sock_path().parent().unwrap().to_path_buf();
    let base = leaf.parent().unwrap().to_path_buf();
    for (d, max_mode) in [(&base, 0o022), (&leaf, 0o077)] {
        if !d.exists() && create {
            std::fs::DirBuilder::new().mode(0o700).create(d)?;
        }
        let m = std::fs::symlink_metadata(d).with_context(|| format!("{} missing", d.display()))?;
        if !m.is_dir() || m.uid() != uid || m.mode() & max_mode != 0 {
            bail!(
                "refusing agent directory {}: must be a directory owned by you without group/world access",
                d.display()
            );
        }
    }
    Ok(())
}

fn call(req: &Req) -> Result<Resp> {
    #[cfg(unix)]
    secure_dirs(false).context("agent not running")?;
    let conn = Stream::connect(name()?).context("agent not running")?;
    let mut conn = BufReader::new(conn);
    let mut line = serde_json::to_string(req)?;
    line.push('\n');
    conn.get_mut().write_all(line.as_bytes())?;
    let mut buf = Zeroizing::new(String::new());
    conn.read_line(&mut buf)?;
    Ok(serde_json::from_str(&buf)?)
}

pub fn is_unlocked() -> bool {
    call(&Req {
        op: "ping".into(),
        data: String::new(),
    })
    .is_ok_and(|r| r.ok)
}

pub fn remaining() -> Option<Duration> {
    let r = call(&Req {
        op: "ping".into(),
        data: String::new(),
    })
    .ok()?;
    r.data.parse::<u64>().ok().map(Duration::from_secs)
}

pub fn decrypt(ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let r = call(&Req {
        op: "decrypt".into(),
        data: B64.encode(ciphertext),
    })?;
    if !r.ok {
        bail!("{}", r.err);
    }
    Ok(Zeroizing::new(B64.decode(r.data)?))
}

pub fn sign(msg: &[u8]) -> Result<[u8; 64]> {
    let r = call(&Req {
        op: "sign".into(),
        data: B64.encode(msg),
    })?;
    if !r.ok {
        bail!("{}", r.err);
    }
    <[u8; 64]>::try_from(B64.decode(r.data)?).map_err(|_| anyhow!("bad signature from agent"))
}

pub fn signer_public() -> Result<String> {
    let r = call(&Req {
        op: "signer".into(),
        data: String::new(),
    })?;
    if !r.ok {
        bail!("{}", r.err);
    }
    Ok(r.data.to_string())
}

pub fn lock() -> Result<()> {
    call(&Req {
        op: "lock".into(),
        data: String::new(),
    })
    .map(|_| ())
}

pub fn unlock(identity: &x25519::Identity, ttl: Duration) -> Result<()> {
    use age::secrecy::ExposeSecret;
    if is_unlocked() {
        lock().ok();
        // the old agent removes its socket on exit; wait so it can't delete the new one
        for _ in 0..40 {
            if !is_unlocked() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let mut cmd = Command::new(std::env::current_exe()?);
    cmd.arg("__agent")
        .arg(ttl.as_secs().to_string())
        .arg(&crate::vault::current().name);
    cmd.stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // own session so the agent outlives the caller's process group (e.g. an agent's shell)
        unsafe {
            cmd.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0000_0008 | 0x0000_0200);
    }
    let mut child = cmd.spawn()?;
    // identity goes over stdin so it never appears in argv or env
    child
        .stdin
        .take()
        .unwrap()
        .write_all(identity.to_string().expose_secret().as_bytes())?;
    for _ in 0..30 {
        if is_unlocked() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err(anyhow!("agent failed to start"))
}

#[cfg(unix)]
/// The agent holds the only copy of the key in plaintext: keep it out of core dumps and away from
/// debuggers run by other same-user processes.
fn harden() {
    unsafe {
        let zero = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        libc::setrlimit(libc::RLIMIT_CORE, &zero);
        #[cfg(target_os = "linux")]
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
        #[cfg(target_os = "macos")]
        libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0);
    }
}

pub fn serve(ttl: Duration) -> Result<()> {
    #[cfg(unix)]
    harden();
    let mut s = Zeroizing::new(String::new());
    std::io::stdin().read_to_string(&mut s)?;
    let identity = x25519::Identity::from_str(s.trim()).map_err(|e| anyhow!("{e}"))?;
    drop(s);

    #[cfg(unix)]
    {
        secure_dirs(true)?;
        let _ = std::fs::remove_file(sock_path());
    }
    #[cfg(unix)]
    let listener = std::os::unix::net::UnixListener::bind(sock_path())?;
    #[cfg(windows)]
    let listener = ListenerOptions::new().name(name()?).create_sync()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(sock_path(), std::fs::Permissions::from_mode(0o600))?;
    }

    // wall clock: a monotonic clock pauses during sleep and would stretch the TTL
    let deadline = SystemTime::now() + ttl;
    std::thread::spawn(move || {
        while SystemTime::now() < deadline {
            std::thread::sleep(Duration::from_secs(1));
        }
        cleanup_and_exit();
    });

    let identity = std::sync::Arc::new(identity);
    for conn in listener.incoming().flatten() {
        let identity = identity.clone();
        // one thread per connection so a stalled client cannot block `lock` or other callers
        std::thread::spawn(move || {
            let _ = handle(conn, &identity, deadline);
        });
    }
    Ok(())
}

const MAX_REQUEST: u64 = 16 << 20;

#[cfg(unix)]
fn peer_pid(s: &std::os::unix::net::UnixStream) -> Option<libc::pid_t> {
    use std::os::fd::AsRawFd;
    #[cfg(target_os = "macos")]
    {
        let mut pid: libc::pid_t = 0;
        let mut len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                s.as_raw_fd(),
                libc::SOL_LOCAL,
                libc::LOCAL_PEERPID,
                &mut pid as *mut _ as *mut libc::c_void,
                &mut len,
            )
        };
        (rc == 0 && pid > 0).then_some(pid)
    }
    #[cfg(target_os = "linux")]
    {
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
        (rc == 0 && cred.pid > 0).then_some(cred.pid)
    }
}

#[cfg(unix)]
type Conn = std::os::unix::net::UnixStream;
#[cfg(windows)]
type Conn = Stream;

fn handle(mut conn: Conn, identity: &x25519::Identity, deadline: SystemTime) -> Result<()> {
    #[cfg(unix)]
    if peer_pid(&conn).is_none_or(sandboxed) {
        conn.write_all(
            b"{\"ok\":false,\"err\":\"the unlocked key is not available inside a sandbox; start the agent with `pazz claude` or `pazz codex`\"}\n",
        )?;
        return Ok(());
    }
    let mut line = String::new();
    BufReader::new((&mut conn).take(MAX_REQUEST)).read_line(&mut line)?;
    let req: Req = serde_json::from_str(&line)?;
    let resp = match req.op.as_str() {
        "ping" => Resp {
            ok: true,
            data: Zeroizing::new(
                deadline
                    .duration_since(SystemTime::now())
                    .unwrap_or_default()
                    .as_secs()
                    .to_string(),
            ),
            err: String::new(),
        },
        "decrypt" => match B64
            .decode(&req.data)
            .map_err(anyhow::Error::from)
            .and_then(|ct| crypto::decrypt(identity, &ct))
        {
            Ok(pt) => Resp {
                ok: true,
                data: Zeroizing::new(B64.encode(&*pt)),
                err: String::new(),
            },
            Err(e) => Resp {
                ok: false,
                data: Default::default(),
                err: e.to_string(),
            },
        },
        "sign" => match B64.decode(&req.data) {
            // the key only ever signs vault manifests, never arbitrary data
            Ok(msg) if msg.starts_with(crate::manifest::DOMAIN) => Resp {
                ok: true,
                data: Zeroizing::new(B64.encode(crypto::sign(identity, &msg))),
                err: String::new(),
            },
            Ok(_) => Resp {
                ok: false,
                data: Default::default(),
                err: "refusing to sign anything but a vault manifest".into(),
            },
            Err(e) => Resp {
                ok: false,
                data: Default::default(),
                err: e.to_string(),
            },
        },
        "signer" => Resp {
            ok: true,
            data: Zeroizing::new(crypto::signer_public(identity)),
            err: String::new(),
        },
        "lock" => {
            let _ = conn.write_all(b"{\"ok\":true}\n");
            cleanup_and_exit();
        }
        _ => Resp {
            ok: false,
            data: Default::default(),
            err: "unknown op".into(),
        },
    };
    let mut out = Zeroizing::new(serde_json::to_string(&resp)?);
    out.push('\n');
    conn.write_all(out.as_bytes())?;
    Ok(())
}

fn cleanup_and_exit() -> ! {
    #[cfg(unix)]
    let _ = std::fs::remove_file(sock_path());
    std::process::exit(0)
}
