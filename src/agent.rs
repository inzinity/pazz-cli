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

/// Marks a running agent session of this vault, next to its unlock socket.
#[cfg(unix)]
pub struct SessionMark(PathBuf);

#[cfg(unix)]
impl SessionMark {
    pub fn new() -> Result<Self> {
        // a vault in another store has no unlock agent, so the directory may not exist yet
        secure_dirs(true)?;
        let p = sock_path().with_extension(format!("session-{}", std::process::id()));
        std::fs::write(&p, b"")?;
        Ok(Self(p))
    }
}

#[cfg(unix)]
impl Drop for SessionMark {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Whether a session of this vault other than `own` is still running: the one that unlocked the
/// vault leaves it unlocked for those still using it.
#[cfg(unix)]
pub fn other_sessions(own: u32) -> bool {
    let prefix = format!("{}.session-", crate::vault::current().name);
    let Ok(dir) = std::fs::read_dir(sock_dir()) else {
        return false;
    };
    dir.flatten().any(|f| {
        f.file_name()
            .to_str()
            .and_then(|n| n.strip_prefix(&prefix)?.parse::<i32>().ok())
            .is_some_and(|pid| pid as u32 != own && unsafe { libc::kill(pid, 0) } == 0)
    })
}

/// Where unlock sockets live; sandboxed agents are denied this directory.
#[cfg(unix)]
pub fn sock_dir() -> PathBuf {
    sock_path().parent().unwrap().to_path_buf()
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
    // a vault kept in another store has no key of pazz's to unlock: its store handles sign-in
    if crate::vault::current().backend.is_some() {
        return true;
    }
    call(&Req {
        op: "ping".into(),
        data: String::new(),
    })
    .is_ok_and(|r| r.ok)
}

/// Why a running agent turns this process away (it is sandboxed), if it does.
pub fn refusal() -> Option<String> {
    call(&Req {
        op: "ping".into(),
        data: String::new(),
    })
    .ok()
    .filter(|r| !r.ok)
    .map(|r| r.err)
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
    // the agent's own stderr is discarded, so an unsafe directory must be reported from here
    #[cfg(unix)]
    secure_dirs(true)?;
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
        not_inheritable_std_handles();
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

/// MUST run before spawning the agent: Windows hands a child every inheritable handle of its
/// parent whatever stdio it is given, so an agent that kept the caller's redirected stdout would
/// hold a pipe or file open for as long as it lives and hang whatever waits for that to close.
#[cfg(windows)]
pub(crate) fn not_inheritable_std_handles() {
    use std::os::windows::io::AsRawHandle;
    unsafe extern "system" {
        fn SetHandleInformation(handle: *mut std::ffi::c_void, mask: u32, flags: u32) -> i32;
    }
    const HANDLE_FLAG_INHERIT: u32 = 1;
    let handles = [
        std::io::stdin().as_raw_handle(),
        std::io::stdout().as_raw_handle(),
        std::io::stderr().as_raw_handle(),
    ];
    for h in handles {
        unsafe { SetHandleInformation(h.cast(), HANDLE_FLAG_INHERIT, 0) };
    }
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
type Conn = std::os::unix::net::UnixStream;
#[cfg(windows)]
type Conn = Stream;

fn handle(mut conn: Conn, identity: &x25519::Identity, deadline: SystemTime) -> Result<()> {
    #[cfg(unix)]
    if crate::peer::sandboxed(&conn) {
        // read the request first: closing with it unread makes Linux reset the connection, and the
        // caller would lose this answer and fall back to asking for a passphrase
        let _ = BufReader::new((&mut conn).take(MAX_REQUEST)).read_line(&mut String::new());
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
            // gone before we answer: once `pazz lock` returns, no new caller can reach the key
            #[cfg(unix)]
            let _ = std::fs::remove_file(sock_path());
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
