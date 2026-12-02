use crate::ctx::Ctx;
use crate::vault::Vault;
use age::x25519;
use anyhow::{Context, Result, anyhow, bail};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
#[cfg(windows)]
use interprocess::local_socket::ListenerOptions;
use interprocess::local_socket::{Stream, prelude::*};
use pazz_store_age::crypto;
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
fn sock_path(v: &Vault) -> PathBuf {
    let base = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(format!("/tmp/pazz-{}", unsafe { libc::getuid() })));
    base.join("pazz").join(format!("{}.sock", v.name))
}

/// Marks a running agent session of this vault, next to its unlock socket.
#[cfg(unix)]
pub struct SessionMark(PathBuf);

#[cfg(unix)]
impl SessionMark {
    pub fn new(v: &Vault) -> Result<Self> {
        // a vault in another store has no unlock agent, so the directory may not exist yet
        secure_dirs(v, true)?;
        let p = sock_path(v).with_extension(format!("session-{}", std::process::id()));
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
pub fn other_sessions(v: &Vault, own: u32) -> bool {
    let prefix = format!("{}.session-", v.name);
    let Ok(dir) = std::fs::read_dir(sock_dir(v)) else {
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
pub fn sock_dir(v: &Vault) -> PathBuf {
    sock_path(v).parent().unwrap().to_path_buf()
}

#[cfg(unix)]
fn name(v: &Vault) -> Result<interprocess::local_socket::Name<'static>> {
    use interprocess::local_socket::GenericFilePath;
    Ok(sock_path(v).to_fs_name::<GenericFilePath>()?)
}

#[cfg(windows)]
fn name(v: &Vault) -> Result<interprocess::local_socket::Name<'static>> {
    use interprocess::local_socket::GenericNamespaced;
    let user = std::env::var("USERNAME").unwrap_or_default();
    Ok(format!("pazz-agent-{user}-{}", v.name).to_ns_name::<GenericNamespaced>()?)
}

/// The socket's directories must belong to us and not be writable by others, or another user
/// could pre-create them and impersonate the agent.
#[cfg(unix)]
fn secure_dirs(v: &Vault, create: bool) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    let uid = unsafe { libc::getuid() };
    let leaf = sock_path(v).parent().unwrap().to_path_buf();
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

/// The pipe's name is predictable, so another user could create it first; only ours may answer.
#[cfg(windows)]
mod pipe {
    use anyhow::{Result, bail};
    use interprocess::os::windows::security_descriptor::{
        AsSecurityDescriptorExt, BorrowedSecurityDescriptor, SecurityDescriptor,
    };
    use std::ffi::c_void;
    use std::ptr::null_mut;

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn OpenProcessToken(process: *mut c_void, access: u32, token: *mut *mut c_void) -> i32;
        fn GetTokenInformation(token: *mut c_void, class: u32, info: *mut c_void, len: u32, ret: *mut u32) -> i32;
        fn ConvertSidToStringSidW(sid: *mut c_void, out: *mut *mut u16) -> i32;
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl: *const u16,
            revision: u32,
            sd: *mut *mut c_void,
            len: *mut u32,
        ) -> i32;
        fn GetSecurityInfo(
            handle: *mut c_void,
            kind: u32,
            info: u32,
            owner: *mut *mut c_void,
            group: *mut *mut c_void,
            dacl: *mut *mut c_void,
            sacl: *mut *mut c_void,
            sd: *mut *mut c_void,
        ) -> u32;
        fn EqualSid(a: *mut c_void, b: *mut c_void) -> i32;
    }
    unsafe extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn CloseHandle(handle: *mut c_void) -> i32;
        fn LocalFree(mem: *mut c_void) -> *mut c_void;
    }

    /// This process's `TOKEN_USER`, whose first field points at the user's SID inside it.
    struct User(Vec<u64>);

    impl User {
        fn current() -> Result<User> {
            const TOKEN_QUERY: u32 = 0x0008;
            const TOKEN_USER: u32 = 1;
            let mut token = null_mut();
            if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
                bail!("cannot read this process's user");
            }
            let mut len = 0;
            unsafe { GetTokenInformation(token, TOKEN_USER, null_mut(), 0, &mut len) };
            let mut buf = vec![0u64; (len as usize).div_ceil(8)];
            let ok = unsafe { GetTokenInformation(token, TOKEN_USER, buf.as_mut_ptr().cast(), len, &mut len) };
            unsafe { CloseHandle(token) };
            if ok == 0 {
                bail!("cannot read this process's user");
            }
            Ok(User(buf))
        }

        fn sid(&self) -> *mut c_void {
            unsafe { *self.0.as_ptr().cast::<*mut c_void>() }
        }
    }

    /// Only this user may open the pipe, and it is the pipe's owner, which clients check.
    pub fn security() -> Result<SecurityDescriptor> {
        let user = User::current()?;
        let mut text = null_mut();
        if unsafe { ConvertSidToStringSidW(user.sid(), &mut text) } == 0 {
            bail!("cannot read this process's user");
        }
        let len = (0..).take_while(|&i| unsafe { *text.add(i) } != 0).count();
        let sid = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, len) });
        unsafe { LocalFree(text.cast()) };
        let sddl: Vec<u16> = format!("O:{sid}D:P(A;;GA;;;{sid})").encode_utf16().chain([0]).collect();
        let mut sd = null_mut();
        if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), 1, &mut sd, null_mut()) } == 0 {
            bail!("cannot build the unlock agent's pipe security");
        }
        let owned = unsafe { BorrowedSecurityDescriptor::from_ptr(sd) }.to_owned_sd();
        unsafe { LocalFree(sd) };
        Ok(owned?)
    }

    /// Refuses a pipe owned by anyone but this user: someone else's pipe could hand back made-up
    /// plaintext or collect what we send.
    pub fn check_owner(conn: &interprocess::local_socket::Stream) -> Result<()> {
        use std::os::windows::io::{AsHandle, AsRawHandle};
        const SE_KERNEL_OBJECT: u32 = 6;
        const OWNER_SECURITY_INFORMATION: u32 = 1;
        let interprocess::local_socket::Stream::NamedPipe(p) = conn;
        let handle = p.inner().as_handle().as_raw_handle();
        let (mut owner, mut sd) = (null_mut(), null_mut());
        let rc = unsafe {
            GetSecurityInfo(
                handle.cast(),
                SE_KERNEL_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                null_mut(),
                null_mut(),
                &mut sd,
            )
        };
        if rc != 0 {
            bail!("cannot tell who runs the unlock agent's pipe");
        }
        let ours = User::current().map(|u| unsafe { EqualSid(owner, u.sid()) } != 0);
        unsafe { LocalFree(sd) };
        if !ours? {
            bail!("the unlock agent's pipe belongs to another user; refusing it");
        }
        Ok(())
    }
}

fn call(v: &Vault, req: &Req) -> Result<Resp> {
    #[cfg(unix)]
    secure_dirs(v, false).context("agent not running")?;
    let conn = Stream::connect(name(v)?).context("agent not running")?;
    #[cfg(windows)]
    pipe::check_owner(&conn)?;
    let mut conn = BufReader::new(conn);
    let mut line = serde_json::to_string(req)?;
    line.push('\n');
    conn.get_mut().write_all(line.as_bytes())?;
    let mut buf = Zeroizing::new(String::new());
    // no answer is larger than its request: a decrypt's plaintext is shorter than its ciphertext
    conn.take(MAX_REQUEST as u64).read_line(&mut buf)?;
    Ok(serde_json::from_str(&buf)?)
}

pub fn is_unlocked(v: &Vault) -> bool {
    // a vault kept in another store has no key of pazz's to unlock: its store handles sign-in
    if v.backend.is_some() {
        return true;
    }
    call(
        v,
        &Req {
            op: "ping".into(),
            data: String::new(),
        },
    )
    .is_ok_and(|r| r.ok)
}

/// Why a running agent turns this process away (it is sandboxed), if it does.
pub fn refusal(v: &Vault) -> Option<String> {
    call(
        v,
        &Req {
            op: "ping".into(),
            data: String::new(),
        },
    )
    .ok()
    .filter(|r| !r.ok)
    .map(|r| r.err)
}

pub fn remaining(v: &Vault) -> Option<Duration> {
    let r = call(
        v,
        &Req {
            op: "ping".into(),
            data: String::new(),
        },
    )
    .ok()?;
    r.data.parse::<u64>().ok().map(Duration::from_secs)
}

pub fn decrypt(v: &Vault, ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let r = call(
        v,
        &Req {
            op: "decrypt".into(),
            data: B64.encode(ciphertext),
        },
    )?;
    if !r.ok {
        bail!("{}", r.err);
    }
    Ok(Zeroizing::new(B64.decode(r.data)?))
}

pub fn sign(v: &Vault, msg: &[u8]) -> Result<[u8; 64]> {
    let r = call(
        v,
        &Req {
            op: "sign".into(),
            data: B64.encode(msg),
        },
    )?;
    if !r.ok {
        bail!("{}", r.err);
    }
    <[u8; 64]>::try_from(B64.decode(r.data)?).map_err(|_| anyhow!("bad signature from agent"))
}

pub fn signer_public(v: &Vault) -> Result<String> {
    let r = call(
        v,
        &Req {
            op: "signer".into(),
            data: String::new(),
        },
    )?;
    if !r.ok {
        bail!("{}", r.err);
    }
    Ok(r.data.to_string())
}

pub fn lock(v: &Vault) -> Result<()> {
    call(
        v,
        &Req {
            op: "lock".into(),
            data: String::new(),
        },
    )
    .map(|_| ())
}

pub fn unlock(v: &Vault, identity: &x25519::Identity, ttl: Duration) -> Result<()> {
    use age::secrecy::ExposeSecret;
    // the agent's own stderr is discarded, so an unsafe directory must be reported from here
    #[cfg(unix)]
    secure_dirs(v, true)?;
    if is_unlocked(v) {
        lock(v).ok();
        // the old agent removes its socket on exit; wait so it can't delete the new one
        for _ in 0..40 {
            if !is_unlocked(v) {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let mut cmd = Command::new(std::env::current_exe()?);
    cmd.arg("__agent").arg(ttl.as_secs().to_string()).arg(&v.name);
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
        if is_unlocked(v) {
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

/// Runs until the TTL ends or `lock`, so it owns its context: every connection's thread shares it.
pub fn serve(cx: Ctx, ttl: Duration) -> Result<()> {
    let v = std::sync::Arc::new(cx.vault);
    #[cfg(unix)]
    harden();
    let mut s = Zeroizing::new(String::new());
    std::io::stdin().read_to_string(&mut s)?;
    let identity = x25519::Identity::from_str(s.trim()).map_err(|e| anyhow!("{e}"))?;
    drop(s);

    #[cfg(unix)]
    {
        secure_dirs(&v, true)?;
        let _ = std::fs::remove_file(sock_path(&v));
    }
    #[cfg(unix)]
    let listener = std::os::unix::net::UnixListener::bind(sock_path(&v))?;
    #[cfg(windows)]
    let listener = {
        use interprocess::os::windows::local_socket::ListenerOptionsExt;
        ListenerOptions::new()
            .name(name(&v)?)
            .security_descriptor(pipe::security()?)
            .create_sync()?
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(sock_path(&v), std::fs::Permissions::from_mode(0o600))?;
    }

    // wall clock: a monotonic clock pauses during sleep and would stretch the TTL
    let deadline = SystemTime::now() + ttl;
    let watch = v.clone();
    std::thread::spawn(move || {
        while SystemTime::now() < deadline {
            std::thread::sleep(Duration::from_secs(1));
        }
        cleanup_and_exit(&watch);
    });

    let identity = std::sync::Arc::new(identity);
    for conn in listener.incoming().flatten() {
        let (identity, v) = (identity.clone(), v.clone());
        // one thread per connection so a stalled client cannot block `lock` or other callers
        std::thread::spawn(move || {
            let _ = handle(&v, conn, &identity, deadline);
        });
    }
    Ok(())
}

/// `sign` carries a whole manifest, which may be up to 16 MiB itself
const MAX_REQUEST: usize = 16 << 20;

#[cfg(unix)]
type Conn = std::os::unix::net::UnixStream;
#[cfg(windows)]
type Conn = Stream;

#[cfg(unix)]
fn read_request(conn: &mut Conn) -> Result<Zeroizing<String>> {
    // callers send their request at once; a stalled one must not keep its thread forever
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    pazz_broker::read_request(conn, deadline, MAX_REQUEST)
}

#[cfg(windows)]
fn read_request(conn: &mut Conn) -> Result<Zeroizing<String>> {
    let mut line = Zeroizing::new(String::new());
    BufReader::new(conn.take(MAX_REQUEST as u64)).read_line(&mut line)?;
    Ok(line)
}

fn handle(v: &Vault, mut conn: Conn, identity: &x25519::Identity, deadline: SystemTime) -> Result<()> {
    #[cfg(unix)]
    if pazz_broker::peer::sandboxed(&conn) {
        // read the request first: closing with it unread makes Linux reset the connection, and the
        // caller would lose this answer and fall back to asking for a passphrase
        let _ = read_request(&mut conn);
        conn.write_all(
            b"{\"ok\":false,\"err\":\"the unlocked key is not available inside a sandbox; start the agent with `pazz claude` or `pazz codex`\"}\n",
        )?;
        return Ok(());
    }
    let line = read_request(&mut conn)?;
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
            Ok(msg) if msg.starts_with(pazz_store_age::manifest::DOMAIN) => Resp {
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
            let _ = std::fs::remove_file(sock_path(v));
            let _ = conn.write_all(b"{\"ok\":true}\n");
            cleanup_and_exit(v);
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

#[cfg_attr(not(unix), allow(unused_variables))]
fn cleanup_and_exit(v: &Vault) -> ! {
    #[cfg(unix)]
    let _ = std::fs::remove_file(sock_path(v));
    std::process::exit(0)
}
