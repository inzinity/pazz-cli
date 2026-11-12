use crate::crypto;
use age::x25519;
use anyhow::{Context, Result, anyhow, bail};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use interprocess::local_socket::{ListenerOptions, Stream, prelude::*};
use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::str::FromStr;
use std::time::{Duration, Instant};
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
    data: String,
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
            bail!("refusing agent directory {}: must be a directory owned by you without group/world access", d.display());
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
    let mut buf = String::new();
    conn.read_line(&mut buf)?;
    Ok(serde_json::from_str(&buf)?)
}

pub fn is_unlocked() -> bool {
    call(&Req { op: "ping".into(), data: String::new() }).is_ok_and(|r| r.ok)
}

pub fn remaining() -> Option<Duration> {
    let r = call(&Req { op: "ping".into(), data: String::new() }).ok()?;
    r.data.parse::<u64>().ok().map(Duration::from_secs)
}

pub fn decrypt(ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let r = call(&Req { op: "decrypt".into(), data: B64.encode(ciphertext) })?;
    if !r.ok {
        bail!("{}", r.err);
    }
    Ok(Zeroizing::new(B64.decode(r.data)?))
}

pub fn lock() -> Result<()> {
    call(&Req { op: "lock".into(), data: String::new() }).map(|_| ())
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
    cmd.arg("__agent").arg(ttl.as_secs().to_string()).arg(&crate::vault::current().name);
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
    child.stdin.take().unwrap().write_all(identity.to_string().expose_secret().as_bytes())?;
    for _ in 0..30 {
        if is_unlocked() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err(anyhow!("agent failed to start"))
}

pub fn serve(ttl: Duration) -> Result<()> {
    let mut s = String::new();
    std::io::stdin().read_to_string(&mut s)?;
    let identity = x25519::Identity::from_str(s.trim()).map_err(|e| anyhow!("{e}"))?;
    drop(s);

    #[cfg(unix)]
    {
        secure_dirs(true)?;
        let _ = std::fs::remove_file(sock_path());
    }
    let listener = ListenerOptions::new().name(name()?).create_sync()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(sock_path(), std::fs::Permissions::from_mode(0o600))?;
    }

    let deadline = Instant::now() + ttl;
    std::thread::spawn(move || {
        while Instant::now() < deadline {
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

fn handle(mut conn: Stream, identity: &x25519::Identity, deadline: Instant) -> Result<()> {
    let mut line = String::new();
    BufReader::new((&mut conn).take(MAX_REQUEST)).read_line(&mut line)?;
    let req: Req = serde_json::from_str(&line)?;
    let resp = match req.op.as_str() {
        "ping" => Resp {
            ok: true,
            data: deadline.saturating_duration_since(Instant::now()).as_secs().to_string(),
            err: String::new(),
        },
        "decrypt" => match B64
            .decode(&req.data)
            .map_err(anyhow::Error::from)
            .and_then(|ct| crypto::decrypt(identity, &ct))
        {
            Ok(pt) => Resp { ok: true, data: B64.encode(&*pt), err: String::new() },
            Err(e) => Resp { ok: false, data: String::new(), err: e.to_string() },
        },
        "lock" => {
            let _ = conn.write_all(b"{\"ok\":true}\n");
            cleanup_and_exit();
        }
        _ => Resp { ok: false, data: String::new(), err: "unknown op".into() },
    };
    let mut out = serde_json::to_string(&resp)?;
    out.push('\n');
    conn.write_all(out.as_bytes())?;
    Ok(())
}

fn cleanup_and_exit() -> ! {
    #[cfg(unix)]
    let _ = std::fs::remove_file(sock_path());
    std::process::exit(0)
}
