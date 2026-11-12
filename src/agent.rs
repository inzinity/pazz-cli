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

fn call(req: &Req) -> Result<Resp> {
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
        std::thread::sleep(Duration::from_millis(200));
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
        use std::os::unix::fs::PermissionsExt;
        let p = sock_path();
        let dir = p.parent().unwrap();
        std::fs::create_dir_all(dir)?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        let _ = std::fs::remove_file(&p);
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

    for conn in listener.incoming().flatten() {
        let mut conn = BufReader::new(conn);
        let mut line = String::new();
        if conn.read_line(&mut line).is_err() {
            continue;
        }
        let Ok(req) = serde_json::from_str::<Req>(&line) else { continue };
        let resp = match req.op.as_str() {
            "ping" => Resp {
                ok: true,
                data: deadline.saturating_duration_since(Instant::now()).as_secs().to_string(),
                err: String::new(),
            },
            "decrypt" => match B64
                .decode(&req.data)
                .map_err(anyhow::Error::from)
                .and_then(|ct| crypto::decrypt(&identity, &ct))
            {
                Ok(pt) => Resp { ok: true, data: B64.encode(&*pt), err: String::new() },
                Err(e) => Resp { ok: false, data: String::new(), err: e.to_string() },
            },
            "lock" => {
                let _ = conn.get_mut().write_all(b"{\"ok\":true}\n");
                cleanup_and_exit();
            }
            _ => Resp { ok: false, data: String::new(), err: "unknown op".into() },
        };
        let mut out = serde_json::to_string(&resp)?;
        out.push('\n');
        let _ = conn.get_mut().write_all(out.as_bytes());
    }
    Ok(())
}

fn cleanup_and_exit() -> ! {
    #[cfg(unix)]
    let _ = std::fs::remove_file(sock_path());
    std::process::exit(0)
}
