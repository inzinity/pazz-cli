//! Dev containers: an agent inside a container uses this project's secrets, while the vault and the
//! key stay on the host.
//!
//! `pazz container` (host) starts `pazz relay` inside the container through `docker exec -i` (or
//! podman). The relay listens on a socket inside the container; every request travels over the exec
//! pipe and is decided on the host by the same broker rules as everywhere else: this project's scope,
//! allowed environments, no values back except to `run`. The pipe works wherever the container
//! engine's CLI does, so no socket has to cross a VM boundary (Docker Desktop, podman machine, WSL2).
//! The container is the boundary: any process inside it may ask, nothing outside it can.
use crate::ctx::Ctx;
use crate::{agent, broker, session, store, vault};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Where the relay listens inside the container (and what `PAZZ_BROKER` points to there).
pub const RELAY_SOCKET: &str = "/tmp/pazz-relay/broker.sock";

/// Requests and answers are bounded: the container is not trusted.
const MAX_FRAME: u64 = 1 << 20;

#[derive(Serialize, Deserialize)]
struct Ask<T> {
    id: u64,
    req: T,
}

#[derive(Serialize, Deserialize)]
struct Reply<T> {
    id: u64,
    resp: T,
}

#[derive(Deserialize)]
struct Mount {
    #[serde(rename = "Type")]
    kind: String,
    #[serde(rename = "Source")]
    source: String,
    #[serde(rename = "Destination")]
    destination: String,
}

pub(crate) fn engine() -> Result<String> {
    engine_from(&["docker", "podman"])
}

/// `PAZZ_CONTAINER_ENGINE`, else the first of `order` whose engine answers.
pub(crate) fn engine_from(order: &[&str]) -> Result<String> {
    if let Ok(e) = std::env::var("PAZZ_CONTAINER_ENGINE") {
        return Ok(e);
    }
    for e in order {
        if serving(e) {
            return Ok(e.to_string());
        }
    }
    // none answers in time: the first one installed, whose own errors then say what is wrong
    for e in order {
        if Command::new(e)
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
        {
            return Ok(e.to_string());
        }
    }
    bail!("neither docker nor podman found (set PAZZ_CONTAINER_ENGINE to choose one)")
}

/// Whether `engine`'s server answers, not only its CLI: Docker Desktop's CLI answers `--version` while
/// its engine is stopped or stuck, and every later call would fail or hang.
pub(crate) fn serving(engine: &str) -> bool {
    let Ok(mut c) = Command::new(engine)
        .args(["version", "--format", "{{.Server.Version}}"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };
    let start = Instant::now();
    loop {
        match c.try_wait() {
            Ok(Some(s)) => return s.success(),
            Ok(None) if start.elapsed() < Duration::from_secs(10) => std::thread::sleep(Duration::from_millis(100)),
            _ => {
                let _ = c.kill();
                let _ = c.wait();
                return false;
            }
        }
    }
}

pub(crate) fn output(engine: &str, args: &[&str]) -> Result<String> {
    let o = Command::new(engine)
        .args(args)
        .stderr(Stdio::piped())
        .output()
        .with_context(|| format!("running {engine}"))?;
    if !o.status.success() {
        bail!(
            "{engine} {}: {}",
            args.first().unwrap_or(&""),
            pazz_core::clean(String::from_utf8_lossy(&o.stderr).trim())
        );
    }
    Ok(String::from_utf8_lossy(&o.stdout).trim().to_string())
}

/// The container to serve: the one named, or the dev container whose workspace is this directory.
fn find(engine: &str, project: &Path, name: Option<&str>, wait: bool) -> Result<String> {
    if let Some(n) = name {
        if output(engine, &["inspect", "--format", "{{.State.Running}}", n])? != "true" {
            bail!("container {} is not running", pazz_core::clean(n));
        }
        return Ok(n.to_string());
    }
    // dev container tools label the container with the workspace folder as they were given it
    let mut folders = vec![project.display().to_string()];
    #[cfg(windows)]
    folders.extend(windows_folder_labels(project));
    if let Ok(pwd) = std::env::var("PWD")
        && !folders.contains(&pwd)
    {
        folders.push(pwd);
    }
    let start = Instant::now();
    loop {
        // every way of writing the folder counts together: a container labelled with one spelling
        // must not win over another labelled with a different one
        let mut ids: Vec<String> = Vec::new();
        for f in &folders {
            let label = format!("label=devcontainer.local_folder={f}");
            for id in output(engine, &["ps", "-q", "--filter", &label])?.lines() {
                if !ids.iter().any(|i| i == id) {
                    ids.push(id.to_string());
                }
            }
        }
        // a project's devcontainer.json can set any label, so another project's container can
        // claim to be this one; when that's ambiguous, the user picks by name
        match &ids[..] {
            [id] => return Ok(id.clone()),
            [] => {}
            _ => bail!(
                "{} running containers claim to be the dev container for {}; name one: pazz container <name>",
                ids.len(),
                project.display()
            ),
        }
        if !wait || start.elapsed() > Duration::from_secs(600) {
            bail!(
                "no running dev container for {}; start it, or name one: pazz container <name>",
                project.display()
            );
        }
        std::thread::sleep(Duration::from_secs(2));
    }
}

/// How dev container tools on Windows write a folder in the label: without the `\\?\` prefix that
/// canonical paths carry, and VS Code with a lower-case drive letter.
#[cfg(windows)]
fn windows_folder_labels(project: &Path) -> Vec<String> {
    let plain = project.display().to_string();
    let plain = plain.strip_prefix(r"\\?\").unwrap_or(&plain).to_string();
    let mut labels = vec![plain.clone()];
    if let Some(drive) = plain.get(..1) {
        labels.push(format!("{}{}", drive.to_lowercase(), &plain[1..]));
    }
    labels
}

/// A bind mount's source as a path on this host. Docker Desktop may report it with its VM prefix
/// (`/host_mnt/Users/…` on macOS, `/run/desktop/mnt/host/wsl/<distro>/…` with WSL2,
/// `/run/desktop/mnt/host/c/…` for a Windows drive), podman machine on Windows as `/mnt/c/…`; only
/// a candidate that exists here is used, and it must still lie inside the project.
fn host_path(source: &str) -> Option<PathBuf> {
    let mut candidates = vec![PathBuf::from(source)];
    #[cfg(windows)]
    for prefix in ["/run/desktop/mnt/host/", "/mnt/"] {
        if let Some((drive, rest)) = source.strip_prefix(prefix).and_then(|r| r.split_once('/'))
            && drive.len() == 1
            && drive.chars().all(|c| c.is_ascii_alphabetic())
        {
            candidates.push(PathBuf::from(format!(
                r"{}:\{}",
                drive.to_uppercase(),
                rest.replace('/', r"\")
            )));
        }
    }
    if let Some(rest) = source.strip_prefix("/host_mnt") {
        candidates.push(PathBuf::from(rest));
    }
    if let Some(rest) = source.strip_prefix("/run/desktop/mnt/host/wsl/") {
        candidates.push(Path::new("/").join(rest.split_once('/').map_or("", |x| x.1)));
    }
    candidates.into_iter().find_map(|p| p.canonicalize().ok())
}

/// The container's bind mounts that show this project: (path inside, canonical path on the host).
fn project_mounts(engine: &str, id: &str, project: &Path) -> Result<Vec<(PathBuf, PathBuf)>> {
    let json = output(engine, &["inspect", "--format", "{{json .Mounts}}", id])?;
    let mounts: Vec<Mount> = serde_json::from_str(&json).context("unexpected container inspect output")?;
    let map: Vec<(PathBuf, PathBuf)> = mounts
        .into_iter()
        .filter(|m| m.kind == "bind")
        .filter_map(|m| {
            let host = host_path(&m.source)?;
            // only mounts of the project or inside it: a container that mounts $HOME or / and
            // claims this project's label must not be served it
            host.starts_with(project).then(|| (PathBuf::from(m.destination), host))
        })
        .collect();
    if map.is_empty() {
        bail!("the container does not mount {}", project.display());
    }
    Ok(map)
}

/// Locks the vault again however serving ends, including an error before it starts.
/// Locks the vault again when dropped, if this command unlocked it.
pub(crate) struct Relock<'a>(pub(crate) Option<&'a Ctx>);

impl Drop for Relock<'_> {
    fn drop(&mut self) {
        let Some(cx) = self.0 else {
            return;
        };
        // Windows has no `pazz claude` sessions to leave the vault unlocked for
        #[cfg(unix)]
        let others = agent::other_sessions(&cx.vault, std::process::id());
        #[cfg(not(unix))]
        let others = false;
        if !others {
            let _ = agent::lock(&cx.vault);
        }
    }
}

pub struct Options {
    pub name: Option<String>,
    pub allow_env: Vec<String>,
    pub wait: bool,
    pub background: bool,
    pub confirm: bool,
    pub allow_protected: Vec<String>,
    pub lock_on_exit: bool,
}

pub fn connect(cx: &Ctx, o: Options) -> Result<()> {
    let project = std::env::current_dir()?.canonicalize()?;
    let scope = session::project_scope(&project)?;
    session::check_protected(cx, &o.allow_protected)?;
    let mut envs = session::allowed_envs(cx, &o.allow_env)?;
    envs.extend(o.allow_protected.iter().cloned());
    // On Windows anything running as you can use an unlock agent, an agent started outside the
    // container included, so serving in the foreground keeps the key in this process instead
    #[cfg(windows)]
    let in_process = !o.background && !agent::is_unlocked(&cx.vault);
    #[cfg(not(windows))]
    let in_process = false;
    #[cfg(windows)]
    if cx.vault.backend.is_none() && agent::is_unlocked(&cx.vault) {
        eprintln!(
            "[pazz] warning: the vault is unlocked, so any program running as you can use it while this serves; `pazz lock` first to keep the key in this command only"
        );
    }
    // unlocking needs the terminal, so it happens before going to the background
    let lock = !in_process && (o.lock_on_exit || !agent::is_unlocked(&cx.vault));
    if in_process {
        store::cache_identity(&cx.vault, &store::load_identity(&cx.vault)?);
    } else if !agent::is_unlocked(&cx.vault) {
        let id = store::load_identity(&cx.vault)?;
        agent::unlock(&cx.vault, &id, Duration::from_secs(12 * 3600))?;
    }
    let log = cx.vault.identity.with_file_name("container.log");
    if o.background {
        return detach(&o, lock, &log);
    }
    let _relock = Relock(lock.then_some(cx));
    let engine = engine()?;
    let id = find(&engine, &project, o.name.as_deref(), o.wait)?;
    let short: String = id.chars().take(12).collect();
    let map = project_mounts(&engine, &id, &project)?;
    pazz_broker::trust_path_only(std::slice::from_ref(&project));
    // Windows also looks up programs in the current directory, which is the project the container
    // can write to
    #[cfg(windows)]
    // SAFETY: Windows only, where std serialises every access to the environment; `pazz claude`
    // serves from a thread while another starts processes
    unsafe {
        std::env::set_var("NoDefaultCurrentDirectoryInExePath", "1")
    };
    let policy = pazz_broker::Policy {
        #[cfg(unix)]
        uids: Vec::new(),
        allow: vec![project.clone()],
        confirm: if o.confirm || !o.allow_protected.is_empty() {
            pazz_broker::Confirm::Dialog
        } else {
            pazz_broker::Confirm::Off
        },
        approved: Default::default(),
        quiet_until: Default::default(),
        include_parents: false,
        envs: envs.clone(),
        opened: o.allow_protected.clone(),
        no_hosted: false,
        held: None,
        // the relay carries one line per request, not a stream: tagged secrets go in as values
        placeholders: None,
        #[cfg(unix)]
        session: None,
        map: map.clone(),
        vault: Some(cx.vault.name.clone()),
        #[cfg(unix)]
        fixed: None,
        homes: broker::worktree_homes(std::slice::from_ref(&project)),
        host: broker::Cli { deployment: None },
    };
    store::forbid_prompts();

    let mut relay = Command::new(&engine)
        .args(["exec", "-i", &id, "pazz", "relay"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("starting the relay in container {short}"))?;
    let relay_err = relay.stderr.take().map(|mut e| {
        std::thread::spawn(move || {
            let mut s = String::new();
            let _ = e.read_to_string(&mut s);
            s
        })
    });
    // Ctrl-C reaches the exec session too; its end is what stops this loop and tidies up
    #[cfg(unix)]
    unsafe {
        libc::signal(libc::SIGINT, libc::SIG_IGN)
    };
    // after spawning: a child inherits ignoring Ctrl-C, and the exec session must still get it
    #[cfg(windows)]
    ignore_ctrl_c();

    let mut protected = crate::envs::protected(&vault::load()?, Some(cx));
    protected.retain(|e| !o.allow_protected.contains(e));
    let what = output(&engine, &["inspect", "--format", "{{.Name}} ({{.Config.Image}})", &id]).unwrap_or_default();
    eprintln!(
        "[pazz] serving container {short} {} ({engine})",
        pazz_core::clean(what.trim().trim_start_matches('/'))
    );
    eprintln!(
        "  project       {}  (scope {}, vault {})",
        session::home_relative(&project),
        pazz_core::clean(&scope),
        cx.vault.name
    );
    for (inside, host) in &map {
        eprintln!(
            "  mount         {} → {}",
            inside.display(),
            session::home_relative(host)
        );
    }
    eprintln!(
        "  environments  shared{}{}",
        if envs.is_empty() {
            String::new()
        } else {
            format!(" + {}", envs.join(", "))
        },
        if protected.is_empty() {
            String::new()
        } else {
            format!("  (never: {})", protected.join(", "))
        }
    );
    if !o.allow_protected.is_empty() {
        eprintln!(
            "  protected     {} open while serving: run and add new entries, never changed, each approved",
            o.allow_protected.join(", ")
        );
    }
    eprintln!("  in container  PAZZ_BROKER={RELAY_SOCKET}");
    eprintln!(
        "  vault         {}",
        if in_process {
            "key held by this command only, not unlocked for other programs"
        } else if lock {
            "unlocked while serving; locked again when the container stops"
        } else {
            "already unlocked; stays unlocked"
        }
    );

    let mut to_relay = relay.stdin.take().context("relay stdin")?;
    let mut from_relay = BufReader::new(relay.stdout.take().context("relay stdout")?);
    let who = format!("container {short}");
    let failed = |err: String| pazz_core::Resp {
        ok: false,
        err,
        ..Default::default()
    };
    loop {
        let mut line = zeroize::Zeroizing::new(Vec::new());
        // any read failure ends the session the same way, so the vault is still locked again
        if !matches!((&mut from_relay).take(MAX_FRAME).read_until(b'\n', &mut line), Ok(n) if n > 0) {
            break;
        }
        // any process in the container can send anything: a bad request gets an error, never ends
        // serving; one without an id gets id 0, which the relay never waits for. The id is read on
        // its own so a malformed request still gets its answer
        let (id, resp) = match serde_json::from_slice::<Ask<serde::de::IgnoredAny>>(&line) {
            Ok(ask) => (
                ask.id,
                serde_json::from_slice::<Ask<pazz_core::Req>>(&line)
                    .context("bad request")
                    .and_then(|ask| pazz_broker::answer(&who, ask.req, &policy))
                    .unwrap_or_else(|e| failed(format!("{e:#}"))),
            ),
            Err(_) => (0, failed("bad request".into())),
        };
        let mut out = zeroize::Zeroizing::new(serde_json::to_string(&Reply { id, resp })?);
        // the relay reads at most MAX_FRAME; many large values must not end the session
        if out.len() as u64 >= MAX_FRAME {
            out = zeroize::Zeroizing::new(serde_json::to_string(&Reply {
                id,
                resp: failed(format!(
                    "reply too large for the container pipe ({} bytes, limit {MAX_FRAME}); ask for fewer secrets (`pazz run --only`)",
                    out.len()
                )),
            })?);
        }
        out.push('\n');
        if to_relay
            .write_all(out.as_bytes())
            .and_then(|_| to_relay.flush())
            .is_err()
        {
            break;
        }
    }
    let _ = relay.kill();
    let _ = relay.wait();
    let err = relay_err.and_then(|t| t.join().ok()).unwrap_or_default();
    // a container stopped or removed under the relay makes the engine complain about the exec
    // session (podman: "no exec session ... found"); only a relay that failed on its own says why
    let running =
        output(&engine, &["inspect", "--format", "{{.State.Running}}", &id]).is_ok_and(|r| r.trim() == "true");
    if running {
        for l in err.lines().filter(|l| !l.trim().is_empty()) {
            eprintln!("{}", pazz_core::clean(l));
        }
    }
    eprintln!(
        "[pazz] container {short} is gone; stopped serving{}",
        if lock { " and locked the vault" } else { "" }
    );
    Ok(())
}

#[cfg(windows)]
fn ignore_ctrl_c() {
    unsafe extern "system" {
        fn SetConsoleCtrlHandler(handler: Option<unsafe extern "system" fn(u32) -> i32>, add: i32) -> i32;
    }
    unsafe { SetConsoleCtrlHandler(None, 1) };
}

/// Runs the server in its own session, logging to `log`, so `pazz container --background` can be a
/// dev container's `initializeCommand`.
fn detach(o: &Options, lock: bool, log: &Path) -> Result<()> {
    let mut c = Command::new(std::env::current_exe()?);
    c.arg("container");
    if let Some(n) = &o.name {
        c.arg(n);
    }
    for e in &o.allow_env {
        c.args(["--allow-env", e]);
    }
    // a dev container's initializeCommand runs before the container exists
    for e in &o.allow_protected {
        c.args(["--allow-protected", e]);
    }
    if o.confirm {
        c.arg("--confirm");
    }
    c.arg("--wait");
    if lock {
        c.arg("--lock-on-exit");
    }
    let mut open = std::fs::OpenOptions::new();
    open.create(true).append(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut open, 0o600);
    let out = open.open(log)?;
    c.stdin(Stdio::null()).stdout(out.try_clone()?).stderr(out);
    #[cfg(unix)]
    unsafe {
        std::os::unix::process::CommandExt::pre_exec(&mut c, || {
            libc::setsid();
            Ok(())
        });
    }
    #[cfg(windows)]
    {
        // a hidden console of its own (CREATE_NO_WINDOW), in its own process group: closing the
        // caller's console doesn't end serving, and the engine commands it starts open no windows
        std::os::windows::process::CommandExt::creation_flags(&mut c, 0x0800_0000 | 0x0000_0200);
        agent::not_inheritable_std_handles();
    }
    c.spawn()?;
    eprintln!(
        "[pazz] serving this project's dev container in the background; log: {}",
        session::home_relative(log)
    );
    Ok(())
}

/// Inside the container: listen on `socket` and pass each request to the host over stdin/stdout.
/// Holds no secrets of its own and works without a vault.
#[cfg(unix)]
pub fn relay(socket: Option<PathBuf>) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;
    let path = socket.unwrap_or_else(|| PathBuf::from(RELAY_SOCKET));
    let dir = path.parent().context("bad socket path")?;
    std::fs::create_dir_all(dir)?;
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).with_context(|| format!("listening on {}", path.display()))?;
    // the container is the boundary: whichever user inside it runs the agent may ask
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666))?;
    let mut host_in = std::io::stdout().lock();
    let mut host_out = BufReader::new(std::io::stdin().lock());
    let mut id: u64 = 0;
    for conn in listener.incoming() {
        let Ok(mut conn) = conn else { continue };
        id += 1;
        // typed, not a generic JSON value: an `insert` value and the reply's values stay in buffers
        // that are wiped. The relay is the same binary as the client beside it, so it knows every field
        let req = pazz_broker::read_request(
            &mut conn,
            Instant::now() + Duration::from_secs(5),
            pazz_broker::MAX_REQUEST,
        )
        .and_then(|l| Ok(serde_json::from_str::<pazz_core::Req>(&l)?));
        let answer = match req {
            Ok(req) => {
                let mut ask = zeroize::Zeroizing::new(serde_json::to_string(&Ask { id, req })?);
                ask.push('\n');
                host_in.write_all(ask.as_bytes())?;
                host_in.flush()?;
                // only the reply carrying this id answers this connection; anything else on the
                // pipe (an answer to a frame without an id, or bytes written into it) is skipped
                let reply = loop {
                    let mut line = zeroize::Zeroizing::new(Vec::new());
                    if (&mut host_out).take(MAX_FRAME).read_until(b'\n', &mut line)? == 0 {
                        break None;
                    }
                    match serde_json::from_slice::<Reply<pazz_core::Resp>>(&line) {
                        Ok(r) if r.id == id => break Some(r),
                        _ => continue,
                    }
                };
                let Some(reply) = reply else {
                    let _ = conn.write_all(b"{\"ok\":false,\"err\":\"the host stopped serving this container\"}\n");
                    break;
                };
                zeroize::Zeroizing::new(serde_json::to_string(&reply.resp)?)
            }
            Err(e) => zeroize::Zeroizing::new(serde_json::to_string(
                &serde_json::json!({"ok": false, "err": format!("{e:#}")}),
            )?),
        };
        let _ = conn.write_all(answer.as_bytes()).and_then(|_| conn.write_all(b"\n"));
    }
    let _ = std::fs::remove_file(&path);
    Ok(())
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;

    #[test]
    fn a_canonical_project_matches_the_labels_dev_container_tools_write() {
        let labels = windows_folder_labels(Path::new(r"\\?\C:\Users\me\app"));
        assert_eq!(labels, [r"C:\Users\me\app", r"c:\Users\me\app"]);
    }

    #[test]
    fn engine_mount_sources_map_to_the_windows_drive() {
        let t = tempfile::tempdir().unwrap();
        let real = t.path().canonicalize().unwrap();
        let plain = real.display().to_string();
        let plain = plain.strip_prefix(r"\\?\").unwrap();
        let (drive, rest) = plain.split_once(r":\").unwrap();
        let rest = rest.replace('\\', "/");
        for source in [
            plain.to_string(),
            format!("/run/desktop/mnt/host/{}/{rest}", drive.to_lowercase()),
            format!("/mnt/{}/{rest}", drive.to_lowercase()),
        ] {
            assert_eq!(host_path(&source), Some(real.clone()), "{source}");
        }
        assert_eq!(host_path("/mnt/wsl/nothing-here"), None);
    }
}
