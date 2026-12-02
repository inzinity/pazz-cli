//! Containers as the boundary: an agent inside a container uses a project's secrets, while the vault
//! and the key stay on the host.
//!
//! `pazz container` (host) starts `pazz relay` inside the container through `docker exec -i` (or
//! podman). The relay listens on a socket inside the container; every request travels over the exec
//! pipe and is decided on the host by the broker's rules (`serve`). The pipe works wherever the
//! container engine's CLI does, so no socket has to cross a VM boundary (Docker Desktop, podman
//! machine, WSL2). The container is the boundary: any process inside it may ask, nothing outside it
//! can. On Windows `pazz claude` and `pazz codex` run the agent in such a container (`agent`).
//!
//! What a container may be served (scope, environments, approvals) is the caller's `Policy`; this
//! crate finds the container, maps its mounts and carries the requests.
#[cfg(not(unix))]
pub mod agent;

use anyhow::{Context, Result, bail};
use pazz_broker::{Host, Policy};
use pazz_core::Code;
use serde::{Deserialize, Serialize};
use std::io::{BufRead, Read, Write};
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

/// The engines to look for a dev container in: `PAZZ_CONTAINER_ENGINE`, else every one that
/// answers, since each sees only the containers it started.
pub fn engines() -> Result<Vec<String>> {
    if let Ok(e) = std::env::var("PAZZ_CONTAINER_ENGINE") {
        return Ok(vec![e]);
    }
    let up: Vec<String> = ["docker", "podman"]
        .iter()
        .filter(|e| serving(e))
        .map(|e| e.to_string())
        .collect();
    if up.is_empty() {
        return Ok(vec![engine_from(&["docker", "podman"])?]);
    }
    Ok(up)
}

/// `PAZZ_CONTAINER_ENGINE`, else the first of `order` whose engine answers.
pub fn engine_from(order: &[&str]) -> Result<String> {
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
pub fn serving(engine: &str) -> bool {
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

pub fn output(engine: &str, args: &[&str]) -> Result<String> {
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

/// The container to serve and the engine running it: the one named, or the dev container whose
/// workspace is this directory.
pub fn find(engines: &[String], project: &Path, name: Option<&str>, wait: bool) -> Result<(String, String)> {
    if let Some(n) = name {
        for e in engines {
            if output(e, &["inspect", "--format", "{{.State.Running}}", n]).is_ok_and(|r| r == "true") {
                return Ok((e.clone(), n.to_string()));
            }
        }
        bail!("container {} is not running", pazz_core::clean(n));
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
        // podman-docker makes `docker` run podman: the same id from both is one container
        let mut ids: Vec<(String, String)> = Vec::new();
        for e in engines {
            for f in &folders {
                let label = format!("label=devcontainer.local_folder={f}");
                for id in output(e, &["ps", "-q", "--filter", &label])?.lines() {
                    if !ids.iter().any(|(_, i)| i == id) {
                        ids.push((e.clone(), id.to_string()));
                    }
                }
            }
        }
        // a project's devcontainer.json can set any label, so another project's container can
        // claim to be this one; when that's ambiguous, the user picks by name
        match &ids[..] {
            [found] => return Ok(found.clone()),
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
pub fn project_mounts(engine: &str, id: &str, project: &Path) -> Result<Vec<(PathBuf, PathBuf)>> {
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

/// Answers the relay's requests by `policy` until the pipe ends. `who` names the container in the
/// broker's log.
pub fn serve<H: Host>(
    to_relay: &mut impl Write,
    from_relay: &mut impl BufRead,
    who: &str,
    policy: &Policy<H>,
) -> Result<()> {
    let failed = |code, err: String| pazz_core::Resp::failed(&pazz_core::Coded(code, err).into());
    loop {
        let mut line = zeroize::Zeroizing::new(Vec::new());
        // any read failure ends the session the same way, so the vault is still locked again
        if !matches!((&mut *from_relay).take(MAX_FRAME).read_until(b'\n', &mut line), Ok(n) if n > 0) {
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
                    .map_err(|e| Code::BadRequest.on(e))
                    .and_then(|ask| pazz_broker::answer(who, ask.req, policy))
                    .unwrap_or_else(|e| pazz_core::Resp::failed(&e)),
            ),
            Err(_) => (0, failed(Code::BadRequest, "bad request".into())),
        };
        let mut out = zeroize::Zeroizing::new(serde_json::to_string(&Reply { id, resp })?);
        // the relay reads at most MAX_FRAME; many large values must not end the session
        if out.len() as u64 >= MAX_FRAME {
            out = zeroize::Zeroizing::new(serde_json::to_string(&Reply {
                id,
                resp: failed(
                    Code::TooLarge,
                    format!(
                        "reply too large for the container pipe ({} bytes, limit {MAX_FRAME}); ask for fewer secrets (`pazz run --only`)",
                        out.len()
                    ),
                ),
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
    Ok(())
}

/// Inside the container: listen on `socket` and pass each request to the host over stdin/stdout.
/// Holds no secrets of its own and works without a vault.
#[cfg(unix)]
pub fn relay(socket: Option<PathBuf>) -> Result<()> {
    use std::io::BufReader;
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
                    let _ = conn.write_all(
                        b"{\"ok\":false,\"code\":\"internal\",\"err\":\"the host stopped serving this container\"}\n",
                    );
                    break;
                };
                zeroize::Zeroizing::new(serde_json::to_string(&reply.resp)?)
            }
            Err(e) => zeroize::Zeroizing::new(serde_json::to_string(&pazz_core::Resp::failed(
                &Code::BadRequest.on(e),
            ))?),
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
