//! Windows has no sandbox for an agent, so `pazz claude` and `pazz codex` run it in a container that
//! mounts only the project, served by the host exactly as `pazz container` serves a dev container.
//! The image (Linux pazz built from the host's commit, Node, Python for hooks, Claude Code and Codex)
//! is built once and reused.
use anyhow::{Context, Result, bail};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};

const REPO: &str = "https://github.com/inzinity/pazz-cli";

/// The container's home, kept between sessions so the agents' logins last: one volume per project,
/// as transcripts and anything an agent saves there must not reach another project's agent; and a
/// volume, never a host folder, as the container must not see anything of the host but the project.
fn home_volume(project: &Path) -> String {
    use sha2::{Digest, Sha256};
    let h = Sha256::digest(project.display().to_string().to_lowercase().as_bytes());
    let hex: String = h[..6].iter().map(|b| format!("{b:02x}")).collect();
    format!("pazz-agent-home-{hex}")
}

/// Where the image's Linux pazz is built from.
enum Source<'a> {
    /// A copy of the uncommitted source this binary was built from, in the build context as `pazz/`
    Local,
    /// This binary's commit from the local repo, in the build context as `pazz.tar`
    Archive,
    /// The repo on GitHub at this commit
    Git(&'a str),
}

fn dockerfile(source: Source) -> String {
    let build = match source {
        Source::Local => "COPY pazz /src\nRUN cargo install --locked --path /src".to_string(),
        // ADD unpacks a local tar
        Source::Archive => "ADD pazz.tar /src\nRUN cargo install --locked --path /src".to_string(),
        Source::Git(commit) => format!("RUN cargo install --locked --git {REPO} --rev {commit} pazz"),
    };
    format!(
        r#"FROM docker.io/library/rust:1-bookworm AS build
{build}
FROM docker.io/library/node:22-bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates git python3 \
 && rm -rf /var/lib/apt/lists/* \
 && npm install -g @anthropic-ai/claude-code @openai/codex
COPY --from=build /usr/local/cargo/bin/pazz /usr/local/bin/pazz
ENV PAZZ_BROKER={}
"#,
        crate::RELAY_SOCKET
    )
}

/// Copies what building pazz needs (not `target/`, which can be gigabytes) into `to`.
fn copy_source(from: &Path, to: &Path) -> Result<()> {
    for f in ["Cargo.toml", "Cargo.lock", "build.rs"] {
        std::fs::create_dir_all(to)?;
        std::fs::copy(from.join(f), to.join(f)).with_context(|| format!("copying {f}"))?;
    }
    // the root package and the workspace crates beside it, never a build directory inside them
    let walk = ["src", "crates"].map(|d| {
        walkdir::WalkDir::new(from.join(d))
            .into_iter()
            .filter_entry(|e| e.file_name() != "target")
    });
    for e in walk.into_iter().flatten() {
        let e = e?;
        let rel = e.path().strip_prefix(from)?;
        if e.file_type().is_dir() {
            std::fs::create_dir_all(to.join(rel))?;
        } else {
            std::fs::copy(e.path(), to.join(rel))?;
        }
    }
    Ok(())
}

/// `PAZZ_AGENT_IMAGE`, or the image for the commit pazz was `built_from` (`-dirty` when its source
/// differed), built on first use: from `local`, the checkout it was built from, when that is still on
/// this machine, otherwise from GitHub.
/// With `PAZZ_AGENT_EXTEND`, that image with the named Dockerfile built on it.
pub fn image(engine: &str, built_from: &str, local: &Path) -> Result<String> {
    if let Ok(i) = std::env::var("PAZZ_AGENT_IMAGE") {
        return Ok(i);
    }
    let base = base_image(engine, built_from, local)?;
    match std::env::var_os("PAZZ_AGENT_EXTEND") {
        Some(f) => extended(engine, &base, Path::new(&f)),
        None => Ok(base),
    }
}

/// `dockerfile` built `FROM ${PAZZ_AGENT_BASE}`: a project's tools on the pazz this binary speaks to.
/// Its tag hashes the file and the base's id, so a changed file or a rebuilt base builds it again.
fn extended(engine: &str, base: &str, dockerfile: &Path) -> Result<String> {
    let content =
        std::fs::read(dockerfile).with_context(|| format!("reading PAZZ_AGENT_EXTEND {}", dockerfile.display()))?;
    let base_id = crate::output(engine, &["image", "inspect", "--format", "{{.Id}}", base])?;
    let tag = extended_tag(base, &base_id, &content);
    if crate::output(engine, &["image", "inspect", "--format", "{{.Id}}", &tag]).is_ok() {
        return Ok(tag);
    }
    eprintln!("[pazz] building the agent image {tag} from {}", dockerfile.display());
    let context = dockerfile
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let built = Command::new(engine)
        .args([
            "build",
            "-t",
            &tag,
            "--build-arg",
            &format!("PAZZ_AGENT_BASE={base}"),
            "-f",
        ])
        .arg(dockerfile)
        .arg(context)
        .stdin(Stdio::null())
        .status()
        .with_context(|| format!("running {engine}"))?;
    if !built.success() {
        bail!("building {tag} from {} failed", dockerfile.display());
    }
    Ok(tag)
}

fn extended_tag(base: &str, base_id: &str, dockerfile: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(base_id.trim().as_bytes());
    h.update(dockerfile);
    let hex: String = h.finalize()[..6].iter().map(|b| format!("{b:02x}")).collect();
    format!("{base}-x{hex}")
}

fn base_image(engine: &str, built_from: &str, local: &Path) -> Result<String> {
    let (commit, dirty) = match built_from.strip_suffix("-dirty") {
        Some(c) => (c, true),
        None => (built_from, false),
    };
    if commit.len() < 12 {
        bail!(
            "this pazz was not built from a git checkout, so it can't build its agent image; set PAZZ_AGENT_IMAGE to an image with Linux pazz, Claude Code and Codex"
        );
    }
    let tag = format!(
        "localhost/pazz-agent:{}{}",
        &commit[..12],
        if dirty { "-dirty" } else { "" }
    );
    // an image of uncommitted source is never reused: that source may have changed since
    if !dirty && crate::output(engine, &["image", "inspect", "--format", "{{.Id}}", &tag]).is_ok() {
        return Ok(tag);
    }
    eprintln!("[pazz] building the agent image {tag}: a few minutes");
    let dir = tempfile::tempdir()?;
    let git = |args: &[&str]| {
        Command::new("git")
            .arg("-C")
            .arg(local)
            .args(args)
            .stdin(Stdio::null())
            .output()
            .ok()
            .filter(|o| o.status.success())
    };
    // the relay inside must speak the same protocol as this host, so exactly this commit: never the
    // checkout's working tree, which may since be on another branch or hold others' edits
    let source = if !dirty {
        let tar = dir.path().join("pazz.tar");
        match git(&["archive", "--format=tar", "-o", &tar.to_string_lossy(), commit]) {
            Some(_) => Source::Archive,
            None => {
                eprintln!(
                    "[pazz] {} (where this pazz was built) is gone or lacks commit {}; fetching it from {REPO}",
                    local.display(),
                    &commit[..12]
                );
                Source::Git(commit)
            }
        }
    } else if git(&["rev-parse", "HEAD"]).is_some_and(|o| String::from_utf8_lossy(&o.stdout).trim() == commit)
        && local.join("src").is_dir()
    {
        copy_source(local, &dir.path().join("pazz"))?;
        Source::Local
    } else {
        bail!(
            "this pazz was built from uncommitted changes in {}, which is no longer at commit {commit}; rebuild pazz, or set PAZZ_AGENT_IMAGE",
            local.display()
        );
    };
    let from_github = matches!(source, Source::Git(_));
    std::fs::write(dir.path().join("Dockerfile"), dockerfile(source))?;
    let built = Command::new(engine)
        .args(["build", "-t", &tag])
        .arg(dir.path())
        .stdin(Stdio::null())
        .status()
        .with_context(|| format!("running {engine}"))?;
    if !built.success() {
        if from_github {
            bail!(
                "building {tag} failed: the image fetches pazz from {REPO} without your login, so a private repo can't be reached. Rebuild pazz from a checkout that stays on this machine, or set PAZZ_AGENT_IMAGE to an image with Linux pazz, Claude Code and Codex"
            );
        }
        bail!("building {tag} failed (or set PAZZ_AGENT_IMAGE to an image with Linux pazz, Claude Code and Codex)");
    }
    Ok(tag)
}

/// Where the project appears in the container: `/workspaces/<folder name>`.
fn workdir(project: &Path) -> String {
    let name: String = project
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .collect();
    let name = name.trim_start_matches('.');
    format!("/workspaces/{}", if name.is_empty() { "project" } else { name })
}

/// A canonical path as the engine's CLI takes it: `C:\…` or `\\server\share\…`, not `\\?\…`.
pub fn host_form(p: &Path) -> String {
    let s = p.display().to_string();
    match s.strip_prefix(r"\\?\UNC\") {
        Some(unc) => format!(r"\\{unc}"),
        None => s.strip_prefix(r"\\?\").unwrap_or(&s).to_string(),
    }
}

/// Marks a session's container, named after the pazz that started it (`pazz-agent-<pid>`), so a
/// later run can remove one whose pazz was killed before it could (Ctrl-C at the passphrase prompt,
/// a closed window).
const OWNER_LABEL: &str = "pazz.agent.owner";
const NAME_PREFIX: &str = "pazz-agent-";

/// Where a link's absolute target appears in the container: podman machine shows a link to `C:\x`
/// as `/mnt/c/x`. None for a target with no drive letter.
fn container_path(target: &Path) -> Option<String> {
    let t = host_form(target);
    let (drive, rest) = t.split_once(':')?;
    let drive = drive
        .chars()
        .next()
        .filter(|c| drive.len() == 1 && c.is_ascii_alphabetic())?;
    Some(format!(
        "/mnt/{}{}",
        drive.to_ascii_lowercase(),
        rest.replace('\\', "/").trim_end_matches('/')
    ))
}

/// A link under the project's `.claude` to a folder, such as shared hooks or skills.
pub struct Link {
    pub path: PathBuf,
    /// The folder it points to, canonical
    pub target: PathBuf,
    /// Where the link points in the container; None when it won't resolve there
    pub at: Option<String>,
}

/// Links under the project's `.claude` to folders, mounted read-only where they point in the
/// container. Without them a hook the project's settings name is missing there, and Claude Code runs
/// every command without it. A link by absolute path into the project counts too: it points at the
/// host's path, which the container sees only under `/mnt`.
pub fn linked(project: &Path) -> Vec<Link> {
    let mut links = Vec::new();
    let mut dirs = vec![project.join(".claude")];
    while let Some(dir) = dirs.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else { continue };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(kind) = entry.file_type() else { continue };
            if !kind.is_symlink() {
                if kind.is_dir() {
                    dirs.push(path);
                }
                continue;
            }
            let (Ok(link), Ok(target)) = (std::fs::read_link(&path), path.canonicalize()) else {
                continue;
            };
            if (target.starts_with(project) && link.is_relative()) || !target.is_dir() {
                continue;
            }
            let at = link.is_absolute().then(|| container_path(&link)).flatten();
            if at.is_none() {
                eprintln!(
                    "[pazz] {} won't resolve in the container: link it by absolute path",
                    path.display()
                );
            }
            links.push(Link { path, target, at });
        }
    }
    links.sort_by(|a, b| a.target.cmp(&b.target));
    links
}

/// The agents' project config. Hooks, MCP servers and status lines named there run as you on this
/// host the next time you use the project outside the container, so each is a read-only mount of
/// its own, like `.git`. A mount needs something to mount: `placeholders` makes what's missing.
const AGENT_CONFIG: [&str; 3] = [".claude", ".codex", ".mcp.json"];
const EMPTY_MCP: &str = "{\"mcpServers\":{}}\n";

/// Makes the agent config that doesn't exist yet, empty, and returns what it made.
fn placeholders(project: &Path) -> Result<Vec<PathBuf>> {
    let mut made = Vec::new();
    for name in AGENT_CONFIG {
        let p = project.join(name);
        if p.symlink_metadata().is_ok() {
            continue;
        }
        if name == ".mcp.json" {
            std::fs::write(&p, EMPTY_MCP)
        } else {
            std::fs::create_dir(&p)
        }
        .with_context(|| format!("creating {}", p.display()))?;
        made.push(p);
    }
    Ok(made)
}

/// Removes what `placeholders` made, unless something was put in it since.
fn remove_placeholders(made: &[PathBuf]) {
    for p in made {
        if p.is_dir() {
            let _ = std::fs::remove_dir(p);
        } else if std::fs::read_to_string(p).is_ok_and(|s| s == EMPTY_MCP) {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// The container: the project, its home volume and the folders `linked` points to, nothing else of
/// the host.
fn run_args(name: &str, project: &Path, workdir: &str, image: &str, linked: &[Link]) -> Vec<String> {
    let host = host_form(project);
    let mut args: Vec<String> = [
        "run",
        "-d",
        "--rm",
        "--name",
        name,
        "--label",
        &format!("{OWNER_LABEL}={}", std::process::id()),
        "-v",
        &format!("{host}:{workdir}"),
    ]
    .map(String::from)
    .to_vec();
    // git runs hooks, and what `core.hooksPath` or `core.fsmonitor` name, as you on this host the next
    // time you use the repo, and finds them through more of `.git` than hooks and config (`commondir`,
    // submodules' and worktrees' own). So all of `.git` is read-only, a mount of its own that can't be
    // renamed away or replaced from the writable project: commits happen on the host, as under Codex.
    if project.join(".git").symlink_metadata().is_ok() {
        args.extend(["-v".into(), format!(r"{host}\.git:{workdir}/.git:ro")]);
    }
    for name in AGENT_CONFIG {
        if project.join(name).symlink_metadata().is_ok() {
            args.extend(["-v".into(), format!(r"{host}\{name}:{workdir}/{name}:ro")]);
        }
    }
    for l in linked {
        if let Some(at) = &l.at {
            args.extend(["-v".into(), format!("{}:{at}:ro", host_form(&l.target))]);
        }
    }
    args.extend(
        [
            "-v",
            &format!("{}:/root", home_volume(project)),
            "-w",
            workdir,
            image,
            "sleep",
            "infinity",
        ]
        .map(String::from),
    );
    args
}

fn alive(pid: u32) -> bool {
    unsafe extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut std::ffi::c_void;
        fn GetExitCodeProcess(process: *mut std::ffi::c_void, code: *mut u32) -> i32;
        fn CloseHandle(handle: *mut std::ffi::c_void) -> i32;
        fn GetLastError() -> u32;
    }
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const ERROR_ACCESS_DENIED: u32 = 5;
    const STILL_ACTIVE: u32 = 259;
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            // another account's pazz, or a protected process: running, as far as this one can tell
            return GetLastError() == ERROR_ACCESS_DENIED;
        }
        let mut code = 0;
        let running = GetExitCodeProcess(h, &mut code) != 0 && code == STILL_ACTIVE;
        CloseHandle(h);
        running
    }
}

/// Removes agent containers whose pazz is gone: each still mounts its project.
pub fn remove_abandoned(engine: &str) {
    let filter = format!("label={OWNER_LABEL}");
    let Ok(list) = crate::output(engine, &["ps", "-a", "--filter", &filter, "--format", "{{.Names}}"]) else {
        return;
    };
    for name in list.lines().map(str::trim) {
        if name
            .strip_prefix(NAME_PREFIX)
            .and_then(|pid| pid.parse().ok())
            .is_some_and(|pid| !alive(pid))
        {
            let _ = crate::output(engine, &["rm", "-f", name]);
        }
    }
}

/// A session's agent container, removed however the session ends; the relay ends with it, and so
/// does serving.
pub struct Container {
    engine: String,
    pub id: String,
    placeholders: Vec<PathBuf>,
    /// Where the project appears inside
    pub workdir: String,
}

impl Container {
    /// Starts the container for `project` from `image`, with the folders `linked` points to, named
    /// after this process.
    pub fn start(engine: &str, project: &Path, image: &str, linked: &[Link]) -> Result<Container> {
        let name = format!("{NAME_PREFIX}{}", std::process::id());
        let workdir = workdir(project);
        let made = placeholders(project)?;
        let run: Vec<String> = run_args(&name, project, &workdir, image, linked);
        let id = match crate::output(engine, &run.iter().map(String::as_str).collect::<Vec<_>>()) {
            Ok(id) => id,
            Err(e) => {
                remove_placeholders(&made);
                return Err(e.context("starting the agent's container"));
            }
        };
        Ok(Container {
            engine: engine.into(),
            id,
            placeholders: made,
            workdir,
        })
    }

    /// Whether the relay inside listens yet.
    pub fn relay_ready(&self) -> bool {
        Command::new(&self.engine)
            .args(["exec", &self.id, "test", "-S", crate::RELAY_SOCKET])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }

    /// Copies the host's file `from` to `to`, relative to the container's home, unless it is there
    /// already. Written from inside, so a link the agent left in its home can't lead to the host.
    pub fn add_to_home(&self, from: &Path, to: &str) -> Result<bool> {
        let to = format!("/root/{to}");
        // asked first: the engine prints errors when a command exits without reading what it is sent
        let there = Command::new(&self.engine)
            .args(["exec", &self.id, "test", "-e", &to])
            .stdin(Stdio::null())
            .status()?;
        match there.code() {
            Some(0) => return Ok(false),
            Some(1) => {}
            _ => bail!("looking for {to} in the container failed"),
        }
        let file = std::fs::File::open(from).with_context(|| format!("reading {}", host_form(from)))?;
        let size = file.metadata()?.len().to_string();
        let copied = Command::new(&self.engine)
            .args(["exec", "-i", &self.id, "sh", "-c", ADD_TO_HOME, "sh", &to, &size])
            .stdin(file)
            .status()?;
        if !copied.success() {
            bail!("copying {} into the container failed", host_form(from));
        }
        Ok(true)
    }

    /// Runs `pazz <agent> <args>` inside, on this terminal, in `env` by default.
    pub fn exec(&self, agent: &str, args: &[String], env: Option<&str>, stderr: Stdio) -> Result<ExitStatus> {
        Command::new(&self.engine)
            .args(exec_args(&self.workdir, &self.id, agent, env))
            .args(args)
            .stderr(stderr)
            .status()
            .with_context(|| format!("running {agent} in the container"))
    }
}

// moved into place whole: a copy cut short would otherwise pass for the conversation next time. An
// engine that dies looks like the end of the file, so the size decides; more is a session still writing
const ADD_TO_HOME: &str = r#"set -e
umask 077
mkdir -p "$(dirname "$1")"
cat > "$1.part"
if [ "$(wc -c < "$1.part")" -lt "$2" ]; then rm "$1.part"; exit 1; fi
mv "$1.part" "$1""#;

// the container holds no pazz config, so the directory's default environment (`pazz env set`)
// reaches the agent only as PAZZ_ENV
fn exec_args(workdir: &str, id: &str, agent: &str, env: Option<&str>) -> Vec<String> {
    let mut args: Vec<String> = ["exec", "-it", "-w", workdir].map(String::from).to_vec();
    if let Some(e) = env {
        args.extend(["-e".to_string(), format!("PAZZ_ENV={e}")]);
    }
    args.extend([id, "pazz", agent].map(String::from));
    args
}

impl Drop for Container {
    fn drop(&mut self) {
        let _ = Command::new(&self.engine)
            .args(["rm", "-f", &self.id])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        remove_placeholders(&self.placeholders);
    }
}

#[cfg(test)]
mod windows_tests {
    use super::*;

    #[test]
    fn an_extension_is_tagged_by_its_file_and_its_base() {
        let base = "localhost/pazz-agent:0123456789ab";
        let t = extended_tag(base, "sha256:aa", b"FROM ${PAZZ_AGENT_BASE}");
        assert!(t.starts_with("localhost/pazz-agent:0123456789ab-x"));
        assert_ne!(t, extended_tag(base, "sha256:bb", b"FROM ${PAZZ_AGENT_BASE}"));
        assert_ne!(
            t,
            extended_tag(
                base,
                "sha256:aa",
                b"FROM ${PAZZ_AGENT_BASE}
RUN true"
            )
        );
    }

    #[test]
    fn the_agent_starts_in_the_directory_default_environment() {
        assert_eq!(
            exec_args("/workspaces/app", "c1", "claude", Some("dev")),
            [
                "exec",
                "-it",
                "-w",
                "/workspaces/app",
                "-e",
                "PAZZ_ENV=dev",
                "c1",
                "pazz",
                "claude"
            ]
        );
        assert_eq!(
            exec_args("/workspaces/app", "c1", "claude", None),
            ["exec", "-it", "-w", "/workspaces/app", "c1", "pazz", "claude"]
        );
    }

    #[test]
    fn the_container_sees_only_the_project_and_the_logins_volume() {
        let args = run_args(
            "n",
            Path::new(r"\\?\C:\Users\me\my app"),
            "/workspaces/myapp",
            "img",
            &[],
        );
        assert_eq!(args.iter().filter(|a| *a == "-v").count(), 2, "{args:?}");
        assert!(
            args.contains(&r"C:\Users\me\my app:/workspaces/myapp".to_string()),
            "{args:?}"
        );
        let home = home_volume(Path::new(r"\\?\C:\Users\me\my app"));
        assert!(args.contains(&format!("{home}:/root")), "{args:?}");
        assert!(!args.iter().any(|a| a.contains("docker.sock") || a == "--privileged"));
    }

    #[test]
    fn git_is_read_only_in_the_container() {
        let t = tempfile::tempdir().unwrap();
        let project = t.path().canonicalize().unwrap();
        std::fs::create_dir_all(project.join(".git").join("hooks")).unwrap();
        let args = run_args("n", &project, "/workspaces/p", "img", &[]);
        let host = host_form(&project);
        // `commondir`, submodules and worktrees would point git at hooks and config of the agent's
        assert!(
            args.contains(&format!(r"{host}\.git:/workspaces/p/.git:ro")),
            "{args:?}"
        );
        assert_eq!(args.iter().filter(|a| *a == "-v").count(), 3, "{args:?}");
    }

    #[test]
    fn agent_config_is_read_only_and_placeholders_go_again() {
        let t = tempfile::tempdir().unwrap();
        let project = t.path().canonicalize().unwrap();
        std::fs::create_dir(project.join(".claude")).unwrap();
        std::fs::write(project.join(".claude").join("settings.json"), "{}").unwrap();
        let made = placeholders(&project).unwrap();
        assert_eq!(made, vec![project.join(".codex"), project.join(".mcp.json")]);
        let args = run_args("n", &project, "/workspaces/p", "img", &[]);
        let host = host_form(&project);
        for name in AGENT_CONFIG {
            assert!(
                args.contains(&format!(r"{host}\{name}:/workspaces/p/{name}:ro")),
                "{name}: {args:?}"
            );
        }
        // something written on the host since stays
        std::fs::write(project.join(".codex").join("config.toml"), "").unwrap();
        remove_placeholders(&made);
        assert!(project.join(".codex").join("config.toml").exists());
        assert!(!project.join(".mcp.json").exists());
        assert!(project.join(".claude").join("settings.json").exists());
    }

    #[test]
    fn a_worktree_link_is_read_only() {
        let t = tempfile::tempdir().unwrap();
        let project = t.path().canonicalize().unwrap();
        std::fs::write(project.join(".git"), "gitdir: C:/elsewhere").unwrap();
        let args = run_args("n", &project, "/workspaces/p", "img", &[]);
        let host = host_form(&project);
        assert!(
            args.contains(&format!(r"{host}\.git:/workspaces/p/.git:ro")),
            "{args:?}"
        );
    }

    fn junction(link: &Path, target: &Path) {
        std::fs::create_dir_all(link.parent().unwrap()).unwrap();
        let ok = Command::new("cmd")
            .arg("/c")
            .arg("mklink")
            .arg("/J")
            .arg(link)
            .arg(target)
            .stdout(Stdio::null())
            .status()
            .unwrap()
            .success();
        assert!(ok);
    }

    #[test]
    fn links_in_claude_are_mounted_read_only_where_they_point() {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().canonicalize().unwrap();
        let (project, shared) = (root.join("p"), root.join("shared"));
        std::fs::create_dir_all(project.join("inside")).unwrap();
        std::fs::create_dir_all(&shared).unwrap();
        junction(&project.join(r".claude\hooks\_shared"), &shared);
        junction(&project.join(r".claude\skills\own"), &project.join("inside"));
        let links = linked(&project);
        let targets: Vec<_> = links.iter().map(|l| &l.target).collect();
        assert_eq!(targets, [&project.join("inside"), &shared]);
        let args = run_args("n", &project, "/workspaces/p", "img", &links);
        for target in targets {
            let at = container_path(target).unwrap();
            assert!(at.starts_with("/mnt/"), "{at}");
            assert!(args.contains(&format!("{}:{at}:ro", host_form(target))), "{args:?}");
        }
    }

    #[test]
    fn link_targets_map_to_the_engines_drive_mounts() {
        assert_eq!(
            container_path(Path::new(r"\\?\C:\Users\me\hooks\")).as_deref(),
            Some("/mnt/c/Users/me/hooks")
        );
        assert_eq!(container_path(Path::new(r"D:\x")).as_deref(), Some("/mnt/d/x"));
        assert_eq!(container_path(Path::new(r"\\?\UNC\srv\share\x")), None);
    }

    #[test]
    fn network_paths_keep_their_server() {
        assert_eq!(host_form(Path::new(r"\\?\UNC\srv\share\app")), r"\\srv\share\app");
        assert_eq!(host_form(Path::new(r"\\?\D:\app")), r"D:\app");
    }

    #[test]
    fn each_project_gets_its_own_home() {
        let a = home_volume(Path::new(r"\\?\C:\Users\me\app"));
        assert_ne!(a, home_volume(Path::new(r"\\?\C:\Users\me\other")));
        // Windows paths are case-insensitive: the same folder keeps its home
        assert_eq!(a, home_volume(Path::new(r"\\?\c:\users\ME\app")));
    }

    #[test]
    fn the_workdir_is_a_plain_name() {
        assert_eq!(workdir(Path::new(r"C:\Users\me\my app")), "/workspaces/myapp");
        assert_eq!(workdir(Path::new(r"C:\x\..hidden$")), "/workspaces/hidden");
        assert_eq!(workdir(Path::new(r"C:\")), "/workspaces/project");
    }

    #[test]
    fn the_image_builds_pazz_from_local_source_or_the_given_commit() {
        let d = dockerfile(Source::Git("0123456789abcdef"));
        assert!(d.contains("--rev 0123456789abcdef pazz"));
        assert!(d.contains(&format!("ENV PAZZ_BROKER={}", crate::RELAY_SOCKET)));
        assert!(dockerfile(Source::Local).contains("COPY pazz /src\nRUN cargo install --locked --path /src"));
        assert!(dockerfile(Source::Archive).contains("ADD pazz.tar /src\nRUN cargo install --locked --path /src"));
    }

    #[test]
    fn the_build_context_holds_the_source_but_not_target() {
        let (from, to) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        for f in [
            "Cargo.toml",
            "Cargo.lock",
            "build.rs",
            "src/main.rs",
            "src/store/mod.rs",
            "crates/pazz-core/Cargo.toml",
            "crates/pazz-core/src/lib.rs",
            "crates/pazz-core/target/big",
            "target/big",
        ] {
            let p = from.path().join(f);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, f).unwrap();
        }
        copy_source(from.path(), to.path()).unwrap();
        assert!(to.path().join("src/store/mod.rs").is_file());
        assert!(to.path().join("build.rs").is_file());
        assert!(to.path().join("crates/pazz-core/src/lib.rs").is_file());
        assert!(!to.path().join("crates/pazz-core/target").exists());
        assert!(!to.path().join("target").exists());
    }
}
