//! `pazz claude` and `pazz codex` on Windows. Windows has no sandbox for an agent, so the agent runs in
//! a container that mounts only this project, served by this host exactly as `pazz container` serves
//! a dev container. The image (Linux pazz built from this binary's commit, Node, Python for hooks, Claude Code and
//! Codex) is built once and reused.
use crate::{container, guard, session};
use anyhow::{Context, Result, bail};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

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

#[derive(Clone, Copy)]
pub enum Tool {
    Claude,
    Codex,
}

impl Tool {
    fn name(self) -> &'static str {
        match self {
            Tool::Claude => "claude",
            Tool::Codex => "codex",
        }
    }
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
        container::RELAY_SOCKET
    )
}

/// Copies what building pazz needs (not `target/`, which can be gigabytes) into `to`.
fn copy_source(from: &Path, to: &Path) -> Result<()> {
    for f in ["Cargo.toml", "Cargo.lock", "build.rs"] {
        std::fs::create_dir_all(to)?;
        std::fs::copy(from.join(f), to.join(f)).with_context(|| format!("copying {f}"))?;
    }
    for e in walkdir::WalkDir::new(from.join("src")) {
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

/// `PAZZ_AGENT_IMAGE`, or the image for this binary's commit, built on first use: from the repo
/// this binary was built from when it is still on this machine, otherwise from GitHub.
fn image(engine: &str) -> Result<String> {
    if let Ok(i) = std::env::var("PAZZ_AGENT_IMAGE") {
        return Ok(i);
    }
    let built_from = env!("PAZZ_COMMIT");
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
    if !dirty && container::output(engine, &["image", "inspect", "--format", "{{.Id}}", &tag]).is_ok() {
        return Ok(tag);
    }
    eprintln!("[pazz] building the agent image {tag}: a few minutes");
    let dir = tempfile::tempdir()?;
    let local = Path::new(env!("CARGO_MANIFEST_DIR"));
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
fn host_form(p: &Path) -> String {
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

/// Links under the project's `.claude` to folders outside it (shared hooks and skills) as read-only
/// mounts where the links point in the container. Without them a hook the project's settings name is
/// missing there, and Claude Code runs every command without it.
fn linked_mounts(project: &Path, private: &Private) -> Result<Vec<String>> {
    let mut mounts = Vec::new();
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
            if target.starts_with(project) || !target.is_dir() {
                continue;
            }
            if let Some(p) = private
                .secret
                .iter()
                .find(|p| p.starts_with(&target) || target.starts_with(p))
            {
                bail!(
                    "{} links to {}, near {}; link a folder of its own",
                    path.display(),
                    host_form(&target),
                    host_form(p)
                );
            }
            if private.home.as_ref().is_some_and(|h| h.starts_with(&target)) {
                bail!(
                    "{} links to {}, which holds your home",
                    path.display(),
                    host_form(&target)
                );
            }
            let Some(at) = link.is_absolute().then(|| container_path(&link)).flatten() else {
                eprintln!(
                    "[pazz] {} won't resolve in the container: link it by absolute path",
                    path.display()
                );
                continue;
            };
            mounts.push(format!("{}:{at}:ro", host_form(&target)));
        }
    }
    mounts.sort();
    Ok(mounts)
}

/// The container: the project, its home volume and what `linked` names, nothing else of the host.
fn run_args(name: &str, project: &Path, workdir: &str, image: &str, linked: &[String]) -> Vec<String> {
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
    for m in linked {
        args.extend(["-v".into(), m.clone()]);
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
fn remove_abandoned(engine: &str) {
    let filter = format!("label={OWNER_LABEL}");
    let Ok(list) = container::output(engine, &["ps", "-a", "--filter", &filter, "--format", "{{.Names}}"]) else {
        return;
    };
    for name in list.lines().map(str::trim) {
        if name
            .strip_prefix(NAME_PREFIX)
            .and_then(|pid| pid.parse().ok())
            .is_some_and(|pid| !alive(pid))
        {
            let _ = container::output(engine, &["rm", "-f", name]);
        }
    }
}

/// What the container must never see: your home as a whole, pazz's config and the vaults' stores.
struct Private {
    home: Option<PathBuf>,
    secret: Vec<PathBuf>,
}

fn private() -> Result<Private> {
    let mut secret = vec![crate::vault::config_root()];
    secret.extend(crate::vault::all()?.into_iter().map(|v| v.store));
    Ok(Private {
        home: dirs::home_dir().and_then(|h| h.canonicalize().ok()),
        secret: secret.iter().filter_map(|p| p.canonicalize().ok()).collect(),
    })
}

/// The container sees all of the project, so it must not be a folder that holds your home, pazz's
/// config or a vault's store.
fn check_project(project: &Path, private: &Private) -> Result<()> {
    for p in private.home.iter().chain(&private.secret) {
        if p.starts_with(project) {
            bail!(
                "{} holds {}; start from a project directory",
                host_form(project),
                host_form(p)
            );
        }
    }
    Ok(())
}

/// Removes the container however the session ends; the relay ends with it, and so does serving.
struct Remove<'a>(&'a str, &'a str);

impl Drop for Remove<'_> {
    fn drop(&mut self) {
        let _ = Command::new(self.0)
            .args(["rm", "-f", self.1])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

pub fn run(tool: Tool, allow_env: &[String], allow_protected: &[String], confirm: bool, args: &[String]) -> Result<()> {
    guard::require_human(tool.name())?;
    let project = std::env::current_dir()?.canonicalize()?;
    session::project_scope(&project)?;
    let private = private()?;
    check_project(&project, &private)?;
    let linked = linked_mounts(&project, &private)?;
    // pazz starts this container itself, so no dev container ties it to one engine: podman first, as
    // it runs rootless and Docker Desktop's engine can answer a version check yet fail every build
    let engine = container::engine_from(&["podman", "docker"])?;
    // serving picks its engine again: it must be this one, and not wait for a stuck one twice
    // SAFETY: no other thread runs yet
    unsafe { std::env::set_var("PAZZ_CONTAINER_ENGINE", &engine) };
    remove_abandoned(&engine);
    let image = image(&engine)?;
    let name = format!("{NAME_PREFIX}{}", std::process::id());
    let workdir = workdir(&project);
    let run: Vec<String> = run_args(&name, &project, &workdir, &image, &linked);
    let id = container::output(&engine, &run.iter().map(String::as_str).collect::<Vec<_>>())
        .context("starting the agent's container")?;

    let remove = Remove(&engine, &id);

    let options = container::Options {
        name: Some(id.clone()),
        allow_env: allow_env.to_vec(),
        wait: false,
        background: false,
        confirm,
        allow_protected: allow_protected.to_vec(),
        lock_on_exit: false,
    };
    let serving = std::thread::spawn(move || container::connect(options));
    // the passphrase may be asked first; the agent starts once the relay listens
    loop {
        if serving.is_finished() {
            return match serving.join() {
                Ok(Err(e)) => Err(e),
                Ok(Ok(())) => bail!("stopped serving before the agent started"),
                Err(_) => bail!("serving the container failed"),
            };
        }
        let ready = Command::new(&engine)
            .args(["exec", &id, "test", "-S", container::RELAY_SOCKET])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if ready {
            break;
        }
        std::thread::sleep(Duration::from_millis(300));
    }
    let status = Command::new(&engine)
        .args(["exec", "-it", "-w", &workdir, &id, "pazz", tool.name()])
        .args(args)
        .status()
        .with_context(|| format!("running {} in the container", tool.name()))?;
    drop(remove);
    let _ = serving.join();
    std::process::exit(status.code().unwrap_or(1))
}

#[cfg(test)]
mod windows_tests {
    use super::*;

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

    #[test]
    fn network_paths_keep_their_server() {
        assert_eq!(host_form(Path::new(r"\\?\UNC\srv\share\app")), r"\\srv\share\app");
        assert_eq!(host_form(Path::new(r"\\?\D:\app")), r"D:\app");
    }

    #[test]
    fn a_folder_holding_home_is_refused() {
        let home = dirs::home_dir().unwrap().canonicalize().unwrap();
        assert!(check_project(home.parent().unwrap(), &private().unwrap()).is_err());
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
    fn links_in_claude_to_outside_the_project_are_mounted_read_only_where_they_point() {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().canonicalize().unwrap();
        let (project, shared) = (root.join("p"), root.join("shared"));
        std::fs::create_dir_all(project.join("inside")).unwrap();
        std::fs::create_dir_all(&shared).unwrap();
        junction(&project.join(r".claude\hooks\_shared"), &shared);
        junction(&project.join(r".claude\skills\own"), &project.join("inside"));
        let none = Private {
            home: None,
            secret: vec![],
        };
        let mounts = linked_mounts(&project, &none).unwrap();
        let at = container_path(&shared).unwrap();
        assert!(at.starts_with("/mnt/") && at.ends_with("/shared"), "{at}");
        assert_eq!(mounts, [format!("{}:{at}:ro", host_form(&shared))]);
        let args = run_args("n", &project, "/workspaces/p", "img", &mounts);
        assert!(args.contains(&mounts[0]), "{args:?}");

        let secret = Private {
            home: None,
            secret: vec![shared.join("store")],
        };
        assert!(linked_mounts(&project, &secret).is_err());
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
        assert!(d.contains(&format!("ENV PAZZ_BROKER={}", container::RELAY_SOCKET)));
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
            "target/big",
        ] {
            let p = from.path().join(f);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, f).unwrap();
        }
        copy_source(from.path(), to.path()).unwrap();
        assert!(to.path().join("src/store/mod.rs").is_file());
        assert!(to.path().join("build.rs").is_file());
        assert!(!to.path().join("target").exists());
    }
}
