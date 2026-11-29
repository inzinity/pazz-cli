//! `pazz claude` and `pazz codex` on Windows. Windows has no sandbox for an agent, so the agent runs in
//! a container that mounts only this project, served by this host exactly as `pazz container` serves
//! a dev container. The image (Linux pazz built from this binary's commit, Node, Claude Code and
//! Codex) is built once and reused.
use crate::{container, guard, session};
use anyhow::{Context, Result, bail};
use std::path::Path;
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
    /// A copy of the source this binary was built from, in the build context as `pazz/`
    Local,
    /// The repo on GitHub at this commit
    Git(&'a str),
}

fn dockerfile(source: Source) -> String {
    let build = match source {
        Source::Local => "COPY pazz /src\nRUN cargo install --locked --path /src".to_string(),
        Source::Git(commit) => format!("RUN cargo install --locked --git {REPO} --rev {commit} pazz"),
    };
    format!(
        r#"FROM docker.io/library/rust:1-bookworm AS build
{build}
FROM docker.io/library/node:22-bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates git \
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

/// `PAZZ_AGENT_IMAGE`, or the image for this binary's commit, built on first use: from the source
/// this binary was built from when it is still on this machine, otherwise from GitHub.
fn image(engine: &str) -> Result<String> {
    if let Ok(i) = std::env::var("PAZZ_AGENT_IMAGE") {
        return Ok(i);
    }
    let commit = env!("PAZZ_COMMIT");
    if commit.len() < 12 {
        bail!(
            "this pazz was not built from a git checkout, so it can't build its agent image; set PAZZ_AGENT_IMAGE to an image with Linux pazz, Claude Code and Codex"
        );
    }
    let tag = format!("localhost/pazz-agent:{}", &commit[..12]);
    if container::output(engine, &["image", "inspect", "--format", "{{.Id}}", &tag]).is_ok() {
        return Ok(tag);
    }
    eprintln!("[pazz] building the agent image {tag}: once, a few minutes");
    let dir = tempfile::tempdir()?;
    let local = Path::new(env!("CARGO_MANIFEST_DIR"));
    // only while that checkout is still at this binary's commit: the relay inside must speak the
    // same protocol as this host
    let at_commit = Command::new("git")
        .arg("-C")
        .arg(local)
        .args(["rev-parse", "HEAD"])
        .stdin(Stdio::null())
        .output()
        .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).trim() == commit);
    let source = if at_commit && local.join("src").is_dir() {
        copy_source(local, &dir.path().join("pazz"))?;
        Source::Local
    } else {
        Source::Git(commit)
    };
    std::fs::write(dir.path().join("Dockerfile"), dockerfile(source))?;
    let built = Command::new(engine)
        .args(["build", "-t", &tag])
        .arg(dir.path())
        .stdin(Stdio::null())
        .status()
        .with_context(|| format!("running {engine}"))?;
    if !built.success() {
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

/// The container: the project and the logins volume, nothing else of the host.
fn run_args(name: &str, project: &Path, workdir: &str, image: &str) -> Vec<String> {
    // the engine's CLI takes a plain drive path, not the `\\?\` form of a canonical one
    let shown = project.display().to_string();
    let host = shown.strip_prefix(r"\\?\").unwrap_or(&shown);
    let mut args: Vec<String> = ["run", "-d", "--rm", "--name", name, "-v", &format!("{host}:{workdir}")]
        .map(String::from)
        .to_vec();
    // git runs hooks, and what `core.hooksPath` or `core.fsmonitor` name, as you on this host the next
    // time you use the repo: the agent may commit, but never change what git runs
    for p in ["hooks", "config"] {
        if project.join(".git").join(p).exists() {
            args.extend(["-v".into(), format!(r"{host}\.git\{p}:{workdir}/.git/{p}:ro")]);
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
    let engine = container::engine()?;
    let image = image(&engine)?;
    let name = format!("pazz-agent-{}", std::process::id());
    let workdir = workdir(&project);
    let run: Vec<String> = run_args(&name, &project, &workdir, &image);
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
        let args = run_args("n", Path::new(r"\\?\C:\Users\me\my app"), "/workspaces/myapp", "img");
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
    fn what_git_runs_is_read_only_in_the_container() {
        let t = tempfile::tempdir().unwrap();
        let project = t.path().canonicalize().unwrap();
        std::fs::create_dir_all(project.join(".git").join("hooks")).unwrap();
        std::fs::write(project.join(".git").join("config"), "").unwrap();
        let args = run_args("n", &project, "/workspaces/p", "img");
        let host = project.display().to_string();
        let host = host.strip_prefix(r"\\?\").unwrap();
        for p in ["hooks", "config"] {
            let ro = format!(r"{host}\.git\{p}:/workspaces/p/.git/{p}:ro");
            assert!(args.contains(&ro), "{args:?}");
        }
        assert_eq!(args.iter().filter(|a| *a == "-v").count(), 4, "{args:?}");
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
