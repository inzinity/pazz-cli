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

/// Holds the agents' logins between sessions. A volume, never a host folder: the container must not
/// see anything of the host but the project.
const HOME_VOLUME: &str = "pazz-agent-home";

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

fn dockerfile(commit: &str) -> String {
    format!(
        r#"FROM docker.io/library/rust:1-bookworm AS build
RUN cargo install --locked --git {REPO} --rev {commit} pazz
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

/// `PAZZ_AGENT_IMAGE`, or the image for this binary's commit, built on first use.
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
    std::fs::write(dir.path().join("Dockerfile"), dockerfile(commit))?;
    let built = Command::new(engine)
        .args(["build", "-t", &tag])
        .arg(dir.path())
        .stdin(Stdio::null())
        .status()
        .with_context(|| format!("running {engine}"))?;
    if !built.success() {
        bail!(
            "building {tag} failed; it builds pazz from GitHub at commit {commit}, so that commit must be pushed (or set PAZZ_AGENT_IMAGE)"
        );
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
    [
        "run",
        "-d",
        "--rm",
        "--name",
        name,
        "-v",
        &format!("{host}:{workdir}"),
        "-v",
        &format!("{HOME_VOLUME}:/root"),
        "-w",
        workdir,
        image,
        "sleep",
        "infinity",
    ]
    .map(String::from)
    .to_vec()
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
    container::output(&engine, &run.iter().map(String::as_str).collect::<Vec<_>>())
        .context("starting the agent's container")?;
    let remove = Remove(&engine, &name);

    let options = container::Options {
        name: Some(name.clone()),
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
            .args(["exec", &name, "test", "-S", container::RELAY_SOCKET])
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
        .args(["exec", "-it", "-w", &workdir, &name, "pazz", tool.name()])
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
        assert!(args.contains(&format!("{HOME_VOLUME}:/root")));
        assert!(!args.iter().any(|a| a.contains("docker.sock") || a == "--privileged"));
    }

    #[test]
    fn the_workdir_is_a_plain_name() {
        assert_eq!(workdir(Path::new(r"C:\Users\me\my app")), "/workspaces/myapp");
        assert_eq!(workdir(Path::new(r"C:\x\..hidden$")), "/workspaces/hidden");
        assert_eq!(workdir(Path::new(r"C:\")), "/workspaces/project");
    }

    #[test]
    fn the_image_builds_pazz_at_the_given_commit() {
        let d = dockerfile("0123456789abcdef");
        assert!(d.contains("--rev 0123456789abcdef pazz"));
        assert!(d.contains(&format!("ENV PAZZ_BROKER={}", container::RELAY_SOCKET)));
    }
}
