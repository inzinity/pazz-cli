//! `pazz claude` and `pazz codex` on Windows. Windows has no sandbox for an agent, so the agent runs in
//! a container that mounts only this project (`pazz_sandbox_container::agent`), served by this host
//! exactly as `pazz container` serves a dev container.
use crate::ctx::Ctx;
use crate::{container, session};
use anyhow::{Result, bail};
use pazz_core::agent::Agent;
use pazz_sandbox_container::agent::{Container, Link, host_form, image, linked, remove_abandoned};
use std::os::windows::io::{AsHandle, AsRawHandle, RawHandle};
use std::path::{Path, PathBuf};
use std::time::Duration;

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

/// Links under `.claude` that git tracks, as lowercase `/`-separated paths from the project.
fn tracked_links(project: &Path) -> Vec<String> {
    // outside a repository nothing is tracked
    let Some(out) = crate::scan::git(project, &["ls-files", "-s", "-z", "--", ":(icase).claude"]) else {
        return Vec::new();
    };
    out.split(|b| *b == 0)
        .map(String::from_utf8_lossy)
        .filter_map(|e| Some(e.strip_prefix("120000 ")?.split_once('\t')?.1.to_lowercase()))
        .collect()
}

/// Nor may a folder a link under `.claude` points to, which the container sees too. A link git
/// tracks is refused: a cloned repository can point one by absolute path at any folder, such as
/// `~\.ssh`, so only links you made may widen the mount.
fn check_links(project: &Path, links: &[Link], tracked: &[String], private: &Private) -> Result<()> {
    for l in links {
        let rel = l.path.strip_prefix(project).unwrap_or(&l.path);
        let rel: Vec<_> = rel.iter().map(|c| c.to_string_lossy().to_lowercase()).collect();
        if tracked.contains(&rel.join("/")) {
            bail!(
                "{} is a link git tracks; a clone can point it anywhere, so replace it with a link of your own",
                l.path.display()
            );
        }
        if let Some(p) = private
            .secret
            .iter()
            .find(|p| p.starts_with(&l.target) || l.target.starts_with(p))
        {
            bail!(
                "{} links to {}, near {}; link a folder of its own",
                l.path.display(),
                host_form(&l.target),
                host_form(p)
            );
        }
        if private.home.as_ref().is_some_and(|h| h.starts_with(&l.target)) {
            bail!(
                "{} links to {}, which holds your home",
                l.path.display(),
                host_form(&l.target)
            );
        }
    }
    Ok(())
}

/// A conversation held in plain `claude` is kept in your home, which the container can't see: one
/// resumed by its id is copied in. Only this project's, and only the one named, as the agent can
/// read all of it.
fn bring_conversation(c: &Container, agent: &dyn Agent, project: &Path, args: &[String]) -> Result<()> {
    let Some(id) = agent.pin(args).and_then(|(_, conv)| conv.id) else {
        return Ok(());
    };
    let (Some(home), Some(from), Some(to)) = (
        dirs::home_dir(),
        agent.transcript(&id, &host_form(project)),
        agent.transcript(&id, &c.workdir),
    ) else {
        return Ok(());
    };
    let from = home.join(from);
    if from.is_file() && c.add_to_home(&from, &to)? {
        eprintln!("[pazz] copied conversation {id} into this project's container; the agent can read all of it");
    }
    Ok(())
}

/// podman on Windows runs in a VM that stays stopped after a reboot until something starts it.
fn start_podman_machine() {
    use pazz_sandbox_container::serving;
    use std::process::{Command, Stdio};
    if std::env::var_os("PAZZ_CONTAINER_ENGINE").is_some() || serving("podman") || serving("docker") {
        return;
    }
    if Command::new("podman")
        .arg("--version")
        .stdout(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
    {
        eprintln!("[pazz] starting podman machine");
        let _ = Command::new("podman")
            .args(["machine", "start"])
            .stdout(Stdio::null())
            .status();
    }
}

pub fn run(
    cx: &Ctx,
    agent: &dyn Agent,
    allow_env: &[String],
    allow_protected: &[String],
    confirm: bool,
    args: &[String],
) -> Result<()> {
    let project = std::env::current_dir()?.canonicalize()?;
    session::project_scope(&project)?;
    let private = private()?;
    check_project(&project, &private)?;
    let links = linked(&project);
    check_links(&project, &links, &tracked_links(&project), &private)?;
    // as on macOS and Linux, the directory's default environment carries over when the agent may use it
    let mut envs_ok = session::allowed_envs(cx, allow_env)?;
    envs_ok.extend(allow_protected.iter().cloned());
    let env = cx.env.clone().filter(|e| envs_ok.contains(e));
    start_podman_machine();
    // pazz starts this container itself, so no dev container ties it to one engine: podman first, as
    // it runs rootless and Docker Desktop's engine can answer a version check yet fail every build
    let engine = pazz_sandbox_container::engine_from(&["podman", "docker"])?;
    // serving picks its engine again: it must be this one, and not wait for a stuck one twice
    // SAFETY: no other thread runs yet
    unsafe { std::env::set_var("PAZZ_CONTAINER_ENGINE", &engine) };
    remove_abandoned(&engine);
    // the relay inside must speak the same protocol as this host, so the image holds pazz built
    // from exactly this binary's commit
    let image = image(&engine, env!("PAZZ_COMMIT"), Path::new(env!("CARGO_MANIFEST_DIR")))?;
    let c = Container::start(&engine, &project, &image, &links)?;

    let options = container::Options {
        name: Some(c.id.clone()),
        allow_env: allow_env.to_vec(),
        wait: false,
        background: false,
        confirm,
        allow_protected: allow_protected.to_vec(),
        lock_on_exit: false,
    };
    // serving outlives this call's borrow: it gets its own context on the same vault and environment
    let serving_cx = Ctx::new(cx.vault.clone(), cx.env.clone());
    let serving = std::thread::spawn(move || container::connect(&serving_cx, options));
    // the passphrase may be asked first; the agent starts once the relay listens
    loop {
        if serving.is_finished() {
            return match serving.join() {
                Ok(Err(e)) => Err(e),
                Ok(Ok(())) => bail!("stopped serving before the agent started"),
                Err(_) => bail!("serving the container failed"),
            };
        }
        if c.relay_ready() {
            break;
        }
        std::thread::sleep(Duration::from_millis(300));
    }
    bring_conversation(&c, agent, &project, args)?;
    // the terminal is the agent's screen: what serving prints from here on goes to the log, as a
    // macOS or Linux session's broker does
    let console = std::io::stderr().as_handle().try_clone_to_owned()?;
    let to_log = StderrToLog::open(&cx.vault.identity.with_file_name("container.log"))?;
    let status = c.exec(agent.name(), args, env.as_deref(), console.into())?;
    // removing the container ends the relay, and so serving
    drop(c);
    let _ = serving.join();
    drop(to_log);
    std::process::exit(status.code().unwrap_or(1))
}

/// Points this process's stderr at `log` until dropped. std looks the handle up on every write, so
/// this covers every thread, and the processes they start inherit it.
struct StderrToLog {
    console: RawHandle,
    _log: std::fs::File,
}

impl StderrToLog {
    fn open(log: &Path) -> Result<Self> {
        session::rotate_log(log, session::AUDIT_LOG_MAX);
        let file = std::fs::OpenOptions::new().create(true).append(true).open(log)?;
        let console = std::io::stderr().as_raw_handle();
        set_stderr(file.as_raw_handle())?;
        Ok(Self { console, _log: file })
    }
}

impl Drop for StderrToLog {
    fn drop(&mut self) {
        let _ = set_stderr(self.console);
    }
}

fn set_stderr(h: RawHandle) -> Result<()> {
    unsafe extern "system" {
        fn SetStdHandle(id: u32, handle: *mut std::ffi::c_void) -> i32;
    }
    const STD_ERROR_HANDLE: u32 = -12i32 as u32;
    if unsafe { SetStdHandle(STD_ERROR_HANDLE, h.cast()) } == 0 {
        bail!("can't point stderr at the log: {}", std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod windows_tests {
    use super::*;

    #[test]
    fn a_folder_holding_home_is_refused() {
        let home = dirs::home_dir().unwrap().canonicalize().unwrap();
        assert!(check_project(home.parent().unwrap(), &private().unwrap()).is_err());
    }

    #[test]
    fn a_link_near_a_store_is_refused() {
        let shared = PathBuf::from(r"C:\shared");
        let links = [Link {
            path: PathBuf::from(r"C:\p\.claude\hooks\_shared"),
            target: shared.clone(),
            at: Some("/mnt/c/shared".into()),
        }];
        let none = Private {
            home: None,
            secret: vec![],
        };
        let project = Path::new(r"C:\p");
        assert!(check_links(project, &links, &[], &none).is_ok());
        let secret = Private {
            home: None,
            secret: vec![shared.join("store")],
        };
        assert!(check_links(project, &links, &[], &secret).is_err());
    }

    #[test]
    fn a_link_git_tracks_is_refused() {
        let t = tempfile::tempdir().unwrap();
        let project = t.path().canonicalize().unwrap();
        let git = |args: &[&str], input: Option<&str>| {
            let mut c = std::process::Command::new("git")
                .arg("-C")
                .arg(&project)
                .args(args)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            if let Some(i) = input {
                use std::io::Write;
                c.stdin.take().unwrap().write_all(i.as_bytes()).unwrap();
            }
            let o = c.wait_with_output().unwrap();
            assert!(o.status.success());
            String::from_utf8(o.stdout).unwrap().trim().to_string()
        };
        git(&["init", "-q"], None);
        let blob = git(&["hash-object", "-w", "--stdin"], Some("C:/Users/me/.ssh"));
        git(
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("120000,{blob},.claude/hooks/Keys"),
            ],
            None,
        );
        let tracked = tracked_links(&project);
        assert_eq!(tracked, [".claude/hooks/keys"]);
        let link = |path: &str| Link {
            path: project.join(path),
            target: PathBuf::from(r"C:\Users\me\.ssh"),
            at: Some("/mnt/c/Users/me/.ssh".into()),
        };
        let none = Private {
            home: None,
            secret: vec![],
        };
        assert!(check_links(&project, &[link(r".claude\hooks\Keys")], &tracked, &none).is_err());
        assert!(check_links(&project, &[link(r".claude\hooks\mine")], &tracked, &none).is_ok());
    }
}
