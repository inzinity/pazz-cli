//! `pazz container`: a dev container uses this project's secrets, while the vault and the key stay
//! on the host. The container, its mounts and the relay over the exec pipe are
//! `pazz_sandbox_container`'s; what the container is served is decided here, by the same broker
//! rules as everywhere else: this project's scope, allowed environments, no values back except to
//! `run`.
use crate::ctx::Ctx;
use crate::{agent, broker, session, store, vault};
use anyhow::{Context, Result};
use pazz_sandbox_container::{RELAY_SOCKET, output};
use std::io::{BufReader, Read};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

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
    let engines = pazz_sandbox_container::engines()?;
    let (engine, id) = pazz_sandbox_container::find(&engines, &project, o.name.as_deref(), o.wait)?;
    let short: String = id.chars().take(12).collect();
    let map = pazz_sandbox_container::project_mounts(&engine, &id, &project)?;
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
        approvals: Default::default(),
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

    let mut protected = crate::envs::protected(&vault::load()?, Some(cx))?;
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
            "  protected     {} open while serving: each use and new entry approved; its saved secrets are never changed, but what commands reach with them (a database) can be: prefer a read-only login",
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
    pazz_sandbox_container::serve(&mut to_relay, &mut from_relay, &who, &policy)?;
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
    session::rotate_log(log, session::AUDIT_LOG_MAX);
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
