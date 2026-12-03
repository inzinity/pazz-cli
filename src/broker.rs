//! `pazz broker` and the broker's client. The rules live in `pazz_broker`; here is what they run
//! on (this CLI's config, stores and dialogs, as `Cli`), how `pazz broker` starts, and the client
//! side every brokered command uses when `PAZZ_BROKER` is set.
use crate::ctx::Ctx;
#[cfg(unix)]
use crate::envs;
use crate::{grants, ops, runner, settings, store, vault};
use anyhow::Result;
use pazz_core::Caller;
#[cfg(unix)]
use pazz_core::{Req, Resp};
#[cfg(unix)]
use std::io::{BufRead, BufReader, Read, Write};
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// The broker's host: this CLI's user config, stores and dialogs.
pub struct Cli {
    /// A deployment's vault, served whatever a request names.
    pub deployment: Option<vault::Vault>,
}

impl pazz_broker::Host for Cli {
    type Vault = Ctx;

    fn open(&self, caller: Caller, vault: Option<&str>, dir: &Path, env: Option<String>) -> Result<Ctx> {
        let v = match &self.deployment {
            Some(v) => v.clone(),
            None => vault::resolve_at(vault, false, dir)?,
        };
        Ok(Ctx::for_caller(caller, v, env))
    }

    fn scope_of(&self, dir: &Path) -> String {
        store::scope_prefix_at(dir)
    }

    fn still_serving(&self, cx: &Ctx) -> Result<()> {
        #[cfg(unix)]
        return crate::deploy::serving_still_valid(cx);
        #[cfg(not(unix))]
        {
            let _ = cx;
            Ok(())
        }
    }

    fn settings_reviewed(&self, dir: &Path, env: Option<&str>) -> Result<()> {
        settings::reviewed_at(dir, env)
    }

    fn ask_value(&self, path: &str, description: Option<&str>) -> Result<Zeroizing<String>> {
        ops::ask_human(path, description)
    }

    fn ask_approval(&self, msg: &str, session_ok: bool) -> pazz_core::approval::Approval {
        ops::ask_approval(msg, session_ok)
    }

    fn request_grants(&self, project: &Path, words: &[String], why: Option<&str>) -> Result<String> {
        grants::request(project, words, why)
    }
}

impl pazz_broker::Vault for Ctx {
    fn name(&self) -> &str {
        &self.vault.name
    }

    fn env(&self) -> Option<&str> {
        self.env.as_deref()
    }

    fn folder_entries(&self, folder: &str) -> Result<Vec<(String, String)>> {
        runner::folder_entries(self, folder)
    }
}

/// The served directories that are linked git worktrees, each with its project. Settled once when
/// serving starts, before any agent runs.
pub fn worktree_homes(allow: &[PathBuf]) -> Vec<(PathBuf, PathBuf)> {
    allow
        .iter()
        .filter_map(|a| Some(vault::project_of(a)).filter(|p| p != a).map(|p| (a.clone(), p)))
        .collect()
}

#[cfg(unix)]
pub struct Options {
    pub users: Vec<String>,
    pub allow: Vec<PathBuf>,
    pub confirm: pazz_broker::Confirm,
    /// Protected environments allowed anyway, only with approval of each release
    pub allow_protected: Vec<String>,
    pub include_parents: bool,
    pub allow_env: Vec<String>,
    pub socket: Option<PathBuf>,
    pub no_hosted: bool,
    pub held: Option<Vec<String>>,
    pub session: Option<libc::pid_t>,
    pub lock_on_exit: bool,
    pub vault: Option<String>,
}

#[cfg(unix)]
pub fn serve(o: Options) -> Result<()> {
    use anyhow::{Context, bail};
    use pazz_broker::Confirm;
    use std::time::Duration;
    // first: the watchdog below locks this vault, and its own protected environments count from
    // the start
    let started = vault::resolve(o.vault.as_deref(), false)
        .ok()
        .map(|v| Ctx::new(v, None));
    let protected = envs::protected(&vault::load()?, started.as_ref())?;
    if !o.allow_protected.is_empty() && o.confirm == Confirm::Off {
        bail!("--allow-protected needs --confirm: every release of a protected environment is approved");
    }
    pazz_core::session::check_opened(&o.allow_protected, |e| protected.iter().any(|p| p == e))?;
    // the rule every request is checked by, for the environments known protected now; the same for
    // every brokered caller, as it depends only on what this broker serves
    let served: Vec<String> = o.allow_env.iter().chain(&o.allow_protected).cloned().collect();
    for e in &o.allow_env {
        pazz_core::check_env(e)?;
        pazz_core::policy::check_env(
            Caller::BrokerClient,
            e,
            protected.contains(e),
            Some((&served, &o.allow_protected)),
        )?;
    }
    if o.users.is_empty() || o.allow.is_empty() {
        bail!("give the agent's account with --for and at least one directory with --allow");
    }
    let allow: Vec<PathBuf> = o
        .allow
        .iter()
        .map(|d| d.canonicalize().with_context(|| format!("{}", d.display())))
        .collect::<Result<_>>()?;
    let homes = worktree_homes(&allow);
    pazz_broker::trust_path_only(&allow);
    let policy = pazz_broker::Policy {
        uids: o.users.iter().map(|u| pazz_broker::uid_of(u)).collect::<Result<_>>()?,
        allow,
        homes,
        confirm: o.confirm,
        approvals: Default::default(),
        include_parents: o.include_parents,
        // a protected environment opened for this broker is one it serves, as in `pazz claude`
        envs: served,
        opened: o.allow_protected.clone(),
        no_hosted: o.no_hosted,
        held: o.held,
        session: o.session,
        map: Vec::new(),
        fixed: None,
        vault: o.vault.clone(),
        // even a Claude session, whose own proxy injects tagged API keys: databases go through here
        placeholders: Some(Default::default()),
        host: Cli { deployment: None },
    };
    // the broker must never block on a passphrase prompt: vaults it serves must already be unlocked
    store::forbid_prompts();
    let sock = o.socket.clone().unwrap_or_else(pazz_broker::default_socket);
    let dir = sock.parent().context("bad socket path")?;
    pazz_broker::secure_dir(dir)?;
    if let Some(pid) = o.session {
        // a session broker must not outlive its session, even if the launcher is killed
        let (sock, lock) = (sock.clone(), o.lock_on_exit);
        std::thread::spawn(move || {
            while unsafe { libc::kill(pid, 0) } == 0
                || std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
            {
                std::thread::sleep(Duration::from_millis(500));
            }
            let _ = std::fs::remove_file(&sock);
            if lock
                && let Some(cx) = &started
                && !crate::agent::other_sessions(&cx.vault, pid as u32)
            {
                let _ = crate::agent::lock(&cx.vault);
            }
            std::process::exit(0);
        });
    }
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock)?;
        // anyone may connect; the kernel-reported uid decides who gets an answer
        std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o666))?;
        eprintln!(
            "[pazz broker] listening on {} for uid {:?}, allowed: {}",
            sock.display(),
            policy.uids,
            policy
                .allow
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        );
        pazz_broker::serve_connections(&listener, &policy, "broker");
    }
    Ok(())
}

/// EPERM, not ENOENT or ECONNREFUSED: the broker is there and the caller's sandbox refuses the socket.
/// Linux only: macOS's sandbox also answers EPERM, but it honours the per-socket allowance.
#[cfg(unix)]
fn connect_hint(e: &std::io::Error) -> &'static str {
    if cfg!(target_os = "linux") && e.raw_os_error() == Some(libc::EPERM) {
        " (the sandbox refuses unix sockets; Claude Code's Linux sandbox ignores per-socket allowances, see docs/sandboxed-agents.md#limitations)"
    } else {
        ""
    }
}

#[cfg(unix)]
pub(crate) fn call(sock: &Path, req: Req) -> Result<Resp> {
    Ok(call_open(sock, req)?.0)
}

/// A request whose connection stays open: the broker revokes the placeholders it answered with
/// when this end closes.
#[cfg(unix)]
fn call_open(sock: &Path, mut req: Req) -> Result<(Resp, UnixStream)> {
    use anyhow::{Context, bail};
    use pazz_broker::MAX_RESPONSE;
    let mut s = UnixStream::connect(sock).map_err(|e| {
        let hint = connect_hint(&e);
        anyhow::Error::new(e).context(format!("cannot reach the pazz broker at {}{hint}", sock.display()))
    })?;
    req.version = Some(pazz_core::VERSION);
    let mut line = Zeroizing::new(serde_json::to_string(&req)?);
    line.push('\n');
    // a broker that refuses us answers with the reason and closes without reading the request,
    // so a failed write still leaves that reason to read
    let sent = s.write_all(line.as_bytes());
    let mut buf = Zeroizing::new(String::new());
    let _ = BufReader::new((&s).take(MAX_RESPONSE as u64)).read_line(&mut buf);
    if !buf.ends_with('\n') && buf.len() >= MAX_RESPONSE {
        bail!("the pazz broker's answer is too large");
    }
    let r: Resp = match serde_json::from_str(&buf) {
        Ok(r) => r,
        Err(e) => {
            sent?;
            return Err(e).context("no answer from the pazz broker");
        }
    };
    if !r.ok {
        // a broker before v1 sends no code
        let code = r.code.unwrap_or(pazz_core::Code::Internal);
        return Err(pazz_core::Coded(code, format!("broker: {}", r.err)).into());
    }
    Ok((r, s))
}

/// Client side, used when `PAZZ_BROKER` is set (the agent's account has no vaults of its own).
#[cfg(unix)]
pub fn client_run(sock: &Path, cmd: &[String], mask: bool, env: Option<&str>, only: Vec<String>) -> Result<()> {
    let req_only_empty = only.is_empty();
    let (r, held) = call_open(
        sock,
        Req {
            op: "env".into(),
            cwd: std::env::current_dir()?,
            argv: cmd.to_vec(),
            env: env.filter(|e| *e != "none").map(String::from),
            only,
            ..Default::default()
        },
    )?;
    for n in &r.notes {
        eprintln!("[pazz] {}", pazz_core::clean(n));
    }
    if req_only_empty {
        let got: Vec<String> = r
            .env
            .iter()
            .map(|(k, _)| k.clone())
            .chain(r.placeholders.iter().map(|p| p.var.clone()))
            .collect();
        crate::needs::warn(&got);
    }
    let local = if r.placeholders.is_empty() {
        None
    } else {
        Some(pazz_proxy::listen(sock, &r.placeholders)?)
    };
    let settings = settings::current(env.filter(|e| *e != "none"))?.vars;
    settings::check_against(
        &settings,
        r.env
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .chain(r.placeholders.iter().map(|p| (p.var.as_str(), ""))),
    )?;
    let mut plain: Vec<(String, Zeroizing<String>)> =
        settings.into_iter().map(|(k, v)| (k, Zeroizing::new(v))).collect();
    if let Some(l) = &local {
        for p in &r.placeholders {
            plain.extend(pazz_broker::relay_of(p).command_env(p, l.port));
        }
        plain.extend(l.env());
    }
    let code = runner::exec(cmd, &r.env, &plain, mask)?;
    // the run's CA goes with it
    drop(local);
    // closing the connection revokes this run's placeholders; the OS does it too if we're killed
    drop(held);
    std::process::exit(code)
}

/// Any request other than `run`: prints what comes back (names and metadata, never values).
#[cfg(unix)]
pub fn client(sock: &Path, mut req: Req) -> Result<()> {
    req.cwd = std::env::current_dir()?;
    req.env = req.env.filter(|e| e != "none");
    for n in call(sock, req)?.names {
        println!("{}", pazz_core::clean(&n));
    }
    Ok(())
}

/// A command in the agent's account, which has no vaults: everything goes through the user's broker.
#[cfg(unix)]
pub fn client_cmd(sock: &Path, command: &pazz_core::policy::Command, cli: crate::cli::Cli) -> Result<()> {
    use crate::cli::{Cmd, EnvCmd};
    // what a broker takes is the policy table's; anything else has no way through one
    let refused = || {
        anyhow::anyhow!(
            "with PAZZ_BROKER set, pazz can {}; values are never shown",
            pazz_core::policy::broker_commands()
        )
    };
    if command.broker.is_none() {
        return Err(refused());
    }
    let req = |op: &str| pazz_core::Req {
        op: op.into(),
        env: cli.environment.clone(),
        ..Default::default()
    };
    match cli.cmd {
        Some(Cmd::Run { no_mask, only, cmd }) => client_run(sock, &cmd, !no_mask, cli.environment.as_deref(), only),
        Some(Cmd::Ls { .. }) | None => client(sock, req("ls")),
        Some(Cmd::Env { cmd: EnvCmd::Ls }) => client(
            sock,
            pazz_core::Req {
                env: cli.environment.clone(),
                ..req("envs")
            },
        ),
        Some(Cmd::Needs) => crate::needs::report(
            &call(
                sock,
                pazz_core::Req {
                    cwd: std::env::current_dir()?,
                    env: cli.environment.clone().filter(|e| e != "none"),
                    ..req("names")
                },
            )?
            .names,
        ),
        Some(Cmd::Find { pattern }) => client(
            sock,
            pazz_core::Req {
                name: pattern,
                ..req("find")
            },
        ),
        Some(Cmd::Info { name }) => client(sock, pazz_core::Req { name, ..req("info") }),
        Some(Cmd::Generate {
            name,
            length,
            no_symbols,
            in_place: false,
            force,
            keyword,
            description,
            ..
        }) => client(
            sock,
            pazz_core::Req {
                name,
                length,
                no_symbols,
                force,
                keywords: keyword,
                description,
                ..req("generate")
            },
        ),
        Some(Cmd::Insert {
            name,
            multiline,
            echo,
            force,
            keyword,
            description,
        }) => client(
            sock,
            pazz_core::Req {
                name,
                value: Some(ops::read_value(multiline, echo)?),
                force,
                keywords: keyword,
                description,
                ..req("insert")
            },
        ),
        Some(Cmd::Tag {
            name,
            keywords,
            description,
            remove: false,
            hosts,
            reach,
            expires: None,
            exposed: None,
        }) if hosts.is_empty() && reach.is_empty() => client(
            sock,
            pazz_core::Req {
                name,
                keywords,
                description,
                ..req("tag")
            },
        ),
        Some(Cmd::Rm {
            name, recursive: false, ..
        }) => client(sock, pazz_core::Req { name, ..req("rm") }),
        Some(Cmd::RequestAccess { grants, why }) => client(
            sock,
            pazz_core::Req {
                argv: grants,
                description: why,
                ..req("access")
            },
        ),
        Some(Cmd::Request {
            name,
            force,
            keyword,
            description,
        }) => client(
            sock,
            pazz_core::Req {
                name,
                force,
                keywords: keyword,
                description,
                ..req("request")
            },
        ),
        Some(Cmd::Import { files, force, dry_run }) => {
            crate::dotenv::import_via(sock, &crate::default_env_file(files), force, dry_run)
        }
        // inside a container (or for an agent account): no sandbox to set up, the boundary is here
        Some(Cmd::Claude { args, .. }) => crate::launch::run_brokered(&pazz_agents::claude::Claude, sock, &args),
        Some(Cmd::Codex { args, .. }) => crate::launch::run_brokered(&pazz_agents::codex::Codex, sock, &args),
        _ => Err(refused()),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn a_client_takes_every_answer_the_broker_may_send() {
        let t = tempfile::tempdir().unwrap();
        let sock = t.path().join("s");
        let l = UnixListener::bind(&sock).unwrap();
        // the broker sends a line of at most `MAX_RESPONSE` bytes, its newline included
        let head = r#"{"ok":true,"names":[""#;
        let pad = pazz_broker::MAX_RESPONSE - head.len() - r#""]}"#.len() - 1;
        let line = format!(r#"{head}{}"]}}"#, "x".repeat(pad)) + "\n";
        assert_eq!(line.len(), pazz_broker::MAX_RESPONSE);
        std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            c.write_all(line.as_bytes()).unwrap();
        });
        call(&sock, Req::default()).unwrap();
    }

    #[test]
    fn only_a_refused_socket_gets_the_sandbox_hint() {
        let eperm = std::io::Error::from_raw_os_error(libc::EPERM);
        assert_eq!(
            connect_hint(&eperm).contains("sandbox refuses unix sockets"),
            cfg!(target_os = "linux")
        );
        for e in [libc::ENOENT, libc::ECONNREFUSED] {
            assert_eq!(connect_hint(&std::io::Error::from_raw_os_error(e)), "");
        }
    }
}
