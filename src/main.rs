mod admin;
mod agent;
#[cfg(not(unix))]
mod agent_container;
mod agents;
mod autosync;
mod broker;
mod cli;
mod container;
mod ctx;
#[cfg(unix)]
mod deploy;
mod doctor;
mod dotenv;
mod envs;
mod grants;
mod guard;
#[cfg(unix)]
mod launch;
mod needs;
mod ops;
mod push;
mod runner;
mod scan;
mod session;
mod settings;
mod store;
mod vault;

use crate::ctx::Ctx;
use anyhow::Result;
use clap::{CommandFactory, Parser};
#[cfg(unix)]
use cli::DeployCmd;
use cli::{AutosyncCmd, Cli, Cmd, TrustCmd};
use pazz_core::policy;
use std::time::Duration;

use crate::admin::init;
use crate::admin::parse_ttl;
use crate::admin::scope_cmd;
use crate::admin::select_for_init;
use crate::admin::status;
use crate::admin::sync;
use crate::admin::vault_cmd;
use crate::ops::edit;
use crate::ops::generate;
use crate::ops::insert;
use crate::ops::ls;
use crate::ops::rm;
use crate::ops::scoped;
use crate::ops::show;
use crate::ops::tag;
use crate::ops::transfer;
use crate::runner::run_with_secrets;

fn default_env_file(files: Vec<std::path::PathBuf>) -> Vec<std::path::PathBuf> {
    if files.is_empty() { vec![".env".into()] } else { files }
}

fn main() {
    if let Err(e) = run() {
        eprintln!("pazz: {e:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    // the hook runs outside any sandbox for every tool call, including in brokered sessions
    if matches!(cli.cmd, Some(Cmd::Hook)) {
        return guard::hook();
    }
    let command = policy::command(cli.cmd.as_ref().map_or("ls", Cmd::policy_name)).expect("every command has a row");
    // inside a broker's boundary `claude` and `codex` start the agent without a sandbox of their own:
    // there is nothing for a person to set up
    let in_boundary =
        std::env::var_os("PAZZ_BROKER").is_some() && matches!(cli.cmd, Some(Cmd::Claude { .. } | Cmd::Codex { .. }));
    if !in_boundary {
        policy::gate(ctx::caller(), command)?;
    }
    if matches!(
        cli.cmd,
        Some(
            Cmd::Init { .. }
                | Cmd::Vault {
                    cmd: cli::VaultCmd::Add { .. }
                }
        )
    ) {
        vault::first_run()?;
    }
    // inside a session or container pazz started, pazz is reached through PAZZ_BROKER (unix only)
    let started_by_pazz = cfg!(unix) && std::env::var_os("PAZZ_BROKER").is_some();
    if ctx::caller() == pazz_core::Caller::PlainAgent && !started_by_pazz {
        agents::check_plain(vault::load()?.plain_agents)?;
    }
    // settings live in the project, not a vault: the same with or without a broker. They are written
    // for an environment only when --env is given, not for the directory's or session's default
    let env_given = std::env::args().any(|a| a == "--env" || a.starts_with("--env="));
    let set_env = cli.environment.as_deref().filter(|e| env_given && *e != "none");
    match &cli.cmd {
        Some(Cmd::Set { name, value, force }) => return settings::set(name, value, set_env, *force),
        Some(Cmd::Unset { name }) => return settings::unset(name, set_env),
        Some(Cmd::Settings) => {
            // in a session the environment comes with it (PAZZ_ENV); the agent can't read your config
            let env = if std::env::var_os("PAZZ_BROKER").is_some() {
                cli.environment.clone().filter(|e| e != "none")
            } else {
                envs::select(None, cli.environment.as_deref(), &vault::project_of(&vault::cwd()?))?
            };
            return settings::list(env.as_deref());
        }
        _ => {}
    }
    // the relay runs inside a container, and deployments run on machines, without a vault config
    #[cfg(unix)]
    match &cli.cmd {
        Some(Cmd::Relay { socket }) => return pazz_sandbox_container::relay(socket.clone()),
        Some(Cmd::Deploy {
            cmd:
                DeployCmd::Serve {
                    socket,
                    users,
                    refresh,
                    allow_expired,
                },
        }) => return deploy::serve(socket, users, *refresh, *allow_expired),
        Some(Cmd::Deploy {
            cmd: DeployCmd::Run { cmd },
        }) => return deploy::run(cmd),
        _ => {}
    }
    // the agent's own OS account has no vaults: everything goes through the user's broker
    #[cfg(unix)]
    if let Some(sock) = std::env::var_os("PAZZ_BROKER") {
        // what a broker takes is the policy table's; anything else has no way through one
        let refused = || {
            anyhow::anyhow!(
                "with PAZZ_BROKER set, pazz can {}; values are never shown",
                policy::broker_commands()
            )
        };
        if command.broker.is_none() {
            return Err(refused());
        }
        let sock = std::path::PathBuf::from(sock);
        let req = |op: &str| pazz_core::Req {
            op: op.into(),
            env: cli.environment.clone(),
            ..Default::default()
        };
        return match cli.cmd {
            Some(Cmd::Run { no_mask, only, cmd }) => {
                broker::client_run(&sock, &cmd, !no_mask, cli.environment.as_deref(), only)
            }
            Some(Cmd::Ls { .. }) | None => broker::client(&sock, req("ls")),
            Some(Cmd::Env { cmd: cli::EnvCmd::Ls }) => broker::client(
                &sock,
                pazz_core::Req {
                    env: cli.environment.clone(),
                    ..req("envs")
                },
            ),
            Some(Cmd::Needs) => needs::report(
                &broker::call(
                    &sock,
                    pazz_core::Req {
                        cwd: std::env::current_dir()?,
                        env: cli.environment.clone().filter(|e| e != "none"),
                        ..req("names")
                    },
                )?
                .names,
            ),
            Some(Cmd::Find { pattern }) => broker::client(
                &sock,
                pazz_core::Req {
                    name: pattern,
                    ..req("find")
                },
            ),
            Some(Cmd::Info { name }) => broker::client(&sock, pazz_core::Req { name, ..req("info") }),
            Some(Cmd::Generate {
                name,
                length,
                no_symbols,
                in_place: false,
                force,
                keyword,
                description,
                ..
            }) => broker::client(
                &sock,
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
            }) => broker::client(
                &sock,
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
            }) if hosts.is_empty() && reach.is_empty() => broker::client(
                &sock,
                pazz_core::Req {
                    name,
                    keywords,
                    description,
                    ..req("tag")
                },
            ),
            Some(Cmd::Rm {
                name, recursive: false, ..
            }) => broker::client(&sock, pazz_core::Req { name, ..req("rm") }),
            Some(Cmd::RequestAccess { grants, why }) => broker::client(
                &sock,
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
            }) => broker::client(
                &sock,
                pazz_core::Req {
                    name,
                    force,
                    keywords: keyword,
                    description,
                    ..req("request")
                },
            ),
            Some(Cmd::Import { files, force, dry_run }) => {
                dotenv::import_via(&sock, &default_env_file(files), force, dry_run)
            }
            // inside a container (or for an agent account): no sandbox to set up, the boundary is here
            Some(Cmd::Claude { args, .. }) => launch::run_brokered(&pazz_agent_claude::Claude, &sock, &args),
            Some(Cmd::Codex { args, .. }) => launch::run_brokered(&pazz_agent_codex::Codex, &sock, &args),
            _ => Err(refused()),
        };
    }
    let v = cli.vault.as_deref();
    let selected = match &cli.cmd {
        Some(
            Cmd::Completions { .. }
            | Cmd::Vault { .. }
            | Cmd::Bind { .. }
            | Cmd::Unbind { .. }
            | Cmd::Scope { .. }
            | Cmd::Env { .. }
            | Cmd::Status
            | Cmd::AgentServe { .. }
            | Cmd::Hook
            | Cmd::AgentDocs { .. }
            | Cmd::Broker { .. }
            | Cmd::Autosync { .. }
            | Cmd::Sync { all: true, .. },
        ) => None,
        Some(Cmd::Unlock { all: true, .. } | Cmd::Lock { all: true }) => None,
        Some(Cmd::Init { .. }) => Some(Ctx::new(select_for_init(v)?, None)),
        // unlocking needs the passphrase and locking only reduces access, so neither needs the terminal guard
        Some(Cmd::Unlock { .. } | Cmd::Lock { .. } | Cmd::Which { .. }) => {
            Some(Ctx::new(vault::resolve(v, false)?, None))
        }
        _ => {
            let mut cx = Ctx::new(vault::resolve(v, true)?, None);
            cx.env = envs::select(
                Some(&cx),
                cli.environment.as_deref(),
                &vault::project_of(&vault::cwd()?),
            )?;
            cx.shared_chosen = cli.environment.as_deref() == Some("none");
            Some(cx)
        }
    };
    // commands that select no vault never reach for one
    let cx = || selected.as_ref().expect("vault not selected");
    // the git vault's own machinery has nothing to work on in a vault kept in another store
    let repo_only = match &cli.cmd {
        Some(Cmd::Init { .. }) => Some("init"),
        Some(Cmd::History { .. }) => Some("history"),
        Some(Cmd::Git { .. }) => Some("git"),
        Some(Cmd::Sync { all: false, .. }) => Some("sync"),
        Some(Cmd::Trust { .. }) => Some("trust"),
        Some(Cmd::Deploy { .. }) => Some("deploy"),
        _ => None,
    };
    if let Some(what) = repo_only {
        store::refuse(cx(), what)?;
    }
    match cli.cmd {
        None => ls(cx(), None),
        Some(Cmd::Init {
            remote,
            recipient,
            path,
            github,
            fingerprint,
        }) => init(cx(), remote, recipient, path, github, fingerprint),
        Some(Cmd::Unlock { ttl, all }) => {
            let ttl_d = parse_ttl(&ttl)?;
            let targets = if all { vault::all()? } else { vec![cx().vault.clone()] };
            for t in targets {
                if t.backend.is_some() {
                    eprintln!("{}: its store handles sign-in; nothing to unlock", t.name);
                    continue;
                }
                let cx = &Ctx::new(t, None);
                let id = store::load_identity(&cx.vault)?;
                agent::unlock(&cx.vault, &id, ttl_d)?;
                eprintln!("unlocked {} for {ttl}", cx.vault.name);
            }
            Ok(())
        }
        Some(Cmd::Lock { all }) => {
            let targets = if all { vault::all()? } else { vec![cx().vault.clone()] };
            for t in targets {
                if t.backend.is_some() {
                    eprintln!(
                        "{}: nothing to lock; access goes with your sign-in to its store (revoke or log out there)",
                        t.name
                    );
                    continue;
                }
                let _ = agent::lock(&Ctx::new(t, None).vault);
            }
            eprintln!("locked");
            Ok(())
        }
        Some(Cmd::Status) => status(),
        Some(Cmd::Needs) => {
            let scope = store::scope_prefix();
            needs::report(
                &runner::scope_entries(cx(), &scope, policy::floor(cx().caller, &scope, false))?
                    .into_iter()
                    .map(|(k, _)| k)
                    .collect::<Vec<_>>(),
            )
        }
        Some(Cmd::Doctor) => doctor::doctor(cx()),
        Some(Cmd::Vault { cmd }) => vault_cmd(cmd),
        Some(Cmd::Bind { vault: name, path }) => {
            vault::by_name(&name)?;
            let p = path.unwrap_or(std::env::current_dir()?).canonicalize()?;
            let mut cfg = vault::load()?;
            cfg.bind.retain(|b| std::path::Path::new(&b.path) != p);
            cfg.bind.push(vault::Bind {
                path: p.to_string_lossy().into(),
                vault: name.clone(),
            });
            vault::save(&cfg)?;
            eprintln!("{} -> {name}", p.display());
            Ok(())
        }
        Some(Cmd::Unbind { path }) => {
            let p = path.unwrap_or(std::env::current_dir()?).canonicalize()?;
            let mut cfg = vault::load()?;
            cfg.bind.retain(|b| std::path::Path::new(&b.path) != p);
            vault::save(&cfg)
        }
        Some(Cmd::Which { scope }) => {
            if scope {
                println!("{}", store::scope_prefix());
            } else {
                println!("{}", cx().vault.name);
            }
            Ok(())
        }
        Some(Cmd::Scope { cmd }) => scope_cmd(cmd),
        Some(Cmd::Env { cmd }) => admin::env_cmd(cmd),
        Some(Cmd::Ls { path }) => ls(cx(), path),
        Some(Cmd::Show { name }) => show(cx(), &name),
        Some(Cmd::Find { pattern }) => {
            store::manifest(cx())?;
            let scope = store::scope_prefix();
            for s in store::all_secrets(cx(), "")?
                .into_iter()
                .filter(|s| policy::reach(cx().caller, &scope, s))
                .filter(|s| store::read_meta(cx(), s).matches(s, &pattern))
            {
                println!("{}{}", pazz_core::clean(&s), store::read_meta(cx(), &s).describe());
            }
            Ok(())
        }
        Some(Cmd::Insert {
            name,
            multiline,
            echo,
            force,
            keyword,
            description,
        }) => insert(cx(), &name, multiline, echo, force, &keyword, description),
        Some(Cmd::Tag {
            name,
            keywords,
            description,
            remove,
            hosts,
            reach,
            expires,
            exposed,
        }) => tag(
            cx(),
            &name,
            &keywords,
            description,
            remove,
            &hosts,
            &reach,
            expires,
            exposed,
        ),
        Some(Cmd::Info { name }) => {
            let p = scoped(cx(), store::resolve_any(cx(), &name)?)?;
            println!("{}{}", pazz_core::clean(&p), store::read_meta(cx(), &p).describe());
            // the same name in other environments, so an agent can see what exists without guessing
            let leaf = p.rsplit('/').next().unwrap_or(&p);
            let base = p
                .split('/')
                .filter(|c| !c.starts_with('@'))
                .collect::<Vec<_>>()
                .join("/");
            for other in store::all_secrets(cx(), "")?.into_iter().filter(|o| {
                *o != p
                    && o.ends_with(&format!("/{leaf}"))
                    && o.split('/')
                        .filter(|c| !c.starts_with('@'))
                        .collect::<Vec<_>>()
                        .join("/")
                        == base
            }) {
                println!("  also: {}", pazz_core::clean(&other));
            }
            Ok(())
        }
        Some(Cmd::Import { files, force, dry_run }) => dotenv::import(cx(), &default_env_file(files), force, dry_run),
        Some(Cmd::Push {
            cmd:
                cli::PushCmd::Github {
                    names,
                    repo,
                    github_env,
                    dry_run,
                    yes,
                },
        }) => push::github(cx(), &names, repo.as_deref(), github_env.as_deref(), dry_run, yes),
        Some(Cmd::Request {
            name,
            force,
            keyword,
            description,
        }) => ops::request(cx(), &name, force, &keyword, description),
        Some(Cmd::Allow { cmd }) => grants::allow_cmd(cmd),
        Some(Cmd::RequestAccess { .. }) => {
            anyhow::bail!(
                "`request-access` works inside `pazz claude`; outside it, run `pazz allow host NAME` or `pazz allow tls-compat`"
            )
        }
        Some(Cmd::Scan { paths, staged, agents }) => scan::scan(cx(), scan::Opts { paths, staged, agents }),
        Some(Cmd::History { name, restore: None }) => admin::history(cx(), &name),
        Some(Cmd::History {
            name,
            restore: Some(commit),
        }) => admin::restore(cx(), &name, &commit),
        Some(Cmd::Log { lines }) => admin::log(cx(), lines),
        Some(Cmd::Edit { name }) => edit(cx(), &name),
        Some(Cmd::Generate {
            name,
            length,
            no_symbols,
            in_place,
            force,
            quiet,
            keyword,
            description,
        }) => generate(
            cx(),
            &name,
            length.unwrap_or(25),
            no_symbols,
            in_place,
            force,
            quiet,
            &keyword,
            description,
        ),
        Some(Cmd::Rm { name, recursive, force }) => rm(cx(), &name, recursive, force),
        Some(Cmd::Mv { from, to, force }) => transfer(cx(), &from, &to, true, force),
        Some(Cmd::Cp { from, to, force }) => transfer(cx(), &from, &to, false, force),
        Some(Cmd::Git { args }) => {
            let a: Vec<&str> = args.iter().map(String::as_str).collect();
            if !store::git(&cx().age, &a)? {
                std::process::exit(1);
            }
            Ok(())
        }
        Some(Cmd::Sync {
            all,
            prefer,
            unattended,
        }) => {
            if unattended {
                // a scheduled run has no one to ask: never prompt, never pick a side
                store::forbid_prompts();
                // nothing else runs yet, so changing this process's environment is safe; git
                // must fail rather than wait for a password nobody will type
                unsafe {
                    std::env::set_var("GIT_TERMINAL_PROMPT", "0");
                    std::env::set_var("GCM_INTERACTIVE", "never");
                }
                autosync::trim_log();
                #[cfg(windows)]
                autosync::redirect_output()?;
                eprintln!("[pazz autosync] {}", admin::now_utc());
                if prefer.is_some() {
                    anyhow::bail!("--prefer needs you");
                }
            }
            sync(selected.as_ref(), all, prefer)
        }
        Some(Cmd::Autosync { cmd }) => match cmd {
            AutosyncCmd::On { every } => autosync::on(every),
            AutosyncCmd::Off => autosync::off(),
            AutosyncCmd::Status => autosync::status(),
        },
        Some(Cmd::Trust { cmd: None, yes }) => admin::trust(cx(), yes),
        Some(Cmd::Trust {
            cmd: Some(TrustCmd::Fingerprint),
            ..
        }) => {
            println!("{}", store::fingerprint(&cx().age));
            if !store::pin_matches(cx()) {
                eprintln!("note: this differs from what you last trusted here; see `pazz trust`");
            }
            Ok(())
        }
        Some(Cmd::Trust {
            cmd: Some(TrustCmd::Verify),
            ..
        }) => admin::verify(cx()),
        Some(Cmd::Trust {
            cmd: Some(TrustCmd::Resign { yes }),
            ..
        }) => admin::resign(cx(), yes),
        Some(Cmd::Trust {
            cmd: Some(TrustCmd::Window { days }),
            ..
        }) => admin::window(cx(), days),
        Some(Cmd::Hook) => guard::hook(),
        Some(Cmd::Set { .. } | Cmd::Unset { .. } | Cmd::Settings) => unreachable!("handled before any vault is chosen"),
        Some(Cmd::AgentDocs { write, dir }) => {
            if write {
                guard::write_agent_docs(&dir.unwrap_or(std::env::current_dir()?))
            } else {
                print!("{}", guard::agent_doc());
                Ok(())
            }
        }
        #[cfg(unix)]
        Some(Cmd::Broker {
            users,
            allow,
            confirm,
            confirm_dialog,
            allow_protected,
            include_parents,
            allow_env,
            socket,
            no_hosted,
            held,
            session,
            lock_on_exit,
        }) => broker::serve(broker::Options {
            vault: cli.vault.clone(),
            users,
            allow,
            confirm: match (confirm, confirm_dialog) {
                (_, true) => pazz_broker::Confirm::Dialog,
                (true, _) => pazz_broker::Confirm::Terminal,
                _ => pazz_broker::Confirm::Off,
            },
            allow_protected,
            include_parents,
            allow_env,
            socket,
            no_hosted,
            held,
            session,
            lock_on_exit,
        }),
        #[cfg(unix)]
        Some(Cmd::Claude {
            allow_env,
            allow_protected,
            confirm,
            args,
        }) => launch::run(
            cx(),
            &pazz_agent_claude::Claude,
            &allow_env,
            &allow_protected,
            confirm,
            &args,
        ),
        #[cfg(unix)]
        Some(Cmd::Codex {
            allow_env,
            allow_protected,
            confirm,
            args,
        }) => launch::run(
            cx(),
            &pazz_agent_codex::Codex,
            &allow_env,
            &allow_protected,
            confirm,
            &args,
        ),
        // Windows has no sandbox for an agent: it runs in a container that mounts only the project
        #[cfg(not(unix))]
        Some(Cmd::Claude {
            allow_env,
            allow_protected,
            confirm,
            args,
        }) => agent_container::run(
            cx(),
            &pazz_agent_claude::Claude,
            &allow_env,
            &allow_protected,
            confirm,
            &args,
        ),
        #[cfg(not(unix))]
        Some(Cmd::Codex {
            allow_env,
            allow_protected,
            confirm,
            args,
        }) => agent_container::run(
            cx(),
            &pazz_agent_codex::Codex,
            &allow_env,
            &allow_protected,
            confirm,
            &args,
        ),
        Some(Cmd::Container {
            name,
            allow_env,
            wait,
            background,
            confirm,
            allow_protected,
            lock_on_exit,
        }) => container::connect(
            cx(),
            container::Options {
                name,
                allow_env,
                wait,
                background,
                confirm,
                allow_protected,
                lock_on_exit,
            },
        ),
        Some(Cmd::Relay { .. }) => anyhow::bail!("the relay runs only inside a Linux container"),
        #[cfg(unix)]
        Some(Cmd::Deploy { cmd }) => match cmd {
            DeployCmd::Add { name, path, out, days } => deploy::add(cx(), &name, &path, out, days),
            DeployCmd::Ls => deploy::ls(cx()),
            DeployCmd::Rm { name } => deploy::rm(cx(), &name),
            DeployCmd::Serve { .. } | DeployCmd::Run { .. } => unreachable!("handled before vault selection"),
        },
        #[cfg(not(unix))]
        Some(Cmd::Deploy { .. }) => anyhow::bail!("deployments need Linux or macOS"),
        #[cfg(not(unix))]
        Some(Cmd::Broker { .. }) => anyhow::bail!("the broker is only available on macOS and Linux"),
        Some(Cmd::Run { no_mask, only, cmd }) => run_with_secrets(cx(), &cmd, !no_mask, &only),
        Some(Cmd::Completions { shell }) => {
            clap_complete::generate(shell, &mut Cli::command(), "pazz", &mut std::io::stdout());
            Ok(())
        }
        Some(Cmd::AgentServe { ttl, vault: name }) => {
            agent::serve(Ctx::new(vault::by_name(&name)?, None), Duration::from_secs(ttl))
        }
    }
}
