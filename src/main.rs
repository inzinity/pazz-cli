mod admin;
mod agent;
#[cfg(unix)]
mod autosync;
mod backend;
#[cfg(unix)]
mod broker;
mod cli;
#[cfg(unix)]
mod container;
mod crypto;
#[cfg(unix)]
mod deploy;
mod doctor;
mod dotenv;
mod envs;
mod guard;
#[cfg(unix)]
mod launch;
mod manifest;
mod needs;
mod ops;
#[cfg(unix)]
mod peer;
#[cfg(unix)]
mod pg;
#[cfg(unix)]
mod proxy;
mod runner;
mod scan;
mod store;
mod vault;

use anyhow::Result;
use clap::{CommandFactory, Parser};
use cli::{AutosyncCmd, Cli, Cmd, DeployCmd, GuardTarget};
use std::time::Duration;

use crate::admin::init;
use crate::admin::parse_ttl;
use crate::admin::scope_cmd;
use crate::admin::select_for_init;
use crate::admin::status;
use crate::admin::sync;
use crate::admin::vault_cmd;
use crate::ops::clip_hold;
use crate::ops::describe;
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
    // the relay runs inside a container, and deployments run on machines, without a vault config
    #[cfg(unix)]
    match &cli.cmd {
        Some(Cmd::Relay { socket }) => return container::relay(socket.clone()),
        Some(Cmd::Deploy {
            cmd: DeployCmd::Serve { socket, users },
        }) => return deploy::serve(socket, users),
        Some(Cmd::Deploy {
            cmd: DeployCmd::Run { cmd },
        }) => return deploy::run(cmd),
        _ => {}
    }
    // the agent's own OS account has no vaults: everything goes through the user's broker
    #[cfg(unix)]
    if let Some(sock) = std::env::var_os("PAZZ_BROKER") {
        let sock = std::path::PathBuf::from(sock);
        let req = |op: &str| broker::Req {
            op: op.into(),
            env: cli.environment.clone(),
            ..Default::default()
        };
        return match cli.cmd {
            Some(Cmd::Run { no_mask, only, cmd }) => {
                broker::client_run(&sock, &cmd, !no_mask, cli.environment.as_deref(), only)
            }
            Some(Cmd::Ls { .. }) | None => broker::client(&sock, req("ls")),
            Some(Cmd::Needs) => needs::report(
                &broker::call(
                    &sock,
                    &broker::Req {
                        cwd: std::env::current_dir()?,
                        env: cli.environment.clone().filter(|e| e != "none"),
                        ..req("names")
                    },
                )?
                .names,
            ),
            Some(Cmd::Find { pattern }) => broker::client(
                &sock,
                broker::Req {
                    name: pattern,
                    ..req("find")
                },
            ),
            Some(Cmd::Info { name }) => broker::client(&sock, broker::Req { name, ..req("info") }),
            Some(Cmd::Generate {
                name,
                length,
                no_symbols,
                clip: false,
                in_place: false,
                force,
                keyword,
                description,
                ..
            }) => broker::client(
                &sock,
                broker::Req {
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
                broker::Req {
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
                expires: None,
                exposed: None,
            }) if hosts.is_empty() => broker::client(
                &sock,
                broker::Req {
                    name,
                    keywords,
                    description,
                    ..req("tag")
                },
            ),
            Some(Cmd::Rm {
                name, recursive: false, ..
            }) => broker::client(&sock, broker::Req { name, ..req("rm") }),
            Some(Cmd::Request {
                name,
                force,
                keyword,
                description,
            }) => broker::client(
                &sock,
                broker::Req {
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
            Some(Cmd::Claude { args, .. }) => launch::run_brokered(launch::Kind::Claude, &sock, &args),
            Some(Cmd::Codex { args, .. }) => launch::run_brokered(launch::Kind::Codex, &sock, &args),
            _ => anyhow::bail!(
                "with PAZZ_BROKER set, pazz can run, ls, find, info, generate (not -c or -i), insert, request, import, needs, tag (keywords and description only) and rm (single entries, not -r); values are never shown"
            ),
        };
    }
    let v = cli.vault.as_deref();
    match &cli.cmd {
        Some(
            Cmd::Completions { .. }
            | Cmd::Vault { .. }
            | Cmd::Bind { .. }
            | Cmd::Unbind { .. }
            | Cmd::Scope { .. }
            | Cmd::Env { .. }
            | Cmd::Status
            | Cmd::AgentServe { .. }
            | Cmd::ClipHold { .. }
            | Cmd::Guard { .. }
            | Cmd::Hook
            | Cmd::AgentDocs { .. }
            | Cmd::Broker { .. }
            | Cmd::Autosync { .. }
            | Cmd::Sync { all: true, .. },
        ) => {}
        Some(Cmd::Unlock { all: true, .. } | Cmd::Lock { all: true }) => {}
        Some(Cmd::Init { .. }) => select_for_init(v)?,
        // unlocking needs the passphrase and locking only reduces access, so neither needs the terminal guard
        Some(Cmd::Unlock { .. } | Cmd::Lock { .. } | Cmd::Which { .. }) => vault::use_vault(vault::resolve(v, false)?),
        _ => {
            vault::use_vault(vault::resolve(v, true)?);
            envs::set(envs::select(cli.environment.as_deref(), &vault::cwd()?)?);
        }
    }
    // the git vault's own machinery has nothing to work on in a vault kept in another store
    let repo_only = match &cli.cmd {
        Some(Cmd::Init { .. }) => Some("init"),
        Some(Cmd::Fingerprint) => Some("fingerprint"),
        Some(Cmd::History { .. }) => Some("history"),
        Some(Cmd::Restore { .. }) => Some("restore"),
        Some(Cmd::Git { .. }) => Some("git"),
        Some(Cmd::Sync { all: false, .. }) => Some("sync"),
        Some(Cmd::Trust { .. }) => Some("trust"),
        Some(Cmd::Verify) => Some("verify"),
        Some(Cmd::Resign { .. }) => Some("resign"),
        Some(Cmd::Deploy { .. }) => Some("deploy"),
        _ => None,
    };
    if let Some(what) = repo_only {
        backend::refuse(what)?;
    }
    match cli.cmd {
        None => ls(None),
        Some(Cmd::Init {
            remote,
            recipient,
            path,
            github,
            fingerprint,
        }) => init(remote, recipient, path, github, fingerprint),
        Some(Cmd::Fingerprint) => {
            println!("{}", store::fingerprint());
            if !store::pin_matches() {
                eprintln!("note: this differs from what you last trusted here; see `pazz trust`");
            }
            Ok(())
        }
        Some(Cmd::Unlock { ttl, all }) => {
            let ttl_d = parse_ttl(&ttl)?;
            let targets = if all { vault::all()? } else { vec![vault::current()] };
            for t in targets {
                if t.backend.is_some() {
                    eprintln!("{}: its store handles sign-in; nothing to unlock", t.name);
                    continue;
                }
                vault::use_vault(t);
                let id = store::load_identity()?;
                agent::unlock(&id, ttl_d)?;
                eprintln!("unlocked {} for {ttl}", vault::current().name);
            }
            Ok(())
        }
        Some(Cmd::Lock { all }) => {
            let targets = if all { vault::all()? } else { vec![vault::current()] };
            for t in targets {
                if t.backend.is_some() {
                    eprintln!(
                        "{}: nothing to lock; access goes with your sign-in to its store (revoke or log out there)",
                        t.name
                    );
                    continue;
                }
                vault::use_vault(t);
                let _ = agent::lock();
            }
            eprintln!("locked");
            Ok(())
        }
        Some(Cmd::Status) => status(),
        Some(Cmd::Needs) => needs::report(
            &runner::scope_entries(&store::scope_prefix(), "")?
                .into_iter()
                .map(|(k, _)| k)
                .collect::<Vec<_>>(),
        ),
        Some(Cmd::Doctor) => doctor::doctor(),
        Some(Cmd::Vault { cmd }) => vault_cmd(cmd),
        Some(Cmd::Bind { vault: name, path }) => {
            guard::require_human("bind")?;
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
            guard::require_human("unbind")?;
            let p = path.unwrap_or(std::env::current_dir()?).canonicalize()?;
            let mut cfg = vault::load()?;
            cfg.bind.retain(|b| std::path::Path::new(&b.path) != p);
            vault::save(&cfg)
        }
        Some(Cmd::Which { scope }) => {
            if scope {
                println!("{}", store::scope_prefix());
            } else {
                println!("{}", vault::current().name);
            }
            Ok(())
        }
        Some(Cmd::Scope { cmd }) => scope_cmd(cmd),
        Some(Cmd::Env { cmd }) => admin::env_cmd(cmd),
        Some(Cmd::Ls { path }) => ls(path),
        Some(Cmd::Show { name, clip }) => show(&name, clip),
        Some(Cmd::Find { pattern }) => {
            manifest::load()?;
            for s in store::all_secrets("")
                .into_iter()
                .filter(|s| !guard::agent_session() || store::is_visible(s))
                .filter(|s| store::matches(s, &pattern))
            {
                println!("{}{}", guard::clean(&s), describe(&s));
            }
            Ok(())
        }
        Some(Cmd::Grep { pattern }) => {
            guard::require_reveal("grep")?;
            let p = pattern.to_lowercase();
            for s in store::all_secrets("") {
                let pt = store::read(&s)?;
                for line in String::from_utf8_lossy(&pt)
                    .lines()
                    .filter(|l| l.to_lowercase().contains(&p))
                {
                    println!("{s}: {line}");
                }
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
        }) => insert(&name, multiline, echo, force, &keyword, description),
        Some(Cmd::Tag {
            name,
            keywords,
            description,
            remove,
            hosts,
            expires,
            exposed,
        }) => tag(&name, &keywords, description, remove, &hosts, expires, exposed),
        Some(Cmd::Info { name }) => {
            let p = scoped(store::resolve_any(&name)?)?;
            println!("{}{}", guard::clean(&p), describe(&p));
            // the same name in other environments, so an agent can see what exists without guessing
            let leaf = p.rsplit('/').next().unwrap_or(&p);
            let base = p
                .split('/')
                .filter(|c| !c.starts_with('@'))
                .collect::<Vec<_>>()
                .join("/");
            for other in store::all_secrets("").into_iter().filter(|o| {
                *o != p
                    && o.ends_with(&format!("/{leaf}"))
                    && o.split('/')
                        .filter(|c| !c.starts_with('@'))
                        .collect::<Vec<_>>()
                        .join("/")
                        == base
            }) {
                println!("  also: {}", guard::clean(&other));
            }
            Ok(())
        }
        Some(Cmd::Import { files, force, dry_run }) => dotenv::import(&default_env_file(files), force, dry_run),
        Some(Cmd::Request {
            name,
            force,
            keyword,
            description,
        }) => ops::request(&name, force, &keyword, description),
        Some(Cmd::Scan { paths, staged, agents }) => scan::scan(scan::Opts { paths, staged, agents }),
        Some(Cmd::History { name }) => admin::history(&name),
        Some(Cmd::Restore { name, commit }) => admin::restore(&name, &commit),
        Some(Cmd::Log { lines }) => admin::log(lines),
        Some(Cmd::Edit { name }) => edit(&name),
        Some(Cmd::Generate {
            name,
            length,
            no_symbols,
            clip,
            in_place,
            force,
            quiet,
            keyword,
            description,
        }) => generate(
            &name,
            length.unwrap_or(25),
            no_symbols,
            clip,
            in_place,
            force,
            quiet,
            &keyword,
            description,
        ),
        Some(Cmd::Rm { name, recursive, force }) => rm(&name, recursive, force),
        Some(Cmd::Mv { from, to, force }) => transfer(&from, &to, true, force),
        Some(Cmd::Cp { from, to, force }) => transfer(&from, &to, false, force),
        Some(Cmd::Git { args }) => {
            let a: Vec<&str> = args.iter().map(String::as_str).collect();
            if !store::git(&a)? {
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
                unsafe { std::env::set_var("GIT_TERMINAL_PROMPT", "0") };
                #[cfg(unix)]
                autosync::trim_log();
                eprintln!("[pazz autosync] {}", admin::now_utc());
                if prefer.is_some() {
                    anyhow::bail!("--prefer needs you");
                }
            }
            sync(all, prefer)
        }
        #[cfg(unix)]
        Some(Cmd::Autosync { cmd }) => match cmd {
            AutosyncCmd::On { every } => autosync::on(every),
            AutosyncCmd::Off => autosync::off(),
            AutosyncCmd::Status => autosync::status(),
        },
        #[cfg(not(unix))]
        Some(Cmd::Autosync { .. }) => anyhow::bail!("autosync needs macOS or Linux"),
        Some(Cmd::Trust { yes }) => {
            guard::require_human("trust")?;
            let diff = store::trust_diff();
            if diff.is_empty() && store::pin_matches() {
                eprintln!("nothing changed since you last trusted this vault");
                return Ok(());
            }
            println!("Changes to who can read or sign vault {}:", vault::current().name);
            for l in &diff {
                println!("  {l}");
            }
            if !yes && !ops::confirm("Trust these changes?")? {
                anyhow::bail!("not trusted (review, then run `pazz trust` in a terminal or with --yes)");
            }
            store::set_pin()?;
            eprintln!("trusted");
            Ok(())
        }
        Some(Cmd::Verify) => admin::verify(),
        Some(Cmd::Resign { yes }) => {
            guard::require_human("resign")?;
            // resign re-pins the trust files below: changes to them go through `pazz trust`
            store::check_pin()?;
            // resign vouches for whatever is on disk: show exactly what that adds
            let problems = manifest::load().map(|m| manifest::audit(&m)).unwrap_or_else(|_| {
                store::disk_entries("")
                    .into_iter()
                    .map(|p| format!("{p}: not covered by a valid manifest"))
                    .collect()
            });
            for p in &problems {
                println!("  {}", guard::clean(p));
            }
            let q = format!(
                "Sign {} entries of vault {} as they are on disk now?",
                store::disk_entries("").len(),
                vault::current().name
            );
            if !yes && !ops::confirm(&q)? {
                anyhow::bail!("not signed");
            }
            let own = store::own_signer()?;
            let f = store::store_dir().join(store::SIGNERS);
            let cur = std::fs::read_to_string(&f).unwrap_or_default();
            if !cur.lines().any(|l| l.trim() == own) {
                let sep = if cur.is_empty() || cur.ends_with('\n') {
                    ""
                } else {
                    "\n"
                };
                store::write_private(&f, (cur + sep + &own + "\n").as_bytes())?;
            }
            store::set_pin()?;
            store::reseal_from_disk()?;
            store::commit("resign all secrets");
            eprintln!("signed every entry in vault {}", vault::current().name);
            Ok(())
        }
        Some(Cmd::Guard { target, user }) => match target {
            GuardTarget::Claude => guard::install_claude(user),
            GuardTarget::Codex => guard::install_codex(),
        },
        Some(Cmd::Hook) => guard::hook(),
        Some(Cmd::AgentDocs { write, dir }) => {
            if write {
                guard::write_agent_docs(&dir.unwrap_or(std::env::current_dir()?))
            } else {
                print!("{}", guard::AGENT_DOC);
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
            session,
            lock_on_exit,
        }) => broker::serve(broker::Options {
            vault: cli.vault.clone(),
            users,
            allow,
            confirm: match (confirm, confirm_dialog) {
                (_, true) => broker::Confirm::Dialog,
                (true, _) => broker::Confirm::Terminal,
                _ => broker::Confirm::Off,
            },
            allow_protected,
            include_parents,
            allow_env,
            socket,
            no_hosted,
            session,
            lock_on_exit,
        }),
        #[cfg(unix)]
        Some(Cmd::Claude {
            allow_env,
            allow_protected,
            confirm,
            args,
        }) => launch::run(launch::Kind::Claude, &allow_env, &allow_protected, confirm, &args),
        #[cfg(unix)]
        Some(Cmd::Codex {
            allow_env,
            allow_protected,
            confirm,
            args,
        }) => launch::run(launch::Kind::Codex, &allow_env, &allow_protected, confirm, &args),
        #[cfg(not(unix))]
        Some(Cmd::Claude { .. } | Cmd::Codex { .. }) => anyhow::bail!("sandboxed agents need macOS or Linux"),
        #[cfg(unix)]
        Some(Cmd::Container {
            name,
            allow_env,
            wait,
            background,
            confirm,
            allow_protected,
            lock_on_exit,
        }) => container::connect(container::Options {
            name,
            allow_env,
            wait,
            background,
            confirm,
            allow_protected,
            lock_on_exit,
        }),
        #[cfg(not(unix))]
        Some(Cmd::Container { .. }) => anyhow::bail!("on Windows, run pazz in WSL2 (see docs/dev-containers.md)"),
        Some(Cmd::Relay { .. }) => anyhow::bail!("the relay runs only inside a Linux container"),
        #[cfg(unix)]
        Some(Cmd::Deploy { cmd }) => match cmd {
            DeployCmd::Add { name, path, out, days } => deploy::add(&name, &path, out, days),
            DeployCmd::Ls => deploy::ls(),
            DeployCmd::Rm { name } => deploy::rm(&name),
            DeployCmd::Serve { .. } | DeployCmd::Run { .. } => unreachable!("handled before vault selection"),
        },
        #[cfg(not(unix))]
        Some(Cmd::Deploy { .. }) => anyhow::bail!("deployments need Linux or macOS"),
        #[cfg(not(unix))]
        Some(Cmd::Broker { .. }) => anyhow::bail!("the broker is only available on macOS and Linux"),
        Some(Cmd::Run { no_mask, only, cmd }) => run_with_secrets(&cmd, !no_mask, &only),
        Some(Cmd::Completions { shell }) => {
            clap_complete::generate(shell, &mut Cli::command(), "pazz", &mut std::io::stdout());
            Ok(())
        }
        Some(Cmd::AgentServe { ttl, vault: name }) => {
            vault::use_vault(vault::by_name(&name)?);
            agent::serve(Duration::from_secs(ttl))
        }
        Some(Cmd::ClipHold { secs }) => clip_hold(secs),
    }
}
