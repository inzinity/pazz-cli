//! `pazz scope` and `pazz env`: scope names and environment groups in your config.
use crate::cli::{EnvCmd, ScopeCmd};
use crate::ctx::Ctx;
use crate::{envs, store, vault};
use anyhow::{Result, bail};

pub fn scope_cmd(cmd: ScopeCmd) -> Result<()> {
    let mut cfg = vault::load()?;
    match cmd {
        ScopeCmd::Ls => {
            for a in &cfg.scope {
                println!("{} -> {}", a.path, a.name);
            }
            return Ok(());
        }
        ScopeCmd::Set { name, path } => {
            store::check_scope_name(&name)?;
            let p = path.unwrap_or(std::env::current_dir()?).canonicalize()?;
            cfg.scope.retain(|a| std::path::Path::new(&a.path) != p);
            cfg.scope.push(vault::ScopeAlias {
                path: p.to_string_lossy().into(),
                name,
            });
        }
        ScopeCmd::Unset { path } => {
            let p = path.unwrap_or(std::env::current_dir()?).canonicalize()?;
            cfg.scope.retain(|a| std::path::Path::new(&a.path) != p);
        }
    }
    vault::save(&cfg)
}

/// `--team` changes the vault's own list, which only a git vault keeps.
fn team_vault() -> Result<Ctx> {
    let cx = Ctx::new(vault::resolve(None, false)?, None);
    if store::on_backend(&cx) {
        bail!(
            "vault {} is in another store, which keeps no pazz policy; protect it on this machine (without --team)",
            cx.vault.name
        );
    }
    Ok(cx)
}

pub fn env_cmd(cmd: EnvCmd) -> Result<()> {
    let mut cfg = vault::load()?;
    let here = |p: Option<std::path::PathBuf>| -> Result<std::path::PathBuf> {
        Ok(p.unwrap_or(std::env::current_dir()?).canonicalize()?)
    };
    match cmd {
        EnvCmd::Ls => {
            for d in &cfg.envdefault {
                println!("default {} -> {}", d.path, d.env);
            }
            println!("protected on this machine: {}", envs::protected(&cfg, None)?.join(", "));
            if let Ok(v) = vault::resolve(None, false) {
                let cx = &Ctx::new(v, None);
                if !store::on_backend(cx) {
                    let team = store::vault_protected(cx)?;
                    if team.is_empty() {
                        println!(
                            "protected for everyone using vault {}: none (`pazz env protect <env> --team`)",
                            cx.vault.name
                        );
                    } else {
                        println!(
                            "protected for everyone using vault {}: {}",
                            cx.vault.name,
                            team.join(", ")
                        );
                    }
                }
                // the protected lists above still matter when the vault's entries can't be listed
                match store::all_secrets(cx, "") {
                    Ok(all) => {
                        let mut seen: Vec<&str> = Vec::new();
                        for p in &all {
                            if let Some(e) = pazz_core::env_of(p)
                                && !seen.contains(&e)
                            {
                                seen.push(e);
                            }
                        }
                        println!("in vault {}: {}", cx.vault.name, seen.join(", "));
                    }
                    Err(e) => println!("in vault {}: can't list ({e:#})", cx.vault.name),
                }
            }
            return Ok(());
        }
        EnvCmd::Set { env, path } => {
            pazz_core::check_env(&env)?;
            let p = here(path)?;
            cfg.envdefault.retain(|d| std::path::Path::new(&d.path) != p);
            cfg.envdefault.push(vault::EnvDefault {
                path: p.to_string_lossy().into(),
                env,
            });
        }
        EnvCmd::Unset { path } => {
            let p = here(path)?;
            cfg.envdefault.retain(|d| std::path::Path::new(&d.path) != p);
        }
        EnvCmd::Protect { env, team: true } => {
            pazz_core::check_env(&env)?;
            let cx = &team_vault()?;
            let mut list = store::vault_protected(cx)?;
            if !list.contains(&env) {
                list.push(env.clone());
            }
            store::set_vault_protected(&cx.age, &list)?;
            store::commit(&cx.age, &format!("protect {env} for everyone"));
            eprintln!(
                "{env} is protected for everyone using vault {}; push it with `pazz sync`",
                cx.vault.name
            );
            return Ok(());
        }
        EnvCmd::Unprotect { env, team: true } => {
            let cx = &team_vault()?;
            let mut list = store::vault_protected(cx)?;
            list.retain(|e| *e != env);
            store::set_vault_protected(&cx.age, &list)?;
            store::commit(&cx.age, &format!("unprotect {env} for everyone"));
            eprintln!(
                "{env} is no longer protected by vault {}'s policy; teammates review the change with `pazz trust` at their next sync",
                cx.vault.name
            );
            return Ok(());
        }
        EnvCmd::Protect { env, .. } => {
            pazz_core::check_env(&env)?;
            let mut list = envs::protected(&cfg, None)?;
            if !list.contains(&env) {
                list.push(env);
            }
            cfg.protected_envs = Some(list);
        }
        EnvCmd::Unprotect { env, .. } => {
            // the vault resolved here also adds its own list below
            let cx = vault::resolve(None, false).ok().map(|v| Ctx::new(v, None));
            if let Some(cx) = &cx
                && store::vault_protected(cx)?.contains(&env)
            {
                bail!(
                    "{env} is protected for everyone using vault {} (its .pazz-protected); `pazz env unprotect {env} --team` changes that, and teammates review it",
                    cx.vault.name
                );
            }
            let mut list = envs::protected(&cfg, cx.as_ref())?;
            list.retain(|e| *e != env);
            cfg.protected_envs = Some(list);
        }
    }
    vault::save(&cfg)
}
