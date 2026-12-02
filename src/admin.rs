use crate::cli::{EnvCmd, ScopeCmd, Side, VaultCmd};
use crate::ctx::Ctx;
use crate::{agent, envs, store, vault};
use age::secrecy::ExposeSecret;
use anyhow::{Context, Result, bail};
use pazz_store_age::{crypto, manifest};
use std::process::Command;
use std::time::Duration;

pub fn select_for_init(v: Option<&str>) -> Result<vault::Vault> {
    match v {
        Some(n) if n != vault::DEFAULT || !vault::load()?.vaults.is_empty() => {
            vault::register(n, vault::VaultCfg::default())?;
            vault::by_name(n)
        }
        _ => vault::resolve(v, false),
    }
}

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

pub fn status() -> Result<()> {
    let vaults = vault::all()?;
    let multi = vaults.len() > 1;
    let here = vault::resolve(None, false).ok().map(|v| v.name);
    for v in vaults {
        let name = v.name.clone();
        let backend = v.backend.is_some();
        let cx = &Ctx::new(v, None);
        let state = match agent::remaining(&cx.vault) {
            _ if backend => "signs in through its store".to_string(),
            Some(d) => format!("unlocked ({}m left)", d.as_secs() / 60),
            None => "locked".to_string(),
        };
        if multi {
            let mark = if here.as_deref() == Some(&name) {
                "  <- this directory"
            } else {
                ""
            };
            println!("{name}: {state}{mark}");
        } else {
            println!("{state}");
        }
        if !backend
            && let Some(w) = store::manifest(cx)
                .ok()
                .as_ref()
                .and_then(|m| manifest::expiry_warning(&cx.age, m))
        {
            eprintln!("warning: {w}");
        }
    }
    let files = crate::settings::dotenv_files(&vault::project_of(&vault::cwd()?));
    if !files.is_empty() {
        eprintln!(
            "warning: {} here hold values in plain text; `pazz import` moves the secrets into the vault and `pazz set` keeps settings in pazz.toml, then delete them",
            files.join(", ")
        );
    }
    Ok(())
}

/// The variables a helper gets beyond the base list: `wanted`, and what it declares it reads
/// (`hello`'s `env` and `private_env`, asked with `wanted` only). None for the built-in client,
/// which runs inside pazz.
fn helper_env(name: &str, b: &pazz_store_helper::Backend, wanted: Vec<String>) -> Result<Vec<String>> {
    if let Some(v) = wanted.iter().find(|v| v.starts_with("PAZZ_")) {
        bail!("{v}: pazz's own variables never reach a helper");
    }
    if b.command == "vault" {
        return Ok(Vec::new());
    }
    let asking = pazz_store_helper::Backend {
        env: wanted.clone(),
        ..b.clone()
    };
    let caps = pazz_store_helper::hello(name, &asking, &crate::agents::markers())?;
    let mut all: Vec<String> = wanted.into_iter().chain(caps.env).chain(caps.private_env).collect();
    all.sort();
    all.dedup();
    Ok(all)
}

fn passed_env(env: &[String]) -> String {
    if env.is_empty() {
        "it gets only the base environment (PATH, HOME, locale, proxies, ...); add more with `pazz vault pin NAME --pass-env VAR`".into()
    } else {
        format!("it gets the base environment and {}", env.join(", "))
    }
}

pub fn vault_cmd(cmd: VaultCmd) -> Result<()> {
    match cmd {
        VaultCmd::Add {
            name,
            path,
            backend,
            backend_args,
            pass_env,
        } => {
            vault::validate_name(&name)?;
            if vault::load()?.vaults.contains_key(&name) {
                bail!("vault {name} already exists");
            }
            let mut backend = backend
                .map(|c| pazz_store_helper::resolve_command(&c))
                .transpose()?
                .map(|command| {
                    anyhow::Ok(pazz_store_helper::Backend {
                        sha256: (command != "vault")
                            .then(|| pazz_store_helper::sha256(&command))
                            .transpose()?,
                        command,
                        args: backend_args,
                        env: Vec::new(),
                    })
                })
                .transpose()?;
            if let Some(b) = &mut backend {
                b.env = helper_env(&name, b, pass_env)?;
                // reach the store once now, so a wrong address or a missing sign-in shows here
                let cx = &Ctx::new(
                    vault::build(
                        &name,
                        &vault::VaultCfg {
                            path: None,
                            backend: Some(b.clone()),
                        },
                    ),
                    None,
                );
                let caps = crate::store::guarded(cx).caps()?;
                let n = crate::store::guarded(cx).names()?.len();
                let third_party = (b.command != "vault").then(|| b.command.clone());
                let b_env = b.env.clone();
                vault::register(&name, vault::VaultCfg { path: None, backend })?;
                eprintln!(
                    "registered {name}: {n} secrets in its store, {}{}; bind a directory with `pazz bind {name} <dir>`",
                    if caps.write { "read-write" } else { "read-only" },
                    if caps.meta { ", with metadata" } else { "" }
                );
                if let Some(helper) = third_party {
                    eprintln!(
                        "note: {helper} sees every value and the metadata of {name}; it runs only while its sha256 matches the pin"
                    );
                    eprintln!("{}", passed_env(&b_env));
                }
            } else {
                vault::register(&name, vault::VaultCfg { path, backend: None })?;
                eprintln!("registered {name}; create it with `pazz init --vault {name}`");
            }
        }
        VaultCmd::Pin { name, pass_env } => {
            let mut cfg = vault::load()?;
            let b = cfg
                .vaults
                .get_mut(&name)
                .with_context(|| format!("unknown vault {name}"))?
                .backend
                .as_mut()
                .filter(|b| b.command != "vault")
                .with_context(|| format!("vault {name} has no backend helper to pin"))?;
            let h = pazz_store_helper::sha256(&b.command)?;
            b.sha256 = Some(h.clone());
            let wanted = b.env.iter().cloned().chain(pass_env).collect();
            b.env = helper_env(&name, b, wanted)?;
            let msg = format!(
                "pinned {name}'s backend helper {} (sha256 {h})\n{}",
                b.command,
                passed_env(&b.env)
            );
            vault::save(&cfg)?;
            eprintln!("{msg}");
        }
        VaultCmd::Ls => {
            let cfg = vault::load()?;
            for v in vault::all()? {
                match &v.backend {
                    Some(b) => println!("{}  backend {} {}", v.name, b.command, b.args.join(" ")),
                    None => println!("{}  {}", v.name, v.store.display()),
                }
                for b in cfg.bind.iter().filter(|b| b.vault == v.name) {
                    println!("  bound: {}", b.path);
                }
            }
        }
        VaultCmd::Rm { name } => {
            let mut cfg = vault::load()?;
            if cfg.vaults.remove(&name).is_none() {
                bail!("unknown vault {name}");
            }
            cfg.bind.retain(|b| b.vault != name);
            vault::save(&cfg)?;
            eprintln!("forgot {name}; its repo and identity files were left in place");
        }
    }
    Ok(())
}

pub fn parse_ttl(s: &str) -> Result<Duration> {
    let (n, unit) = s.split_at(s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len()));
    let n: u64 = n.parse().context("bad ttl")?;
    let mult = match unit {
        "" | "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86400,
        _ => bail!("bad ttl unit"),
    };
    Ok(Duration::from_secs(n * mult))
}

pub fn init(
    cx: &Ctx,
    remote: Option<String>,
    recipients: Vec<String>,
    path: Option<String>,
    github: Option<Option<String>>,
    fingerprint: Option<String>,
) -> Result<()> {
    let dir = store::store_dir(cx);
    if let Some(url) = remote {
        // git would create it 0755, and the wrapped key in it 0644
        vault::create_private_dir(&dir)?;
        // checked out only once git is told not to convert line endings (see keep_bytes_exact)
        let ok = Command::new("git")
            .args(["clone", "--no-checkout", "--"])
            .arg(&url)
            .arg(&dir)
            .status()?
            .success();
        if !ok {
            let _ = std::fs::remove_dir(&dir);
            bail!("clone failed");
        }
        // anything that fails from here leaves nothing behind, so the clone can simply be retried
        let set_up = || -> Result<()> {
            store::keep_bytes_exact(&cx.age)?;
            if !store::git(&cx.age, &["reset", "-q", "--hard"])? {
                bail!("the remote has no vault to check out");
            }
            // whoever can push to the remote could add their own signer before this machine ever saw
            // the vault; the fingerprint from a machine you trust settles who is meant to be there
            let found = store::fingerprint(&cx.age);
            match &fingerprint {
                Some(want) if !store::fingerprint_matches(&cx.age, want) => {
                    bail!(
                        "this vault's signers and readers don't match the fingerprint you gave (it has {found}); not using it. Check `pazz trust fingerprint` on your other machine, and who can push to the remote"
                    );
                }
                Some(_) => eprintln!("fingerprint matches: {found}"),
                None => eprintln!(
                    "fingerprint {found}: compare it with `pazz trust fingerprint` on a machine you trust (or clone with --fingerprint)"
                ),
            }
            let wrapped = store::read_capped(&cx.age, &dir.join(store::STORE_IDENTITY), store::TRUST_CAP)
                .context("remote store has no identity")?;
            let idp = store::identity_path(&cx.vault);
            vault::create_private_dir(idp.parent().unwrap())?;
            store::write_private(&idp, &wrapped)?;
            let public = store::read_capped(&cx.age, &dir.join(store::STORE_PUBKEY), store::TRUST_CAP)
                .context("remote store has no public key")?;
            store::write_private(&store::pubkey_path(&cx.vault), &public)?;
            // trust on first use: whoever is in the cloned signer/recipient lists now, and the manifest they signed
            store::set_pin(&cx.age)?;
            store::git_setup(&cx.age)?;
            let m = store::manifest(cx)?;
            let problems = manifest::audit(&cx.age, &m);
            if !problems.is_empty() {
                bail!(
                    "cloned vault is inconsistent with its signed manifest:\n{}",
                    problems.join("\n")
                );
            }
            manifest::ack(&cx.age, &m.clock)?;
            Ok(())
        };
        if let Err(e) = set_up() {
            let _ = std::fs::remove_dir_all(&dir);
            let _ = std::fs::remove_file(store::identity_path(&cx.vault));
            let _ = std::fs::remove_file(store::pubkey_path(&cx.vault));
            return Err(e);
        }
        eprintln!("store cloned; run `pazz unlock`");
        return Ok(());
    }

    if let Some(sub) = path {
        if recipients.is_empty() {
            bail!("-p requires --recipient");
        }
        let sub = store::target_without_env(&sub)?;
        store::check_pin(cx)?;
        // always keep our own key so re-encrypting can't lock us out
        let own = std::fs::read_to_string(store::pubkey_path(&cx.vault)).context("no identity; run `pazz init`")?;
        let mut all = vec![crypto::parse_recipient(&own)?.to_string()];
        for r in &recipients {
            let r = crypto::parse_recipient(r)?.to_string();
            if !all.contains(&r) {
                all.push(r);
            }
        }
        // deployments of this folder keep their access; `pazz deploy rm` revokes them
        store::set_folder_recipients(
            cx,
            &sub,
            &(all.join("\n") + "\n" + &store::own_deploy_lines(&cx.age, &sub)),
        )?;
        store::commit(&cx.age, &format!("set recipients for {sub}"));
        return Ok(());
    }

    let idp = store::identity_path(&cx.vault);
    if idp.exists() {
        bail!("identity already exists at {}", idp.display());
    }
    for r in &recipients {
        crypto::parse_recipient(r)?;
    }
    let id = age::x25519::Identity::generate();
    let pass = store::prompt_passphrase("New passphrase: ")?;
    if pass.expose_secret().chars().count() < 12 {
        eprintln!(
            "warning: the wrapped key is stored in your repo, so a short passphrase can be brute-forced offline; use 12+ characters"
        );
    }
    if store::prompt_passphrase("Repeat passphrase: ")?.expose_secret() != pass.expose_secret() {
        bail!("passphrases differ");
    }
    let wrapped = crypto::wrap_identity(&id, pass)?;
    vault::create_private_dir(idp.parent().unwrap())?;
    store::write_private(&idp, &wrapped)?;
    vault::create_private_dir(&dir)?;
    store::write_private(&dir.join(store::STORE_IDENTITY), &wrapped)?;
    let public = id.to_public().to_string();
    store::write_private(&dir.join(store::STORE_PUBKEY), public.as_bytes())?;
    store::write_private(&store::pubkey_path(&cx.vault), public.as_bytes())?;
    let mut recips = vec![public];
    recips.extend(recipients);
    store::write_private(&dir.join(store::RECIPIENTS), (recips.join("\n") + "\n").as_bytes())?;
    store::write_private(
        &dir.join(store::SIGNERS),
        (crypto::signer_public(&id) + "\n").as_bytes(),
    )?;
    // production is kept from agents for everyone who will use this vault, not only on this machine
    store::write_private(
        &dir.join(store::PROTECTED),
        (pazz_core::envs::defaults().join("\n") + "\n").as_bytes(),
    )?;
    if !dir.join(".git").exists() {
        store::git(&cx.age, &["init", "-q", "-b", "main"])?;
    }
    store::set_pin(&cx.age)?;
    store::cache_identity(&cx.vault, &id);
    store::git_setup(&cx.age)?;
    manifest::store_sealed(&cx.age, manifest::seal(&cx.age, manifest::Manifest::default())?)?;
    store::commit(&cx.age, "init pazz store");
    if let Some(repo) = github {
        // one repo per vault, named for it so several can share an account or organisation
        let repo = repo.unwrap_or_else(|| format!("pazz-{}", cx.vault.name));
        let ok = Command::new("gh")
            .args(["repo", "create", &repo, "--private", "--source"])
            .arg(&dir)
            .args(["--remote", "origin", "--push"])
            .status()?
            .success();
        if !ok {
            bail!("gh repo create failed");
        }
    }
    eprintln!("store ready at {}", dir.display());
    Ok(())
}

/// `YYYY-MM-DD HH:MM UTC`, for logs.
pub fn now_utc() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!(
        "{} {:02}:{:02} UTC",
        pazz_core::date_string((secs / 86400) as i64),
        secs % 86400 / 3600,
        secs % 3600 / 60
    )
}

/// `cx`: the selected vault, synced alone without `all`.
pub fn sync(cx: Option<&Ctx>, all: bool, prefer: Option<Side>) -> Result<()> {
    let env = cx.and_then(|c| c.env.clone());
    let targets = match cx {
        Some(cx) if !all => vec![cx.vault.clone()],
        _ => vault::all()?,
    };
    let mut failed = Vec::new();
    for t in targets {
        let name = t.name.clone();
        if t.backend.is_some() {
            // its store keeps every machine current by itself
            continue;
        }
        let cx = &Ctx::new(t, env.clone());
        if !store::store_dir(cx).join(".git").exists() {
            eprintln!("{name}: not a git repository; nothing to sync");
            if !all {
                failed.push(name);
            }
            continue;
        }
        // a vault kept on this machine only has nothing to sync with; `--all` (autosync) passes it by
        if all && git_out(cx, &["remote"]).is_ok_and(|r| r.trim().is_empty()) {
            continue;
        }
        if let Err(e) = sync_one(cx, prefer) {
            eprintln!("{name}: {e:#}");
            failed.push(name);
        } else if all {
            eprintln!("{name}: synced");
        }
    }
    if !failed.is_empty() {
        bail!("sync failed for: {}", failed.join(", "));
    }
    Ok(())
}

pub(crate) fn git_out(cx: &Ctx, args: &[&str]) -> Result<String> {
    let o = Command::new("git")
        .arg("-C")
        .arg(store::store_dir(cx))
        .args(args)
        .output()?;
    if !o.status.success() {
        bail!("git {}: {}", args.join(" "), String::from_utf8_lossy(&o.stderr).trim());
    }
    Ok(String::from_utf8_lossy(&o.stdout).into_owned())
}

fn git_bytes(cx: &Ctx, args: &[&str]) -> Result<Vec<u8>> {
    let o = Command::new("git")
        .arg("-C")
        .arg(store::store_dir(cx))
        .args(args)
        .output()?;
    if !o.status.success() {
        bail!("git {}: {}", args.join(" "), String::from_utf8_lossy(&o.stderr).trim());
    }
    Ok(o.stdout)
}

/// A file at a revision, if it has one; size-checked before reading, as the remote controls it.
fn git_blob(cx: &Ctx, spec: &str, cap: u64) -> Result<Option<Vec<u8>>> {
    let Ok(size) = git_out(cx, &["cat-file", "-s", spec]) else {
        return Ok(None);
    };
    if size.trim().parse::<u64>().unwrap_or(u64::MAX) > cap {
        bail!("{} is too large", pazz_core::clean(spec));
    }
    git_bytes(cx, &["show", spec]).map(Some)
}

fn entry_path(cx: &Ctx, name: &str) -> Result<String> {
    crate::ops::scoped(cx, store::resolve_any(cx, name).or_else(|_| store::target(cx, name))?)
}

/// Every change to one secret: commit, time and message (names only, never values).
pub fn history(cx: &Ctx, name: &str) -> Result<()> {
    let p = entry_path(cx, name)?;
    let log = git_out(
        cx,
        &[
            "log",
            "--format=%h  %ad  %s",
            "--date=format:%Y-%m-%d %H:%M",
            "--",
            &format!("{p}.age"),
        ],
    )?;
    if log.trim().is_empty() {
        bail!("no history for {}", pazz_core::clean(&p));
    }
    println!("{}", pazz_core::clean(&p));
    for l in log.lines() {
        println!("  {}", pazz_core::clean(l));
    }
    eprintln!(
        "restore a version: pazz history {} --restore <commit>",
        pazz_core::clean(name)
    );
    Ok(())
}

/// Puts back a secret's value as it was at `rev`. Only a version the vault's signers vouched for at
/// that commit is accepted, so history someone pushed in can't be restored into the vault.
pub fn restore(cx: &Ctx, name: &str, rev: &str) -> Result<()> {
    if rev.starts_with('-') || rev.contains(':') {
        bail!("not a commit: {}", pazz_core::clean(rev));
    }
    let p = entry_path(cx, name)?;
    let ct = git_blob(cx, &format!("{rev}:{p}.age"), pazz_store_age::MAX_SECRET_FILE)?
        .context("that commit has no such secret")?;
    let meta = git_blob(cx, &format!("{rev}:{p}.meta"), pazz_store_age::MAX_META_FILE)?.unwrap_or_default();
    let m = manifest_at(cx, rev)?.context("that commit has no signed manifest")?;
    if m.entries.get(&p) != Some(&manifest::entry_hash(&ct, &meta)) {
        bail!(
            "that version isn't covered by the vault's signature at {}; not restoring",
            pazz_core::clean(rev)
        );
    }
    let value = store::decrypt(&cx.vault, &ct)?;
    store::write(cx, &p, &value)?;
    store::commit(&cx.age, &format!("restore {p} from {rev}"));
    eprintln!(
        "restored {} as it was at {}",
        pazz_core::clean(&p),
        pazz_core::clean(rev)
    );
    Ok(())
}

/// The last lines of this vault's agent-session and container logs (names, never values).
pub fn log(cx: &Ctx, lines: usize) -> Result<()> {
    let dir = cx.vault.identity.with_file_name("");
    for f in ["broker.log", "container.log"] {
        let p = dir.join(f);
        let Ok(text) = std::fs::read_to_string(&p) else {
            continue;
        };
        println!("{}", p.display());
        let all: Vec<&str> = text.lines().collect();
        for l in &all[all.len().saturating_sub(lines)..] {
            println!("  {}", pazz_core::clean(l));
        }
    }
    Ok(())
}

/// The verified manifest at a git revision, if that revision has one. Size-checked before reading.
fn manifest_at(cx: &Ctx, rev: &str) -> Result<Option<manifest::Manifest>> {
    let path = |f: &str| format!("{rev}:{f}");
    let Ok(size) = git_out(cx, &["cat-file", "-s", &path(manifest::FILE)]) else {
        let tree = git_out(cx, &["ls-tree", "-r", "--name-only", rev])?;
        if tree.lines().any(|l| l.ends_with(".age") && !l.starts_with(".identity")) {
            bail!("revision {rev} has entries but no signed manifest (tampered remote?). Not syncing");
        }
        return Ok(None);
    };
    if size.trim().parse::<u64>().unwrap_or(u64::MAX) > 16 << 20 {
        bail!("manifest at {rev} is too large");
    }
    let json = git_out(cx, &["show", &path(manifest::FILE)])?;
    // a signature is ~100 bytes; anything larger isn't one, and isn't loaded
    let sig_size = git_out(cx, &["cat-file", "-s", &path(manifest::SIG)]).unwrap_or_default();
    let sig = if sig_size.trim().parse::<u64>().is_ok_and(|n| n <= 1024) {
        git_out(cx, &["show", &path(manifest::SIG)]).unwrap_or_default()
    } else {
        String::new()
    };
    manifest::parse_verified(&cx.age, json.as_bytes(), sig.as_bytes()).map(Some)
}

/// `-X ours/theirs` settles conflicting edits but not an edit against a delete: take the preferred
/// side for each such path and carry on. False when there is no side to prefer or it still stops.
fn settle_rebase(cx: &Ctx, prefer: Option<Side>) -> bool {
    // during a rebase stage 2 ("ours") is the remote, stage 3 ("theirs") the local commit
    let (stage, side) = match prefer {
        Some(Side::Local) => ("3", "--theirs"),
        Some(Side::Remote) => ("2", "--ours"),
        None => return false,
    };
    for _ in 0..1000 {
        let Ok(unmerged) = git_out(cx, &["ls-files", "-u", "-z"]) else {
            return false;
        };
        let mut paths: Vec<(String, bool)> = Vec::new();
        for rec in unmerged.split('\0').filter(|r| !r.is_empty()) {
            let Some((meta, path)) = rec.split_once('\t') else {
                return false;
            };
            let has = meta.split(' ').nth(2) == Some(stage);
            match paths.iter_mut().find(|(p, _)| p == path) {
                Some(e) => e.1 |= has,
                None => paths.push((path.to_string(), has)),
            }
        }
        for (p, keep) in &paths {
            let ok = if *keep {
                git_out(cx, &["checkout", side, "--", p]).and_then(|_| git_out(cx, &["add", "--", p]))
            } else {
                git_out(cx, &["rm", "-q", "--", p])
            };
            if ok.is_err() {
                return false;
            }
        }
        match git_out(cx, &["-c", "core.editor=true", "rebase", "--continue"]) {
            Ok(_) => return true,
            // the next replayed commit stopped too; nothing left to settle means a real failure
            Err(_) if !paths.is_empty() => continue,
            Err(_) => return false,
        }
    }
    false
}

pub fn sync_one(cx: &Ctx, prefer: Option<Side>) -> Result<()> {
    if git_out(cx, &["remote"])?.trim().is_empty() {
        bail!("no remote; add one with `pazz git remote add origin <url>`");
    }
    let _lock = store::vault_lock(&cx.age);
    store::git_setup(&cx.age)?;
    let local = store::manifest(cx)?;
    // a change whose commit failed earlier would block the rebase and then be reset away
    if store::pending_changes(&cx.age) {
        store::commit(&cx.age, "changes not committed earlier");
        if store::pending_changes(&cx.age) {
            bail!("the vault has changes git couldn't commit; see `pazz git status`, commit them, then sync");
        }
    }
    git_out(cx, &["fetch", "-q"])?;
    if git_out(cx, &["rev-parse", "--verify", "-q", "@{u}"]).is_err() {
        // first push of this vault
        git_out(cx, &["push", "-q", "-u", "origin", "HEAD"])?;
        return manifest::ack(&cx.age, &local.clock);
    }
    let remote = match manifest_at(cx, "@{u}")? {
        Some(r) => r,
        None if manifest::acked(&cx.age)?.is_empty() => manifest::Manifest::default(),
        None => bail!("the remote no longer has a signed manifest (tampered?). Not syncing"),
    };
    manifest::check_not_rolled_back(&cx.age, &remote)?;
    manifest::check_vault(&cx.age, &remote)?;
    let mb = git_out(cx, &["merge-base", "HEAD", "@{u}"]).context("local and remote history are unrelated")?;
    let base = manifest_at(cx, mb.trim())?.unwrap_or_default();
    let expected = match manifest::expected_after_sync(&base, &local, &remote) {
        Ok(e) => e,
        Err(conflicts) => match prefer {
            Some(side) => {
                let prefer_local = Some(side == Side::Local);
                manifest::merge3_with(&base.entries, &local.entries, &remote.entries, prefer_local).unwrap_or_default()
            }
            None => bail!(
                "the same secret changed differently on two machines: {}. Nothing was changed. Decide, then run `pazz sync --prefer local` or `--prefer remote`",
                conflicts
                    .iter()
                    .map(|p| pazz_core::clean(p))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        },
    };

    let before = git_out(cx, &["rev-parse", "HEAD"])?;
    let before = before.trim();
    // any failure after the pull puts the vault back exactly as it was
    let restore = |why: anyhow::Error| -> anyhow::Error {
        let _ = git_out(cx, &["rebase", "--abort"]);
        let _ = git_out(cx, &["reset", "-q", "--hard", before]);
        manifest::invalidate(&cx.age);
        why
    };
    // during a rebase "ours" is the remote side and "theirs" the local commits being replayed
    let strategy = match prefer {
        Some(Side::Local) => vec!["-X", "theirs"],
        Some(Side::Remote) => vec!["-X", "ours"],
        None => vec![],
    };
    let mut rebase = vec!["rebase", "-q"];
    rebase.extend(strategy);
    rebase.push("@{u}");
    if git_out(cx, &rebase).is_err() && !settle_rebase(cx, prefer) {
        let files = git_out(cx, &["diff", "--name-only", "--diff-filter=U"]).unwrap_or_default();
        return Err(restore(anyhow::anyhow!(
            "pull conflicted (the same secret changed on two machines); nothing was changed. Conflicting files:\n{}",
            pazz_core::clean(files.trim())
        )));
    }
    manifest::invalidate(&cx.age);
    if !store::pin_matches(cx) {
        return Err(restore(anyhow::anyhow!(
            "the remote changes who can read or sign this vault (or its .gitattributes). Nothing was changed. Review with `pazz git log -p @{{u}}`, then `pazz trust` if expected"
        )));
    }
    // the pin doesn't cover the wrapped key, and the merge below would sign whatever is on disk:
    // each trust file must be as one side signed it, and absent only if one side signed it absent
    let signed: Vec<_> = [&local.trust, &remote.trust].into_iter().flatten().collect();
    let trust_now = store::trust_map(&cx.age);
    if !signed.is_empty()
        && let Some(k) = trust_now
            .keys()
            .chain(signed.iter().flat_map(|t| t.keys()))
            .find(|k| !signed.iter().any(|t| t.get(*k) == trust_now.get(*k)))
    {
        return Err(restore(anyhow::anyhow!(
            "the remote changes {} without the vault's signature. Nothing was changed",
            pazz_core::clean(k)
        )));
    }
    let mut disk = std::collections::BTreeMap::new();
    for p in store::disk_entries(cx, "")? {
        let h = store::entry_hash_on_disk(&cx.age, &p).map_err(restore)?;
        disk.insert(p, h);
    }
    if disk != expected {
        let mut diff: Vec<String> = Vec::new();
        for k in disk
            .keys()
            .chain(expected.keys())
            .collect::<std::collections::BTreeSet<_>>()
        {
            if disk.get(k) != expected.get(k) {
                diff.push(pazz_core::clean(k));
            }
        }
        return Err(restore(anyhow::anyhow!(
            "the remote's files don't match what the signed manifests allow ({}): tampering, rollback or deletion. Nothing was changed",
            diff.join(", ")
        )));
    }
    let on_disk = store::manifest(cx).ok();
    let current = on_disk.as_ref().is_some_and(|m| {
        m.entries == expected && manifest::covers(&m.clock, &manifest::merge_clocks(&local.clock, &remote.clock))
    });
    // keeps the vault fresh for deployments with no one re-signing by hand: autosync runs this.
    // Only with the key at hand, so a locked machine still syncs
    let renew = on_disk.as_ref().is_none_or(manifest::needs_renewal) && agent::is_unlocked(&cx.vault);
    if !current || renew {
        let merged = manifest::Manifest {
            clock: manifest::merge_clocks(&local.clock, &remote.clock),
            entries: expected,
            vault: remote.vault.clone().or(local.vault.clone()),
            // a window set on one side is a change like an entry: the side that moved on keeps it
            window: if manifest::covers(&remote.clock, &local.clock) {
                remote.window.or(local.window)
            } else {
                local.window.or(remote.window)
            },
            ..Default::default()
        };
        manifest::invalidate(&cx.age);
        manifest::seal(&cx.age, merged)
            .and_then(|s| manifest::store_sealed(&cx.age, s))
            .map_err(restore)?;
        store::commit(&cx.age, "merge vault manifest");
    }
    manifest::ack(&cx.age, &remote.clock)?;
    git_out(cx, &["push", "-q"])?;
    let now = store::manifest(cx)?;
    manifest::ack(&cx.age, &now.clock)?;
    report_incoming(cx, &local.entries, &now.entries);
    if let Some(w) = manifest::expiry_warning(&cx.age, &now) {
        eprintln!("[pazz] {w}");
    }
    Ok(())
}

/// What a sync brought in from other machines (or agents on them): names, never values.
fn report_incoming(
    cx: &Ctx,
    before: &std::collections::BTreeMap<String, String>,
    after: &std::collections::BTreeMap<String, String>,
) {
    let mut lines = Vec::new();
    for (p, h) in after {
        match before.get(p) {
            None => lines.push(format!("  + {}", pazz_core::clean(p))),
            Some(old) if old != h => lines.push(format!("  ~ {}", pazz_core::clean(p))),
            _ => {}
        }
    }
    for p in before.keys().filter(|p| !after.contains_key(*p)) {
        lines.push(format!("  - {}", pazz_core::clean(p)));
    }
    if lines.is_empty() {
        return;
    }
    eprintln!(
        "[pazz] {}: {} from other machines (added +, changed ~, removed -)",
        cx.vault.name,
        lines.len()
    );
    for l in lines {
        eprintln!("{l}");
    }
    eprintln!(
        "  `pazz history <name>` lists its changes, and `pazz history <name> --restore <commit>` puts a version back"
    );
}

pub fn verify(cx: &Ctx) -> Result<()> {
    let (m, mut problems) = match store::manifest(cx) {
        Ok(m) => (m, Vec::new()),
        Err(e) => (manifest::Manifest::default(), vec![format!("manifest: {e:#}")]),
    };
    problems.extend(manifest::audit(&cx.age, &m));
    for p in &problems {
        println!("{}", pazz_core::clean(p));
    }
    if !problems.is_empty() {
        bail!("{} problem(s) in vault {}", problems.len(), cx.vault.name);
    }
    eprintln!(
        "vault {}: {} entries, all signed and present",
        cx.vault.name,
        m.entries.len()
    );
    Ok(())
}

pub fn trust(cx: &Ctx, yes: bool) -> Result<()> {
    let diff = store::trust_diff(&cx.age);
    let changed = !diff.is_empty() || !store::pin_matches(cx);
    if changed {
        println!("Changes to who can read or sign vault {}:", cx.vault.name);
        for l in &diff {
            println!("  {l}");
        }
        if !yes && !crate::ops::confirm("Trust these changes?")? {
            bail!("not trusted (review, then run `pazz trust` in a terminal or with --yes)");
        }
        store::set_pin(&cx.age)?;
        eprintln!("trusted");
    }
    // files the manifest doesn't sign as they are now: changed by hand, or without the key
    let signed = manifest::load_for_reseal(&cx.age)
        .ok()
        .and_then(|m| m.trust)
        .unwrap_or_default();
    let now = store::trust_map(&cx.age);
    let unsigned: std::collections::BTreeSet<&String> = if signed.is_empty() {
        Default::default()
    } else {
        signed
            .keys()
            .chain(now.keys())
            .filter(|k| signed.get(*k) != now.get(*k))
            .collect()
    };
    if unsigned.is_empty() {
        if !changed {
            eprintln!("nothing changed since you last trusted this vault");
        }
        return Ok(());
    }
    println!("Not signed by the vault's key as they are now:");
    for k in &unsigned {
        println!("  {}", pazz_core::clean(k));
    }
    if !yes && !crate::ops::confirm("Sign them?")? {
        bail!("not signed (review, then run `pazz trust` in a terminal or with --yes)");
    }
    store::trust_and_reseal(&cx.age)?;
    store::commit(&cx.age, "sign reviewed trust changes");
    eprintln!("signed");
    Ok(())
}

pub fn window(cx: &Ctx, days: Option<u32>) -> Result<()> {
    if store::on_backend(cx) {
        bail!("a vault in another store has no signed manifest");
    }
    let Some(days) = days else {
        println!("{}", store::manifest(cx)?.window.unwrap_or(manifest::DEFAULT_WINDOW));
        return Ok(());
    };
    if !(1..=365).contains(&days) {
        bail!("the window is 1 to 365 days");
    }
    let _lock = store::vault_lock(&cx.age);
    let mut m = store::manifest(cx)?;
    m.window = Some(days);
    manifest::store_sealed(&cx.age, manifest::seal(&cx.age, m)?)?;
    store::commit(&cx.age, &format!("signed states stay valid for {days} days"));
    eprintln!(
        "each signed state of vault {} now stays valid for {days} days; `pazz sync` publishes it",
        cx.vault.name
    );
    Ok(())
}

pub fn resign(cx: &Ctx, yes: bool) -> Result<()> {
    // resign re-pins the trust files below: changes to them go through `pazz trust`
    store::check_pin(cx)?;
    // resign vouches for whatever is on disk: show exactly what that adds
    let problems = pazz_store_age::manifest::load_for_reseal(&cx.age)
        .map(|m| pazz_store_age::manifest::audit(&cx.age, &m))
        .or_else(|_| {
            store::disk_entries(cx, "").map(|d| {
                d.into_iter()
                    .map(|p| format!("{p}: not covered by a valid manifest"))
                    .collect()
            })
        })?;
    for p in &problems {
        println!("  {}", pazz_core::clean(p));
    }
    let q = format!(
        "Sign {} entries of vault {} as they are on disk now?",
        store::disk_entries(cx, "")?.len(),
        cx.vault.name
    );
    if !yes && !crate::ops::confirm(&q)? {
        bail!("not signed");
    }
    let own = store::own_signer(&cx.age)?;
    let f = store::store_dir(cx).join(store::SIGNERS);
    let cur = std::fs::read_to_string(&f).unwrap_or_default();
    if !cur.lines().any(|l| l.trim() == own) {
        let sep = if cur.is_empty() || cur.ends_with('\n') {
            ""
        } else {
            "\n"
        };
        store::write_private(&f, (cur + sep + &own + "\n").as_bytes())?;
    }
    store::set_pin(&cx.age)?;
    store::reseal_from_disk(&cx.age)?;
    store::commit(&cx.age, "resign all secrets");
    eprintln!("signed every entry in vault {}", cx.vault.name);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ttl_units() {
        assert_eq!(parse_ttl("90").unwrap().as_secs(), 90);
        assert_eq!(parse_ttl("30m").unwrap().as_secs(), 1800);
        assert_eq!(parse_ttl("8h").unwrap().as_secs(), 28800);
        assert_eq!(parse_ttl("2d").unwrap().as_secs(), 172800);
        assert!(parse_ttl("5x").is_err());
        assert!(parse_ttl("h").is_err());
    }
}
