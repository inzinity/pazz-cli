//! `pazz init`, `pazz vault` and `pazz status`: creating, adding and listing vaults.
use crate::cli::VaultCmd;
use crate::ctx::Ctx;
use crate::{agent, store, vault};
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
                .zip(cx.git())
                .and_then(|(m, g)| manifest::expiry_warning(g, m))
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
        VaultCmd::Upgrade { name, out, days, yes } => {
            let cx = &Ctx::new(vault::resolve(name.as_deref(), true)?, None);
            super::upgrade::upgrade(cx, out, days, yes)?;
        }
        VaultCmd::Passphrase { name } => {
            let cx = &Ctx::new(vault::resolve(name.as_deref(), true)?, None);
            super::upgrade::passphrase(cx)?;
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
            store::keep_bytes_exact(cx.age()?)?;
            if !store::git(cx.age()?, &["reset", "-q", "--hard"])? {
                bail!("the remote has no vault to check out");
            }
            // whoever can push to the remote could add their own signer before this machine ever saw
            // the vault; the fingerprint from a machine you trust settles who is meant to be there
            let found = store::fingerprint(cx.age()?);
            match &fingerprint {
                Some(want) if !store::fingerprint_matches(cx.age()?, want) => {
                    bail!(
                        "this vault's signers and readers don't match the fingerprint you gave (it has {found}); not using it. Check `pazz trust fingerprint` on your other machine, and who can push to the remote"
                    );
                }
                Some(_) => eprintln!("fingerprint matches: {found}"),
                None => eprintln!(
                    "fingerprint {found}: compare it with `pazz trust fingerprint` on a machine you trust (or clone with --fingerprint)"
                ),
            }
            let wrapped = store::read_capped(cx.age()?, &dir.join(store::STORE_IDENTITY), store::TRUST_CAP)
                .context("remote store has no identity")?;
            let idp = store::identity_path(&cx.vault);
            vault::create_private_dir(idp.parent().unwrap())?;
            store::write_private(&idp, &wrapped)?;
            let public = store::read_capped(cx.age()?, &dir.join(store::STORE_PUBKEY), store::TRUST_CAP)
                .context("remote store has no public key")?;
            store::write_private(&store::pubkey_path(&cx.vault), &public)?;
            // trust on first use: whoever is in the cloned signer/recipient lists now, and the manifest they signed
            store::set_pin(cx.age()?)?;
            store::git_setup(cx.age()?)?;
            let m = store::manifest(cx)?;
            let problems = manifest::audit(cx.age()?, &m);
            if !problems.is_empty() {
                bail!(
                    "cloned vault is inconsistent with its signed manifest:\n{}",
                    problems.join("\n")
                );
            }
            manifest::ack(cx.age()?, &m.clock)?;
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
        let g = cx.age()?;
        let mut all = vec![pazz_store_age::parse_recipient_in(g, &own)?.to_string()];
        for r in &recipients {
            let r = pazz_store_age::parse_recipient_in(g, r)?.to_string();
            if !all.contains(&r) {
                all.push(r);
            }
        }
        // deployments of this folder keep their access; `pazz deploy rm` revokes them
        store::set_folder_recipients(
            cx,
            &sub,
            &(all.join("\n") + "\n" + &store::own_deploy_lines(cx.age()?, &sub)),
        )?;
        store::commit(cx, &format!("set recipients for {sub}{}", store::REENCRYPTED));
        return Ok(());
    }

    let idp = store::identity_path(&cx.vault);
    if idp.exists() {
        bail!("identity already exists at {}", idp.display());
    }
    for r in &recipients {
        if !crypto::parse_recipient(r)?.is_pq() {
            bail!(
                "new vaults use post-quantum keys and {} is a classic age key; ask for an age1pq1… key (`age-keygen -pq`)",
                crypto::short_key(r)
            );
        }
    }
    let id = crypto::VaultKey::new(crypto::Identity::generate_pq());
    let wrapped = crypto::wrap_identity(&id, new_passphrase("New passphrase: ")?)?;
    vault::create_private_dir(idp.parent().unwrap())?;
    store::write_private(&idp, &wrapped)?;
    vault::create_private_dir(&dir)?;
    store::write_private(&dir.join(store::STORE_IDENTITY), &wrapped)?;
    let public = id.age.to_public();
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
        store::git(cx.age()?, &["init", "-q", "-b", "main"])?;
    }
    store::set_pin(cx.age()?)?;
    store::cache_identity(&cx.vault, &id);
    store::git_setup(cx.age()?)?;
    manifest::store_sealed(cx.age()?, manifest::seal(cx.age()?, manifest::Manifest::default())?)?;
    store::commit(cx, "init pazz store");
    if let Some(repo) = github {
        // one repo per vault, named for it so several can share an account or organisation
        let repo = repo.unwrap_or_else(|| format!("pazz-vault-{}", cx.vault.name));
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

pub fn new_passphrase(prompt: &str) -> Result<age::secrecy::SecretString> {
    let pass = store::prompt_passphrase(prompt)?;
    if pass.expose_secret().chars().count() < 12 {
        eprintln!(
            "warning: the wrapped key is stored in your repo, so a short passphrase can be brute-forced offline; use 12+ characters"
        );
    }
    if store::prompt_passphrase("Repeat passphrase: ")?.expose_secret() != pass.expose_secret() {
        bail!("passphrases differ");
    }
    Ok(pass)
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
