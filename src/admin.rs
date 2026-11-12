use crate::cli::{ScopeCmd, VaultCmd};
use crate::{agent, crypto, guard, manifest, store, vault};
use age::secrecy::ExposeSecret;
use anyhow::{Context, Result, bail};
use std::process::Command;
use std::time::Duration;

pub fn select_for_init(v: Option<&str>) -> Result<()> {
    match v {
        Some(n) if n != vault::DEFAULT || !vault::load()?.vaults.is_empty() => {
            vault::register(n, vault::VaultCfg::default())?;
            vault::use_vault(vault::by_name(n)?);
        }
        _ => vault::use_vault(vault::resolve(v, false)?),
    }
    Ok(())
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
            guard::require_human("scope")?;
            store::check_scope_name(&name)?;
            let p = path.unwrap_or(std::env::current_dir()?).canonicalize()?;
            cfg.scope.retain(|a| std::path::Path::new(&a.path) != p);
            cfg.scope.push(vault::ScopeAlias {
                path: p.to_string_lossy().into(),
                name,
            });
        }
        ScopeCmd::Unset { path } => {
            guard::require_human("scope")?;
            let p = path.unwrap_or(std::env::current_dir()?).canonicalize()?;
            cfg.scope.retain(|a| std::path::Path::new(&a.path) != p);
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
        vault::use_vault(v);
        let state = match agent::remaining() {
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
    }
    Ok(())
}

pub fn vault_cmd(cmd: VaultCmd) -> Result<()> {
    if !matches!(cmd, VaultCmd::Ls) {
        guard::require_human("vault")?;
    }
    match cmd {
        VaultCmd::Add { name, path } => {
            vault::validate_name(&name)?;
            if vault::load()?.vaults.contains_key(&name) {
                bail!("vault {name} already exists");
            }
            vault::register(&name, vault::VaultCfg { path })?;
            eprintln!("registered {name}; create it with `pazz init --vault {name}`");
        }
        VaultCmd::Ls => {
            let cfg = vault::load()?;
            for v in vault::all()? {
                println!("{}  {}", v.name, v.store.display());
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
    remote: Option<String>,
    recipients: Vec<String>,
    path: Option<String>,
    github: Option<String>,
) -> Result<()> {
    guard::require_human("init")?;
    let dir = store::store_dir();
    if let Some(url) = remote {
        let ok = Command::new("git")
            .args(["clone", "--"])
            .arg(&url)
            .arg(&dir)
            .status()?
            .success();
        if !ok {
            bail!("clone failed");
        }
        let wrapped = std::fs::read(dir.join(store::STORE_IDENTITY)).context("remote store has no identity")?;
        let idp = store::identity_path();
        std::fs::create_dir_all(idp.parent().unwrap())?;
        store::write_private(&idp, &wrapped)?;
        std::fs::copy(dir.join(store::STORE_PUBKEY), store::pubkey_path()).context("remote store has no public key")?;
        // trust on first use: whoever is in the cloned signer/recipient lists now, and the manifest they signed
        store::set_pin()?;
        store::git_setup()?;
        let m = manifest::load()?;
        let problems = manifest::audit(&m);
        if !problems.is_empty() {
            bail!(
                "cloned vault is inconsistent with its signed manifest:\n{}",
                problems.join("\n")
            );
        }
        manifest::ack(&m.clock)?;
        eprintln!("store cloned; run `pazz unlock`");
        return Ok(());
    }

    if let Some(sub) = path {
        if recipients.is_empty() {
            bail!("-p requires --recipient");
        }
        let sub = store::target(&sub)?;
        store::check_pin()?;
        // always keep our own key so re-encrypting can't lock us out
        let own = std::fs::read_to_string(store::pubkey_path()).context("no identity; run `pazz init`")?;
        let mut all = vec![crypto::parse_recipient(&own)?.to_string()];
        for r in &recipients {
            let r = crypto::parse_recipient(r)?.to_string();
            if !all.contains(&r) {
                all.push(r);
            }
        }
        // decrypt with the old recipient set before changing it
        let secrets = store::all_secrets(&sub);
        let plain: Vec<_> = secrets.iter().map(|s| store::read(s)).collect::<Result<_>>()?;
        std::fs::create_dir_all(dir.join(&sub))?;
        std::fs::write(dir.join(&sub).join(store::RECIPIENTS), all.join("\n") + "\n")?;
        store::set_pin()?;
        for (s, p) in secrets.iter().zip(plain) {
            store::write(s, &p)?;
        }
        store::commit(&format!("set recipients for {sub}"));
        return Ok(());
    }

    let idp = store::identity_path();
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
    std::fs::create_dir_all(idp.parent().unwrap())?;
    store::write_private(&idp, &wrapped)?;
    std::fs::create_dir_all(&dir)?;
    store::write_private(&dir.join(store::STORE_IDENTITY), &wrapped)?;
    let public = id.to_public().to_string();
    store::write_private(&dir.join(store::STORE_PUBKEY), public.as_bytes())?;
    store::write_private(&store::pubkey_path(), public.as_bytes())?;
    let mut recips = vec![public];
    recips.extend(recipients);
    std::fs::write(dir.join(store::RECIPIENTS), recips.join("\n") + "\n")?;
    std::fs::write(dir.join(store::SIGNERS), crypto::signer_public(&id) + "\n")?;
    if !dir.join(".git").exists() {
        store::git(&["init", "-q", "-b", "main"])?;
    }
    store::set_pin()?;
    store::cache_identity(&id);
    store::git_setup()?;
    manifest::store_sealed(manifest::seal(manifest::Manifest::default())?)?;
    store::commit("init pazz store");
    if let Some(repo) = github {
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

pub fn sync(all: bool) -> Result<()> {
    let targets = if all { vault::all()? } else { vec![vault::current()] };
    let mut failed = Vec::new();
    for t in targets {
        let name = t.name.clone();
        vault::use_vault(t);
        if !store::store_dir().join(".git").exists() {
            continue;
        }
        if let Err(e) = sync_one() {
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

pub fn sync_one() -> Result<()> {
    let git = |a: &[&str]| -> Result<String> {
        let o = Command::new("git").arg("-C").arg(store::store_dir()).args(a).output()?;
        if !o.status.success() {
            bail!("git {}: {}", a.join(" "), String::from_utf8_lossy(&o.stderr).trim());
        }
        Ok(String::from_utf8_lossy(&o.stdout).into_owned())
    };
    if git(&["remote"])?.trim().is_empty() {
        bail!("no remote; add one with `pazz git remote add origin <url>`");
    }
    store::git_setup()?;
    let local = manifest::load()?;
    if git(&["pull", "--rebase"]).is_err() {
        let files = git(&["diff", "--name-only", "--diff-filter=U"]).unwrap_or_default();
        let _ = git(&["rebase", "--abort"]);
        bail!(
            "pull conflicted (the same secret changed on two machines); nothing was lost. Conflicting files:\n{}\nResolve with `pazz git ...`, or re-enter one version with `pazz insert -f`",
            files.trim()
        );
    }
    manifest::invalidate();
    if !store::pin_matches() {
        bail!(
            "pulled changes alter who can read or sign this vault. Not pushing. Review with `pazz git log -p`, then `pazz trust` if expected"
        );
    }
    let remote = match (
        git(&["show", &format!("@{{u}}:{}", manifest::FILE)]),
        git(&["show", &format!("@{{u}}:{}", manifest::SIG)]),
    ) {
        (Ok(json), Ok(sig)) => {
            let r = manifest::parse_verified(json.as_bytes(), sig.as_bytes())?;
            manifest::check_not_rolled_back(&r)?;
            r
        }
        _ => manifest::Manifest::default(),
    };
    // every entry now on disk must be vouched for by one side's signed manifest, and nothing both sides
    // still list may have vanished
    let mut merged = manifest::Manifest {
        clock: manifest::merge_clocks(&local.clock, &remote.clock),
        ..Default::default()
    };
    for p in store::disk_entries("") {
        let h = store::entry_hash_on_disk(&p)?;
        if local.entries.get(&p) == Some(&h) || remote.entries.get(&p) == Some(&h) {
            merged.entries.insert(p, h);
        } else {
            bail!(
                "{}: content signed by neither this machine nor the remote (tampered?). Not pushing",
                guard::clean(&p)
            );
        }
    }
    for p in local.entries.keys() {
        if remote.entries.contains_key(p) && !merged.entries.contains_key(p) {
            bail!(
                "{}: deleted on the remote without a signed change (tampered?). Not pushing",
                guard::clean(p)
            );
        }
    }
    let on_disk = manifest::load().ok();
    let current = on_disk
        .as_ref()
        .is_some_and(|m| m.entries == merged.entries && manifest::covers(&m.clock, &merged.clock));
    if !current {
        manifest::invalidate();
        manifest::store_sealed(manifest::seal(merged)?)?;
        store::commit("merge vault manifest");
    }
    git(&["push"])?;
    manifest::ack(&manifest::load()?.clock)?;
    Ok(())
}

pub fn verify() -> Result<()> {
    let m = manifest::load()?;
    let problems = manifest::audit(&m);
    for p in &problems {
        println!("{}", guard::clean(p));
    }
    if !problems.is_empty() {
        bail!("{} problem(s) in vault {}", problems.len(), vault::current().name);
    }
    eprintln!(
        "vault {}: {} entries, all signed and present",
        vault::current().name,
        m.entries.len()
    );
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
