//! `pazz vault upgrade`: brings a git vault to the current format. The vault's format decides the
//! step; today the only one is format 3, post-quantum keys. `pazz vault passphrase` re-wraps the
//! vault's key the same way, keeping it.
use crate::ctx::Ctx;
use crate::{agent, store};
use anyhow::{Context, Result, bail};
use pazz_store_age::{DEPLOY_MARK, crypto, manifest};
use std::io::IsTerminal;
use std::path::PathBuf;

pub fn upgrade(cx: &Ctx, out: Option<PathBuf>, days: u32, yes: bool) -> Result<()> {
    store::refuse(cx, "vault upgrade")?;
    let g = cx.age()?;
    let _lock = store::vault_lock(g);
    store::check_pin(cx)?;
    store::manifest(cx)?;
    if store::is_pq(g) {
        eprintln!(
            "vault {} is at the current format ({}); nothing to upgrade",
            cx.vault.name,
            manifest::FORMAT
        );
        return Ok(());
    }
    to_post_quantum(cx, out, days, yes)
}

/// One recipients file as it will be: the vault's key and every deployment key replaced, other
/// people's classic keys dropped.
struct Planned {
    rel: String,
    text: String,
}

fn to_post_quantum(cx: &Ctx, out: Option<PathBuf>, days: u32, yes: bool) -> Result<()> {
    let g = cx.age()?;
    if store::pending_changes(g) {
        bail!(
            "vault {} has changes not yet committed; run `pazz sync` first",
            cx.vault.name
        );
    }
    // values another machine pushed but this one hasn't pulled would stay on the old key
    let git = |args: &[&str]| super::sync::git_out(cx, args);
    if !git(&["remote"])?.trim().is_empty() {
        git(&["fetch", "-q"])?;
        if git(&["rev-parse", "--verify", "-q", "@{u}"]).is_ok_and(|u| Some(u) != git(&["rev-parse", "HEAD"]).ok()) {
            bail!(
                "vault {} is not in step with its remote; run `pazz sync` first, so every machine's values are upgraded",
                cx.vault.name
            );
        }
    }
    let dir = store::store_dir(cx);
    let old_pub = std::fs::read_to_string(dir.join(store::STORE_PUBKEY))?
        .trim()
        .to_string();
    // the running agent holds the old key; everything below uses the key asked for here
    if agent::is_unlocked(&cx.vault) {
        agent::lock(&cx.vault)?;
    }
    let old = store::identity(&cx.vault)?;
    if old.age.to_public() != old_pub {
        bail!("this machine's key is not the vault's key; not upgrading");
    }
    let new = old.upgrade();
    let new_pub = new.age.to_public();

    let mut planned = Vec::new();
    let mut deploys: Vec<(String, String, crypto::Identity)> = Vec::new();
    let mut dropped: Vec<(String, String)> = Vec::new();
    for rel in pazz_store_age::recipient_files(g) {
        let text = String::from_utf8(store::read_capped(g, &dir.join(&rel), store::TRUST_CAP)?)
            .with_context(|| format!("{rel} is not UTF-8"))?;
        let folder = rel.rsplit_once('/').map_or("", |(d, _)| d).to_string();
        let text = convert(
            &folder,
            &text,
            &old_pub,
            &new_pub,
            &mut |name| {
                // the name becomes a token's file name
                pazz_core::check_word(name, "deployment", 40)?;
                let id = crypto::Identity::generate_pq();
                let public = id.to_public();
                deploys.push((name.to_string(), folder.clone(), id));
                Ok(Some(public))
            },
            &mut dropped,
        )?;
        planned.push(Planned { rel, text });
    }

    if !deploys.is_empty() {
        if cfg!(windows) {
            bail!("this vault has deployments, which pazz issues tokens for on macOS and Linux only; upgrade it there");
        }
        if out.is_none() && !std::io::stdout().is_terminal() {
            bail!("give --out <dir> for the deployments' new tokens (they are printed only to a terminal)");
        }
    }
    println!(
        "Upgrading vault {} to format 3: post-quantum (ML-KEM-768 + X25519) keys.",
        cx.vault.name
    );
    println!(
        "pazz before format 3 refuses the vault: update it on every machine and deployment sidecar first, and sync each of them."
    );
    if !deploys.is_empty() {
        println!("Every deployment gets a new key and token; the old tokens stop working at their next refresh:");
        for (name, folder, _) in &deploys {
            println!("  {}  {}", pazz_core::clean(name), pazz_core::clean(folder));
        }
        // the vault doesn't record how long each old token was meant to last
        if days > 0 {
            println!("The new tokens stop working after {days} days, whatever the old ones did; --days 0 for never.");
        } else {
            println!("The new tokens never expire.");
        }
    }
    if !dropped.is_empty() {
        println!(
            "These classic keys of other people lose access; add their age1pq1… keys afterwards with `pazz init -p FOLDER -r KEY`:"
        );
        for (folder, key) in &dropped {
            println!(
                "  {}  {}",
                pazz_core::clean(if folder.is_empty() { "/" } else { folder }),
                crypto::short_key(key)
            );
        }
    }
    if !yes && !crate::ops::confirm("Upgrade?")? {
        bail!("not upgraded");
    }
    println!(
        "Restoring a version from before the upgrade (`pazz history --restore`) will ask for the current passphrase: keep it, or keep a copy of it."
    );
    let wrapped = crypto::wrap_identity(
        &new,
        super::vaults::new_passphrase("New passphrase (may be the same): ")?,
    )?;

    let secrets = store::all_secrets(cx, "")?;
    let plain: Vec<_> = secrets.iter().map(|s| store::read(cx, s)).collect::<Result<_>>()?;
    // the token files exist before the vault changes: a new deployment key with nowhere to go
    // would be lost
    #[cfg(unix)]
    let mut files = Vec::new();
    #[cfg(unix)]
    if let Some(o) = &out {
        for (name, _, _) in &deploys {
            let f = o.join(format!("{name}.token"));
            match token_file(&f) {
                Ok(h) => files.push((f, h)),
                Err(e) => {
                    for (f, _) in &files {
                        let _ = std::fs::remove_file(f);
                    }
                    return Err(e);
                }
            }
        }
    }
    let apply = || -> Result<Vec<(String, zeroize::Zeroizing<String>)>> {
        for p in &planned {
            store::write_private(&dir.join(&p.rel), p.text.as_bytes())?;
        }
        store::write_private(&dir.join(store::STORE_IDENTITY), &wrapped)?;
        store::write_private(&dir.join(store::STORE_PUBKEY), new_pub.as_bytes())?;
        store::cache_identity(&cx.vault, &new);
        store::trust_and_reseal(g)?;
        for (s, p) in secrets.iter().zip(&plain) {
            store::write(cx, s, p)?;
        }
        // none on Windows: refused above
        #[cfg(not(unix))]
        let _ = days;
        #[cfg(unix)]
        return deploys
            .iter()
            .map(|(name, folder, id)| Ok((name.clone(), crate::deploy::issue(cx, name, folder, id, days)?)))
            .collect();
        #[cfg(not(unix))]
        Ok(Vec::new())
    };
    let tokens = match apply() {
        Ok(t) => t,
        Err(e) => {
            // nothing was committed: the checkout goes back to the old keys
            let _ = store::git(g, &["reset", "-q", "--hard", "HEAD"]);
            store::cache_identity(&cx.vault, &old);
            let _ = store::set_pin(g);
            manifest::invalidate(g);
            #[cfg(unix)]
            for (f, _) in &files {
                let _ = std::fs::remove_file(f);
            }
            return Err(e.context("upgrade failed; the vault is unchanged"));
        }
    };
    store::commit(
        cx,
        &format!("upgrade to vault format 3: post-quantum keys{}", store::REENCRYPTED),
    );
    // the tokens first: they exist nowhere else, and the vault already lists their keys
    #[cfg(unix)]
    {
        use std::io::Write;
        let mut files = files.into_iter();
        for (name, token) in &tokens {
            match files.next() {
                Some((path, mut f)) => {
                    if let Err(e) = f.write_all(token.as_bytes()) {
                        eprintln!(
                            "[pazz] couldn't write {} ({e}); deployment {name} has no token: `pazz deploy rm {name}`, then `pazz deploy add` it again",
                            path.display()
                        );
                    }
                }
                None => println!("{name}: {}", token.as_str()),
            }
        }
    }
    #[cfg(not(unix))]
    drop(tokens);
    store::write_private(&store::identity_path(&cx.vault), &wrapped)?;
    store::write_private(&store::pubkey_path(&cx.vault), new_pub.as_bytes())?;
    // published at once: what other machines push meanwhile would still be on the old key
    let published = git(&["remote"])?.trim().is_empty()
        || super::sync::sync_one(cx, None, None)
            .map_err(|e| eprintln!("[pazz] upgraded, but not published: {e:#}"))
            .is_ok();
    eprintln!("vault {} upgraded to format 3. Next:", cx.vault.name);
    eprintln!("  - pazz unlock                   the old unlock ended with the old key");
    if !published {
        eprintln!("  - pazz sync                     publish it");
    }
    eprintln!(
        "  - on each other machine: update pazz, then `pazz sync --trust` (it shows the change and asks), and `pazz unlock`"
    );
    if !deploys.is_empty() {
        eprintln!(
            "  - replace each deployment's token ({})",
            out.as_ref()
                .map_or("printed above".into(), |o| format!("in {}", o.display()))
        );
    }
    eprintln!(
        "[pazz] git history still holds every earlier version encrypted to the classic key: rotate long-lived secrets, so what a future quantum computer could read there is no longer valid"
    );
    Ok(())
}

/// A recipients file with its classic keys made post-quantum: the vault's old key becomes `new_pub`,
/// a deployment's key the one `deploy` gives for its name (or the deployment goes, on `None`), and
/// other people's classic keys are dropped into `dropped`. Post-quantum lines stay. Refuses a file
/// that would keep none of the member keys it had: its folder would fall back to the readers above.
pub(crate) fn convert(
    folder: &str,
    text: &str,
    old_pub: &str,
    new_pub: &str,
    deploy: &mut dyn FnMut(&str) -> Result<Option<String>>,
    dropped: &mut Vec<(String, String)>,
) -> Result<String> {
    let (mut had, mut has) = (0, 0);
    let mut marker: Option<&str> = None;
    let mut out = String::new();
    // the same reading as pazz_store_age::parse_recipients: a marker names the next line
    for l in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let mark = marker.take();
        if l.starts_with(DEPLOY_MARK) {
            marker = Some(l);
            continue;
        }
        let line = if l.starts_with('#') || crypto::is_pq_recipient(l) {
            if !l.starts_with('#') && mark.is_none() {
                had += 1;
                has += 1;
            }
            Some(l.to_string())
        } else if let Some(m) = mark {
            match deploy(m[DEPLOY_MARK.len()..].trim())? {
                Some(k) => Some(k),
                None => {
                    dropped.push((folder.to_string(), l.to_string()));
                    continue;
                }
            }
        } else {
            had += 1;
            if l == old_pub {
                has += 1;
                Some(new_pub.to_string())
            } else {
                dropped.push((folder.to_string(), l.to_string()));
                None
            }
        };
        if let Some(line) = line {
            if let Some(m) = mark {
                out += m;
                out.push('\n');
            }
            out += &line;
            out.push('\n');
        }
    }
    if let Some(m) = marker {
        out += m;
        out.push('\n');
    }
    if had > 0 && has == 0 {
        bail!(
            "only other people's classic keys read {0}: dropping them would hand the folder to the readers above it. Add yours with `pazz init -p /{0} -r KEY` (one of theirs; yours is kept), upgrade, then add their age1pq1… keys",
            pazz_core::clean(folder)
        );
    }
    Ok(out)
}

#[cfg(unix)]
fn token_file(path: &std::path::Path) -> Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("can't create {} for a token (it must not exist yet)", path.display()))
}

/// `pazz vault passphrase`: the same key, wrapped with a new passphrase. Other machines keep their
/// own copy, and its passphrase, until they take the new one with `pazz sync --trust`.
pub fn passphrase(cx: &Ctx) -> Result<()> {
    store::refuse(cx, "vault passphrase")?;
    let g = cx.age()?;
    let _lock = store::vault_lock(g);
    store::check_pin(cx)?;
    let m = store::manifest(cx)?;
    // format 1 signs no wrapped key, so other machines couldn't take the new one
    if m.trust.is_none() {
        bail!(
            "vault {} is at an old format; `pazz vault upgrade` it first",
            cx.vault.name
        );
    }
    if store::pending_changes(g) {
        bail!(
            "vault {} has changes not yet committed; run `pazz sync` first",
            cx.vault.name
        );
    }
    // a change pushed meanwhile (another new passphrase, an upgrade) would conflict with this one
    let git = |args: &[&str]| super::sync::git_out(cx, args);
    if !git(&["remote"])?.trim().is_empty() {
        git(&["fetch", "-q"])?;
        if git(&["rev-parse", "--verify", "-q", "@{u}"]).is_ok_and(|u| Some(u) != git(&["rev-parse", "HEAD"]).ok()) {
            bail!(
                "vault {} is not in step with its remote; run `pazz sync` first",
                cx.vault.name
            );
        }
    }
    let dir = store::store_dir(cx);
    let local = std::fs::read(store::identity_path(&cx.vault))?;
    let key = crypto::unwrap_identity(
        &local,
        store::prompt_passphrase(&format!("Current passphrase ({}): ", cx.vault.name))?,
    )?;
    if std::fs::read_to_string(dir.join(store::STORE_PUBKEY))?.trim() != key.age.to_public() {
        bail!("this machine's key is not the vault's key; not changing it");
    }
    let wrapped = crypto::wrap_identity(&key, super::vaults::new_passphrase("New passphrase: ")?)?;
    store::cache_identity(&cx.vault, &key);
    let apply = || -> Result<()> {
        store::write_private(&dir.join(store::STORE_IDENTITY), &wrapped)?;
        store::trust_and_reseal(g)?;
        store::write_private(&store::identity_path(&cx.vault), &wrapped)
    };
    if let Err(e) = apply() {
        let _ = store::git(g, &["reset", "-q", "--hard", "HEAD"]);
        let _ = store::write_private(&store::identity_path(&cx.vault), &local);
        manifest::invalidate(g);
        return Err(e.context("passphrase not changed"));
    }
    store::commit(cx, "change the vault's passphrase");
    let published = git(&["remote"])?.trim().is_empty()
        || super::sync::sync_one(cx, None, None)
            .map_err(|e| eprintln!("[pazz] changed, but not published: {e:#}; `pazz sync` publishes it"))
            .is_ok();
    eprintln!("vault {}'s passphrase changed", cx.vault.name);
    if published {
        eprintln!(
            "  - on each other machine: `pazz sync --trust` takes the new passphrase; until then it keeps the old one"
        );
    }
    eprintln!("[pazz] copies of the key from before (git history, old clones) still open with the old passphrase");
    Ok(())
}
