//! The git vault's trust: verify, review and sign reader and signer changes, re-sign.
use crate::ctx::Ctx;
use crate::store;
use anyhow::{Result, bail};
use pazz_store_age::manifest;

pub fn verify(cx: &Ctx) -> Result<()> {
    let (m, mut problems) = match store::manifest(cx) {
        Ok(m) => (m, Vec::new()),
        Err(e) => (manifest::Manifest::default(), vec![format!("manifest: {e:#}")]),
    };
    problems.extend(manifest::audit(cx.age()?, &m));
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
    let diff = store::trust_diff(cx.age()?);
    let changed = !diff.is_empty() || !store::pin_matches(cx);
    if changed {
        println!("Changes to who can read or sign vault {}:", cx.vault.name);
        for l in &diff {
            println!("  {l}");
        }
        if !yes && !crate::ops::confirm("Trust these changes?")? {
            bail!("not trusted (review, then run `pazz trust` in a terminal or with --yes)");
        }
        store::set_pin(cx.age()?)?;
        eprintln!("trusted");
    }
    adopt_key(cx)?;
    // files the manifest doesn't sign as they are now: changed by hand, or without the key
    let signed = manifest::load_for_reseal(cx.age()?)
        .ok()
        .and_then(|m| m.trust)
        .unwrap_or_default();
    let now = store::trust_map(cx.age()?);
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
    store::trust_and_reseal(cx.age()?)?;
    store::commit(cx, "sign reviewed trust changes");
    eprintln!("signed");
    Ok(())
}

/// The vault's public key differs from this machine's copy of it.
/// The same key, wrapped with a new passphrase (`pazz vault passphrase` on another machine).
pub(crate) fn passphrase_changed(cx: &Ctx) -> bool {
    !key_changed(cx)
        && std::fs::read(store::store_dir(cx).join(store::STORE_IDENTITY))
            .is_ok_and(|s| std::fs::read(store::identity_path(&cx.vault)).is_ok_and(|l| l != s))
}

pub(crate) fn key_changed(cx: &Ctx) -> bool {
    std::fs::read_to_string(store::store_dir(cx).join(store::STORE_PUBKEY))
        .is_ok_and(|p| std::fs::read_to_string(store::pubkey_path(&cx.vault)).is_ok_and(|l| l.trim() != p.trim()))
}

/// `pazz vault upgrade` on another machine gave the vault a new key. This machine keeps its own copy
/// of the wrapped key (spec §8) and takes the new one only as the manifest, verified with this
/// machine's signers, signs it.
pub(crate) fn adopt_key(cx: &Ctx) -> Result<()> {
    let new_passphrase = passphrase_changed(cx);
    if !key_changed(cx) && !new_passphrase {
        return Ok(());
    }
    let g = cx.age()?;
    let dir = store::store_dir(cx);
    let name = &cx.vault.name;
    let public = std::fs::read_to_string(dir.join(store::STORE_PUBKEY))?;
    manifest::invalidate(g);
    // format 1 signs no wrapped key; a manifest that doesn't sign the files as they are is no basis
    // the trust map covers the wrapped key: this machine's copy, the only one it can open, is
    // replaced only by the wrapped key as signed
    match manifest::load(g) {
        Ok(m) if m.trust.is_some() => {}
        Ok(_) => bail!("vault {name}'s key changed, but its manifest doesn't sign the new key; not taking it"),
        Err(e) => {
            bail!("vault {name}'s key changed, but its manifest can't vouch for the new key ({e:#}); not taking it")
        }
    }
    if new_passphrase {
        let wrapped = store::read_capped(g, &dir.join(store::STORE_IDENTITY), store::TRUST_CAP)?;
        store::write_private(&store::identity_path(&cx.vault), &wrapped)?;
        eprintln!("vault {name}'s passphrase was changed on another machine; this machine now uses the new one");
        return Ok(());
    }
    // recipients files changed here before this machine saw the upgrade still name classic keys:
    // made post-quantum as the upgrade made the others. A deployment added here loses its key
    let old_pub = std::fs::read_to_string(store::pubkey_path(&cx.vault))?
        .trim()
        .to_string();
    let mut rewrites = Vec::new();
    let mut dropped = Vec::new();
    let mut lost = Vec::new();
    for rel in pazz_store_age::recipient_files(g) {
        let text = String::from_utf8(store::read_capped(g, &dir.join(&rel), store::TRUST_CAP)?)?;
        let folder = rel.rsplit_once('/').map_or("", |(d, _)| d).to_string();
        let converted = super::upgrade::convert(
            &folder,
            &text,
            &old_pub,
            public.trim(),
            &mut |n| {
                lost.push(n.to_string());
                Ok(None)
            },
            &mut dropped,
        )?;
        if converted.trim_end() != text.trim_end() {
            rewrites.push((rel, converted));
        }
    }
    // values written here before this machine saw the upgrade are still on the old key, which only
    // this machine's copy opens. Everything that can fail happens before anything is written
    let stale: Vec<String> = store::disk_entries(cx, "")?
        .into_iter()
        .filter(|p| std::fs::read(dir.join(format!("{p}.age"))).is_ok_and(|ct| pazz_store_age::crypto::is_classic(&ct)))
        .collect();
    let wrapped = store::read_capped(g, &dir.join(store::STORE_IDENTITY), store::TRUST_CAP)?;
    if !stale.is_empty() || !rewrites.is_empty() {
        if !stale.is_empty() && !crate::agent::is_unlocked(&cx.vault) {
            let old = pazz_store_age::crypto::unwrap_identity(
                &std::fs::read(store::identity_path(&cx.vault))?,
                store::prompt_passphrase(&format!("Passphrase of vault {name} before its upgrade: "))?,
            )?;
            store::cache_identity(&cx.vault, &old);
        }
        let mut plain = Vec::new();
        for p in &stale {
            eprintln!(
                "{} is still encrypted to the vault's old key; re-encrypting it",
                pazz_core::clean(p)
            );
            plain.push(store::read(cx, p)?);
        }
        let new = pazz_store_age::crypto::unwrap_identity(
            &wrapped,
            store::prompt_passphrase(&format!("New passphrase of vault {name} (set by the upgrade): "))?,
        )?;
        if new.age.to_public() != public.trim() {
            bail!("the vault's wrapped key is not its public key; not taking it");
        }
        store::cache_identity(&cx.vault, &new);
        for (rel, text) in &rewrites {
            store::write_private(&dir.join(rel), text.as_bytes())?;
        }
        if !rewrites.is_empty() {
            store::trust_and_reseal(g)?;
        }
        for (p, v) in stale.iter().zip(&plain) {
            store::write(cx, p, v)?;
        }
        store::commit(
            cx,
            &format!("re-encrypt values written before the upgrade{}", store::REENCRYPTED),
        );
    } else {
        store::forget_identity();
    }
    store::write_private(&store::identity_path(&cx.vault), &wrapped)?;
    store::write_private(&store::pubkey_path(&cx.vault), public.trim().as_bytes())?;
    if crate::agent::is_unlocked(&cx.vault) {
        crate::agent::lock(&cx.vault)?;
    }
    eprintln!(
        "vault {name} has a new key (`pazz vault upgrade` on another machine); unlock it with the passphrase set there"
    );
    if !stale.is_empty() {
        eprintln!("re-encrypted {} value(s) written here before the upgrade", stale.len());
    }
    for (folder, key) in &dropped {
        eprintln!(
            "{}: dropped the classic key {}; add its age1pq1… key with `pazz init -p`",
            pazz_core::clean(if folder.is_empty() { "/" } else { folder }),
            pazz_core::clean(&pazz_store_age::crypto::short_key(key))
        );
    }
    for n in &lost {
        eprintln!(
            "deployment {} was added here before the upgrade and lost its key: `pazz deploy rm {0}`, then add it again",
            pazz_core::clean(n)
        );
    }
    Ok(())
}

pub fn window(cx: &Ctx, days: Option<u32>) -> Result<()> {
    if cx.git().is_none() {
        bail!("a vault in another store has no signed manifest");
    }
    let Some(days) = days else {
        println!("{}", store::manifest(cx)?.window.unwrap_or(manifest::DEFAULT_WINDOW));
        return Ok(());
    };
    if !(1..=365).contains(&days) {
        bail!("the window is 1 to 365 days");
    }
    let _lock = store::vault_lock(cx.age()?);
    let mut m = store::manifest(cx)?;
    m.window = Some(days);
    manifest::store_sealed(cx.age()?, manifest::seal(cx.age()?, m)?)?;
    store::commit(cx, &format!("signed states stay valid for {days} days"));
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
    let g = cx.age()?;
    let problems = pazz_store_age::manifest::load_for_reseal(g)
        .map(|m| pazz_store_age::manifest::audit(g, &m))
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
    let own = store::own_signer(cx.age()?)?;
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
    store::set_pin(cx.age()?)?;
    store::reseal_from_disk(cx.age()?)?;
    store::commit(cx, "resign all secrets");
    eprintln!("signed every entry in vault {}", cx.vault.name);
    Ok(())
}
