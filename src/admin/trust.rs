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
pub(crate) fn key_changed(cx: &Ctx) -> bool {
    std::fs::read_to_string(store::store_dir(cx).join(store::STORE_PUBKEY))
        .is_ok_and(|p| std::fs::read_to_string(store::pubkey_path(&cx.vault)).is_ok_and(|l| l.trim() != p.trim()))
}

/// `pazz vault upgrade` on another machine gave the vault a new key. This machine keeps its own copy
/// of the wrapped key (spec §8) and takes the new one only as the manifest, verified with this
/// machine's signers, signs it.
pub(crate) fn adopt_key(cx: &Ctx) -> Result<()> {
    if !key_changed(cx) {
        return Ok(());
    }
    let g = cx.age()?;
    let dir = store::store_dir(cx);
    let public = std::fs::read_to_string(dir.join(store::STORE_PUBKEY))?;
    manifest::invalidate(g);
    // format 1 signs no wrapped key; a manifest that doesn't sign the files as they are is no basis
    if !manifest::load(g).is_ok_and(|m| m.trust.is_some()) {
        return Ok(());
    }
    // values written here before this machine saw the upgrade (merged in by `git pull`) are still
    // on the old key, which only this machine's copy opens: read them with it now
    let mut stale = Vec::new();
    for p in store::disk_entries(cx, "")? {
        let Ok(ct) = std::fs::read(dir.join(format!("{p}.age"))) else {
            continue;
        };
        if pazz_store_age::crypto::is_classic(&ct) {
            eprintln!(
                "{} is still encrypted to the vault's old key; re-encrypting it",
                pazz_core::clean(&p)
            );
            let v = store::read(cx, &p)?;
            stale.push((p, v));
        }
    }
    let wrapped = store::read_capped(g, &dir.join(store::STORE_IDENTITY), store::TRUST_CAP)?;
    store::write_private(&store::identity_path(&cx.vault), &wrapped)?;
    store::write_private(&store::pubkey_path(&cx.vault), public.trim().as_bytes())?;
    if crate::agent::is_unlocked(&cx.vault) {
        crate::agent::lock(&cx.vault)?;
    }
    store::forget_identity();
    eprintln!(
        "vault {} has a new key (`pazz vault upgrade` on another machine); unlock it with the passphrase set there",
        cx.vault.name
    );
    if !stale.is_empty() {
        for (p, v) in &stale {
            store::write(cx, p, v)?;
        }
        store::commit(cx, "re-encrypt values written before the upgrade");
        eprintln!("re-encrypted {} value(s); `pazz sync` publishes them", stale.len());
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
