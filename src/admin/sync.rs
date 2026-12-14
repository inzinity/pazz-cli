//! The git vault's repository: sync, a secret's history and restore, and the session logs.
use crate::cli::Side;
use crate::ctx::Ctx;
use crate::{agent, store, vault};
use anyhow::{Context, Result, bail};
use pazz_store_age::manifest;
use std::process::Command;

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
pub fn sync(cx: Option<&Ctx>, all: bool, prefer: Option<Side>, trust: Option<String>) -> Result<()> {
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
        if let Err(e) = sync_one(cx, prefer, trust.as_deref()) {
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
    let value = match store::decrypt(&cx.vault, &ct) {
        Ok(v) => v,
        // a version from before `pazz vault upgrade`: only the vault's key at that commit opens it
        Err(_) if pazz_store_age::crypto::is_classic(&ct) && store::is_pq(cx.age()?) => {
            let wrapped = git_blob(cx, &format!("{rev}:{}", store::STORE_IDENTITY), store::TRUST_CAP)?
                .context("that commit has no wrapped key")?;
            let old = pazz_store_age::crypto::unwrap_identity(
                &wrapped,
                store::prompt_passphrase("Passphrase of the vault's key before its upgrade: ")?,
            )?;
            pazz_store_age::crypto::decrypt(&old.age, &ct)?
        }
        Err(e) => return Err(e),
    };
    store::write(cx, &p, &value)?;
    store::commit(cx, &format!("restore {p} from {rev}"));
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
    manifest::parse_verified(cx.age()?, json.as_bytes(), sig.as_bytes()).map(Some)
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

pub fn sync_one(cx: &Ctx, prefer: Option<Side>, trust: Option<&str>) -> Result<()> {
    if git_out(cx, &["remote"])?.trim().is_empty() {
        bail!("no remote; add one with `pazz git remote add origin <url>`");
    }
    let _lock = store::vault_lock(cx.age()?);
    store::git_setup(cx.age()?)?;
    let local = store::manifest(cx)?;
    // a change whose commit failed earlier would block the rebase and then be reset away
    if store::pending_changes(cx.age()?) {
        store::commit(cx, "changes not committed earlier");
        if store::pending_changes(cx.age()?) {
            bail!("the vault has changes git couldn't commit; see `pazz git status`, commit them, then sync");
        }
    }
    git_out(cx, &["fetch", "-q"])?;
    if git_out(cx, &["rev-parse", "--verify", "-q", "@{u}"]).is_err() {
        // first push of this vault
        git_out(cx, &["push", "-q", "-u", "origin", "HEAD"])?;
        return manifest::ack(cx.age()?, &local.clock);
    }
    let remote = match manifest_at(cx, "@{u}")? {
        Some(r) => r,
        None if manifest::acked(cx.age()?)?.is_empty() => manifest::Manifest::default(),
        None => bail!("the remote no longer has a signed manifest (tampered?). Not syncing"),
    };
    manifest::check_not_rolled_back(cx.age()?, &remote)?;
    manifest::check_vault(cx.age()?, &remote)?;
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
                "the same secret changed differently on two machines: {}. Nothing was changed. Decide, then run `pazz sync --prefer local` or `--prefer remote`{}",
                conflicts
                    .iter()
                    .map(|p| pazz_core::clean(p))
                    .collect::<Vec<_>>()
                    .join(", "),
                // the remote's side may only be the upgrade re-encrypting them; the local value is
                // re-encrypted when this machine takes the new key
                if remote.format == Some(manifest::FORMAT) && !store::is_pq(cx.age()?) {
                    ". If the other machine only ran `pazz vault upgrade`, it re-encrypted them without changing them: keep yours with `--prefer local`"
                } else {
                    ""
                }
            ),
        },
    };

    let before = git_out(cx, &["rev-parse", "HEAD"])?;
    let before = before.trim();
    // any failure after the pull puts the vault back exactly as it was
    let g = cx.age()?;
    let trusted = std::cell::Cell::new(false);
    let restore = |why: anyhow::Error| -> anyhow::Error {
        let _ = git_out(cx, &["rebase", "--abort"]);
        let _ = git_out(cx, &["reset", "-q", "--hard", before]);
        // back to trusting the files as they were before this sync
        if trusted.get() {
            let _ = store::set_pin(g);
        }
        manifest::invalidate(g);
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
    manifest::invalidate(cx.age()?);
    if !store::pin_matches(cx) {
        // only the remote state a person reviewed, not whatever was pushed after they looked: the
        // one fetched above, confirmed as shown, or named by its whole id (a short prefix can be
        // matched by a commit made to match it)
        let short = git_out(cx, &["rev-parse", "@{u}"])?.trim().to_string();
        let show = || {
            println!("The remote changes who can read or sign vault {}:", cx.vault.name);
            for l in store::trust_diff(g) {
                println!("  {l}");
            }
        };
        match trust {
            Some("") => {
                show();
                if !crate::ops::confirm("Take these changes?")? {
                    return Err(restore(anyhow::anyhow!("not taken. Nothing was changed")));
                }
            }
            Some(c) if c.eq_ignore_ascii_case(&short) => show(),
            Some(_) => {
                return Err(restore(anyhow::anyhow!(
                    "the remote is now at {short}, not the commit you reviewed. Nothing was changed. Review it with `pazz git log -p @{{u}}`, then `pazz sync --trust {short}` if expected"
                )));
            }
            None => {
                return Err(restore(anyhow::anyhow!(
                    "the remote changes who can read or sign this vault (or its .gitattributes). Nothing was changed. Review them with `pazz sync --trust`, which shows them and asks (or `pazz git log -p @{{u}}`, then `pazz sync --trust {short}`)"
                )));
            }
        }
        store::set_pin(g).map_err(restore)?;
        trusted.set(true);
    }
    // the pin doesn't cover the wrapped key, and the merge below would sign whatever is on disk:
    // each trust file must be as one side signed it, and absent only if one side signed it absent
    let signed: Vec<_> = [&local.trust, &remote.trust].into_iter().flatten().collect();
    let trust_now = store::trust_map(cx.age()?);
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
        let h = store::entry_hash_on_disk(cx.age()?, &p).map_err(restore)?;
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
        manifest::invalidate(cx.age()?);
        manifest::seal(cx.age()?, merged)
            .and_then(|s| manifest::store_sealed(cx.age()?, s))
            .map_err(restore)?;
        store::commit(cx, "merge vault manifest");
    }
    if trust.is_some() {
        super::trust::adopt_key(cx).map_err(restore)?;
    } else if super::trust::key_changed(cx) {
        eprintln!(
            "[pazz] vault {} has a new key from `pazz vault upgrade`; take it with `pazz sync --trust`",
            cx.vault.name
        );
    } else if super::trust::passphrase_changed(cx) {
        eprintln!(
            "[pazz] vault {}'s passphrase was changed on another machine; this machine keeps the old one until `pazz sync --trust`",
            cx.vault.name
        );
    }
    manifest::ack(cx.age()?, &remote.clock)?;
    git_out(cx, &["push", "-q"])?;
    let now = store::manifest(cx)?;
    manifest::ack(cx.age()?, &now.clock)?;
    report_incoming(cx, &local.entries, &now.entries);
    // pushed by a machine that hadn't seen `pazz vault upgrade` yet: it re-encrypts them when it
    // takes the new key
    if store::is_pq(cx.age()?) {
        for p in store::disk_entries(cx, "")? {
            if std::fs::read(store::store_dir(cx).join(format!("{p}.age")))
                .is_ok_and(|ct| pazz_store_age::crypto::is_classic(&ct))
            {
                eprintln!(
                    "[pazz] {} is still encrypted to the vault's old key, which only the machine that wrote it has: it re-encrypts it at its `pazz sync --trust`",
                    pazz_core::clean(&p)
                );
            }
        }
    }
    if let Some(w) = manifest::expiry_warning(cx.age()?, &now) {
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
