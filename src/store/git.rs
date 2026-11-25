//! The git repository under a vault: setup, commits and identity.
use super::*;

/// Concurrent edits on two machines both change the manifest; let git keep either side, because
/// `pazz sync` rebuilds and re-signs it from what both sides signed.
pub fn git_setup() -> Result<()> {
    let attrs = store_dir().join(".gitattributes");
    reject_symlinks(&attrs)?;
    let cur = fs::read_to_string(&attrs).unwrap_or_default();
    if !cur.contains(".pazz-manifest merge=pazz-manifest") {
        let trusted = pin_matches();
        let line = ".pazz-manifest merge=pazz-manifest\n.pazz-manifest.sig merge=pazz-manifest\n";
        write_private(&attrs, (cur + line).as_bytes())?;
        if trusted {
            set_pin()?;
        }
    }
    if store_dir().join(".git").exists() {
        let set = |k: &str, v: &str| {
            Command::new("git")
                .arg("-C")
                .arg(store_dir())
                .args(["config", k, v])
                .status()
        };
        keep_bytes_exact()?;
        set("merge.pazz-manifest.name", "pazz manifest (rebuilt by pazz sync)")?;
        ensure_git_identity();
        set("merge.pazz-manifest.driver", "true")?;
    }
    Ok(())
}

/// Git must hand the vault's files over byte for byte: the manifest signature and the trust pin cover
/// exact bytes. Line-end conversion comes from `core.autocrlf` (the Windows default) or a `text`
/// attribute in the user's own attributes files; `* -text` in the repo's info/attributes overrides
/// every attributes file, isn't committed, and so leaves the trust pin alone.
pub fn keep_bytes_exact() -> Result<()> {
    let info = store_dir().join(".git").join("info");
    fs::create_dir_all(&info)?;
    write_private(&info.join("attributes"), b"* -text\n")?;
    let ok = Command::new("git")
        .arg("-C")
        .arg(store_dir())
        .args(["config", "core.autocrlf", "false"])
        .status()?
        .success();
    if !ok {
        bail!("could not configure the vault's git repository");
    }
    Ok(())
}

pub fn git(args: &[&str]) -> Result<bool> {
    Ok(Command::new("git")
        .arg("-C")
        .arg(store_dir())
        .args(args)
        .status()?
        .success())
}

/// Commits whatever changed. The change itself is already on disk and signed; a failed commit
/// (e.g. a git hook or commit signing that can't run) is reported, and `sync` commits it later.
pub fn commit(msg: &str) {
    if !store_dir().join(".git").exists() {
        return;
    }
    let _lock = vault_lock();
    let git = |a: &[&str]| Command::new("git").arg("-C").arg(store_dir()).args(a).output();
    let _ = git(&["add", "-A"]);
    if pending_changes() {
        ensure_git_identity();
        match git(&["commit", "-q", "-m", msg]) {
            Ok(o) if o.status.success() => {}
            Ok(o) => eprintln!(
                "pazz: the change is saved but git could not commit it ({}); `pazz sync` will commit it, or see `pazz git status`",
                crate::guard::clean(String::from_utf8_lossy(&o.stderr).trim())
            ),
            Err(e) => eprintln!("pazz: the change is saved but git could not commit it ({e})"),
        }
    }
}

/// A machine with no git identity (a fresh server or container) commits and rebases as "pazz":
/// set in the vault repository only, and only for what isn't set already.
pub fn ensure_git_identity() {
    let git = |a: &[&str]| Command::new("git").arg("-C").arg(store_dir()).args(a).output();
    for (key, fallback) in [("user.name", "pazz"), ("user.email", "pazz@localhost")] {
        if git(&["config", key]).is_ok_and(|o| o.stdout.is_empty()) {
            let _ = git(&["config", key, fallback]);
        }
    }
}

/// Changes in the vault's working tree that aren't committed yet.
pub fn pending_changes() -> bool {
    Command::new("git")
        .arg("-C")
        .arg(store_dir())
        .args(["status", "--porcelain"])
        .output()
        .is_ok_and(|o| !o.stdout.is_empty())
}
