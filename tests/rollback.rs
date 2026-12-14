//! Signed manifest: rollback, deletion and concurrent edits across machines.
mod common;
use common::*;
use std::fs;
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;

fn git(dir: &Path, args: &[&str]) -> String {
    let o = Command::new("git")
        .current_dir(dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", "x")
        .env("GIT_AUTHOR_EMAIL", "x@x")
        .env("GIT_COMMITTER_NAME", "x")
        .env("GIT_COMMITTER_EMAIL", "x@x")
        .output()
        .unwrap();
    assert!(
        o.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    String::from_utf8_lossy(&o.stdout).into()
}

/// Machine A with a vault pushed to a fresh bare remote.
fn machine_a() -> (Env, TempDir) {
    let a = Env::ready();
    let bare = tempfile::tempdir().unwrap();
    git(bare.path(), &["init", "-q", "--bare", "-b", "main"]);
    a.ok(&["git", "remote", "add", "origin", bare.path().to_str().unwrap()], None);
    a.ok(&["git", "push", "-q", "-u", "origin", "main"], None);
    (a, bare)
}

fn machine_b(bare: &TempDir) -> Env {
    let b = Env::new();
    b.ok(&["init", "--remote", bare.path().to_str().unwrap()], None);
    b.unlock();
    b
}

/// A checkout an attacker with push access works in.
fn attacker(bare: &TempDir) -> TempDir {
    let t = tempfile::tempdir().unwrap();
    git(t.path(), &["clone", "-q", bare.path().to_str().unwrap(), "r"]);
    t
}

#[test]
fn concurrent_edits_on_two_machines_merge_and_stay_verified() {
    let (a, bare) = machine_a();
    let b = machine_b(&bare);
    a.ok(&["insert", "/from-a"], Some("A"));
    b.ok(&["insert", "/from-b"], Some("B"));
    a.ok(&["sync"], None);
    b.ok(&["sync"], None); // both changed the manifest: merged and re-signed
    a.ok(&["sync"], None);
    for m in [&a, &b] {
        assert_eq!(m.ok(&["show", "/from-a"], None), "A");
        assert_eq!(m.ok(&["show", "/from-b"], None), "B");
        m.ok(&["trust", "verify"], None);
    }
}

#[test]
fn deletions_propagate_between_machines() {
    let (a, bare) = machine_a();
    a.ok(&["insert", "/gone"], Some("x"));
    a.ok(&["sync"], None);
    let b = machine_b(&bare);
    assert_eq!(b.ok(&["show", "/gone"], None), "x");
    b.ok(&["rm", "-f", "/gone"], None);
    b.ok(&["sync"], None);
    a.ok(&["sync"], None);
    assert!(a.fail(&["show", "/gone"], None).contains("not found"));
    a.ok(&["trust", "verify"], None);
}

#[test]
fn replaying_an_older_signed_state_is_detected_as_rollback() {
    let (a, bare) = machine_a();
    a.ok(&["insert", "/db"], Some("old-password"));
    a.ok(&["sync"], None);
    let old = attacker(&bare);
    let old_files: Vec<(String, Vec<u8>)> = ["db.age", ".pazz-manifest", ".pazz-manifest.sig"]
        .iter()
        .map(|f| (f.to_string(), fs::read(old.path().join("r").join(f)).unwrap()))
        .collect();

    a.ok(&["insert", "-f", "/db"], Some("rotated-password"));
    a.ok(&["sync"], None);

    // attacker commits the old, validly signed files on top
    let t = attacker(&bare);
    let r = t.path().join("r");
    for (f, b) in &old_files {
        fs::write(r.join(f), b).unwrap();
    }
    git(&r, &["commit", "-qam", "innocent looking change"]);
    git(&r, &["push", "-q"]);

    let err = a.fail(&["sync"], None);
    assert!(err.contains("rollback"), "{err}");
    // nothing was applied: the machine keeps the newer value
    assert_eq!(a.ok(&["show", "/db"], None), "rotated-password");
}

#[test]
fn silent_deletion_on_the_remote_is_detected() {
    let (a, bare) = machine_a();
    a.ok(&["insert", "/keep"], Some("v"));
    a.ok(&["sync"], None);
    let t = attacker(&bare);
    let r = t.path().join("r");
    git(&r, &["rm", "-q", "keep.age"]);
    git(&r, &["commit", "-qm", "cleanup"]);
    git(&r, &["push", "-q"]);
    let err = a.fail(&["sync"], None);
    assert!(err.contains("don't match"), "{err}");
    assert_eq!(a.ok(&["show", "/keep"], None), "v");
}

#[test]
fn entries_injected_on_the_remote_are_refused_at_sync() {
    let (a, bare) = machine_a();
    a.ok(&["insert", "/x"], Some("v"));
    a.ok(&["sync"], None);
    let t = attacker(&bare);
    let r = t.path().join("r");
    fs::write(
        r.join("x.age"),
        fs::read(r.join("x.age")).unwrap().into_iter().rev().collect::<Vec<_>>(),
    )
    .unwrap();
    git(&r, &["commit", "-qam", "tweak"]);
    git(&r, &["push", "-q"]);
    let err = a.fail(&["sync"], None);
    assert!(err.contains("don't match"), "{err}");
    assert_eq!(a.ok(&["show", "/x"], None), "v");
}

#[test]
fn sync_with_nothing_to_merge_works_while_locked() {
    let (a, bare) = machine_a();
    a.ok(&["insert", "/x"], Some("v"));
    a.ok(&["sync"], None);
    let b = machine_b(&bare);
    b.ok(&["lock"], None);
    a.ok(&["insert", "/y"], Some("w"));
    a.ok(&["sync"], None);
    b.ok(&["sync"], None); // fast-forward: no re-signing needed, so no key needed
    b.ok(&["trust", "verify"], None);
}

#[test]
fn verify_reports_missing_and_unsigned_entries() {
    let e = Env::ready();
    e.ok(&["insert", "a"], Some("1"));
    e.ok(&["insert", "b"], Some("2"));
    e.ok(&["trust", "verify"], None);
    fs::remove_file(e.store().join("proj/app/a.age")).unwrap();
    fs::copy(e.store().join("proj/app/b.age"), e.store().join("proj/app/c.age")).unwrap();
    let r = e.run(&e.dir("proj/app"), &["trust", "verify"], None);
    assert!(!r.ok);
    assert!(
        r.out.contains("proj/app/a: in the signed manifest but missing"),
        "{}",
        r.out
    );
    assert!(
        r.out.contains("proj/app/c: on disk but not in the signed manifest"),
        "{}",
        r.out
    );
}

#[test]
fn clone_of_an_inconsistent_vault_is_refused() {
    let (a, bare) = machine_a();
    a.ok(&["insert", "/x"], Some("v"));
    a.ok(&["sync"], None);
    let t = attacker(&bare);
    let r = t.path().join("r");
    fs::write(r.join("planted.age"), b"junk").unwrap();
    git(&r, &["add", "planted.age"]);
    git(&r, &["commit", "-qm", "add"]);
    git(&r, &["push", "-q"]);
    let b = Env::new();
    let err = b.fail(&["init", "--remote", bare.path().to_str().unwrap()], None);
    assert!(err.contains("inconsistent"), "{err}");
}

/// Deleting the manifest along with entries must not launder the deletion.
#[test]
fn deleting_the_manifest_with_entries_is_refused_and_nothing_changes() {
    let (a, bare) = machine_a();
    a.ok(&["insert", "/victim"], Some("v"));
    a.ok(&["insert", "/keep"], Some("k"));
    a.ok(&["sync"], None);
    let t = attacker(&bare);
    let r = t.path().join("r");
    git(&r, &["rm", "-q", "victim.age", ".pazz-manifest", ".pazz-manifest.sig"]);
    git(&r, &["commit", "-qm", "tidy"]);
    git(&r, &["push", "-q"]);
    let err = a.fail(&["sync"], None);
    assert!(
        err.contains("no longer has a signed manifest") || err.contains("no signed manifest"),
        "{err}"
    );
    assert_eq!(a.ok(&["show", "/victim"], None), "v");
    a.ok(&["trust", "verify"], None);
}

/// A valid newer manifest with stale files must not be merged into a stale machine.
#[test]
fn mixing_a_valid_manifest_with_old_files_is_refused() {
    let (b, bare) = machine_a();
    b.ok(&["insert", "/apikey"], Some("old-key"));
    b.ok(&["insert", "/revoked"], Some("r"));
    b.ok(&["sync"], None);
    let a = machine_b(&bare); // the stale machine
    let snapshot = attacker(&bare);
    let old = |f: &str| fs::read(snapshot.path().join("r").join(f)).unwrap();
    let (old_key, old_revoked) = (old("apikey.age"), old("revoked.age"));

    b.ok(&["insert", "-f", "/apikey"], Some("rotated-key"));
    b.ok(&["rm", "-f", "/revoked"], None);
    b.ok(&["insert", "/newone"], Some("n"));
    b.ok(&["sync"], None);

    let t = attacker(&bare);
    let r = t.path().join("r");
    fs::write(r.join("apikey.age"), old_key).unwrap();
    fs::write(r.join("revoked.age"), old_revoked).unwrap();
    git(&r, &["add", "-A"]);
    git(&r, &["rm", "-q", "newone.age"]);
    git(&r, &["commit", "-qm", "routine"]);
    git(&r, &["push", "-q"]);

    let err = a.fail(&["sync"], None);
    assert!(err.contains("don't match what the signed manifests allow"), "{err}");
    // the stale machine is untouched and still consistent
    assert_eq!(a.ok(&["show", "/apikey"], None), "old-key");
    a.ok(&["trust", "verify"], None);
    // and the up-to-date machine refuses the tampered remote as well
    assert!(b.fail(&["sync"], None).contains("don't match"));
    assert_eq!(b.ok(&["show", "/apikey"], None), "rotated-key");
}

#[test]
fn concurrent_edit_and_delete_of_different_entries_merge() {
    let (a, bare) = machine_a();
    a.ok(&["insert", "/one"], Some("1"));
    a.ok(&["insert", "/two"], Some("2"));
    a.ok(&["sync"], None);
    let b = machine_b(&bare);
    a.ok(&["rm", "-f", "/one"], None);
    b.ok(&["insert", "-f", "/two"], Some("2b"));
    a.ok(&["sync"], None);
    b.ok(&["sync"], None);
    a.ok(&["sync"], None);
    for m in [&a, &b] {
        assert!(m.fail(&["show", "/one"], None).contains("not found"));
        assert_eq!(m.ok(&["show", "/two"], None), "2b");
        m.ok(&["trust", "verify"], None);
    }
}

#[test]
fn a_new_machine_refuses_a_vault_whose_signers_dont_match_the_fingerprint() {
    let (a, bare) = machine_a();
    let fp = a.ok(&["trust", "fingerprint"], None).trim().to_string();
    // the honest clone: same fingerprint, accepted
    let b = Env::new();
    let r = b.run(
        &b.home,
        &["init", "--remote", bare.path().to_str().unwrap(), "--fingerprint", &fp],
        None,
    );
    assert!(r.ok && r.err.contains("fingerprint matches"), "{}", r.err);
    assert_eq!(b.ok(&["trust", "fingerprint"], None).trim(), fp);
    // someone with push access adds a signer of their own before a new machine clones
    let t = attacker(&bare);
    let repo = t.path().join("r");
    let signers = repo.join(".pazz-signers");
    let s = fs::read_to_string(&signers).unwrap();
    fs::write(
        &signers,
        s + "AAAAC3NzaC1lZDI1NTE5AAAAIM5Xr5pRK6f2nZQ4yZ1H2v1dQvH5u1o0jxk1JjqY1Fw7\n",
    )
    .unwrap();
    git(&repo, &["commit", "-qam", "add signer"]);
    git(&repo, &["push", "-q"]);
    let c = Env::new();
    let r = c.run(
        &c.home,
        &["init", "--remote", bare.path().to_str().unwrap(), "--fingerprint", &fp],
        None,
    );
    assert!(!r.ok && r.err.contains("don't match the fingerprint"), "{}", r.err);
    assert!(!c.store().exists(), "the refused vault was left behind");
}

#[test]
fn sync_lists_what_arrived_from_other_machines() {
    let (a, bare) = machine_a();
    let b = machine_b(&bare);
    a.ok(&["insert", "/keep"], Some("k"));
    a.ok(&["insert", "/gone"], Some("g"));
    a.ok(&["sync"], None);
    b.ok(&["sync"], None);
    a.ok(&["insert", "-f", "/keep"], Some("k2"));
    a.ok(&["insert", "/new"], Some("n"));
    a.ok(&["rm", "-f", "/gone"], None);
    a.ok(&["sync"], None);
    let r = b.run(&b.home, &["sync"], None);
    assert!(r.ok, "{}", r.err);
    for want in ["~ keep", "+ new", "- gone"] {
        assert!(r.err.contains(want), "{want}: {}", r.err);
    }
    assert!(!r.err.contains("k2"));
}

#[test]
fn a_machine_without_a_git_identity_syncs_over_diverged_history() {
    let (a, bare) = machine_a();
    let b = machine_b(&bare);
    let anonymous = [
        ("GIT_AUTHOR_NAME", UNSET),
        ("GIT_AUTHOR_EMAIL", UNSET),
        ("GIT_COMMITTER_NAME", UNSET),
        ("GIT_COMMITTER_EMAIL", UNSET),
        ("GIT_CONFIG_GLOBAL", "/dev/null"),
        ("GIT_CONFIG_NOSYSTEM", "1"),
        ("EMAIL", UNSET),
    ];
    a.ok(&["insert", "/from-a"], Some("A"));
    a.ok(&["sync"], None);
    let o = b.raw_env(&b.home, &["insert", "/from-b"], Some("B"), &anonymous);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    // both sides moved: B's sync has to rebase, which needs an identity too
    let o = b.raw_env(&b.home, &["sync"], None, &anonymous);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    a.ok(&["sync"], None);
    assert_eq!(a.ok(&["show", "/from-b"], None).trim(), "B");
}

#[test]
fn the_fingerprint_covers_the_vaults_public_key() {
    let (a, _bare) = machine_a();
    let before = a.ok(&["trust", "fingerprint"], None);
    let p = a.store().join(".identity.pub");
    let key = fs::read_to_string(&p).unwrap();
    fs::write(&p, key.replace("age1", "age1x")).unwrap();
    assert_ne!(a.ok(&["trust", "fingerprint"], None), before);
}

#[test]
fn a_failed_clone_leaves_nothing_behind_and_can_be_retried() {
    let (a, bare) = machine_a();
    // a remote missing the wrapped key can't be set up
    let t = attacker(&bare);
    let repo = t.path().join("r");
    git(&repo, &["rm", "-q", ".identity.age"]);
    git(&repo, &["commit", "-qm", "drop key"]);
    git(&repo, &["push", "-q"]);
    let c = Env::new();
    let r = c.run(&c.home, &["init", "--remote", bare.path().to_str().unwrap()], None);
    assert!(!r.ok && r.err.contains("no identity"), "{}", r.err);
    assert!(!c.store().exists());
    let _ = a;
}

/// On a case-insensitive or Unicode-folding filesystem (macOS) opening `app/.age-recipients` reads
/// these: a remote must not add a reader through a name the pin doesn't see.
#[test]
fn lookalike_trust_files_from_the_remote_are_refused() {
    for name in [".Age-Recipients", ".age-recipient\u{17f}", ".PAZZ-SIGNERS"] {
        let (a, bare) = machine_a();
        a.ok(&["insert", "/app/x"], Some("v"));
        a.ok(&["sync"], None);
        let fp = a.ok(&["trust", "fingerprint"], None);
        let t = attacker(&bare);
        let r = t.path().join("r");
        fs::write(
            r.join("app").join(name),
            "age1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqs3290gq\n",
        )
        .unwrap();
        git(&r, &["add", "-A"]);
        git(&r, &["commit", "-qm", "tidy"]);
        git(&r, &["push", "-q"]);

        let err = a.fail(&["sync"], None);
        assert!(err.contains("changes who can read"), "{name}: {err}");
        let c = Env::new();
        let o = c.run(
            &c.home,
            &[
                "init",
                "--remote",
                bare.path().to_str().unwrap(),
                "--fingerprint",
                fp.trim(),
            ],
            None,
        );
        assert!(
            !o.ok && o.err.contains("don't match the fingerprint"),
            "{name}: {}",
            o.err
        );
        // pulled anyway: it can't be trusted, only removed
        a.ok(&["git", "pull", "-q"], None);
        let err = a.fail(&["trust", "--yes"], None);
        assert!(err.contains("not exactly"), "{name}: {err}");
        a.fail(&["insert", "/app/y"], Some("v"));
    }
}

#[test]
fn losing_the_manifest_with_every_entry_is_refused() {
    let (a, bare) = machine_a();
    a.ok(&["insert", "/x"], Some("v"));
    a.ok(&["sync"], None);
    let t = attacker(&bare);
    let r = t.path().join("r");
    git(&r, &["rm", "-q", "x.age", ".pazz-manifest", ".pazz-manifest.sig"]);
    git(&r, &["commit", "-qm", "tidy"]);
    git(&r, &["push", "-q"]);
    a.ok(&["git", "pull", "-q"], None);
    let r = a.run(&a.home, &["trust", "verify"], None);
    assert!(!r.ok && r.out.contains("no signed manifest"), "{}", r.out);
}

#[cfg(unix)]
#[test]
fn init_leaves_the_vault_directories_private() {
    use std::os::unix::fs::PermissionsExt;
    let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
    let (_a, bare) = machine_a();
    let c = Env::new();
    c.ok(&["init", "--remote", bare.path().to_str().unwrap()], None);
    let f = Env::new();
    f.init();
    for e in [&f, &c] {
        assert_eq!(mode(&e.store()), 0o700);
        let id = walk(&e.home).into_iter().find(|p| p.ends_with("identity.age")).unwrap();
        assert_eq!(mode(id.parent().unwrap()), 0o700);
    }
}

#[cfg(unix)]
#[test]
fn a_clone_never_follows_a_symlinked_public_key() {
    let (_a, bare) = machine_a();
    let t = attacker(&bare);
    let repo = t.path().join("r");
    fs::remove_file(repo.join(".identity.pub")).unwrap();
    std::os::unix::fs::symlink("/etc/hosts", repo.join(".identity.pub")).unwrap();
    git(&repo, &["commit", "-qam", "link"]);
    git(&repo, &["push", "-q"]);
    let c = Env::new();
    let r = c.run(&c.home, &["init", "--remote", bare.path().to_str().unwrap()], None);
    assert!(!r.ok && r.err.contains("symlink"), "{}", r.err);
    assert!(!c.store().exists());
}

#[test]
fn the_vaults_protected_environments_reach_every_machine_and_shrink_only_once_trusted() {
    let (a, bare) = machine_a();
    let b = machine_b(&bare);
    a.ok(&["env", "protect", "uat", "--team"], None);
    a.ok(&["sync"], None);
    // a trust change like the signers: reviewed, never taken in silently
    let err = b.fail(&["sync"], None);
    assert!(err.contains("changes who can read"), "{err}");
    b.ok(&["git", "pull", "-q"], None);
    b.ok(&["trust", "--yes"], None);
    assert!(
        b.ok(&["env", "ls"], None)
            .contains("using vault default: prod, production, live, uat")
    );
    // whoever can push drops it: it still counts on b until someone there trusts the change
    let t = attacker(&bare);
    let r = t.path().join("r");
    fs::write(r.join(".pazz-protected"), "prod\nproduction\nlive\n").unwrap();
    git(&r, &["commit", "-qam", "open uat"]);
    git(&r, &["push", "-q"]);
    b.ok(&["git", "pull", "-q"], None);
    assert!(b.ok(&["env", "ls"], None).contains("uat"));
}

fn manifest_of(e: &Env) -> serde_json::Value {
    serde_json::from_slice(&fs::read(e.store().join(".pazz-manifest")).unwrap()).unwrap()
}

fn days_from_now(days: i64) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    (now + days * 86400).to_string()
}

#[test]
fn a_vault_from_the_previous_release_works_unchanged_and_upgrades_at_its_next_seal() {
    let (a, _bare) = Env::format1();
    let pin = a.config().join("recipients.pin");
    assert!(!fs::read_to_string(&pin).unwrap().contains("v2:"));
    a.unlock();
    assert_eq!(a.ok(&["show", "db-url"], None), "old-db");
    a.ok(&["trust", "verify"], None);
    // the trust pin moved to the new digest, with no one asked
    assert!(fs::read_to_string(&pin).unwrap().contains("\"v2:"));
    assert!(a.ok(&["trust", "fingerprint"], None).starts_with("v2:"));
    assert!(manifest_of(&a).get("format").is_none(), "upgraded before any change");
    a.ok(&["--env", "none", "insert", "new"], Some("n"));
    let m = manifest_of(&a);
    assert_eq!(m["format"], 2);
    assert_eq!(m["window"], 14);
    assert_eq!(m["vault"].as_str().unwrap().len(), 32);
    for f in [".identity.age", ".age-recipients", "proj/app/@prod/.age-recipients"] {
        assert!(m["trust"].get(f).is_some(), "{f} not signed: {m}");
    }
    a.ok(&["trust", "verify"], None);
    assert_eq!(a.ok(&["show", "db-url"], None), "old-db");
}

#[test]
fn sync_upgrades_an_old_vault_once_it_can_sign_and_every_machine_agrees_on_its_id() {
    let (a, bare) = Env::format1();
    let b = machine_b(&bare);
    a.ok(&["sync"], None); // locked: syncs, nothing to sign
    assert!(manifest_of(&a).get("format").is_none());
    // both machines upgrade on their own before they next meet
    a.unlock();
    a.ok(&["--env", "none", "insert", "/from-a"], Some("A"));
    b.ok(&["--env", "none", "insert", "/from-b"], Some("B"));
    assert_eq!(manifest_of(&a)["vault"], manifest_of(&b)["vault"]);
    a.ok(&["sync"], None);
    b.ok(&["sync"], None);
    a.ok(&["sync"], None);
    for m in [&a, &b] {
        assert_eq!(m.ok(&["show", "/from-a"], None), "A");
        assert_eq!(m.ok(&["show", "/from-b"], None), "B");
        m.ok(&["trust", "verify"], None);
    }
}

#[test]
fn a_fingerprint_from_the_previous_release_still_vouches_for_a_clone() {
    let (_a, bare) = Env::format1();
    let old = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/format1/v1.fingerprint"))
        .unwrap();
    let c = Env::new();
    let r = c.run(
        &c.home,
        &[
            "init",
            "--remote",
            bare.path().to_str().unwrap(),
            "--fingerprint",
            old.trim(),
        ],
        None,
    );
    assert!(r.ok && r.err.contains("fingerprint matches"), "{}", r.err);
    // a new fingerprint can't be mistaken for an old one
    let new = c.ok(&["trust", "fingerprint"], None);
    assert!(new.starts_with("v2:") && !new.contains(old.trim()), "{new}");
}

/// Recipients are pinned, but a clone has no pin yet, and the wrapped key was never pinned: the
/// manifest signs both.
#[test]
fn a_clone_refuses_trust_files_or_a_wrapped_key_the_manifest_doesnt_sign() {
    let other = Env::ready();
    let foreign_key = fs::read(other.store().join(".identity.age")).unwrap();
    let reader = "age1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqs3290gq\n";
    for (file, swap) in [
        (".identity.age", foreign_key.clone()),
        (".age-recipients", reader.as_bytes().to_vec()),
    ] {
        let (a, bare) = machine_a();
        a.ok(&["insert", "/x"], Some("v"));
        a.ok(&["sync"], None);
        let t = attacker(&bare);
        let r = t.path().join("r");
        let mut content = fs::read(r.join(file)).unwrap();
        if file == ".identity.age" {
            content = swap;
        } else {
            content.extend(swap);
        }
        fs::write(r.join(file), content).unwrap();
        git(&r, &["commit", "-qam", "rotate"]);
        git(&r, &["push", "-q"]);
        let c = Env::new();
        let o = c.run(&c.home, &["init", "--remote", bare.path().to_str().unwrap()], None);
        assert!(
            !o.ok && o.err.contains("differs from what its manifest signs"),
            "{file}: {}",
            o.err
        );
        assert!(!c.store().exists());
        // a machine that has the vault refuses the swapped key at sync, before signing anything
        if file == ".identity.age" {
            let err = a.fail(&["sync"], None);
            assert!(err.contains(".identity.age without the vault's signature"), "{err}");
        }
    }
}

#[test]
fn a_remote_that_deletes_the_wrapped_key_is_refused_at_sync() {
    let (a, bare) = machine_a();
    a.ok(&["insert", "/x"], Some("v"));
    a.ok(&["sync"], None);
    let t = attacker(&bare);
    let r = t.path().join("r");
    git(&r, &["rm", "-q", ".identity.age"]);
    git(&r, &["commit", "-qm", "cleanup"]);
    git(&r, &["push", "-q"]);
    let err = a.fail(&["sync"], None);
    assert!(err.contains(".identity.age without the vault's signature"), "{err}");
    assert!(a.store().join(".identity.age").exists());
}

#[test]
fn a_wrapped_key_that_isnt_the_vaults_is_never_unlocked() {
    let (a, _bare) = Env::format1();
    let other = Env::ready();
    fs::copy(other.config().join("identity.age"), a.config().join("identity.age")).unwrap();
    let r = a.run(
        &a.dir("proj/app"),
        &["unlock", "--ttl", "5m"],
        Some(&format!("{PASS}\n")),
    );
    assert!(!r.ok && r.err.contains("not the key of this vault"), "{}", r.err);
}

#[test]
fn trust_changes_pazz_makes_are_signed_and_a_hand_edit_is_signed_once_reviewed() {
    let (a, bare) = machine_a();
    a.ok(&["env", "protect", "uat", "--team"], None);
    let teammate = age::pq::Identity::generate().to_public().to_string();
    a.ok(&["init", "-p", "/empty", "-r", &teammate], None);
    a.ok(&["trust", "verify"], None);
    a.ok(&["sync"], None);
    // a teammate's reviewed change reaches a new machine signed: its clone accepts it
    let c = Env::new();
    c.ok(&["init", "--remote", bare.path().to_str().unwrap()], None);
    // an edit by hand: trusted and signed in one review
    let f = a.store().join(".pazz-protected");
    fs::write(&f, fs::read_to_string(&f).unwrap() + "qa\n").unwrap();
    assert!(a.fail(&["ls"], None).contains("pazz trust"));
    let r = a.run(&a.home, &["trust", "--yes"], None);
    assert!(r.ok && r.err.contains("signed"), "{} {}", r.out, r.err);
    a.ok(&["trust", "verify"], None);
}

#[test]
fn restoring_the_merge_driver_lines_keeps_the_vault_signed() {
    let (a, _bare) = machine_a();
    let attrs = a.store().join(".gitattributes");
    let stripped: String = fs::read_to_string(&attrs)
        .unwrap()
        .lines()
        .filter(|l| !l.contains("merge=pazz-manifest"))
        .map(|l| format!("{l}\n"))
        .collect();
    fs::write(&attrs, stripped).unwrap();
    a.ok(&["trust", "--yes"], None);
    a.ok(&["sync"], None);
    assert!(fs::read_to_string(&attrs).unwrap().contains("merge=pazz-manifest"));
    a.ok(&["trust", "verify"], None);
}

#[test]
fn a_manifest_naming_another_vault_is_refused() {
    let (a, _bare) = machine_a();
    a.ok(&["insert", "/x"], Some("v"));
    fs::write(a.config().join("vault.id"), "0".repeat(32)).unwrap();
    let err = a.fail(&["show", "/x"], None);
    assert!(err.contains("belongs to another vault"), "{err}");
}

#[test]
fn damaged_rollback_or_vault_id_state_is_an_error_not_first_use() {
    let (a, _bare) = machine_a();
    a.ok(&["insert", "/x"], Some("v"));
    a.ok(&["sync"], None);
    for f in ["manifest.acked", "vault.id"] {
        let p = a.config().join(f);
        let good = fs::read(&p).unwrap();
        fs::write(&p, b"\xff").unwrap();
        let err = a.fail(&["show", "/x"], None);
        assert!(err.contains("damaged") && err.contains(f), "{f}: {err}");
        fs::write(&p, good).unwrap();
    }
    // a missing file is first use
    fs::remove_file(a.config().join("manifest.acked")).unwrap();
    fs::remove_file(a.config().join("vault.id")).unwrap();
    assert_eq!(a.ok(&["show", "/x"], None), "v");
}

/// Two machines sharing a device id (a copied config dir) make different states with equal clocks.
#[test]
fn equal_clocks_with_different_entries_merge_as_concurrent_edits() {
    let (a, bare) = machine_a();
    let b = machine_b(&bare);
    fs::copy(a.config().join("device.id"), b.config().join("device.id")).unwrap();
    a.ok(&["insert", "/from-a"], Some("A"));
    b.ok(&["insert", "/from-b"], Some("B"));
    assert_eq!(manifest_of(&a)["clock"], manifest_of(&b)["clock"]);
    a.ok(&["sync"], None);
    b.ok(&["sync"], None);
    a.ok(&["sync"], None);
    for m in [&a, &b] {
        assert_eq!(m.ok(&["show", "/from-a"], None), "A");
        assert_eq!(m.ok(&["show", "/from-b"], None), "B");
    }
}

#[test]
fn sync_renews_the_signature_at_half_its_window_and_warns_near_expiry() {
    let (a, bare) = machine_a();
    a.ok(&["insert", "/x"], Some("v"));
    a.ok(&["sync"], None);
    let first = manifest_of(&a)["expires"].clone();
    // a day later: nothing to renew
    pz(&a, &["sync"], None, &[("PAZZ_TEST_NOW", &days_from_now(1))]);
    assert_eq!(manifest_of(&a)["expires"], first);
    // 12 days on, with 2 left: status and doctor say so; sync renews and pushes it
    let later = days_from_now(12);
    let r = pz(&a, &["status"], None, &[("PAZZ_TEST_NOW", &later)]);
    assert!(r.err.contains("expires at"), "{}", r.err);
    let r = pz(&a, &["doctor"], None, &[("PAZZ_TEST_NOW", &later)]);
    assert!(r.out.contains("expires at"), "{}", r.out);
    let r = pz(&a, &["sync"], None, &[("PAZZ_TEST_NOW", &later)]);
    assert!(r.ok && !r.err.contains("expires at"), "{}", r.err);
    assert_ne!(manifest_of(&a)["expires"], first);
    let t = attacker(&bare);
    let pushed: serde_json::Value =
        serde_json::from_slice(&fs::read(t.path().join("r/.pazz-manifest")).unwrap()).unwrap();
    assert_eq!(pushed["expires"], manifest_of(&a)["expires"]);
    // a developer's machine only warns: a month on, it still reads
    let r = pz(&a, &["show", "/x"], None, &[("PAZZ_TEST_NOW", &days_from_now(60))]);
    assert!(r.ok && r.out == "v", "{}", r.err);
}

#[test]
fn a_shorter_window_is_signed_into_the_vault() {
    let (a, _bare) = machine_a();
    assert_eq!(a.ok(&["trust", "window"], None).trim(), "14");
    a.ok(&["trust", "window", "3"], None);
    assert_eq!(manifest_of(&a)["window"], 3);
    assert!(a.fail(&["trust", "window", "0"], None).contains("1 to 365"));
    // renewed at half: a day and a half
    pz(&a, &["sync"], None, &[("PAZZ_TEST_NOW", &days_from_now(2))]);
    assert_eq!(manifest_of(&a)["window"], 3);
}

const NEW_PASS: &str = "a new correct horse";

fn upgrade(e: &Env, extra: &[&str]) -> Out {
    let mut args = vec!["vault", "upgrade", "--yes"];
    args.extend(extra);
    e.run(
        &e.dir("proj/app"),
        &args,
        Some(&format!("{PASS}\n{NEW_PASS}\n{NEW_PASS}\n")),
    )
}

#[test]
fn a_classic_vault_upgrades_to_post_quantum_keys_and_another_machine_follows() {
    let (a, bare) = Env::format1();
    let b = machine_b(&bare);
    a.unlock();
    let signers = fs::read_to_string(a.store().join(".pazz-signers")).unwrap();
    let tokens = a.dir("tokens");
    fs::create_dir(&tokens).unwrap();
    let r = upgrade(&a, &["--out", tokens.to_str().unwrap()]);
    assert!(r.ok, "{}", r.err);
    assert!(
        r.out.contains("app-prod") && r.err.contains("rotate long-lived secrets"),
        "{} {}",
        r.out,
        r.err
    );
    assert!(tokens.join("app-prod.token").exists());
    // every key that reads it is post-quantum; it signs as before
    assert!(
        fs::read_to_string(a.store().join(".identity.pub"))
            .unwrap()
            .starts_with("age1pq1")
    );
    for f in [".age-recipients", "proj/app/@prod/.age-recipients"] {
        let text = fs::read_to_string(a.store().join(f)).unwrap();
        assert!(
            text.lines()
                .filter(|l| !l.starts_with('#'))
                .all(|l| l.starts_with("age1pq1")),
            "{f}: {text}"
        );
    }
    assert_eq!(fs::read_to_string(a.store().join(".pazz-signers")).unwrap(), signers);
    assert_eq!(manifest_of(&a)["format"], 3);
    // the unlocked agent held the old key: it was locked, and the new passphrase opens the new key
    a.ok(&["unlock", "--ttl", "5m"], Some(&format!("{NEW_PASS}\n")));
    assert_eq!(a.ok(&["show", "db-url"], None), "old-db");
    a.ok(&["trust", "verify"], None);
    assert!(upgrade(&a, &[]).err.contains("nothing to upgrade"));
    a.ok(&["sync"], None);

    // another machine reviews the change like any other, and takes the new key with it
    assert!(b.fail(&["sync"], None).contains("changes who can read"));
    b.ok(&["git", "pull", "-q"], None);
    let r = b.run(&b.dir("proj/app"), &["trust", "--yes"], None);
    assert!(r.ok && r.err.contains("new key"), "{}", r.err);
    b.ok(&["unlock", "--ttl", "5m"], Some(&format!("{NEW_PASS}\n")));
    assert_eq!(b.ok(&["show", "db-url"], None), "old-db");
    b.ok(&["--env", "none", "insert", "/from-b"], Some("B"));
    b.ok(&["sync"], None);
    a.ok(&["sync"], None);
    assert_eq!(a.ok(&["show", "/from-b"], None), "B");
    assert_eq!(manifest_of(&a)["format"], 3);
}

#[test]
fn an_upgrade_drops_other_peoples_classic_keys_and_a_post_quantum_vault_takes_no_classic_key() {
    let (a, _bare) = Env::format1();
    a.unlock();
    #[expect(deprecated, reason = "a teammate's key from before vault format 3")]
    let classic = age::x25519::Identity::generate().to_public().to_string();
    let pq = age::pq::Identity::generate().to_public().to_string();
    assert!(
        a.fail(&["init", "-p", "/team", "-r", &pq], None)
            .contains("pazz vault upgrade")
    );
    a.ok(&["init", "-p", "/team", "-r", &classic], None);
    a.ok(&["--env", "none", "insert", "/team/x"], Some("v"));
    // an upgrade waits for what this machine hasn't pushed
    assert!(upgrade(&a, &[]).err.contains("pazz sync"));
    a.ok(&["sync"], None);
    let r = upgrade(&a, &["--out", a.home.to_str().unwrap()]);
    assert!(
        r.ok && r.out.contains("lose access") && r.out.contains(&classic[..20]),
        "{} {}",
        r.out,
        r.err
    );
    assert!(
        !fs::read_to_string(a.store().join("team/.age-recipients"))
            .unwrap()
            .contains(&classic)
    );
    a.ok(&["unlock", "--ttl", "5m"], Some(&format!("{NEW_PASS}\n")));
    assert!(
        a.fail(&["init", "-p", "/team", "-r", &classic], None)
            .contains("classic age key")
    );
    a.ok(&["init", "-p", "/team", "-r", &pq], None);
}

#[test]
fn a_failed_upgrade_leaves_the_vault_as_it_was() {
    let (a, _bare) = Env::format1();
    a.unlock();
    let before = fs::read_to_string(a.store().join(".identity.pub")).unwrap();
    // passphrases that differ stop it before anything changes
    let r = a.run(
        &a.dir("proj/app"),
        &["vault", "upgrade", "--yes", "--out", a.home.to_str().unwrap()],
        Some(&format!("{PASS}\none\ntwo\n")),
    );
    assert!(!r.ok && r.err.contains("differ"), "{}", r.err);
    assert_eq!(fs::read_to_string(a.store().join(".identity.pub")).unwrap(), before);
    a.unlock();
    assert_eq!(a.ok(&["show", "db-url"], None), "old-db");
}

#[test]
fn a_value_another_machine_wrote_before_it_saw_the_upgrade_is_re_encrypted_when_it_takes_the_new_key() {
    let (a, bare) = Env::format1();
    let b = machine_b(&bare);
    // b writes while a upgrades; b hasn't pushed yet
    b.ok(&["--env", "none", "insert", "/from-b"], Some("B"));
    a.unlock();
    assert!(upgrade(&a, &["--out", a.home.to_str().unwrap()]).ok);
    a.ok(&["unlock", "--ttl", "5m"], Some(&format!("{NEW_PASS}\n")));
    a.ok(&["sync"], None);

    let err = b.fail(&["sync"], None);
    let commit = err
        .split("pazz sync --trust ")
        .nth(1)
        .unwrap()
        .split('`')
        .next()
        .unwrap();
    // only the commit reviewed: a different one is refused
    assert!(
        b.fail(&["sync", "--trust", "0000000"], None)
            .contains("not the commit you reviewed")
    );
    // b is still unlocked with the old key: it reads its own value with it, then asks for the new one
    let r = b.run(
        &b.dir("proj/app"),
        &["sync", "--trust", commit],
        Some(&format!("{NEW_PASS}\n")),
    );
    assert!(r.ok && r.err.contains("re-encrypting"), "{} {}", r.out, r.err);
    b.ok(&["unlock", "--ttl", "5m"], Some(&format!("{NEW_PASS}\n")));
    assert_eq!(b.ok(&["show", "/from-b"], None), "B");
    b.ok(&["sync"], None);
    a.ok(&["sync"], None);
    assert_eq!(a.ok(&["show", "/from-b"], None), "B");
}

#[test]
fn a_version_from_before_the_upgrade_is_restored_with_the_old_passphrase() {
    let (a, _bare) = Env::format1();
    a.unlock();
    let before = a.ok(&["git", "rev-parse", "HEAD"], None);
    assert!(upgrade(&a, &["--out", a.home.to_str().unwrap()]).ok);
    a.ok(&["unlock", "--ttl", "5m"], Some(&format!("{NEW_PASS}\n")));
    a.ok(&["--env", "none", "insert", "-f", "db-url"], Some("rotated"));
    a.ok(
        &["history", "db-url", "--restore", before.trim()],
        Some(&format!("{PASS}\n")),
    );
    assert_eq!(a.ok(&["show", "db-url"], None), "old-db");
}

#[test]
fn an_upgrade_that_cannot_write_its_tokens_changes_nothing() {
    let (a, _bare) = Env::format1();
    a.unlock();
    let pubkey = fs::read_to_string(a.store().join(".identity.pub")).unwrap();
    let r = upgrade(&a, &["--out", a.dir("missing").to_str().unwrap()]);
    assert!(!r.ok && r.err.contains("can't create"), "{}", r.err);
    assert_eq!(fs::read_to_string(a.store().join(".identity.pub")).unwrap(), pubkey);
    a.unlock();
    assert_eq!(a.ok(&["show", "db-url"], None), "old-db");
}

#[test]
fn readers_another_machine_changed_before_it_saw_the_upgrade_are_made_post_quantum() {
    let (a, bare) = Env::format1();
    let b = machine_b(&bare);
    #[expect(deprecated, reason = "a teammate's key from before vault format 3")]
    let classic = age::x25519::Identity::generate().to_public().to_string();
    b.ok(&["init", "-p", "/x", "-r", &classic], None);
    b.ok(&["--env", "none", "insert", "/x/k"], Some("K"));
    a.unlock();
    assert!(upgrade(&a, &["--out", a.home.to_str().unwrap()]).ok);
    let err = b.fail(&["sync"], None);
    let commit = err
        .split("pazz sync --trust ")
        .nth(1)
        .unwrap()
        .split('`')
        .next()
        .unwrap();
    // without a terminal to confirm on, nothing is taken
    assert!(b.fail(&["sync", "--trust"], None).contains("not taken"));
    // a prefix of it is not enough
    assert!(
        b.fail(&["sync", "--trust", &commit[..7]], None)
            .contains("not the commit you reviewed")
    );
    let r = b.run(
        &b.dir("proj/app"),
        &["sync", "--trust", commit],
        Some(&format!("{NEW_PASS}\n")),
    );
    assert!(r.ok && r.err.contains("dropped the classic key"), "{} {}", r.out, r.err);
    let readers = fs::read_to_string(b.store().join("x/.age-recipients")).unwrap();
    assert!(
        !readers.contains(&classic) && readers.starts_with("age1pq1"),
        "{readers}"
    );
    b.ok(&["unlock", "--ttl", "5m"], Some(&format!("{NEW_PASS}\n")));
    assert_eq!(b.ok(&["show", "/x/k"], None), "K");
    a.ok(&["unlock", "--ttl", "5m"], Some(&format!("{NEW_PASS}\n")));
    // b's new readers for /x are a trust change for a, like any other
    let err = a.fail(&["sync"], None);
    let commit = err
        .split("pazz sync --trust ")
        .nth(1)
        .unwrap()
        .split('`')
        .next()
        .unwrap();
    a.ok(&["sync", "--trust", commit], None);
    assert_eq!(a.ok(&["show", "/x/k"], None), "K");
}

#[test]
fn a_changed_passphrase_keeps_the_key_and_another_machine_takes_it_when_asked() {
    const THIRD: &str = "a third correct horse";
    let (a, bare) = Env::format1();
    let b = machine_b(&bare);
    a.unlock();
    assert!(upgrade(&a, &["--out", a.home.to_str().unwrap()]).ok);
    let err = b.fail(&["sync"], None);
    let commit = err
        .split("pazz sync --trust ")
        .nth(1)
        .unwrap()
        .split('`')
        .next()
        .unwrap();
    b.ok(&["sync", "--trust", commit], Some(&format!("{NEW_PASS}\n")));
    let pubkey = fs::read_to_string(a.store().join(".identity.pub")).unwrap();

    // the wrong current passphrase changes nothing
    let r = a.run(
        &a.dir("proj/app"),
        &["vault", "passphrase"],
        Some(&format!("{PASS}\n{THIRD}\n{THIRD}\n")),
    );
    assert!(!r.ok, "{}", r.out);
    let r = a.run(
        &a.dir("proj/app"),
        &["vault", "passphrase"],
        Some(&format!("{NEW_PASS}\n{THIRD}\n{THIRD}\n")),
    );
    assert!(r.ok && r.err.contains("passphrase changed"), "{} {}", r.out, r.err);
    assert_eq!(fs::read_to_string(a.store().join(".identity.pub")).unwrap(), pubkey);
    a.ok(&["unlock", "--ttl", "5m"], Some(&format!("{THIRD}\n")));
    assert_eq!(a.ok(&["show", "db-url"], None), "old-db");

    // b keeps its own copy, and its passphrase, until it takes the new one
    let r = b.run(&b.dir("proj/app"), &["sync"], None);
    assert!(r.ok && r.err.contains("keeps the old one"), "{}", r.err);
    b.ok(&["unlock", "--ttl", "5m"], Some(&format!("{NEW_PASS}\n")));
    b.ok(&["lock"], None);
    let r = b.run(&b.dir("proj/app"), &["sync", "--trust"], None);
    assert!(r.ok && r.err.contains("now uses the new one"), "{}", r.err);
    b.ok(&["unlock", "--ttl", "5m"], Some(&format!("{THIRD}\n")));
    assert_eq!(b.ok(&["show", "db-url"], None), "old-db");

    // a wrapped key the manifest doesn't sign never replaces this machine's copy
    let local = walk(&b.home).into_iter().find(|p| p.ends_with("identity.age")).unwrap();
    let before = fs::read(&local).unwrap();
    fs::write(b.store().join(".identity.age"), "tampered").unwrap();
    let r = b.run(&b.dir("proj/app"), &["trust", "--yes"], None);
    assert!(!r.ok && r.err.contains("not taking it"), "{}", r.err);
    assert_eq!(fs::read(&local).unwrap(), before);
}
