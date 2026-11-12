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
        m.ok(&["verify"], None);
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
    a.ok(&["verify"], None);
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
    let err = a.fail(&["show", "/db"], None);
    assert!(err.contains("rollback"), "{err}");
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
    assert!(err.contains("deleted on the remote"), "{err}");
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
    assert!(err.contains("signed by neither"), "{err}");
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
    b.ok(&["verify"], None);
}

#[test]
fn verify_reports_missing_and_unsigned_entries() {
    let e = Env::ready();
    e.ok(&["insert", "a"], Some("1"));
    e.ok(&["insert", "b"], Some("2"));
    e.ok(&["verify"], None);
    fs::remove_file(e.store().join("proj/app/a.age")).unwrap();
    fs::copy(e.store().join("proj/app/b.age"), e.store().join("proj/app/c.age")).unwrap();
    let r = e.run(&e.dir("proj/app"), &["verify"], None);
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
