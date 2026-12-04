mod common;
use common::*;
use std::fs;
use std::path::PathBuf;

struct Multi {
    e: Env,
    personal: PathBuf,
    work: PathBuf,
    loose: PathBuf,
}

const P_PASS: &str = "personal-pass";
const W_PASS: &str = "work-pass";

impl Multi {
    /// Two vaults with different passphrases, each bound to its own directory tree.
    fn new() -> Multi {
        let e = Env::new();
        let personal = e.dir("personal");
        let work = e.dir("clients/acme");
        let loose = e.dir("scratch");
        for d in [&personal, &work, &loose] {
            fs::create_dir_all(d).unwrap();
        }
        let home = e.home.clone();
        let ok = |args: &[&str], stdin: &str, cwd: &std::path::Path| {
            let r = e.run(cwd, args, Some(stdin));
            assert!(r.ok, "pazz {args:?}: {}", r.err);
        };
        ok(
            &["init", "--vault", "personal"],
            &format!("{P_PASS}\n{P_PASS}\n"),
            &home,
        );
        ok(&["init", "--vault", "work"], &format!("{W_PASS}\n{W_PASS}\n"), &home);
        ok(&["bind", "personal"], "", &personal);
        ok(&["bind", "work"], "", &work);
        Multi {
            e,
            personal,
            work,
            loose,
        }
    }

    fn unlock_all(&self) {
        let r = self.e.run(
            &self.e.home,
            &["unlock", "--all"],
            Some(&format!("{P_PASS}\n{W_PASS}\n")),
        );
        assert!(r.ok, "{}", r.err);
    }

    fn ok(&self, cwd: &std::path::Path, args: &[&str], stdin: Option<&str>) -> String {
        let r = self.e.run(cwd, args, stdin);
        assert!(r.ok, "pazz {args:?} in {cwd:?}: {}", r.err);
        r.out
    }

    fn fail(&self, cwd: &std::path::Path, args: &[&str], stdin: Option<&str>) -> String {
        let r = self.e.run(cwd, args, stdin);
        assert!(!r.ok, "pazz {args:?} should fail, got {}", r.out);
        r.err
    }
}

impl Drop for Multi {
    fn drop(&mut self) {
        let _ = self.e.raw(&self.e.home, &["lock", "--all"], None);
    }
}

#[test]
fn each_vault_has_its_own_repo_identity_and_store() {
    let m = Multi::new();
    let h = &m.e.home;
    assert!(h.join(".pazz-stores/personal/.git").is_dir());
    assert!(h.join(".pazz-stores/work/.git").is_dir());
    let key = |v: &str| fs::read_to_string(h.join(format!(".pazz-stores/{v}/.age-recipients"))).unwrap();
    assert_ne!(key("personal"), key("work"));
}

#[test]
fn secrets_land_in_the_bound_vault_only() {
    let m = Multi::new();
    m.unlock_all();
    m.ok(&m.work, &["insert", "db"], Some("work-db"));
    m.ok(&m.personal, &["insert", "db"], Some("personal-db"));
    assert_eq!(m.ok(&m.work, &["show", "db"], None), "work-db");
    assert_eq!(m.ok(&m.personal, &["show", "db"], None), "personal-db");
    let h = &m.e.home;
    assert!(h.join(".pazz-stores/work/clients/acme/db.age").is_file());
    assert!(h.join(".pazz-stores/personal/personal/db.age").is_file());
    assert!(!h.join(".pazz-stores/work/personal").exists());
}

#[test]
fn lookups_never_fall_through_to_another_vault() {
    let m = Multi::new();
    m.unlock_all();
    m.ok(&m.personal, &["insert", "bank", "-k", "banking"], Some("p"));
    assert!(m.fail(&m.work, &["show", "bank"], None).contains("not found"));
    assert!(m.fail(&m.work, &["show", "banking"], None).contains("not found"));
    assert!(m.ok(&m.work, &["find", "bank"], None).trim().is_empty());
    assert!(!m.ok(&m.work, &["ls", "/"], None).contains("bank"));
}

#[test]
fn run_injects_only_the_bound_vault_and_names_it() {
    let m = Multi::new();
    m.unlock_all();
    m.ok(&m.personal, &["insert", "/pers-secret"], Some("pv-123456"));
    m.ok(&m.work, &["insert", "/work-secret"], Some("wv-123456"));
    let r = m.e.run(
        &m.work,
        &[
            "run",
            "--no-mask",
            "--",
            "sh",
            "-c",
            "echo [$WORK_SECRET][$PERS_SECRET]",
        ],
        None,
    );
    assert!(r.ok, "{}", r.err);
    assert_eq!(r.out.trim(), "[wv-123456][]");
    assert!(r.err.contains("vault: work"));
}

#[test]
fn unbound_directory_is_an_error_when_several_vaults_exist() {
    let m = Multi::new();
    let err = m.fail(&m.loose, &["ls"], None);
    assert!(err.contains("no vault bound") && err.contains("personal") && err.contains("work"));
    m.fail(&m.loose, &["insert", "x"], Some("v"));
    m.fail(&m.loose, &["run", "--", "true"], None);
}

#[test]
fn single_named_vault_applies_everywhere() {
    let e = Env::new();
    e.ok(&["init", "--vault", "solo"], Some("p\np\n"));
    assert_eq!(e.ok(&["which"], None).trim(), "solo");
    e.ok(&["unlock"], Some("p\n"));
    e.ok(&["insert", "x"], Some("v"));
    e.ok(&["lock"], None);
}

/// A `gh` that only records how it was called, put first on PATH.
fn fake_gh(e: &Env) -> (String, PathBuf) {
    use std::os::unix::fs::PermissionsExt;
    let bin = e.dir("ghbin");
    fs::create_dir_all(&bin).unwrap();
    let log = bin.join("args");
    let gh = bin.join("gh");
    fs::write(&gh, format!("#!/bin/sh\necho \"$@\" > {}\n", log.display())).unwrap();
    fs::set_permissions(&gh, fs::Permissions::from_mode(0o755)).unwrap();
    (format!("{}:{}", bin.display(), std::env::var("PATH").unwrap()), log)
}

/// What `init --vault acme` asked `gh` to do, with a stand-in `gh` that only records its arguments.
fn gh_call_for_init(extra: &[&str]) -> String {
    let e = Env::new();
    let (path, log) = fake_gh(&e);
    let mut args = vec!["init", "--vault", "acme"];
    args.extend_from_slice(extra);
    let r = e.raw_env(&e.dir("proj/app"), &args, Some("p\np\n"), &[("PATH", &path)]);
    assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
    fs::read_to_string(log).unwrap()
}

#[test]
fn github_repo_is_named_for_its_vault_unless_given() {
    assert!(gh_call_for_init(&["--github"]).starts_with("repo create pazz-vault-acme --private"));
    assert!(gh_call_for_init(&["--github", "acme-org/custom"]).starts_with("repo create acme-org/custom --private"));
}

#[test]
fn bindings_apply_to_subdirectories_and_longest_path_wins() {
    let m = Multi::new();
    let deep = m.work.join("project/api");
    fs::create_dir_all(&deep).unwrap();
    assert_eq!(m.ok(&deep, &["which"], None).trim(), "work");
    m.ok(&deep, &["bind", "personal"], None);
    assert_eq!(m.ok(&deep, &["which"], None).trim(), "personal");
    assert_eq!(m.ok(&m.work, &["which"], None).trim(), "work");
    m.ok(&deep, &["unbind"], None);
    assert_eq!(m.ok(&deep, &["which"], None).trim(), "work");
}

#[test]
fn binding_to_unknown_vault_rejected() {
    let m = Multi::new();
    assert!(m.fail(&m.loose, &["bind", "nope"], None).contains("unknown vault"));
}

#[test]
fn choosing_another_vault_needs_a_terminal() {
    let m = Multi::new();
    m.unlock_all();
    m.ok(&m.personal, &["insert", "pw"], Some("personal-secret"));
    let err = m.fail(&m.work, &["--vault", "personal", "show", "/personal/pw"], None);
    assert!(err.contains("needs a terminal") && err.contains("bound to work"));
    let r =
        m.e.raw_env(&m.work, &["show", "/personal/pw"], None, &[("PAZZ_VAULT", "personal")]);
    assert!(!r.status.success());
    assert!(String::from_utf8_lossy(&r.stderr).contains("needs a terminal"));
}

#[test]
fn naming_the_bound_vault_explicitly_is_fine() {
    let m = Multi::new();
    m.unlock_all();
    m.ok(&m.work, &["insert", "k"], Some("v"));
    assert_eq!(m.ok(&m.work, &["--vault", "work", "show", "k"], None), "v");
    let r = m.e.raw_env(&m.work, &["show", "k"], None, &[("PAZZ_VAULT", "work")]);
    assert!(r.status.success());
}

#[test]
fn override_is_refused_even_for_unbound_directories_without_a_terminal() {
    let m = Multi::new();
    m.unlock_all();
    m.ok(&m.work, &["insert", "k"], Some("v"));
    m.fail(&m.loose, &["--vault", "work", "show", "/clients/acme/k"], None);
}

#[test]
fn project_files_cannot_choose_a_vault() {
    let m = Multi::new();
    m.unlock_all();
    m.ok(&m.personal, &["insert", "/crown-jewels"], Some("personal-only"));
    // a cloned repo planting a marker file must not redirect to another vault
    fs::write(m.work.join(".pazz"), "vault = personal\n").unwrap();
    fs::write(m.work.join(".pazzrc"), "vault = personal\n").unwrap();
    assert_eq!(m.ok(&m.work, &["which"], None).trim(), "work");
    assert!(m.fail(&m.work, &["show", "/crown-jewels"], None).contains("not found"));
}

#[test]
fn unlocking_one_vault_leaves_the_other_locked() {
    let m = Multi::new();
    m.unlock_all();
    m.ok(&m.work, &["insert", "w"], Some("wv"));
    m.ok(&m.personal, &["insert", "p"], Some("pv"));
    m.ok(&m.work, &["lock", "--all"], None);
    wait_for(|| !m.ok(&m.work, &["status"], None).contains("unlocked"));
    m.ok(&m.work, &["unlock"], Some(&format!("{W_PASS}\n")));
    assert_eq!(m.ok(&m.work, &["show", "w"], None), "wv");
    // personal still needs its own passphrase; the work passphrase must not open it
    let err = m.fail(&m.personal, &["show", "p"], Some(&format!("{W_PASS}\n")));
    assert!(err.contains("wrong passphrase"));
    let st = m.ok(&m.work, &["status"], None);
    assert!(st.contains("work: unlocked") && st.contains("personal: locked") && st.contains("this directory"));
}

#[test]
fn each_vault_has_its_own_agent_socket() {
    let m = Multi::new();
    m.unlock_all();
    assert!(m.e.rt.join("pazz/work.sock").exists());
    assert!(m.e.rt.join("pazz/personal.sock").exists());
}

#[test]
fn lock_applies_to_one_vault_or_all() {
    let m = Multi::new();
    m.unlock_all();
    m.ok(&m.work, &["lock"], None);
    wait_for(|| m.ok(&m.work, &["status"], None).contains("work: locked"));
    assert!(m.ok(&m.work, &["status"], None).contains("personal: unlocked"));
    m.ok(&m.work, &["lock", "--all"], None);
    wait_for(|| !m.ok(&m.work, &["status"], None).contains("unlocked"));
}

#[test]
fn unlock_with_the_wrong_vaults_passphrase_fails() {
    let m = Multi::new();
    let err = m.fail(&m.work, &["unlock"], Some(&format!("{P_PASS}\n")));
    assert!(err.contains("wrong passphrase"));
}

#[test]
fn cross_vault_copy_is_refused_without_a_terminal_and_copies_nothing() {
    let m = Multi::new();
    m.unlock_all();
    m.ok(&m.personal, &["insert", "aws"], Some("key"));
    let err = m.fail(&m.personal, &["cp", "aws", "work:aws"], None);
    assert!(err.contains("needs a terminal"));
    assert!(!m.e.home.join(".pazz-stores/work/personal/aws.age").exists());
    m.fail(&m.personal, &["mv", "aws", "work:aws"], None);
    assert!(m.e.home.join(".pazz-stores/personal/personal/aws.age").exists());
}

#[test]
fn vault_qualified_paths_within_one_vault_need_no_confirmation() {
    let m = Multi::new();
    m.unlock_all();
    m.ok(&m.work, &["insert", "a"], Some("v"));
    m.ok(&m.work, &["cp", "work:a", "work:b"], None);
    assert_eq!(m.ok(&m.work, &["show", "b"], None), "v");
}

#[test]
fn adding_a_named_vault_keeps_the_existing_single_store_as_default() {
    let e = Env::new();
    e.init();
    e.unlock();
    e.ok(&["insert", "legacy"], Some("old"));
    e.ok(&["init", "--vault", "work"], Some("w\nw\n"));
    let ls = e.ok(&["vault", "ls"], None);
    assert!(ls.contains("default") && ls.contains("work"));
    // two vaults now, nothing bound: must choose explicitly
    assert!(e.fail(&["show", "legacy"], None).contains("no vault bound"));
    e.ok(&["bind", "default"], None);
    assert_eq!(e.ok(&["show", "legacy"], None), "old");
}

#[test]
fn vault_names_are_validated() {
    let e = Env::new();
    for bad in ["../x", "A B", "", "a/b"] {
        let r = e.run(&e.home, &["init", "--vault", bad], Some("p\np\n"));
        assert!(!r.ok, "{bad:?} should be rejected");
    }
}

#[test]
fn vault_add_ls_rm() {
    let e = Env::new();
    e.ok(&["vault", "add", "a"], None);
    assert!(e.fail(&["vault", "add", "a"], None).contains("already exists"));
    assert!(e.ok(&["vault", "ls"], None).contains('a'));
    e.ok(&["vault", "rm", "a"], None);
    assert!(e.fail(&["vault", "rm", "a"], None).contains("unknown vault"));
}

#[test]
fn removing_a_vault_drops_its_bindings_but_keeps_files() {
    let m = Multi::new();
    m.ok(&m.work, &["vault", "rm", "work"], None);
    assert!(m.e.home.join(".pazz-stores/work/.git").is_dir());
    // work dir is no longer bound; only personal remains so it becomes the sole vault
    assert_eq!(m.ok(&m.work, &["which"], None).trim(), "personal");
}

#[test]
fn which_is_script_friendly() {
    let m = Multi::new();
    assert_eq!(m.ok(&m.work, &["which"], None), "work\n");
    m.fail(&m.loose, &["which"], None);
}

#[test]
fn same_scope_name_in_two_vaults_stays_separate() {
    let m = Multi::new();
    m.unlock_all();
    m.ok(&m.work, &["insert", "/shared/name"], Some("W"));
    m.ok(&m.personal, &["insert", "/shared/name"], Some("P"));
    assert_eq!(m.ok(&m.work, &["show", "/shared/name"], None), "W");
    assert_eq!(m.ok(&m.personal, &["show", "/shared/name"], None), "P");
}

#[test]
fn per_vault_remote_clone_on_second_machine() {
    let a = Env::new();
    a.ok(&["init", "--vault", "work"], Some("w\nw\n"));
    a.ok(&["unlock"], Some("w\n"));
    a.ok(&["insert", "/k"], Some("synced"));
    let bare = tempfile::tempdir().unwrap();
    std::process::Command::new("git")
        .args(["init", "-q", "--bare", "-b", "main"])
        .arg(bare.path())
        .output()
        .unwrap();
    a.ok(&["git", "remote", "add", "origin", bare.path().to_str().unwrap()], None);
    a.ok(&["git", "push", "-q", "-u", "origin", "main"], None);

    let b = Env::new();
    b.ok(
        &["init", "--vault", "work", "--remote", bare.path().to_str().unwrap()],
        None,
    );
    b.ok(&["unlock"], Some("w\n"));
    assert_eq!(b.ok(&["show", "/k"], None), "synced");
}
