use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use tempfile::TempDir;

const PASS: &str = "correct horse";

struct Env {
    _home: TempDir,
    _rt: TempDir,
    home: PathBuf,
    rt: PathBuf,
}

struct Out {
    ok: bool,
    out: String,
    err: String,
}

impl Env {
    fn new() -> Env {
        let home = tempfile::Builder::new().prefix("pzh").tempdir_in("/tmp").unwrap();
        // short path: unix socket paths are length-limited
        let rt = tempfile::Builder::new().prefix("pzr").tempdir_in("/tmp").unwrap();
        let h = fs::canonicalize(home.path()).unwrap();
        let r = fs::canonicalize(rt.path()).unwrap();
        fs::create_dir_all(h.join("proj/app/api")).unwrap();
        fs::create_dir_all(h.join("proj/other")).unwrap();
        Env { _home: home, _rt: rt, home: h, rt: r }
    }

    fn store(&self) -> PathBuf {
        self.home.join("store")
    }

    fn dir(&self, rel: &str) -> PathBuf {
        self.home.join(rel)
    }

    fn raw(&self, cwd: &Path, args: &[&str], stdin: Option<&str>) -> Output {
        let mut c = Command::new(env!("CARGO_BIN_EXE_pazz"));
        c.args(args)
            .current_dir(cwd)
            .env("HOME", &self.home)
            .env("XDG_RUNTIME_DIR", &self.rt)
            .env("XDG_CONFIG_HOME", self.home.join(".config"))
            .env("PAZZ_DIR", self.store())
            .env("PAZZ_PASSPHRASE_STDIN", "1")
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@t")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@t")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = c.spawn().unwrap();
        let mut si = child.stdin.take().unwrap();
        if let Some(s) = stdin {
            si.write_all(s.as_bytes()).unwrap();
        }
        drop(si);
        child.wait_with_output().unwrap()
    }

    fn run(&self, cwd: &Path, args: &[&str], stdin: Option<&str>) -> Out {
        let o = self.raw(cwd, args, stdin);
        Out {
            ok: o.status.success(),
            out: String::from_utf8_lossy(&o.stdout).into(),
            err: String::from_utf8_lossy(&o.stderr).into(),
        }
    }

    /// Runs in proj/app, expects success, returns stdout.
    fn ok(&self, args: &[&str], stdin: Option<&str>) -> String {
        let r = self.run(&self.dir("proj/app"), args, stdin);
        assert!(r.ok, "pazz {args:?} failed: {}", r.err);
        r.out
    }

    fn fail(&self, args: &[&str], stdin: Option<&str>) -> String {
        let r = self.run(&self.dir("proj/app"), args, stdin);
        assert!(!r.ok, "pazz {args:?} should have failed, got: {}", r.out);
        r.err
    }

    fn init(&self) {
        self.ok(&["init"], Some(&format!("{PASS}\n{PASS}\n")));
    }

    fn unlock(&self) {
        self.ok(&["unlock", "--ttl", "5m"], Some(&format!("{PASS}\n")));
    }

    fn ready() -> Env {
        let e = Env::new();
        e.init();
        e.unlock();
        e
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = self.raw(&self.home, &["lock"], None);
    }
}

#[test]
fn init_creates_store_identity_and_git_repo() {
    let e = Env::new();
    e.init();
    assert!(e.store().join(".age-recipients").is_file());
    assert!(e.store().join(".identity.age").is_file());
    assert!(e.store().join(".git").is_dir());
    let rec = fs::read_to_string(e.store().join(".age-recipients")).unwrap();
    assert!(rec.trim().starts_with("age1"));
}

#[test]
fn init_twice_refuses_to_overwrite_identity() {
    let e = Env::new();
    e.init();
    let err = e.fail(&["init"], Some(&format!("{PASS}\n{PASS}\n")));
    assert!(err.contains("already exists"));
}

#[test]
fn init_rejects_mismatched_passphrases() {
    let e = Env::new();
    let err = e.fail(&["init"], Some("a\nb\n"));
    assert!(err.contains("differ"));
}

#[test]
fn secrets_are_encrypted_on_disk() {
    let e = Env::ready();
    e.ok(&["insert", "db"], Some("hunter2-plain"));
    let f = fs::read(e.store().join("proj/app/db.age")).unwrap();
    assert!(!String::from_utf8_lossy(&f).contains("hunter2-plain"));
}

#[test]
fn insert_then_show_roundtrip() {
    let e = Env::ready();
    e.ok(&["insert", "db"], Some("s3cret\n"));
    assert_eq!(e.ok(&["show", "db"], None), "s3cret");
}

#[test]
fn bare_name_shows_like_pass() {
    let e = Env::ready();
    e.ok(&["insert", "db"], Some("s3cret"));
    assert_eq!(e.ok(&["db"], None), "s3cret");
}

#[test]
fn multiline_value_preserved() {
    let e = Env::ready();
    e.ok(&["insert", "-m", "note"], Some("line1\nline2\n"));
    assert_eq!(e.ok(&["show", "note"], None), "line1\nline2");
}

#[test]
fn insert_works_while_locked() {
    let e = Env::new();
    e.init();
    e.ok(&["insert", "db"], Some("v1"));
    assert!(e.store().join("proj/app/db.age").is_file());
}

#[test]
fn show_while_locked_needs_passphrase() {
    let e = Env::new();
    e.init();
    e.ok(&["insert", "db"], Some("v1"));
    let err = e.fail(&["show", "db"], Some("wrong\n"));
    assert!(err.contains("wrong passphrase"));
    assert_eq!(e.ok(&["show", "db"], Some(&format!("{PASS}\n"))), "v1");
}

#[test]
fn insert_existing_requires_force() {
    let e = Env::ready();
    e.ok(&["insert", "db"], Some("one"));
    let err = e.fail(&["insert", "db"], Some("two"));
    assert!(err.contains("-f"));
    assert_eq!(e.ok(&["show", "db"], None), "one");
    e.ok(&["insert", "-f", "db"], Some("two"));
    assert_eq!(e.ok(&["show", "db"], None), "two");
}

#[cfg(unix)]
#[test]
fn unlock_status_lock_lifecycle() {
    let e = Env::new();
    e.init();
    assert_eq!(e.ok(&["status"], None).trim(), "locked");
    e.unlock();
    assert!(e.ok(&["status"], None).starts_with("unlocked"));
    e.ok(&["lock"], None);
    // give the agent a moment to exit
    std::thread::sleep(std::time::Duration::from_millis(300));
    assert_eq!(e.ok(&["status"], None).trim(), "locked");
}

#[cfg(unix)]
#[test]
fn unlocked_agent_serves_reads_without_passphrase() {
    let e = Env::ready();
    e.ok(&["insert", "db"], Some("v"));
    assert_eq!(e.run(&e.dir("proj/app"), &["show", "db"], None).out, "v");
}

#[cfg(unix)]
#[test]
fn agent_socket_is_private() {
    use std::os::unix::fs::PermissionsExt;
    let e = Env::ready();
    let sock = e.rt.join("pazz/agent.sock");
    assert_eq!(fs::metadata(&sock).unwrap().permissions().mode() & 0o077, 0);
    assert_eq!(fs::metadata(sock.parent().unwrap()).unwrap().permissions().mode() & 0o077, 0);
}

#[cfg(unix)]
#[test]
fn agent_expires_after_ttl() {
    let e = Env::new();
    e.init();
    e.ok(&["unlock", "--ttl", "2s"], Some(&format!("{PASS}\n")));
    assert!(e.ok(&["status"], None).starts_with("unlocked"));
    std::thread::sleep(std::time::Duration::from_secs(4));
    assert_eq!(e.ok(&["status"], None).trim(), "locked");
}

#[test]
fn child_directory_inherits_parent_secrets() {
    let e = Env::ready();
    e.ok(&["insert", "db"], Some("parent-db"));
    let r = e.run(&e.dir("proj/app/api"), &["show", "db"], None);
    assert!(r.ok, "{}", r.err);
    assert_eq!(r.out, "parent-db");
}

#[test]
fn nearest_scope_wins() {
    let e = Env::ready();
    e.ok(&["insert", "db"], Some("parent"));
    e.run(&e.dir("proj/app/api"), &["insert", "db"], Some("child"));
    assert_eq!(e.run(&e.dir("proj/app/api"), &["show", "db"], None).out, "child");
    assert_eq!(e.ok(&["show", "db"], None), "parent");
}

#[test]
fn sibling_and_child_secrets_not_visible_upward() {
    let e = Env::ready();
    e.run(&e.dir("proj/app/api"), &["insert", "tok"], Some("child-only"));
    e.run(&e.dir("proj/other"), &["insert", "x"], Some("sibling-only"));
    assert!(!e.run(&e.dir("proj/app"), &["show", "tok"], None).ok);
    assert!(!e.run(&e.dir("proj/app"), &["show", "x"], None).ok);
    assert!(!e.run(&e.dir("proj/app/api"), &["show", "x"], None).ok);
}

#[test]
fn absolute_path_addresses_store_root() {
    let e = Env::ready();
    e.ok(&["insert", "/global/key"], Some("g"));
    assert_eq!(e.run(&e.dir("proj/other"), &["show", "/global/key"], None).out, "g");
    assert!(e.store().join("global/key.age").is_file());
}

#[test]
fn root_secret_is_visible_everywhere() {
    let e = Env::ready();
    e.ok(&["insert", "/shared"], Some("s"));
    assert_eq!(e.run(&e.dir("proj/other"), &["show", "shared"], None).out, "s");
}

#[test]
fn pazz_marker_pins_scope_name_across_machines() {
    let e = Env::ready();
    fs::write(e.dir("proj/app/.pazz"), "myapp\n").unwrap();
    e.ok(&["insert", "db"], Some("v"));
    assert!(e.store().join("myapp/db.age").is_file());
    let r = e.run(&e.dir("proj/app/api"), &["show", "db"], None);
    assert_eq!(r.out, "v", "{}", r.err);
}

#[test]
fn path_traversal_rejected() {
    let e = Env::ready();
    assert!(e.fail(&["insert", "../evil"], Some("x")).contains("invalid"));
    assert!(e.fail(&["insert", "/a/../b"], Some("x")).contains("invalid"));
    assert!(e.fail(&["insert", ".git/hooks/x"], Some("x")).contains("invalid"));
}

#[test]
fn ls_shows_scope_tree_and_root_with_slash() {
    let e = Env::ready();
    e.ok(&["insert", "db"], Some("v"));
    e.run(&e.dir("proj/app/api"), &["insert", "tok"], Some("t"));
    e.run(&e.dir("proj/other"), &["insert", "x"], Some("t"));
    let scoped = e.ok(&["ls"], None);
    assert!(scoped.contains("db") && scoped.contains("tok") && !scoped.contains("x\n"));
    let all = e.ok(&["ls", "/"], None);
    assert!(all.contains("other") && all.contains("app") && all.contains("Password Store"));
}

#[test]
fn find_matches_name_keyword_description_without_decrypting() {
    let e = Env::new();
    e.init(); // locked on purpose: find must not need the key
    e.ok(&["insert", "prod/db", "-k", "postgres,prod", "-d", "main database"], Some("v"));
    for q in ["db", "postgres", "main data"] {
        assert!(e.ok(&["find", q], None).contains("prod/db"), "query {q}");
    }
    assert!(e.ok(&["find", "nomatch"], None).trim().is_empty());
}

#[test]
fn info_never_prints_the_secret() {
    let e = Env::ready();
    e.ok(&["insert", "db", "-k", "pg"], Some("topsecretvalue"));
    let out = e.ok(&["info", "pg"], None);
    assert!(out.contains("db") && !out.contains("topsecretvalue"));
}

#[test]
fn show_resolves_by_keyword() {
    let e = Env::ready();
    e.ok(&["insert", "prod/database-url", "-k", "postgres"], Some("pg://x"));
    assert_eq!(e.ok(&["show", "postgres"], None), "pg://x");
}

#[test]
fn ambiguous_keyword_lists_candidates() {
    let e = Env::ready();
    e.ok(&["insert", "a/one", "-k", "db"], Some("1"));
    e.ok(&["insert", "b/two", "-k", "db"], Some("2"));
    let err = e.fail(&["show", "db"], None);
    assert!(err.contains("ambiguous") && err.contains("a/one") && err.contains("b/two"));
}

#[test]
fn deeper_keyword_match_beats_shallower() {
    let e = Env::ready();
    e.ok(&["insert", "db-parent", "-k", "db"], Some("parent"));
    e.run(&e.dir("proj/app/api"), &["insert", "db-child", "-k", "db"], Some("child"));
    assert_eq!(e.run(&e.dir("proj/app/api"), &["show", "db"], None).out, "child");
}

#[test]
fn keyword_lookup_ignores_other_scopes() {
    let e = Env::ready();
    e.run(&e.dir("proj/other"), &["insert", "x", "-k", "secretkw"], Some("v"));
    assert!(e.fail(&["show", "secretkw"], None).contains("not found"));
}

#[test]
fn tag_adds_and_removes_keywords() {
    let e = Env::ready();
    e.ok(&["insert", "db"], Some("v"));
    e.ok(&["tag", "db", "a,b", "-d", "desc"], None);
    let info = e.ok(&["info", "db"], None);
    assert!(info.contains("a, b") && info.contains("desc"));
    e.ok(&["tag", "db", "a", "-r"], None);
    let info = e.ok(&["info", "db"], None);
    assert!(!info.contains("[a") && info.contains('b'));
}

#[test]
fn metadata_follows_mv_and_cp_and_rm() {
    let e = Env::ready();
    e.ok(&["insert", "db", "-k", "kw"], Some("v"));
    e.ok(&["cp", "db", "db2"], None);
    assert!(e.ok(&["info", "db2"], None).contains("kw"));
    e.ok(&["mv", "db2", "db3"], None);
    assert!(!e.store().join("proj/app/db2.meta").exists());
    assert!(e.store().join("proj/app/db3.meta").exists());
    e.ok(&["rm", "-f", "db3"], None);
    assert!(!e.store().join("proj/app/db3.meta").exists());
}

#[test]
fn generate_respects_length_and_charset() {
    let e = Env::ready();
    let out = e.ok(&["generate", "-n", "pw", "40"], None);
    let pw = out.trim();
    assert_eq!(pw.len(), 40);
    assert!(pw.chars().all(|c| c.is_ascii_alphanumeric()));
    assert_eq!(e.ok(&["show", "pw"], None), pw);
    assert_eq!(e.ok(&["generate", "pw2"], None).trim().len(), 25);
}

#[test]
fn generate_quiet_prints_nothing_but_stores() {
    let e = Env::ready();
    assert!(e.ok(&["generate", "-q", "pw"], None).is_empty());
    assert!(!e.ok(&["show", "pw"], None).is_empty());
}

#[test]
fn generate_refuses_overwrite_without_force() {
    let e = Env::ready();
    e.ok(&["generate", "-q", "pw"], None);
    let before = e.ok(&["show", "pw"], None);
    e.fail(&["generate", "-q", "pw"], None);
    assert_eq!(e.ok(&["show", "pw"], None), before);
    e.ok(&["generate", "-q", "-f", "pw"], None);
    assert_ne!(e.ok(&["show", "pw"], None), before);
}

#[test]
fn generate_in_place_keeps_extra_lines() {
    let e = Env::ready();
    e.ok(&["insert", "-m", "acct"], Some("oldpass\nuser: bob\n"));
    e.ok(&["generate", "-q", "-i", "acct", "12"], None);
    let v = e.ok(&["show", "acct"], None);
    let mut lines = v.lines();
    let first = lines.next().unwrap();
    assert_eq!(first.len(), 12);
    assert_ne!(first, "oldpass");
    assert_eq!(lines.next(), Some("user: bob"));
}

#[test]
fn generate_attaches_keywords() {
    let e = Env::ready();
    e.ok(&["generate", "-q", "key", "-k", "stripe"], None);
    assert!(e.ok(&["find", "stripe"], None).contains("key"));
}

#[test]
fn rm_requires_force_when_not_interactive() {
    let e = Env::ready();
    e.ok(&["insert", "db"], Some("v"));
    e.fail(&["rm", "db"], None);
    assert!(e.store().join("proj/app/db.age").exists());
    e.ok(&["rm", "-f", "db"], None);
    assert!(!e.store().join("proj/app/db.age").exists());
}

#[test]
fn rm_directory_needs_recursive() {
    let e = Env::ready();
    e.ok(&["insert", "grp/a"], Some("1"));
    e.ok(&["insert", "grp/b"], Some("2"));
    assert!(e.fail(&["rm", "-f", "grp"], None).contains("-r"));
    e.ok(&["rm", "-rf", "grp"], None);
    assert!(!e.store().join("proj/app/grp").exists());
}

#[test]
fn mv_and_cp_files_and_directories() {
    let e = Env::ready();
    e.ok(&["insert", "grp/a"], Some("1"));
    e.ok(&["insert", "grp/b"], Some("2"));
    e.ok(&["cp", "grp", "copy"], None);
    assert_eq!(e.ok(&["show", "copy/a"], None), "1");
    assert_eq!(e.ok(&["show", "grp/a"], None), "1");
    e.ok(&["mv", "grp", "moved"], None);
    assert_eq!(e.ok(&["show", "moved/b"], None), "2");
    assert!(e.fail(&["show", "grp/a"], None).contains("not found"));
}

#[test]
fn mv_file_into_existing_directory_keeps_name() {
    let e = Env::ready();
    e.ok(&["insert", "db"], Some("v"));
    e.ok(&["insert", "dir/x"], Some("x"));
    e.ok(&["mv", "db", "dir"], None);
    assert_eq!(e.ok(&["show", "dir/db"], None), "v");
}

#[test]
fn grep_searches_decrypted_contents() {
    let e = Env::ready();
    e.ok(&["insert", "a"], Some("host=example.com"));
    e.ok(&["insert", "b"], Some("other"));
    let out = e.ok(&["grep", "EXAMPLE"], None);
    assert!(out.contains("a: host=example.com") && !out.contains("b:"));
}

#[test]
fn run_injects_scope_secrets_as_env_vars() {
    let e = Env::ready();
    e.ok(&["insert", "db-url"], Some("pg://host/db"));
    let out = e.ok(&["run", "--no-mask", "--", "sh", "-c", "printf %s \"$DB_URL\""], None);
    assert_eq!(out, "pg://host/db");
}

#[test]
fn run_masks_secret_values_in_output() {
    let e = Env::ready();
    e.ok(&["insert", "token"], Some("sup3r-s3cret-value"));
    let r = e.run(&e.dir("proj/app"), &["run", "--", "sh", "-c", "echo $TOKEN; echo $TOKEN >&2"], None);
    assert!(r.ok);
    assert!(r.out.contains("***") && !r.out.contains("sup3r"));
    assert!(r.err.contains("***") && !r.err.contains("sup3r"));
}

#[test]
fn run_child_scope_overrides_parent_and_includes_parent() {
    let e = Env::ready();
    e.ok(&["insert", "shared"], Some("from-parent"));
    e.ok(&["insert", "name"], Some("parent-name"));
    e.run(&e.dir("proj/app/api"), &["insert", "name"], Some("child-name"));
    let r = e.run(
        &e.dir("proj/app/api"),
        &["run", "--no-mask", "--", "sh", "-c", "echo $SHARED $NAME"],
        None,
    );
    assert_eq!(r.out.trim(), "from-parent child-name");
}

#[test]
fn run_does_not_leak_child_or_sibling_scopes() {
    let e = Env::ready();
    e.run(&e.dir("proj/app/api"), &["insert", "tok"], Some("child"));
    e.run(&e.dir("proj/other"), &["insert", "x"], Some("sib"));
    let out = e.ok(&["run", "--no-mask", "--", "sh", "-c", "echo [$TOK][$X]"], None);
    assert_eq!(out.trim(), "[][]");
}

#[test]
fn run_env_names_are_sanitised() {
    let e = Env::ready();
    e.ok(&["insert", "my-api.key"], Some("val"));
    let out = e.ok(&["run", "--no-mask", "--", "sh", "-c", "echo $MY_API_KEY"], None);
    assert_eq!(out.trim(), "val");
}

#[test]
fn run_propagates_exit_code() {
    let e = Env::ready();
    e.ok(&["insert", "x"], Some("value"));
    let r = e.raw(&e.dir("proj/app"), &["run", "--", "sh", "-c", "exit 7"], None);
    assert_eq!(r.status.code(), Some(7));
}

#[test]
fn edit_updates_secret_via_editor() {
    let e = Env::ready();
    e.ok(&["insert", "db"], Some("old"));
    let script = e.home.join("ed.sh");
    fs::write(&script, "#!/bin/sh\nprintf new > \"$1\"\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let mut c = Command::new(env!("CARGO_BIN_EXE_pazz"));
    c.args(["edit", "db"])
        .current_dir(e.dir("proj/app"))
        .env("HOME", &e.home)
        .env("XDG_RUNTIME_DIR", &e.rt)
        .env("XDG_CONFIG_HOME", e.home.join(".config"))
        .env("PAZZ_DIR", e.store())
        .env("EDITOR", &script)
        .env("GIT_AUTHOR_NAME", "t")
        .env("GIT_AUTHOR_EMAIL", "t@t")
        .env("GIT_COMMITTER_NAME", "t")
        .env("GIT_COMMITTER_EMAIL", "t@t");
    assert!(c.output().unwrap().status.success());
    assert_eq!(e.ok(&["show", "db"], None), "new");
}

#[test]
fn every_change_is_committed_to_git() {
    let e = Env::ready();
    let count = |e: &Env| e.ok(&["git", "rev-list", "--count", "HEAD"], None).trim().parse::<u32>().unwrap();
    let before = count(&e);
    e.ok(&["insert", "db"], Some("v"));
    e.ok(&["rm", "-f", "db"], None);
    assert_eq!(count(&e), before + 2);
}

#[test]
fn multiple_recipients_can_all_decrypt() {
    let e = Env::ready();
    let other = age::x25519::Identity::generate();
    e.ok(&["init", "-p", "/team", "-r", &other.to_public().to_string()], None);
    e.ok(&["insert", "/team/shared"], Some("for-both"));
    let ct = fs::read(e.store().join("team/shared.age")).unwrap();
    let pt = age::decrypt(&other, &ct).unwrap();
    assert_eq!(pt, b"for-both");
    assert_eq!(e.ok(&["show", "/team/shared"], None), "for-both");
}

#[test]
fn changing_recipients_reencrypts_existing_secrets() {
    let e = Env::ready();
    e.ok(&["insert", "/team/old"], Some("legacy"));
    let other = age::x25519::Identity::generate();
    e.ok(&["init", "-p", "/team", "-r", &other.to_public().to_string()], None);
    let ct = fs::read(e.store().join("team/old.age")).unwrap();
    assert!(age::decrypt(&other, &ct).is_ok());
}

#[test]
fn second_machine_clones_store_and_reads_same_secrets() {
    let a = Env::new();
    a.init();
    let bare = tempfile::tempdir().unwrap();
    let ok = |o: Output| assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    ok(Command::new("git").args(["init", "-q", "--bare", "-b", "main"]).arg(bare.path()).output().unwrap());
    a.ok(&["insert", "/shared/db"], Some("synced-value"));
    a.ok(&["git", "remote", "add", "origin", bare.path().to_str().unwrap()], None);
    a.ok(&["git", "push", "-q", "-u", "origin", "main"], None);

    let b = Env::new();
    b.ok(&["init", "--remote", bare.path().to_str().unwrap()], None);
    b.ok(&["unlock", "--ttl", "5m"], Some(&format!("{PASS}\n")));
    assert_eq!(b.ok(&["show", "/shared/db"], None), "synced-value");

    b.ok(&["insert", "/shared/from-b"], Some("hello-a"));
    b.ok(&["sync"], None);
    a.ok(&["sync"], None);
    a.unlock();
    assert_eq!(a.ok(&["show", "/shared/from-b"], None), "hello-a");
}

#[test]
fn clone_with_wrong_passphrase_cannot_decrypt() {
    let a = Env::new();
    a.init();
    a.ok(&["insert", "/s"], Some("v"));
    let bare = tempfile::tempdir().unwrap();
    Command::new("git").args(["init", "-q", "--bare", "-b", "main"]).arg(bare.path()).output().unwrap();
    a.ok(&["git", "remote", "add", "origin", bare.path().to_str().unwrap()], None);
    a.ok(&["git", "push", "-q", "-u", "origin", "main"], None);
    let b = Env::new();
    b.ok(&["init", "--remote", bare.path().to_str().unwrap()], None);
    assert!(b.fail(&["unlock"], Some("nope\n")).contains("wrong passphrase"));
}

#[test]
fn completions_emit_script() {
    let e = Env::new();
    assert!(e.ok(&["completions", "bash"], None).contains("pazz"));
}

#[test]
fn bad_ttl_rejected() {
    let e = Env::new();
    e.init();
    e.fail(&["unlock", "--ttl", "5x"], Some(&format!("{PASS}\n")));
}
