mod common;
use common::*;
use std::fs;
use std::process::{Command, Output};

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
fn a_value_piped_with_windows_line_ends_is_stored_without_them() {
    let e = Env::ready();
    e.ok(&["insert", "db"], Some("s3cret\r\n"));
    assert_eq!(e.ok(&["show", "db"], None), "s3cret");
}

#[test]
fn a_mistyped_command_is_an_error_not_a_secret_lookup() {
    let e = Env::ready();
    assert!(e.fail(&["lsit"], None).contains("unrecognized subcommand"));
}

#[test]
fn multiline_value_preserved() {
    let e = Env::ready();
    e.ok(&["insert", "-m", "note"], Some("line1\nline2\n"));
    assert_eq!(e.ok(&["show", "note"], None), "line1\nline2");
}

#[test]
fn insert_while_locked_needs_the_key_to_sign_and_writes_nothing_without_it() {
    let e = Env::new();
    e.init();
    // stdin is consumed by the value, so no passphrase arrives
    e.fail(&["insert", "db"], Some("v1"));
    assert!(!e.store().join("proj/app/db.age").exists());
}

#[test]
fn show_while_locked_needs_passphrase() {
    let e = Env::ready();
    e.ok(&["insert", "db"], Some("v1"));
    e.ok(&["lock"], None);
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
    wait_for(|| e.ok(&["status"], None).trim() == "locked");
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
    let sock = e.rt.join("pazz/default.sock");
    assert_eq!(fs::metadata(&sock).unwrap().permissions().mode() & 0o077, 0);
    assert_eq!(
        fs::metadata(sock.parent().unwrap()).unwrap().permissions().mode() & 0o077,
        0
    );
}

#[cfg(unix)]
#[test]
fn agent_expires_after_ttl() {
    let e = Env::new();
    e.init();
    e.ok(&["unlock", "--ttl", "5s"], Some(&format!("{PASS}\n")));
    assert!(e.ok(&["status"], None).starts_with("unlocked"));
    wait_for(|| e.ok(&["status"], None).trim() == "locked");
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
fn scope_alias_pins_a_stable_scope_name() {
    let e = Env::ready();
    e.ok(&["scope", "set", "myapp"], None);
    e.ok(&["insert", "db"], Some("v"));
    assert!(e.store().join("myapp/db.age").is_file());
    let r = e.run(&e.dir("proj/app/api"), &["show", "db"], None);
    assert_eq!(r.out, "v", "{}", r.err);
    assert_eq!(
        e.run(&e.dir("proj/app/api"), &["which", "--scope"], None).out.trim(),
        "myapp/api"
    );
    assert!(e.ok(&["scope", "ls"], None).contains("myapp"));
    e.ok(&["scope", "unset"], None);
    assert_eq!(e.ok(&["which", "--scope"], None).trim(), "proj/app");
}

#[test]
fn project_files_cannot_pick_the_scope() {
    let e = Env::ready();
    e.run(
        &e.dir("proj/other"),
        &["insert", "/proj/other/prod-token"],
        Some("prod-secret"),
    );
    // a cloned repo planting a marker must not be able to read another project's scope
    fs::write(e.dir("proj/app/.pazz"), "proj/other\n").unwrap();
    fs::write(e.dir("proj/app/.pazz"), "../../etc\n").unwrap();
    assert_eq!(e.ok(&["which", "--scope"], None).trim(), "proj/app");
    assert!(e.fail(&["show", "prod-token"], None).contains("not found"));
    let r = e.run(
        &e.dir("proj/app"),
        &["run", "--no-mask", "--", "sh", "-c", "echo [$PROD_TOKEN]"],
        None,
    );
    assert_eq!(r.out.trim(), "[]");
}

#[test]
fn hidden_directories_explain_the_scope_command() {
    let e = Env::ready();
    let dot = e.dir(".dotfiles/zsh");
    fs::create_dir_all(&dot).unwrap();
    let r = e.run(&dot, &["insert", "x"], Some("v"));
    assert!(!r.ok && r.err.contains("pazz scope set"));
    e.ok(&["scope", "set", "dots", dot.to_str().unwrap()], None);
    assert!(e.run(&dot, &["insert", "x"], Some("v")).ok);
}

#[cfg(unix)]
#[test]
fn planted_symlinks_in_the_store_are_never_followed() {
    use std::os::unix::fs::symlink;
    let e = Env::ready();
    let victim = e.home.join("victim.txt");
    fs::write(&victim, "precious").unwrap();
    let dir = e.store().join("proj/app");
    fs::create_dir_all(&dir).unwrap();
    // predictable temp name used by older versions, and a symlinked secret
    symlink(&victim, dir.join("x.tmp")).unwrap();
    symlink(&victim, dir.join("y.age")).unwrap();
    e.ok(&["insert", "x"], Some("v"));
    assert_eq!(fs::read_to_string(&victim).unwrap(), "precious");
    assert!(e.fail(&["show", "y"], None).contains("not found"));
    assert!(e.fail(&["insert", "-f", "y"], Some("v")).contains("symlink"));
    assert_eq!(fs::read_to_string(&victim).unwrap(), "precious");
}

#[cfg(unix)]
#[test]
fn symlinked_directories_in_the_store_are_refused() {
    use std::os::unix::fs::symlink;
    let e = Env::ready();
    let outside = e.home.join("outside");
    fs::create_dir_all(&outside).unwrap();
    fs::create_dir_all(e.store().join("proj")).unwrap();
    symlink(&outside, e.store().join("proj/app")).unwrap();
    let r = e.run(&e.dir("proj/app"), &["insert", "x"], Some("v"));
    assert!(!r.ok && r.err.contains("symlink"));
    assert!(fs::read_dir(&outside).unwrap().next().is_none());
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
    let e = Env::ready();
    e.ok(
        &["insert", "prod/db", "-k", "postgres,prod", "-d", "main database"],
        Some("v"),
    );
    e.ok(&["lock"], None); // find must not need the key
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
    e.run(
        &e.dir("proj/app/api"),
        &["insert", "db-child", "-k", "db"],
        Some("child"),
    );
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
    let r = e.run(
        &e.dir("proj/app"),
        &["run", "--", "sh", "-c", "echo $TOKEN; echo $TOKEN >&2"],
        None,
    );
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
        .env("GIT_COMMITTER_EMAIL", "t@t")
        .env("PAZZ_REVEAL", "1");
    for k in AGENT_ENV {
        c.env_remove(k);
    }
    assert!(c.output().unwrap().status.success());
    assert_eq!(e.ok(&["show", "db"], None), "new");
}

#[test]
fn every_change_is_committed_to_git() {
    let e = Env::ready();
    let count = |e: &Env| {
        e.ok(&["git", "rev-list", "--count", "HEAD"], None)
            .trim()
            .parse::<u32>()
            .unwrap()
    };
    let before = count(&e);
    e.ok(&["insert", "db"], Some("v"));
    e.ok(&["rm", "-f", "db"], None);
    assert_eq!(count(&e), before + 2);
}

#[test]
fn multiple_recipients_can_all_decrypt() {
    let e = Env::ready();
    let other = age::pq::Identity::generate();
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
    let other = age::pq::Identity::generate();
    e.ok(&["init", "-p", "/team", "-r", &other.to_public().to_string()], None);
    let ct = fs::read(e.store().join("team/old.age")).unwrap();
    assert!(age::decrypt(&other, &ct).is_ok());
}

#[test]
fn second_machine_clones_store_and_reads_same_secrets() {
    let a = Env::ready();
    let bare = tempfile::tempdir().unwrap();
    let ok = |o: Output| assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    ok(Command::new("git")
        .args(["init", "-q", "--bare", "-b", "main"])
        .arg(bare.path())
        .output()
        .unwrap());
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
fn clone_keeps_signed_files_byte_exact_when_git_converts_line_endings() {
    let a = Env::ready();
    a.ok(&["insert", "/shared/db"], Some("crlf-value"));
    let bare = tempfile::tempdir().unwrap();
    Command::new("git")
        .args(["init", "-q", "--bare", "-b", "main"])
        .arg(bare.path())
        .output()
        .unwrap();
    a.ok(&["git", "remote", "add", "origin", bare.path().to_str().unwrap()], None);
    a.ok(&["git", "push", "-q", "-u", "origin", "main"], None);

    let b = Env::new();
    // both ways git converts: core.autocrlf, and a `text` attribute from the user's own attributes
    fs::write(b.home.join(".gitattributes-global"), "* text eol=crlf\n").unwrap();
    fs::write(
        b.home.join(".gitconfig"),
        format!(
            "[core]\n\tautocrlf = true\n\tattributesFile = {}\n",
            b.home.join(".gitattributes-global").display()
        ),
    )
    .unwrap();
    b.ok(&["init", "--remote", bare.path().to_str().unwrap()], None);
    b.ok(&["unlock", "--ttl", "5m"], Some(&format!("{PASS}\n")));
    assert_eq!(b.ok(&["show", "/shared/db"], None), "crlf-value");
    // and later pulls stay exact too
    a.ok(&["insert", "/shared/later"], Some("after-clone"));
    a.ok(&["git", "push", "-q"], None);
    b.ok(&["sync"], None);
    assert_eq!(b.ok(&["show", "/shared/later"], None), "after-clone");
    for f in [".pazz-manifest", ".pazz-signers", ".age-recipients"] {
        assert!(
            !fs::read(b.store().join(f)).unwrap().contains(&b'\r'),
            "{f} was converted to CRLF"
        );
    }
}

#[test]
fn clone_with_wrong_passphrase_cannot_decrypt() {
    let a = Env::ready();
    a.ok(&["insert", "/s"], Some("v"));
    let bare = tempfile::tempdir().unwrap();
    Command::new("git")
        .args(["init", "-q", "--bare", "-b", "main"])
        .arg(bare.path())
        .output()
        .unwrap();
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

#[cfg(unix)]
#[test]
fn symlinked_home_still_scopes_by_directory() {
    let e = Env::ready();
    let link = tempfile::Builder::new().prefix("pzl").tempdir_in("/tmp").unwrap();
    let home_link = link.path().join("home");
    std::os::unix::fs::symlink(&e.home, &home_link).unwrap();
    let o = e.raw_env(
        &e.dir("proj/app"),
        &["which", "--scope"],
        None,
        &[("HOME", home_link.to_str().unwrap())],
    );
    assert_eq!(String::from_utf8_lossy(&o.stdout).trim(), "proj/app");
}

#[test]
fn insert_before_init_says_to_init() {
    let e = Env::new();
    let err = e.fail(&["insert", "x"], Some("v"));
    assert!(err.contains("pazz init"), "{err}");
}

#[test]
fn the_vault_root_is_never_a_secret() {
    let e = Env::ready();
    for args in [&["insert", "/"][..], &["generate", "-q", "/"]] {
        assert!(e.fail(args, Some("x")).contains("name"), "{args:?}");
    }
    e.ok(&["ls"], None);
}

#[test]
fn sync_all_passes_by_vaults_kept_on_this_machine_only() {
    let e = Env::ready();
    e.ok(&["insert", "x"], Some("v"));
    let r = e.run(&e.dir("proj/app"), &["sync", "--all"], None);
    assert!(r.ok, "{}", r.err);
}

/// A `gh` for `push github`: `repo view` names acme/app, and every `secret set` is logged as its
/// arguments, then the value it was given on stdin.
fn push_gh(e: &Env) -> (String, std::path::PathBuf) {
    use std::os::unix::fs::PermissionsExt;
    let bin = e.dir("ghbin");
    fs::create_dir_all(&bin).unwrap();
    let log = bin.join("calls");
    let gh = bin.join("gh");
    let script = format!(
        "#!/bin/sh\nif [ \"$1 $2\" = \"repo view\" ]; then echo acme/app; exit 0; fi\n{{ echo \"$@\"; cat; echo; }} >> {}\n",
        log.display()
    );
    fs::write(&gh, script).unwrap();
    fs::set_permissions(&gh, fs::Permissions::from_mode(0o755)).unwrap();
    (format!("{}:{}", bin.display(), std::env::var("PATH").unwrap()), log)
}

fn push(e: &Env, path: &str, extra: &[&str], envs: &[(&str, &str)]) -> Output {
    let mut args = vec!["push", "github"];
    args.extend_from_slice(extra);
    let mut all = vec![("PATH", path)];
    all.extend_from_slice(envs);
    e.raw_env(&e.dir("proj/app"), &args, None, &all)
}

#[test]
fn push_github_sets_each_secret_with_its_value_on_stdin() {
    let e = Env::ready();
    e.ok(&["insert", "db-url"], Some("hunter2-plain"));
    e.ok(&["insert", "fly-api-token"], Some("tok-xyz"));
    let (path, log) = push_gh(&e);
    let r = push(&e, &path, &["--yes"], &[]);
    assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
    let calls = fs::read_to_string(log).unwrap();
    let lines: Vec<&str> = calls.lines().collect();
    assert!(lines.contains(&"secret set DB_URL --repo acme/app"), "{calls}");
    assert!(lines.contains(&"secret set FLY_API_TOKEN --repo acme/app"), "{calls}");
    assert!(
        lines.contains(&"hunter2-plain") && lines.contains(&"tok-xyz"),
        "{calls}"
    );
    // a value is never an argument, and pazz does not print it
    assert!(
        lines
            .iter()
            .filter(|l| l.starts_with("secret set"))
            .all(|l| !l.contains("hunter2"))
    );
    let shown = String::from_utf8_lossy(&r.stdout).to_string() + &String::from_utf8_lossy(&r.stderr);
    assert!(
        !shown.contains("hunter2-plain") && !shown.contains("tok-xyz"),
        "{shown}"
    );
}

#[test]
fn push_github_can_name_the_secrets_the_repo_and_the_github_environment() {
    let e = Env::ready();
    e.ok(&["insert", "db-url"], Some("v1"));
    e.ok(&["insert", "fly-api-token"], Some("v2"));
    let (path, log) = push_gh(&e);
    let r = push(
        &e,
        &path,
        &[
            "fly-api-token",
            "--repo",
            "other/repo",
            "--github-env",
            "production",
            "--yes",
        ],
        &[],
    );
    assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
    let calls = fs::read_to_string(log).unwrap();
    assert!(
        calls.contains("secret set FLY_API_TOKEN --repo other/repo --env production"),
        "{calls}"
    );
    assert!(!calls.contains("DB_URL"), "{calls}");
}

#[test]
fn push_github_dry_run_lists_names_and_sets_nothing() {
    let e = Env::ready();
    e.ok(&["insert", "db-url"], Some("hunter2-plain"));
    let (path, log) = push_gh(&e);
    let r = push(&e, &path, &["--dry-run"], &[]);
    let err = String::from_utf8_lossy(&r.stderr);
    assert!(
        r.status.success() && err.contains("DB_URL") && err.contains("acme/app"),
        "{err}"
    );
    assert!(!err.contains("hunter2-plain"));
    assert!(!log.exists(), "dry run must not call gh secret set");
}

#[test]
fn push_github_asks_first_and_never_without_a_terminal() {
    let e = Env::ready();
    e.ok(&["insert", "db-url"], Some("v"));
    let (path, log) = push_gh(&e);
    let r = push(&e, &path, &[], &[]);
    assert!(!r.status.success());
    assert!(String::from_utf8_lossy(&r.stderr).contains("--yes"));
    assert!(!log.exists());
}

#[test]
fn push_github_refuses_names_github_would_reject_and_flag_like_repos() {
    let e = Env::ready();
    e.ok(&["insert", "github-token"], Some("v"));
    let (path, log) = push_gh(&e);
    let r = push(&e, &path, &["--yes"], &[]);
    assert!(!r.status.success());
    let err = String::from_utf8_lossy(&r.stderr);
    assert!(err.contains("not a name GitHub accepts"), "{err}");
    e.ok(&["insert", "db-url"], Some("v"));
    let r = push(&e, &path, &["db-url", "--repo", "--force", "--yes"], &[]);
    assert!(!r.status.success());
    assert!(!log.exists());
}

#[test]
fn push_github_is_for_humans_only() {
    let e = Env::ready();
    e.ok(&["insert", "db-url"], Some("v"));
    let (path, log) = push_gh(&e);
    let r = push(&e, &path, &["--yes"], &[("CLAUDECODE", "1")]);
    assert!(!r.status.success());
    assert!(String::from_utf8_lossy(&r.stderr).contains("outside agent sessions"));
    assert!(!log.exists());
}

#[test]
fn push_github_reports_a_gh_that_refuses_without_reading_the_value() {
    use std::os::unix::fs::PermissionsExt;
    let e = Env::ready();
    e.ok(&["insert", "db-url"], Some("v"));
    let bin = e.dir("badgh");
    fs::create_dir_all(&bin).unwrap();
    let gh = bin.join("gh");
    fs::write(&gh, "#!/bin/sh\necho 'not logged in' >&2\nexit 1\n").unwrap();
    fs::set_permissions(&gh, fs::Permissions::from_mode(0o755)).unwrap();
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    let r = push(&e, &path, &["--repo", "acme/app", "--yes"], &[]);
    let err = String::from_utf8_lossy(&r.stderr);
    assert!(!r.status.success());
    assert!(
        err.contains("gh could not set DB_URL") && err.contains("0 of 1 set"),
        "{err}"
    );
}

#[test]
fn a_new_vault_uses_post_quantum_keys_only() {
    let e = Env::ready();
    assert!(
        fs::read_to_string(e.store().join(".identity.pub"))
            .unwrap()
            .starts_with("age1pq1")
    );
    e.ok(&["insert", "x"], Some("v"));
    let m: serde_json::Value = serde_json::from_slice(&fs::read(e.store().join(".pazz-manifest")).unwrap()).unwrap();
    assert_eq!(m["format"], 3);
    #[expect(deprecated, reason = "a key from before vault format 3")]
    let classic = age::x25519::Identity::generate().to_public().to_string();
    assert!(
        e.fail(&["init", "-p", "/team", "-r", &classic], None)
            .contains("classic age key")
    );
}
