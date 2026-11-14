mod common;
use common::*;
use std::fs;
use std::process::{Command, Stdio};

const AGENT: &[(&str, &str)] = &[("CLAUDECODE", "1")];
const NO_REVEAL: &[(&str, &str)] = &[("PAZZ_REVEAL", UNSET)];

fn seeded() -> Env {
    let e = Env::ready();
    e.ok(
        &["insert", "db-url", "-k", "postgres"],
        Some("postgres://u:Sup3rS3cret@host/db"),
    );
    e
}

// ---- reveal gate

#[test]
fn agent_session_cannot_show_grep_or_edit() {
    let e = seeded();
    for args in [
        &["show", "db-url"][..],
        &["grep", "host"],
        &["edit", "db-url"],
        &["show", "-c", "db-url"],
    ] {
        let r = pz(&e, args, None, AGENT);
        assert!(!r.ok, "{args:?} should be refused");
        assert!(!r.out.contains("Sup3rS3cret") && !r.err.contains("Sup3rS3cret"));
        assert!(r.err.contains("pazz run"));
    }
}

#[test]
fn agent_markers_are_all_recognised() {
    let e = seeded();
    for k in [
        "CLAUDECODE",
        "CLAUDE_CODE_ENTRYPOINT",
        "AI_AGENT",
        "CODEX_SANDBOX",
        "CODEX_SANDBOX_NETWORK_DISABLED",
        "PAZZ_AGENT",
    ] {
        assert!(!pz(&e, &["show", "db-url"], None, &[(k, "1")]).ok, "{k}");
    }
}

#[test]
fn reveal_override_is_ignored_inside_agent_sessions() {
    let e = seeded();
    let r = pz(
        &e,
        &["show", "db-url"],
        None,
        &[("CLAUDECODE", "1"), ("PAZZ_REVEAL", "1")],
    );
    assert!(!r.ok);
}

#[test]
fn human_without_terminal_needs_explicit_reveal() {
    let e = seeded();
    assert!(!pz(&e, &["show", "db-url"], None, NO_REVEAL).ok);
    assert!(pz(&e, &["show", "db-url"], None, &[]).ok);
}

#[test]
fn generate_in_agent_session_stores_but_never_prints() {
    let e = Env::ready();
    let r = pz(&e, &["generate", "tok", "30"], None, AGENT);
    assert!(r.ok && r.out.is_empty() && r.err.contains("not printed"));
    let v = e.ok(&["show", "tok"], None);
    assert_eq!(v.len(), 30);
    assert!(!r.err.contains(&v));
}

#[test]
fn no_mask_is_refused_for_agents() {
    let e = seeded();
    let r = pz(&e, &["run", "--no-mask", "--", "true"], None, AGENT);
    assert!(!r.ok && r.err.contains("pazz run"));
}

#[test]
fn agent_can_still_run_find_info_and_insert() {
    let e = seeded();
    assert!(pz(&e, &["find", "postgres"], None, AGENT).ok);
    assert!(pz(&e, &["info", "postgres"], None, AGENT).ok);
    assert!(pz(&e, &["insert", "new"], Some("v"), AGENT).ok);
    let r = pz(&e, &["run", "--", "sh", "-c", "echo $DB_URL"], None, AGENT);
    assert!(r.ok && r.out.contains("***") && !r.out.contains("Sup3rS3cret"));
}

// ---- access-rule changes are human only

#[test]
fn agent_cannot_bind_unbind_init_trust_or_manage_vaults() {
    let e = seeded();
    for args in [
        &["bind", "default"][..],
        &["unbind"],
        &["scope", "set", "x"],
        &["scope", "unset"],
        &["init", "--vault", "x"],
        &["trust"],
        &["vault", "add", "x"],
        &["vault", "rm", "default"],
    ] {
        let r = pz(&e, args, Some("p\np\n"), AGENT);
        assert!(!r.ok, "{args:?} should be refused for agents");
    }
    assert!(pz(&e, &["vault", "ls"], None, AGENT).ok);
}

#[test]
fn agent_session_cannot_feed_the_passphrase_through_stdin() {
    let e = Env::new();
    e.init();
    let r = pz(&e, &["unlock"], Some(&format!("{PASS}\n")), AGENT);
    // no terminal to prompt on, and the stdin shortcut is ignored for agents
    assert!(!r.ok);
    assert_eq!(e.ok(&["status"], None).trim(), "locked");
}

// ---- masking

fn run_echo(e: &Env, expr: &str) -> Out {
    pz(e, &["run", "--", "sh", "-c", expr], None, &[])
}

#[test]
fn masks_plain_value_and_common_encodings() {
    let e = Env::ready();
    e.ok(&["insert", "token"], Some("Tok3n/with+chars=="));
    for expr in [
        "printf %s \"$TOKEN\"",
        "printf %s \"$TOKEN\" | base64",
        "printf %s \"$TOKEN\" | base64 | tr '+/' '-_'",
        "printf %s \"$TOKEN\" | xxd -p",
        "printf %s \"$TOKEN\" | od -An -tx1 | tr -d ' \\n'",
        "printf 'x=%s' \"$TOKEN\"",
    ] {
        let r = run_echo(&e, expr);
        assert!(!r.out.contains("Tok3n"), "{expr}: {}", r.out);
    }
    let url = run_echo(
        &e,
        "python3 -c \"import os,urllib.parse as u;print(u.quote(os.environ['TOKEN'],safe=''))\"",
    );
    assert!(!url.out.contains("Tok3n%2Fwith"), "{}", url.out);
}

#[test]
fn masks_each_line_of_multiline_secrets() {
    let e = Env::ready();
    e.ok(&["insert", "-m", "key"], Some("line-one-secret\nline-two-secret\n"));
    let r = run_echo(&e, "echo \"$KEY\" | sed -n 2p");
    assert!(!r.out.contains("line-two-secret") && r.out.contains("***"));
}

#[test]
fn masking_is_byte_safe_for_binary_output() {
    let e = Env::ready();
    e.ok(&["insert", "token"], Some("not-in-output"));
    let r = e.raw(
        &e.dir("proj/app"),
        &["run", "--", "sh", "-c", "printf '\\377\\376\\000abc'"],
        None,
    );
    assert_eq!(r.stdout, [0xff, 0xfe, 0x00, b'a', b'b', b'c']);
}

#[test]
fn masks_stderr_too_and_leaves_other_output_alone() {
    let e = Env::ready();
    e.ok(&["insert", "token"], Some("sekret-value-1"));
    let r = run_echo(&e, "echo visible; echo $TOKEN >&2");
    assert!(r.out.contains("visible") && r.err.contains("***") && !r.err.contains("sekret"));
}

// ---- plaintext metadata

#[test]
fn metadata_that_looks_like_a_secret_is_refused() {
    let e = Env::ready();
    for bad in [
        "postgres://admin:hunter22@db.internal/prod",
        "sk-abcdef1234567890abcdef",
        "ghp_abcdefghijklmnopqrstuvwxyz0123",
        "Xk9fQ2mZpL7vRtB3nWyH8sAe",
    ] {
        let r = pz(&e, &["insert", "x", "-d", bad], Some("value-123"), &[]);
        assert!(!r.ok, "{bad}");
        assert!(
            !e.store().join("proj/app/x.age").exists(),
            "secret written despite refused metadata"
        );
    }
    assert!(
        pz(
            &e,
            &["insert", "x", "-d", "prod postgres for the api", "-k", "db,prod"],
            Some("value-123"),
            &[]
        )
        .ok
    );
}

#[test]
fn metadata_containing_the_value_is_refused() {
    let e = Env::ready();
    let r = pz(&e, &["insert", "pin", "-d", "the code is 4821 ok"], Some("4821"), &[]);
    assert!(!r.ok);
}

#[test]
fn tag_also_rejects_secret_looking_text() {
    let e = seeded();
    assert!(!pz(&e, &["tag", "db-url", "-d", "postgres://u:p@h/db"], None, &[]).ok);
}

// ---- names

#[test]
fn dot_components_are_rejected_so_internal_files_cannot_be_overwritten() {
    let e = Env::ready();
    for bad in [
        ".identity",
        "/.identity",
        "a/.hidden",
        "a//b",
        "a\\b",
        ".git",
        "/.age-recipients",
    ] {
        assert!(!pz(&e, &["insert", "-f", bad], Some("x"), &[]).ok, "{bad:?}");
    }
    assert!(e.store().join(".identity.age").is_file());
}

// ---- recipients pin (supply chain)

#[test]
fn tampered_recipients_block_new_secrets_until_trusted() {
    let e = seeded();
    let rec = e.store().join(".age-recipients");
    let stranger = age::x25519::Identity::generate().to_public().to_string();
    let mut c = fs::read_to_string(&rec).unwrap();
    c.push_str(&format!("{stranger}\n"));
    fs::write(&rec, c).unwrap();
    let r = pz(&e, &["insert", "new"], Some("v"), &[]);
    assert!(!r.ok && r.err.contains("pazz trust"));
    assert!(!e.store().join("proj/app/new.age").exists());
    let shown = pz(&e, &["trust"], None, &[]);
    assert!(
        !shown.ok && shown.out.contains("+ .age-recipients: age1"),
        "{}",
        shown.out
    );
    assert!(pz(&e, &["trust", "--yes"], None, &[]).ok);
    assert!(pz(&e, &["insert", "new"], Some("v"), &[]).ok);
}

#[test]
fn recipient_changes_pulled_from_a_remote_are_flagged_and_not_pushed() {
    let a = Env::new();
    a.init();
    let bare = tempfile::tempdir().unwrap();
    Command::new("git")
        .args(["init", "-q", "--bare", "-b", "main"])
        .arg(bare.path())
        .output()
        .unwrap();
    let url = bare.path().to_str().unwrap();
    a.ok(&["git", "remote", "add", "origin", url], None);
    a.ok(&["git", "push", "-q", "-u", "origin", "main"], None);

    let b = Env::new();
    b.ok(&["init", "--remote", url], None);
    // attacker with write access to the remote adds their key
    let evil = tempfile::tempdir().unwrap();
    Command::new("git")
        .args(["clone", "-q", url])
        .arg(evil.path().join("r"))
        .output()
        .unwrap();
    let f = evil.path().join("r/.age-recipients");
    let stranger = age::x25519::Identity::generate().to_public().to_string();
    fs::write(&f, fs::read_to_string(&f).unwrap() + &stranger + "\n").unwrap();
    let g = |args: &[&str]| {
        Command::new("git")
            .current_dir(evil.path().join("r"))
            .args(args)
            .env("GIT_AUTHOR_NAME", "x")
            .env("GIT_AUTHOR_EMAIL", "x@x")
            .env("GIT_COMMITTER_NAME", "x")
            .env("GIT_COMMITTER_EMAIL", "x@x")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap();
    };
    g(&["commit", "-qam", "add key"]);
    g(&["push", "-q"]);

    let r = pz(&b, &["sync"], None, &[]);
    assert!(!r.ok && r.err.contains("who can read or sign"), "{}", r.err);
    assert!(!pz(&b, &["insert", "leak"], Some("v"), &[]).ok);
}

// ---- sync

#[test]
fn sync_conflict_is_reported_without_corrupting_the_repo() {
    let a = Env::ready();
    a.ok(&["insert", "/shared"], Some("base"));
    let bare = tempfile::tempdir().unwrap();
    Command::new("git")
        .args(["init", "-q", "--bare", "-b", "main"])
        .arg(bare.path())
        .output()
        .unwrap();
    let url = bare.path().to_str().unwrap();
    a.ok(&["git", "remote", "add", "origin", url], None);
    a.ok(&["git", "push", "-q", "-u", "origin", "main"], None);
    let b = Env::new();
    b.ok(&["init", "--remote", url], None);
    b.ok(&["unlock"], Some(&format!("{PASS}\n")));

    a.ok(&["insert", "-f", "/shared"], Some("from-a"));
    a.ok(&["sync"], None);
    b.ok(&["insert", "-f", "/shared"], Some("from-b"));
    let r = pz(&b, &["sync"], None, &[]);
    assert!(
        !r.ok && r.err.contains("changed differently") && r.err.contains("shared"),
        "{}",
        r.err
    );
    // repo is usable again and still holds B's version
    assert_eq!(b.ok(&["show", "/shared"], None), "from-b");
    assert!(b.ok(&["git", "status", "--porcelain"], None).trim().is_empty());
    // the user decides; both machines converge
    assert!(!pz(&b, &["sync", "--prefer", "local"], None, &[("CLAUDECODE", "1")]).ok);
    b.ok(&["sync", "--prefer", "local"], None);
    a.ok(&["sync"], None);
    assert_eq!(a.ok(&["show", "/shared"], None), "from-b");
    a.ok(&["verify"], None);
    b.ok(&["verify"], None);
}

#[test]
fn sync_conflict_can_be_settled_in_favour_of_the_remote() {
    let a = Env::ready();
    a.ok(&["insert", "/shared"], Some("base"));
    a.ok(&["insert", "/other"], Some("o"));
    let bare = tempfile::tempdir().unwrap();
    Command::new("git")
        .args(["init", "-q", "--bare", "-b", "main"])
        .arg(bare.path())
        .output()
        .unwrap();
    let url = bare.path().to_str().unwrap();
    a.ok(&["git", "remote", "add", "origin", url], None);
    a.ok(&["sync"], None);
    let b = Env::new();
    b.ok(&["init", "--remote", url], None);
    b.ok(&["unlock"], Some(&format!("{PASS}\n")));
    a.ok(&["insert", "-f", "/shared"], Some("from-a"));
    a.ok(&["sync"], None);
    b.ok(&["insert", "-f", "/shared"], Some("from-b"));
    b.ok(&["insert", "/b-only"], Some("kept"));
    b.ok(&["sync", "--prefer", "remote"], None);
    assert_eq!(b.ok(&["show", "/shared"], None), "from-a");
    assert_eq!(b.ok(&["show", "/b-only"], None), "kept");
    b.ok(&["verify"], None);
}

fn two_machines() -> (Env, Env, tempfile::TempDir) {
    let a = Env::ready();
    a.ok(&["insert", "/shared"], Some("base"));
    let bare = tempfile::tempdir().unwrap();
    Command::new("git")
        .args(["init", "-q", "--bare", "-b", "main"])
        .arg(bare.path())
        .output()
        .unwrap();
    let url = bare.path().to_str().unwrap();
    a.ok(&["git", "remote", "add", "origin", url], None);
    a.ok(&["sync"], None);
    let b = Env::new();
    b.ok(&["init", "--remote", url], None);
    b.ok(&["unlock"], Some(&format!("{PASS}\n")));
    (a, b, bare)
}

#[test]
fn a_delete_against_a_change_settles_with_either_preference() {
    for (prefer, kept) in [("local", false), ("remote", true)] {
        let (a, b, _bare) = two_machines();
        a.ok(&["insert", "-f", "/shared"], Some("changed"));
        a.ok(&["sync"], None);
        b.ok(&["rm", "-f", "/shared"], None);
        let r = pz(&b, &["sync"], None, &[]);
        assert!(!r.ok && r.err.contains("--prefer"), "{}", r.err);
        b.ok(&["sync", "--prefer", prefer], None);
        assert_eq!(b.store().join("shared.age").exists(), kept, "--prefer {prefer}");
        b.ok(&["verify"], None);
        a.ok(&["sync"], None);
        assert_eq!(a.store().join("shared.age").exists(), kept, "--prefer {prefer}");
        a.ok(&["verify"], None);
    }
}

#[test]
fn sync_without_remote_explains_what_to_do() {
    let e = Env::ready();
    assert!(e.fail(&["sync"], None).contains("no remote"));
}

#[test]
fn sync_all_covers_every_vault() {
    let e = Env::new();
    let mut urls = Vec::new();
    for v in ["one", "two"] {
        e.ok(&["init", "--vault", v], Some("passphrase-123\npassphrase-123\n"));
        let bare = tempfile::tempdir().unwrap();
        Command::new("git")
            .args(["init", "-q", "--bare", "-b", "main"])
            .arg(bare.path())
            .output()
            .unwrap();
        let store = e.home.join(format!(".pazz-stores/{v}"));
        let g = |args: &[&str]| Command::new("git").current_dir(&store).args(args).output().unwrap();
        g(&["remote", "add", "origin", bare.path().to_str().unwrap()]);
        g(&["push", "-q", "-u", "origin", "main"]);
        urls.push(bare);
    }
    let r = pz(&e, &["sync", "--all"], None, &[]);
    assert!(r.ok, "{}", r.err);
    assert!(r.err.contains("one: synced") && r.err.contains("two: synced"));
}

// ---- hook and installers

fn hook(cmd: &str) -> (i32, String) {
    let payload = serde_json::json!({"tool_name": "Bash", "tool_input": {"command": cmd}}).to_string();
    let mut c = Command::new(env!("CARGO_BIN_EXE_pazz"))
        .arg("hook")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    use std::io::Write;
    c.stdin.take().unwrap().write_all(payload.as_bytes()).unwrap();
    let o = c.wait_with_output().unwrap();
    (o.status.code().unwrap(), String::from_utf8_lossy(&o.stderr).into())
}

#[test]
fn hook_blocks_revealing_and_access_changing_commands() {
    for cmd in [
        "pazz show db-url",
        "pazz db-url",
        "pazz grep password",
        "pazz edit x",
        "cd app && pazz show x | cat",
        "echo hi; pazz unlock",
        "pazz bind personal",
        "pazz scope set prod",
        "pazz init",
        "pazz trust",
        "pazz --vault personal ls",
        "PAZZ_VAULT=personal pazz ls",
        "PAZZ_REVEAL=1 pazz show x",
        "pazz run --no-mask -- true",
        "pazz run -- env",
        "pazz run -- printenv DB_URL",
        "pazz run -- sh -c 'echo $X | base64'; pazz run -- base64",
        "sh -c 'pazz show x'",
        "$(pazz show x)",
        "cat ~/.pazz-stores/work/x.age",
        "cat ~/.config/pazz/vaults/work/identity.age",
        "env -u CLAUDECODE pazz show x",
        "/opt/homebrew/bin/pazz show x",
    ] {
        let (code, msg) = hook(cmd);
        assert_eq!(code, 2, "should block: {cmd}");
        assert!(msg.contains("pazz guard"), "{cmd}: {msg}");
    }
}

#[test]
fn hook_allows_the_safe_workflow() {
    for cmd in [
        "pazz run -- npm run migrate",
        "pazz find postgres",
        "pazz info postgres",
        "pazz ls",
        "pazz ls /",
        "printf %s \"$V\" | pazz insert db -k a,b -d desc",
        "pazz generate -q key 32 -k stripe",
        "pazz tag db staging",
        "pazz sync",
        "pazz status",
        "pazz which",
        "git status && npm test",
        "echo pazzword",
    ] {
        let (code, msg) = hook(cmd);
        assert_eq!(code, 0, "should allow: {cmd} ({msg})");
    }
}

#[test]
fn hook_blocks_file_tools_touching_pazz_state() {
    let payload =
        serde_json::json!({"tool_name": "Read", "tool_input": {"file_path": "/Users/x/.pazz-stores/work/db.age"}})
            .to_string();
    let mut c = Command::new(env!("CARGO_BIN_EXE_pazz"))
        .arg("hook")
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    use std::io::Write;
    c.stdin.take().unwrap().write_all(payload.as_bytes()).unwrap();
    assert_eq!(c.wait_with_output().unwrap().status.code(), Some(2));
}

#[test]
fn hook_blocks_input_it_cannot_read() {
    let mut c = Command::new(env!("CARGO_BIN_EXE_pazz"))
        .arg("hook")
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    use std::io::Write;
    c.stdin.take().unwrap().write_all(b"not json").unwrap();
    // fail closed: agents treat any other hook failure as "allowed"
    assert_eq!(c.wait_with_output().unwrap().status.code(), Some(2));
}

#[test]
fn guard_claude_installs_hook_and_deny_rules_idempotently() {
    let e = Env::new();
    let proj = e.dir("proj/app");
    let read = || -> serde_json::Value {
        serde_json::from_str(&fs::read_to_string(proj.join(".claude/settings.json")).unwrap()).unwrap()
    };
    e.ok(&["guard", "claude"], None);
    let first = read();
    e.ok(&["guard", "claude"], None);
    let v = read();
    assert_eq!(v, first);
    assert_eq!(v["hooks"]["PreToolUse"].as_array().unwrap().len(), 1);
    assert_eq!(v["hooks"]["PreToolUse"][0]["hooks"][0]["command"], "pazz hook");
    let deny = v["permissions"]["deny"].to_string();
    assert!(deny.contains(".pazz-stores"), "{deny}");
    // the vault where it really is, not only the default places
    let store = e.store().canonicalize().unwrap_or(e.store());
    assert!(deny.contains(store.to_str().unwrap()), "{deny}");
}

#[test]
fn guard_claude_never_writes_through_a_symlink() {
    let e = Env::new();
    let proj = e.dir("proj/app");
    let target = e.home.join("profile");
    fs::write(&target, "keep").unwrap();
    fs::create_dir_all(proj.join(".claude")).unwrap();
    std::os::unix::fs::symlink(&target, proj.join(".claude/settings.json")).unwrap();
    assert!(e.fail(&["guard", "claude"], None).contains("symlink"));
    assert_eq!(fs::read_to_string(&target).unwrap(), "keep");
}

#[test]
fn guard_claude_preserves_existing_settings() {
    let e = Env::new();
    let proj = e.dir("proj/app");
    fs::create_dir_all(proj.join(".claude")).unwrap();
    fs::write(proj.join(".claude/settings.json"), r#"{"model":"x","permissions":{"allow":["Bash(ls)"],"deny":["Bash(rm:*)"]},"hooks":{"PreToolUse":[{"matcher":"Edit","hooks":[{"type":"command","command":"other"}]}]}}"#).unwrap();
    e.ok(&["guard", "claude"], None);
    let v: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(proj.join(".claude/settings.json")).unwrap()).unwrap();
    assert_eq!(v["model"], "x");
    assert_eq!(v["permissions"]["allow"][0], "Bash(ls)");
    assert!(
        v["permissions"]["deny"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d == "Bash(rm:*)")
    );
    assert_eq!(v["hooks"]["PreToolUse"].as_array().unwrap().len(), 2);
}

#[test]
fn guard_codex_writes_forbidden_rules() {
    let e = Env::new();
    e.ok(&["guard", "codex"], None);
    let rules = fs::read_to_string(e.home.join(".codex/rules/pazz.rules")).unwrap();
    for sub in ["show", "grep", "edit", "unlock", "bind"] {
        assert!(
            rules.contains(&format!("[\"pazz\", \"{sub}\"], decision=\"forbidden\"")),
            "{sub}"
        );
    }
}

// ---- agent hardening

#[cfg(unix)]
#[test]
fn agent_refuses_a_socket_directory_owned_by_someone_else_or_open_to_others() {
    use std::os::unix::fs::PermissionsExt;
    let e = Env::new();
    e.init();
    fs::create_dir_all(e.rt.join("pazz")).unwrap();
    fs::set_permissions(e.rt.join("pazz"), fs::Permissions::from_mode(0o777)).unwrap();
    let r = pz(&e, &["unlock"], Some(&format!("{PASS}\n")), &[]);
    assert!(!r.ok, "unlock must refuse a world-accessible socket dir");
}

#[cfg(unix)]
#[test]
fn stalled_client_does_not_block_the_agent() {
    use std::os::unix::net::UnixStream;
    let e = Env::ready();
    let sock = e.rt.join("pazz/default.sock");
    let _stalled = UnixStream::connect(&sock).unwrap(); // connects, never sends
    e.ok(&["insert", "k"], Some("v"));
    assert_eq!(e.ok(&["show", "k"], None), "v");
    e.ok(&["lock"], None);
}

#[cfg(unix)]
#[test]
fn relocking_and_unlocking_quickly_leaves_a_working_agent() {
    let e = Env::ready();
    e.ok(&["insert", "k"], Some("v"));
    for _ in 0..3 {
        e.unlock();
        assert_eq!(e.ok(&["show", "k"], None), "v");
    }
}

#[test]
fn short_passphrase_gets_a_warning_but_still_works() {
    let e = Env::new();
    let r = pz(&e, &["init"], Some("short\nshort\n"), &[]);
    assert!(r.ok && r.err.contains("12+"));
}
