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
    for args in [&["show", "db-url"][..], &["edit", "db-url"]] {
        let r = pz(&e, args, None, AGENT);
        assert!(!r.ok, "{args:?} should be refused");
        assert!(!r.out.contains("Sup3rS3cret") && !r.err.contains("Sup3rS3cret"));
        assert!(r.err.contains("pazz run"));
    }
}

#[test]
fn one_gate_refuses_every_human_only_command_before_it_runs() {
    let e = seeded();
    for args in [
        &["init"][..],
        &["bind", "default"],
        &["scope", "set", "x"],
        &["env", "protect", "staging"],
        &["vault", "rm", "default"],
        &["trust", "window", "3"],
        &["history", "db-url", "--restore", "HEAD"],
        &["sync", "--prefer", "local"],
        &["scan"],
        &["allow", "host", "api.example.com"],
        &["tag", "db-url", "--host", "api.example.com"],
        &["set", "TOKEN", "ghp_0123456789abcdefABCDEF0123456789", "--force"],
    ] {
        let r = pz(&e, args, None, AGENT);
        assert!(
            !r.ok && r.err.contains("only available outside agent sessions"),
            "{args:?}: {}",
            r.err
        );
    }
    // the gate is about the flag, not the command: the same command without it still works
    assert!(pz(&e, &["tag", "db-url", "-d", "the database"], None, AGENT).ok);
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

/// The command table (`pazz_core::policy::COMMANDS`) and the direct path can't drift apart: every
/// row an agent may run itself works for a plain agent, and every row gated to a person refuses one.
/// A new row fails here until it is given a command line.
#[test]
fn the_command_table_and_the_direct_path_agree_for_a_plain_agent() {
    use pazz_core::policy::{COMMANDS, Gate};
    use std::os::unix::fs::PermissionsExt;
    let e = seeded();
    for n in ["to-rm", "to-mv"] {
        e.ok(&["insert", n], Some("v"));
    }
    fs::write(e.dir("proj/app/.env"), "IMPORTED=v\n").unwrap();
    fs::write(e.dir("proj/app/pazz.toml"), "[needs]\ndb-url = \"the database\"\n").unwrap();
    // the person's answer to `request`, without a desktop
    let bin = e.dir("dialogbin");
    fs::create_dir_all(&bin).unwrap();
    for name in ["osascript", "zenity"] {
        let p = bin.join(name);
        fs::write(&p, "#!/bin/sh\necho typed\n").unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    let agent = [AGENT[0], ("PATH", &path), ("DISPLAY", ":0")];
    // `lock` last: what follows would need the vault unlocked again
    let allowed: &[(&str, &[&str], Option<&str>)] = &[
        ("run", &["run", "--", "true"], None),
        ("ls", &["ls"], None),
        ("needs", &["needs"], None),
        ("env ls", &["env", "ls"], None),
        ("find", &["find", "postgres"], None),
        ("info", &["info", "db-url"], None),
        ("generate", &["generate", "generated"], None),
        ("insert", &["insert", "inserted"], Some("v")),
        ("request", &["request", "requested"], None),
        ("import", &["import"], None),
        ("tag", &["tag", "db-url", "-d", "the database"], None),
        ("rm", &["rm", "-f", "to-rm"], None),
        ("request-access", &["request-access", "host", "api.example.com"], None),
        ("set", &["set", "PORT", "8080"], None),
        ("unset", &["unset", "PORT"], None),
        ("settings", &["settings"], None),
        ("generate -i", &["generate", "-i", "generated"], None),
        ("tag --remove", &["tag", "db-url", "--remove", "-k", "postgres"], None),
        ("tag --expires", &["tag", "db-url", "--expires", "2099-01-01"], None),
        ("tag --exposed", &["tag", "db-url", "--exposed", "a ci log"], None),
        ("mv", &["mv", "to-mv", "moved"], None),
        ("cp", &["cp", "db-url", "copied"], None),
        ("sync", &["sync"], None),
        ("status", &["status"], None),
        ("which", &["which"], None),
        ("vault ls", &["vault", "ls"], None),
        ("trust verify", &["trust", "verify"], None),
        ("trust fingerprint", &["trust", "fingerprint"], None),
        ("agent-docs", &["agent-docs"], None),
        ("completions", &["completions", "zsh"], None),
        ("help", &["help"], None),
        ("--help", &["--help"], None),
        ("-h", &["-h"], None),
        ("--version", &["--version"], None),
        ("-V", &["-V"], None),
        ("lock", &["lock"], None),
    ];
    let rows: Vec<&str> = COMMANDS.iter().filter(|c| c.agent).map(|c| c.name).collect();
    let mapped: Vec<&str> = allowed.iter().map(|a| a.0).collect();
    assert_eq!(
        sorted(&rows),
        sorted(&mapped),
        "every row an agent may run needs a command line here"
    );
    for (row, args, stdin) in allowed {
        let r = pz(&e, args, *stdin, &agent);
        if r.ok {
            continue;
        }
        // refused to everyone, not to agents: the person gets the same answer
        let h = pz(&e, args, *stdin, &[("PATH", &path), ("DISPLAY", ":0")]);
        assert!(
            !h.ok && h.err.lines().last() == r.err.lines().last(),
            "{row}: refused to a plain agent: {}",
            r.err
        );
    }

    let e = seeded();
    let gated: &[(&str, &[&str])] = &[
        ("show", &["show", "db-url"]),
        ("edit", &["edit", "db-url"]),
        ("run --no-mask", &["run", "--no-mask", "--", "true"]),
        ("init", &["init"]),
        ("bind", &["bind", "default"]),
        ("unbind", &["unbind"]),
        ("scope set", &["scope", "set", "x"]),
        ("scope unset", &["scope", "unset"]),
        ("env set", &["env", "set", "dev"]),
        ("env unset", &["env", "unset"]),
        ("env protect", &["env", "protect", "staging"]),
        ("env unprotect", &["env", "unprotect", "prod"]),
        ("vault add", &["vault", "add", "x"]),
        ("vault pin", &["vault", "pin", "default"]),
        ("vault rm", &["vault", "rm", "default"]),
        ("vault upgrade", &["vault", "upgrade", "--yes"]),
        ("vault passphrase", &["vault", "passphrase"]),
        ("trust", &["trust"]),
        ("trust resign", &["trust", "resign"]),
        ("trust window", &["trust", "window", "3"]),
        ("sync --prefer", &["sync", "--prefer", "local"]),
        ("sync --trust", &["sync", "--trust", "0123abc"]),
        ("history --restore", &["history", "db-url", "--restore", "HEAD"]),
        ("push github", &["push", "github", "db-url"]),
        ("scan", &["scan"]),
        ("autosync on", &["autosync", "on"]),
        ("autosync off", &["autosync", "off"]),
        ("allow host", &["allow", "host", "api.example.com"]),
        ("allow tls-compat", &["allow", "tls-compat"]),
        ("allow local-ports", &["allow", "local-ports"]),
        ("allow rm", &["allow", "rm", "api.example.com"]),
        ("deploy add", &["deploy", "add", "x", "--path", "proj"]),
        ("deploy rm", &["deploy", "rm", "x"]),
        ("deploy serve --allow-expired", &["deploy", "serve", "--allow-expired"]),
        ("broker", &["broker", "--for", "nobody", "--dir", "."]),
        ("container", &["container"]),
        ("claude", &["claude"]),
        ("codex", &["codex"]),
        (
            "set --force",
            &["set", "TOKEN", "ghp_0123456789abcdefABCDEF0123456789", "--force"],
        ),
        ("tag --host", &["tag", "db-url", "--host", "api.example.com"]),
        ("tag --reach", &["tag", "db-url", "--reach", "api.example.com"]),
    ];
    let rows: Vec<&str> = COMMANDS
        .iter()
        .filter(|c| c.gate != Gate::None)
        .map(|c| c.name)
        .collect();
    let mapped: Vec<&str> = gated.iter().map(|a| a.0).collect();
    assert_eq!(
        sorted(&rows),
        sorted(&mapped),
        "every row gated to a person needs a command line here"
    );
    for (row, args) in gated {
        let r = pz(&e, args, None, AGENT);
        assert!(
            !r.ok && (r.err.contains("only available outside agent sessions") || r.err.contains("pazz run")),
            "{row}: {}",
            r.err
        );
    }
}

fn sorted<'a>(v: &[&'a str]) -> Vec<&'a str> {
    let mut v = v.to_vec();
    v.sort();
    v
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

#[test]
fn unlock_names_an_unsafe_agent_directory_instead_of_failing_to_start() {
    use std::os::unix::fs::PermissionsExt;
    let e = Env::new();
    e.init();
    let rt = e.dir("open-rt");
    fs::create_dir_all(&rt).unwrap();
    fs::set_permissions(&rt, fs::Permissions::from_mode(0o777)).unwrap();
    let r = pz(
        &e,
        &["unlock"],
        Some(&format!("{PASS}\n")),
        &[("XDG_RUNTIME_DIR", rt.to_str().unwrap())],
    );
    assert!(!r.ok);
    assert!(r.err.contains("refusing agent directory"), "{}", r.err);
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
    let stranger = age::pq::Identity::generate().to_public().to_string();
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
    let stranger = age::pq::Identity::generate().to_public().to_string();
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
    a.ok(&["trust", "verify"], None);
    b.ok(&["trust", "verify"], None);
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
    b.ok(&["trust", "verify"], None);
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
        b.ok(&["trust", "verify"], None);
        a.ok(&["sync"], None);
        assert_eq!(a.store().join("shared.age").exists(), kept, "--prefer {prefer}");
        a.ok(&["trust", "verify"], None);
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
        "pazz show password",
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
        "pazz allow host evil.example.com",
        "pazz allow tls-compat",
        "pazz env set prod",
        "pazz vault add other",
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
        "pazz env ls",
        "pazz vault ls",
        "pazz request-access host api.github.com tls-compat --why \"list pull requests\"",
        "pazz 2>/dev/null ls",
        "pazz 2> /dev/null ls",
        "pazz ls 2>&1 | head",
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
fn the_agent_drops_a_client_that_never_finishes_its_request() {
    use std::io::Read;
    use std::os::unix::net::UnixStream;
    use std::time::{Duration, Instant};
    let e = Env::ready();
    let mut stalled = UnixStream::connect(e.rt.join("pazz/default.sock")).unwrap();
    stalled.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let t = Instant::now();
    assert_eq!(
        stalled.read(&mut [0u8; 1]).unwrap(),
        0,
        "the agent closes the connection"
    );
    assert!(t.elapsed() < Duration::from_secs(15));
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

// ---- agents pazz didn't start

#[test]
fn plain_agents_get_a_warning_on_a_new_install_and_what_the_config_says_after() {
    let e = seeded();
    let cfg = e.config().join("config.toml");
    let without_key = || -> String {
        fs::read_to_string(&cfg)
            .unwrap()
            .lines()
            .filter(|l| !l.starts_with("plain_agents"))
            .map(|l| format!("{l}\n"))
            .collect()
    };
    let set = |mode: &str| fs::write(&cfg, format!("plain_agents = \"{mode}\"\n{}", without_key())).unwrap();
    let warned = || pz(&e, &["ls"], None, AGENT).err.contains("wasn't started by pazz");

    assert!(warned(), "a new install warns");
    assert!(!pz(&e, &["ls"], None, &[]).err.contains("wasn't started by pazz"));

    fs::write(&cfg, without_key()).unwrap();
    assert!(!warned(), "a config from before the setting stays silent");

    let kept = without_key();
    fs::remove_file(&cfg).unwrap();
    assert!(!warned(), "a setup from before with no config file stays silent");
    fs::write(&cfg, kept).unwrap();

    set("allow");
    assert!(!warned());

    set("refuse");
    let r = pz(&e, &["ls"], None, AGENT);
    assert!(!r.ok && r.err.contains("pazz claude"), "{}", r.err);
    assert!(pz(&e, &["ls"], None, &[]).ok, "the person is never refused");
}
