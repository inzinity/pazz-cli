//! Broker for an agent running as another OS user. Tests run as one user, so they authorise their own
//! uid; a second test proves that an unlisted uid is refused.
#![cfg(unix)]
mod common;
use common::*;
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::time::{Duration, Instant};
use tempfile::TempDir;

struct Broker {
    child: Child,
    sock: PathBuf,
    _dir: TempDir,
}

impl Broker {
    fn start(e: &Env, users: &str, allow: &[&Path]) -> Broker {
        Self::start_with(e, users, allow, &[])
    }

    fn start_with(e: &Env, users: &str, allow: &[&Path], extra: &[&str]) -> Broker {
        let dir = tempfile::Builder::new().prefix("pzb").tempdir_in("/tmp").unwrap();
        let sock = dir.path().join("b.sock");
        let mut args = vec![
            "broker".to_string(),
            "--for".into(),
            users.into(),
            "--socket".into(),
            sock.display().to_string(),
        ];
        for a in allow {
            args.push("--allow".into());
            args.push(a.display().to_string());
        }
        args.extend(extra.iter().map(|x| x.to_string()));
        let argv: Vec<&str> = args.iter().map(String::as_str).collect();
        let child = e
            .command(&e.home, &argv, &[])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let t = Instant::now();
        while !sock.exists() {
            assert!(t.elapsed() < Duration::from_secs(10), "broker did not start");
            std::thread::sleep(Duration::from_millis(50));
        }
        Broker { child, sock, _dir: dir }
    }

    /// Stops the broker and returns its log.
    fn log(mut self) -> String {
        let _ = self.child.kill();
        let o = std::mem::replace(&mut self.child, std::process::Command::new("true").spawn().unwrap())
            .wait_with_output()
            .unwrap();
        String::from_utf8_lossy(&o.stderr).into()
    }
}

impl Drop for Broker {
    fn drop(&mut self) {
        let _ = self.child.kill();
    }
}

fn me() -> String {
    unsafe { libc_getuid() }.to_string()
}

unsafe extern "C" {
    #[link_name = "getuid"]
    fn libc_getuid() -> u32;
}

/// The agent's side: no vaults of its own, only PAZZ_BROKER.
fn agent(e: &Env, b: &Broker, cwd: &Path, args: &[&str]) -> Out {
    let agent_home = tempfile::tempdir().unwrap();
    // a value for `insert`; other commands don't read it
    let o = e.raw_env(
        cwd,
        args,
        Some("agent-value"),
        &[
            ("PAZZ_BROKER", b.sock.to_str().unwrap()),
            ("HOME", agent_home.path().to_str().unwrap()),
            ("PAZZ_DIR", UNSET),
        ],
    );
    Out {
        ok: o.status.success(),
        out: String::from_utf8_lossy(&o.stdout).into(),
        err: String::from_utf8_lossy(&o.stderr).into(),
    }
}

fn seeded() -> Env {
    let e = Env::ready();
    e.ok(&["insert", "/proj/shared"], Some("shared-value"));
    e.ok(&["insert", "db-url"], Some("postgres://app-secret"));
    e.run(&e.dir("proj/other"), &["insert", "other-key"], Some("sibling-secret"));
    e
}

#[test]
fn allowed_agent_gets_only_the_allowed_tree() {
    let e = seeded();
    let b = Broker::start(&e, &me(), &[&e.dir("proj/app")]);
    let r = agent(
        &e,
        &b,
        &e.dir("proj/app"),
        &[
            "run",
            "--no-mask",
            "--",
            "sh",
            "-c",
            "echo [$DB_URL][$SHARED][$OTHER_KEY]",
        ],
    );
    assert!(r.ok, "{}", r.err);
    assert_eq!(r.out.trim(), "[postgres://app-secret][][]");
    let log = b.log();
    assert!(log.contains("released") && log.contains("DB_URL"), "{log}");
    assert!(
        !log.contains("app-secret") && !log.contains("shared-value"),
        "values must never be logged: {log}"
    );
}

#[test]
fn run_through_the_broker_masks_output() {
    let e = seeded();
    let b = Broker::start(&e, &me(), &[&e.dir("proj/app")]);
    let r = agent(&e, &b, &e.dir("proj/app"), &["run", "--", "sh", "-c", "echo $DB_URL"]);
    assert!(
        r.ok && r.out.contains("***") && !r.out.contains("app-secret"),
        "{}",
        r.out
    );
}

#[test]
fn directories_outside_the_allow_list_are_refused() {
    let e = seeded();
    let b = Broker::start(&e, &me(), &[&e.dir("proj/app")]);
    for cwd in [e.dir("proj/other"), e.dir("proj"), e.home.clone()] {
        let r = agent(&e, &b, &cwd, &["run", "--no-mask", "--", "true"]);
        assert!(
            !r.ok && r.err.contains("not a directory this broker serves"),
            "{cwd:?}: {}",
            r.err
        );
    }
    // .. does not escape: the broker canonicalises
    let sneaky = e.dir("proj/app/../other");
    assert!(!agent(&e, &b, &sneaky, &["run", "--", "true"]).ok);
    assert!(b.log().contains("refused"));
}

#[test]
fn unlisted_uids_are_refused_by_the_kernel_reported_identity() {
    let e = seeded();
    let other = if me() == "0" { "1" } else { "0" };
    let b = Broker::start(&e, other, &[&e.dir("proj/app")]);
    let r = agent(&e, &b, &e.dir("proj/app"), &["run", "--", "true"]);
    assert!(!r.ok && r.err.contains("not allowed"), "{}", r.err);
}

#[test]
fn nothing_that_reveals_values_or_changes_access_is_available_through_the_broker() {
    let e = seeded();
    let b = Broker::start(&e, &me(), &[&e.dir("proj/app")]);
    for args in [
        &["show", "db-url"][..],
        &["edit", "db-url"],
        &["unlock"],
        &["git", "log"],
        &["sync"],
        &["trust"],
        &["tag", "db-url", "--host", "evil.example.com"],
        &["rm", "-r", "-f", "sub"],
    ] {
        let r = agent(&e, &b, &e.dir("proj/app"), args);
        assert!(!r.ok && r.err.contains("values are never shown"), "{args:?}: {}", r.err);
    }
    let r = agent(&e, &b, &e.dir("proj/app"), &["ls"]);
    assert!(
        r.ok && r.out.contains("proj/app/db-url") && !r.out.contains("other-key"),
        "{}",
        r.out
    );
}

#[test]
fn locked_vault_fails_fast_instead_of_prompting() {
    let e = seeded();
    let b = Broker::start(&e, &me(), &[&e.dir("proj/app")]);
    e.ok(&["lock"], None);
    wait_for(|| e.ok(&["status"], None).trim() == "locked");
    let t = Instant::now();
    let r = agent(&e, &b, &e.dir("proj/app"), &["run", "--", "true"]);
    assert!(!r.ok && r.err.contains("locked"), "{}", r.err);
    assert!(t.elapsed() < Duration::from_secs(5));
}

#[test]
fn tampered_entries_are_not_released() {
    let e = seeded();
    std::fs::write(e.store().join("proj/app/db-url.age"), b"garbage").unwrap();
    let b = Broker::start(&e, &me(), &[&e.dir("proj/app")]);
    let r = agent(&e, &b, &e.dir("proj/app"), &["run", "--", "true"]);
    assert!(!r.ok && r.err.contains("manifest"), "{}", r.err);
}

#[test]
fn broker_cannot_be_started_from_an_agent_session() {
    let e = seeded();
    let o = e.raw_env(
        &e.home,
        &[
            "broker",
            "--for",
            &me(),
            "--allow",
            e.dir("proj/app").to_str().unwrap(),
            "--socket",
            "/tmp/pzb-never.sock",
        ],
        None,
        &[("CLAUDECODE", "1")],
    );
    assert!(!o.status.success());
}

#[test]
fn garbage_requests_do_not_kill_the_broker() {
    use std::io::Write;
    let e = seeded();
    let b = Broker::start(&e, &me(), &[&e.dir("proj/app")]);
    let mut s = std::os::unix::net::UnixStream::connect(&b.sock).unwrap();
    s.write_all(b"not json\n").unwrap();
    drop(s);
    let _stalled = std::os::unix::net::UnixStream::connect(&b.sock).unwrap(); // never sends; read timeout frees it
    let r = agent(
        &e,
        &b,
        &e.dir("proj/app"),
        &["run", "--no-mask", "--", "sh", "-c", "echo $DB_URL"],
    );
    assert!(r.ok && r.out.contains("app-secret"), "{}", r.err);
}

#[test]
fn parent_scopes_are_released_only_when_asked() {
    let e = seeded();
    let b = Broker::start_with(&e, &me(), &[&e.dir("proj/app")], &["--include-parents"]);
    let r = agent(
        &e,
        &b,
        &e.dir("proj/app"),
        &["run", "--no-mask", "--", "sh", "-c", "echo [$SHARED][$OTHER_KEY]"],
    );
    assert_eq!(r.out.trim(), "[shared-value][]", "{}", r.err);
}

#[test]
fn a_symlink_into_another_project_is_judged_by_its_target() {
    let e = seeded();
    std::os::unix::fs::symlink(e.dir("proj/other"), e.dir("proj/app/link")).unwrap();
    let b = Broker::start(&e, &me(), &[&e.dir("proj/app")]);
    let r = agent(&e, &b, &e.dir("proj/app/link"), &["run", "--", "true"]);
    assert!(
        !r.ok && r.err.contains("not a directory this broker serves"),
        "{}",
        r.err
    );
}

#[test]
fn a_slow_client_from_a_refused_uid_does_not_hold_the_broker() {
    use std::io::Write;
    let e = seeded();
    let b = Broker::start(&e, &me(), &[&e.dir("proj/app")]);
    let mut slow = std::os::unix::net::UnixStream::connect(&b.sock).unwrap();
    slow.write_all(b"{").unwrap(); // allowed uid in tests, but it never finishes its line
    let t = Instant::now();
    let r = agent(&e, &b, &e.dir("proj/app"), &["run", "--", "true"]);
    assert!(r.ok, "{}", r.err);
    assert!(t.elapsed() < Duration::from_secs(8), "waited {:?}", t.elapsed());
}

#[test]
fn broker_releases_only_allowed_environments() {
    let e = seeded();
    e.ok(&["--env", "dev", "insert", "db-url"], Some("dev-db"));
    e.ok(&["--env", "prod", "insert", "db-url"], Some("prod-db"));
    let b = Broker::start_with(&e, &me(), &[&e.dir("proj/app")], &["--allow-env", "dev"]);
    let echo = ["run", "--no-mask", "--", "sh", "-c", "echo $DB_URL"];
    let with_env = |env: &str| {
        let mut a = vec!["--env", env];
        a.extend(echo);
        agent(&e, &b, &e.dir("proj/app"), &a)
    };
    assert_eq!(
        agent(&e, &b, &e.dir("proj/app"), &echo).out.trim(),
        "postgres://app-secret"
    );
    assert_eq!(with_env("dev").out.trim(), "dev-db");
    let r = with_env("prod");
    assert!(!r.ok && r.err.contains("not allowed"), "{}", r.err);
    // the user's directory default never widens what the broker releases
    e.ok(&["env", "set", "prod"], None);
    assert_eq!(
        agent(&e, &b, &e.dir("proj/app"), &echo).out.trim(),
        "postgres://app-secret"
    );
}

#[test]
fn a_directory_named_like_an_environment_does_not_widen_the_broker() {
    let e = seeded();
    e.ok(&["--env", "prod", "insert", "db-url"], Some("prod-db"));
    std::fs::create_dir_all(e.dir("proj/app/@prod")).unwrap();
    let b = Broker::start(&e, &me(), &[&e.dir("proj/app")]);
    let r = agent(
        &e,
        &b,
        &e.dir("proj/app/@prod"),
        &["run", "--no-mask", "--", "sh", "-c", "echo [$DB_URL]"],
    );
    assert!(!r.ok && !r.out.contains("prod-db"), "{} {}", r.out, r.err);
}

#[test]
fn a_directory_named_like_an_environment_cannot_write_to_it_either() {
    let e = seeded();
    e.ok(&["--env", "prod", "insert", "db-url"], Some("prod-db"));
    std::fs::create_dir_all(e.dir("proj/app/@prod")).unwrap();
    let b = Broker::start(&e, &me(), &[&e.dir("proj/app")]);
    let d = e.dir("proj/app/@prod");
    for args in [
        &["insert", "-f", "db-url"][..],
        &["generate", "-q", "-f", "db-url"],
        &["rm", "-f", "db-url"],
        &["info", "db-url"],
        &["ls"],
    ] {
        let r = agent(&e, &b, &d, args);
        assert!(!r.ok && r.err.contains("@environment"), "{args:?}: {}", r.err);
    }
    assert_eq!(e.ok(&["--env", "prod", "show", "db-url"], None), "prod-db");
}

#[test]
fn a_directory_that_maps_to_the_whole_vault_is_never_served() {
    let e = seeded();
    // $HOME itself; a directory outside $HOME behaves the same way (empty scope)
    let b = Broker::start(&e, &me(), &[&e.home]);
    for args in [&["ls"][..], &["find", "secret"], &["rm", "-f", "proj/other/other-key"]] {
        let r = agent(&e, &b, &e.home, args);
        assert!(!r.ok && r.err.contains("whole vault"), "{args:?}: {}", r.err);
    }
    let outside = tempfile::tempdir().unwrap();
    let b = Broker::start(&e, &me(), &[outside.path()]);
    let r = agent(&e, &b, outside.path(), &["ls"]);
    assert!(!r.ok && r.err.contains("whole vault"), "{}", r.err);
    assert!(e.store().join("proj/other/other-key.age").is_file());
}

#[test]
fn a_scope_name_on_a_subdirectory_cannot_leave_the_served_scope() {
    let e = seeded();
    e.run(&e.dir("proj/app/api"), &["scope", "set", "elsewhere"], None);
    let b = Broker::start(&e, &me(), &[&e.dir("proj/app")]);
    let r = agent(&e, &b, &e.dir("proj/app/api"), &["insert", "x"]);
    assert!(!r.ok && r.err.contains("outside the served scope"), "{}", r.err);
    assert!(!e.store().join("elsewhere/x.age").exists());
}

#[test]
fn a_session_broker_answers_only_its_own_process_tree() {
    let e = seeded();
    // this test process is the session: the agent helper runs as its child
    let mine = std::process::id().to_string();
    let b = Broker::start_with(&e, &me(), &[&e.dir("proj/app")], &["--session", &mine]);
    assert!(agent(&e, &b, &e.dir("proj/app"), &["ls"]).ok);
    // another session's broker: we are not its descendant
    let mut other = std::process::Command::new("sleep").arg("60").spawn().unwrap();
    let theirs = other.id().to_string();
    let b = Broker::start_with(&e, &me(), &[&e.dir("proj/app")], &["--session", &theirs]);
    let r = agent(&e, &b, &e.dir("proj/app"), &["run", "--", "true"]);
    assert!(!r.ok && r.err.contains("another agent session"), "{}", r.err);
    let _ = other.kill();
    let _ = other.wait();
}

#[test]
fn a_session_broker_stops_and_removes_its_socket_when_the_session_ends() {
    let e = seeded();
    let mut session = std::process::Command::new("sleep").arg("60").spawn().unwrap();
    let pid = session.id().to_string();
    let mut b = Broker::start_with(&e, &me(), &[&e.dir("proj/app")], &["--session", &pid]);
    let _ = session.kill();
    let _ = session.wait();
    let t = Instant::now();
    while b.child.try_wait().unwrap().is_none() {
        assert!(t.elapsed() < Duration::from_secs(5), "broker outlived its session");
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(!b.sock.exists());
}

#[test]
fn host_tagged_secrets_reach_the_command_only_as_placeholders() {
    let e = seeded();
    e.ok(&["insert", "api-key"], Some("sk-live-real-value"));
    e.ok(&["tag", "api-key", "--host", "api.example.com"], None);
    let b = Broker::start(&e, &me(), &[&e.dir("proj/app")]);
    let script = r#"printf '%s|%s|%s\n' "$API_KEY" "$API_KEY_BASE_URL" "$DB_URL"
curl -s -H 'Authorization: Bearer pazz_not-issued' "$API_KEY_BASE_URL/v1/x""#;
    let r = agent(&e, &b, &e.dir("proj/app"), &["run", "--", "sh", "-c", script]);
    assert!(r.ok, "{}", r.err);
    let first = r.out.lines().next().unwrap();
    // programs that honour HTTPS_PROXY reach the API at its own address, trusting this run's CA
    let r2 = agent(
        &e,
        &b,
        &e.dir("proj/app"),
        &[
            "run",
            "--",
            "sh",
            "-c",
            "echo $HTTPS_PROXY; grep -c 'BEGIN CERTIFICATE' $SSL_CERT_FILE; echo $NO_PROXY",
        ],
    );
    let lines: Vec<&str> = r2.out.lines().collect();
    assert!(lines[0].starts_with("http://127.0.0.1:"), "{}", r2.out);
    assert!(lines[1].parse::<u32>().unwrap() >= 1, "{}", r2.out);
    assert!(lines[2].contains("127.0.0.1"), "{}", r2.out);
    let parts: Vec<&str> = first.split('|').collect();
    assert!(parts[0].starts_with("pazz_") && parts[0].len() == 69, "{first}");
    assert!(
        parts[1].starts_with("http://127.0.0.1:") && parts[1].ends_with("/API_KEY"),
        "{first}"
    );
    // untagged secrets are unchanged (masked in output as always)
    assert_eq!(parts[2], "***");
    // the local port answers only requests carrying a token this broker issued
    assert!(r.out.contains("no placeholder from this session"), "{}", r.out);
    assert!(!r.out.contains("sk-live-real-value") && !r.err.contains("sk-live-real-value"));
    // a run that is killed outright loses its placeholders too
    let f = e.home.join("killed-token");
    agent(
        &e,
        &b,
        &e.dir("proj/app"),
        &[
            "run",
            "--",
            "sh",
            "-c",
            &format!("echo $API_KEY > {}; kill -9 $PPID", f.display()),
        ],
    );
    let killed = std::fs::read_to_string(&f).unwrap().trim().to_string();
    assert!(killed.starts_with("pazz_"), "{killed}");
    let script = format!(r#"curl -s -H 'Authorization: Bearer {killed}' "$API_KEY_BASE_URL/v1/x""#);
    wait_for(|| {
        agent(&e, &b, &e.dir("proj/app"), &["run", "--", "sh", "-c", &script])
            .out
            .contains("no placeholder from this session")
    });
    // once its run is over, a placeholder is worthless even through a new run's port
    let script = format!(
        r#"curl -s -H 'Authorization: Bearer {}' "$API_KEY_BASE_URL/v1/x""#,
        parts[0]
    );
    let r = agent(&e, &b, &e.dir("proj/app"), &["run", "--", "sh", "-c", &script]);
    assert!(
        r.out.contains("no placeholder from this session"),
        "{} {}",
        r.out,
        r.err
    );
}

#[test]
fn a_running_broker_never_writes_over_changes_made_meanwhile() {
    let e = seeded();
    let b = Broker::start(&e, &me(), &[&e.dir("proj/app")]);
    assert!(agent(&e, &b, &e.dir("proj/app"), &["ls"]).ok);
    // you add a secret in your terminal while the session runs
    e.ok(&["insert", "added-by-you"], Some("v1"));
    let r = agent(&e, &b, &e.dir("proj/app"), &["insert", "added-by-agent"]);
    assert!(r.ok, "{}", r.err);
    e.ok(&["trust", "verify"], None);
    let ls = e.ok(&["ls"], None);
    assert!(ls.contains("added-by-you") && ls.contains("added-by-agent"), "{ls}");
}

#[test]
fn tagged_aws_keys_are_refused_where_nothing_can_re_sign_them() {
    let e = seeded();
    e.ok(&["insert", "aws-secret-access-key"], Some("secret"));
    e.ok(&["tag", "aws-secret-access-key", "--host", "s3.amazonaws.com"], None);
    let b = Broker::start(&e, &me(), &[&e.dir("proj/app")]);
    let r = agent(&e, &b, &e.dir("proj/app"), &["run", "--", "true"]);
    assert!(!r.ok && r.err.contains("pazz claude"), "{}", r.err);
}

#[test]
fn a_claude_session_refuses_host_tagged_secrets_its_proxy_does_not_hold() {
    let e = seeded();
    e.ok(&["insert", "api-key"], Some("held-value"));
    e.ok(&["tag", "api-key", "--host", "api.example.com"], None);
    e.ok(&["--env", "test", "insert", "api-key"], Some("test-value"));
    e.ok(&["--env", "test", "tag", "api-key", "--host", "api.example.com"], None);
    let b = Broker::start_with(
        &e,
        &me(),
        &[&e.dir("proj/app")],
        &["--allow-env", "test", "--held", "proj/app/api-key"],
    );
    let app = e.dir("proj/app");
    // the one Claude Code holds is left to it
    let r = agent(&e, &b, &app, &["run", "--", "sh", "-c", "echo ${API_KEY:-unset}"]);
    assert!(r.ok && r.out.contains("unset"), "{} {}", r.out, r.err);
    // another environment's would silently be the wrong key: refused instead
    let r = agent(&e, &b, &app, &["--env", "test", "run", "--", "true"]);
    assert!(!r.ok && r.err.contains("Claude Code holds only"), "{}", r.err);
}
