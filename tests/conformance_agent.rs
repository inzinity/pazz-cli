//! Agent conformance (A1–A5 of the plugin protocol spec; coverage in tests/CONFORMANCE.md), with
//! fake agent binaries. The real Claude Code and Codex running the hook and instructions:
//! scripts/e2e-agents.sh.
#![cfg(unix)]
mod common;
use common::*;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Stdio;
use std::time::{Duration, Instant};

const SECRET: &str = "Sup3rS3cret-value";

fn seeded() -> Env {
    let e = Env::ready();
    e.ok(&["insert", "db-url"], Some(SECRET));
    e
}

#[test]
fn a3_brokered_sessions_get_the_hook_and_the_instructions() {
    let e = seeded();
    let dir = tempfile::Builder::new().prefix("pzb").tempdir_in("/tmp").unwrap();
    let sock = dir.path().join("b.sock");
    let uid = unsafe { libc::getuid() }.to_string();
    let mut broker = e
        .command(
            &e.home,
            &[
                "broker",
                "--for",
                &uid,
                "--allow",
                e.dir("proj/app").to_str().unwrap(),
                "--socket",
                sock.to_str().unwrap(),
            ],
            &[],
        )
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let t = Instant::now();
    while !sock.exists() {
        assert!(t.elapsed() < Duration::from_secs(10), "broker did not start");
        std::thread::sleep(Duration::from_millis(50));
    }
    let bin = e.dir("fakebin");
    let out = e.dir("out");
    fs::create_dir_all(&bin).unwrap();
    fs::create_dir_all(&out).unwrap();
    for agent in ["claude", "codex"] {
        fs::write(
            bin.join(agent),
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" > {o}/{agent}-args\n[ \"$1\" = --settings ] && cp \"$2\" {o}/{agent}-settings\nexit 0\n",
                o = out.display()
            ),
        )
        .unwrap();
        fs::set_permissions(bin.join(agent), fs::Permissions::from_mode(0o755)).unwrap();
    }
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    let agent_home = tempfile::tempdir().unwrap();
    for agent in ["claude", "codex"] {
        let o = e.raw_env(
            &e.dir("proj/app"),
            &[agent, "-p", "hi"],
            None,
            &[
                ("PAZZ_BROKER", sock.to_str().unwrap()),
                ("PATH", &path),
                ("HOME", agent_home.path().to_str().unwrap()),
            ],
        );
        assert!(o.status.success(), "{agent}: {}", String::from_utf8_lossy(&o.stderr));
    }
    let _ = broker.kill();
    let _ = broker.wait();
    let claude = fs::read_to_string(out.join("claude-args")).unwrap();
    let settings = fs::read_to_string(out.join("claude-settings")).unwrap();
    let codex = fs::read_to_string(out.join("codex-args")).unwrap();
    assert!(
        settings.contains("PreToolUse") && settings.contains("UserPromptSubmit"),
        "{settings}"
    );
    assert!(
        codex.contains("hooks.PreToolUse") && codex.contains("hooks.UserPromptSubmit"),
        "{codex}"
    );
    // as in the native sandboxes, a session behind `pazz container` or `pazz broker` is given
    // pazz's instructions with the session, not through a file in the project
    assert!(claude.contains("--append-system-prompt\n## Secrets (pazz)"), "{claude}");
    assert!(codex.contains("developer_instructions=\"## Secrets (pazz)"), "{codex}");
    assert!(!e.dir("proj/app/AGENTS.md").exists() && !e.dir("proj/app/CLAUDE.md").exists());
}

#[test]
fn a4_scan_reads_codex_transcripts_too() {
    let e = Env::ready();
    e.ok(&["insert", "api-key"], Some("leaked-into-codex-456"));
    let t = e.home.join(".codex/sessions/2026/12/01");
    fs::create_dir_all(&t).unwrap();
    fs::write(t.join("rollout.jsonl"), "{\"text\":\"leaked-into-codex-456\"}\n").unwrap();
    let r = pz(&e, &["scan", "--agents"], None, &[]);
    assert!(
        !r.ok && r.err.contains("marked proj/app/api-key as exposed"),
        "{}",
        r.err
    );
    assert!(!r.out.contains("leaked-into-codex-456") && !r.err.contains("leaked-into-codex-456"));
    assert!(e.ok(&["info", "api-key"], None).contains("EXPOSED"));
}

#[test]
fn a5_every_marker_refuses_every_revealing_command() {
    let e = seeded();
    for k in AGENT_ENV {
        for args in [
            &["show", "db-url"][..],
            &["edit", "db-url"],
            &["run", "--no-mask", "--", "sh", "-c", "echo $DB_URL"],
        ] {
            let r = pz(&e, args, None, &[(k, "1"), ("EDITOR", "cat")]);
            assert!(!r.ok, "{k} {args:?}");
            assert!(!r.out.contains(SECRET) && !r.err.contains(SECRET), "{k} {args:?}");
        }
        let r = pz(&e, &["generate", &format!("gen-{k}"), "30"], None, &[(k, "1")]);
        assert!(
            r.ok && r.out.is_empty() && r.err.contains("not printed"),
            "{k}: {}",
            r.err
        );
    }
    // a marker set to empty or 0 is not a session
    for v in ["", "0"] {
        let r = pz(&e, &["show", "db-url"], None, &[("CLAUDECODE", v)]);
        assert!(r.ok && r.out.contains(SECRET), "CLAUDECODE={v:?}: {}", r.err);
    }
}
