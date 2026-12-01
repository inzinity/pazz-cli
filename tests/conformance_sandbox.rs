//! Sandbox conformance (X1–X11 of the plugin protocol spec; coverage in tests/CONFORMANCE.md):
//! what `pazz claude` and `pazz codex` hand their native sandboxes, checked with fake agent
//! binaries. That the real sandboxes enforce it is scripts/e2e-agents.sh; the Windows agent
//! container is scripts/e2e-container.sh / .ps1.
#![cfg(unix)]
mod common;
use common::*;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

fn seeded() -> Env {
    let e = Env::ready();
    e.ok(&["insert", "db-url"], Some("app-db"));
    e
}

/// A stand-in for the agent CLI: records its arguments and environment, then runs `script`.
fn fake(e: &Env, name: &str, script: &str) -> (PathBuf, PathBuf) {
    let bin = e.dir("fakebin");
    let out = e.dir("out");
    fs::create_dir_all(&bin).unwrap();
    fs::create_dir_all(&out).unwrap();
    let _ = fs::remove_file(bin.join("pazz"));
    std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_pazz"), bin.join("pazz")).unwrap();
    let p = bin.join(name);
    fs::write(
        &p,
        format!(
            "#!/bin/sh\n[ \"$1\" = --version ] && {{ echo '2.1.322 (Claude Code)'; exit 0; }}\nOUT={}\n[ \"$1\" = sandbox ] && {{ printf '%s\\n' \"$@\" > $OUT/probe; exit ${{PROBE_EXIT:-0}}; }}\nprintf '%s\\n' \"$@\" > $OUT/args\nenv > $OUT/env\n{script}\n",
            out.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    (bin, out)
}

fn launch_env(e: &Env, bin: &Path, args: &[&str], stdin: Option<&str>, envs: &[(&str, &str)]) -> Out {
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    let mut all = vec![("PATH", path.as_str())];
    all.extend_from_slice(envs);
    let o = e.raw_env(&e.dir("proj/app"), args, stdin, &all);
    Out {
        ok: o.status.success(),
        out: String::from_utf8_lossy(&o.stdout).into(),
        err: String::from_utf8_lossy(&o.stderr).into(),
    }
}

fn launch(e: &Env, bin: &Path, args: &[&str]) -> Out {
    launch_env(e, bin, args, None, &[])
}

fn read(p: PathBuf) -> String {
    fs::read_to_string(&p).unwrap_or_else(|_| panic!("{} missing", p.display()))
}

fn claude_settings(e: &Env) -> serde_json::Value {
    let (bin, out) = fake(e, "claude", r#"cp "$2" $OUT/settings.json"#);
    let r = launch(e, &bin, &["claude"]);
    assert!(r.ok, "{}", r.err);
    serde_json::from_str(&read(out.join("settings.json"))).unwrap()
}

fn codex_args(e: &Env) -> String {
    let (bin, out) = fake(e, "codex", "");
    let r = launch(e, &bin, &["codex"]);
    assert!(r.ok, "{}", r.err);
    read(out.join("args"))
}

fn config_root(e: &Env) -> PathBuf {
    e.dir(if cfg!(target_os = "macos") {
        "Library/Application Support/pazz"
    } else {
        ".config/pazz"
    })
}

#[test]
fn x1_every_vault_the_config_and_the_unlock_sockets_are_denied_to_both_agents() {
    let e = seeded();
    let w = "work-passphrase";
    e.ok(&["init", "--vault", "work"], Some(&format!("{w}\n{w}\n")));
    e.ok(&["bind", "default", e.dir("proj/app").to_str().unwrap()], None);
    e.ok(&["bind", "work", e.dir("proj/other").to_str().unwrap()], None);
    let denied = [
        e.store(),
        e.dir(".pazz-stores/work"),
        config_root(&e),
        e.rt.join("pazz"),
    ]
    .map(|p| p.canonicalize().unwrap().display().to_string());
    let s = claude_settings(&e);
    let fsys = &s["sandbox"]["filesystem"];
    let tools = s["permissions"]["deny"].to_string();
    for p in &denied {
        for list in ["denyRead", "denyWrite"] {
            assert!(
                fsys[list].to_string().contains(&format!("\"{p}\"")),
                "{list} {p}: {fsys}"
            );
        }
        assert!(tools.contains(&format!("Read(/{p}/**)")), "{p}: {tools}");
    }
    let args = codex_args(&e);
    for p in &denied {
        assert!(args.contains(&format!("\"{p}\"=\"deny\"")), "{p}: {args}");
    }
}

fn dir_backend(e: &Env) -> PathBuf {
    let helper = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("contrib/backends/pazz-backend-dir");
    let dir = e.home.join("remote");
    fs::create_dir_all(&dir).unwrap();
    e.ok(
        &[
            "vault",
            "add",
            "team",
            "--backend",
            helper.to_str().unwrap(),
            "--backend-arg",
            dir.to_str().unwrap(),
        ],
        None,
    );
    e.ok(&["bind", "team", e.dir("proj").to_str().unwrap()], None);
    dir.canonicalize().unwrap()
}

#[test]
fn x5_codex_is_denied_the_store_s_data_and_credentials() {
    let e = Env::new();
    let remote = dir_backend(&e);
    e.ok(&["insert", "k"], Some("v"));
    let (bin, out) = fake(&e, "codex", "");
    let r = launch_env(&e, &bin, &["codex"], None, &[("VAULT_TOKEN", "hvs.store-token")]);
    assert!(r.ok, "{}", r.err);
    let args = read(out.join("args"));
    assert!(args.contains(&format!("\"{}\"=\"deny\"", remote.display())), "{args}");
    assert!(!read(out.join("env")).contains("hvs.store-token"));
}

#[test]
fn x8_claude_s_sandbox_must_fail_rather_than_run_unsandboxed() {
    let e = seeded();
    let s = claude_settings(&e);
    assert_eq!(s["sandbox"]["enabled"], true);
    assert_eq!(s["sandbox"]["failIfUnavailable"], true);
    assert_eq!(s["sandbox"]["allowUnsandboxedCommands"], false);
    assert!(codex_args(&e).contains("default_permissions=\"pazz\""));
}

#[test]
fn x8_codex_starts_only_after_its_sandbox_kept_a_test_command_out() {
    let e = seeded();
    let (bin, out) = fake(&e, "codex", "");
    let r = launch(&e, &bin, &["codex"]);
    assert!(r.ok, "{}", r.err);
    let probe = read(out.join("probe"));
    let args = read(out.join("args"));
    // the same profile as the session, and a denied path that exists
    for line in args.lines().filter(|l| l.starts_with("permissions.pazz.")) {
        assert!(probe.lines().any(|p| p == line), "probe lacks {line}");
    }
    let denied = probe.lines().last().unwrap();
    assert!(
        Path::new(denied).exists() && args.contains(&format!("\"{denied}\"=\"deny\"")),
        "{probe}"
    );

    // a sandbox that doesn't start, or lets the test command read the path
    for (name, script) in [
        ("fails", "exit 1"),
        (
            "lets it read",
            r#"while [ "$1" != -- ]; do shift; done; shift; exec "$@""#,
        ),
    ] {
        let (bin, out) = fake(&e, "codex", "");
        fs::write(
            bin.join("codex"),
            format!(
                "#!/bin/sh\n[ \"$1\" = sandbox ] && {{ {script}; }}\ntouch {}/started\n",
                out.display()
            ),
        )
        .unwrap();
        let r = launch(&e, &bin, &["codex"]);
        assert!(
            !r.ok && r.err.contains("won't start a session it can't keep sandboxed"),
            "{name}: {}",
            r.err
        );
        assert!(!out.join("started").exists(), "{name}: codex started");
    }
}

#[test]
fn x8_a_missing_agent_is_an_error_and_leaves_nothing_behind() {
    let e = seeded();
    e.ok(&["lock"], None);
    // a PATH with pazz and the shell's tools but no agent
    let (bin, _) = fake(&e, "unused", "");
    let path = format!("{}:/usr/bin:/bin", bin.display());
    for agent in ["claude", "codex"] {
        let o = e.raw_env(
            &e.dir("proj/app"),
            &[agent],
            Some(&format!("{PASS}\n")),
            &[("PATH", &path)],
        );
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(!o.status.success(), "{agent}: {err}");
        assert!(err.contains(&format!("could not start {agent}")), "{agent}: {err}");
        assert!(!e.ok(&["status"], None).contains("unlocked"), "{agent}");
        let leftovers: Vec<_> = fs::read_dir(e.rt.join("pazz"))
            .map(|d| d.flatten().map(|f| f.file_name()).collect())
            .unwrap_or_default();
        assert!(
            !leftovers.iter().any(|f| f.to_string_lossy().ends_with(".sock")),
            "{agent}: {leftovers:?}"
        );
    }
}

#[test]
fn x8_a_store_that_cannot_say_what_to_hide_stops_the_session() {
    let e = Env::new();
    let h = e.home.join("flaky");
    fs::write(
        &h,
        format!(
            "#!/bin/sh\n[ -e {0}/down ] && {{ echo 'store unreachable' >&2; exit 1; }}\ncat >/dev/null; echo '{{\"version\":1,\"paths\":[]}}'\n",
            e.home.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&h, fs::Permissions::from_mode(0o755)).unwrap();
    e.ok(&["vault", "add", "team", "--backend", h.to_str().unwrap()], None);
    e.ok(&["bind", "team", e.dir("proj").to_str().unwrap()], None);
    fs::write(e.home.join("down"), "").unwrap();
    for agent in ["claude", "codex"] {
        let (bin, out) = fake(&e, agent, "");
        let r = launch(&e, &bin, &[agent]);
        assert!(!r.ok && r.err.contains("backend"), "{agent}: {}", r.err);
        assert!(!out.join("args").exists(), "{agent} started");
    }
}

#[test]
fn x9_a_codex_session_cleans_up_and_relocks() {
    let e = seeded();
    e.ok(&["lock"], None);
    let (bin, out) = fake(&e, "codex", "exit 3");
    let r = launch_env(&e, &bin, &["codex"], Some(&format!("{PASS}\n")), &[]);
    assert!(!r.ok && r.err.contains("locked again"), "{}", r.err);
    let args = read(out.join("args"));
    let sock = args
        .split("PAZZ_BROKER=\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .unwrap();
    assert!(!Path::new(sock).exists(), "broker socket left behind: {sock}");
    assert!(!e.ok(&["status"], None).contains("unlocked"));
}

#[test]
fn x11_without_held_secrets_the_network_is_not_narrowed() {
    let e = seeded();
    // pins current behaviour: the sandbox narrows the network only when Claude Code holds a
    // tagged value (or a grant names hosts); Codex never holds values, its tagged secrets are
    // gateway placeholders, so its network is on and unrestricted
    let s = claude_settings(&e);
    assert!(s["sandbox"]["network"]["allowedDomains"].is_null(), "{s}");
    assert!(codex_args(&e).contains("permissions.pazz.network.enabled=true"));
}
