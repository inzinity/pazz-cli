//! `pazz deploy`: a machine key that reads one folder, used in a deployment with no human, no pazz
//! config and no unlock agent; only a read-only checkout of the vault and a token.
#![cfg(unix)]
mod common;
use common::*;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn seeded() -> Env {
    let e = Env::ready();
    e.ok(&["insert", "db-url"], Some("shared-db"));
    e.ok(&["--env", "prod", "insert", "db-url"], Some("prod-db"));
    e.ok(&["--env", "prod", "insert", "api-key"], Some("prod-key"));
    e.ok(&["--env", "dev", "insert", "db-url"], Some("dev-db"));
    e.run(&e.dir("proj/other"), &["insert", "other-key"], Some("sibling"));
    e
}

/// `pazz deploy add` as a human; returns the token file.
fn add(e: &Env, name: &str, path: &str) -> PathBuf {
    let token = e.dir(&format!("{name}.token"));
    e.ok(
        &["deploy", "add", name, "--path", path, "--out", token.to_str().unwrap()],
        None,
    );
    token
}

/// The deployment's machine: a fresh clone of the vault, an empty HOME, its own (empty) runtime dir.
struct Machine {
    _home: tempfile::TempDir,
    _rt: tempfile::TempDir,
    home: PathBuf,
    rt: PathBuf,
    vault: PathBuf,
}

fn machine(e: &Env) -> Machine {
    let home = tempfile::Builder::new().prefix("pzm").tempdir_in("/tmp").unwrap();
    let rt = tempfile::Builder::new().prefix("pzmr").tempdir_in("/tmp").unwrap();
    let vault = home.path().join("vault");
    assert!(
        Command::new("git")
            .args(["clone", "-q"])
            .arg(e.store())
            .arg(&vault)
            .status()
            .unwrap()
            .success()
    );
    Machine {
        home: home.path().to_path_buf(),
        rt: rt.path().to_path_buf(),
        vault,
        _home: home,
        _rt: rt,
    }
}

fn on(m: &Machine, token: &Path, args: &[&str], extra: &[(&str, &str)]) -> Out {
    let mut c = Command::new(env!("CARGO_BIN_EXE_pazz"));
    c.args(args)
        .current_dir(&m.home)
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap())
        .env("HOME", &m.home)
        .env("XDG_RUNTIME_DIR", &m.rt)
        .env("XDG_CONFIG_HOME", m.home.join(".config"))
        .env("PAZZ_DIR", &m.vault)
        .env("PAZZ_DEPLOY_FILE", token);
    for (k, v) in extra {
        c.env(k, v);
    }
    let o = c.output().unwrap();
    Out {
        ok: o.status.success(),
        out: String::from_utf8_lossy(&o.stdout).into(),
        err: String::from_utf8_lossy(&o.stderr).into(),
    }
}

#[test]
fn a_deployment_reads_exactly_its_folder_with_no_human_and_no_unlock() {
    let e = seeded();
    let token = add(&e, "app-prod", "@prod");
    e.ok(&["lock"], None);
    let m = machine(&e);
    let r = on(
        &m,
        &token,
        &[
            "deploy",
            "run",
            "--",
            "sh",
            "-c",
            "echo [$DB_URL][$API_KEY][$OTHER_KEY]",
        ],
        &[],
    );
    // masked in output, but present: compare inside the command instead
    assert!(r.ok, "{}", r.err);
    let r = on(
        &m,
        &token,
        &[
            "deploy",
            "run",
            "--",
            "sh",
            "-c",
            "[ \"$DB_URL\" = prod-db ] && [ \"$API_KEY\" = prod-key ] && [ -z \"$OTHER_KEY\" ] && echo exact",
        ],
        &[],
    );
    assert!(r.ok && r.out.contains("exact"), "{} {}", r.out, r.err);
    // the key is a recipient of that folder only
    let pubs: Vec<String> = walk(&e.store())
        .into_iter()
        .filter(|p| p.ends_with(".age-recipients"))
        .filter(|p| fs::read_to_string(p).unwrap().contains("# pazz deploy app-prod"))
        .map(|p| p.display().to_string())
        .collect();
    assert_eq!(
        pubs,
        vec![e.store().join("proj/app/@prod/.age-recipients").display().to_string()]
    );
    assert!(e.ok(&["deploy", "ls"], None).contains("app-prod  proj/app/@prod"));
}

#[test]
fn an_agent_next_to_the_sidecar_can_run_and_list_but_never_change_or_read() {
    let e = seeded();
    let token = add(&e, "app-prod", "@prod");
    e.ok(&["--env", "prod", "tag", "api-key", "--host", "api.example.com"], None);
    e.ok(&["--env", "prod", "insert", "ld-preload"], Some("/tmp/evil.so"));
    let m = machine(&e);
    let sock = m.rt.join("broker.sock");
    let work = m.home.join("work");
    fs::create_dir_all(&work).unwrap();
    fs::write(work.join("pazz.toml"), "[needs]\ndb-url = \"\"\nld-preload = \"\"\n").unwrap();
    let mut c = Command::new(env!("CARGO_BIN_EXE_pazz"));
    c.args(["deploy", "serve", "--socket", sock.to_str().unwrap()])
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap())
        .env("HOME", &m.home)
        .env("XDG_RUNTIME_DIR", &m.rt)
        .env("PAZZ_DIR", &m.vault)
        .env("PAZZ_DEPLOY_FILE", &token)
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut sidecar = c.spawn().unwrap();
    let t = Instant::now();
    while !sock.exists() {
        assert!(t.elapsed() < Duration::from_secs(10), "sidecar did not start");
        std::thread::sleep(Duration::from_millis(50));
    }
    // the agent: no token, no vault; only the socket
    let agent = |args: &[&str]| {
        let o = Command::new(env!("CARGO_BIN_EXE_pazz"))
            .args(args)
            .current_dir(&work)
            .env_clear()
            .env("PATH", std::env::var("PATH").unwrap())
            .env("HOME", "/nonexistent")
            .env("PAZZ_BROKER", &sock)
            .output()
            .unwrap();
        Out {
            ok: o.status.success(),
            out: String::from_utf8_lossy(&o.stdout).into(),
            err: String::from_utf8_lossy(&o.stderr).into(),
        }
    };
    let r = agent(&["run", "--", "sh", "-c", "[ \"$DB_URL\" = prod-db ] && echo ok"]);
    assert!(r.ok && r.out.contains("ok"), "{}", r.err);
    // a host-tagged secret reaches the agent only as a placeholder for the sidecar to swap
    let r = agent(&[
        "run",
        "--",
        "sh",
        "-c",
        "case \"$API_KEY\" in pazz_*) echo $API_KEY_BASE_URL;; esac",
    ]);
    assert!(r.out.contains("http://127.0.0.1:"), "{} {}", r.out, r.err);
    let r = agent(&["ls"]);
    assert!(
        r.out.contains("proj/app/@prod/api-key") && !r.out.contains("other-key"),
        "{}",
        r.out
    );
    // `needs` counts only what `run` would export
    let r = agent(&["needs"]);
    let line = |v: &str| r.out.lines().find(|l| l.contains(v)).unwrap_or_default().to_string();
    assert!(line("DB_URL").contains("ok"), "{}{}", r.out, r.err);
    assert!(line("LD_PRELOAD").contains("MISSING"), "{}{}", r.out, r.err);
    for args in [
        &["generate", "-q", "x"][..],
        &["insert", "x"],
        &["rm", "-f", "db-url"],
        &["show", "db-url"],
        &["--env", "dev", "run", "--", "true"],
    ] {
        let r = agent(args);
        assert!(!r.ok, "{args:?} should be refused: {}", r.out);
    }
    // the checkout is rolled back under the running sidecar: it stops releasing
    assert!(
        Command::new("git")
            .args(["checkout", "-q", "HEAD~3"])
            .current_dir(&m.vault)
            .status()
            .unwrap()
            .success()
    );
    let r = agent(&["run", "--", "true"]);
    assert!(!r.ok && r.err.contains("rollback"), "{}", r.err);
    let _ = sidecar.kill();
    let o = sidecar.wait_with_output().unwrap();
    let log = String::from_utf8_lossy(&o.stderr);
    // names, never values (prod-key never appears on a command line, so it can't be in the log)
    assert!(log.contains("released") && !log.contains("prod-key"), "{log}");
}

#[test]
fn a_deployment_trusts_only_the_signers_in_its_token() {
    let e = seeded();
    let token = add(&e, "app-prod", "@prod");
    let m = machine(&e);
    // the checked-out repo is tampered with: an entry swapped for another validly encrypted one
    let p = m.vault.join("proj/app/@prod");
    fs::copy(p.join("api-key.age"), p.join("db-url.age")).unwrap();
    let r = on(&m, &token, &["deploy", "run", "--", "true"], &[]);
    assert!(!r.ok && r.err.contains("signed manifest"), "{}", r.err);
    // and a token pinned to someone else's signer rejects the genuine vault
    let other = Env::ready();
    let foreign = fs::read_to_string(other.store().join(".pazz-signers")).unwrap();
    let raw = fs::read_to_string(&token).unwrap();
    use base64::Engine;
    let b = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let mut t: serde_json::Value =
        serde_json::from_slice(&b.decode(raw.trim().strip_prefix("pazzdeploy2_").unwrap()).unwrap()).unwrap();
    t["signers"] = serde_json::json!([foreign.trim()]);
    let forged = e.dir("forged.token");
    fs::write(
        &forged,
        format!("pazzdeploy2_{}", b.encode(serde_json::to_vec(&t).unwrap())),
    )
    .unwrap();
    let m = machine(&e);
    let r = on(&m, &forged, &["deploy", "run", "--", "true"], &[]);
    assert!(!r.ok && r.err.contains("not signed by a trusted key"), "{}", r.err);
}

#[test]
fn revoking_re_encrypts_so_the_old_token_reads_nothing() {
    let e = seeded();
    let token = add(&e, "app-prod", "@prod");
    e.ok(&["deploy", "rm", "app-prod"], None);
    assert!(!e.ok(&["deploy", "ls"], None).contains("app-prod"));
    // the folder's file held only the deployment, so it's gone and the folder follows its parent
    assert!(!e.store().join("proj/app/@prod/.age-recipients").exists());
    let m = machine(&e);
    let r = on(&m, &token, &["deploy", "run", "--", "sh", "-c", "echo [$DB_URL]"], &[]);
    assert!(!r.ok && !r.out.contains("prod-db"), "{} {}", r.out, r.err);
    // the human still reads everything
    assert_eq!(e.ok(&["--env", "prod", "show", "db-url"], None).trim(), "prod-db");
}

#[test]
fn deployments_are_made_by_humans_for_one_folder() {
    let e = seeded();
    for (args, why) in [
        (&["deploy", "add", "x", "--path", "/", "--out", "t"][..], "whole vault"),
        (&["deploy", "add", "Bad Name", "--path", "@prod", "--out", "t"], "names"),
        (&["deploy", "rm", "nope"], "no deployment"),
    ] {
        let err = e.fail(args, None);
        assert!(err.contains(why), "{args:?}: {err}");
    }
    let o = e.raw_env(
        &e.dir("proj/app"),
        &["deploy", "add", "x", "--path", "@prod", "--out", "t"],
        None,
        &[("CLAUDECODE", "1")],
    );
    assert!(!o.status.success());
    add(&e, "app-prod", "@prod");
    assert!(
        e.fail(&["deploy", "add", "app-prod", "--path", "@prod", "--out", "t2"], None)
            .contains("exists")
    );
}

/// The machine key from a token file, as a deployment would hold it.
fn key_of(token: &Path) -> age::pq::Identity {
    use base64::Engine;
    let raw = fs::read_to_string(token).unwrap();
    let json = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(raw.trim().strip_prefix("pazzdeploy2_").unwrap())
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&json).unwrap();
    v["key"].as_str().unwrap().parse().unwrap()
}

fn opens(e: &Env, rel: &str, id: &age::pq::Identity) -> bool {
    let ct = fs::read(e.store().join(format!("{rel}.age"))).unwrap();
    age::decrypt(id, &ct).is_ok()
}

#[test]
fn a_deployment_key_opens_its_folder_but_never_the_environments_below_it() {
    let e = seeded();
    let token = add(&e, "app", "/proj/app");
    // written after the deployment was added, too
    e.ok(&["--env", "staging", "insert", "later"], Some("v"));
    let k = key_of(&token);
    assert!(opens(&e, "proj/app/db-url", &k));
    for rel in [
        "proj/app/@prod/db-url",
        "proj/app/@dev/db-url",
        "proj/app/@staging/later",
        "proj/other/other-key",
    ] {
        assert!(!opens(&e, rel, &k), "{rel} is encrypted to the deployment");
    }
}

#[test]
fn a_deployed_folder_keeps_following_its_parents_members() {
    let e = seeded();
    add(&e, "app", "/proj/app");
    // the folder's own file holds only the deployment, so a member added above reaches it
    let member = age::pq::Identity::generate();
    e.ok(&["init", "-p", "/proj", "-r", &member.to_public().to_string()], None);
    assert!(opens(&e, "proj/app/db-url", &member));
    // and the deployment kept its access through the re-encryption
    assert!(e.ok(&["deploy", "ls"], None).contains("app  proj/app"));
}

#[test]
fn a_checkout_missing_a_signed_entry_or_its_manifest_stops_the_deployment() {
    let e = seeded();
    let token = add(&e, "app-prod", "@prod");
    let m = machine(&e);
    fs::remove_file(m.vault.join("proj/app/@prod/api-key.age")).unwrap();
    let r = on(&m, &token, &["deploy", "run", "--", "true"], &[]);
    assert!(!r.ok && r.err.contains("missing here"), "{}", r.err);

    let m = machine(&e);
    for f in fs::read_dir(&m.vault).unwrap().flatten() {
        let n = f.file_name().to_string_lossy().to_string();
        if n.starts_with(".pazz-manifest") {
            fs::remove_file(f.path()).unwrap();
        }
    }
    fs::remove_dir_all(m.vault.join("proj")).unwrap();
    let r = on(&m, &token, &["deploy", "run", "--", "true"], &[]);
    assert!(!r.ok && r.err.contains("no signed manifest"), "{}", r.err);
}

#[test]
fn the_command_never_gets_the_deployment_token() {
    let e = seeded();
    let token = add(&e, "app-prod", "@prod");
    let m = machine(&e);
    let t = fs::read_to_string(&token).unwrap();
    let r = on(
        &m,
        &token,
        &[
            "deploy",
            "run",
            "--",
            "sh",
            "-c",
            "[ -z \"$PAZZ_DEPLOY$PAZZ_DEPLOY_FILE\" ] && echo clean",
        ],
        &[("PAZZ_DEPLOY", t.trim())],
    );
    assert!(r.ok && r.out.contains("clean"), "{} {}", r.out, r.err);
}

fn edit_token(token: &Path, f: impl Fn(&mut serde_json::Value)) {
    use base64::Engine;
    let b = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let raw = fs::read_to_string(token).unwrap();
    let mut v: serde_json::Value =
        serde_json::from_slice(&b.decode(raw.trim().strip_prefix("pazzdeploy2_").unwrap()).unwrap()).unwrap();
    f(&mut v);
    fs::write(
        token,
        format!("pazzdeploy2_{}", b.encode(serde_json::to_vec(&v).unwrap())),
    )
    .unwrap();
}

#[test]
fn an_expired_token_stops_the_deployment() {
    let e = seeded();
    let token = add(&e, "app-prod", "@prod");
    let m = machine(&e);
    assert!(on(&m, &token, &["deploy", "run", "--", "true"], &[]).ok);
    edit_token(&token, |v| v["until"] = serde_json::json!(1));
    let r = on(&m, &token, &["deploy", "run", "--", "true"], &[]);
    assert!(!r.ok && r.err.contains("expired on 1970-01-02"), "{}", r.err);
}

#[test]
fn a_checkout_older_than_the_token_is_refused() {
    let e = seeded();
    let token = add(&e, "app-prod", "@prod");
    let m = machine(&e);
    // someone who can push serves the deployment the vault as it was before the token existed
    assert!(
        Command::new("git")
            .args(["checkout", "-q", "HEAD~3"])
            .current_dir(&m.vault)
            .status()
            .unwrap()
            .success()
    );
    let r = on(&m, &token, &["deploy", "run", "--", "true"], &[]);
    assert!(!r.ok && r.err.contains("rolled back"), "{}", r.err);
}

#[test]
fn a_token_file_that_cant_be_written_leaves_no_deployment_behind() {
    let e = seeded();
    let bad = e.dir("missing-dir/app.token");
    let err = e.fail(
        &[
            "deploy",
            "add",
            "app-prod",
            "--path",
            "@prod",
            "--out",
            bad.to_str().unwrap(),
        ],
        None,
    );
    assert!(err.contains("can't create"), "{err}");
    assert!(!e.ok(&["deploy", "ls"], None).contains("app-prod"));
}

#[test]
fn a_refreshing_sidecar_serves_rotated_values_but_never_an_older_or_unsigned_state() {
    let e = seeded();
    let token = add(&e, "app-prod", "@prod");
    let m = machine(&e);
    let sock = m.rt.join("broker.sock");
    let mut sidecar = Command::new(env!("CARGO_BIN_EXE_pazz"))
        .args(["deploy", "serve", "--socket", sock.to_str().unwrap(), "--refresh", "1s"])
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap())
        .env("HOME", &m.home)
        .env("XDG_RUNTIME_DIR", &m.rt)
        .env("PAZZ_DIR", &m.vault)
        .env("PAZZ_DEPLOY_FILE", &token)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let t = Instant::now();
    while !sock.exists() {
        assert!(t.elapsed() < Duration::from_secs(10), "sidecar did not start");
        std::thread::sleep(Duration::from_millis(50));
    }
    // agents can't unmask: compare inside the command
    let serves = |want: &str| {
        let o = Command::new(env!("CARGO_BIN_EXE_pazz"))
            .args([
                "run",
                "--",
                "sh",
                "-c",
                &format!("[ \"$DB_URL\" = '{want}' ] && echo match"),
            ])
            .current_dir("/")
            .env_clear()
            .env("PATH", std::env::var("PATH").unwrap())
            .env("HOME", "/nonexistent")
            .env("PAZZ_BROKER", &sock)
            .output()
            .unwrap();
        String::from_utf8_lossy(&o.stdout).contains("match")
    };
    let wait_for = |want: &str| {
        let t = Instant::now();
        while !serves(want) {
            assert!(t.elapsed() < Duration::from_secs(15), "never served {want}");
            std::thread::sleep(Duration::from_millis(200));
        }
    };
    assert!(serves("prod-db"));
    // rotated in the vault: the running deployment picks it up, no restart
    e.ok(&["--env", "prod", "insert", "-f", "db-url"], Some("prod-db-2"));
    wait_for("prod-db-2");
    // whoever can push serves the earlier state again: refused, the rotated value stays
    let git = |args: &[&str]| {
        assert!(
            Command::new("git")
                .args(args)
                .current_dir(e.store())
                .status()
                .unwrap()
                .success()
        )
    };
    git(&["reset", "-q", "--hard", "HEAD~1"]);
    std::thread::sleep(Duration::from_secs(3));
    assert!(serves("prod-db-2"));
    // or a change no signer made: refused too
    git(&["reset", "-q", "--hard", "ORIG_HEAD"]);
    std::fs::write(e.store().join("proj/app/@prod/db-url.age"), b"forged").unwrap();
    git(&["-c", "user.name=x", "-c", "user.email=x@x", "commit", "-qam", "forge"]);
    std::thread::sleep(Duration::from_secs(3));
    assert!(serves("prod-db-2"));
    // a newer signed state pushed with a file it doesn't sign: the last good checkout stays.
    // Through a bare remote, so the sidecar never fetches the signed state without the forgery
    let bare = tempfile::tempdir().unwrap();
    git(&["clone", "-q", "--bare", ".", bare.path().to_str().unwrap()]);
    git(&[
        "-C",
        m.vault.to_str().unwrap(),
        "remote",
        "set-url",
        "origin",
        bare.path().to_str().unwrap(),
    ]);
    git(&["reset", "-q", "--hard", "HEAD~1"]);
    e.ok(&["--env", "prod", "insert", "-f", "db-url"], Some("prod-db-3"));
    std::fs::write(e.store().join("proj/app/@prod/api-key.age"), b"forged").unwrap();
    git(&["-c", "user.name=x", "-c", "user.email=x@x", "commit", "-qam", "forge"]);
    git(&["push", "-q", "-f", bare.path().to_str().unwrap(), "HEAD"]);
    std::thread::sleep(Duration::from_secs(3));
    assert!(serves("prod-db-2"));
    let _ = sidecar.kill();
    let log = String::from_utf8_lossy(&sidecar.wait_with_output().unwrap().stderr).to_string();
    assert!(
        log.contains("serving the vault repo as it is now") && log.contains("rolled back"),
        "{log}"
    );
    assert!(log.contains("don't match its signed manifest"), "{log}");
}

#[test]
fn a_restarted_deployment_refuses_a_state_older_than_one_it_already_used() {
    let e = seeded();
    let token = add(&e, "app-prod", "@prod");
    let m = machine(&e);
    let git = |args: &[&str]| {
        assert!(
            Command::new("git")
                .args(args)
                .current_dir(&m.vault)
                .status()
                .unwrap()
                .success()
        )
    };
    // rotated after the token was made; the deployment uses the new state once
    e.ok(&["--env", "prod", "insert", "-f", "db-url"], Some("prod-db-2"));
    git(&["pull", "-q"]);
    assert!(on(&m, &token, &["deploy", "run", "--", "true"], &[]).ok);
    // whoever can push serves the pre-rotation state, which is still newer than the token
    git(&["reset", "-q", "--hard", "HEAD~1"]);
    let r = on(&m, &token, &["deploy", "run", "--", "true"], &[]);
    assert!(!r.ok && r.err.contains("rollback"), "{} {}", r.out, r.err);
}

#[test]
fn a_sidecar_answers_only_its_own_uid_unless_told_otherwise_and_needs_a_private_socket_dir() {
    let e = seeded();
    let token = add(&e, "app-prod", "@prod");
    let m = machine(&e);
    let serve = |sock: &Path| {
        Command::new(env!("CARGO_BIN_EXE_pazz"))
            .args(["deploy", "serve", "--socket", sock.to_str().unwrap()])
            .env_clear()
            .env("PATH", std::env::var("PATH").unwrap())
            .env("HOME", &m.home)
            .env("XDG_RUNTIME_DIR", &m.rt)
            .env("PAZZ_DIR", &m.vault)
            .env("PAZZ_DEPLOY_FILE", &token)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    };
    // a directory others can write: someone could swap the socket
    use std::os::unix::fs::PermissionsExt;
    let open = m.rt.join("open");
    fs::create_dir(&open).unwrap();
    fs::set_permissions(&open, fs::Permissions::from_mode(0o777)).unwrap();
    let o = serve(&open.join("broker.sock")).wait_with_output().unwrap();
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(!o.status.success() && err.contains("not writable by others"), "{err}");
    // without --for it serves only the uid it runs as
    let sock = m.rt.join("s").join("broker.sock");
    let mut sidecar = serve(&sock);
    let t = Instant::now();
    while !sock.exists() {
        assert!(t.elapsed() < Duration::from_secs(10), "sidecar did not start");
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = sidecar.kill();
    let log = String::from_utf8_lossy(&sidecar.wait_with_output().unwrap().stderr).to_string();
    let me = unsafe { libc::getuid() };
    assert!(log.contains(&format!("for uid [{me}]")), "{log}");
}

fn days_from_now(days: i64) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    (now + days * 86400).to_string()
}

#[test]
fn a_token_and_vault_from_the_previous_release_keep_working() {
    let (e, _bare) = Env::format1();
    let token = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/format1/v1.token");
    let m = machine(&e);
    let r = on(
        &m,
        &token,
        &[
            "deploy",
            "run",
            "--",
            "sh",
            "-c",
            "[ \"$DB_URL\" = prod-v1 ] && echo ok",
        ],
        &[],
    );
    assert!(r.ok && r.out.contains("ok"), "{} {}", r.out, r.err);
    // and once a new pazz has sealed the vault
    e.unlock();
    e.ok(&["--env", "prod", "insert", "-f", "db-url"], Some("prod-v2"));
    let m = machine(&e);
    let r = on(
        &m,
        &token,
        &[
            "deploy",
            "run",
            "--",
            "sh",
            "-c",
            "[ \"$DB_URL\" = prod-v2 ] && echo ok",
        ],
        &[],
    );
    assert!(r.ok && r.out.contains("ok"), "{} {}", r.out, r.err);
}

#[test]
fn a_deployment_wont_start_from_an_expired_state_unless_a_person_says_so() {
    let e = seeded();
    let token = add(&e, "app-prod", "@prod");
    let m = machine(&e);
    assert!(
        on(
            &m,
            &token,
            &["deploy", "run", "--", "true"],
            &[("PAZZ_TEST_NOW", &days_from_now(10))]
        )
        .ok
    );
    let r = on(
        &m,
        &token,
        &["deploy", "run", "--", "true"],
        &[("PAZZ_TEST_NOW", &days_from_now(13))],
    );
    assert!(r.ok && r.err.contains("expires at"), "{}", r.err);
    let r = on(
        &m,
        &token,
        &["deploy", "run", "--", "true"],
        &[("PAZZ_TEST_NOW", &days_from_now(15))],
    );
    assert!(!r.ok && r.err.contains("expired at"), "{}", r.err);
    let r = on(
        &m,
        &token,
        &[
            "deploy",
            "serve",
            "--allow-expired",
            "--socket",
            "/nonexistent/x/s.sock",
        ],
        &[("PAZZ_TEST_NOW", &days_from_now(15)), ("CLAUDECODE", "1")],
    );
    assert!(
        !r.ok && r.err.contains("only available outside agent sessions"),
        "{}",
        r.err
    );
}

#[test]
fn a_sidecar_started_past_expiry_keeps_its_state_and_refuses_a_newer_expired_one() {
    let e = seeded();
    let token = add(&e, "app-prod", "@prod");
    let m = machine(&e);
    let sock = m.rt.join("broker.sock");
    let mut sidecar = Command::new(env!("CARGO_BIN_EXE_pazz"))
        .args([
            "deploy",
            "serve",
            "--allow-expired",
            "--socket",
            sock.to_str().unwrap(),
            "--refresh",
            "1s",
        ])
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap())
        .env("HOME", &m.home)
        .env("XDG_RUNTIME_DIR", &m.rt)
        .env("PAZZ_DIR", &m.vault)
        .env("PAZZ_DEPLOY_FILE", &token)
        .env("PAZZ_TEST_NOW", days_from_now(20))
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let t = Instant::now();
    while !sock.exists() {
        assert!(t.elapsed() < Duration::from_secs(10), "sidecar did not start");
        std::thread::sleep(Duration::from_millis(50));
    }
    let serves = |want: &str| {
        let o = Command::new(env!("CARGO_BIN_EXE_pazz"))
            .args([
                "run",
                "--",
                "sh",
                "-c",
                &format!("[ \"$DB_URL\" = '{want}' ] && echo match"),
            ])
            .current_dir("/")
            .env_clear()
            .env("PATH", std::env::var("PATH").unwrap())
            .env("HOME", "/nonexistent")
            .env("PAZZ_BROKER", &sock)
            .output()
            .unwrap();
        String::from_utf8_lossy(&o.stdout).contains("match")
    };
    assert!(serves("prod-db"));
    // signed now, so expired by the sidecar's clock: not taken
    e.ok(&["--env", "prod", "insert", "-f", "db-url"], Some("prod-db-2"));
    std::thread::sleep(Duration::from_secs(3));
    assert!(serves("prod-db"));
    let _ = sidecar.kill();
    let log = String::from_utf8_lossy(&sidecar.wait_with_output().unwrap().stderr).to_string();
    assert!(log.contains("WARNING: serving a vault state that expired"), "{log}");
    assert!(log.contains("the remote's vault state expired"), "{log}");
}

#[test]
fn a_deployment_refuses_another_vault_and_a_state_without_expiry_once_its_vault_has_them() {
    let (e, _bare) = Env::format1();
    e.unlock();
    let token = add(&e, "app", "@prod");
    let m = machine(&e);
    assert!(on(&m, &token, &["deploy", "run", "--", "true"], &[]).ok);
    let mut other = token.clone();
    other.set_extension("other");
    fs::copy(&token, &other).unwrap();
    edit_token(&other, |v| v["vault"] = serde_json::json!("0".repeat(32)));
    let r = on(&m, &other, &["deploy", "run", "--", "true"], &[]);
    assert!(
        !r.ok && r.err.contains("not the vault the token was made for"),
        "{}",
        r.err
    );
    // a state signed before the vault had expiries, newer than the token's floor (what a writer
    // on an older pazz would make)
    edit_token(&token, |v| {
        v["floor"] = serde_json::json!({});
        v.as_object_mut().unwrap().remove("vault");
    });
    // a v1 token carries no vault id, only the expiry requirement
    let raw = fs::read_to_string(&token).unwrap();
    fs::write(&token, raw.replace("pazzdeploy2_", "pazzdeploy1_")).unwrap();
    let m = machine(&e);
    assert!(
        Command::new("git")
            .args(["checkout", "-q", "HEAD~1"])
            .current_dir(&m.vault)
            .status()
            .unwrap()
            .success()
    );
    let r = on(&m, &token, &["deploy", "run", "--", "true"], &[]);
    assert!(!r.ok && r.err.contains("format before vault format 2"), "{}", r.err);
}

#[test]
fn after_a_vault_upgrade_the_new_token_reads_its_folder_and_the_old_one_no_longer_does() {
    let (e, _bare) = Env::format1();
    let old = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/format1/v1.token");
    e.unlock();
    let tokens = e.dir("tokens");
    fs::create_dir(&tokens).unwrap();
    e.ok(
        &["vault", "upgrade", "--yes", "--out", tokens.to_str().unwrap()],
        Some(&format!("{PASS}\n{PASS}\n{PASS}\n")),
    );
    let read = &[
        "deploy",
        "run",
        "--",
        "sh",
        "-c",
        "[ \"$DB_URL\" = prod-v1 ] && echo ok",
    ];
    let m = machine(&e);
    let r = on(&m, &tokens.join("app-prod.token"), read, &[]);
    assert!(r.ok && r.out.contains("ok"), "{} {}", r.out, r.err);
    assert!(!on(&m, &old, read, &[]).ok);
}
