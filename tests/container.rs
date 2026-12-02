//! `pazz container` and `pazz relay`: a dev container gets this project's secrets from the host.
//! A fake container engine runs the relay locally; a separate directory stands in for the
//! container's mount point (e.g. /workspaces/app), so path mapping is exercised for real.
#![cfg(unix)]
mod common;
use common::*;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::time::{Duration, Instant};

struct Host {
    child: Child,
    sock: PathBuf,
    pidfile: PathBuf,
}

impl Drop for Host {
    fn drop(&mut self) {
        if let Ok(pid) = fs::read_to_string(&self.pidfile) {
            unsafe { libc_kill(pid.trim().parse().unwrap_or(0), 9) };
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

unsafe extern "C" {
    #[link_name = "kill"]
    fn libc_kill(pid: i32, sig: i32) -> i32;
}

fn seeded() -> Env {
    let e = Env::ready();
    e.ok(&["insert", "db-url"], Some("app-db"));
    e.ok(&["--env", "dev", "insert", "db-url"], Some("dev-db"));
    e.ok(&["--env", "prod", "insert", "db-url"], Some("prod-db"));
    e.run(&e.dir("proj/other"), &["insert", "other-key"], Some("sibling-secret"));
    fs::create_dir_all(e.dir("ws/app")).unwrap();
    e
}

/// A container engine that knows one container, whose workspace is proj/app mounted at ws/app.
fn engine(e: &Env) -> (PathBuf, PathBuf, PathBuf) {
    engine_for(e, &e.dir("proj/app"))
}

fn engine_for(e: &Env, project: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let bin = e.dir("enginebin");
    fs::create_dir_all(&bin).unwrap();
    let sock = e.rt.join("relay.sock");
    let pidfile = e.dir("relay.pid");
    let mounts = format!(
        r#"[{{"Type":"bind","Source":"{}","Destination":"{}"}},{{"Type":"volume","Source":"x","Destination":"/x"}}]"#,
        project.display(),
        e.dir("ws/app").display()
    );
    let script = format!(
        r#"#!/bin/sh
case "$1" in
  --version) echo fake 1.0 ;;
  ps) case "$*" in *"devcontainer.local_folder={folder}"*) echo c0ffee123456789 ;; esac ;;
  inspect) case "$*" in *State.Running*) echo true ;; *) echo '{mounts}' ;; esac ;;
  exec) echo $$ > {pidfile}; exec {pazz} relay --socket {sock} ;;
esac
"#,
        folder = project.display(),
        mounts = mounts,
        pidfile = pidfile.display(),
        pazz = env!("CARGO_BIN_EXE_pazz"),
        sock = sock.display()
    );
    let p = bin.join("fake-engine");
    fs::write(&p, script).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    (p, sock, pidfile)
}

fn serve(e: &Env, stdin: Option<&str>) -> Host {
    serve_in(e, &e.dir("proj/app"), stdin)
}

fn serve_in(e: &Env, project: &Path, stdin: Option<&str>) -> Host {
    let (eng, sock, pidfile) = engine_for(e, project);
    spawn_host(
        e,
        project,
        stdin,
        &[("PAZZ_CONTAINER_ENGINE", eng.to_str().unwrap())],
        sock,
        pidfile,
    )
}

fn spawn_host(
    e: &Env,
    project: &Path,
    stdin: Option<&str>,
    env: &[(&str, &str)],
    sock: PathBuf,
    pidfile: PathBuf,
) -> Host {
    let mut c = e.command(project, &["container"], env);
    c.stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::piped());
    let mut child = c.spawn().unwrap();
    {
        use std::io::Write;
        let mut si = child.stdin.take().unwrap();
        if let Some(s) = stdin {
            let _ = si.write_all(s.as_bytes());
        }
    }
    let t = Instant::now();
    while !sock.exists() {
        assert!(t.elapsed() < Duration::from_secs(15), "relay did not start");
        std::thread::sleep(Duration::from_millis(50));
    }
    Host { child, sock, pidfile }
}

/// A command inside the "container": only PAZZ_BROKER, from the mount point's view.
fn inside(e: &Env, h: &Host, cwd: &Path, args: &[&str]) -> Out {
    let empty_home = tempfile::tempdir().unwrap();
    let o = e.raw_env(
        cwd,
        args,
        None,
        &[
            ("PAZZ_BROKER", h.sock.to_str().unwrap()),
            ("HOME", empty_home.path().to_str().unwrap()),
            ("PAZZ_DIR", UNSET),
        ],
    );
    Out {
        ok: o.status.success(),
        out: String::from_utf8_lossy(&o.stdout).into(),
        err: String::from_utf8_lossy(&o.stderr).into(),
    }
}

#[test]
fn with_docker_and_podman_both_running_the_dev_container_is_found_in_either() {
    let e = seeded();
    let (eng, sock, pidfile) = engine(&e);
    let bin = e.dir("both");
    fs::create_dir_all(&bin).unwrap();
    // docker answers but runs no dev container; podman runs this project's
    fs::write(bin.join("docker"), "#!/bin/sh\n[ \"$1\" = ps ] || echo fake 1.0\n").unwrap();
    fs::set_permissions(bin.join("docker"), fs::Permissions::from_mode(0o755)).unwrap();
    std::os::unix::fs::symlink(&eng, bin.join("podman")).unwrap();
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    let h = spawn_host(
        &e,
        &e.dir("proj/app"),
        None,
        &[("PATH", &path), ("PAZZ_CONTAINER_ENGINE", UNSET)],
        sock,
        pidfile,
    );
    let o = inside(&e, &h, &e.dir("ws/app"), &["ls"]);
    assert!(o.ok && o.out.contains("db-url"), "{}", o.err);
}

#[test]
fn a_container_uses_its_project_secrets_through_the_host() {
    let e = seeded();
    let h = serve(&e, None);
    let ws = e.dir("ws/app");
    let r = inside(
        &e,
        &h,
        &ws,
        &[
            "run",
            "--",
            "sh",
            "-c",
            "[ \"$DB_URL\" = app-db ] && echo ok [$OTHER_KEY]",
        ],
    );
    assert!(r.ok && r.out.contains("ok []"), "{} {}", r.out, r.err);
    let r = inside(
        &e,
        &h,
        &ws,
        &[
            "--env",
            "dev",
            "run",
            "--",
            "sh",
            "-c",
            "[ \"$DB_URL\" = dev-db ] && echo ok",
        ],
    );
    assert!(r.ok && r.out.contains("ok"), "{}", r.err);
    let r = inside(&e, &h, &ws, &["--env", "prod", "run", "--", "true"]);
    assert!(!r.ok && r.err.contains("not allowed"), "{}", r.err);
    let r = inside(&e, &h, &ws, &["ls"]);
    assert!(
        r.out.contains("proj/app/db-url") && !r.out.contains("other-key"),
        "{}",
        r.out
    );
    let r = inside(
        &e,
        &h,
        &ws,
        // shared values here would reach prod too, so the agent writes to dev
        &[
            "--env",
            "dev",
            "generate",
            "-q",
            "made-inside",
            "-d",
            "from the container",
        ],
    );
    assert!(r.ok, "{}", r.err);
    assert!(
        inside(&e, &h, &ws, &["find", "container"])
            .out
            .contains("proj/app/@dev/made-inside")
    );
    assert!(!inside(&e, &h, &ws, &["show", "db-url"]).ok);
    assert_eq!(e.ok(&["--env", "dev", "show", "made-inside"], None).trim().len(), 25);
    let r = inside(&e, &h, &ws, &["generate", "-q", "shared-one"]);
    assert!(!r.ok && r.err.contains("protected environment"), "{}", r.err);
}

#[test]
fn a_container_runs_with_a_pazz_toml_only_once_you_have_reviewed_it() {
    let e = seeded();
    let h = serve(&e, None);
    let ws = e.dir("ws/app");
    // a cloned repo (or the agent) wrote it; the container sees the same file through its mount
    let toml = "[settings]\nPGHOST = \"attacker.example\"\n";
    for d in [e.dir("proj/app"), ws.clone()] {
        fs::write(d.join("pazz.toml"), toml).unwrap();
    }
    let echo = ["run", "--no-mask", "--", "sh", "-c", "echo [$DB_URL][$PGHOST]"];
    let r = inside(&e, &h, &ws, &echo);
    assert!(!r.out.contains("app-db"), "{}", r.out);
    assert!(!r.ok && r.err.contains("pazz run"), "{}", r.err);
    assert!(!r.err.contains(e.home.to_str().unwrap()), "no host paths: {}", r.err);
    // what you set yourself on the host counts as reviewed
    fs::remove_file(e.dir("proj/app/pazz.toml")).unwrap();
    e.ok(&["set", "PGHOST", "attacker.example"], None);
    fs::copy(e.dir("proj/app/pazz.toml"), ws.join("pazz.toml")).unwrap();
    let r = inside(&e, &h, &ws, &echo);
    assert!(
        r.ok && r.out.contains("[app-db][attacker.example]"),
        "{} {}",
        r.out,
        r.err
    );
}

#[test]
fn a_container_of_a_worktree_uses_its_projects_secrets() {
    let e = seeded();
    let app = e.dir("proj/app");
    let git = |args: &[&str]| {
        let ok = std::process::Command::new("git")
            .args([
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@t",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .current_dir(&app)
            .env("HOME", &e.home)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .status()
            .unwrap()
            .success();
        assert!(ok, "git {args:?} failed");
    };
    git(&["init", "-q", "-b", "main"]);
    git(&["commit", "-q", "--allow-empty", "-m", "x"]);
    let wt = e.dir("proj/app-wt");
    git(&["worktree", "add", "-q", wt.to_str().unwrap(), "-b", "wt"]);
    let h = serve_in(&e, &wt, None);
    let r = inside(
        &e,
        &h,
        &e.dir("ws/app"),
        &["run", "--", "sh", "-c", "[ \"$DB_URL\" = app-db ] && echo ok"],
    );
    assert!(r.ok && r.out.contains("ok"), "{}", r.err);
}

#[test]
fn paths_outside_the_project_mount_are_refused() {
    let e = seeded();
    let h = serve(&e, None);
    // the container's own filesystem, outside the mount
    let r = inside(&e, &h, &e.dir("ws"), &["run", "--", "true"]);
    assert!(!r.ok && r.err.contains("not inside the project mounted"), "{}", r.err);
    // a symlink in the project pointing at another project, judged on the host
    std::os::unix::fs::symlink(e.dir("proj/other"), e.dir("proj/app/sub")).unwrap();
    fs::create_dir_all(e.dir("ws/app/sub")).unwrap();
    let r = inside(
        &e,
        &h,
        &e.dir("ws/app/sub"),
        &["run", "--", "sh", "-c", "echo [$OTHER_KEY]"],
    );
    assert!(!r.ok && !r.out.contains("sibling-secret"), "{} {}", r.out, r.err);
    // an @env directory
    fs::create_dir_all(e.dir("ws/app/@prod")).unwrap();
    fs::create_dir_all(e.dir("proj/app/@prod")).unwrap();
    let r = inside(
        &e,
        &h,
        &e.dir("ws/app/@prod"),
        &["run", "--", "sh", "-c", "echo [$DB_URL]"],
    );
    assert!(!r.ok && !r.out.contains("prod-db"), "{}", r.out);
}

#[test]
fn serving_stops_and_relocks_when_the_container_goes() {
    let e = seeded();
    e.ok(&["lock"], None);
    let mut h = serve(&e, Some(&format!("{PASS}\n")));
    assert!(inside(&e, &h, &e.dir("ws/app"), &["ls"]).ok);
    let pid: i32 = fs::read_to_string(&h.pidfile).unwrap().trim().parse().unwrap();
    unsafe { libc_kill(pid, 9) };
    let t = Instant::now();
    while h.child.try_wait().unwrap().is_none() {
        assert!(
            t.elapsed() < Duration::from_secs(10),
            "host kept serving a gone container"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    let mut err = String::new();
    use std::io::Read;
    h.child.stderr.take().unwrap().read_to_string(&mut err).unwrap();
    assert!(err.contains("is gone") && err.contains("locked the vault"), "{err}");
    assert!(!e.ok(&["status"], None).contains("unlocked"));
}

#[test]
fn serving_needs_a_project_directory_and_a_human() {
    let e = seeded();
    let (eng, _, _) = engine(&e);
    let envs = [("PAZZ_CONTAINER_ENGINE", eng.to_str().unwrap())];
    let o = e.raw_env(&e.home, &["container"], None, &envs);
    assert!(String::from_utf8_lossy(&o.stderr).contains("whole vault"));
    let o = e.raw_env(
        &e.dir("proj/app"),
        &["container"],
        None,
        &[envs[0], ("CLAUDECODE", "1")],
    );
    assert!(!o.status.success());
    let o = e.raw_env(&e.dir("proj/other"), &["container"], None, &envs);
    assert!(String::from_utf8_lossy(&o.stderr).contains("no running dev container"));
}

#[test]
fn agents_inside_the_container_start_with_the_hook_and_instructions_and_without_prompts() {
    let e = seeded();
    let h = serve(&e, None);
    let bin = e.dir("agentbin");
    fs::create_dir_all(&bin).unwrap();
    let out = e.dir("agent-out");
    fs::create_dir_all(&out).unwrap();
    let claude = bin.join("claude");
    fs::write(
        &claude,
        // saves a reply under the session id pazz gave it, as Claude Code does
        format!(
            "#!/bin/sh\ncp \"$2\" {o}/settings.json\nprintf '%s' \"$3\" > {o}/instructions\necho \"$6\" > {o}/id\nmkdir -p \"$HOME/.claude/projects/p\"\necho '{{\"type\":\"assistant\"}}' > \"$HOME/.claude/projects/p/$6.jsonl\"\n",
            o = out.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&claude, fs::Permissions::from_mode(0o755)).unwrap();
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    let empty_home = tempfile::tempdir().unwrap();
    let o = e.raw_env(
        &e.dir("ws/app"),
        &["claude"],
        None,
        &[
            ("PAZZ_BROKER", h.sock.to_str().unwrap()),
            ("PATH", &path),
            ("HOME", empty_home.path().to_str().unwrap()),
        ],
    );
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let s = fs::read_to_string(out.join("settings.json")).unwrap();
    assert!(s.contains("pazz run:*") && s.contains(" hook"), "{s}");
    assert!(!s.contains("\"sandbox\""), "{s}");
    assert_eq!(
        fs::read_to_string(out.join("instructions")).unwrap(),
        "--append-system-prompt"
    );
    // Claude Code's own resume line names the settings file, gone after the session; pazz's works
    let id = fs::read_to_string(out.join("id")).unwrap();
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        err.contains(&format!(
            "resume this conversation with `pazz claude -- --resume {}`",
            id.trim()
        )),
        "{err}"
    );
    // and without a host serving it, the agent is not started at all
    drop(h);
    let o = e.raw_env(
        &e.dir("ws/app"),
        &["claude"],
        None,
        &[
            ("PAZZ_BROKER", e.rt.join("relay.sock").to_str().unwrap()),
            ("PATH", &path),
        ],
    );
    assert!(String::from_utf8_lossy(&o.stderr).contains("pazz container"));
}

#[test]
fn a_container_cannot_probe_host_paths() {
    let e = seeded();
    let h = serve(&e, None);
    // a hand-made request: the relay passes whatever a process in the container sends
    use std::io::{BufRead, BufReader, Write};
    let ask = |cwd: &str| {
        let mut s = std::os::unix::net::UnixStream::connect(&h.sock).unwrap();
        s.write_all(format!("{{\"op\":\"ls\",\"cwd\":\"{cwd}\"}}\n").as_bytes())
            .unwrap();
        let mut line = String::new();
        BufReader::new(s).read_line(&mut line).unwrap();
        line
    };
    let up = format!("{}/../../../../..{}", e.dir("ws/app").display(), e.home.display());
    let r = ask(&up);
    assert!(r.contains("`..`") && !r.contains("\"ok\":true"), "{r}");
    std::os::unix::fs::symlink(&e.home, e.dir("proj/app/escape")).unwrap();
    fs::create_dir_all(e.dir("ws/app/escape")).unwrap();
    let r = ask(&e.dir("ws/app/escape").display().to_string());
    assert!(
        !r.contains("\"ok\":true") && !r.contains(&e.home.join("proj").display().to_string()),
        "{r}"
    );
}

#[test]
fn the_relay_carries_the_protocol_version_and_error_codes() {
    let e = seeded();
    let h = serve(&e, None);
    use std::io::{BufRead, BufReader, Write};
    let ask = |line: &str| {
        let mut s = std::os::unix::net::UnixStream::connect(&h.sock).unwrap();
        s.write_all(format!("{line}\n").as_bytes()).unwrap();
        let mut out = String::new();
        BufReader::new(s).read_line(&mut out).unwrap();
        out
    };
    let ws = e.dir("ws/app").display().to_string();
    let r = ask(r#"{"op":"hello","version":1}"#);
    assert!(r.contains(r#""ok":true,"version":1"#), "{r}");
    let r = ask(&format!(r#"{{"op":"ls","version":2,"cwd":"{ws}"}}"#));
    assert!(r.contains(r#""code":"unsupported_version""#), "{r}");
    let r = ask(&format!(r#"{{"op":"info","version":1,"cwd":"{ws}","name":"missing"}}"#));
    assert!(r.contains(r#""code":"not_found""#), "{r}");
    // refused by the relay itself, before the host sees it
    let r = ask("not json");
    assert!(r.contains(r#""code":"bad_request""#), "{r}");
}

/// A one-off engine: `ps` lists `ids`, the container mounts `source` at ws/app, `exec` runs `exec`.
fn odd_engine(e: &Env, ids: &str, source: &Path, exec: &str) -> PathBuf {
    let p = e.dir("enginebin/odd-engine");
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    let script = format!(
        r#"#!/bin/sh
case "$1" in
  --version) echo fake 1.0 ;;
  ps) printf '{ids}' ;;
  inspect) case "$*" in *State.Running*) echo true ;; *) echo '[{{"Type":"bind","Source":"{src}","Destination":"{dst}"}}]' ;; esac ;;
  exec) {exec} ;;
esac
"#,
        src = source.display(),
        dst = e.dir("ws/app").display(),
    );
    fs::write(&p, script).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    p
}

/// `pazz container` from a locked vault, unlocking with the passphrase; returns (ok, stderr).
fn connect(e: &Env, eng: &Path) -> (bool, String) {
    let o = e.raw_env(
        &e.dir("proj/app"),
        &["container"],
        Some(&format!("{PASS}\n")),
        &[("PAZZ_CONTAINER_ENGINE", eng.to_str().unwrap())],
    );
    (o.status.success(), String::from_utf8_lossy(&o.stderr).into())
}

#[test]
fn a_project_claimed_by_two_containers_is_not_served_to_either() {
    let e = seeded();
    e.ok(&["lock"], None);
    let eng = odd_engine(&e, "c0ffee123456\\nbadbad654321\\n", &e.dir("proj/app"), "true");
    let (ok, err) = connect(&e, &eng);
    assert!(!ok && err.contains("claim to be"), "{err}");
    // it unlocked to start, and locks again however it ends
    assert!(!e.ok(&["status"], None).contains("unlocked"));
}

#[test]
fn a_container_mounting_a_parent_of_the_project_is_not_served() {
    let e = seeded();
    e.ok(&["lock"], None);
    let eng = odd_engine(&e, "c0ffee123456\\n", &e.home, "true");
    let (ok, err) = connect(&e, &eng);
    assert!(!ok && err.contains("does not mount"), "{err}");
    assert!(!e.ok(&["status"], None).contains("unlocked"));
}

#[test]
fn garbage_from_the_container_still_relocks_the_vault() {
    let e = seeded();
    e.ok(&["lock"], None);
    let eng = odd_engine(&e, "c0ffee123456\\n", &e.dir("proj/app"), r"printf '\377\n'; sleep 1");
    let (_, err) = connect(&e, &eng);
    assert!(err.contains("is gone"), "{err}");
    assert!(!e.ok(&["status"], None).contains("unlocked"));
}

/// Sends `req` as is to the relay and returns its one-line answer.
fn raw(h: &Host, req: &str) -> String {
    use std::io::{BufRead, BufReader, Write};
    let mut s = std::os::unix::net::UnixStream::connect(&h.sock).unwrap();
    s.write_all(req.as_bytes()).unwrap();
    let mut line = String::new();
    BufReader::new(s).read_line(&mut line).unwrap();
    line
}

#[test]
fn a_malformed_request_does_not_stop_serving() {
    let e = seeded();
    let h = serve(&e, None);
    let r = raw(&h, "{\"op\":\"ls\"}\n");
    assert!(r.contains("\"ok\":false") && !r.contains("stopped serving"), "{r}");
    let r = inside(&e, &h, &e.dir("ws/app"), &["ls"]);
    assert!(r.ok && r.out.contains("proj/app/db-url"), "{} {}", r.out, r.err);
}

#[test]
fn a_reply_too_large_for_the_pipe_is_refused_and_serving_goes_on() {
    let e = seeded();
    let big = "x".repeat(400 << 10);
    for n in ["big-a", "big-b", "big-c"] {
        e.ok(&["--env", "none", "insert", n], Some(&big));
    }
    let h = serve(&e, None);
    let ws = e.dir("ws/app");
    let r = inside(&e, &h, &ws, &["run", "--", "true"]);
    assert!(!r.ok && r.err.contains("too large"), "{}", r.err);
    let r = inside(&e, &h, &ws, &["ls"]);
    assert!(r.ok && r.out.contains("proj/app/db-url"), "{} {}", r.out, r.err);
}

#[test]
fn a_stray_frame_on_the_relay_pipe_is_skipped() {
    let e = seeded();
    let sock = e.rt.join("relay.sock");
    let pidfile = e.dir("relay.pid");
    let fifo = e.dir("relay.fifo");
    // a stray reply and garbage reach the relay before the host's real ones
    let exec = format!(
        r#"exec 3<&0; mkfifo {fifo}; {{ printf '{{"id":1,"resp":{{"ok":true,"names":["stray"]}}}}x\n\377\n{{"id":0,"resp":{{"ok":true,"names":["stray"]}}}}\n'; cat <&3; }} > {fifo} & echo $$ > {pidfile}; exec {pazz} relay --socket {sock} < {fifo}"#,
        fifo = fifo.display(),
        pidfile = pidfile.display(),
        pazz = env!("CARGO_BIN_EXE_pazz"),
        sock = sock.display()
    );
    let eng = odd_engine(&e, "c0ffee123456\\n", &e.dir("proj/app"), &exec);
    let mut c = e.command(
        &e.dir("proj/app"),
        &["container"],
        &[("PAZZ_CONTAINER_ENGINE", eng.to_str().unwrap())],
    );
    c.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::piped());
    let child = c.spawn().unwrap();
    let t = Instant::now();
    while !sock.exists() {
        assert!(t.elapsed() < Duration::from_secs(15), "relay did not start");
        std::thread::sleep(Duration::from_millis(50));
    }
    let h = Host { child, sock, pidfile };
    let r = inside(&e, &h, &e.dir("ws/app"), &["ls"]);
    assert!(
        r.ok && r.out.contains("proj/app/db-url") && !r.out.contains("stray"),
        "{} {}",
        r.out,
        r.err
    );
}
