//! Broker protocol v1 conformance (broker-protocol.md §1.12, B1–B6): raw lines on a running broker's
//! socket, as a third-party client would send them. Coverage per item is in tests/CONFORMANCE.md.
#![cfg(unix)]
mod common;
use common::*;
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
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
    fn start(e: &Env, uid: &str, allow: &Path) -> Broker {
        let dir = tempfile::Builder::new().prefix("pzb").tempdir_in("/tmp").unwrap();
        let sock = dir.path().join("b.sock");
        let args = [
            "broker",
            "--for",
            uid,
            "--socket",
            sock.to_str().unwrap(),
            "--allow",
            allow.to_str().unwrap(),
        ];
        let child = e
            .command(&e.home, &args, &[])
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
        Broker { child, sock, _dir: dir }
    }

    /// One request line, one answer line.
    fn ask(&self, line: &str) -> Value {
        let mut s = UnixStream::connect(&self.sock).unwrap();
        // a refused peer is answered without the request being read
        let _ = s.write_all(format!("{line}\n").as_bytes());
        let mut out = String::new();
        BufReader::new(s).read_line(&mut out).unwrap();
        serde_json::from_str(&out).unwrap_or_else(|e| panic!("{e}: {out}"))
    }
}

impl Drop for Broker {
    fn drop(&mut self) {
        let _ = self.child.kill();
    }
}

fn me() -> String {
    unsafe { libc::getuid() }.to_string()
}

fn setup() -> (Env, Broker) {
    let e = Env::ready();
    e.run(&e.dir("proj/app"), &["insert", "api-key"], Some("app-secret"));
    let b = Broker::start(&e, &me(), &e.dir("proj/app"));
    (e, b)
}

fn req(e: &Env, op: &str) -> Value {
    json!({"op": op, "version": 1, "cwd": e.dir("proj/app")})
}

#[test]
fn b1_hello_answers_the_version() {
    let (_e, b) = setup();
    for line in [r#"{"op":"hello","version":1}"#, r#"{"op":"hello"}"#] {
        let r = b.ask(line);
        assert_eq!((&r["ok"], &r["version"]), (&json!(true), &json!(1)), "{r}");
    }
}

#[test]
fn b2_another_major_version_is_refused_on_every_op() {
    let (e, b) = setup();
    for op in ["hello", "env", "ls", "proxy", "pg", "nope"] {
        let mut r = req(&e, op);
        r["version"] = json!(2);
        let r = b.ask(&r.to_string());
        assert_eq!(
            (&r["ok"], &r["code"]),
            (&json!(false), &json!("unsupported_version")),
            "{op}: {r}"
        );
        assert!(r["env"].as_array().is_none_or(|a| a.is_empty()), "{r}");
    }
}

#[test]
fn b3_a_client_from_before_v1_is_answered_as_before() {
    let (e, b) = setup();
    let r = b.ask(&json!({"op": "env", "cwd": e.dir("proj/app")}).to_string());
    assert_eq!(r["ok"], json!(true), "{r}");
    assert_eq!(r["env"], json!([["API_KEY", "app-secret"]]));
    // a success carries no code and no version: a client from before v1 reads it unchanged
    assert!(r.get("code").is_none() && r.get("version").is_none(), "{r}");
}

#[test]
fn b4_unknown_request_fields_are_ignored() {
    let (e, b) = setup();
    let mut r = req(&e, "ls");
    r["later"] = json!({"anything": true});
    let r = b.ask(&r.to_string());
    assert_eq!(r["ok"], json!(true), "{r}");
}

#[test]
fn b5_every_failure_carries_a_code_from_the_closed_set() {
    let (e, b) = setup();
    let outside = tempfile::tempdir().unwrap();
    let insert = |name: &str| {
        let mut r = req(&e, "insert");
        r["name"] = json!(name);
        r["value"] = json!("v");
        r.to_string()
    };
    let cases = [
        ("not json".to_string(), "bad_request"),
        (json!({"op": "ls", "cwd": 7}).to_string(), "bad_request"),
        (req(&e, "nope").to_string(), "unsupported"),
        (
            json!({"op": "ls", "version": 1, "cwd": outside.path()}).to_string(),
            "refused",
        ),
        (
            {
                let mut r = req(&e, "ls");
                r["env"] = json!("staging");
                r.to_string()
            },
            "refused",
        ),
        (
            {
                let mut r = req(&e, "info");
                r["name"] = json!("missing");
                r.to_string()
            },
            "not_found",
        ),
        (insert("api-key"), "exists"),
        (insert("/abs"), "bad_request"),
    ];
    for (line, code) in cases {
        let r = b.ask(&line);
        assert_eq!((&r["ok"], &r["code"]), (&json!(false), &json!(code)), "{line}: {r}");
        assert!(!r["err"].as_str().unwrap().is_empty(), "{r}");
    }
    let other = if me() == "0" { "1" } else { "0" };
    let refusing = Broker::start(&e, other, &e.dir("proj/app"));
    assert_eq!(refusing.ask(&req(&e, "hello").to_string())["code"], json!("refused"));
}

#[test]
fn b6_pazz_branches_on_the_code_not_the_text() {
    let (e, b) = setup();
    let home = tempfile::tempdir().unwrap();
    std::fs::write(e.dir("proj/app/.env"), "API_KEY=new\nOTHER=x\n").unwrap();
    let o = e.raw_env(
        &e.dir("proj/app"),
        &["import"],
        None,
        &[
            ("PAZZ_BROKER", b.sock.to_str().unwrap()),
            ("HOME", home.path().to_str().unwrap()),
            ("PAZZ_DIR", UNSET),
        ],
    );
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(o.status.success(), "{err}");
    assert!(err.contains("api-key exists; kept"), "{err}");
    let r = b.ask(&req(&e, "env").to_string());
    assert!(
        r["env"].as_array().unwrap().contains(&json!(["API_KEY", "app-secret"])),
        "{r}"
    );
}
