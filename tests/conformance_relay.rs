//! Relay conformance (plugin-protocol.md §7.2, R1–R7): the gaps the broker tests leave, through the
//! binary. Coverage per item is in tests/CONFORMANCE.md.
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
    fn start(e: &Env, allow: &Path) -> Broker {
        let dir = tempfile::Builder::new().prefix("pzb").tempdir_in("/tmp").unwrap();
        let sock = dir.path().join("b.sock");
        let uid = unsafe { libc::getuid() }.to_string();
        let args = [
            "broker",
            "--for",
            &uid,
            "--socket",
            sock.to_str().unwrap(),
            "--allow",
            allow.to_str().unwrap(),
        ];
        let child = e
            .command(&e.home, &args, &[])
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
}

impl Drop for Broker {
    fn drop(&mut self) {
        let _ = self.child.kill();
    }
}

/// The agent's side: no vaults of its own, only PAZZ_BROKER.
fn agent(e: &Env, b: &Broker, args: &[&str]) -> Out {
    let home = tempfile::tempdir().unwrap();
    let o = e.raw_env(
        &e.dir("proj/app"),
        args,
        None,
        &[
            ("PAZZ_BROKER", b.sock.to_str().unwrap()),
            ("HOME", home.path().to_str().unwrap()),
            ("PAZZ_DIR", UNSET),
        ],
    );
    Out {
        ok: o.status.success(),
        out: String::from_utf8_lossy(&o.stdout).into(),
        err: String::from_utf8_lossy(&o.stderr).into(),
    }
}

/// A Postgres client's login with `token` as password; returns what pazz's port answers.
fn pg_login(port: u16, token: &str) -> String {
    use std::io::{Read, Write};
    let mut c = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let params = b"user\0pazz\0database\0app\0\0";
    let mut m = ((8 + params.len()) as u32).to_be_bytes().to_vec();
    m.extend(196608u32.to_be_bytes());
    m.extend(params);
    c.write_all(&m).unwrap();
    let mut head = [0u8; 9];
    c.read_exact(&mut head).unwrap();
    let mut p = vec![b'p'];
    p.extend(((4 + token.len() + 1) as u32).to_be_bytes());
    p.extend(token.as_bytes());
    p.push(0);
    c.write_all(&p).unwrap();
    let mut out = Vec::new();
    let _ = c.read_to_end(&mut out);
    String::from_utf8_lossy(&out).into()
}

/// Runs `script` through the broker in the background, which writes the placeholder URL of
/// `$var` to a file and then waits; returns (token, local port) while that run is alive.
fn with_live_pg_run(e: &Env, b: &Broker, var: &str, f: impl FnOnce(&str, u16)) {
    let file = e.home.join(format!("{var}.url"));
    let _ = std::fs::remove_file(&file);
    std::thread::scope(|s| {
        s.spawn(|| {
            let script = format!("echo \"${var}\" > {}; sleep 6", file.display());
            agent(e, b, &["run", "--", "sh", "-c", &script])
        });
        wait_for(|| std::fs::read_to_string(&file).is_ok_and(|t| t.ends_with('\n')));
        let url = std::fs::read_to_string(&file).unwrap();
        let (token, port) = pg_parts(url.trim());
        f(&token, port);
    });
}

fn pg_parts(url: &str) -> (String, u16) {
    let rest = url.strip_prefix("postgres://pazz:").expect(url);
    let (token, after) = rest.split_once("@127.0.0.1:").unwrap();
    (token.into(), after.split('/').next().unwrap().parse().unwrap())
}

#[test]
fn r1_tagged_values_are_nowhere_in_the_commands_environment() {
    let e = Env::ready();
    e.ok(&["insert", "api-key"], Some("sk-live-r1-value"));
    e.ok(&["tag", "api-key", "--host", "api.example.com"], None);
    e.ok(
        &["insert", "db-url"],
        Some("postgres://app:pw-r1-secret@db.example.com/app"),
    );
    e.ok(&["tag", "db-url", "--host", "db.example.com"], None);
    let b = Broker::start(&e, &e.dir("proj/app"));
    // counted, not printed: masking would hide a leak in printed output
    let r = agent(
        &e,
        &b,
        &[
            "run",
            "--",
            "sh",
            "-c",
            "env | grep -c -e sk-live-r1-value -e pw-r1-secret; echo \"$API_KEY|$DB_URL\"",
        ],
    );
    let mut lines = r.out.lines();
    assert_eq!(lines.next(), Some("0"), "{} {}", r.out, r.err);
    let (api, db) = lines.next().unwrap().split_once('|').unwrap();
    assert!(api.starts_with("pazz_"), "{api}");
    assert!(db.starts_with("postgres://pazz:pazz_"), "{db}");
}

#[test]
fn r4_a_database_placeholder_is_unusable_once_its_run_has_ended() {
    let e = Env::ready();
    e.ok(
        &["insert", "db-url"],
        Some("postgres://app:pw@127.0.0.1:1/app?sslmode=disable"),
    );
    e.ok(&["tag", "db-url", "--host", "127.0.0.1"], None);
    let b = Broker::start(&e, &e.dir("proj/app"));
    let r = agent(&e, &b, &["run", "--", "sh", "-c", "echo $DB_URL"]);
    let (old, _) = pg_parts(r.out.trim());
    with_live_pg_run(&e, &b, "DB_URL", |_, port| {
        assert!(pg_login(port, &old).contains("no placeholder from this session"));
    });
}

#[test]
fn r5_a_secret_tagged_only_with_wildcards_is_refused_and_nothing_else_is_released() {
    let e = Env::ready();
    e.ok(&["insert", "a-key"], Some("value-a"));
    e.ok(&["tag", "a-key", "--host", "api.example.com"], None);
    e.ok(&["insert", "wild-key"], Some("value-w"));
    e.ok(&["tag", "wild-key", "--host", "*.example.org"], None);
    let b = Broker::start(&e, &e.dir("proj/app"));
    let r = agent(&e, &b, &["run", "--", "sh", "-c", "echo ran"]);
    assert!(!r.ok && r.err.contains("only with wildcard hosts"), "{}", r.err);
    // every check runs before any token is issued: the command never starts (R6's precondition)
    assert!(!r.out.contains("ran"), "{}", r.out);
}

/// A Postgres server on loopback that offers TLS with a self-signed certificate and records
/// whether the handshake completed.
struct TlsPg {
    child: Child,
    port: u16,
    seen: PathBuf,
}

impl Drop for TlsPg {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn tls_pg(e: &Env) -> TlsPg {
    let ck = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()]).unwrap();
    let (cert, key) = (e.home.join("pg.crt"), e.home.join("pg.key"));
    std::fs::write(&cert, ck.cert.pem()).unwrap();
    std::fs::write(&key, ck.signing_key.serialize_pem()).unwrap();
    let script = r#"
import os, socket, ssl, sys
cert, key, port_file, seen = sys.argv[1:5]
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert, key)
s = socket.socket()
s.bind(("127.0.0.1", 0))
s.listen()
open(port_file + ".tmp", "w").write(str(s.getsockname()[1]))
os.rename(port_file + ".tmp", port_file)
while True:
    c, _ = s.accept()
    c.recv(8)
    c.sendall(b"S")
    try:
        t = ctx.wrap_socket(c, server_side=True)
        open(seen, "a").write("handshake-ok\n")
        t.close()
    except Exception:
        open(seen, "a").write("handshake-failed\n")
        c.close()
"#;
    let port_file = e.home.join("pg.port");
    let seen = e.home.join("pg.seen");
    let child = std::process::Command::new("python3")
        .args(["-c", script])
        .args([&cert, &key, &port_file, &seen])
        .spawn()
        .unwrap();
    wait_for(|| port_file.exists());
    let port = std::fs::read_to_string(&port_file).unwrap().parse().unwrap();
    TlsPg { child, port, seen }
}

#[test]
fn r7_a_database_relay_verifies_the_servers_certificate_when_the_url_says_so() {
    let e = Env::ready();
    let pg = tls_pg(&e);
    let url = |mode: &str| format!("postgres://app:pw@127.0.0.1:{}/app?sslmode={mode}", pg.port);
    e.ok(&["insert", "strict-db"], Some(&url("verify-full")));
    e.ok(&["tag", "strict-db", "--host", "127.0.0.1"], None);
    e.ok(&["insert", "loose-db"], Some(&url("require")));
    e.ok(&["tag", "loose-db", "--host", "127.0.0.1"], None);
    let b = Broker::start(&e, &e.dir("proj/app"));
    let seen = || std::fs::read_to_string(&pg.seen).unwrap_or_default();
    with_live_pg_run(&e, &b, "STRICT_DB", |token, port| {
        let reply = pg_login(port, token);
        assert!(
            reply.contains("pazz:") && reply.to_lowercase().contains("certificate"),
            "{reply}"
        );
    });
    wait_for(|| !seen().is_empty());
    assert_eq!(seen(), "handshake-failed\n");
    // like libpq, `require` encrypts without checking whose certificate it is
    with_live_pg_run(&e, &b, "LOOSE_DB", |token, port| {
        pg_login(port, token);
    });
    wait_for(|| seen().lines().count() == 2);
    assert_eq!(seen(), "handshake-failed\nhandshake-ok\n");
}
