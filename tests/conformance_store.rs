//! Store conformance: S1–S20 of the plugin protocol spec, mapped in tests/CONFORMANCE.md. Each
//! `conformance!` check runs once per store pazz has today (age-git, the reference dir helper,
//! 1Password and Himitsu helpers against their stubs, the built-in Vault client against its stub),
//! so the same suite can later run against each Store plugin. Checks of how the core treats a
//! helper's answers run against `mangled`: the dir helper behind a wrapper that alters them.
#![cfg(unix)]
mod common;
use common::*;
use serde_json::{Value, json};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const AGENT: &[(&str, &str)] = &[("CLAUDECODE", "1")];
const HIMITSU_PROJECT: &str = "11111111-1111-4111-8111-111111111111";

#[derive(Clone, Copy, Debug, PartialEq)]
enum Kind {
    AgeGit,
    Dir,
    OnePassword,
    Himitsu,
    VaultKv,
}

/// A vault of one kind, bound to `proj`, with whatever it needs to reach its store.
struct Store {
    e: Env,
    kind: Kind,
    envs: Vec<(String, String)>,
    /// Helper path and arguments, to speak the protocol to it directly; None when in-process.
    helper: Option<(String, Vec<String>)>,
    port: u16,
    _server: Option<Stub>,
}

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn executable(path: &Path, body: &str) {
    fs::write(path, body).unwrap();
    fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
}

fn dir_helper() -> String {
    root().join("contrib/backends/pazz-backend-dir").display().to_string()
}

impl Store {
    fn open(kind: Kind) -> Store {
        if kind == Kind::AgeGit {
            return Store {
                e: Env::ready(),
                kind,
                envs: vec![],
                helper: None,
                port: 0,
                _server: None,
            };
        }
        let e = Env::new();
        let mut envs = vec![];
        let mut server = None;
        let mut port = 0;
        let (command, args) = match kind {
            Kind::Dir => {
                let dir = e.home.join("remote");
                fs::create_dir_all(&dir).unwrap();
                (dir_helper(), vec![dir.display().to_string()])
            }
            Kind::OnePassword => {
                let op = e.home.join("op");
                let stub = root().join("scripts/op-stub.py");
                executable(&op, &format!("#!/bin/sh\nexec python3 -I {} \"$@\"\n", stub.display()));
                envs.push((
                    "OP_STUB_STATE".into(),
                    e.home.join("op-state.json").display().to_string(),
                ));
                envs.push(("OP_STUB_ARGV".into(), e.home.join("op-argv.log").display().to_string()));
                (
                    root()
                        .join("contrib/backends/pazz-backend-1password")
                        .display()
                        .to_string(),
                    vec!["map=proj=Engineering".into(), format!("op={}", op.display())],
                )
            }
            Kind::Himitsu => {
                let file = e.home.join("himitsu.port");
                server = Some(Stub(
                    Command::new("python3")
                        .arg("-I")
                        .arg(root().join("scripts/himitsu-stub.py"))
                        .args(["0", HIMITSU_PROJECT])
                        .arg(&file)
                        .spawn()
                        .unwrap(),
                ));
                port = stub_port(&file).parse().unwrap();
                envs.push(("HIMITSU_TOKEN".into(), "himi_test_secret".into()));
                (
                    root()
                        .join("contrib/backends/pazz-backend-himitsu")
                        .display()
                        .to_string(),
                    vec![
                        format!("url=http://127.0.0.1:{port}"),
                        format!("map=proj={HIMITSU_PROJECT}"),
                    ],
                )
            }
            Kind::VaultKv => {
                let (stub, p) = kv_stub(&e);
                server = Some(stub);
                fs::write(e.home.join(".vault-token"), "t").unwrap();
                ("vault".into(), vec![format!("addr=http://127.0.0.1:{p}")])
            }
            Kind::AgeGit => unreachable!(),
        };
        Store::backend(e, kind, envs, command, args, port, server)
    }

    fn backend(
        e: Env,
        kind: Kind,
        envs: Vec<(String, String)>,
        command: String,
        args: Vec<String>,
        port: u16,
        server: Option<Stub>,
    ) -> Store {
        let s = Store {
            e,
            kind,
            envs,
            helper: (command != "vault").then(|| (command.clone(), args.clone())),
            port,
            _server: server,
        };
        let mut add = vec!["vault", "add", "team", "--backend", &command];
        for a in &args {
            add.extend(["--backend-arg", a]);
        }
        let r = s.at(&s.e.home, &add, None, &[]);
        assert!(r.ok, "{kind:?}: {}", r.err);
        let proj = s.e.dir("proj").display().to_string();
        s.ok(&["bind", "team", &proj], None);
        s
    }

    fn at(&self, cwd: &Path, args: &[&str], stdin: Option<&str>, extra: &[(&str, &str)]) -> Out {
        let mut envs: Vec<(&str, &str)> = self.envs.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        envs.extend(extra);
        let o = self.e.raw_env(cwd, args, stdin, &envs);
        Out {
            ok: o.status.success(),
            out: String::from_utf8_lossy(&o.stdout).into(),
            err: String::from_utf8_lossy(&o.stderr).into(),
        }
    }

    /// pazz in proj/app as a person.
    fn human(&self, args: &[&str], stdin: Option<&str>) -> Out {
        self.at(&self.e.dir("proj/app"), args, stdin, &[])
    }

    /// pazz in proj/app as an agent.
    fn agent(&self, args: &[&str], stdin: Option<&str>) -> Out {
        self.at(&self.e.dir("proj/app"), args, stdin, AGENT)
    }

    fn ok(&self, args: &[&str], stdin: Option<&str>) -> String {
        let r = self.human(args, stdin);
        assert!(r.ok, "{:?}: pazz {args:?} failed: {}", self.kind, r.err);
        r.out
    }

    /// One request straight to the helper, as pazz sends it; None for an in-process store.
    fn proto(&self, req: Value) -> Option<(bool, Value)> {
        let (cmd, args) = self.helper.as_ref()?;
        let mut c = Command::new(cmd)
            .args(args)
            .env("HOME", &self.e.home)
            .env("PAZZ_BACKEND_PROTOCOL", "1")
            .envs(self.envs.iter().map(|(k, v)| (k, v)))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        writeln!(c.stdin.take().unwrap(), "{req}").unwrap();
        let o = c.wait_with_output().unwrap();
        Some((
            o.status.success(),
            serde_json::from_slice(&o.stdout).unwrap_or(Value::Null),
        ))
    }

    /// Puts `proj/app/NAME = value` straight into the store, as its own tools would: one pazz
    /// insert per name through a helper takes minutes for hundreds of names.
    fn seed(&self, entries: &[(String, String)]) {
        match self.kind {
            Kind::AgeGit => {
                let dotenv: String = entries.iter().map(|(k, v)| format!("{k}={v}\n")).collect();
                fs::write(self.e.dir("proj/app/.env"), dotenv).unwrap();
                self.ok(&["import"], None);
            }
            Kind::Dir => {
                let d = self.e.home.join("remote/proj/app");
                fs::create_dir_all(&d).unwrap();
                for (k, v) in entries {
                    fs::write(d.join(format!("{k}.value")), v).unwrap();
                }
            }
            Kind::VaultKv => {
                let state = self.e.home.join("kv.json");
                let mut s: Value = fs::read_to_string(&state)
                    .map(|t| serde_json::from_str(&t).unwrap())
                    .unwrap_or(json!({}));
                for (k, v) in entries {
                    s[format!("proj/app/{k}")] = json!({"value": v});
                }
                fs::write(state, s.to_string()).unwrap();
            }
            Kind::OnePassword => {
                let state = self.e.home.join("op-state.json");
                let mut s: Value = fs::read_to_string(&state)
                    .map(|t| serde_json::from_str(&t).unwrap())
                    .unwrap_or(json!({"vaults": {"Engineering": []}}));
                let items = s["vaults"]["Engineering"].as_array_mut().unwrap();
                for (i, (k, v)) in entries.iter().enumerate() {
                    items.push(json!({"id": format!("seed{i:022}"), "title": format!("app/{k}"), "category": "PASSWORD",
                        "fields": [{"id": "password", "type": "CONCEALED", "purpose": "PASSWORD", "label": "password", "value": v}]}));
                }
                fs::write(state, s.to_string()).unwrap();
            }
            Kind::Himitsu => {
                let script = r#"
import json, sys, urllib.request
port, project = sys.argv[1], sys.argv[2]
base = f"http://127.0.0.1:{port}"
env = json.load(urllib.request.urlopen(base + "/dump"))["envs"]["development"]
for line in sys.stdin.read().splitlines():
    k, v = line.split("=", 1)
    body = json.dumps({"key": "app/" + k, "value": v, "allowNonConformingKey": True}).encode()
    urllib.request.urlopen(urllib.request.Request(
        f"{base}/api/v1/projects/{project}/environments/{env}/secrets", body,
        {"Authorization": "Bearer himi_test_secret", "Content-Type": "application/json"}))
"#;
                let mut c = Command::new("python3")
                    .args(["-I", "-c", script, &self.port.to_string(), HIMITSU_PROJECT])
                    .stdin(Stdio::piped())
                    .spawn()
                    .unwrap();
                let lines: String = entries.iter().map(|(k, v)| format!("{k}={v}\n")).collect();
                c.stdin.take().unwrap().write_all(lines.as_bytes()).unwrap();
                assert!(c.wait().unwrap().success());
            }
        }
    }
}

/// Runs `$check(&Store)` once per store kind, each as its own test (`s2_values_round_trip::dir`).
macro_rules! conformance {
    ($($check:ident),* $(,)?) => {$(
        mod $check {
            use super::*;
            #[test]
            fn age_git() {
                $check(&Store::open(Kind::AgeGit))
            }
            #[test]
            fn dir() {
                $check(&Store::open(Kind::Dir))
            }
            #[test]
            fn one_password() {
                $check(&Store::open(Kind::OnePassword))
            }
            #[test]
            fn himitsu() {
                $check(&Store::open(Kind::Himitsu))
            }
            #[test]
            fn vault_kv() {
                $check(&Store::open(Kind::VaultKv))
            }
        }
    )*};
}

conformance!(
    s1_a_helper_says_hello_in_version_1,
    s2_values_round_trip,
    s3_a_missing_name_is_omitted_not_an_error,
    s4_hundreds_of_names_in_one_run,
    s7_a_name_in_another_case_is_taken,
    s8_delete_removes_from_list_and_get,
    s9_every_metadata_field_round_trips,
    s10_absent_metadata_reads_as_none,
    s18_agents_cannot_delete_move_or_overwrite,
);

fn s1_a_helper_says_hello_in_version_1(s: &Store) {
    if let Some((ok, v)) = s.proto(json!({"op": "hello"})) {
        assert!(ok && v["version"] == 1, "{:?}: {v}", s.kind);
    }
}

fn s2_values_round_trip(s: &Store) {
    let big: String = (0..64 * 1024).map(|i| (b'a' + (i % 26) as u8) as char).collect();
    let values = [
        ("multi", "line1\nline2"),
        ("unicode", "grüße €😀 ✓"),
        ("big", big.as_str()),
    ];
    for (name, v) in values {
        s.ok(&["insert", "-m", name], Some(v));
    }
    let ls = s.ok(&["ls"], None);
    for (name, v) in values {
        assert!(ls.contains(name), "{:?}: {ls}", s.kind);
        assert_eq!(s.ok(&["show", name], None), v, "{:?}: {name}", s.kind);
    }
}

fn s3_a_missing_name_is_omitted_not_an_error(s: &Store) {
    s.ok(&["insert", "here"], Some("v"));
    if let Some((ok, v)) = s.proto(json!({"op": "get", "paths": ["proj/app/here", "proj/app/missing"]})) {
        assert!(ok, "{:?}: {v}", s.kind);
        assert_eq!(v["values"], json!({"proj/app/here": "v"}), "{:?}", s.kind);
    }
    let r = s.human(&["show", "missing"], None);
    assert!(!r.ok && r.err.contains("not found"), "{:?}: {}", s.kind, r.err);
}

fn s4_hundreds_of_names_in_one_run(s: &Store) {
    let entries: Vec<(String, String)> = (0..500)
        .map(|i| (format!("K{i:03}"), format!("value-{i:03}")))
        .collect();
    s.seed(&entries);
    let out = s.ok(
        &[
            "run",
            "--",
            "sh",
            "-c",
            "env | grep -c '^K[0-9]*=value-'; echo $K499 | tr a-z A-Z",
        ],
        None,
    );
    assert_eq!(out, "500\nVALUE-499\n", "{:?}", s.kind);
}

fn s7_a_name_in_another_case_is_taken(s: &Store) {
    s.ok(&["insert", "db-url"], Some("v"));
    let r = s.agent(&["insert", "DB-URL"], Some("new"));
    assert_eq!(s.ok(&["show", "db-url"], None), "v", "{:?}", s.kind);
    if s.kind == Kind::AgeGit {
        // age-git has no case rule of its own: a case-insensitive filesystem makes it one entry, a
        // case-sensitive one two
        if cfg!(target_os = "macos") {
            assert!(!r.ok && r.err.contains("not overwritten"), "{}", r.err);
        }
    } else {
        assert!(!r.ok && r.err.contains("not an agent"), "{:?}: {}", s.kind, r.err);
    }
}

fn s8_delete_removes_from_list_and_get(s: &Store) {
    s.ok(&["insert", "gone"], Some("v"));
    s.ok(&["insert", "kept"], Some("w"));
    s.ok(&["rm", "-f", "gone"], None);
    let ls = s.ok(&["ls"], None);
    assert!(!ls.contains("gone") && ls.contains("kept"), "{:?}: {ls}", s.kind);
    assert!(!s.human(&["show", "gone"], None).ok, "{:?}", s.kind);
    let out = s.ok(&["run", "--", "sh", "-c", "echo ${GONE:-unset}"], None);
    assert_eq!(out, "unset\n", "{:?}", s.kind);
}

fn s9_every_metadata_field_round_trips(s: &Store) {
    s.ok(&["insert", "api-key"], Some("sk-live"));
    s.ok(
        &[
            "tag",
            "api-key",
            "billing",
            "-d",
            "the billing API",
            "--host",
            "api.example.com",
            "--expires",
            "2099-01-02",
            "--exposed",
            "pasted in a ticket",
        ],
        None,
    );
    let r = s.human(&["tag", "api-key", "--reach", "cdn.example.net"], None);
    let info = s.ok(&["info", "api-key"], None);
    for want in [
        "[billing]",
        "the billing API",
        "(sent to api.example.com)",
        "(expires 2099-01-02)",
        "pasted in a ticket",
    ] {
        assert!(info.contains(want), "{:?}: {want} in {info}", s.kind);
    }
    if s.kind == Kind::AgeGit {
        assert!(r.ok && info.contains("(reaches cdn.example.net)"), "{info}");
    } else {
        // pins current behaviour, see plugin-protocol.md S9 and open question 2: reach a store
        // keeps is read and kept (tests/backend.rs), but `pazz tag --reach` refuses to set it
        assert!(
            !r.ok && r.err.contains("keeps no reach hosts"),
            "{:?}: {}",
            s.kind,
            r.err
        );
    }
    // all six fields, as a helper stores them
    let meta = json!({"keywords": ["billing"], "description": "d", "hosts": ["api.example.com"],
        "reach": ["cdn.example.net"], "expires": "2099-01-02", "exposed": "2026-01-01: a ticket"});
    if let Some((ok, v)) = s.proto(json!({"op": "meta-put", "path": "proj/app/api-key", "meta": meta})) {
        assert!(ok, "{:?}: {v}", s.kind);
        let (ok, v) = s
            .proto(json!({"op": "meta-get", "paths": ["proj/app/api-key"]}))
            .unwrap();
        assert!(ok && v["meta"]["proj/app/api-key"] == meta, "{:?}: {v}", s.kind);
    }
}

#[test]
fn s9_a_refused_tag_changes_no_metadata() {
    for kind in [Kind::AgeGit, Kind::Dir] {
        let s = Store::open(kind);
        s.ok(&["insert", "k"], Some("v"));
        let refused: &[&[&str]] = &[
            &["tag", "k", "--expires", "2099-01-02", "--host", "*"],
            &["tag", "k", "--exposed", "chat", "--reach", "cdn.example.net"],
        ];
        for args in refused {
            let r = s.agent(args, None);
            assert!(!r.ok, "{kind:?} {args:?}");
        }
        let info = s.ok(&["info", "k"], None);
        assert_eq!(info.trim(), "proj/app/k", "{kind:?}: {info}");
    }
}

fn s10_absent_metadata_reads_as_none(s: &Store) {
    s.ok(&["insert", "plain"], Some("v"));
    assert_eq!(s.ok(&["info", "plain"], None).trim(), "proj/app/plain", "{:?}", s.kind);
    if let Some((ok, v)) = s.proto(json!({"op": "meta-get", "paths": ["proj/app/plain"]})) {
        assert!(ok && v["meta"] == json!({}), "{:?}: {v}", s.kind);
    }
}

fn s18_agents_cannot_delete_move_or_overwrite(s: &Store) {
    for k in ["a", "b", "c"] {
        s.ok(&["insert", k], Some("v"));
    }
    for args in [&["rm", "-f", "a"][..], &["mv", "b", "b2"], &["insert", "-f", "c"]] {
        let r = s.agent(args, Some("new"));
        if s.kind == Kind::AgeGit {
            // pins current behaviour, see plugin-protocol.md open question 7: git history can undo
            // it, so agents may change entries in their scope (`Guarded` keys the rule on history)
            assert!(r.ok, "{args:?}: {}", r.err);
        } else {
            assert!(
                !r.ok && r.err.contains("not an agent"),
                "{:?} {args:?}: {}",
                s.kind,
                r.err
            );
        }
    }
    if s.kind != Kind::AgeGit {
        for k in ["a", "b", "c"] {
            assert_eq!(s.ok(&["show", k], None), "v", "{:?}: {k}", s.kind);
        }
        assert!(!s.human(&["show", "b2"], None).ok, "{:?}", s.kind);
    }
}

/// The dir helper behind a wrapper that logs each request to `<home>/requests.log` and alters the
/// answer per `<home>/patch.json`, `{op: patch}`: an object is merged into the answer (null
/// removes a key), `"nonjson"` answers garbage, `"fail:MSG"` exits 1 with MSG on stderr,
/// `"orphan"` leaves a child holding stdout open (its pid in `<home>/orphan.pid`), `"hang"` never
/// answers.
fn mangled() -> Store {
    let e = Env::new();
    let dir = e.home.join("remote");
    fs::create_dir_all(&dir).unwrap();
    let wrapper = e.home.join("mangled");
    let script = r#"#!/usr/bin/env python3
import json, os, subprocess, sys, time
home = os.path.dirname(os.path.abspath(__file__))
raw = sys.stdin.read()
req = json.loads(raw)
with open(os.path.join(home, "requests.log"), "a") as f:
    f.write(json.dumps(req) + "\n")
try:
    patch = json.load(open(os.path.join(home, "patch.json"))).get(req["op"])
except FileNotFoundError:
    patch = None
if patch == "hang":
    time.sleep(600)
if isinstance(patch, str) and patch.startswith("fail:"):
    sys.exit(patch[5:])
r = subprocess.run([HELPER, sys.argv[1]], input=raw, capture_output=True, text=True)
if r.returncode:
    sys.exit(r.stderr)
out = json.loads(r.stdout)
def merge(a, b):
    for k, v in b.items():
        if v is None:
            a.pop(k, None)
        elif isinstance(v, dict) and isinstance(a.get(k), dict):
            merge(a[k], v)
        else:
            a[k] = v
if isinstance(patch, dict):
    merge(out, patch)
if patch == "orphan":
    p = subprocess.Popen(["sleep", "600"])
    open(os.path.join(home, "orphan.pid"), "w").write(str(p.pid))
print("not json" if patch == "nonjson" else json.dumps(out))
"#
    .replace("HELPER", &format!("{:?}", dir_helper()));
    executable(&wrapper, &script);
    Store::backend(
        e,
        Kind::Dir,
        vec![],
        wrapper.display().to_string(),
        vec![dir.display().to_string()],
        0,
        None,
    )
}

impl Store {
    fn patch(&self, p: Value) {
        fs::write(self.e.home.join("patch.json"), p.to_string()).unwrap();
    }

    fn requests(&self, op: &str) -> Vec<Value> {
        fs::read_to_string(self.e.home.join("requests.log"))
            .unwrap_or_default()
            .lines()
            .map(|l| serde_json::from_str::<Value>(l).unwrap())
            .filter(|r| r["op"] == op)
            .collect()
    }
}

#[test]
fn s1_unknown_hello_fields_are_ignored_and_another_version_or_kind_refused() {
    let s = mangled();
    s.ok(&["insert", "k"], Some("v"));
    s.patch(json!({"hello": {"kind": "store", "persistent": true, "future": {"x": 1}}}));
    assert_eq!(s.ok(&["run", "--", "sh", "-c", "echo ${#K}"], None), "1\n");
    s.patch(json!({"hello": {"version": 2}}));
    for args in [&["run", "--", "echo", "ran"][..], &["insert", "k2"]] {
        let r = s.human(args, Some("v2"));
        assert!(
            !r.ok && !r.out.contains("ran") && r.err.contains("protocol 2"),
            "{args:?}: {}",
            r.err
        );
    }
    assert!(!s.e.home.join("remote/proj/app/k2.value").exists());
    // a plugin of another kind is not a store, whatever else it answers
    s.patch(json!({"hello": {"kind": "issuer"}}));
    let r = s.human(&["run", "--", "echo", "ran"], None);
    assert!(
        !r.ok && !r.out.contains("ran") && r.err.contains("not a store"),
        "{}",
        r.err
    );
}

#[test]
fn s3_a_listed_name_the_store_gives_no_value_for_is_skipped() {
    let s = mangled();
    s.ok(&["insert", "gone"], Some("v"));
    s.ok(&["insert", "kept"], Some("w"));
    s.patch(json!({"get": {"values": {"proj/app/gone": null}}}));
    // pins current behaviour: like a soft-deleted secret, the run goes ahead without it
    let out = s.ok(&["run", "--", "sh", "-c", "echo ${GONE:-unset} ${#KEPT}"], None);
    assert_eq!(out, "unset 1\n");
    let r = s.human(&["show", "gone"], None);
    assert!(!r.ok && r.err.contains("not found"), "{}", r.err);
}

#[test]
fn s4_a_run_asks_for_every_value_in_one_request() {
    let s = mangled();
    let entries: Vec<(String, String)> = (0..500).map(|i| (format!("K{i:03}"), format!("v{i}"))).collect();
    s.seed(&entries);
    s.ok(&["run", "--", "true"], None);
    let gets = s.requests("get");
    assert_eq!(gets.len(), 1, "{gets:?}");
    assert_eq!(gets[0]["paths"].as_array().unwrap().len(), 500);
    assert_eq!(s.requests("meta-get").len(), 1);
}

#[test]
fn s5_values_the_store_was_not_asked_for_are_dropped() {
    let s = mangled();
    s.ok(&["insert", "k"], Some("v"));
    s.patch(json!({"get": {"values": {"proj/app/extra": "injected", "proj/other/k": "x"}}}));
    let out = s.ok(&["run", "--", "sh", "-c", "echo ${#K} ${EXTRA:-unset}"], None);
    assert_eq!(out, "1 unset\n");
    let r = s.human(&["show", "extra"], None);
    assert!(!r.ok, "{}", r.out);
}

#[test]
fn s11_a_read_only_store_refuses_every_change() {
    let s = mangled();
    s.ok(&["insert", "k"], Some("v"));
    s.patch(json!({"hello": {"write": false}}));
    for args in [
        &["insert", "k2"][..],
        &["insert", "-f", "k"],
        &["rm", "-f", "k"],
        &["tag", "k", "kw"],
    ] {
        let r = s.human(args, Some("new"));
        assert!(!r.ok && r.err.contains("read-only"), "{args:?}: {}", r.err);
    }
    let changes: Vec<Value> = ["put", "delete", "meta-put"]
        .iter()
        .flat_map(|op| s.requests(op))
        .collect();
    assert_eq!(changes.len(), 1, "only the first insert: {changes:?}");
    assert_eq!(s.ok(&["show", "k"], None), "v");
}

#[test]
fn s12_a_store_without_metadata_cannot_be_tagged() {
    let s = mangled();
    s.ok(&["insert", "k"], Some("v"));
    s.patch(json!({"hello": {"meta": false}}));
    for args in [&["tag", "k", "kw"][..], &["tag", "k", "--host", "api.example.com"]] {
        let r = s.human(args, None);
        assert!(!r.ok && r.err.contains("keeps no keywords"), "{args:?}: {}", r.err);
    }
    assert!(s.requests("meta-put").is_empty());
    let asked = s.requests("meta-get").len();
    // pins current behaviour: without meta, pazz never asks for it, so metadata the store holds
    // anyway is not read and its secrets release as plain values
    fs::write(
        s.e.home.join("remote/proj/app/k.meta"),
        r#"{"hosts":["api.example.com"]}"#,
    )
    .unwrap();
    assert_eq!(s.ok(&["info", "k"], None).trim(), "proj/app/k");
    assert_eq!(s.requests("meta-get").len(), asked);
}

#[test]
fn s13_a_failing_list_is_an_error_not_an_empty_vault() {
    let s = mangled();
    s.ok(&["insert", "k"], Some("v"));
    s.patch(json!({"list": "fail:store unreachable"}));
    for args in [&["ls"][..], &["find", "k"], &["run", "--", "echo", "ran"]] {
        let r = s.human(args, None);
        assert!(
            !r.ok && !r.out.contains("ran") && r.err.contains("store unreachable"),
            "{args:?}: {}",
            r.err
        );
    }
}

#[test]
fn s14_an_answer_that_is_not_json_is_an_error() {
    let s = mangled();
    s.ok(&["insert", "k"], Some("v"));
    for op in ["list", "get", "meta-get", "hello"] {
        s.patch(json!({op: "nonjson"}));
        let r = s.human(&["run", "--", "echo", "ran"], None);
        assert!(
            !r.ok && !r.out.contains("ran") && r.err.contains("no JSON answer"),
            "{op}: {}",
            r.err
        );
    }
}

#[test]
fn s15_what_a_helper_leaves_running_is_stopped() {
    let s = mangled();
    s.ok(&["insert", "k"], Some("v"));
    s.patch(json!({"list": "orphan"}));
    let t = Instant::now();
    assert!(s.ok(&["ls"], None).contains("k"));
    assert!(t.elapsed() < Duration::from_secs(10), "{:?}", t.elapsed());
    let pid: i32 = fs::read_to_string(s.e.home.join("orphan.pid"))
        .unwrap()
        .parse()
        .unwrap();
    wait_for(|| unsafe { libc::kill(pid, 0) } != 0);
}

#[test]
#[ignore = "slow: waits out the 2 minute deadline"]
fn s15_a_helper_that_never_answers_is_stopped_after_two_minutes() {
    let s = mangled();
    s.ok(&["insert", "k"], Some("v"));
    s.patch(json!({"list": "hang"}));
    let r = s.human(&["ls"], None);
    assert!(!r.ok && r.err.contains("longer than 2 minutes"), "{}", r.err);
}

#[test]
fn s16_a_helper_s_error_never_reaches_an_agent_through_the_broker() {
    let s = mangled();
    s.ok(&["insert", "k"], Some("v"));
    s.patch(json!({"get": "fail:could not read sk-LEAKED-IN-ERROR"}));
    let sock_dir = tempfile::Builder::new().prefix("pzb").tempdir_in("/tmp").unwrap();
    let sock = sock_dir.path().join("b.sock");
    let uid = unsafe { libc::getuid() }.to_string();
    let allow = s.e.dir("proj/app").display().to_string();
    let mut broker =
        s.e.command(
            &s.e.home,
            &[
                "broker",
                "--for",
                &uid,
                "--allow",
                &allow,
                "--socket",
                sock.to_str().unwrap(),
            ],
            &[],
        )
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_for(|| sock.exists());
    let agent_home = tempfile::tempdir().unwrap();
    let r = s.at(
        &s.e.dir("proj/app"),
        &["run", "--", "echo", "ran"],
        None,
        &[
            ("PAZZ_BROKER", sock.to_str().unwrap()),
            ("HOME", agent_home.path().to_str().unwrap()),
            ("PAZZ_DIR", UNSET),
        ],
    );
    let _ = broker.kill();
    let log = String::from_utf8_lossy(&broker.wait_with_output().unwrap().stderr).into_owned();
    assert!(!r.ok && !r.out.contains("ran"), "{}", r.out);
    assert!(!r.err.contains("LEAKED") && !r.out.contains("LEAKED"), "{}", r.err);
    // the person running the broker sees it
    assert!(log.contains("sk-LEAKED-IN-ERROR"), "{log}");
}

#[test]
fn s20_a_helper_not_kept_by_absolute_path_is_refused() {
    let s = Store::open(Kind::Dir);
    s.ok(&["insert", "k"], Some("v"));
    let cfg = config(&s);
    let text = fs::read_to_string(&cfg).unwrap();
    let helper = s.helper.as_ref().unwrap().0.as_str();
    assert!(text.contains(helper), "{text}");
    // a bare name an agent could shadow with its own ./bin on PATH
    fs::write(&cfg, text.replace(helper, "pazz-backend-dir")).unwrap();
    let r = s.human(&["run", "--", "echo", "ran"], None);
    assert!(
        !r.ok && !r.out.contains("ran") && r.err.contains("absolute path"),
        "{}",
        r.err
    );
}

fn config(s: &Store) -> PathBuf {
    walk(&s.e.home)
        .into_iter()
        .find(|p| p.ends_with("pazz/config.toml"))
        .unwrap()
}

#[test]
fn s20_a_helper_that_changed_since_it_was_pinned_is_refused_until_re_pinned() {
    use sha2::{Digest, Sha256};
    let s = mangled();
    s.ok(&["insert", "k"], Some("v"));
    let wrapper = s.e.home.join("mangled");
    let hash: String = Sha256::digest(fs::read(&wrapper).unwrap())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let text = fs::read_to_string(config(&s)).unwrap();
    assert!(text.contains(&format!("sha256 = \"{hash}\"")), "{text}");

    // closed at once: Linux refuses to exec a file still open for writing
    writeln!(fs::OpenOptions::new().append(true).open(&wrapper).unwrap(), "# changed").unwrap();
    let before = s.requests("hello").len();
    let r = s.human(&["run", "--", "echo", "ran"], None);
    assert!(
        !r.ok
            && !r.out.contains("ran")
            && r.err.contains("changed since it was pinned")
            && r.err.contains("pazz vault pin team"),
        "{}",
        r.err
    );
    assert_eq!(s.requests("hello").len(), before, "the changed helper ran");

    let r = s.agent(&["vault", "pin", "team"], None);
    assert!(!r.ok, "{}", r.out);
    assert!(
        s.human(&["run", "--", "true"], None)
            .err
            .contains("changed since it was pinned")
    );

    s.ok(&["vault", "pin", "team"], None);
    assert_eq!(s.ok(&["run", "--", "sh", "-c", "echo ${#K}"], None), "1\n");
}

#[test]
fn s20_a_helper_without_a_pin_is_refused() {
    let s = mangled();
    let cfg = config(&s);
    let text: String = fs::read_to_string(&cfg)
        .unwrap()
        .lines()
        .filter(|l| !l.starts_with("sha256"))
        .map(|l| format!("{l}\n"))
        .collect();
    fs::write(&cfg, text).unwrap();
    let r = s.human(&["run", "--", "echo", "ran"], None);
    assert!(
        !r.ok && r.err.contains("is not pinned") && r.err.contains("pazz vault pin team"),
        "{}",
        r.err
    );
    s.ok(&["vault", "pin", "team"], None);
    s.ok(&["run", "--", "true"], None);
}
