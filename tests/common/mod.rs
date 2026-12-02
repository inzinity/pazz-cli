#![allow(dead_code)]
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use tempfile::TempDir;

pub const PASS: &str = "correct horse";
pub const UNSET: &str = "\0unset";
pub const AGENT_ENV: &[&str] = &[
    "CLAUDECODE",
    "CLAUDE_CODE_ENTRYPOINT",
    "AI_AGENT",
    "CODEX_SANDBOX",
    "CODEX_SANDBOX_NETWORK_DISABLED",
    "PAZZ_AGENT",
];

pub struct Env {
    pub _home: TempDir,
    pub _rt: TempDir,
    pub home: PathBuf,
    pub rt: PathBuf,
}

pub struct Out {
    pub ok: bool,
    pub out: String,
    pub err: String,
}

impl Env {
    pub fn new() -> Env {
        // without it every pazz init/unlock runs full scrypt (256 MiB) in a debug build: parallel tests
        // take minutes each and can slow the whole machine
        if !cfg!(feature = "fast-kdf") {
            panic!("run the tests with `cargo t` (or --features fast-kdf, as scripts/ci.sh does)");
        }
        let home = tempfile::Builder::new().prefix("pzh").tempdir_in("/tmp").unwrap();
        // short path: unix socket paths are length-limited
        let rt = tempfile::Builder::new().prefix("pzr").tempdir_in("/tmp").unwrap();
        let h = fs::canonicalize(home.path()).unwrap();
        let r = fs::canonicalize(rt.path()).unwrap();
        fs::create_dir_all(h.join("proj/app/api")).unwrap();
        fs::create_dir_all(h.join("proj/other")).unwrap();
        Env {
            _home: home,
            _rt: rt,
            home: h,
            rt: r,
        }
    }

    pub fn store(&self) -> PathBuf {
        self.home.join("store")
    }

    pub fn dir(&self, rel: &str) -> PathBuf {
        self.home.join(rel)
    }

    pub fn raw(&self, cwd: &Path, args: &[&str], stdin: Option<&str>) -> Output {
        self.raw_env(cwd, args, stdin, &[])
    }

    /// The pazz command with this environment's isolated HOME, sockets and config.
    pub fn command(&self, cwd: &Path, args: &[&str], envs: &[(&str, &str)]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_pazz"));
        c.args(args)
            .current_dir(cwd)
            .env("HOME", &self.home)
            .env("XDG_RUNTIME_DIR", &self.rt)
            .env("XDG_CONFIG_HOME", self.home.join(".config"))
            .env("PAZZ_DIR", self.store())
            .env("PAZZ_PASSPHRASE_STDIN", "1")
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@t")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@t")
            .env("PAZZ_REVEAL", "1");
        // tests may themselves run inside an agent session; start from a clean human environment
        for k in AGENT_ENV {
            c.env_remove(k);
        }
        // nor the developer's own pazz and git settings (git's could sign or hook the test commits)
        c.env("GIT_CONFIG_NOSYSTEM", "1");
        // MUST start without a controlling terminal: pazz prompts on /dev/tty, so a test run from a
        // terminal would otherwise wait for typed input instead of seeing "no terminal"
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            unsafe {
                c.pre_exec(|| {
                    libc::setsid();
                    Ok(())
                });
            }
        }
        for k in [
            "PAZZ_BROKER",
            "PAZZ_ENV",
            "PAZZ_VAULT",
            "PAZZ_DEPLOY",
            "PAZZ_DEPLOY_FILE",
            "GIT_CONFIG_GLOBAL",
        ] {
            c.env_remove(k);
        }
        for (k, v) in envs {
            if *v == UNSET {
                c.env_remove(k);
            } else {
                c.env(k, v);
            }
        }
        c
    }

    pub fn raw_env(&self, cwd: &Path, args: &[&str], stdin: Option<&str>, envs: &[(&str, &str)]) -> Output {
        let mut c = self.command(cwd, args, envs);
        c.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = c.spawn().unwrap();
        let mut si = child.stdin.take().unwrap();
        if let Some(s) = stdin {
            // a command may exit (e.g. on a usage error) before reading its input
            let _ = si.write_all(s.as_bytes());
        }
        drop(si);
        child.wait_with_output().unwrap()
    }

    pub fn run(&self, cwd: &Path, args: &[&str], stdin: Option<&str>) -> Out {
        out(self.raw(cwd, args, stdin))
    }

    /// Runs in proj/app, expects success, returns stdout.
    pub fn ok(&self, args: &[&str], stdin: Option<&str>) -> String {
        let r = self.run(&self.dir("proj/app"), args, stdin);
        assert!(r.ok, "pazz {args:?} failed: {}", r.err);
        r.out
    }

    pub fn fail(&self, args: &[&str], stdin: Option<&str>) -> String {
        let r = self.run(&self.dir("proj/app"), args, stdin);
        assert!(!r.ok, "pazz {args:?} should have failed, got: {}", r.out);
        r.err
    }

    pub fn init(&self) {
        self.ok(&["init"], Some(&format!("{PASS}\n{PASS}\n")));
    }

    pub fn unlock(&self) {
        self.ok(&["unlock", "--ttl", "5m"], Some(&format!("{PASS}\n")));
    }

    pub fn ready() -> Env {
        let e = Env::new();
        e.init();
        e.unlock();
        e
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = self.raw(&self.home, &["lock", "--all"], None);
    }
}

fn out(o: Output) -> Out {
    Out {
        ok: o.status.success(),
        out: String::from_utf8_lossy(&o.stdout).into(),
        err: String::from_utf8_lossy(&o.stderr).into(),
    }
}

/// Runs in proj/app with extra environment variables.
pub fn pz(e: &Env, args: &[&str], stdin: Option<&str>, envs: &[(&str, &str)]) -> Out {
    out(e.raw_env(&e.dir("proj/app"), args, stdin, envs))
}

/// Every file under `dir`, without following links.
pub fn walk(dir: &Path) -> Vec<PathBuf> {
    walkdir::WalkDir::new(dir)
        .into_iter()
        .flatten()
        .filter(|e| !e.file_type().is_dir())
        .map(|e| e.into_path())
        .collect()
}

impl Env {
    /// This machine's pazz config directory (the default vault's local state).
    pub fn config(&self) -> PathBuf {
        self.home.join(if cfg!(target_os = "macos") {
            "Library/Application Support/pazz"
        } else {
            ".config/pazz"
        })
    }

    /// A machine set up by the release before vault format 2: its vault (one commit, pushed to a
    /// bare remote it returns) and its local state, as that release wrote them.
    pub fn format1() -> (Env, TempDir) {
        let e = Env::new();
        let fx = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/format1");
        copy_tree(&fx.join("store"), &e.store());
        copy_tree(&fx.join("state"), &e.config());
        let bare = tempfile::tempdir().unwrap();
        let git = |dir: &Path, args: &[&str]| {
            let o = Command::new("git")
                .current_dir(dir)
                .args(args)
                .env("GIT_AUTHOR_NAME", "t")
                .env("GIT_AUTHOR_EMAIL", "t@t")
                .env("GIT_COMMITTER_NAME", "t")
                .env("GIT_COMMITTER_EMAIL", "t@t")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .output()
                .unwrap();
            assert!(
                o.status.success(),
                "git {args:?}: {}",
                String::from_utf8_lossy(&o.stderr)
            );
        };
        git(bare.path(), &["init", "-q", "--bare", "-b", "main"]);
        git(&e.store(), &["init", "-q", "-b", "main"]);
        git(&e.store(), &["config", "core.autocrlf", "false"]);
        git(&e.store(), &["add", "-A"]);
        git(&e.store(), &["commit", "-qm", "made by an older pazz"]);
        git(&e.store(), &["remote", "add", "origin", bare.path().to_str().unwrap()]);
        git(&e.store(), &["push", "-q", "-u", "origin", "main"]);
        (e, bare)
    }
}

pub fn copy_tree(from: &Path, to: &Path) {
    for f in walk(from) {
        let dest = to.join(f.strip_prefix(from).unwrap());
        fs::create_dir_all(dest.parent().unwrap()).unwrap();
        fs::copy(&f, dest).unwrap();
    }
}

/// Polls until `f` holds, e.g. for an agent to exit after `lock`; panics after 10 seconds.
pub fn wait_for(mut f: impl FnMut() -> bool) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !f() {
        assert!(std::time::Instant::now() < deadline, "timed out waiting");
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

/// A server process, stopped with the test.
pub struct Stub(pub std::process::Child);

impl Drop for Stub {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A HashiCorp Vault KV v2 stand-in on loopback for the built-in client; its state is `<home>/kv.json`.
/// Returns it with its port.
pub fn kv_stub(e: &Env) -> (Stub, String) {
    let script = r#"
import json, os, sys
from http.server import BaseHTTPRequestHandler, HTTPServer
state = sys.argv[1]
def load():
    return json.load(open(state)) if os.path.exists(state) else {}
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send(self, code, body):
        b = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)
    def route(self):
        parts = self.path.split("/", 4) + [""]
        return parts[3], parts[4].rstrip("/")
    def do_GET(self):
        kind, p = self.route()
        s = load()
        if p not in s:
            return self.send(404, {"errors": []})
        if kind == "data":
            return self.send(200, {"data": {"data": {"value": s[p]["value"]}}})
        self.send(200, {"data": {"custom_metadata": s[p].get("cm")}})
    def do_LIST(self):
        keys = sorted(load())
        self.send(200, {"data": {"keys": keys}}) if keys else self.send(404, {"errors": []})
    def do_POST(self):
        kind, p = self.route()
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        s = load()
        if kind == "data":
            s.setdefault(p, {})["value"] = body["data"]["value"]
        else:
            s.setdefault(p, {})["cm"] = body["custom_metadata"]
        json.dump(s, open(state, "w"))
        self.send(200, {})
    def do_DELETE(self):
        s = load()
        s.pop(self.route()[1], None)
        json.dump(s, open(state, "w"))
        self.send(200, {})
srv = HTTPServer(("127.0.0.1", 0), H)
open(sys.argv[2] + ".tmp", "w").write(str(srv.server_port))
os.rename(sys.argv[2] + ".tmp", sys.argv[2])
srv.serve_forever()
"#;
    let port = e.home.join("kv.port");
    let stub = Stub(
        std::process::Command::new("python3")
            .args(["-c", script])
            .arg(e.home.join("kv.json"))
            .arg(&port)
            .spawn()
            .unwrap(),
    );
    (stub, stub_port(&port))
}

/// The port a stub bound itself (port 0) and wrote to `file`. A port picked by the test and bound
/// later by the stub could be taken in between by another test's server, which would then answer.
pub fn stub_port(file: &Path) -> String {
    // Python can take well over wait_for's 10 s to start when the conformance suite starts
    // dozens of stubs at once on a loaded CI runner.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(90);
    while !file.exists() {
        assert!(std::time::Instant::now() < deadline, "the stub did not start");
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    fs::read_to_string(file).unwrap()
}
