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
            panic!("run the tests with --features fast-kdf (scripts/ci.sh does)");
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

/// Polls until `f` holds, e.g. for an agent to exit after `lock`; panics after 10 seconds.
pub fn wait_for(mut f: impl FnMut() -> bool) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !f() {
        assert!(std::time::Instant::now() < deadline, "timed out waiting");
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}
