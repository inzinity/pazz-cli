//! Vaults whose values live in another secrets store. pazz speaks one small JSON protocol to it:
//! either a helper program (`pazz-backend-*`, anything that reads one request on stdin and writes
//! one response on stdout) or the built-in client for HashiCorp Vault and OpenBao. Everything pazz
//! does around values (scopes, environments, protected environments, the agent sandbox, the broker,
//! placeholders, masking) works the same; signing, history and sync belong to the store.
//!
//! Protocol v1, one request per run of the helper:
//! - `{"op":"hello"}` → `{"version":1,"write":bool,"meta":bool,"kind":"store"}`
//! - `{"op":"list"}` → `{"paths":["proj/app/db-url","proj/app/@prod/db-url",...]}`
//! - `{"op":"get","paths":[...]}` → `{"values":{"proj/app/db-url":"..."}}`
//! - `{"op":"put","path":"...","value":"..."}`, `{"op":"delete","path":"..."}` → `{}`
//! - `{"op":"meta-get","paths":[...]}` → `{"meta":{"<path>":{"keywords":[],"description":"",...}}}`
//! - `{"op":"meta-put","path":"...","meta":{...}}` → `{}`
//!
//! A helper fails with a non-zero exit and a message on stderr.
use anyhow::{Context, Result, bail};
use pazz_core::{Caps, Meta, Name, Store};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::process::{Command, Stdio};
use zeroize::Zeroizing;

/// `command` is `vault` for the built-in Vault/OpenBao client, otherwise a helper program.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Backend {
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    /// The helper file's sha256 from `vault add` or `vault pin`; a helper that no longer matches
    /// isn't run. None for the built-in client.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// The variables the helper gets beyond `BASE_ENV` (`NAME_*` for a prefix): what it declared
    /// and `--pass-env` added when it was added or pinned
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env: Vec<String>,
}

/// What every helper gets of the caller's environment: finding programs, the user and locale,
/// temporary files, proxies and CA certificates, and Windows' own variables.
const BASE_ENV: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "LANG",
    "LC_*",
    "TZ",
    "TMPDIR",
    "TERM",
    "XDG_*",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "no_proxy",
    "all_proxy",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "USERPROFILE",
    "USERNAME",
    "HOMEDRIVE",
    "HOMEPATH",
    "APPDATA",
    "LOCALAPPDATA",
    "PROGRAMDATA",
    "PROGRAMFILES",
    "TEMP",
    "TMP",
];

/// `name` is one of `patterns`, a `NAME_*` one by prefix; Windows' names ignore case.
fn matches(name: &str, patterns: &[impl AsRef<str>]) -> bool {
    let fold = |s: &str| if cfg!(windows) { s.to_uppercase() } else { s.to_string() };
    let name = fold(name);
    patterns.iter().any(|p| {
        let p = fold(p.as_ref());
        match p.strip_suffix('*') {
            Some(prefix) => name.starts_with(prefix),
            None => name == p,
        }
    })
}

/// The sha256 of a helper file, as `Backend.sha256` keeps it.
pub fn sha256(command: &str) -> Result<String> {
    use sha2::{Digest, Sha256};
    let bytes = std::fs::read(command).with_context(|| format!("reading backend helper {command}"))?;
    Ok(Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect())
}

/// A helper program, by absolute path: never looked up on a PATH an agent may have written to.
pub fn resolve_command(cmd: &str) -> Result<String> {
    if cmd == "vault" {
        return Ok(cmd.into());
    }
    let p = std::path::Path::new(cmd);
    let found = if p.is_absolute() || cmd.contains('/') {
        Some(p.to_path_buf())
    } else {
        std::env::var_os("PATH").and_then(|path| {
            std::env::split_paths(&path)
                .filter(|d| d.is_absolute())
                .map(|d| d.join(cmd))
                .find(|f| f.is_file())
        })
    };
    let f = found.with_context(|| format!("backend helper {cmd} not found"))?;
    Ok(f.canonicalize()
        .with_context(|| format!("backend helper {}", f.display()))?
        .display()
        .to_string())
}

/// The helper and everything it starts, so all of it can be stopped together.
#[cfg(unix)]
struct Group(libc::pid_t);

#[cfg(unix)]
impl Group {
    fn command(helper: &str) -> Result<Command> {
        use std::os::unix::process::CommandExt;
        let mut c = Command::new(helper);
        c.process_group(0);
        Ok(c)
    }

    fn of(c: &std::process::Child) -> Result<Group> {
        Ok(Group(c.id() as libc::pid_t))
    }

    fn kill(&self) {
        unsafe { libc::kill(-self.0, libc::SIGKILL) };
    }
}

/// A job object: what the helper starts after joining it is stopped with it.
#[cfg(windows)]
struct Group(*mut std::ffi::c_void);

#[cfg(windows)]
unsafe extern "system" {
    fn CreateJobObjectW(attributes: *const std::ffi::c_void, name: *const u16) -> *mut std::ffi::c_void;
    fn AssignProcessToJobObject(job: *mut std::ffi::c_void, process: *mut std::ffi::c_void) -> i32;
    fn TerminateJobObject(job: *mut std::ffi::c_void, exit_code: u32) -> i32;
    fn CloseHandle(handle: *mut std::ffi::c_void) -> i32;
}

#[cfg(windows)]
impl Group {
    /// Windows can't run a script by its `#!` line; the Python launcher reads that line itself.
    fn command(helper: &str) -> Result<Command> {
        let exe = std::path::Path::new(helper)
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("exe") || e.eq_ignore_ascii_case("com"));
        if exe {
            return Ok(Command::new(helper));
        }
        // by absolute path, from where the python.org installer puts it: never from a PATH
        let launcher = [
            std::env::var_os("SystemRoot").map(|d| std::path::PathBuf::from(d).join("py.exe")),
            dirs::data_local_dir().map(|d| d.join(r"Programs\Python\Launcher\py.exe")),
        ]
        .into_iter()
        .flatten()
        .find(|p| p.is_file())
        .with_context(|| {
            format!("backend helper {helper} is a script, which Windows runs with the Python launcher (py.exe); install Python from python.org")
        })?;
        let mut c = Command::new(launcher);
        c.arg(helper);
        Ok(c)
    }

    fn of(c: &std::process::Child) -> Result<Group> {
        use std::os::windows::io::AsRawHandle;
        let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if job.is_null() {
            bail!("creating a job object for the backend helper failed");
        }
        let g = Group(job);
        // MUST stay right after spawning: a process the helper starts before this escapes the job
        if unsafe { AssignProcessToJobObject(job, c.as_raw_handle()) } == 0 {
            bail!("putting the backend helper in a job object failed");
        }
        Ok(g)
    }

    fn kill(&self) {
        unsafe { TerminateJobObject(self.0, 1) };
    }
}

#[cfg(windows)]
impl Drop for Group {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

/// The helper is told neither who is asking nor from where (spec 1.4): it gets only `BASE_ENV` and
/// its pinned `env` of the caller's environment, never a `PAZZ_*` or `markers` (the variables that
/// mark an agent), and runs in the home directory.
fn call_with(vault: &str, b: &Backend, markers: &[&str], req: Value) -> Result<Value> {
    if b.command == "vault" {
        return vault_kv::handle(&b.args, &req);
    }
    if !std::path::Path::new(&b.command).is_absolute() {
        bail!(
            "backend helper {} must be an absolute path; add the vault again",
            b.command
        );
    }
    let state = match &b.sha256 {
        None => Some("is not pinned"),
        Some(pin) if *pin != sha256(&b.command)? => Some("changed since it was pinned"),
        Some(_) => None,
    };
    if let Some(state) = state {
        bail!(
            "backend helper {} for vault {vault} {state}; review it, then run `pazz vault pin {vault}`",
            b.command
        );
    }
    use std::sync::mpsc;
    use std::time::{Duration, Instant};
    let mut c = Group::command(&b.command)?;
    c.env_clear();
    for (k, v) in std::env::vars_os() {
        if k.to_str().is_some_and(|k| {
            (matches(k, BASE_ENV) || matches(k, &b.env)) && !k.starts_with("PAZZ_") && !markers.contains(&k)
        }) {
            c.env(k, v);
        }
    }
    let mut c = c
        .args(&b.args)
        .current_dir(dirs::home_dir().context("no home directory")?)
        .env("PAZZ_BACKEND_PROTOCOL", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("running the vault's backend helper {}", b.command))?;
    let group = match Group::of(&c) {
        Ok(g) => g,
        Err(e) => {
            let _ = c.kill();
            let _ = c.wait();
            return Err(e);
        }
    };
    let mut input = Zeroizing::new(serde_json::to_vec(&req)?);
    input.push(b'\n');
    let mut stdin = c.stdin.take().context("helper stdin")?;
    let mut stdout = c.stdout.take().context("helper stdout")?;
    let mut stderr = c.stderr.take().context("helper stderr")?;
    // each pipe on its own thread, so a helper filling one can't stall on the other
    std::thread::spawn(move || {
        let _ = stdin.write_all(&input);
    });
    let (otx, orx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut out = Zeroizing::new(Vec::new());
        let _ = (&mut stdout).take(64 << 20).read_to_end(&mut out);
        let _ = otx.send(out);
    });
    let (etx, erx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut err = Vec::new();
        let _ = (&mut stderr).take(64 << 10).read_to_end(&mut err);
        let _ = etx.send(String::from_utf8_lossy(&err).into_owned());
    });
    let deadline = Instant::now() + Duration::from_secs(120);
    let status = loop {
        if let Some(s) = c.try_wait()? {
            break s;
        }
        if Instant::now() > deadline {
            group.kill();
            let _ = c.wait();
            bail!("backend helper {} took longer than 2 minutes; stopped", b.command);
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    // a process it left behind may hold the pipes open: once the helper is done it gets a moment,
    // then its group is stopped, which closes them
    let grace = Duration::from_secs(2);
    let out = orx.recv_timeout(grace).or_else(|_| {
        group.kill();
        orx.recv_timeout(grace)
    });
    let err = erx.recv_timeout(grace).unwrap_or_default();
    let out = out.with_context(|| format!("backend helper {} left its output open", b.command))?;
    if !status.success() {
        // the helper's own words go to whoever runs pazz, never into an answer for an agent: a
        // helper could quote a value in its error
        eprintln!(
            "[pazz] backend helper {}: {}",
            b.command,
            pazz_core::clean(err.trim().lines().last().unwrap_or("failed"))
        );
        bail!("the vault's backend helper failed (its message is in pazz's output or the broker log)");
    }
    serde_json::from_slice(&out).with_context(|| format!("backend helper {} gave no JSON answer", b.command))
}

/// What the helper says it can do and reads.
pub fn hello(vault: &str, b: &Backend, markers: &[&str]) -> Result<Caps> {
    let v = call_with(vault, b, markers, json!({"op": "hello"}))?;
    if v["version"] != 1 {
        bail!("the backend speaks protocol {}, pazz speaks 1", v["version"]);
    }
    if v.get("kind").is_some_and(|k| k.as_str() != Some("store")) {
        bail!("the backend is a {} plugin, not a store", v["kind"]);
    }
    Ok(serde_json::from_value(v)?)
}

/// What a sandbox must keep from agents for this backend: its credential and data paths (with
/// `~/` expanded) and its credential variables. Asks the helper, so an unreachable one is an error.
pub fn private(vault: &str, b: &Backend, markers: &[&str]) -> Result<(Vec<std::path::PathBuf>, Vec<String>)> {
    let c = hello(vault, b, markers)?;
    let home = dirs::home_dir().unwrap_or_default();
    let paths = c
        .private_paths
        .iter()
        .map(|p| {
            let path = match p.strip_prefix("~/") {
                Some(r) => home.join(r),
                None => std::path::PathBuf::from(p),
            };
            if !path.is_absolute() {
                bail!(
                    "vault {vault}'s backend names a private path that isn't absolute: {}",
                    pazz_core::clean(p)
                );
            }
            Ok(path)
        })
        .collect::<Result<_>>()?;
    Ok((paths, c.private_env))
}

/// A vault kept in another store, as a `Store`: a helper program or the built-in Vault/OpenBao
/// client, which speak the same requests. It answers; `Guarded` checks what it says.
pub struct Helper<'a> {
    pub vault: &'a str,
    pub backend: &'a Backend,
    pub markers: Vec<&'static str>,
}

impl Store for Helper<'_> {
    fn caps(&self) -> Result<Caps> {
        hello(self.vault, self.backend, &self.markers)
    }

    fn list(&self) -> Result<Vec<String>> {
        let v = call_with(self.vault, self.backend, &self.markers, json!({"op": "list"}))?;
        Ok(v["paths"]
            .as_array()
            .context("backend list: no paths")?
            .iter()
            .filter_map(Value::as_str)
            .map(String::from)
            .collect())
    }

    fn get(&self, names: &[Name]) -> Result<BTreeMap<Name, Zeroizing<Vec<u8>>>> {
        let paths: Vec<&str> = names.iter().map(Name::as_str).collect();
        let v = call_with(
            self.vault,
            self.backend,
            &self.markers,
            json!({"op": "get", "paths": paths}),
        )?;
        let values = v["values"].as_object().context("backend get: no values")?;
        Ok(names
            .iter()
            .filter_map(|n| {
                let s = values.get(n.as_str()).and_then(Value::as_str)?;
                Some((n.clone(), Zeroizing::new(s.as_bytes().to_vec())))
            })
            .collect())
    }

    fn put(&self, name: &Name, value: &[u8]) -> Result<()> {
        let value = Zeroizing::new(String::from_utf8(value.to_vec()).context("backend values must be text")?);
        call_with(
            self.vault,
            self.backend,
            &self.markers,
            json!({"op": "put", "path": name.as_str(), "value": value.as_str()}),
        )?;
        Ok(())
    }

    fn delete(&self, name: &Name) -> Result<()> {
        call_with(
            self.vault,
            self.backend,
            &self.markers,
            json!({"op": "delete", "path": name.as_str()}),
        )?;
        Ok(())
    }

    /// No entry means no metadata; anything else must parse, or a tagged secret reads as untagged.
    fn meta_get(&self, names: &[Name]) -> Result<BTreeMap<Name, Meta>> {
        let paths: Vec<&str> = names.iter().map(Name::as_str).collect();
        let v = call_with(
            self.vault,
            self.backend,
            &self.markers,
            json!({"op": "meta-get", "paths": paths}),
        )?;
        let mut out = BTreeMap::new();
        for n in names {
            let m = &v["meta"][n.as_str()];
            if !m.is_null() {
                let meta = serde_json::from_value::<Meta>(m.clone()).with_context(|| {
                    format!("the store's metadata for {} is malformed", pazz_core::clean(n.as_str()))
                })?;
                out.insert(n.clone(), meta);
            }
        }
        Ok(out)
    }

    fn meta_put(&self, name: &Name, meta: &Meta) -> Result<()> {
        call_with(
            self.vault,
            self.backend,
            &self.markers,
            json!({"op": "meta-put", "path": name.as_str(), "meta": meta}),
        )?;
        Ok(())
    }
}

/// HashiCorp Vault and OpenBao, KV version 2, over their HTTP API. Arguments: `addr=URL` (or
/// `VAULT_ADDR`/`BAO_ADDR`), `mount=secret`, `prefix=` (a folder for pazz inside the mount),
/// `namespace=`. The token comes from `VAULT_TOKEN`/`BAO_TOKEN` or `~/.vault-token`, as the
/// store's own CLI uses it. Metadata is kept as the secret's `custom_metadata`.
mod vault_kv {
    use super::*;

    struct Cfg {
        addr: String,
        mount: String,
        prefix: String,
        namespace: Option<String>,
        cacert: Option<std::path::PathBuf>,
        token: Zeroizing<String>,
    }

    fn cfg(args: &[String]) -> Result<Cfg> {
        let arg = |k: &str| {
            args.iter()
                .find_map(|a| a.strip_prefix(&format!("{k}=")).map(String::from))
        };
        let env = |names: &[&str]| {
            names
                .iter()
                .find_map(|n| std::env::var(n).ok().filter(|v| !v.is_empty()))
        };
        let addr = arg("addr")
            .or_else(|| env(&["VAULT_ADDR", "BAO_ADDR"]))
            .context("give the store's address: --backend-arg addr=https://vault.example.com")?;
        let token = env(&["VAULT_TOKEN", "BAO_TOKEN"])
            .or_else(|| {
                std::fs::read_to_string(dirs::home_dir()?.join(".vault-token"))
                    .ok()
                    .map(|t| t.trim().to_string())
            })
            .context("no token: sign in with the store's CLI (`vault login`/`bao login`) or set VAULT_TOKEN")?;
        Ok(Cfg {
            addr: addr.trim_end_matches('/').to_string(),
            mount: arg("mount").unwrap_or_else(|| "secret".into()),
            prefix: arg("prefix").unwrap_or_default().trim_matches('/').to_string(),
            namespace: arg("namespace").or_else(|| env(&["VAULT_NAMESPACE"])),
            cacert: arg("cacert")
                .or_else(|| env(&["VAULT_CACERT", "BAO_CACERT"]))
                .map(std::path::PathBuf::from),
            token: Zeroizing::new(token),
        })
    }

    fn seg(s: &str) -> String {
        s.split('/')
            .map(|p| {
                p.bytes()
                    .map(|c| match c {
                        b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'@' => {
                            (c as char).to_string()
                        }
                        _ => format!("%{c:02X}"),
                    })
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("/")
    }

    impl Cfg {
        fn url(&self, kind: &str, path: &str) -> String {
            let full = [self.prefix.as_str(), path]
                .iter()
                .filter(|s| !s.is_empty())
                .copied()
                .collect::<Vec<_>>()
                .join("/");
            if full.is_empty() {
                format!("/v1/{}/{kind}", seg(&self.mount))
            } else {
                format!("/v1/{}/{kind}/{}", seg(&self.mount), seg(&full))
            }
        }

        fn req(&self, method: &str, path: &str, body: Option<&Value>) -> Result<(u16, Value)> {
            let body = body.map(serde_json::to_vec).transpose()?;
            let mut headers = vec![("X-Vault-Token", self.token.to_string())];
            if let Some(ns) = &self.namespace {
                headers.push(("X-Vault-Namespace", ns.clone()));
            }
            let (status, bytes) = pazz_http::http(
                method,
                &self.addr,
                path,
                &headers,
                body.as_deref(),
                self.cacert.as_deref(),
            )?;
            let v = if bytes.is_empty() {
                Value::Null
            } else {
                match serde_json::from_slice(&bytes) {
                    Ok(v) => v,
                    // a cut-off or garbled answer must not read as "no secrets"
                    Err(_) if status < 300 => bail!("{} sent an answer that isn't JSON", self.addr),
                    Err(_) => Value::Null,
                }
            };
            // a redirect (a standby node, a proxy) did nothing: point addr at the active node
            if status >= 300 && status != 404 {
                let why = v["errors"]
                    .as_array()
                    .and_then(|e| e.first()?.as_str().map(String::from));
                bail!(
                    "{} answered {status}: {}",
                    self.addr,
                    pazz_core::clean(&why.unwrap_or_default())
                );
            }
            Ok((status, v))
        }

        fn list(&self, dir: &str, out: &mut Vec<String>) -> Result<()> {
            let (status, v) = self.req("LIST", &(self.url("metadata", dir) + "/"), None)?;
            if status == 404 {
                return Ok(());
            }
            let keys = v["data"]["keys"]
                .as_array()
                .context("the store's list answer has no keys")?;
            for k in keys.iter().filter_map(Value::as_str) {
                let p = if dir.is_empty() {
                    k.to_string()
                } else {
                    format!("{dir}/{k}")
                };
                match p.strip_suffix('/') {
                    Some(d) => self.list(d, out)?,
                    None => out.push(p),
                }
            }
            Ok(())
        }
    }

    const META: [&str; 6] = ["keywords", "description", "hosts", "reach", "expires", "exposed"];

    pub fn handle(args: &[String], req: &Value) -> Result<Value> {
        let op = req["op"].as_str().unwrap_or("");
        if op == "hello" {
            return Ok(json!({
                "version": 1, "write": true, "meta": true,
                "private_paths": ["~/.vault-token"],
                "private_env": ["VAULT_TOKEN", "BAO_TOKEN"],
            }));
        }
        let c = cfg(args)?;
        let paths = || -> Vec<&str> {
            req["paths"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect()
        };
        let path = req["path"].as_str().unwrap_or("");
        match op {
            "list" => {
                let mut out = Vec::new();
                c.list("", &mut out)?;
                Ok(json!({ "paths": out }))
            }
            "get" => {
                let mut values = serde_json::Map::new();
                for p in paths() {
                    let (status, v) = c.req("GET", &c.url("data", p), None)?;
                    // pazz writes `value`; a secret written with one other field (`password=…`) reads too
                    let data = &v["data"]["data"];
                    let one = data
                        .as_object()
                        .filter(|o| o.len() == 1)
                        .and_then(|o| o.values().next());
                    if status != 404
                        && let Some(s) = data["value"].as_str().or_else(|| one.and_then(Value::as_str))
                    {
                        values.insert(p.to_string(), json!(s));
                    }
                }
                Ok(json!({ "values": values }))
            }
            "put" => {
                c.req(
                    "POST",
                    &c.url("data", path),
                    Some(&json!({"data": {"value": req["value"]}})),
                )?;
                Ok(json!({}))
            }
            "delete" => {
                c.req("DELETE", &c.url("metadata", path), None)?;
                Ok(json!({}))
            }
            "meta-get" => {
                let mut meta = serde_json::Map::new();
                for p in paths() {
                    let (_, v) = c.req("GET", &c.url("metadata", p), None)?;
                    let cm = &v["data"]["custom_metadata"];
                    let field = |k: &str| cm[format!("pazz_{k}")].as_str().unwrap_or("").to_string();
                    let list = |k: &str| -> Vec<String> {
                        field(k)
                            .split(',')
                            .filter(|s| !s.is_empty())
                            .map(String::from)
                            .collect()
                    };
                    meta.insert(
                        p.to_string(),
                        json!({
                            "keywords": list("keywords"),
                            "description": field("description"),
                            "hosts": list("hosts"),
                            "reach": list("reach"),
                            "expires": field("expires"),
                            "exposed": field("exposed"),
                        }),
                    );
                }
                Ok(json!({ "meta": meta }))
            }
            "meta-put" => {
                let m = &req["meta"];
                // other tools' custom metadata stays; only pazz's own keys are rewritten
                let (_, cur) = c.req("GET", &c.url("metadata", path), None)?;
                let mut cm: serde_json::Map<String, Value> = cur["data"]["custom_metadata"]
                    .as_object()
                    .map(|o| {
                        o.iter()
                            .filter(|(k, _)| !k.starts_with("pazz_"))
                            .map(|(k, v)| (k.clone(), v.clone()))
                            .collect()
                    })
                    .unwrap_or_default();
                for k in META {
                    let v = match &m[k] {
                        Value::Array(a) => a.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(","),
                        Value::String(s) => s.clone(),
                        _ => String::new(),
                    };
                    // the store limits each value to 512 bytes
                    if v.len() > 512 {
                        bail!("{k} is longer than this store keeps (512 bytes)");
                    }
                    // the store refuses empty values; a field left out is an empty one
                    if !v.is_empty() {
                        cm.insert(format!("pazz_{k}"), json!(v));
                    }
                }
                c.req("POST", &c.url("metadata", path), Some(&json!({"custom_metadata": cm})))?;
                Ok(json!({}))
            }
            _ => bail!("unknown backend request {op:?}"),
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn helper(dir: &std::path::Path, body: &str) -> Backend {
        let p = dir.join("pazz-backend-test");
        std::fs::write(&p, format!("#!/bin/sh\nread -r req\n{body}\n")).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        let command = p.display().to_string();
        Backend {
            sha256: Some(sha256(&command).unwrap()),
            command,
            args: vec![],
            env: vec![],
        }
    }

    #[test]
    fn a_helper_gets_only_the_base_environment_and_its_pinned_variables() {
        // SAFETY: names no other test reads; std serialises its own environment access
        unsafe {
            std::env::set_var("TEST_ALLOW_UNLISTED", "1");
            std::env::set_var("TEST_ALLOW_LISTED", "1");
            std::env::set_var("TEST_ALLOW_PREFIX_ONE", "1");
        }
        let d = tempfile::tempdir().unwrap();
        let mut b = helper(
            d.path(),
            r#"printf '{"version":1,"unlisted":"%s","listed":"%s","prefix":"%s","home":"%s"}' "$TEST_ALLOW_UNLISTED" "$TEST_ALLOW_LISTED" "$TEST_ALLOW_PREFIX_ONE" "${HOME:+kept}""#,
        );
        b.env = vec!["TEST_ALLOW_LISTED".into(), "TEST_ALLOW_PREFIX_*".into()];
        let v = call_with("test", &b, &[], json!({"op": "hello"})).unwrap();
        assert_eq!(v["unlisted"], "", "{v}");
        assert_eq!(v["listed"], "1", "{v}");
        assert_eq!(v["prefix"], "1", "{v}");
        assert_eq!(v["home"], "kept", "{v}");
    }

    #[test]
    fn a_helper_is_not_told_who_asks_or_from_where() {
        // SAFETY: names no other test reads; std serialises its own environment access
        unsafe {
            std::env::set_var("PAZZ_TEST_HELPER_ENV", "1");
            std::env::set_var("TEST_AGENT_MARKER", "1");
        }
        let d = tempfile::tempdir().unwrap();
        let mut b = helper(
            d.path(),
            r#"printf '{"version":1,"pazz":"%s","marker":"%s","proto":"%s","cwd":"%s","path":"%s"}' "$PAZZ_TEST_HELPER_ENV" "$TEST_AGENT_MARKER" "$PAZZ_BACKEND_PROTOCOL" "$(pwd -P)" "${PATH:+kept}""#,
        );
        // even when a pinned pattern names them
        b.env = vec!["PAZZ_*".into(), "TEST_AGENT_*".into()];
        let v = call_with("test", &b, &["TEST_AGENT_MARKER"], json!({"op": "hello"})).unwrap();
        assert_eq!(v["pazz"], "", "{v}");
        assert_eq!(v["marker"], "", "{v}");
        assert_eq!(v["proto"], "1", "{v}");
        assert_eq!(v["path"], "kept", "{v}");
        let home = dirs::home_dir().unwrap().canonicalize().unwrap();
        assert_eq!(v["cwd"], home.display().to_string(), "{v}");
    }

    #[test]
    fn a_relative_private_path_is_an_error() {
        let d = tempfile::tempdir().unwrap();
        let b = helper(
            d.path(),
            r#"echo '{"version":1,"private_paths":["~/.token","relative/token"]}'"#,
        );
        let e = private("test", &b, &[]).unwrap_err().to_string();
        assert!(e.contains("relative/token"), "{e}");
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn helper(dir: &std::path::Path, body: &str) -> Backend {
        let p = dir.join("pazz-backend-test");
        std::fs::write(
            &p,
            format!("#!/usr/bin/env python3\nimport json, os, subprocess, sys\n{body}\n"),
        )
        .unwrap();
        let command = p.display().to_string();
        Backend {
            sha256: Some(sha256(&command).unwrap()),
            command,
            args: vec!["k=v".into()],
            env: vec![],
        }
    }

    #[test]
    fn a_script_helper_runs_through_the_python_launcher() {
        let d = tempfile::tempdir().unwrap();
        let b = helper(
            d.path(),
            r#"req = json.loads(sys.stdin.readline())
print(json.dumps({"version": 1, "write": sys.argv[1:] == ["k=v"], "op": req["op"], "proto": os.environ.get("PAZZ_BACKEND_PROTOCOL")}))"#,
        );
        let v = call_with("test", &b, &[], json!({"op": "hello"})).unwrap();
        assert_eq!(v["op"], "hello");
        assert_eq!(v["write"], true, "{v}");
        assert_eq!(v["proto"], "1");
    }

    #[test]
    fn what_a_helper_leaves_running_is_stopped_with_it() {
        let d = tempfile::tempdir().unwrap();
        // the child inherits the helper's stdout, so the answer only arrives once it is stopped
        let b = helper(
            d.path(),
            r#"subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
print(json.dumps({"version": 1}))"#,
        );
        let start = Instant::now();
        let v = call_with("test", &b, &[], json!({"op": "hello"})).unwrap();
        assert_eq!(v["version"], 1);
        // below the child's 60s sleep, with room for a cold Python start on a slow CI runner
        assert!(start.elapsed() < Duration::from_secs(50), "{:?}", start.elapsed());
    }

    #[test]
    fn a_failing_helper_is_an_error() {
        let d = tempfile::tempdir().unwrap();
        let b = helper(d.path(), r#"sys.exit("no token")"#);
        assert!(call_with("test", &b, &[], json!({"op": "hello"})).is_err());
    }
}
