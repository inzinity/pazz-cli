//! Vaults whose values live in another secrets store. pazz speaks one small JSON protocol to it:
//! either a helper program (`pazz-backend-*`, anything that reads one request on stdin and writes
//! one response on stdout) or the built-in client for HashiCorp Vault and OpenBao. Everything pazz
//! does around values (scopes, environments, protected environments, the agent sandbox, the broker,
//! placeholders, masking) works the same; signing, history and sync belong to the store.
//!
//! Protocol v1, one request per run of the helper:
//! - `{"op":"hello"}` → `{"version":1,"write":bool,"meta":bool}`
//! - `{"op":"list"}` → `{"paths":["proj/app/db-url","proj/app/@prod/db-url",...]}`
//! - `{"op":"get","paths":[...]}` → `{"values":{"proj/app/db-url":"..."}}`
//! - `{"op":"put","path":"...","value":"..."}`, `{"op":"delete","path":"..."}` → `{}`
//! - `{"op":"meta-get","paths":[...]}` → `{"meta":{"<path>":{"keywords":[],"description":"",...}}}`
//! - `{"op":"meta-put","path":"...","meta":{...}}` → `{}`
//!
//! A helper fails with a non-zero exit and a message on stderr.
use crate::store::Meta;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use zeroize::Zeroizing;

/// `command` is `vault` for the built-in Vault/OpenBao client, otherwise a helper program.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Backend {
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
}

#[derive(Deserialize, Default, Clone)]
pub struct Caps {
    #[serde(default)]
    pub write: bool,
    #[serde(default)]
    pub meta: bool,
    /// Files and directories holding the store's credentials or data, which an agent's sandbox
    /// must not reach (a token file, a local cache)
    #[serde(default)]
    pub private_paths: Vec<String>,
    /// Environment variables holding the store's credentials, kept from agents
    #[serde(default)]
    pub private_env: Vec<String>,
}

/// What this process has learnt from the store, per vault: its names, values and metadata. A broker
/// clears it for each request, so a rotated or newly tagged secret is never answered from memory.
#[derive(Default)]
struct Cache {
    vault: String,
    caps: Option<Caps>,
    paths: Option<Vec<String>>,
    values: BTreeMap<String, Zeroizing<String>>,
    meta: BTreeMap<String, Value>,
}

static CACHE: Mutex<Option<Cache>> = Mutex::new(None);

fn with_cache<T>(f: impl FnOnce(&mut Cache) -> T) -> T {
    let name = crate::vault::current().name;
    let mut g = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if g.as_ref().is_none_or(|c| c.vault != name) {
        *g = Some(Cache {
            vault: name,
            ..Default::default()
        });
    }
    f(g.as_mut().unwrap())
}

/// Forget everything read from any store.
pub fn invalidate() {
    *CACHE.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

fn backend() -> Result<Backend> {
    crate::vault::current().backend.context("not a backend vault")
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

fn call(req: Value) -> Result<Value> {
    call_with(&backend()?, req)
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

fn call_with(b: &Backend, req: Value) -> Result<Value> {
    if b.command == "vault" {
        return vault_kv::handle(&b.args, &req);
    }
    if !std::path::Path::new(&b.command).is_absolute() {
        bail!(
            "backend helper {} must be an absolute path; add the vault again",
            b.command
        );
    }
    use std::sync::mpsc;
    use std::time::{Duration, Instant};
    let mut c = Group::command(&b.command)?
        .args(&b.args)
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
            crate::guard::clean(err.trim().lines().last().unwrap_or("failed"))
        );
        bail!("the vault's backend helper failed (its message is in pazz's output or the broker log)");
    }
    serde_json::from_slice(&out).with_context(|| format!("backend helper {} gave no JSON answer", b.command))
}

fn hello(b: &Backend) -> Result<Caps> {
    let v = call_with(b, json!({"op": "hello"}))?;
    if v["version"] != 1 {
        bail!("the backend speaks protocol {}, pazz speaks 1", v["version"]);
    }
    Ok(serde_json::from_value(v)?)
}

pub fn caps() -> Result<Caps> {
    if let Some(c) = with_cache(|c| c.caps.clone()) {
        return Ok(c);
    }
    let c = hello(&backend()?)?;
    with_cache(|cache| cache.caps = Some(c.clone()));
    Ok(c)
}

/// What a sandbox must keep from agents for this backend: its credential and data paths (with
/// `~/` expanded) and its credential variables. Asks the helper, so an unreachable one is an error.
pub fn private(b: &Backend) -> Result<(Vec<std::path::PathBuf>, Vec<String>)> {
    let c = hello(b)?;
    let home = dirs::home_dir().unwrap_or_default();
    let paths = c
        .private_paths
        .iter()
        .map(|p| match p.strip_prefix("~/") {
            Some(r) => home.join(r),
            None => std::path::PathBuf::from(p),
        })
        .filter(|p| p.is_absolute())
        .collect();
    Ok((paths, c.private_env))
}

/// Every name in the store, validated as pazz names so a store can't hand pazz a path to misuse.
pub fn paths() -> Result<Vec<String>> {
    if let Some(p) = with_cache(|c| c.paths.clone()) {
        return Ok(p);
    }
    let v = call(json!({"op": "list"}))?;
    let mut out: Vec<String> = v["paths"]
        .as_array()
        .context("backend list: no paths")?
        .iter()
        .filter_map(Value::as_str)
        .filter(|p| crate::store::check_name(p).is_ok())
        .map(String::from)
        .collect();
    out.sort();
    out.dedup();
    with_cache(|c| c.paths = Some(out.clone()));
    Ok(out)
}

/// Fetches these values, and their metadata, in one request each; later reads come from memory.
pub fn prefetch(paths: &[String]) -> Result<()> {
    prefetch_meta(paths)?;
    prefetch_values(paths)
}

/// Metadata decides whether a secret is a placeholder: failing to read it must stop a release,
/// never make a host-tagged secret look untagged.
pub fn prefetch_meta(paths: &[String]) -> Result<()> {
    if !caps()?.meta {
        return Ok(());
    }
    let missing: Vec<&String> = with_cache(|c| paths.iter().filter(|p| !c.meta.contains_key(*p)).collect());
    if missing.is_empty() {
        return Ok(());
    }
    let v = call(json!({"op": "meta-get", "paths": missing}))?;
    let mut got = Vec::new();
    for p in missing {
        let m = &v["meta"][p.as_str()];
        // no entry means no metadata; anything else must parse, or a tagged secret reads as untagged
        if !m.is_null() {
            let meta = serde_json::from_value::<Meta>(m.clone())
                .with_context(|| format!("the store's metadata for {} is malformed", crate::guard::clean(p)))?;
            crate::store::check_hosts(&meta)?;
        }
        got.push((p.clone(), m.clone()));
    }
    with_cache(|c| c.meta.extend(got));
    Ok(())
}

fn prefetch_values(paths: &[String]) -> Result<()> {
    let missing: Vec<String> = with_cache(|c| paths.iter().filter(|p| !c.values.contains_key(*p)).cloned().collect());
    if missing.is_empty() {
        return Ok(());
    }
    let v = call(json!({"op": "get", "paths": missing}))?;
    let values = v["values"].as_object().context("backend get: no values")?;
    with_cache(|c| {
        // only what was asked for
        for p in &missing {
            if let Some(s) = values.get(p).and_then(Value::as_str) {
                c.values.insert(p.clone(), Zeroizing::new(s.to_string()));
            }
        }
    });
    Ok(())
}

/// Whether the store gave a value for this listed entry.
pub fn readable(path: &str) -> Result<bool> {
    prefetch_values(&[path.to_string()])?;
    Ok(with_cache(|c| c.values.contains_key(path)))
}

pub fn get(path: &str) -> Result<Zeroizing<String>> {
    prefetch_values(&[path.to_string()])?;
    with_cache(|c| c.values.get(path).cloned()).with_context(|| format!("{} not found", crate::guard::clean(path)))
}

fn writable() -> Result<()> {
    if !caps()?.write {
        bail!("this vault's backend is read-only; change values in the store itself");
    }
    Ok(())
}

pub fn put(path: &str, value: &[u8]) -> Result<()> {
    writable()?;
    // the store may keep no earlier version to go back to
    if crate::guard::agent_session() && taken(path)? {
        bail!(
            "replacing a value in {}'s store is for you, not an agent",
            crate::vault::current().name
        );
    }
    let value = Zeroizing::new(String::from_utf8(value.to_vec()).context("backend values must be text")?);
    call(json!({"op": "put", "path": path, "value": value.as_str()}))?;
    with_cache(|c| {
        c.values.insert(path.to_string(), value.clone());
        if let Some(p) = c.paths.as_mut()
            && !p.iter().any(|x| x == path)
        {
            p.push(path.to_string());
            p.sort();
        }
    });
    Ok(())
}

/// Removes an entry from the store. Agents never can: the store may keep no history to undo it.
pub fn delete(path: &str) -> Result<()> {
    if crate::guard::agent_session() {
        bail!(
            "removing from {}'s store is for you, not an agent",
            crate::vault::current().name
        );
    }
    writable()?;
    call(json!({"op": "delete", "path": path}))?;
    with_cache(|c| {
        c.values.remove(path);
        c.meta.remove(path);
        if let Some(p) = c.paths.as_mut() {
            p.retain(|x| x != path);
        }
    });
    Ok(())
}

/// Whether writing `path` could replace something already stored. Case-insensitive: a store (a
/// directory on macOS, a server matching names loosely) may treat `DB-URL` and `db-url` as one.
pub fn taken(path: &str) -> Result<bool> {
    Ok(paths()?.iter().any(|p| p.eq_ignore_ascii_case(path)))
}

pub fn meta_get(path: &str) -> Result<Meta> {
    prefetch_meta(&[path.to_string()])?;
    Ok(match with_cache(|c| c.meta.get(path).cloned()) {
        Some(v) if !v.is_null() => serde_json::from_value(v)?,
        _ => Meta::default(),
    })
}

pub fn meta_put(path: &str, meta: &Meta) -> Result<()> {
    writable()?;
    if !caps()?.meta {
        bail!("this vault's backend keeps no keywords, descriptions or hosts");
    }
    call(json!({"op": "meta-put", "path": path, "meta": meta}))?;
    with_cache(|c| c.meta.insert(path.to_string(), json!(meta)));
    Ok(())
}

/// Commands that work on the git repo itself have nothing to do in a backend vault.
pub fn refuse(what: &str) -> Result<()> {
    if crate::vault::current().backend.is_some() {
        bail!(
            "`pazz {what}` works on pazz's own git vault; {} keeps its values in another store, which owns versions, access and sync",
            crate::vault::current().name
        );
    }
    Ok(())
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
            let (status, bytes) = crate::proxy::http(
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
                    crate::guard::clean(&why.unwrap_or_default())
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
        Backend {
            command: p.display().to_string(),
            args: vec!["k=v".into()],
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
        let v = call_with(&b, json!({"op": "hello"})).unwrap();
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
        let v = call_with(&b, json!({"op": "hello"})).unwrap();
        assert_eq!(v["version"], 1);
        assert!(start.elapsed() < Duration::from_secs(20), "{:?}", start.elapsed());
    }

    #[test]
    fn a_failing_helper_is_an_error() {
        let d = tempfile::tempdir().unwrap();
        let b = helper(d.path(), r#"sys.exit("no token")"#);
        assert!(call_with(&b, json!({"op": "hello"})).is_err());
    }
}
