//! Placeholders for host-tagged secrets where Claude Code's own proxy isn't there: Codex sessions,
//! brokers for another account and deployment sidecars. The command gets a random token and a local
//! base URL; `pazz run` tunnels each HTTP connection to the broker, which swaps the token for the
//! real value and sends the request over TLS to the tagged host only. The value never enters the
//! sandbox. No TLS is intercepted: clients reach the API through its base URL.
//!
//! Also the token registry and the `Relay` seam every placeholder protocol (HTTP here, Postgres in
//! `pazz-pg`) plugs into, and the small HTTPS client the built-in store client uses.
// Windows builds only what a container host passes on: placeholder types, the registry and the client
#![cfg_attr(not(unix), allow(dead_code, unused_imports))]
use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use pazz_core::Placeholder;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

#[cfg(all(feature = "fuzzing", unix))]
pub mod fuzz_api;
#[cfg(unix)]
mod gateway;
mod http;
#[cfg(unix)]
mod local;

#[cfg(unix)]
use gateway::Head;
pub use http::{http, tcp_connect};
#[cfg(unix)]
pub use local::{Local, listen};

const MAX_HEAD: usize = 64 << 10;
const MAX_BODY: u64 = 64 << 20;
/// Requests a broker serves at once; more wait for the agent to retry.
/// A bounded set of slots, so no kind of connection can use up a process.
pub struct Pool {
    used: AtomicUsize,
    max: usize,
}

impl Pool {
    pub const fn new(max: usize) -> Pool {
        Pool {
            used: AtomicUsize::new(0),
            max,
        }
    }
}

/// The broker's HTTP placeholder requests; database sessions, which stay open, have their own.
static HTTP: Pool = Pool::new(64);
/// Connections `pazz run`'s own port serves at once.
static LOCAL: Pool = Pool::new(256);

/// One slot of a pool, given back however the request ends.
pub struct Slot(&'static Pool);

impl Slot {
    pub fn take(pool: &'static Pool) -> Option<Slot> {
        use std::sync::atomic::Ordering;
        let mut n = pool.used.load(Ordering::SeqCst);
        while n < pool.max {
            match pool.used.compare_exchange(n, n + 1, Ordering::SeqCst, Ordering::SeqCst) {
                Ok(_) => return Some(Slot(pool)),
                Err(now) => n = now,
            }
        }
        None
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.used.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Who a token was issued to: the uid and, where the kernel names it, the pid of the `pazz run`
/// that asked; its port opens the tunnels from that same process.
pub type Owner = (u32, Option<i32>);

/// One way a host-tagged value reaches its host without entering the sandbox: the broker holds the
/// value, the command gets a token. First-party and in-process only, since a relay holds values by
/// design; there is no relay protocol. A relay never reads a store: it gets a value only by its
/// token from the `Registry`, which the broker fills with what the core released, and it never
/// chooses which secrets become placeholders.
pub trait Relay: Send + Sync {
    /// The broker request op that opens one of its tunnels.
    fn op(&self) -> &'static str;
    /// Whether this relay carries the value; the broker asks each in turn, HTTP last.
    fn claims(&self, value: &str) -> bool;
    /// The host the value itself names, if it names one: the broker refuses a tag that disagrees.
    fn value_host(&self, value: &str) -> Result<Option<String>>;
    /// What the command side needs besides the token (Postgres: the database name).
    fn extra(&self, value: &str) -> Result<Option<String>>;
    /// The broker's slots for its tunnels.
    fn pool(&self) -> &'static Pool;
    /// Broker side of one tunnel: find the value by token for this run, talk to its host only.
    #[cfg(unix)]
    fn serve(&self, conn: UnixStream, reg: &Registry, owner: Owner) -> Result<()>;
    /// The command's environment for one of its placeholders, given `pazz run`'s local port.
    fn command_env(&self, p: &Placeholder, port: u16) -> Vec<(String, Zeroizing<String>)>;
}

/// HTTP APIs: the token goes in a header, the target or Basic credentials, and the broker sends
/// the request on to the tagged host over verified TLS.
pub struct Http;

/// SDKs that read their API address from a variable, so they use the placeholder untouched.
const BASE_URL_VARS: &[(&str, &str, &str)] = &[
    ("api.openai.com", "OPENAI_BASE_URL", "/v1"),
    ("api.anthropic.com", "ANTHROPIC_BASE_URL", ""),
];

impl Relay for Http {
    fn op(&self) -> &'static str {
        "proxy"
    }

    fn claims(&self, _: &str) -> bool {
        true
    }

    fn value_host(&self, _: &str) -> Result<Option<String>> {
        Ok(None)
    }

    fn extra(&self, _: &str) -> Result<Option<String>> {
        Ok(None)
    }

    fn pool(&self) -> &'static Pool {
        &HTTP
    }

    #[cfg(unix)]
    fn serve(&self, conn: UnixStream, reg: &Registry, owner: Owner) -> Result<()> {
        gateway::serve(conn, reg, owner)
    }

    /// The token, `<VAR>_BASE_URL`, and the SDK variable of a known host.
    fn command_env(&self, p: &Placeholder, port: u16) -> Vec<(String, Zeroizing<String>)> {
        let base = format!("http://127.0.0.1:{port}/{}", p.var);
        let mut out = vec![
            (p.var.clone(), Zeroizing::new(p.token.clone())),
            (format!("{}_BASE_URL", p.var), Zeroizing::new(base.clone())),
        ];
        for (host, var, suffix) in BASE_URL_VARS {
            if p.host == *host && std::env::var_os(var).is_none() {
                out.push((var.to_string(), Zeroizing::new(format!("{base}{suffix}"))));
            }
        }
        out
    }
}

/// The broker's tokens: each stands for one value and may only be sent to its host, through the
/// relay it was issued for, by the run it was issued to. They live as long as that `pazz run`.
#[derive(Default)]
pub struct Registry(Mutex<HashMap<String, Issued>>);

/// Value, host, the relay's op, and the run it is for (none until bound).
type Issued = (Zeroizing<String>, String, &'static str, Option<Owner>);

impl Registry {
    pub fn issue(&self, var: &str, value: Zeroizing<String>, host: &str, relay: &dyn Relay) -> Result<Placeholder> {
        let token: String = format!(
            "pazz_{}",
            (0..32)
                .map(|_| format!("{:02x}", rand::random::<u8>()))
                .collect::<String>()
        );
        let mut m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        // tokens go when their run ends; this only bounds a flood of runs held open at once
        if m.len() >= 10_000 {
            return Err(pazz_core::Coded(
                pazz_core::Code::Busy,
                "too many runs with placeholders at once; try again when some have finished".into(),
            )
            .into());
        }
        let pg_database = relay.extra(&value)?;
        // unusable until bound to the caller, before it learns the token
        m.insert(token.clone(), (value, host.to_string(), relay.op(), None));
        Ok(Placeholder {
            var: var.to_string(),
            token,
            host: host.to_string(),
            pg_database,
        })
    }

    /// A token for each `(variable, value, host, relay)`, or none at all: if one can't be issued,
    /// those issued before it are revoked.
    pub fn issue_all(&self, items: Vec<(String, Zeroizing<String>, String, &dyn Relay)>) -> Result<Vec<Placeholder>> {
        let mut ph: Vec<Placeholder> = Vec::new();
        for (k, v, host, relay) in items {
            match self.issue(&k, v, &host, relay) {
                Ok(t) => ph.push(t),
                Err(e) => {
                    self.revoke(&ph.iter().map(|p| p.token.clone()).collect::<Vec<_>>());
                    return Err(e);
                }
            }
        }
        Ok(ph)
    }

    pub fn bind(&self, tokens: &[String], owner: Owner) {
        let mut m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        for t in tokens {
            if let Some(e) = m.get_mut(t) {
                e.3 = Some(owner);
            }
        }
    }

    /// The value and host a token stands for, by the token itself, for the caller it was issued to.
    pub fn lookup(&self, token: &str, owner: Owner) -> Option<(Zeroizing<String>, String)> {
        let m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        m.get(token)
            .filter(|(_, _, _, o)| *o == Some(owner))
            .map(|(v, h, _, _)| (v.clone(), h.clone()))
    }

    pub fn revoke(&self, tokens: &[String]) {
        let mut m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        for t in tokens {
            m.remove(t);
        }
    }

    /// The token a request carries: in its target, a header value or its Basic credentials.
    #[cfg(unix)]
    fn find(&self, head: &Head, owner: Owner) -> Option<(String, Zeroizing<String>, String)> {
        let m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let mut places: Vec<String> = vec![head.target.clone()];
        for (n, v) in &head.headers {
            places.push(v.clone());
            if n.eq_ignore_ascii_case("authorization")
                && let Some(dec) = v.strip_prefix("Basic ").and_then(|b| STANDARD.decode(b.trim()).ok())
            {
                places.push(String::from_utf8_lossy(&dec).into_owned());
            }
        }
        // a database's token stands for a whole URL, never for an API key
        m.iter()
            .filter(|(_, (_, _, op, o))| *op == Http.op() && *o == Some(owner))
            .find(|(t, _)| places.iter().any(|p| p.contains(t.as_str())))
            .map(|(t, (v, h, _, _))| (t.clone(), v.clone(), h.clone()))
    }
}

fn read_line(from: &mut impl Read) -> Result<String> {
    let mut out = Vec::new();
    let mut b = [0u8; 1];
    while !out.ends_with(b"\r\n") {
        if from.read(&mut b)? == 0 || out.len() > 4096 {
            bail!("bad chunked body");
        }
        out.push(b[0]);
    }
    Ok(String::from_utf8(out)?)
}

fn find(h: &[u8], n: &[u8]) -> Option<usize> {
    memchr::memmem::find(h, n)
}

#[cfg(all(test, unix))]
mod tests {
    use super::gateway::*;
    use super::*;

    fn head(s: &str) -> Head {
        parse_head(s.as_bytes()).unwrap()
    }

    #[test]
    fn requests_reach_only_the_tagged_host_with_the_value_in_place_of_the_token() {
        let h = head(
            "POST /STRIPE_KEY/v1/charges?k=tok HTTP/1.1\r\nHost: 127.0.0.1:5\r\nAuthorization: Bearer tok\r\nConnection: keep-alive\r\nAccept-Encoding: gzip\r\nContent-Length: 2\r\n\r\n",
        );
        let out = String::from_utf8(rewrite(&h, "tok", "sk/1", "api.stripe.com").unwrap()).unwrap();
        assert!(
            out.starts_with("POST /v1/charges?k=sk%2F1 HTTP/1.1\r\nHost: api.stripe.com\r\n"),
            "{out}"
        );
        assert!(out.contains("Authorization: Bearer sk/1\r\n"));
        assert!(out.contains("Content-Length: 2\r\n"));
        assert!(!out.contains("127.0.0.1") && !out.contains("gzip") && !out.contains("keep-alive"));
        assert!(out.ends_with("Accept-Encoding: identity\r\nConnection: close\r\n\r\n"));
        // curl -u "$KEY:" sends the token base64-encoded
        let basic = format!(
            "GET /K HTTP/1.1\r\nAuthorization: Basic {}\r\n\r\n",
            STANDARD.encode("tok:")
        );
        let out = String::from_utf8(rewrite(&head(&basic), "tok", "sk", "h").unwrap()).unwrap();
        assert!(out.contains(&format!("Basic {}", STANDARD.encode("sk:"))), "{out}");
        assert!(out.starts_with("GET / HTTP/1.1"));
        // Basic is decoded in Authorization only: elsewhere a base64 echo would slip past the mask
        let other = format!("GET /K HTTP/1.1\r\nX-A: Basic {}\r\n\r\n", STANDARD.encode("tok"));
        let out = String::from_utf8(rewrite(&head(&other), "tok", "sk", "h").unwrap()).unwrap();
        assert!(out.contains(&STANDARD.encode("tok")), "{out}");
        // a value that would start a new header line is never sent
        assert!(rewrite(&h, "tok", "a\r\nX-Evil: 1", "h").is_err());
        // nor is the value, placed anywhere, beside someone else's credentials
        let theirs = head("PUT /K/repos/them/r/contents/tok HTTP/1.1\r\nAuthorization: Bearer ghp_theirs\r\n\r\n");
        assert!(rewrite(&theirs, "tok", "sk", "h").is_err());
        // nor beside them in Authorization: Basic's free slot, or after the token
        for theirs in [
            format!(
                "PUT /K/x/tok HTTP/1.1\r\nAuthorization: Basic {}\r\n\r\n",
                STANDARD.encode("tok:ghp_theirs")
            ),
            format!(
                "PUT /K/x/tok HTTP/1.1\r\nAuthorization: Basic {}\r\n\r\n",
                STANDARD.encode("tok ghp:x")
            ),
            "PUT /K/x HTTP/1.1\r\nAuthorization: Bearer tok ghp_theirs\r\n\r\n".into(),
        ] {
            assert!(rewrite(&head(&theirs), "tok", "sk", "h").is_err(), "{theirs}");
        }
        // the token whole, however it is carried
        for ours in [
            format!(
                "GET /K HTTP/1.1\r\nAuthorization: Basic {}\r\n\r\n",
                STANDARD.encode("x-access-token:tok")
            ),
            "GET /K HTTP/1.1\r\nAuthorization: token tok\r\n\r\n".into(),
            "GET /K HTTP/1.1\r\nAuthorization: Token token=\"tok\"\r\n\r\n".into(),
            // a second, public key beside it, as Supabase sends
            "GET /K HTTP/1.1\r\nAuthorization: Bearer tok\r\napikey: anon-public\r\n\r\n".into(),
            "GET /K/v1?key=tok&page_token=next HTTP/1.1\r\n\r\n".into(),
        ] {
            assert!(rewrite(&head(&ours), "tok", "sk", "h").is_ok(), "{ours}");
        }
    }

    #[test]
    fn heads_two_parsers_could_read_differently_are_refused() {
        for bad in [
            "GET http://evil/ HTTP/1.1\r\n\r\n",
            "GET //evil/x HTTP/1.1\r\n\r\n",
            "CONNECT evil:443 HTTP/1.1\r\n\r\n",
            "GET / HTTP/1.1\r\nX-A: a\nHost: evil\r\n\r\n",
            "GET / HTTP/1.1\r\nX-A: a\rb\r\n\r\n",
            "GET / HTTP/1.1\r\nTransfer-Encoding : chunked\r\n\r\n",
            "GET / HTTP/1.1\r\nX-A: a\r\n folded\r\n\r\n",
            "POST / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n",
            "POST / HTTP/1.1\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n",
            "POST / HTTP/1.1\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
            "POST / HTTP/1.1\r\nContent-Length: +1\r\n\r\n",
            "GET / HTTP/2\r\n\r\n",
            "GET / HTTP/1.1 x\r\n\r\n",
            "GET /é HTTP/1.1\r\n\r\n",
        ] {
            assert!(parse_head(bad.as_bytes()).is_err(), "{bad:?}");
        }
    }

    /// A database relay as the broker sees one: its own op, and a value it can't read refused.
    struct Db;

    impl Relay for Db {
        fn op(&self) -> &'static str {
            "pg"
        }
        fn claims(&self, v: &str) -> bool {
            v.starts_with("postgres://")
        }
        fn value_host(&self, _: &str) -> Result<Option<String>> {
            Ok(None)
        }
        fn extra(&self, v: &str) -> Result<Option<String>> {
            Ok(Some(v.rsplit_once('/').context("no database")?.1.into()))
        }
        fn pool(&self) -> &'static Pool {
            &HTTP
        }
        fn serve(&self, _: UnixStream, _: &Registry, _: Owner) -> Result<()> {
            Ok(())
        }
        fn command_env(&self, _: &Placeholder, _: u16) -> Vec<(String, Zeroizing<String>)> {
            Vec::new()
        }
    }

    fn len(reg: &Registry) -> usize {
        reg.0.lock().unwrap().len()
    }

    #[test]
    fn a_full_registry_answers_busy() {
        let reg = Registry::default();
        for _ in 0..10_000 {
            reg.issue("K", Zeroizing::new("v".into()), "h", &Http).unwrap();
        }
        let Err(e) = reg.issue("K", Zeroizing::new("v".into()), "h", &Http) else {
            panic!("issued")
        };
        assert_eq!(pazz_core::Code::of(&e), pazz_core::Code::Busy);
    }

    #[test]
    fn only_tokens_this_broker_issued_are_accepted_until_revoked() {
        let reg = Registry::default();
        let run: Owner = (501, Some(42));
        // a database's token is no good as an API key
        let db = reg
            .issue("DB", Zeroizing::new("postgres://u:pw@db.x/app".into()), "db.x", &Db)
            .unwrap();
        assert_eq!(db.pg_database.as_deref(), Some("app"));
        reg.bind(std::slice::from_ref(&db.token), run);
        let as_api = format!("GET / HTTP/1.1\r\nAuthorization: Bearer {}\r\n\r\n", db.token);
        assert!(reg.find(&head(&as_api), run).is_none());
        let p = reg
            .issue("API_KEY", Zeroizing::new("real".into()), "api.example.com", &Http)
            .unwrap();
        assert!(p.token.starts_with("pazz_") && p.token.len() == 69);
        assert!(
            reg.find(&head("GET / HTTP/1.1\r\nAuthorization: Bearer pazz_00\r\n\r\n"), run)
                .is_none()
        );
        let h = head(&format!("GET / HTTP/1.1\r\nx-api-key: {}\r\n\r\n", p.token));
        // not yet bound to the run it is for: no good to anyone
        assert!(reg.find(&h, run).is_none());
        reg.bind(std::slice::from_ref(&p.token), run);
        assert_eq!(reg.find(&h, run).unwrap().2, "api.example.com");
        assert!(reg.find(&h, (501, Some(43))).is_none());
        let basic = format!(
            "GET / HTTP/1.1\r\nAuthorization: Basic {}\r\n\r\n",
            STANDARD.encode(format!("{}:", p.token))
        );
        assert!(reg.find(&head(&basic), run).is_some());
        reg.revoke(std::slice::from_ref(&p.token));
        assert!(reg.find(&h, run).is_none());
    }

    fn item(
        var: &str,
        value: &str,
        relay: &'static dyn Relay,
    ) -> (String, Zeroizing<String>, String, &'static dyn Relay) {
        (var.into(), Zeroizing::new(value.into()), "h.example".into(), relay)
    }

    #[test]
    fn a_failed_issue_revokes_the_tokens_issued_before_it() {
        let reg = Registry::default();
        let err = reg
            .issue_all(vec![
                item("A", "a", &Http),
                item("B", "postgres://u@db", &Db),
                item("C", "no database", &Db),
                item("D", "d", &Http),
            ])
            .map(|_| ())
            .unwrap_err();
        assert!(err.to_string().contains("no database"), "{err:#}");
        assert_eq!(len(&reg), 0);
        let ph = reg
            .issue_all(vec![item("A", "a", &Http), item("B", "postgres://u@db/x", &Db)])
            .unwrap();
        assert_eq!(ph.len(), 2);
        assert_eq!(len(&reg), 2);
    }

    #[test]
    fn at_the_cap_a_partly_issued_run_leaves_no_token_behind() {
        let reg = Registry::default();
        for i in 0..9_999 {
            reg.0.lock().unwrap().insert(
                format!("other_{i}"),
                (Zeroizing::new(String::new()), String::new(), "proxy", None),
            );
        }
        let err = reg
            .issue_all(vec![item("A", "a", &Http), item("B", "b", &Http)])
            .map(|_| ())
            .unwrap_err();
        assert!(err.to_string().contains("too many runs"), "{err:#}");
        assert_eq!(len(&reg), 9_999);
        assert!(reg.0.lock().unwrap().keys().all(|t| t.starts_with("other_")));
    }

    #[test]
    fn bodies_are_copied_exactly_by_length_or_chunks() {
        let mut out = Vec::new();
        let h = head("POST / HTTP/1.1\r\nContent-Length: 3\r\n\r\n");
        copy_body(&h, &mut &b"abcEXTRA"[..], &mut out).unwrap();
        assert_eq!(out, b"abc");
        let h = head("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n");
        let mut out = Vec::new();
        copy_body(&h, &mut &b"3\r\nabc\r\n0\r\n\r\nEXTRA"[..], &mut out).unwrap();
        assert_eq!(out, b"3\r\nabc\r\n0\r\n\r\n");
        // a size that would wrap the running total
        let huge = b"fffffffffffffff0\r\n";
        assert!(copy_body(&h, &mut &huge[..], &mut Vec::new()).is_err());
    }

    #[test]
    fn echoes_are_masked_in_any_form_and_across_reads() {
        let v = "tok-E2E-777";
        let body = format!(
            "{{\"X-T\": \"{v}\", \"b\": \"{}\", \"basic\": \"{}\", \"path\": \"/a%2B{}\"}}\n",
            STANDARD.encode(v),
            STANDARD.encode(format!("user:{v}")),
            "x"
        );
        for cut in 0..body.len() {
            let mut m = EchoMask::new(v);
            let mut out = m.push(&body.as_bytes()[..cut]);
            out.extend(m.push(&body.as_bytes()[cut..]));
            out.extend(m.finish());
            let out = String::from_utf8(out).unwrap();
            assert!(
                !out.contains(v) && !out.contains(&STANDARD.encode(v)),
                "cut {cut}: {out}"
            );
            assert!(
                !out.contains(&STANDARD.encode(format!("user:{v}"))[8..20]),
                "cut {cut}: {out}"
            );
            assert_eq!(out.len(), body.len());
        }
    }

    #[test]
    fn chunked_responses_are_unframed_before_masking() {
        // the value split across two chunks, as an agent could arrange by padding a reflected header
        let resp = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n6\r\nsecret\r\n4\r\n-123\r\n0\r\n\r\n";
        let (mut a, mut b) = UnixStream::pair().unwrap();
        respond(&mut &resp[..], &mut a, "cret-12").unwrap();
        drop(a);
        let mut out = String::new();
        b.read_to_string(&mut out).unwrap();
        assert!(out.starts_with("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n"), "{out}");
        assert!(out.ends_with("se*******3"), "{out}");
        let (mut a, mut b) = UnixStream::pair().unwrap();
        let gz = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\nxx";
        assert!(respond(&mut &gz[..], &mut a, "value").is_err());
        drop(a);
        let mut out = String::new();
        b.read_to_string(&mut out).unwrap();
        assert!(out.starts_with("HTTP/1.1 502"));
    }

    #[test]
    fn echoes_in_other_writers_encodings_are_masked_too() {
        let v = "wJalr/K7+MDENG";
        for echo in ["wJalr\\/K7+MDENG", "wJalr/K7%2BMDENG", "774A616C722F4B372B4D44454E47"] {
            let mut m = EchoMask::new(v);
            let mut out = m.push(echo.as_bytes());
            out.extend(m.finish());
            assert!(
                out.iter().all(|c| *c == b'*'),
                "{echo}: {}",
                String::from_utf8_lossy(&out)
            );
        }
    }

    #[test]
    fn interim_responses_and_chunk_framing_cannot_split_an_echo_past_the_mask() {
        let resp = b"HTTP/1.1 103 Early Hints\r\nLink: </x>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 99\r\nTransfer-Encoding: chunked\r\n\r\n6\r\nsecret\r\n4\r\n-123\r\n0\r\n\r\n";
        let (mut a, mut b) = UnixStream::pair().unwrap();
        respond(&mut &resp[..], &mut a, "cret-12").unwrap();
        drop(a);
        let mut out = String::new();
        b.read_to_string(&mut out).unwrap();
        assert!(
            out.ends_with("se*******3") && !out.contains("Content-Length: 99"),
            "{out}"
        );
        // request chunks: hex only, each followed by CRLF
        let h = head("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n");
        assert!(copy_body(&h, &mut &b"3\r\nabcXX0\r\n\r\n"[..], &mut Vec::new()).is_err());
        assert!(copy_body(&h, &mut &b"+3\r\nabc\r\n0\r\n\r\n"[..], &mut Vec::new()).is_err());
    }

    #[test]
    fn chunk_extensions_and_trailers_never_reach_the_host() {
        let h = head("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n");
        let mut out = Vec::new();
        let body = b"03;x=\nGET /a HTTP/1.1\r\nabc\r\n0;y\r\nX-T: 1\r\n\r\n";
        copy_body(&h, &mut &body[..], &mut out).unwrap();
        assert_eq!(out, b"3\r\nabc\r\n0\r\n\r\n");
        let bare_lf = b"3\r\nabc\r\n0\r\nX-T: 1\nGET /a HTTP/1.1\r\n\r\n";
        assert!(copy_body(&h, &mut &bare_lf[..], &mut Vec::new()).is_err());
    }

    #[test]
    fn responses_in_any_transfer_coding_but_chunked_are_refused() {
        for te in ["gzip, chunked", "gzip", "chunked\r\nTransfer-Encoding: chunked"] {
            let resp = format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: {te}\r\n\r\nxx");
            let (mut a, mut b) = UnixStream::pair().unwrap();
            assert!(respond(&mut resp.as_bytes(), &mut a, "value").is_err(), "{te}");
            drop(a);
            let mut out = String::new();
            b.read_to_string(&mut out).unwrap();
            assert!(out.starts_with("HTTP/1.1 502"), "{te}: {out}");
        }
    }

    #[test]
    fn a_slot_is_given_back_however_the_request_ends() {
        static POOL: Pool = Pool::new(3);
        let slots: Vec<Slot> = std::iter::from_fn(|| Slot::take(&POOL)).take(10).collect();
        assert_eq!(slots.len(), 3);
        assert!(Slot::take(&POOL).is_none());
        drop(slots);
        assert!(Slot::take(&POOL).is_some());
    }

    #[test]
    fn known_sdks_get_their_base_url() {
        let env = Http.command_env(
            &Placeholder {
                var: "OPENAI_KEY".into(),
                token: "pazz_t".into(),
                host: "api.openai.com".into(),
                pg_database: None,
            },
            4000,
        );
        let get = |k: &str| env.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str().to_string());
        assert_eq!(get("OPENAI_KEY").as_deref(), Some("pazz_t"));
        assert_eq!(
            get("OPENAI_KEY_BASE_URL").as_deref(),
            Some("http://127.0.0.1:4000/OPENAI_KEY")
        );
        if std::env::var_os("OPENAI_BASE_URL").is_none() {
            assert_eq!(
                get("OPENAI_BASE_URL").as_deref(),
                Some("http://127.0.0.1:4000/OPENAI_KEY/v1")
            );
        }
    }
}
