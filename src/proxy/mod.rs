//! Placeholders for host-tagged secrets where Claude Code's own proxy isn't there: Codex sessions,
//! brokers for another account and deployment sidecars. The command gets a random token and a local
//! base URL; `pazz run` tunnels each HTTP connection to the broker, which swaps the token for the
//! real value and sends the request over TLS to the tagged host only. The value never enters the
//! sandbox. No TLS is intercepted: clients reach the API through its base URL.
// Windows builds only what a container host passes on: placeholder types and the registry
#![cfg_attr(not(unix), allow(dead_code, unused_imports))]
use crate::broker;
use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};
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

#[cfg(unix)]
mod gateway;
mod http;
#[cfg(unix)]
mod local;

#[cfg(unix)]
use gateway::Head;
#[cfg(unix)]
pub use gateway::serve;
pub(crate) use http::{http, tcp_connect};
#[cfg(unix)]
pub use local::{Local, listen};

pub(super) const MAX_HEAD: usize = 64 << 10;
pub(super) const MAX_BODY: u64 = 64 << 20;
/// Requests a broker serves at once; more wait for the agent to retry.
/// A bounded set of slots, so no kind of connection can use up a process.
pub struct Pool {
    used: AtomicUsize,
    max: usize,
}

impl Pool {
    const fn new(max: usize) -> Pool {
        Pool {
            used: AtomicUsize::new(0),
            max,
        }
    }
}

/// The broker's HTTP placeholder requests; database sessions, which stay open, have their own.
pub static HTTP: Pool = Pool::new(64);
pub static DATABASE: Pool = Pool::new(32);
/// Connections `pazz run`'s own port serves at once.
pub(super) static LOCAL: Pool = Pool::new(256);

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

/// What the command gets for one host-tagged secret.
#[derive(Serialize, Deserialize, Clone)]
pub struct Placeholder {
    pub var: String,
    pub token: String,
    pub host: String,
    /// A Postgres URL: the database the local URL names; the session goes through the broker
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pg_database: Option<String>,
}

/// Who a token was issued to: the uid and, where the kernel names it, the pid of the `pazz run`
/// that asked; its port opens the tunnels from that same process.
pub type Owner = (u32, Option<i32>);

/// The broker's tokens: each stands for one value and may only be sent to its host, by the run it
/// was issued to. They live as long as that `pazz run`.
#[derive(Default)]
pub struct Registry(Mutex<HashMap<String, Issued>>);

/// Value, host, and the run it is for (none until bound).
type Issued = (Zeroizing<String>, String, Option<Owner>);

impl Registry {
    pub fn issue(&self, var: &str, value: Zeroizing<String>, host: &str) -> Result<Placeholder> {
        let token: String = format!(
            "pazz_{}",
            (0..32)
                .map(|_| format!("{:02x}", rand::random::<u8>()))
                .collect::<String>()
        );
        let mut m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        // tokens go when their run ends; this only bounds a flood of runs held open at once
        if m.len() >= 10_000 {
            bail!("too many runs with placeholders at once; try again when some have finished");
        }
        let pg_database = if crate::pg::is_url(&value) {
            Some(crate::pg::parse(&value)?.database)
        } else {
            None
        };
        // unusable until bound to the caller, before it learns the token
        m.insert(token.clone(), (value, host.to_string(), None));
        Ok(Placeholder {
            var: var.to_string(),
            token,
            host: host.to_string(),
            pg_database,
        })
    }

    pub fn bind(&self, tokens: &[String], owner: Owner) {
        let mut m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        for t in tokens {
            if let Some(e) = m.get_mut(t) {
                e.2 = Some(owner);
            }
        }
    }

    /// The value and host a token stands for, by the token itself, for the caller it was issued to.
    pub fn lookup(&self, token: &str, owner: Owner) -> Option<(Zeroizing<String>, String)> {
        let m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        m.get(token)
            .filter(|(_, _, o)| *o == Some(owner))
            .map(|(v, h, _)| (v.clone(), h.clone()))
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
            .filter(|(_, (v, _, o))| !crate::pg::is_url(v) && *o == Some(owner))
            .find(|(t, _)| places.iter().any(|p| p.contains(t.as_str())))
            .map(|(t, (v, h, _))| (t.clone(), v.clone(), h.clone()))
    }
}

/// SDKs that read their API address from a variable, so they use the placeholder untouched.
const BASE_URL_VARS: &[(&str, &str, &str)] = &[
    ("api.openai.com", "OPENAI_BASE_URL", "/v1"),
    ("api.anthropic.com", "ANTHROPIC_BASE_URL", ""),
];

/// Environment for the command: each token, `<VAR>_BASE_URL`, the SDK variable of a known host, and
/// (unless the user has a proxy of their own) the proxy and CA trust variables common clients read.
#[cfg(unix)]
pub fn command_env(ph: &[Placeholder], local: &Local) -> Vec<(String, Zeroizing<String>)> {
    let port = local.port;
    let mut out = Vec::new();
    for p in ph {
        if let Some(db) = &p.pg_database {
            out.push((p.var.clone(), Zeroizing::new(crate::pg::local_url(&p.token, port, db))));
            continue;
        }
        let base = format!("http://127.0.0.1:{port}/{}", p.var);
        out.push((p.var.clone(), Zeroizing::new(p.token.clone())));
        out.push((format!("{}_BASE_URL", p.var), Zeroizing::new(base.clone())));
        for (host, var, suffix) in BASE_URL_VARS {
            if p.host == *host && std::env::var_os(var).is_none() {
                out.push((var.to_string(), Zeroizing::new(format!("{base}{suffix}"))));
            }
        }
    }
    if let Some(dir) = &local.bundle {
        let proxy = format!("http://pazz:{}@127.0.0.1:{port}", local.secret.as_str());
        for v in ["HTTPS_PROXY", "https_proxy"] {
            out.push((v.into(), Zeroizing::new(proxy.clone())));
        }
        // Node's own fetch reads the proxy variables only when asked to
        out.push(("NODE_USE_ENV_PROXY".into(), Zeroizing::new("1".into())));
        // the base URLs themselves go straight to the port
        let no = std::env::var("NO_PROXY")
            .or_else(|_| std::env::var("no_proxy"))
            .unwrap_or_default();
        let no = [no.as_str(), "127.0.0.1,localhost"]
            .iter()
            .filter(|s| !s.is_empty())
            .copied()
            .collect::<Vec<_>>()
            .join(",");
        for v in ["NO_PROXY", "no_proxy"] {
            out.push((v.into(), Zeroizing::new(no.clone())));
        }
        let ca = dir.path().join("ca.pem").display().to_string();
        for v in [
            "SSL_CERT_FILE",
            "CURL_CA_BUNDLE",
            "REQUESTS_CA_BUNDLE",
            "GIT_SSL_CAINFO",
            "NODE_EXTRA_CA_CERTS",
        ] {
            out.push((v.into(), Zeroizing::new(ca.clone())));
        }
    }
    out
}

pub(super) fn read_line(from: &mut impl Read) -> Result<String> {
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

pub(super) fn find(h: &[u8], n: &[u8]) -> Option<usize> {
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

    #[test]
    fn only_tokens_this_broker_issued_are_accepted_until_revoked() {
        let reg = Registry::default();
        let run: Owner = (501, Some(42));
        // a database's token is no good as an API key
        let db = reg
            .issue("DB", Zeroizing::new("postgres://u:pw@db.x/app".into()), "db.x")
            .unwrap();
        reg.bind(std::slice::from_ref(&db.token), run);
        let as_api = format!("GET / HTTP/1.1\r\nAuthorization: Bearer {}\r\n\r\n", db.token);
        assert!(reg.find(&head(&as_api), run).is_none());
        let p = reg
            .issue("API_KEY", Zeroizing::new("real".into()), "api.example.com")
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
        let env = command_env(
            &[Placeholder {
                var: "OPENAI_KEY".into(),
                token: "pazz_t".into(),
                host: "api.openai.com".into(),
                pg_database: None,
            }],
            &Local {
                port: 4000,
                bundle: None,
                secret: Zeroizing::new("s".into()),
            },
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
