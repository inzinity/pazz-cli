//! Placeholders for host-tagged secrets where Claude Code's own proxy isn't there: Codex sessions,
//! brokers for another account and deployment sidecars. The command gets a random token and a local
//! base URL; `pazz run` tunnels each HTTP connection to the broker, which swaps the token for the
//! real value and sends the request over TLS to the tagged host only. The value never enters the
//! sandbox. No TLS is intercepted: clients reach the API through its base URL.
use crate::broker;
use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const MAX_HEAD: usize = 64 << 10;
const MAX_BODY: u64 = 64 << 20;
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

/// The broker's tokens: each stands for one value and may only be sent to its host. They live as
/// long as the `pazz run` they were issued to.
#[derive(Default)]
pub struct Registry(Mutex<HashMap<String, (Zeroizing<String>, String)>>);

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
        m.insert(token.clone(), (value, host.to_string()));
        Ok(Placeholder {
            var: var.to_string(),
            token,
            host: host.to_string(),
            pg_database,
        })
    }

    /// The value and host a token stands for, by the token itself.
    pub fn lookup(&self, token: &str) -> Option<(Zeroizing<String>, String)> {
        let m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        m.get(token).map(|(v, h)| (v.clone(), h.clone()))
    }

    pub fn revoke(&self, tokens: &[String]) {
        let mut m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        for t in tokens {
            m.remove(t);
        }
    }

    /// The token a request carries: in its target, a header value or its Basic credentials.
    fn find(&self, head: &Head) -> Option<(String, Zeroizing<String>, String)> {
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
            .filter(|(_, (v, _))| !crate::pg::is_url(v))
            .find(|(t, _)| places.iter().any(|p| p.contains(t.as_str())))
            .map(|(t, (v, h))| (t.clone(), v.clone(), h.clone()))
    }
}

/// SDKs that read their API address from a variable, so they use the placeholder untouched.
const BASE_URL_VARS: &[(&str, &str, &str)] = &[
    ("api.openai.com", "OPENAI_BASE_URL", "/v1"),
    ("api.anthropic.com", "ANTHROPIC_BASE_URL", ""),
];

/// Environment for the command: each token, `<VAR>_BASE_URL`, the SDK variable of a known host, and
/// (unless the user has a proxy of their own) the proxy and CA trust variables common clients read.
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
        let proxy = format!("http://127.0.0.1:{port}");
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

/// What `pazz run` serves its command for placeholders: the base-URL port, which is also an
/// HTTPS proxy, and the CA bundle that makes the command trust this run's own CA for tagged hosts.
pub struct Local {
    pub port: u16,
    pub bundle: Option<tempfile::TempDir>,
}

/// Client side (`pazz run` with `PAZZ_BROKER`): a local port whose connections are tunnelled to
/// the broker. Lives as long as this process.
pub fn listen(sock: &Path, ph: &[Placeholder]) -> Result<Local> {
    let l = TcpListener::bind("127.0.0.1:0").context("opening a local port for placeholders")?;
    let port = l.local_addr()?.port();
    // a proxy of the user's own (a corporate one) stays in charge; then only base URLs work
    let own_proxy = ["HTTPS_PROXY", "https_proxy"]
        .iter()
        .any(|v| std::env::var_os(v).is_some());
    let (mitm, bundle) = if own_proxy {
        (None, None)
    } else {
        let (m, dir) = Mitm::new(ph)?;
        (Some(Arc::new(m)), Some(dir))
    };
    let sock = sock.to_path_buf();
    std::thread::spawn(move || {
        for conn in l.incoming() {
            let Ok(conn) = conn else {
                // out of file descriptors, say: wait rather than spin
                std::thread::sleep(Duration::from_millis(50));
                continue;
            };
            // a token can show up in another user's `ps`; only this user's processes may use it
            if !same_user(&conn) {
                continue;
            }
            let Some(slot) = Slot::take(&LOCAL) else {
                continue;
            };
            let (sock, mitm) = (sock.clone(), mitm.clone());
            std::thread::spawn(move || {
                let _slot = slot;
                if let Err(e) = tunnel(conn, &sock, mitm.as_deref()) {
                    eprintln!("[pazz] placeholder request failed: {e:#}");
                }
            });
        }
    });
    Ok(Local { port, bundle })
}

/// This run's own CA, for the tagged hosts only: the command's HTTPS to them is opened here, inside
/// the run, so the request can go to the broker; everything else passes through untouched. The
/// CA's key never leaves this process, and the command trusts it only through the variables
/// `pazz run` sets for it.
struct Mitm {
    issuer: rcgen::Issuer<'static, rcgen::KeyPair>,
    hosts: HashMap<String, String>,
}

impl Mitm {
    fn new(ph: &[Placeholder]) -> Result<(Mitm, tempfile::TempDir)> {
        let key = rcgen::KeyPair::generate()?;
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new())?;
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "pazz run (this run only)");
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::DigitalSignature,
        ];
        let ca = params.self_signed(&key)?;
        // the system's roots plus this CA, so other hosts still verify as usual
        let system = [
            "/etc/ssl/cert.pem",
            "/etc/ssl/certs/ca-certificates.crt",
            "/etc/pki/tls/certs/ca-bundle.crt",
        ]
        .iter()
        .find_map(|f| std::fs::read_to_string(f).ok())
        .unwrap_or_default();
        let dir = tempfile::Builder::new().prefix("pazz-run-").tempdir()?;
        crate::store::write_private(&dir.path().join("ca.pem"), format!("{system}\n{}", ca.pem()).as_bytes())?;
        let mut hosts = HashMap::new();
        for p in ph.iter().filter(|p| p.pg_database.is_none()) {
            hosts.entry(p.host.clone()).or_insert_with(|| p.var.clone());
        }
        Ok((
            Mitm {
                issuer: rcgen::Issuer::new(params, key),
                hosts,
            },
            dir,
        ))
    }

    fn server_config(&self, host: &str) -> Result<Arc<rustls::ServerConfig>> {
        let key = rcgen::KeyPair::generate()?;
        let mut params = rcgen::CertificateParams::new(vec![host.to_string()])?;
        params.distinguished_name.push(rcgen::DnType::CommonName, host);
        // strict verifiers (Python 3.13 and later) require it
        params.use_authority_key_identifier_extension = true;
        let cert = params.signed_by(&key, &self.issuer)?;
        let der = rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into());
        let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(vec![cert.der().clone()], der)?;
        Ok(Arc::new(cfg))
    }
}

/// Linux names the owner of each TCP socket in /proc/net/tcp: the peer's end of this connection
/// must belong to this uid. Other systems have no such table; there the token alone decides.
fn same_user(conn: &TcpStream) -> bool {
    if !cfg!(target_os = "linux") {
        return true;
    }
    let (Ok(peer), Ok(me)) = (conn.peer_addr(), conn.local_addr()) else {
        return false;
    };
    let want = format!(":{:04X}", peer.port());
    let them = format!(":{:04X}", me.port());
    let uid = unsafe { libc::getuid() }.to_string();
    std::fs::read_to_string("/proc/net/tcp").is_ok_and(|t| {
        t.lines().skip(1).any(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            f.len() > 7 && f[1].ends_with(&want) && f[2].ends_with(&them) && f[7] == uid
        })
    })
}

/// The broker's side of one placeholder request, accepted and ready for the HTTP bytes.
fn open_broker(sock: &Path, op: &str) -> Result<UnixStream> {
    let mut b = UnixStream::connect(sock)?;
    let req = broker::Req {
        op: op.into(),
        cwd: std::env::current_dir()?,
        ..Default::default()
    };
    b.write_all((serde_json::to_string(&req)? + "\n").as_bytes())?;
    // nothing more is sent until the broker has accepted, so it reads exactly one line
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    while b.read(&mut byte)? == 1 && byte[0] != b'\n' {
        line.push(byte[0]);
        if line.len() > 64 << 10 {
            bail!("broker answer too long");
        }
    }
    let r: broker::Resp = serde_json::from_slice(&line).context("no answer from the pazz broker")?;
    if !r.ok {
        bail!("broker: {}", r.err);
    }
    Ok(b)
}

fn pipe(a: TcpStream, b: impl Read + Write + Send + 'static + TryCloneStream) -> Result<()> {
    let (mut a_in, mut b_out) = (a.try_clone()?, b.try_clone_stream()?);
    let up = std::thread::spawn(move || {
        let _ = std::io::copy(&mut a_in, &mut b_out);
        b_out.shutdown_write();
    });
    let (mut b_in, mut a_out) = (b, a);
    let _ = std::io::copy(&mut b_in, &mut a_out);
    let _ = a_out.shutdown(std::net::Shutdown::Both);
    let _ = up.join();
    Ok(())
}

trait TryCloneStream: Sized {
    fn try_clone_stream(&self) -> std::io::Result<Self>;
    fn shutdown_write(&self);
}

impl TryCloneStream for UnixStream {
    fn try_clone_stream(&self) -> std::io::Result<Self> {
        self.try_clone()
    }
    fn shutdown_write(&self) {
        let _ = self.shutdown(std::net::Shutdown::Write);
    }
}

impl TryCloneStream for TcpStream {
    fn try_clone_stream(&self) -> std::io::Result<Self> {
        self.try_clone()
    }
    fn shutdown_write(&self) {
        let _ = self.shutdown(std::net::Shutdown::Write);
    }
}

fn tunnel(mut tcp: TcpStream, sock: &Path, mitm: Option<&Mitm>) -> Result<()> {
    tcp.set_read_timeout(Some(Duration::from_secs(30)))?;
    // a Postgres client opens with a binary length, an HTTP one with a method name
    let mut first = [0u8; 1];
    if tcp.peek(&mut first)? == 1 && first[0] == 0 {
        let b = open_broker(sock, "pg")?;
        tcp.set_read_timeout(None)?;
        return pipe(tcp, b);
    }
    let (raw, rest) = read_head_from(&mut tcp)?;
    if let Some(target) = raw.strip_prefix(b"CONNECT ") {
        let target = String::from_utf8_lossy(target.split(|c| *c == b' ').next().unwrap_or_default()).into_owned();
        let (host, port) = target.rsplit_once(':').context("bad CONNECT target")?;
        let port: u16 = port.parse().context("bad CONNECT port")?;
        let Some(m) = mitm else {
            bail!("this run is not a proxy");
        };
        tcp.set_read_timeout(None)?;
        if let (Some(var), 443) = (m.hosts.get(host), port) {
            tcp.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
            return intercept(tcp, rest, sock, m, host, var);
        }
        // not a tagged host: straight through, as if there were no proxy
        let up = tcp_connect(host, port).with_context(|| format!("connecting to {host}"))?;
        tcp.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
        let mut w = &up;
        w.write_all(&rest)?;
        return pipe(tcp, up);
    }
    let mut b = match open_broker(sock, "proxy") {
        Ok(b) => b,
        Err(e) => {
            let msg = format!("pazz: {e:#}\r\n");
            let _ = tcp.write_all(
                format!(
                    "HTTP/1.1 503 Service Unavailable\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{msg}",
                    msg.len()
                )
                .as_bytes(),
            );
            return Err(e);
        }
    };
    b.write_all(&raw)?;
    b.write_all(&rest)?;
    tcp.set_read_timeout(None)?;
    pipe(tcp, b)
}

/// HTTPS to a tagged host, opened with this run's CA and sent to the broker as a base-URL request.
fn intercept(tcp: TcpStream, early: Vec<u8>, sock: &Path, m: &Mitm, host: &str, var: &str) -> Result<()> {
    let mut conn = rustls::ServerConnection::new(m.server_config(host)?)?;
    // a client may send its TLS hello right behind the CONNECT
    let mut early = std::io::Cursor::new(early);
    while (early.position() as usize) < early.get_ref().len() {
        conn.read_tls(&mut early)?;
        conn.process_new_packets()?;
    }
    let mut tls = rustls::StreamOwned::new(conn, tcp);
    tls.sock.set_read_timeout(Some(Duration::from_secs(30)))?;
    let (raw, rest) = read_head_from(&mut tls)?;
    let head = parse_head(&raw)?;
    // the request line points at the base URL; Expect is answered here, before the body is read
    let text = String::from_utf8_lossy(&raw[..raw.len() - 2]).into_owned();
    let mut lines = text.split("\r\n");
    let first = lines.next().unwrap_or("");
    let version = first.rsplit(' ').next().unwrap_or("HTTP/1.1");
    let mut fwd = format!("{} /{var}{} {version}\r\n", head.method, head.target);
    for l in lines.filter(|l| !l.is_empty()) {
        if !l.split(':').next().unwrap_or("").trim().eq_ignore_ascii_case("expect") {
            fwd += &format!("{l}\r\n");
        }
    }
    fwd += "\r\n";
    if !head.get("expect").is_empty() {
        tls.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
    }
    let mut b = open_broker(sock, "proxy")?;
    b.write_all(fwd.as_bytes())?;
    copy_body(&head, &mut std::io::Cursor::new(rest).chain(&mut tls), &mut b)?;
    std::io::copy(&mut b, &mut tls)?;
    tls.conn.send_close_notify();
    let _ = tls.flush();
    Ok(())
}

/// A request head from the command, read whole (the socket's timeout bounds a slow one).
fn read_head_from(r: &mut impl Read) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(i) = find(&buf, b"\r\n\r\n") {
            let rest = buf.split_off(i + 4);
            return Ok((buf, rest));
        }
        if buf.len() > MAX_HEAD {
            bail!("request head too large");
        }
        let n = r.read(&mut chunk)?;
        if n == 0 {
            bail!("connection closed before the request was complete");
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

/// A request head, parsed strictly: anything two HTTP parsers might read differently is refused.
struct Head {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
}

impl Head {
    fn get(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect()
    }
}

fn is_token_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c)
}

fn parse_head(raw: &[u8]) -> Result<Head> {
    let body = raw.strip_suffix(b"\r\n\r\n").context("incomplete request head")?;
    // CR and LF only as CRLF, no other control bytes, nothing outside ASCII
    for (i, &c) in body.iter().enumerate() {
        let ok = match c {
            b'\r' => body.get(i + 1) == Some(&b'\n'),
            b'\n' => i > 0 && body[i - 1] == b'\r',
            b'\t' => true,
            _ => (0x20..0x7f).contains(&c),
        };
        if !ok {
            bail!("malformed request head");
        }
    }
    let text = std::str::from_utf8(body)?;
    let mut lines = text.split("\r\n");
    let mut first = lines.next().unwrap_or("").split(' ');
    let (method, target, version) = (first.next(), first.next(), first.next());
    let (Some(method), Some(target), Some(version), None) = (method, target, version, first.next()) else {
        bail!("malformed request line");
    };
    if method.is_empty() || !method.bytes().all(is_token_char) || method == "CONNECT" {
        bail!("unsupported method");
    }
    if !target.starts_with('/') || target.starts_with("//") || target.contains('#') {
        bail!("not a request for the base URL");
    }
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        bail!("unsupported HTTP version");
    }
    let mut headers = Vec::new();
    for l in lines {
        let (name, v) = l.split_once(':').context("malformed header")?;
        // no folded lines, no space before the colon
        if name.is_empty() || !name.bytes().all(is_token_char) {
            bail!("malformed header name");
        }
        headers.push((name.to_string(), v.trim_matches([' ', '\t']).to_string()));
    }
    let head = Head {
        method: method.to_string(),
        target: target.to_string(),
        headers,
    };
    let (cl, te) = (head.get("content-length"), head.get("transfer-encoding"));
    if cl.len() > 1 || (!cl.is_empty() && !te.is_empty()) {
        bail!("ambiguous request length");
    }
    if !te.is_empty() && (te.len() > 1 || !te[0].eq_ignore_ascii_case("chunked")) {
        bail!("unsupported Transfer-Encoding");
    }
    if cl
        .first()
        .is_some_and(|v| v.is_empty() || !v.bytes().all(|c| c.is_ascii_digit()))
    {
        bail!("bad Content-Length");
    }
    Ok(head)
}

/// Broker side: one HTTP request from the tunnel, sent on with the real value.
pub fn serve(mut conn: UnixStream, reg: &Registry) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(30);
    let (raw, rest) = read_head(&mut conn, deadline)?;
    let head = match parse_head(&raw) {
        Ok(h) => h,
        Err(e) => {
            reply(&mut conn, "400 Bad Request", &format!("pazz: {e}"));
            return Err(e);
        }
    };
    let Some((token, value, host)) = reg.find(&head) else {
        reply(
            &mut conn,
            "401 Unauthorized",
            "pazz: no placeholder from this session in it",
        );
        bail!("request without a placeholder from this session");
    };
    let out = rewrite(&head, &token, &value, &host)?;
    eprintln!("[pazz broker] placeholder sent to {host}");
    if !head.get("expect").is_empty() {
        conn.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
    }
    let mut tls = connect(&host, 443)?;
    tls.write_all(&out)?;
    conn.set_read_timeout(Some(Duration::from_secs(30)))?;
    let mut body = std::io::Cursor::new(rest).chain(&mut conn);
    copy_body(&head, &mut body, &mut tls)?;
    tls.flush()?;
    respond(&mut tls, &mut conn, &value)
}

fn reply(conn: &mut UnixStream, status: &str, msg: &str) {
    let msg = format!("{msg}\r\n");
    let _ = conn.write_all(
        format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{msg}",
            msg.len()
        )
        .as_bytes(),
    );
}

/// The response, with any echo of the value masked. Chunked bodies are de-chunked first, so chunk
/// framing can't split an echo past the mask; compressed bodies, which hide it, are refused.
fn respond(tls: &mut impl Read, conn: &mut UnixStream, value: &str) -> Result<()> {
    let mut m = EchoMask::new(value);
    let mut buf = [0u8; 16 << 10];
    let mut pending = Vec::new();
    // interim answers (100 Continue, 103 Early Hints) come first, each with a head of its own
    let (raw, rest) = loop {
        let mut raw = std::mem::take(&mut pending);
        let end = loop {
            if let Some(i) = find(&raw, b"\r\n\r\n") {
                break i + 4;
            }
            if raw.len() > MAX_HEAD {
                bail!("response head too large");
            }
            let n = read_upstream(tls, &mut buf)?;
            if n == 0 {
                bail!("the host closed the connection without a response");
            }
            raw.extend_from_slice(&buf[..n]);
        };
        let rest = raw.split_off(end);
        if raw.starts_with(b"HTTP/1.1 1") || raw.starts_with(b"HTTP/1.0 1") {
            conn.write_all(&m.push(&raw))?;
            pending = rest;
            continue;
        }
        break (raw, rest);
    };
    let text = String::from_utf8_lossy(&raw).into_owned();
    let mut lines = text.trim_end().split("\r\n");
    let status = lines.next().unwrap_or("");
    let headers: Vec<(String, &str)> = lines
        .map(|l| (l.split(':').next().unwrap_or("").trim().to_ascii_lowercase(), l))
        .collect();
    let value_of = |l: &str| l.split_once(':').map_or("", |x| x.1.trim()).to_ascii_lowercase();
    let chunked = headers
        .iter()
        .any(|(n, l)| n == "transfer-encoding" && value_of(l).contains("chunked"));
    let mut out = format!("{status}\r\n");
    for (name, l) in &headers {
        if name == "content-encoding" && value_of(l) != "identity" {
            reply(
                conn,
                "502 Bad Gateway",
                "pazz: the host sent a compressed response, which could hide the value",
            );
            bail!("compressed response refused");
        }
        // a de-chunked body ends when the connection does
        if name == "transfer-encoding" || (chunked && name == "content-length") || name == "connection" {
            continue;
        }
        out += &format!("{l}\r\n");
    }
    out += "Connection: close\r\n\r\n";
    conn.write_all(&m.push(out.as_bytes()))?;
    let mut body = std::io::Cursor::new(rest).chain(ReadUpstream(tls));
    if chunked {
        loop {
            let line = read_line(&mut body)?;
            let size = chunk_size(&line)?;
            if size == 0 {
                break;
            }
            let mut left = size;
            while left > 0 {
                let want = left.min(buf.len() as u64) as usize;
                let n = body.read(&mut buf[..want])?;
                if n == 0 {
                    bail!("response ended inside a chunk");
                }
                conn.write_all(&m.push(&buf[..n]))?;
                left -= n as u64;
            }
            read_line(&mut body)?;
        }
    } else {
        loop {
            let n = body.read(&mut buf)?;
            if n == 0 {
                break;
            }
            conn.write_all(&m.push(&buf[..n]))?;
        }
    }
    conn.write_all(&m.finish())?;
    Ok(())
}

/// Servers often close TLS without notice once the response is complete.
fn read_upstream(tls: &mut impl Read, buf: &mut [u8]) -> std::io::Result<usize> {
    match tls.read(buf) {
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(0),
        r => r,
    }
}

struct ReadUpstream<'a, R: Read>(&'a mut R);

impl<R: Read> Read for ReadUpstream<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        read_upstream(self.0, buf)
    }
}

/// A plain HTTP/1.1 exchange for the built-in backend client: `base` is `http(s)://host[:port]`.
/// Returns the status and the (de-chunked) body.
pub fn http(
    method: &str,
    base: &str,
    path: &str,
    headers: &[(&str, String)],
    body: Option<&[u8]>,
    ca_file: Option<&Path>,
) -> Result<(u16, Vec<u8>)> {
    let (tls, rest) = match (base.strip_prefix("https://"), base.strip_prefix("http://")) {
        (Some(r), _) => (true, r),
        (None, Some(r)) => (false, r),
        _ => bail!("the address must start with https:// (or http:// for a local dev server)"),
    };
    let (authority, tail) = rest.split_once('/').unwrap_or((rest, ""));
    if !tail.is_empty() || authority.contains(['@', '?', '#']) {
        bail!("the address is scheme, host and port only (https://vault.example.com:8200)");
    }
    // an IPv6 literal is bracketed: [::1]:8200
    let (host, port) = match authority.strip_prefix('[') {
        Some(r) => {
            let (h, p) = r.split_once(']').context("bad address")?;
            let p = p
                .strip_prefix(':')
                .map(str::parse::<u16>)
                .transpose()
                .context("bad port")?;
            (h, p)
        }
        None => match authority.rsplit_once(':') {
            Some((h, p)) => (h, Some(p.parse::<u16>().context("bad port")?)),
            None => (authority, None),
        },
    };
    let port = port.unwrap_or(if tls { 443 } else { 80 });
    if !tls && !["127.0.0.1", "localhost", "::1"].contains(&host) {
        bail!("plain http is only for a dev server on this machine; use https://");
    }
    let mut req =
        format!("{method} {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\nAccept-Encoding: identity\r\n");
    for (k, v) in headers {
        if v.chars().any(char::is_control) {
            bail!("bad header value");
        }
        req += &format!("{k}: {v}\r\n");
    }
    if let Some(b) = body {
        req += &format!("Content-Type: application/json\r\nContent-Length: {}\r\n", b.len());
    }
    req += "\r\n";
    let mut raw = Vec::new();
    let mut send = |s: &mut dyn ReadWrite| -> Result<()> {
        s.write_all(req.as_bytes())?;
        if let Some(b) = body {
            s.write_all(b)?;
        }
        s.flush()?;
        read_upstream_all(s, &mut raw)?;
        Ok(())
    };
    if tls {
        send(&mut connect_with(host, port, ca_file)?)?;
    } else {
        let t = tcp_connect(host, port).with_context(|| format!("connecting to {base}"))?;
        t.set_read_timeout(Some(Duration::from_secs(60)))?;
        send(&mut { t })?;
    }
    let end = find(&raw, b"\r\n\r\n").context("no response")? + 4;
    let head = String::from_utf8_lossy(&raw[..end]).to_ascii_lowercase();
    let status: u16 = head
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .context("bad response")?;
    let mut body = &raw[end..];
    if head.contains("\r\ntransfer-encoding: chunked") {
        let mut out = Vec::new();
        loop {
            let line = read_line(&mut body)?;
            let size = usize::from_str_radix(line.trim().split(';').next().unwrap_or(""), 16).context("bad chunk")?;
            if size == 0 {
                break;
            }
            if body.len() < size {
                bail!("the answer was cut short");
            }
            out.extend_from_slice(&body[..size]);
            body = &body[size..];
            read_line(&mut body)?;
        }
        return Ok((status, out));
    }
    Ok((status, body.to_vec()))
}

trait ReadWrite: Read + Write {}
impl<T: Read + Write> ReadWrite for T {}

/// The whole answer, within a minute however slowly it trickles in.
fn read_upstream_all(s: &mut dyn ReadWrite, out: &mut Vec<u8>) -> std::io::Result<()> {
    let mut buf = [0u8; 16 << 10];
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    loop {
        if std::time::Instant::now() > deadline {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "the store took over a minute to answer",
            ));
        }
        match s.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => {
                out.extend_from_slice(&buf[..n]);
                if out.len() > 64 << 20 {
                    return Ok(());
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e),
        }
    }
}

/// Connects within 10 seconds to the first address `host` resolves to that answers.
pub(crate) fn tcp_connect(host: &str, port: u16) -> Result<TcpStream> {
    use std::net::ToSocketAddrs;
    let mut last = None;
    for a in (host, port).to_socket_addrs()? {
        match TcpStream::connect_timeout(&a, Duration::from_secs(10)) {
            Ok(t) => return Ok(t),
            Err(e) => last = Some(e),
        }
    }
    Err(last.map_or_else(|| anyhow::anyhow!("{host} has no address"), Into::into))
}

fn connect(host: &str, port: u16) -> Result<rustls::StreamOwned<rustls::ClientConnection, TcpStream>> {
    connect_with(host, port, None)
}

/// TLS to `host`, verified against Mozilla's roots plus, for a store with its own CA, the
/// certificates in `ca_file` (PEM).
fn connect_with(
    host: &str,
    port: u16,
    ca_file: Option<&Path>,
) -> Result<rustls::StreamOwned<rustls::ClientConnection, TcpStream>> {
    use rustls::pki_types::pem::PemObject;
    let mut roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(f) = ca_file {
        for c in
            rustls::pki_types::CertificateDer::pem_file_iter(f).with_context(|| format!("reading {}", f.display()))?
        {
            roots.add(c.with_context(|| format!("a certificate in {}", f.display()))?)?;
        }
    }
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from(host.to_string()).context("bad host")?;
    let tcp = tcp_connect(host, port).with_context(|| format!("connecting to {host}"))?;
    tcp.set_read_timeout(Some(Duration::from_secs(120)))?;
    tcp.set_write_timeout(Some(Duration::from_secs(30)))?;
    let conn = rustls::ClientConnection::new(Arc::new(config), name)?;
    Ok(rustls::StreamOwned::new(conn, tcp))
}

/// The head within an overall deadline, so a client dripping bytes can't hold a thread.
fn read_head(conn: &mut UnixStream, deadline: Instant) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(i) = find(&buf, b"\r\n\r\n") {
            let rest = buf.split_off(i + 4);
            return Ok((buf, rest));
        }
        if buf.len() > MAX_HEAD {
            bail!("request head too large");
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            bail!("request head timed out");
        }
        conn.set_read_timeout(Some(left))?;
        let n = conn.read(&mut chunk)?;
        if n == 0 {
            bail!("connection closed before the request was complete");
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

/// The request as the tagged host gets it: the base URL's `/<VAR>` prefix dropped, the token
/// replaced by the value (in header values, Authorization's Basic credentials and the target), one
/// request per connection.
fn rewrite(head: &Head, token: &str, value: &str, host: &str) -> Result<Vec<u8>> {
    if value.chars().any(char::is_control) {
        bail!("this secret contains control characters and can't go in a request header");
    }
    let t = &head.target;
    let path = match t[1..].find(['/', '?']) {
        Some(i) if t.as_bytes()[i + 1] == b'/' => t[i + 1..].to_string(),
        Some(i) => format!("/{}", &t[i + 1..]),
        None => "/".to_string(),
    };
    let path = path.replace(token, &pct(value));
    let mut out = format!("{} {path} HTTP/1.1\r\nHost: {host}\r\n", head.method);
    for (name, v) in &head.headers {
        if [
            "host",
            "connection",
            "proxy-connection",
            "keep-alive",
            "proxy-authorization",
            "accept-encoding",
            "expect",
            "upgrade",
            "te",
            "trailer",
        ]
        .contains(&name.to_ascii_lowercase().as_str())
        {
            continue;
        }
        let v = match v.strip_prefix("Basic ") {
            Some(b) if name.eq_ignore_ascii_case("authorization") => match STANDARD.decode(b.trim()) {
                Ok(dec) => format!(
                    "Basic {}",
                    STANDARD.encode(String::from_utf8_lossy(&dec).replace(token, value))
                ),
                Err(_) => v.clone(),
            },
            _ => v.replace(token, value),
        };
        out += &format!("{name}: {v}\r\n");
    }
    // uncompressed, so an echoed value can be masked; one request, so every request is checked
    out += "Accept-Encoding: identity\r\nConnection: close\r\n\r\n";
    Ok(out.into_bytes())
}

/// Sends exactly the request body: by Content-Length, or chunk by chunk to the last one.
fn copy_body(head: &Head, from: &mut impl Read, to: &mut impl Write) -> Result<()> {
    if !head.get("transfer-encoding").is_empty() {
        let mut total = 0u64;
        loop {
            let line = read_line(from)?;
            to.write_all(line.as_bytes())?;
            let size = chunk_size(&line)?;
            total = total
                .checked_add(size)
                .filter(|t| *t <= MAX_BODY)
                .context("request body too large")?;
            if size == 0 {
                // trailers, then the empty line
                loop {
                    let l = read_line(from)?;
                    to.write_all(l.as_bytes())?;
                    if l == "\r\n" {
                        return Ok(());
                    }
                }
            }
            if std::io::copy(&mut from.take(size), to)? != size {
                bail!("request body ended early");
            }
            if read_line(from)? != "\r\n" {
                bail!("bad chunked body");
            }
            to.write_all(b"\r\n")?;
        }
    }
    let len: u64 = head.get("content-length").first().map_or(Ok(0), |v| v.parse())?;
    if len > MAX_BODY {
        bail!("request body too large");
    }
    if std::io::copy(&mut from.take(len), to)? != len {
        bail!("request body ended early");
    }
    Ok(())
}

/// A chunk-size line: hex digits only, then an optional `;extension`.
fn chunk_size(line: &str) -> Result<u64> {
    let hex = line.trim_end_matches("\r\n").split(';').next().unwrap_or("");
    if hex.is_empty() || hex.len() > 16 || !hex.bytes().all(|c| c.is_ascii_hexdigit()) {
        bail!("bad chunk size");
    }
    Ok(u64::from_str_radix(hex, 16)?)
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

fn pct(s: &str) -> String {
    s.bytes()
        .map(|c| match c {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (c as char).to_string(),
            _ => format!("%{c:02X}"),
        })
        .collect()
}

fn find(h: &[u8], n: &[u8]) -> Option<usize> {
    memchr::memmem::find(h, n)
}

/// Masks the value in a response as it streams, in every form `pazz run` masks (plain, reversed,
/// base64, URL-encoded, hex, JSON-escaped) and as part of any base64 text (Basic credentials), with
/// asterisks of the same length so lengths still hold. Complete copies go first; only a tail that
/// could start one is held for the next read.
struct EchoMask {
    needles: Vec<Vec<u8>>,
    held: Vec<u8>,
}

impl EchoMask {
    fn new(value: &str) -> Self {
        let mut needles = crate::runner::mask_needles(std::iter::once(value));
        // inside longer base64 text the value's encoding depends on where it starts: the part
        // fully determined by the value, for each of the three alignments
        let v = value.as_bytes();
        for k in 0..3usize {
            let mut b = vec![0u8; k];
            b.extend_from_slice(v);
            let enc = base64::engine::general_purpose::STANDARD_NO_PAD.encode(&b);
            let (start, end) = ((k * 8).div_ceil(6), ((k + v.len()) * 8) / 6);
            for e in [enc.as_bytes(), enc.replace('+', "-").replace('/', "_").as_bytes()] {
                if end > start && end - start >= 4 {
                    needles.push(e[start..end].to_vec());
                }
            }
        }
        needles.sort_by_key(|n| std::cmp::Reverse(n.len()));
        needles.dedup();
        Self {
            needles,
            held: Vec::new(),
        }
    }

    fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
        self.held.extend_from_slice(chunk);
        for n in &self.needles {
            let mut i = 0;
            while let Some(j) = find(&self.held[i..], n) {
                self.held[i + j..i + j + n.len()].fill(b'*');
                i += j + n.len();
            }
        }
        let h = &self.held;
        let longest = self.needles.first().map_or(0, Vec::len);
        let keep = (1..longest.min(h.len() + 1))
            .rev()
            .find(|&k| {
                self.needles
                    .iter()
                    .any(|n| n.len() > k && n.starts_with(&h[h.len() - k..]))
            })
            .unwrap_or(0);
        let rest = self.held.split_off(self.held.len() - keep);
        std::mem::replace(&mut self.held, rest)
    }

    fn finish(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.held)
    }
}

#[cfg(test)]
mod tests {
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
        // a database's token is no good as an API key
        let db = reg
            .issue("DB", Zeroizing::new("postgres://u:pw@db.x/app".into()), "db.x")
            .unwrap();
        let as_api = format!("GET / HTTP/1.1\r\nAuthorization: Bearer {}\r\n\r\n", db.token);
        assert!(reg.find(&head(&as_api)).is_none());
        let p = reg
            .issue("API_KEY", Zeroizing::new("real".into()), "api.example.com")
            .unwrap();
        assert!(p.token.starts_with("pazz_") && p.token.len() == 69);
        assert!(
            reg.find(&head("GET / HTTP/1.1\r\nAuthorization: Bearer pazz_00\r\n\r\n"))
                .is_none()
        );
        let h = head(&format!("GET / HTTP/1.1\r\nx-api-key: {}\r\n\r\n", p.token));
        assert_eq!(reg.find(&h).unwrap().2, "api.example.com");
        let basic = format!(
            "GET / HTTP/1.1\r\nAuthorization: Basic {}\r\n\r\n",
            STANDARD.encode(format!("{}:", p.token))
        );
        assert!(reg.find(&head(&basic)).is_some());
        reg.revoke(std::slice::from_ref(&p.token));
        assert!(reg.find(&h).is_none());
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
