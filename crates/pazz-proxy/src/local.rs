//! `pazz run`'s side: a loopback port that tunnels placeholder requests to the broker, and for
//! programs that honour `HTTPS_PROXY`, opens connections to tagged hosts with a per-run CA.
use super::gateway::{copy_body, parse_head};
use super::http::tcp_connect;
use super::*;
use pazz_core::Placeholder;

/// What `pazz run` serves its command for placeholders: the base-URL port, which is also an
/// HTTPS proxy, the CA bundle that makes the command trust this run's own CA for tagged hosts, and
/// the proxy's password, which only this run's command gets.
pub struct Local {
    pub port: u16,
    pub bundle: Option<tempfile::TempDir>,
    pub secret: Zeroizing<String>,
}

impl Local {
    /// The command's environment for the port as a whole: unless the user has a proxy of their
    /// own, the proxy and CA trust variables common clients read. Each placeholder's own variables
    /// come from its relay.
    pub fn env(&self) -> Vec<(String, Zeroizing<String>)> {
        let mut out = Vec::new();
        let Some(dir) = &self.bundle else {
            return out;
        };
        let proxy = format!("http://pazz:{}@127.0.0.1:{}", self.secret.as_str(), self.port);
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
        out
    }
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
    // without it the proxy would pass anyone's connections to untagged hosts through: a sandbox
    // that may reach local ports could use it to get around its host allowlist
    let secret = Zeroizing::new(
        (0..32)
            .map(|_| format!("{:02x}", rand::random::<u8>()))
            .collect::<String>(),
    );
    let (mitm, bundle) = if own_proxy {
        (None, None)
    } else {
        let (m, dir) = Mitm::new(ph, &secret)?;
        (Some(Arc::new(m)), Some(dir))
    };
    let sock = sock.to_path_buf();
    let tokens: Arc<Tokens> = Arc::new(Tokens {
        http: ph
            .iter()
            .filter(|p| p.pg_database.is_none())
            .map(|p| p.token.clone())
            .collect(),
        pg: ph.iter().any(|p| p.pg_database.is_some()),
    });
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
            let (sock, mitm, tokens) = (sock.clone(), mitm.clone(), tokens.clone());
            std::thread::spawn(move || {
                let _slot = slot;
                if let Err(e) = tunnel(conn, &sock, mitm.as_deref(), &tokens) {
                    eprintln!("[pazz] placeholder request failed: {e:#}");
                }
            });
        }
    });
    Ok(Local { port, bundle, secret })
}

/// This run's own CA, for the tagged hosts only: the command's HTTPS to them is opened here, inside
/// the run, so the request can go to the broker; everything else passes through untouched. The
/// CA's key never leaves this process, and the command trusts it only through the variables
/// `pazz run` sets for it.
pub(super) struct Mitm {
    issuer: rcgen::Issuer<'static, rcgen::KeyPair>,
    hosts: HashMap<String, String>,
    /// `Proxy-Authorization` every CONNECT must carry
    auth: Zeroizing<String>,
}

impl Mitm {
    fn new(ph: &[Placeholder], secret: &str) -> Result<(Mitm, tempfile::TempDir)> {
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
        let mut pem = tempfile::NamedTempFile::new_in(dir.path())?;
        pem.write_all(format!("{system}\n{}", ca.pem()).as_bytes())?;
        pem.persist(dir.path().join("ca.pem"))?;
        let mut hosts = HashMap::new();
        for p in ph.iter().filter(|p| p.pg_database.is_none()) {
            hosts.entry(p.host.clone()).or_insert_with(|| p.var.clone());
        }
        Ok((
            Mitm {
                issuer: rcgen::Issuer::new(params, key),
                hosts,
                auth: Zeroizing::new(format!("Basic {}", STANDARD.encode(format!("pazz:{secret}")))),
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
pub(super) fn same_user(conn: &TcpStream) -> bool {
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
pub(super) fn open_broker(sock: &Path, op: &str) -> Result<UnixStream> {
    let mut b = UnixStream::connect(sock)?;
    let req = pazz_core::Req {
        op: op.into(),
        version: Some(pazz_core::VERSION),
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
    let r: pazz_core::Resp = serde_json::from_slice(&line).context("no answer from the pazz broker")?;
    if !r.ok {
        bail!("broker: {}", r.err);
    }
    Ok(b)
}

pub(super) fn pipe(a: TcpStream, b: impl Read + Write + Send + 'static + TryCloneStream) -> Result<()> {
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

pub(super) trait TryCloneStream: Sized {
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

/// What this run was issued: a connection that carries none of it never takes a broker's slot.
pub(super) struct Tokens {
    http: Vec<String>,
    pg: bool,
}

impl Tokens {
    fn in_head(&self, raw: &[u8]) -> bool {
        let text = String::from_utf8_lossy(raw);
        let basic: Vec<String> = text
            .split("\r\n")
            .filter_map(|l| l.split_once(':'))
            .filter(|(n, _)| n.trim().eq_ignore_ascii_case("authorization"))
            .filter_map(|(_, v)| {
                v.trim()
                    .strip_prefix("Basic ")
                    .and_then(|b| STANDARD.decode(b.trim()).ok())
            })
            .map(|d| String::from_utf8_lossy(&d).into_owned())
            .collect();
        self.http
            .iter()
            .any(|t| text.contains(t.as_str()) || basic.iter().any(|b| b.contains(t.as_str())))
    }
}

pub(super) fn tunnel(mut tcp: TcpStream, sock: &Path, mitm: Option<&Mitm>, tokens: &Tokens) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(30);
    tcp.set_read_timeout(Some(Duration::from_secs(30)))?;
    // a Postgres client opens with a binary length, an HTTP one with a method name
    let mut first = [0u8; 1];
    if tcp.peek(&mut first)? == 1 && first[0] == 0 {
        if !tokens.pg {
            bail!("this run has no database placeholder");
        }
        let b = open_broker(sock, "pg")?;
        tcp.set_read_timeout(None)?;
        return pipe(tcp, b);
    }
    let (raw, rest) = read_head_from(&mut &tcp, &tcp, deadline)?;
    if let Some(target) = raw.strip_prefix(b"CONNECT ") {
        let target = String::from_utf8_lossy(target.split(|c| *c == b' ').next().unwrap_or_default()).into_owned();
        let (host, port) = target.rsplit_once(':').context("bad CONNECT target")?;
        let port: u16 = port.parse().context("bad CONNECT port")?;
        let Some(m) = mitm else {
            bail!("this run is not a proxy");
        };
        if proxy_auth(&raw) != Some(m.auth.as_bytes()) {
            let _ = tcp.write_all(
                b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"pazz\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
            bail!("a connection without this run's proxy password was refused");
        }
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
    if !tokens.in_head(&raw) {
        let msg = "pazz: no placeholder from this session in it\r\n";
        let _ = tcp.write_all(
            format!(
                "HTTP/1.1 401 Unauthorized\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{msg}",
                msg.len()
            )
            .as_bytes(),
        );
        bail!("request without a placeholder from this run");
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
pub(super) fn intercept(tcp: TcpStream, early: Vec<u8>, sock: &Path, m: &Mitm, host: &str, var: &str) -> Result<()> {
    let mut conn = rustls::ServerConnection::new(m.server_config(host)?)?;
    // a client may send its TLS hello right behind the CONNECT
    let mut early = std::io::Cursor::new(early);
    while (early.position() as usize) < early.get_ref().len() {
        conn.read_tls(&mut early)?;
        conn.process_new_packets()?;
    }
    let raw_tcp = tcp.try_clone()?;
    let mut tls = rustls::StreamOwned::new(conn, tcp);
    let (raw, rest) = read_head_from(&mut tls, &raw_tcp, Instant::now() + Duration::from_secs(30))?;
    raw_tcp.set_read_timeout(Some(Duration::from_secs(30)))?;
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

/// The `Proxy-Authorization` value of a request head.
fn proxy_auth(raw: &[u8]) -> Option<&[u8]> {
    raw.split(|c| *c == b'\n').skip(1).find_map(|line| {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let i = line.iter().position(|c| *c == b':')?;
        line[..i]
            .eq_ignore_ascii_case(b"proxy-authorization")
            .then(|| line[i + 1..].trim_ascii())
    })
}

/// A request head from the command, read whole within an overall deadline: anyone who can reach
/// the port could otherwise hold every slot by dripping bytes.
pub(super) fn read_head_from(r: &mut impl Read, sock: &TcpStream, deadline: Instant) -> Result<(Vec<u8>, Vec<u8>)> {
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
        sock.set_read_timeout(Some(left))?;
        let n = r.read(&mut chunk)?;
        if n == 0 {
            bail!("connection closed before the request was complete");
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_dripped_request_head_times_out_as_a_whole() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (s, _) = l.accept().unwrap();
        std::thread::spawn(move || {
            for _ in 0..40 {
                if c.write_all(b"G").is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        });
        let t = Instant::now();
        let err = read_head_from(&mut &s, &s, t + Duration::from_millis(300)).unwrap_err();
        assert!(t.elapsed() < Duration::from_secs(1), "{err:#}");
    }
}
