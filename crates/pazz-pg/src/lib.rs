//! Placeholders for Postgres: the command gets `postgres://pazz:<token>@127.0.0.1:<port>/db`, and the
//! broker, outside the sandbox, logs in to the real server with the real user and password from
//! the vault, then relays the session. The command never holds the database password.
// Windows builds only the URL parsing a container host's broker uses
#![cfg_attr(not(unix), allow(dead_code, unused_imports))]
use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use pazz_core::Placeholder;
use pazz_proxy::{Owner, Pool, Registry, Relay};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::net::TcpStream;
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const SSL_REQUEST: u32 = 80877103;
const GSS_REQUEST: u32 = 80877104;
const PROTOCOL_3: u32 = 196608;

/// The parts of a Postgres URL pazz needs.
struct Url {
    user: String,
    password: Zeroizing<String>,
    host: String,
    port: u16,
    database: String,
    sslmode: String,
}

pub fn is_url(v: &str) -> bool {
    v.starts_with("postgres://") || v.starts_with("postgresql://")
}

fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = b
            .get(i + 1..i + 3)
            .and_then(|h| std::str::from_utf8(h).ok())
            .and_then(|h| u8::from_str_radix(h, 16).ok());
        match (b[i], hex) {
            (b'%', Some(v)) => {
                out.push(v);
                i += 3;
            }
            (c, _) => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse(v: &str) -> Result<Url> {
    let rest = v
        .strip_prefix("postgres://")
        .or_else(|| v.strip_prefix("postgresql://"))
        .context("not a postgres:// URL")?;
    let (auth_host, path) = rest.split_once('/').unwrap_or((rest, ""));
    let (auth, hostport) = auth_host.rsplit_once('@').context("the URL has no user")?;
    let (user, password) = auth.split_once(':').unwrap_or((auth, ""));
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) => (h, p.parse().context("bad port")?),
        None => (hostport, 5432),
    };
    let (db, query) = path.split_once('?').unwrap_or((path, ""));
    let sslmode = query
        .split('&')
        .find_map(|kv| kv.strip_prefix("sslmode="))
        .unwrap_or("prefer")
        .to_string();
    if host.is_empty() || host.contains(',') {
        bail!("pazz needs one database host in the URL");
    }
    Ok(Url {
        user: pct_decode(user),
        password: Zeroizing::new(pct_decode(password)),
        host: host.trim_matches(['[', ']']).to_string(),
        port,
        database: if db.is_empty() {
            pct_decode(user)
        } else {
            pct_decode(db)
        },
        sslmode,
    })
}

/// What the command gets in place of the real URL.
fn local_url(token: &str, port: u16, database: &str) -> String {
    format!("postgres://pazz:{token}@127.0.0.1:{port}/{database}?sslmode=disable")
}

/// Database sessions the broker relays at once; they stay open, so apart from HTTP requests.
static DATABASE: Pool = Pool::new(32);

/// Postgres URLs: the token is the password the command logs in to `pazz run`'s port with.
pub struct Postgres;

impl Relay for Postgres {
    fn op(&self) -> &'static str {
        "pg"
    }

    fn claims(&self, value: &str) -> bool {
        is_url(value)
    }

    fn value_host(&self, value: &str) -> Result<Option<String>> {
        Ok(Some(parse(value)?.host))
    }

    fn extra(&self, value: &str) -> Result<Option<String>> {
        Ok(Some(parse(value)?.database))
    }

    fn pool(&self) -> &'static Pool {
        &DATABASE
    }

    #[cfg(unix)]
    fn serve(&self, conn: UnixStream, reg: &Registry, owner: Owner) -> Result<()> {
        serve(conn, reg, owner)
    }

    fn command_env(&self, p: &Placeholder, port: u16) -> Vec<(String, Zeroizing<String>)> {
        let db = p.pg_database.as_deref().unwrap_or_default();
        vec![(p.var.clone(), Zeroizing::new(local_url(&p.token, port, db)))]
    }
}

fn read_n(r: &mut (impl Read + ?Sized), n: usize) -> Result<Vec<u8>> {
    if n > 1 << 20 {
        bail!("message too large");
    }
    let mut b = vec![0u8; n];
    r.read_exact(&mut b)?;
    Ok(b)
}

fn read_u32(r: &mut (impl Read + ?Sized)) -> Result<u32> {
    Ok(u32::from_be_bytes(read_n(r, 4)?.try_into().unwrap()))
}

/// A typed message: (type, body).
fn read_msg(r: &mut (impl Read + ?Sized)) -> Result<(u8, Vec<u8>)> {
    let t = read_n(r, 1)?[0];
    let len = read_u32(r)? as usize;
    if len < 4 {
        bail!("bad message length");
    }
    Ok((t, read_n(r, len - 4)?))
}

fn msg(t: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![t];
    v.extend_from_slice(&((body.len() + 4) as u32).to_be_bytes());
    v.extend_from_slice(body);
    v
}

fn auth(code: u32, extra: &[u8]) -> Vec<u8> {
    let mut b = code.to_be_bytes().to_vec();
    b.extend_from_slice(extra);
    msg(b'R', &b)
}

/// An ErrorResponse the client shows as the reason.
fn error(text: &str) -> Vec<u8> {
    let mut b = Vec::new();
    for (k, v) in [(b'S', "FATAL"), (b'V', "FATAL"), (b'C', "28000"), (b'M', text)] {
        b.push(k);
        b.extend_from_slice(v.as_bytes());
        b.push(0);
    }
    b.push(0);
    msg(b'E', &b)
}

fn cstrings(b: &[u8]) -> Vec<String> {
    b.split(|c| *c == 0)
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect()
}

/// The client's startup parameters, after declining TLS (the link to `pazz run` is local).
#[cfg(unix)]
fn client_startup(mut c: &UnixStream, deadline: Instant) -> Result<Vec<(String, String)>> {
    let mut r = Deadline(c, deadline);
    loop {
        let len = read_u32(&mut r)? as usize;
        if !(8..=10_000).contains(&len) {
            bail!("bad startup message");
        }
        let body = read_n(&mut r, len - 4)?;
        let code = u32::from_be_bytes(body[..4].try_into().unwrap());
        match code {
            SSL_REQUEST | GSS_REQUEST => c.write_all(b"N")?,
            PROTOCOL_3 => {
                let s = cstrings(&body[4..]);
                return Ok(s
                    .chunks(2)
                    .filter(|p| p.len() == 2 && !p[0].is_empty())
                    .map(|p| (p[0].clone(), p[1].clone()))
                    .collect());
            }
            _ => bail!("unsupported startup request (cancelling a query through pazz isn't supported)"),
        }
    }
}

/// Reads within an overall deadline: the broker connection is open before any credential is
/// checked, so a client dripping bytes could otherwise hold a slot for as long as it likes.
#[cfg(unix)]
struct Deadline<'a>(&'a UnixStream, Instant);

#[cfg(unix)]
impl Read for Deadline<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let left = self.1.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        self.0.set_read_timeout(Some(left))?;
        let mut s = self.0;
        s.read(buf)
    }
}

trait Stream: Read + Write + Send {
    fn set_timeout(&self, t: Option<Duration>) -> std::io::Result<()>;
}

impl Stream for TcpStream {
    fn set_timeout(&self, t: Option<Duration>) -> std::io::Result<()> {
        self.set_read_timeout(t)
    }
}

impl Stream for rustls::StreamOwned<rustls::ClientConnection, TcpStream> {
    fn set_timeout(&self, t: Option<Duration>) -> std::io::Result<()> {
        self.sock.set_read_timeout(t)
    }
}

/// `sslmode=require` and `prefer` encrypt without checking whose certificate it is, as libpq does;
/// `verify-ca` and `verify-full` check it.
#[derive(Debug)]
struct AnyCert;

impl rustls::client::danger::ServerCertVerifier for AnyCert {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &rustls::pki_types::CertificateDer<'_>,
        d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            m,
            c,
            d,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &rustls::pki_types::CertificateDer<'_>,
        d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            m,
            c,
            d,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn upstream(u: &Url) -> Result<Box<dyn Stream>> {
    let mut tcp = pazz_proxy::tcp_connect(&u.host, u.port).with_context(|| format!("connecting to {}", u.host))?;
    tcp.set_read_timeout(Some(Duration::from_secs(30)))?;
    if u.sslmode == "disable" {
        return Ok(Box::new(tcp));
    }
    let mut req = 8u32.to_be_bytes().to_vec();
    req.extend_from_slice(&SSL_REQUEST.to_be_bytes());
    tcp.write_all(&req)?;
    let answer = read_n(&mut tcp, 1)?[0];
    if answer != b'S' {
        if ["require", "verify-ca", "verify-full"].contains(&u.sslmode.as_str()) {
            bail!("{} doesn't offer TLS, and the URL requires it", u.host);
        }
        return Ok(Box::new(tcp));
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider).with_safe_default_protocol_versions()?;
    let cfg = if u.sslmode.starts_with("verify") {
        let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        builder.with_root_certificates(roots).with_no_client_auth()
    } else {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyCert))
            .with_no_client_auth()
    };
    let name = rustls::pki_types::ServerName::try_from(u.host.clone()).context("bad host")?;
    let conn = rustls::ClientConnection::new(Arc::new(cfg), name)?;
    Ok(Box::new(rustls::StreamOwned::new(conn, tcp)))
}

fn hmac(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let pad = |b: u8| k.iter().map(|x| x ^ b).collect::<Vec<u8>>();
    let inner = Sha256::new().chain_update(pad(0x36)).chain_update(data).finalize();
    Sha256::new()
        .chain_update(pad(0x5c))
        .chain_update(inner)
        .finalize()
        .into()
}

fn pbkdf2(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut s = salt.to_vec();
    s.extend_from_slice(&1u32.to_be_bytes());
    let mut u = hmac(password, &s);
    let mut out = u;
    for _ in 1..iterations {
        u = hmac(password, &u);
        for (o, x) in out.iter_mut().zip(u) {
            *o ^= x;
        }
    }
    out
}

/// SCRAM-SHA-256 (RFC 7677): the client's final message for this server-first, and the server
/// signature to expect back.
fn scram_final(password: &str, client_first_bare: &str, server_first: &str, nonce: &str) -> Result<(String, String)> {
    let field = |k: &str| {
        server_first
            .split(',')
            .find_map(|p| p.strip_prefix(&format!("{k}=")))
            .with_context(|| format!("server sent no {k}"))
    };
    let r = field("r")?;
    if !r.starts_with(nonce) {
        bail!("server nonce doesn't extend ours");
    }
    let salt = STANDARD.decode(field("s")?)?;
    let iterations: u32 = field("i")?.parse()?;
    // fewer would make the proof cheap to guess from, for a server that isn't the real one
    if !(4096..=1_000_000).contains(&iterations) {
        bail!("the server asks for {iterations} SCRAM iterations; pazz needs 4096 to 1000000");
    }
    let salted = pbkdf2(password.as_bytes(), &salt, iterations);
    let client_key = hmac(&salted, b"Client Key");
    let stored = Sha256::digest(client_key);
    let without_proof = format!("c=biws,r={r}");
    let auth_message = format!("{client_first_bare},{server_first},{without_proof}");
    let sig = hmac(&stored, auth_message.as_bytes());
    let proof: Vec<u8> = client_key.iter().zip(sig).map(|(a, b)| a ^ b).collect();
    let server_sig = hmac(&hmac(&salted, b"Server Key"), auth_message.as_bytes());
    Ok((
        format!("{without_proof},p={}", STANDARD.encode(proof)),
        format!("v={}", STANDARD.encode(server_sig)),
    ))
}

/// Logs in to the real server; returns once it has said AuthenticationOk.
fn login(up: &mut dyn Stream, u: &Url, params: &[(String, String)]) -> Result<()> {
    let mut body = PROTOCOL_3.to_be_bytes().to_vec();
    let mut put = |k: &str, v: &str| {
        body.extend_from_slice(k.as_bytes());
        body.push(0);
        body.extend_from_slice(v.as_bytes());
        body.push(0);
    };
    put("user", &u.user);
    put("database", &u.database);
    // the client's own settings (encoding, application name), never who it is or what it reaches
    for (k, v) in params
        .iter()
        .filter(|(k, _)| !["user", "database", "replication"].contains(&k.as_str()))
    {
        put(k, v);
    }
    body.push(0);
    let mut start = ((body.len() + 4) as u32).to_be_bytes().to_vec();
    start.extend_from_slice(&body);
    up.write_all(&start)?;
    let mut scram: Option<(String, String)> = None;
    // once SCRAM starts, the server must prove it knows the password before pazz trusts the session
    let mut proven = true;
    loop {
        let (t, b) = read_msg(up)?;
        if t == b'E' {
            let text = cstrings(&b)
                .into_iter()
                .find_map(|f| f.strip_prefix('M').map(String::from));
            bail!("{}: {}", u.host, pazz_core::clean(&text.unwrap_or_default()));
        }
        if t != b'R' || b.len() < 4 {
            bail!("unexpected message during login");
        }
        let code = u32::from_be_bytes(b[..4].try_into().unwrap());
        match code {
            0 if !proven => bail!("{} accepted the login without proving it knows the password", u.host),
            0 => return Ok(()),
            // the password itself goes only to a server whose certificate was checked
            3 if !u.sslmode.starts_with("verify") => bail!(
                "{} asks for the password in clear; pazz sends it only with sslmode=verify-ca or verify-full (or switch the server to SCRAM-SHA-256)",
                u.host
            ),
            3 => {
                let mut p = u.password.as_bytes().to_vec();
                p.push(0);
                up.write_all(&msg(b'p', &p))?;
            }
            10 => {
                if !cstrings(&b[4..]).iter().any(|m| m == "SCRAM-SHA-256") {
                    bail!("{} offers no SCRAM-SHA-256 login", u.host);
                }
                let nonce = STANDARD.encode((0..18).map(|_| rand::random::<u8>()).collect::<Vec<u8>>());
                let bare = format!("n=,r={nonce}");
                let first = format!("n,,{bare}");
                let mut p = b"SCRAM-SHA-256\0".to_vec();
                p.extend_from_slice(&(first.len() as u32).to_be_bytes());
                p.extend_from_slice(first.as_bytes());
                up.write_all(&msg(b'p', &p))?;
                scram = Some((bare, nonce));
                proven = false;
            }
            11 => {
                let (bare, nonce) = scram.as_ref().context("unexpected SCRAM message")?;
                let server_first = String::from_utf8_lossy(&b[4..]).into_owned();
                let (fin, expect) = scram_final(&u.password, bare, &server_first, nonce)?;
                up.write_all(&msg(b'p', fin.as_bytes()))?;
                scram = Some((expect, String::new()));
            }
            12 => {
                let (expect, _) = scram.as_ref().context("unexpected SCRAM message")?;
                // the server proves it knows the password too
                if String::from_utf8_lossy(&b[4..]) != *expect {
                    bail!("{} failed to prove its identity during login", u.host);
                }
                proven = true;
            }
            5 => bail!("{} uses MD5 passwords; switch it to SCRAM-SHA-256", u.host),
            c => bail!("{} asks for a login method pazz doesn't speak ({c})", u.host),
        }
    }
}

/// Broker side: one Postgres connection from `pazz run`'s port.
#[cfg(unix)]
fn serve(mut c: UnixStream, reg: &Registry, owner: Owner) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(30);
    let params = client_startup(&c, deadline)?;
    // the placeholder is the client's password
    c.write_all(&auth(3, &[]))?;
    let (t, b) = read_msg(&mut Deadline(&c, deadline))?;
    let token = cstrings(&b).into_iter().next().unwrap_or_default();
    let found = (t == b'p').then(|| reg.lookup(&token, owner)).flatten();
    let Some((value, host)) = found else {
        let _ = c.write_all(&error("pazz: no placeholder from this session"));
        bail!("database login without a placeholder from this session");
    };
    if !is_url(&value) {
        let _ = c.write_all(&error("pazz: no placeholder from this session"));
        bail!("an API key's token used for a database");
    }
    let u = parse(&value)?;
    if u.host != host {
        let _ = c.write_all(&error("pazz: this placeholder is for another host"));
        bail!("tagged host and URL host differ");
    }
    let mut up = match upstream(&u).and_then(|mut up| login(up.as_mut(), &u, &params).map(|_| up)) {
        Ok(up) => up,
        Err(e) => {
            let _ = c.write_all(&error(&format!("pazz: {e:#}")));
            return Err(e);
        }
    };
    eprintln!("[pazz broker] database session to {host}");
    c.write_all(&auth(0, &[]))?;
    // the session ends with the run its placeholder was issued to
    relay(c, up.as_mut(), || reg.lookup(&token, owner).is_some())
}

/// Both directions over one thread: the upstream may be TLS, which can't be split between two.
#[cfg(unix)]
fn relay(mut c: UnixStream, up: &mut dyn Stream, live: impl Fn() -> bool) -> Result<()> {
    let tick = Some(Duration::from_millis(10));
    c.set_read_timeout(tick)?;
    up.set_timeout(tick)?;
    let waiting =
        |e: &std::io::Error| matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut);
    let mut buf = [0u8; 32 << 10];
    let mut checked = std::time::Instant::now();
    loop {
        if checked.elapsed() > Duration::from_secs(1) {
            if !live() {
                let _ = c.write_all(&error("pazz: the run this database session belonged to has ended"));
                return Ok(());
            }
            checked = std::time::Instant::now();
        }
        match c.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => {
                up.write_all(&buf[..n])?;
                up.flush()?;
            }
            Err(e) if waiting(&e) => {}
            Err(e) => return Err(e.into()),
        }
        match up.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => c.write_all(&buf[..n])?,
            Err(e) if waiting(&e) => {}
            Err(e) => return Err(e.into()),
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn a_dripped_startup_times_out_as_a_whole() {
        let (mut c, s) = UnixStream::pair().unwrap();
        std::thread::spawn(move || {
            for _ in 0..40 {
                if c.write_all(&[0]).is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        });
        let t = Instant::now();
        let err = client_startup(&s, t + Duration::from_millis(300)).unwrap_err();
        assert!(t.elapsed() < Duration::from_secs(1), "{err:#}");
    }

    #[test]
    fn scram_matches_the_rfc_7677_example() {
        let (fin, server) = scram_final(
            "pencil",
            "n=user,r=rOprNGfwEbeRWgbNEkqO",
            "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096",
            "rOprNGfwEbeRWgbNEkqO",
        )
        .unwrap();
        assert_eq!(
            fin,
            "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ="
        );
        assert_eq!(server, "v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=");
        assert!(
            scram_final("p", "n=,r=abc", "r=xyz,s=AAAA,i=4096", "abc").is_err(),
            "nonce must extend ours"
        );
        // a fake server asking for few iterations would get a cheap proof to guess from
        assert!(scram_final("p", "n=,r=abc", "r=abcd,s=AAAA,i=1", "abc").is_err());
    }

    #[test]
    fn urls_are_parsed_with_their_tls_mode() {
        let u = parse("postgres://app%40x:p%2Fw@db.internal:6543/shop?sslmode=require").unwrap();
        assert_eq!((u.user.as_str(), u.password.as_str()), ("app@x", "p/w"));
        assert_eq!(
            (u.host.as_str(), u.port, u.database.as_str(), u.sslmode.as_str()),
            ("db.internal", 6543, "shop", "require")
        );
        let u = parse("postgresql://me@localhost/").unwrap();
        assert_eq!(
            (u.port, u.database.as_str(), u.sslmode.as_str()),
            (5432, "me", "prefer")
        );
        assert!(parse("postgres://a@h1,h2/db").is_err());
    }
}
