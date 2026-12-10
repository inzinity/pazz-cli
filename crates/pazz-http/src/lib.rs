//! A small HTTP/1.1 client and TLS connections, for the placeholder gateway, Postgres and the
//! built-in store client. Its own crate so a store client needs none of the placeholder machinery.
use anyhow::{Context, Result, bail};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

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
    let end = memchr::memmem::find(&raw, b"\r\n\r\n").context("no response")? + 4;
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
pub fn tcp_connect(host: &str, port: u16) -> Result<TcpStream> {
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

pub fn connect(host: &str, port: u16) -> Result<rustls::StreamOwned<rustls::ClientConnection, TcpStream>> {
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
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(tls_provider()))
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

/// The TLS provider for every connection pazz makes or serves: aws-lc-rs offers hybrid
/// X25519MLKEM768 key exchange first, so recorded traffic stays safe from a future quantum attack.
pub fn tls_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::aws_lc_rs::default_provider()
}

/// One line of a chunked body, `\r\n` included.
pub fn read_line(from: &mut impl Read) -> Result<String> {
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

#[cfg(test)]
mod tests {
    #[test]
    fn tls_prefers_post_quantum_key_exchange() {
        assert_eq!(
            super::tls_provider().kx_groups[0].name(),
            rustls::NamedGroup::X25519MLKEM768
        );
    }
}
