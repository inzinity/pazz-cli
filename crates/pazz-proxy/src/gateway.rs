//! The broker's side: one HTTP request from a run, checked strictly, the token swapped for the
//! value, sent over TLS to the tagged host only, and the response masked on its way back.
use super::*;
use pazz_http::{connect, read_line};

/// A request head, parsed strictly: anything two HTTP parsers might read differently is refused.
pub(super) struct Head {
    pub(super) method: String,
    pub(super) target: String,
    pub(super) headers: Vec<(String, String)>,
}

impl Head {
    pub(super) fn get(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect()
    }
}

pub(super) fn is_token_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c)
}

pub(super) fn parse_head(raw: &[u8]) -> Result<Head> {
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
pub fn serve(mut conn: UnixStream, reg: &Registry, owner: Owner) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(30);
    let (raw, rest) = read_head(&mut conn, deadline)?;
    let head = match parse_head(&raw) {
        Ok(h) => h,
        Err(e) => {
            reply(&mut conn, "400 Bad Request", &format!("pazz: {e}"));
            return Err(e);
        }
    };
    let Some((token, value, host)) = reg.find(&head, owner) else {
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
    // each read has 30 seconds, and the whole body a fixed time, so a trickle can't hold a slot
    let mut body = Until {
        inner: std::io::Cursor::new(rest).chain(&mut conn),
        end: Instant::now() + BODY_TIME,
    };
    copy_body(&head, &mut body, &mut tls)?;
    tls.flush()?;
    respond(&mut tls, &mut conn, &value)
}

pub(super) fn reply(conn: &mut impl Write, status: &str, msg: &str) {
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
pub(super) fn respond(tls: &mut impl Read, conn: &mut impl Write, value: &str) -> Result<()> {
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
    let te: Vec<String> = headers
        .iter()
        .filter(|(n, _)| n == "transfer-encoding")
        .map(|(_, l)| value_of(l))
        .collect();
    if te.len() > 1 || te.first().is_some_and(|v| v != "chunked") {
        reply(
            conn,
            "502 Bad Gateway",
            "pazz: the host sent a Transfer-Encoding other than chunked, which could hide the value",
        );
        bail!("Transfer-Encoding other than chunked refused");
    }
    let chunked = !te.is_empty();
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
pub(super) fn read_upstream(tls: &mut impl Read, buf: &mut [u8]) -> std::io::Result<usize> {
    match tls.read(buf) {
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(0),
        r => r,
    }
}

pub(super) struct ReadUpstream<'a, R: Read>(&'a mut R);

impl<R: Read> Read for ReadUpstream<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        read_upstream(self.0, buf)
    }
}

/// The head within an overall deadline, so a client dripping bytes can't hold a thread.
pub(super) fn read_head(conn: &mut UnixStream, deadline: Instant) -> Result<(Vec<u8>, Vec<u8>)> {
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
pub(super) fn rewrite(head: &Head, token: &str, value: &str, host: &str) -> Result<Vec<u8>> {
    if value.chars().any(char::is_control) {
        bail!("this secret contains control characters and can't go in a request header");
    }
    // with someone else's credentials in Authorization, the value placed in a path, query or header
    // would be stored under their account on the same host (a file name, an issue title). Other
    // headers aren't judged by name: APIs send a second, public key there (Supabase's `apikey`)
    if let Some((n, _)) = head
        .headers
        .iter()
        .find(|(n, v)| n.eq_ignore_ascii_case("authorization") && !only_token(v, token))
    {
        bail!("a request that carries a placeholder can't also carry other credentials ({n})");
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

/// The token as the whole credential: bare, after a scheme (`Bearer`, `token`), or as Basic's
/// password, or its username with no password. Never beside another credential in the same value.
fn only_token(v: &str, token: &str) -> bool {
    if v == token {
        return true;
    }
    match v.split_once(' ') {
        Some((scheme, rest)) if scheme.eq_ignore_ascii_case("basic") => STANDARD
            .decode(rest.trim())
            .ok()
            .and_then(|d| String::from_utf8(d).ok())
            .and_then(|d| d.split_once(':').map(|(u, p)| (u.to_string(), p.to_string())))
            .is_some_and(|(u, p)| p == token || (u == token && p.is_empty())),
        // `Token token="…"`, as some APIs write it
        Some((_, rest)) => {
            let rest = rest.trim();
            let rest = rest
                .split_once('=')
                .filter(|(k, _)| k.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_'))
                .map_or(rest, |(_, v)| v);
            rest.trim_matches('"') == token
        }
        None => false,
    }
}

/// Sends exactly the request body: by Content-Length, or chunk by chunk to the last one. Chunk
/// extensions and trailers are dropped, so no byte of framing reaches the host as the client sent it.
pub(super) fn copy_body(head: &Head, from: &mut impl Read, to: &mut impl Write) -> Result<()> {
    if !head.get("transfer-encoding").is_empty() {
        let mut total = 0u64;
        loop {
            let size = chunk_size(&read_line(from)?)?;
            total = total
                .checked_add(size)
                .filter(|t| *t <= MAX_BODY)
                .context("request body too large")?;
            to.write_all(format!("{size:x}\r\n").as_bytes())?;
            if size == 0 {
                let mut trailers = 0;
                loop {
                    let l = read_line(from)?;
                    trailers += l.len();
                    if trailers > MAX_HEAD {
                        bail!("request trailers too large");
                    }
                    if l == "\r\n" {
                        to.write_all(b"\r\n")?;
                        return Ok(());
                    }
                    if l[..l.len() - 2].contains(['\r', '\n']) {
                        bail!("bad chunked body");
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

const BODY_TIME: Duration = Duration::from_secs(300);

/// Reads until `end`, then refuses.
struct Until<R> {
    inner: R,
    end: Instant,
}

impl<R: Read> Read for Until<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if Instant::now() > self.end {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "request body took too long",
            ));
        }
        self.inner.read(buf)
    }
}

/// A chunk-size line: hex digits only, then an optional `;extension`.
pub(super) fn chunk_size(line: &str) -> Result<u64> {
    let hex = line.trim_end_matches("\r\n").split(';').next().unwrap_or("");
    if hex.is_empty() || hex.len() > 16 || !hex.bytes().all(|c| c.is_ascii_hexdigit()) {
        bail!("bad chunk size");
    }
    Ok(u64::from_str_radix(hex, 16)?)
}

pub(super) fn pct(s: &str) -> String {
    s.bytes()
        .map(|c| match c {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (c as char).to_string(),
            _ => format!("%{c:02X}"),
        })
        .collect()
}

/// Masks the value in a response as it streams, in every form `pazz run` masks (plain, reversed,
/// base64, URL-encoded, hex, JSON-escaped) and as part of any base64 text (Basic credentials), with
/// asterisks of the same length so lengths still hold. Complete copies go first; only a tail that
/// could start one is held for the next read.
pub(super) struct EchoMask {
    needles: Vec<Vec<u8>>,
    held: Vec<u8>,
}

impl EchoMask {
    pub(super) fn new(value: &str) -> Self {
        let mut needles = pazz_core::mask_needles(std::iter::once(value));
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

    pub(super) fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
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

    pub(super) fn finish(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.held)
    }
}
