//! Keywords, descriptions, hosts and dates kept next to each secret.
use super::*;

pub(super) fn meta_bytes(cx: &Ctx, path: &str) -> Result<Vec<u8>> {
    match fs::symlink_metadata(meta_file(cx, path)) {
        Ok(_) => read_capped(cx, &meta_file(cx, path), 64 << 10),
        Err(_) => Ok(Vec::new()),
    }
}

/// Plaintext sidecar (`<name>.meta`) so agents can discover secrets without decrypting.
/// Never put secret material in it.
#[derive(Default, Serialize, Deserialize)]
pub struct Meta {
    #[serde(default)]
    pub keywords: Vec<String>,
    #[serde(default)]
    pub description: String,
    /// Hosts a sandbox proxy may send this secret to (`pazz claude` masks it everywhere else)
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<String>,
    /// Hosts the sandbox may also reach in sessions that mask this secret; no credential goes to them
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reach: Vec<String>,
    /// `YYYY-MM-DD` the credential stops working (set by you; pazz warns ahead of it)
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub expires: String,
    /// Where and when the value was exposed; cleared when a new value is stored
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub exposed: String,
}

impl Meta {
    pub fn is_empty(&self) -> bool {
        self.keywords.is_empty()
            && self.description.is_empty()
            && self.hosts.is_empty()
            && self.reach.is_empty()
            && self.expires.is_empty()
            && self.exposed.is_empty()
    }
}

/// Days since 1970-01-01 of a `YYYY-MM-DD` date.
pub fn parse_date(s: &str) -> Option<i64> {
    let mut it = s.splitn(3, '-').map(|p| p.parse::<i64>().ok());
    let (y, m, d) = (it.next()??, it.next()??, it.next()??);
    if s.len() != 10 || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146097 + doe - 719468)
}

pub fn date_string(days: i64) -> String {
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    format!("{:04}-{m:02}-{d:02}", yoe + era * 400 + i64::from(m <= 2))
}

pub fn today() -> i64 {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    (secs / 86400) as i64
}

/// What to tell whoever uses this secret: exposed, expired, or expiring within two weeks. Names only.
pub fn warnings(cx: &Ctx, path: &str, var: &str) -> Vec<String> {
    let m = read_meta(cx, path);
    let mut out = Vec::new();
    if !m.exposed.is_empty() {
        out.push(format!(
            "{var} was exposed ({}); rotate it and store the new value",
            crate::guard::clean(&m.exposed)
        ));
    }
    if let Some(day) = parse_date(&m.expires) {
        let left = day - today();
        if left < 0 {
            out.push(format!("{var} expired on {}", m.expires));
        } else if left <= 14 {
            out.push(format!("{var} expires on {} ({left} days)", m.expires));
        }
    }
    out
}

/// A new value was stored, so whatever exposure was recorded is over.
pub fn rotated(cx: &Ctx, path: &str) -> Result<()> {
    let mut m = try_read_meta(cx, path)?;
    if !m.exposed.is_empty() {
        m.exposed.clear();
        write_meta(cx, path, &m)?;
    }
    Ok(())
}

pub fn meta_file(cx: &Ctx, path: &str) -> PathBuf {
    store_dir(cx).join(format!("{path}.meta"))
}

/// For display: metadata a store failed to give reads as empty. Never write this back, or decide
/// placeholder-vs-value with it unless the store's metadata was prefetched (which fails closed).
pub fn read_meta(cx: &Ctx, path: &str) -> Meta {
    try_read_meta(cx, path).unwrap_or_default()
}

/// Metadata only counts if the entry's signature covers it; tampered metadata reads as empty. A
/// store that fails to answer, or signed metadata that doesn't parse, is an error: read as empty it
/// would release a host-tagged secret as a value, and written back it would strip its hosts.
pub fn try_read_meta(cx: &Ctx, path: &str) -> Result<Meta> {
    if on_backend(cx) {
        return crate::backend::meta_get(cx, path);
    }
    if verify_entry(cx, path).is_err() {
        return Ok(Meta::default());
    }
    let b = meta_bytes(cx, path)?;
    if b.is_empty() {
        return Ok(Meta::default());
    }
    let m = serde_json::from_slice(&b)
        .with_context(|| format!("the metadata of {} is malformed", crate::guard::clean(path)))?;
    check_hosts(&m)?;
    Ok(m)
}

/// Whoever wrote the metadata (another signer, a store's own tools) gets no wider hosts than
/// `pazz tag --host/--reach` accepts.
pub fn check_hosts(m: &Meta) -> Result<()> {
    for h in m.hosts.iter().chain(&m.reach) {
        crate::ops::check_host(h)?;
    }
    Ok(())
}

pub fn write_meta(cx: &Ctx, path: &str, meta: &Meta) -> Result<()> {
    if on_backend(cx) {
        return crate::backend::meta_put(cx, path, meta);
    }
    let _lock = vault_lock(cx);
    reject_symlinks(cx, &meta_file(cx, path))?;
    let bytes = if meta.is_empty() {
        Vec::new()
    } else {
        serde_json::to_vec_pretty(meta)?
    };
    // re-signing must never vouch for a ciphertext the vault didn't sign: a planted value would
    // become trusted through a metadata change
    let ct = verify_entry(cx, path)?;
    let mut m = manifest::load(cx)?;
    m.entries.insert(path.to_string(), manifest::entry_hash(&ct, &bytes));
    let sealed = manifest::seal(cx, m)?;
    if bytes.is_empty() {
        let _ = fs::remove_file(meta_file(cx, path));
    } else {
        write_private(&meta_file(cx, path), &bytes)?;
    }
    manifest::store_sealed(cx, sealed)
}

pub fn split_keywords(raw: &[String]) -> Vec<String> {
    raw.iter()
        .flat_map(|k| k.split(','))
        .map(|k| k.trim().to_lowercase())
        .filter(|k| !k.is_empty())
        .collect()
}

pub fn matches(cx: &Ctx, path: &str, query: &str) -> bool {
    let q = query.to_lowercase();
    let m = read_meta(cx, path);
    path.to_lowercase().contains(&q)
        || m.description.to_lowercase().contains(&q)
        || m.keywords.iter().any(|k| k.contains(&q))
}
