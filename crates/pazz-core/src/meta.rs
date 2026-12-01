//! Keywords, descriptions, hosts and dates kept next to each secret.
use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

/// Never put secret material in it: agents read it to discover secrets.
#[derive(Default, Clone, PartialEq, Debug, Serialize, Deserialize)]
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

/// A host a tagged secret may be sent to or reach: a plain hostname, or `*.` and one.
pub fn check_host(h: &str) -> Result<()> {
    let name = h.strip_prefix("*.").unwrap_or(h);
    if name.is_empty()
        || name.len() > 253
        || !name.contains('.')
        || name.starts_with(['.', '-'])
        || !name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '-')
    {
        bail!(
            "{} is not a hostname (lowercase, like api.example.com or *.example.com)",
            crate::clean(h)
        );
    }
    Ok(())
}

/// Whoever wrote the metadata (another signer, a store's own tools) gets no wider hosts than
/// `pazz tag --host/--reach` accepts.
pub fn check_hosts(m: &Meta) -> Result<()> {
    for h in m.hosts.iter().chain(&m.reach) {
        check_host(h)?;
    }
    Ok(())
}

pub fn split_keywords(raw: &[String]) -> Vec<String> {
    raw.iter()
        .flat_map(|k| k.split(','))
        .map(|k| k.trim().to_lowercase())
        .filter(|k| !k.is_empty())
        .collect()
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_round_trip_and_reject_nonsense() {
        assert_eq!(parse_date("1970-01-01"), Some(0));
        assert_eq!(parse_date("2000-03-01"), Some(11017));
        for d in [0, 59, 60, 11016, 11017, 20406, 47482] {
            assert_eq!(parse_date(&date_string(d)), Some(d), "{}", date_string(d));
        }
        assert_eq!(date_string(20406), "2025-11-14");
        for bad in ["", "2026-13-01", "2026-00-10", "2026-1-1", "soon", "2026-02-32"] {
            assert_eq!(parse_date(bad), None, "{bad}");
        }
    }

    #[test]
    fn keywords_split_trim_lowercase() {
        let raw = vec!["DB, Postgres".to_string(), " prod ".to_string(), ",".to_string()];
        assert_eq!(split_keywords(&raw), vec!["db", "postgres", "prod"]);
    }
}
