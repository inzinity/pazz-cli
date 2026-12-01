//! Keywords, descriptions, hosts and dates kept next to each secret.
use crate::clean;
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

    /// What to tell whoever uses this secret, as variable `var`: exposed, expired, or expiring
    /// within two weeks. Names only.
    pub fn warnings(&self, var: &str) -> Vec<String> {
        let mut out = Vec::new();
        if !self.exposed.is_empty() {
            out.push(format!(
                "{var} was exposed ({}); rotate it and store the new value",
                clean(&self.exposed)
            ));
        }
        if let Some(day) = parse_date(&self.expires) {
            let left = day - today();
            if left < 0 {
                out.push(format!("{var} expired on {}", self.expires));
            } else if left <= 14 {
                out.push(format!("{var} expires on {} ({left} days)", self.expires));
            }
        }
        out
    }

    /// One line's tail for listings: keywords, description, hosts, reach, expiry, exposure.
    pub fn describe(&self) -> String {
        let mut out = String::new();
        if !self.keywords.is_empty() {
            out += &format!("  [{}]", clean(&self.keywords.join(", ")));
        }
        if !self.description.is_empty() {
            out += &format!("  {}", clean(&self.description));
        }
        if !self.hosts.is_empty() {
            out += &format!("  (sent to {})", clean(&self.hosts.join(", ")));
        }
        if !self.reach.is_empty() {
            out += &format!("  (reaches {})", clean(&self.reach.join(", ")));
        }
        if !self.expires.is_empty() {
            out += &format!("  (expires {})", clean(&self.expires));
        }
        if !self.exposed.is_empty() {
            out += &format!("  (EXPOSED: {})", clean(&self.exposed));
        }
        out
    }

    /// Whether the entry at `path` with this metadata matches a search for `query`.
    pub fn matches(&self, path: &str, query: &str) -> bool {
        let q = query.to_lowercase();
        path.to_lowercase().contains(&q)
            || self.description.to_lowercase().contains(&q)
            || self.keywords.iter().any(|k| k.contains(&q))
    }
}

/// Metadata is plaintext in git: never let a secret slip into it.
pub fn check_meta(keywords: &[String], description: Option<&str>, value: Option<&str>) -> Result<()> {
    for t in keywords.iter().map(String::as_str).chain(description) {
        let leaks_value = value.is_some_and(|v| v.len() >= 4 && t.contains(v));
        if leaks_value || looks_secret(t) {
            bail!("keywords and descriptions are stored in plaintext; that text looks like a secret");
        }
    }
    Ok(())
}

/// Descriptions and keywords are stored in plaintext, so refuse anything that looks like a credential.
fn looks_secret(text: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "sk-",
        "ghp_",
        "gho_",
        "github_pat_",
        "xox",
        "AKIA",
        "AIza",
        "eyJ",
        "-----BEGIN",
        "glpat-",
    ];
    text.split_whitespace().any(|w| {
        let w = w.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_');
        let url_creds = w.contains("://") && w.contains('@');
        let known = PREFIXES.iter().any(|p| w.starts_with(p)) && w.len() >= 12;
        let classes = [
            w.chars().any(|c| c.is_ascii_lowercase()),
            w.chars().any(|c| c.is_ascii_uppercase()),
            w.chars().any(|c| c.is_ascii_digit()),
            w.chars().any(|c| !c.is_ascii_alphanumeric()),
        ]
        .iter()
        .filter(|b| **b)
        .count();
        url_creds || known || (w.len() >= 20 && classes >= 3)
    }) || text.contains("://")
        && text.contains('@')
        && text
            .split("://")
            .nth(1)
            .is_some_and(|r| r.split('@').next().is_some_and(|c| c.contains(':')))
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
