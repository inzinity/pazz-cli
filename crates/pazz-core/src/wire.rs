//! The broker's requests and answers, one JSON line each (docs/spec/broker-protocol.md).
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use zeroize::Zeroizing;

/// The broker protocol version this build speaks.
pub const VERSION: u32 = 1;

#[derive(Serialize, Deserialize, Default)]
pub struct Req {
    pub op: String,
    /// The protocol version the client speaks; clients before v1 send none and are answered as v1
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<u32>,
    #[serde(default)]
    pub cwd: PathBuf,
    #[serde(default)]
    pub argv: Vec<String>,
    #[serde(default)]
    pub env: Option<String>,
    /// secret name (relative to the scope) or search pattern
    #[serde(default)]
    pub name: String,
    /// value for `insert`; never sent back
    #[serde(default)]
    pub value: Option<Zeroizing<String>>,
    #[serde(default)]
    pub keywords: Vec<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub length: Option<usize>,
    #[serde(default)]
    pub no_symbols: bool,
    #[serde(default)]
    pub force: bool,
    /// `run --only`: release just these
    #[serde(default)]
    pub only: Vec<String>,
}

#[derive(Serialize, Deserialize, Default)]
pub struct Resp {
    pub ok: bool,
    /// `hello`'s answer: the version this broker speaks
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<u32>,
    /// Why a request failed, for a client to act on; `err` says it to a person
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<Code>,
    #[serde(default)]
    pub err: String,
    #[serde(default)]
    pub env: Vec<(String, Zeroizing<String>)>,
    #[serde(default)]
    pub names: Vec<String>,
    /// Exposed or expiring secrets among those released: names and dates only
    #[serde(default)]
    pub notes: Vec<String>,
    /// Host-tagged secrets as tokens, for `pazz run` to serve through its local port
    #[serde(default)]
    pub placeholders: Vec<Placeholder>,
}

/// A host-tagged secret as it reaches a command: a token that works only at its host.
#[derive(Serialize, Deserialize, Clone)]
pub struct Placeholder {
    pub var: String,
    pub token: String,
    pub host: String,
    /// A Postgres URL: the database the local URL names; the session goes through the broker
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pg_database: Option<String>,
}

/// Why a request failed: a closed set (docs/spec/broker-protocol.md §1.6).
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum Code {
    BadRequest,
    UnsupportedVersion,
    Unsupported,
    Refused,
    NotFound,
    Exists,
    Declined,
    NoAnswer,
    Busy,
    TooLarge,
    /// also how a client reads a code it doesn't know
    #[serde(other)]
    Internal,
}

/// An error with its wire code; an error without one answers `internal`.
#[derive(Debug)]
pub struct Coded(pub Code, pub String);

impl std::fmt::Display for Coded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.1)
    }
}

impl std::error::Error for Coded {}

impl Code {
    /// `e` with this code, its message unchanged.
    pub fn on(self, e: anyhow::Error) -> anyhow::Error {
        Coded(self, format!("{e:#}")).into()
    }

    pub fn of(e: &anyhow::Error) -> Code {
        e.chain()
            .find_map(|c| c.downcast_ref::<Coded>())
            .map_or(Code::Internal, |c| c.0)
    }
}

impl Resp {
    pub fn failed(e: &anyhow::Error) -> Resp {
        Resp {
            ok: false,
            code: Some(Code::of(e)),
            err: format!("{e:#}"),
            ..Default::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Context;

    #[test]
    fn codes_survive_context_and_unknown_or_missing_ones_read_as_internal() {
        let e = Err::<(), _>(anyhow::Error::from(Coded(Code::NotFound, "x not found".into())))
            .context("info")
            .unwrap_err();
        let line = serde_json::to_string(&Resp::failed(&e)).unwrap();
        assert!(
            line.contains(r#""code":"not_found","err":"info: x not found""#),
            "{line}"
        );
        assert_eq!(Code::of(&anyhow::anyhow!("plain")), Code::Internal);
        let r: Resp = serde_json::from_str(r#"{"ok":false,"code":"some_later_code","err":"x"}"#).unwrap();
        assert_eq!(r.code, Some(Code::Internal));
        let r: Resp = serde_json::from_str(r#"{"ok":false,"err":"x"}"#).unwrap();
        assert_eq!(r.code, None);
        // a success carries neither, so it reads exactly as before v1
        assert_eq!(
            serde_json::to_string(&Resp {
                ok: true,
                ..Default::default()
            })
            .unwrap(),
            r#"{"ok":true,"err":"","env":[],"names":[],"notes":[],"placeholders":[]}"#
        );
    }
}
