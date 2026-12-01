//! The broker's requests and answers, one JSON line each (docs/spec/broker-protocol.md).
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use zeroize::Zeroizing;

#[derive(Serialize, Deserialize, Default)]
pub struct Req {
    pub op: String,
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
