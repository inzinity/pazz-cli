//! What the broker asks of the program it runs in. The core decides who may ask what; the host
//! owns the user's config, the stores and the person's desktop, and carries out what was decided.
use anyhow::Result;
use pazz_core::Caller;
use pazz_core::approval::Approval;
use std::path::Path;
use zeroize::Zeroizing;

pub trait Host: Sync {
    type Vault: Vault;
    /// The vault one request works on, read afresh: `vault` if the broker was started with one,
    /// else the one bound to `dir`; a deployment's own vault whatever is asked.
    fn open(&self, caller: Caller, vault: Option<&str>, dir: &Path, env: Option<String>) -> Result<Self::Vault>;
    /// The scope a canonical directory maps to (the user's scope aliases, else relative to $HOME).
    fn scope_of(&self, dir: &Path) -> String;
    /// A deployment's token still holds for the checkout as it is now (expiry, rollback floor).
    fn still_serving(&self, vault: &Self::Vault) -> Result<()>;
    /// This project's `pazz.toml` settings were reviewed for `env`: a command could send untagged
    /// values wherever they point.
    fn settings_reviewed(&self, dir: &Path, env: Option<&str>) -> Result<()>;
    /// Asks the person for a new secret's value, in a dialog outside the agent's reach.
    fn ask_value(&self, path: &str, description: Option<&str>) -> Result<Zeroizing<String>>;
    /// Asks the person to approve, in a dialog; `session_ok` also offers "for this session".
    fn ask_approval(&self, msg: &str, session_ok: bool) -> Approval;
    /// Asks the person to grant `project` what the words name; what was granted, for the agent.
    fn request_grants(&self, project: &Path, words: &[String], why: Option<&str>) -> Result<String>;
}

/// One request's view of a vault, through the host's stores and rules: what every write needs
/// (`pazz_core::write::Vault`), and what only a broker reads.
pub trait Vault: pazz_core::write::Vault {
    fn name(&self) -> &str;
    /// The selected environment; `None` is the shared values only.
    fn env(&self) -> Option<&str>;
    /// (variable, path) for each secret directly in `folder`.
    fn folder_entries(&self, folder: &str) -> Result<Vec<(String, String)>>;
}
