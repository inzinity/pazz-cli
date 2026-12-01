//! What the broker asks of the program it runs in. The broker decides who may ask what; the host
//! owns the user's config, the stores and the person's desktop, and carries out what was decided.
use anyhow::Result;
use pazz_core::{Caller, Guarded, Store};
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
    /// Whether `request-access` words are well-formed grants.
    fn check_grants(&self, words: &[String]) -> Result<()>;
    /// Asks the person to grant `project` what the words name; what was granted, for the agent.
    fn request_grants(&self, project: &Path, words: &[String], why: Option<&str>) -> Result<String>;
}

/// One request's view of a vault, through the host's stores and rules.
pub trait Vault {
    fn name(&self) -> &str;
    /// The selected environment; `None` is the shared values only.
    fn env(&self) -> Option<&str>;
    /// Forgets what was read, so what follows reads the store as it is now.
    fn forget(&self);
    fn guarded(&self) -> Guarded<'_, Box<dyn Store + '_>>;
    fn is_protected(&self, env: &str) -> bool;
    /// Refuses a shared entry a protected environment would inherit.
    fn check_shared_write(&self, path: &str) -> Result<()>;
    /// (variable, path) for each secret directly in `scope` and each parent down to `floor`.
    fn scope_entries(&self, scope: &str, floor: &str) -> Result<Vec<(String, String)>>;
    /// (variable, path) for each secret directly in `folder`.
    fn folder_entries(&self, folder: &str) -> Result<Vec<(String, String)>>;
    /// Entries under `prefix`.
    fn names(&self, prefix: &str) -> Vec<String>;
    fn exists(&self, path: &str) -> bool;
    /// A value, or none for an entry the store lists but holds nothing readable.
    fn value(&self, path: &str) -> Result<Option<Zeroizing<String>>>;
    /// Stores a value the agent gave or generated, with its metadata, as `verb`.
    fn store_value(
        &self,
        path: &str,
        value: &str,
        keywords: &[String],
        description: Option<String>,
        verb: &str,
    ) -> Result<()>;
    /// Stores what the person typed; the agent's keywords are never compared with it.
    fn store_requested(&self, path: &str, value: &str, keywords: &[String], description: Option<String>) -> Result<()>;
    fn tag(&self, path: &str, keywords: &[String], description: Option<String>) -> Result<()>;
    fn remove(&self, path: &str) -> Result<()>;
}

pub enum Approval {
    Deny,
    Once,
    Session,
    /// the dialog timed out: the person may be away, which is not a "no"
    NoAnswer,
}

/// What the agent is told when a dialog times out, so it neither reads it as a "no" nor gives up.
pub const NO_ANSWER: &str = "no answer: the dialog closed unanswered after 5 minutes; ask again when the user is back";
