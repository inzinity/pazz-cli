//! What one command, or one broker request, works on: the vault, the environment, and what has been
//! read from the store so far. `main` builds one per command and `broker::answer` one per request,
//! and it is passed down to everything that reads or writes the vault. Nothing here is process-wide,
//! so a broker's concurrent requests never see each other's vault, environment or cached values.
use crate::vault::Vault;
use std::sync::Mutex;

pub struct Ctx {
    pub vault: Vault,
    /// The selected environment; `None` is the shared values only.
    pub env: Option<String>,
    /// `--env none` given on purpose: a shared write is what the person asked for.
    pub shared_chosen: bool,
    /// Names, values and metadata read from a backend store; dropped with the context, so a broker
    /// answers each request from the store as it is now.
    pub(crate) backend: Mutex<crate::backend::Cache>,
    /// The vault's verified manifest, once loaded.
    pub(crate) manifest: Mutex<Option<crate::manifest::Manifest>>,
    /// The vault lock held by this context and how deeply it is nested (`store::vault_lock`).
    pub(crate) lock: Mutex<Option<(std::fs::File, usize)>>,
}

impl Ctx {
    pub fn new(vault: Vault, env: Option<String>) -> Ctx {
        crate::vault::prepare(&vault);
        Ctx {
            vault,
            env,
            shared_chosen: false,
            backend: Default::default(),
            manifest: Default::default(),
            lock: Default::default(),
        }
    }

    /// Forgets what was read from the store, so what follows reads it as it is now.
    pub fn forget(&self) {
        *self.backend.lock().unwrap_or_else(|e| e.into_inner()) = Default::default();
        *self.manifest.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}
