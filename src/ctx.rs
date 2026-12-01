//! What one command, or one broker request, works on: who it is for, the vault, the environment,
//! and what has been read from the store so far. `main` builds one per command and `broker::answer`
//! one per request, and it is passed down to everything that reads or writes the vault. Nothing
//! here is process-wide, so a broker's concurrent requests never see each other's vault,
//! environment or cached values.
use crate::vault::Vault;
use pazz_core::Caller;
use std::sync::{Mutex, OnceLock};

/// Who runs this process, decided once at its start. A broker's requests carry their own caller.
pub fn caller() -> Caller {
    static CALLER: OnceLock<Caller> = OnceLock::new();
    *CALLER.get_or_init(Caller::direct)
}

pub struct Ctx {
    pub caller: Caller,
    pub vault: Vault,
    /// The selected environment; `None` is the shared values only.
    pub env: Option<String>,
    /// `--env none` given on purpose: a shared write is what the person asked for.
    pub shared_chosen: bool,
    /// Names, values and metadata read from a store other than pazz's own; dropped with the
    /// context, so a broker answers each request from the store as it is now.
    pub(crate) store: Mutex<pazz_core::Cache>,
    /// The vault's verified manifest, once loaded.
    pub(crate) manifest: Mutex<Option<crate::manifest::Manifest>>,
    /// The vault lock held by this context and how deeply it is nested (`store::vault_lock`).
    pub(crate) lock: Mutex<Option<(std::fs::File, usize)>>,
}

impl Ctx {
    /// For this process's own caller.
    pub fn new(vault: Vault, env: Option<String>) -> Ctx {
        Ctx::for_caller(caller(), vault, env)
    }

    pub fn for_caller(caller: Caller, vault: Vault, env: Option<String>) -> Ctx {
        crate::vault::prepare(&vault);
        Ctx {
            caller,
            vault,
            env,
            shared_chosen: false,
            store: Default::default(),
            manifest: Default::default(),
            lock: Default::default(),
        }
    }

    /// Forgets what was read from the store, so what follows reads it as it is now.
    pub fn forget(&self) {
        *self.store.lock().unwrap_or_else(|e| e.into_inner()) = Default::default();
        *self.manifest.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}
