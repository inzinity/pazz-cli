//! What one command, or one broker request, works on: who it is for, the vault, the environment,
//! and what has been read from the store so far. `main` builds one per command and the broker's
//! host (`broker::Cli`) one per request, and it is passed down to everything that reads or writes the vault. Only
//! `caller()` is process-wide: the direct command's caller, used on paths a broker request never
//! takes (prompts, `pazz set`, `--vault`). So a broker's concurrent requests never see each other's
//! vault, environment, caller or cached values.
use crate::vault::Vault;
use pazz_core::Caller;
use std::sync::{Mutex, OnceLock};

/// Who runs this process, decided once at its start. A broker's requests carry their own caller.
pub fn caller() -> Caller {
    static CALLER: OnceLock<Caller> = OnceLock::new();
    *CALLER.get_or_init(|| Caller::direct(&crate::agents::markers()))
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
    /// The vault as pazz's own git vault: its verified manifest and lock live here.
    pub age: pazz_store_age::AgeGit,
}

impl Ctx {
    /// For this process's own caller.
    pub fn new(vault: Vault, env: Option<String>) -> Ctx {
        Ctx::for_caller(caller(), vault, env)
    }

    pub fn for_caller(caller: Caller, vault: Vault, env: Option<String>) -> Ctx {
        crate::vault::prepare(&vault);
        let state = vault.identity.parent().map(Into::into).unwrap_or_default();
        let keys = Box::new(crate::store::VaultKeys(vault.clone()));
        Ctx {
            age: pazz_store_age::AgeGit::new(&vault.name, vault.store.clone(), state, keys),
            caller,
            vault,
            env,
            shared_chosen: false,
            store: Default::default(),
        }
    }

    /// Forgets what was read from the store, so what follows reads it as it is now.
    pub fn forget(&self) {
        *self.store.lock().unwrap_or_else(|e| e.into_inner()) = Default::default();
        pazz_store_age::manifest::invalidate(&self.age);
    }
}
