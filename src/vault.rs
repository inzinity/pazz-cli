use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub const DEFAULT: &str = "default";

#[derive(Clone)]
pub struct Vault {
    pub name: String,
    pub store: PathBuf,
    pub identity: PathBuf,
    pub pubkey: PathBuf,
    /// Values live in another store, reached through this backend; `store` is then unused.
    pub backend: Option<crate::backend::Backend>,
}

#[derive(Serialize, Deserialize, Default)]
pub struct Config {
    #[serde(default)]
    pub vaults: BTreeMap<String, VaultCfg>,
    #[serde(default)]
    pub bind: Vec<Bind>,
    #[serde(default)]
    pub scope: Vec<ScopeAlias>,
    #[serde(default)]
    pub envdefault: Vec<EnvDefault>,
    /// Environments agents may never use; `None` means the defaults (prod, production, live). One list for every vault.
    #[serde(default)]
    pub protected_envs: Option<Vec<String>>,
    /// What a project's sandboxed sessions may do beyond the defaults (`pazz allow`).
    #[serde(default)]
    pub grant: Vec<Grant>,
}

/// One widening of the sandbox for a directory tree. Lives in the user's config, never in project
/// files: a cloned repo must not be able to grant itself anything.
#[derive(Serialize, Deserialize, Clone, PartialEq)]
pub struct Grant {
    pub path: String,
    /// `host`, `tls-compat` or `local-ports`
    pub kind: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub value: String,
    /// Last day it applies (`YYYY-MM-DD`), or `never`. Empty only in grants made before expiry
    /// existed, until the first run that sees them dates them.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub expires: String,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct EnvDefault {
    pub path: String,
    pub env: String,
}

/// Pins a directory tree to a stable scope name, the same on every machine.
/// Lives in the user's config, never in project files: a cloned repo must not be able to pick its scope.
#[derive(Serialize, Deserialize, Clone)]
pub struct ScopeAlias {
    pub path: String,
    pub name: String,
}

#[derive(Serialize, Deserialize, Default, Clone)]
pub struct VaultCfg {
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend: Option<crate::backend::Backend>,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Bind {
    pub path: String,
    pub vault: String,
}

static CURRENT: Mutex<Option<Vault>> = Mutex::new(None);

pub fn use_vault(v: Vault) {
    // a vault in another store still keeps its sessions' settings and logs here, as a git vault does
    #[cfg(unix)]
    if v.backend.is_some()
        && let Some(d) = v.identity.parent()
        && !d.exists()
    {
        let _ = create_private_dir(d);
    }
    #[cfg(unix)]
    private_dirs(&v);
    *CURRENT.lock().unwrap_or_else(|e| e.into_inner()) = Some(v);
}

/// `create_dir_all`, with every directory it creates 0700 from the start.
pub(crate) fn create_private_dir(d: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(d)
    }
    #[cfg(not(unix))]
    std::fs::create_dir_all(d)
}

/// git checks files out 0644; keep every pazz directory 0700 so other users (including a separate agent
/// account) can't read the wrapped key or ciphertext.
#[cfg(unix)]
fn private_dirs(v: &Vault) {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let uid = unsafe { libc::getuid() };
    let mut dirs = vec![v.store.clone(), config_root()];
    dirs.extend(v.identity.parent().map(Path::to_path_buf));
    dirs.extend(
        v.store
            .parent()
            .filter(|p| p.ends_with(".pazz-stores"))
            .map(Path::to_path_buf),
    );
    for d in dirs {
        if let Ok(m) = std::fs::symlink_metadata(&d)
            && m.is_dir()
            && m.uid() == uid
            && m.mode() & 0o077 != 0
        {
            let _ = std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700));
        }
    }
}

/// The selected vault, if a command has selected one yet.
pub fn selected() -> Option<Vault> {
    CURRENT.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

pub fn current() -> Vault {
    CURRENT.lock().unwrap().clone().expect("vault not selected")
}

pub(crate) fn config_root() -> PathBuf {
    dirs::config_dir().unwrap().join("pazz")
}

fn config_path() -> PathBuf {
    config_root().join("config.toml")
}

/// Paths in the config are stored canonical and never resolved again: a project could swap one of
/// its directories for a symlink, and following it would let the project choose which scope,
/// vault or environment applies.
pub fn expand(p: &str) -> PathBuf {
    match p.strip_prefix("~/") {
        Some(rest) => {
            let h = dirs::home_dir().unwrap();
            h.canonicalize().unwrap_or(h).join(rest)
        }
        None => PathBuf::from(p),
    }
}

pub fn validate_name(n: &str) -> Result<()> {
    check_name(n, "vault", 32)
}

/// Names of vaults, environments and deployments: lowercase letters, digits, - and _.
pub fn check_name(n: &str, what: &str, max: usize) -> Result<()> {
    if n.is_empty()
        || n.len() > max
        || !n
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
    {
        bail!("{what} names are lowercase letters, digits, - and _ (max {max})");
    }
    Ok(())
}

pub fn load() -> Result<Config> {
    match std::fs::read_to_string(config_path()) {
        Ok(s) => toml::from_str(&s).context("bad config.toml"),
        Err(_) => Ok(Config::default()),
    }
}

pub fn save(cfg: &Config) -> Result<()> {
    std::fs::create_dir_all(config_root())?;
    crate::store::write_private(&config_path(), toml::to_string_pretty(cfg)?.as_bytes())
}

pub fn build(name: &str, cfg: &VaultCfg) -> Vault {
    let root = config_root();
    let (identity, pubkey) = if name == DEFAULT {
        (root.join("identity.age"), root.join("identity.pub"))
    } else {
        let d = root.join("vaults").join(name);
        (d.join("identity.age"), d.join("identity.pub"))
    };
    let store = match (&cfg.path, name) {
        (Some(p), _) => expand(p),
        (None, DEFAULT) => std::env::var_os("PAZZ_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| dirs::home_dir().unwrap().join(".pazz-store")),
        (None, n) => dirs::home_dir().unwrap().join(".pazz-stores").join(n),
    };
    Vault {
        name: name.into(),
        store,
        identity,
        pubkey,
        backend: cfg.backend.clone(),
    }
}

pub fn all() -> Result<Vec<Vault>> {
    let cfg = load()?;
    if cfg.vaults.is_empty() {
        return Ok(vec![build(DEFAULT, &VaultCfg::default())]);
    }
    Ok(cfg.vaults.iter().map(|(n, c)| build(n, c)).collect())
}

/// Longest alias covering `dir`, as (alias root, scope name).
/// `dir` must already be canonical: it is compared lexically and never re-resolved, so a directory
/// swapped for a symlink mid-request cannot change the answer.
pub fn scope_alias(cfg: &Config, dir: &Path) -> Option<(PathBuf, String)> {
    cfg.scope
        .iter()
        .filter_map(|a| {
            let p = expand(&a.path);
            dir.starts_with(&p).then(|| (p, a.name.clone()))
        })
        .max_by_key(|x| x.0.components().count())
}

pub fn is_multi() -> bool {
    load().map(|c| c.vaults.len() > 1).unwrap_or(false)
}

pub fn by_name(name: &str) -> Result<Vault> {
    all()?
        .into_iter()
        .find(|v| v.name == name)
        .with_context(|| format!("unknown vault {name:?} (see `pazz vault ls`)"))
}

/// Vault bound to `dir` by the user's config; longest matching path wins.
/// Bindings are deliberately not read from files inside projects, so a cloned repo cannot choose a vault.
/// `dir` must already be canonical (see `scope_alias`).
pub fn bound(cfg: &Config, dir: &Path) -> Option<String> {
    cfg.bind
        .iter()
        .filter_map(|b| {
            let p = expand(&b.path);
            dir.starts_with(&p).then(|| (p.components().count(), b.vault.clone()))
        })
        .max_by_key(|x| x.0)
        .map(|x| x.1)
}

/// The project a linked git worktree belongs to, as (worktree root, main project). Git links the two
/// both ways: the worktree's `.git` file names a record under `<main>/.git/worktrees/`, and that
/// record names the worktree's `.git` file back. Only a pair that agrees counts, so a repo can't
/// borrow another project's vault by pointing its own `.git` file there: the other end is inside
/// the project it would borrow, which it doesn't control. `dir` must be canonical.
pub fn linked_worktree(dir: &Path) -> Option<(PathBuf, PathBuf)> {
    let root = dir.ancestors().find(|d| d.join(".git").symlink_metadata().is_ok())?;
    let dotgit = root.join(".git");
    if !dotgit.symlink_metadata().ok()?.is_file() {
        return None;
    }
    let read = |p: &Path| -> Option<String> {
        use std::io::Read;
        let mut s = String::new();
        std::fs::File::open(p).ok()?.take(4096).read_to_string(&mut s).ok()?;
        Some(s)
    };
    let text = read(&dotgit)?;
    let record = root
        .join(text.lines().next()?.strip_prefix("gitdir: ")?.trim())
        .canonicalize()
        .ok()?;
    let worktrees = record.parent()?;
    let common = worktrees.parent()?;
    if worktrees.file_name()? != "worktrees" || common.file_name()? != ".git" {
        return None;
    }
    // git may write the back-pointer relative to the record (worktree.useRelativePaths); resolving
    // it against the cwd would let a look-alike directory at the right depth agree with itself
    let back = record.join(read(&record.join("gitdir"))?.trim()).canonicalize().ok()?;
    if back != dotgit.canonicalize().ok()? {
        return None;
    }
    let main = common.parent()?.canonicalize().ok()?;
    (main != root).then(|| (root.to_path_buf(), main))
}

/// The directory whose vault, scope and default environment apply to `dir`: the main project, for
/// a linked worktree you haven't bound or named yourself; `dir` itself otherwise.
pub fn project_of(dir: &Path) -> PathBuf {
    let Some((wt, main)) = linked_worktree(dir) else {
        return dir.to_path_buf();
    };
    let Ok(cfg) = load() else {
        return dir.to_path_buf();
    };
    // a binding or scope name you set on the worktree itself (or below it) is yours to keep
    let own = |p: &str| {
        let p = expand(p);
        p.starts_with(&wt) && dir.starts_with(&p)
    };
    if cfg.bind.iter().any(|b| own(&b.path)) || cfg.scope.iter().any(|s| own(&s.path)) {
        return dir.to_path_buf();
    }
    dir.strip_prefix(&wt)
        .map(|rel| main.join(rel))
        .unwrap_or_else(|_| dir.to_path_buf())
}

/// `strict`: a terminal is required to pick a vault other than the one bound here.
pub fn resolve(explicit: Option<&str>, strict: bool) -> Result<Vault> {
    resolve_at(explicit, strict, &project_of(&cwd()?))
}

/// The canonical current directory.
pub fn cwd() -> Result<PathBuf> {
    Ok(std::env::current_dir()?.canonicalize()?)
}

pub fn resolve_at(explicit: Option<&str>, strict: bool, dir: &Path) -> Result<Vault> {
    let cfg = load()?;
    if cfg.vaults.is_empty() {
        if explicit.is_some_and(|v| v != DEFAULT) {
            bail!(
                "unknown vault {:?}; create it with `pazz init --vault <name>`",
                explicit.unwrap()
            );
        }
        return Ok(build(DEFAULT, &VaultCfg::default()));
    }
    let here = bound(&cfg, dir);
    let name = match explicit {
        Some(v) => {
            if strict
                && (!std::io::stdin().is_terminal() || crate::guard::agent_session())
                && here.as_deref() != Some(v)
            {
                bail!(
                    "choosing vault {v:?} needs a terminal; this directory is bound to {}",
                    here.as_deref().unwrap_or("no vault")
                );
            }
            v.to_string()
        }
        None => match here {
            Some(b) => b,
            None if cfg.vaults.len() == 1 => cfg.vaults.keys().next().unwrap().clone(),
            None => bail!(
                "no vault bound to this directory; run `pazz bind <vault>` (vaults: {})",
                cfg.vaults.keys().cloned().collect::<Vec<_>>().join(", ")
            ),
        },
    };
    let c = cfg
        .vaults
        .get(&name)
        .with_context(|| format!("unknown vault {name:?} (see `pazz vault ls`)"))?;
    Ok(build(&name, c))
}

/// Register a vault, keeping a pre-existing single-store setup as `default`.
pub fn register(name: &str, vcfg: VaultCfg) -> Result<()> {
    validate_name(name)?;
    let mut cfg = load()?;
    if cfg.vaults.is_empty() && build(DEFAULT, &VaultCfg::default()).identity.exists() {
        cfg.vaults.insert(DEFAULT.into(), VaultCfg::default());
    }
    cfg.vaults.entry(name.into()).or_insert(vcfg);
    save(&cfg)
}
