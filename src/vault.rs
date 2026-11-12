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
}

#[derive(Serialize, Deserialize, Default)]
pub struct Config {
    #[serde(default)]
    pub vaults: BTreeMap<String, VaultCfg>,
    #[serde(default)]
    pub bind: Vec<Bind>,
    #[serde(default)]
    pub scope: Vec<ScopeAlias>,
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
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Bind {
    pub path: String,
    pub vault: String,
}

static CURRENT: Mutex<Option<Vault>> = Mutex::new(None);

pub fn use_vault(v: Vault) {
    *CURRENT.lock().unwrap() = Some(v);
}

pub fn current() -> Vault {
    CURRENT.lock().unwrap().clone().expect("vault not selected")
}

fn config_root() -> PathBuf {
    dirs::config_dir().unwrap().join("pazz")
}

fn config_path() -> PathBuf {
    config_root().join("config.toml")
}

fn expand(p: &str) -> PathBuf {
    match p.strip_prefix("~/") {
        Some(rest) => dirs::home_dir().unwrap().join(rest),
        None => PathBuf::from(p),
    }
}

pub fn validate_name(n: &str) -> Result<()> {
    if n.is_empty()
        || n.len() > 32
        || !n
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
    {
        bail!("vault names are lowercase letters, digits, - and _");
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
pub fn scope_alias(cfg: &Config, dir: &Path) -> Option<(PathBuf, String)> {
    let dir = dir.canonicalize().unwrap_or(dir.to_path_buf());
    cfg.scope
        .iter()
        .filter_map(|a| {
            let p = expand(&a.path);
            let p = p.canonicalize().unwrap_or(p);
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
pub fn bound(cfg: &Config, dir: &Path) -> Option<String> {
    let dir = dir.canonicalize().unwrap_or(dir.to_path_buf());
    cfg.bind
        .iter()
        .filter_map(|b| {
            let p = expand(&b.path);
            let p = p.canonicalize().unwrap_or(p);
            dir.starts_with(&p).then(|| (p.components().count(), b.vault.clone()))
        })
        .max_by_key(|x| x.0)
        .map(|x| x.1)
}

/// `strict`: a terminal is required to pick a vault other than the one bound here.
pub fn resolve(explicit: Option<&str>, strict: bool) -> Result<Vault> {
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
    let here = bound(&cfg, &std::env::current_dir()?);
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
