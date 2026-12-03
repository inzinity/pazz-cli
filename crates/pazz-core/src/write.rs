//! Changing entries (core-policy §4.3, §4.7): one function per write (`insert`, `generate`,
//! `request`, `tag`, `rm`), called by a command run directly and by a broker alike. Each path first
//! resolves the name within its caller's reach (`ops::scoped`; a broker's names are relative to the
//! request's scope); every check after that is here, and the store changes only through `Vault`.
use crate::approval::{Approval, Approvals};
use crate::{Caller, Code, Coded, Guarded, Store, check_meta, clean, env_name, envs, random_value};
use anyhow::{Result, bail};
use zeroize::Zeroizing;

/// One command's or request's view of a vault: what a write reads and changes.
pub trait Vault {
    fn guarded(&self) -> Guarded<'_, Box<dyn Store + '_>>;
    /// Protected environment names: the user's and the vault's own.
    fn protected(&self) -> Result<Vec<String>>;
    /// (variable, path) for each secret directly in `scope` and each parent down to `floor`.
    fn scope_entries(&self, scope: &str, floor: &str) -> Result<Vec<(String, String)>>;
    /// Whether an entry is there, even one the store doesn't list (an unsigned file in a git vault).
    fn exists(&self, path: &str) -> Result<bool>;
    fn is_dir(&self, path: &str) -> Result<bool>;
    /// Forgets what was read, so what follows reads the store as it is now.
    fn forget(&self);
    /// Stores a value with its metadata, as `verb`. The keywords and description are not compared
    /// with the value here: a value the person typed must not be probed by the agent's keywords.
    fn write(
        &self,
        path: &str,
        value: &str,
        keywords: &[String],
        description: Option<String>,
        verb: &str,
    ) -> Result<()>;
    fn tag(&self, path: &str, keywords: &[String], description: Option<String>) -> Result<()>;
    fn remove(&self, path: &str) -> Result<()>;
    /// Removes every entry below `path`.
    fn remove_dir(&self, path: &str) -> Result<()>;
}

/// A yes/no question at the person's own terminal.
pub type Confirm<'a> = &'a dyn Fn(&str) -> Result<bool>;

/// Where a write comes from, and so who is asked what.
pub enum Via<'a> {
    /// A command run directly. `confirm` asks a person's command before a shared or existing
    /// entry is replaced (an agent's never); `shared_chosen`: they said `--env none`, so a shared
    /// entry is what they want.
    Direct { confirm: Confirm<'a>, shared_chosen: bool },
    /// A broker's request, asked with that broker's `approvals`; `opened`: it lands in a protected
    /// environment a person opened for the broker.
    Broker {
        approvals: &'a Approvals,
        opened: Option<Opened<'a>>,
    },
}

/// A protected environment opened to a broker (`--allow-protected`): a new entry in it is approved
/// on its own, and must override nothing.
pub struct Opened<'a> {
    /// The request's scope, and the name it gave relative to it.
    pub scope: &'a str,
    pub name: &'a str,
    /// The broker asks the person at all.
    pub asks: bool,
    /// Asks the person to add the entry at the path given.
    pub ask: &'a dyn Fn(&str) -> Result<Approval>,
}

/// A new value for an entry.
pub struct Put<'a> {
    pub caller: Caller,
    pub path: &'a str,
    /// Replace an existing entry (`-f`).
    pub force: bool,
    pub keywords: &'a [String],
    pub description: Option<String>,
}

fn coded(code: Code, msg: String) -> anyhow::Error {
    Coded(code, msg).into()
}

/// Shared values reach every environment that doesn't override them, protected ones included, so
/// a shared entry a protected environment inherits is refused to every agent: it could switch off
/// TLS checks or redirect an API for prod runs. A person is asked with `confirm`, where given.
pub fn check_shared(caller: Caller, v: &impl Vault, path: &str, confirm: Option<Confirm>) -> Result<()> {
    if caller.is_agent() {
        return envs::check_shared_write(path, &v.protected()?, || v.guarded().names())
            .map_err(|e| Code::Refused.on(e));
    }
    let Some(confirm) = confirm else { return Ok(()) };
    let Some(e) = envs::protected_heir(path, &v.protected()?, || v.guarded().names())? else {
        return Ok(());
    };
    // a credential that can reach production belongs in that environment
    if !confirm(&format!(
        "{} is shared: agents and every environment, {e} included, will use it. A credential that can reach {e} belongs in @{e} (--env {e}). Store it shared?",
        clean(path)
    ))? {
        bail!(
            "not stored: {} would be shared with agents and every environment; use --env <env> for one environment, or --env none to store it shared",
            clean(path)
        );
    }
    Ok(())
}

/// Who is asked before a shared entry is written: a person's direct command, unless they chose
/// shared values.
fn shared_confirm<'a>(via: &Via<'a>) -> Option<Confirm<'a>> {
    match via {
        Via::Direct {
            confirm,
            shared_chosen: false,
        } => Some(*confirm),
        _ => None,
    }
}

/// Before a new value: a shared entry's heirs, and an existing entry replaced only with `-f` or a
/// person's yes (`keep`: the write keeps what is there, so nothing is replaced). Whether it exists.
fn check_new(v: &impl Vault, via: &Via, put: &Put, keep: bool) -> Result<bool> {
    check_shared(put.caller, v, put.path, shared_confirm(via))?;
    let exists = v.exists(put.path)?;
    if !exists || put.force || keep {
        return Ok(exists);
    }
    match via {
        Via::Direct { confirm, .. }
            if !put.caller.is_agent() && confirm(&format!("{} exists, overwrite?", put.path))? =>
        {
            Ok(exists)
        }
        Via::Direct { .. } => bail!("not overwritten (use -f)"),
        Via::Broker { .. } => Err(coded(
            Code::Exists,
            format!("{} exists (use -f to overwrite)", clean(put.path)),
        )),
    }
}

/// A new entry in an opened protected environment: approved on its own, and free before and after
/// the question, since other requests run while it is open.
fn approve_opened(v: &impl Vault, via: &Via, path: &str) -> Result<()> {
    let Via::Broker {
        approvals,
        opened: Some(o),
    } = via
    else {
        return Ok(());
    };
    still_free(v, o.scope, o.name, path)?;
    let yes = approvals.approve_new(o.asks, || {
        let a = (o.ask)(path);
        v.forget();
        a
    })?;
    if !yes {
        return Err(coded(Code::Declined, "the user declined".into()));
    }
    still_free(v, o.scope, o.name, path)
}

/// A new entry in a protected environment adds a variable, never replaces one: its name must be
/// free, and so must the variable it becomes wherever it would be run, since a new `database-url`
/// would override `DATABASE_URL`, and a new `@prod` entry the shared or parent value prod used
/// until then.
fn still_free(v: &impl Vault, scope: &str, name: &str, path: &str) -> Result<()> {
    if v.exists(path)? || v.guarded().taken(path)? {
        return Err(coded(Code::Exists, format!("{} exists; nothing replaced", clean(path))));
    }
    let (sub, leaf) = name.trim_end_matches('/').rsplit_once('/').unwrap_or(("", name));
    let at = [scope, sub]
        .iter()
        .filter(|p| !p.is_empty())
        .copied()
        .collect::<Vec<_>>()
        .join("/");
    let var = env_name(leaf);
    if let Some((_, used)) = v.scope_entries(&at, "")?.into_iter().find(|(k, _)| *k == var) {
        return Err(coded(
            Code::Refused,
            format!(
                "{} would override {var}, which runs here already use from {}; nothing replaced",
                clean(path),
                clean(&used)
            ),
        ));
    }
    Ok(())
}

/// Stores `value()`, which the caller knows, so the metadata must not contain it. The value is
/// read only once the entry may be written. Returns it.
pub fn insert(
    v: &impl Vault,
    via: &Via,
    put: Put,
    value: impl FnOnce() -> Result<Zeroizing<String>>,
) -> Result<Zeroizing<String>> {
    check_new(v, via, &put, false)?;
    let value = value()?;
    check_meta(put.keywords, put.description.as_deref(), Some(value.as_str())).map_err(|e| Code::BadRequest.on(e))?;
    approve_opened(v, via, put.path)?;
    v.write(put.path, &value, put.keywords, put.description, "add")?;
    Ok(value)
}

/// Stores a new random value of `len` characters; `in_place` keeps the lines after the first of
/// an existing entry. Returns the value.
pub fn generate(
    v: &impl Vault,
    via: &Via,
    put: Put,
    len: usize,
    no_symbols: bool,
    in_place: bool,
) -> Result<Zeroizing<String>> {
    if !(1..=1024).contains(&len) {
        return Err(coded(Code::BadRequest, "length must be between 1 and 1024".into()));
    }
    let exists = check_new(v, via, &put, in_place)?;
    let pw = random_value(len, no_symbols);
    let content = if in_place && exists {
        let old = v.guarded().get(put.path)?;
        let old = Zeroizing::new(String::from_utf8_lossy(&old).to_string());
        let rest = old.split_once('\n').map(|x| x.1).unwrap_or("");
        Zeroizing::new(format!("{}\n{rest}", *pw))
    } else {
        pw.clone()
    };
    check_meta(put.keywords, put.description.as_deref(), Some(pw.as_str())).map_err(|e| Code::BadRequest.on(e))?;
    approve_opened(v, via, put.path)?;
    v.write(put.path, &content, put.keywords, put.description, "generate")?;
    Ok(pw)
}

/// Asks the person for the value (`ask_value`, a dialog outside the agent's reach) and stores what
/// they type. The agent chose the keywords and description, so they are checked before the dialog
/// and never compared with the value: an answer that depended on the value would let the agent
/// test guesses of it. In an opened protected environment the dialog is the approval.
pub fn request(
    v: &impl Vault,
    via: &Via,
    put: Put,
    ask_value: impl FnOnce() -> Result<Zeroizing<String>>,
) -> Result<()> {
    check_shared(put.caller, v, put.path, shared_confirm(via))?;
    if v.exists(put.path)? && !put.force {
        return Err(coded(
            Code::Exists,
            format!("{} exists (use -f to ask for a new value)", clean(put.path)),
        ));
    }
    let opened = match via {
        Via::Broker { opened: Some(o), .. } => Some(o),
        _ => None,
    };
    if let Some(o) = opened {
        still_free(v, o.scope, o.name, put.path)?;
    }
    check_meta(put.keywords, put.description.as_deref(), None).map_err(|e| Code::BadRequest.on(e))?;
    // a direct request has no quiet period (core-policy RT8)
    let value = match via {
        Via::Broker { approvals, .. } => {
            approvals.check_quiet()?;
            ask_value().inspect_err(|e| approvals.quiet_after(e))
        }
        Via::Direct { .. } => ask_value(),
    };
    v.forget();
    let value = value?;
    if let Some(o) = opened {
        still_free(v, o.scope, o.name, put.path)?;
    }
    v.write(put.path, &value, put.keywords, put.description, "add")
}

/// Adds keywords and a description to the existing entry `path`.
pub fn tag(v: &impl Vault, path: &str, keywords: &[String], description: Option<String>) -> Result<()> {
    check_meta(keywords, description.as_deref(), None).map_err(|e| Code::BadRequest.on(e))?;
    v.tag(path, keywords, description)
}

/// Removes the entry at `path`, or the directory with `recursive` (a person's decision, never an
/// agent's). `Ok(false)`: nothing is there.
pub fn rm(caller: Caller, v: &impl Vault, via: &Via, path: &str, force: bool, recursive: bool) -> Result<bool> {
    check_shared(caller, v, path, None)?;
    if let Via::Direct { confirm, .. } = via
        && !force
        && (caller.is_agent() || !confirm(&format!("remove {path}?"))?)
    {
        bail!("aborted (use -f)");
    }
    if v.exists(path)? {
        v.remove(path)?;
        return Ok(true);
    }
    if !v.is_dir(path)? {
        return Ok(false);
    }
    if !recursive {
        bail!("{path} is a directory (use -r)");
    }
    if caller.is_agent() {
        bail!("agents cannot remove directories; ask the user");
    }
    v.remove_dir(path)?;
    Ok(true)
}

/// Before `mv`/`cp` within one vault (direct callers only): an agent writes no shared entry a
/// protected environment inherits, at the destination or, for a move, the source, and moves no
/// directory.
pub fn check_transfer(caller: Caller, v: &impl Vault, src: &str, dst: &str, remove: bool) -> Result<()> {
    check_shared(caller, v, dst, None)?;
    if remove {
        check_shared(caller, v, src, None)?;
        if caller.is_agent() && !v.exists(src)? && v.is_dir(src)? {
            bail!("agents cannot move directories; ask the user");
        }
    }
    Ok(())
}

/// Naming another vault in `mv`/`cp` is choosing it, which needs a person, as `--vault` does.
pub fn check_other_vault(caller: Caller) -> Result<()> {
    if caller.is_agent() {
        bail!("agents use the vault this directory is bound to; copying from or into another one is for you");
    }
    Ok(())
}
