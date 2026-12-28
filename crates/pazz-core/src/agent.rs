//! The agent and sandbox seams (docs/spec/plugin-protocol.md §2, §4). The core decides what a
//! session may reach and builds one `Plan`; a sandbox only renders it into its agent's own config,
//! and an agent adapter only answers narrow questions about its program (flags, markers,
//! transcripts, resuming). Refusing is always the core's: an adapter says what it found, never
//! whether the session may start.
use anyhow::{Context, Result, bail};
use std::path::{Path, PathBuf};
use std::process::Command;
use zeroize::Zeroizing;

/// A host-tagged value the agent's own proxy holds, outside the sandbox its commands run in.
pub struct Held {
    pub var: String,
    pub value: Zeroizing<String>,
    pub hosts: Vec<String>,
}

/// Everything a sandbox renders, decided by the core.
pub struct Plan<'a> {
    pub project: &'a Path,
    /// Never readable or writable: every vault's store, pazz's config, the unlock sockets, what a
    /// store names as private
    pub deny: &'a [PathBuf],
    /// Never writable: what git runs as you outside the session (`.git`'s hooks and config)
    pub readonly: &'a [PathBuf],
    /// The only pazz path reachable; its directory is not writable
    pub broker_socket: &'a Path,
    /// The session's default environment (`PAZZ_ENV`)
    pub env: Option<&'a str>,
    /// Empty unless the sandbox has native credentials
    pub held: &'a [Held],
    /// The only hosts commands may reach; `None` leaves the network as the sandbox has it
    pub allowed_domains: Option<&'a [String]>,
    /// Commands may listen and connect to local ports (a tagged database, a `local-ports` grant)
    pub local_binding: bool,
    /// Weaker network isolation (a `tls-compat` grant)
    pub tls_compat: bool,
    /// What the agent is told about pazz (`guard::agent_doc`)
    pub instructions: &'a str,
    /// `pazz hook` as a shell command
    pub hook_command: &'a str,
    /// Where the core writes the sandbox's config file, when it has one
    pub config_file: &'a Path,
}

/// What starts the agent: the command, and the config file to write privately at
/// `Plan::config_file` first (`None`: everything is in the command).
pub struct Launch {
    pub command: Command,
    pub config: Option<Vec<u8>>,
}

/// The agent's own proxy can hold host-tagged values and swap them in on requests to their hosts.
pub struct NativeCredentials {
    /// The oldest agent version that does, AWS key pairs included
    pub min_version: (u32, u32, u32),
}

/// What a config file the agent loads sets that the core has to decide on.
pub enum Finding {
    /// Opens the sandbox outright (`why`); refused
    Opens { file: PathBuf, why: &'static str },
    /// The paths it lets commands read or write; refused when one reaches a denied path
    Allows { file: PathBuf, paths: Vec<PathBuf> },
    /// Code the agent runs outside the sandbox (`keys`, and `env` variables it passes to them); asked
    Runs {
        file: PathBuf,
        keys: Vec<String>,
        env: Vec<String>,
    },
    /// Settings that can widen the sandbox; asked
    Widens { file: PathBuf, keys: Vec<String> },
    /// Both at once, where the agent's config can't tell them apart; asked
    RunsOrWidens { file: PathBuf, keys: Vec<String> },
}

/// A coding agent pazz can start (`pazz claude`, `pazz codex`).
pub trait Agent: Sync {
    fn name(&self) -> &'static str;
    /// How the person calls it in messages ("Claude Code")
    fn product(&self) -> &'static str;
    fn program(&self) -> &'static str;
    /// Variables the agent sets in the processes it starts. Hints only: an agent can unset them
    fn session_markers(&self) -> &'static [&'static str];
    /// Where it keeps transcripts, relative to the home folder
    fn transcript_dirs(&self) -> &'static [&'static str];
    /// Flags that replace or switch off the sandbox whatever their value
    fn refused_flags(&self) -> &'static [&'static str];
    /// Why `flag` with `value` would change the sandbox, if it would
    fn refused_value(&self, flag: &str, value: &str) -> Option<String>;
    /// The installed version, from the first word `--version` prints
    fn version(&self) -> Result<(u32, u32, u32)> {
        let out = Command::new(self.program())
            .arg("--version")
            .output()
            .with_context(|| format!("could not run {}", self.program()))?;
        let text = String::from_utf8_lossy(&out.stdout);
        let v: Vec<u32> = text
            .split_whitespace()
            .next()
            .unwrap_or("")
            .split('.')
            .map(|n| n.parse().unwrap_or(0))
            .collect();
        Ok((
            v.first().copied().unwrap_or(0),
            v.get(1).copied().unwrap_or(0),
            v.get(2).copied().unwrap_or(0),
        ))
    }
    /// Pins the conversation `args` start to an id when they pick none, so a resume returns to this
    /// one: the args to start with, and the conversation. `None`: no resume to offer
    fn pin(&self, _args: &[String]) -> Option<(Vec<String>, Conversation)> {
        None
    }
    /// Runs once and exits (`claude -p`): nothing to resume
    fn one_shot(&self, _args: &[String]) -> bool {
        false
    }
    /// The args that resume `c`
    fn resume_args(&self, c: &Conversation) -> Vec<String> {
        c.rest.clone()
    }
    /// Whether the agent saved anything to resume under `id`
    fn saved(&self, _id: &str) -> bool {
        false
    }
    /// The id of the conversation `args` ask to resume, when they name one
    fn resumed(&self, _args: &[String]) -> Option<String> {
        None
    }
    /// The file that holds conversation `id` of the project at `dir`, relative to the home folder
    /// where nothing moved it
    fn transcript(&self, _id: &str, _dir: &str) -> Option<String> {
        None
    }
    /// The same file on this machine, where the person may have moved the agent's folder
    fn local_transcript(&self, _id: &str, _dir: &str) -> Option<PathBuf> {
        None
    }
    /// Where the boundary is someone else's (a container, another account): the hook, the
    /// instructions and pazz's commands pre-approved, nothing else
    fn brokered(&self, instructions: &str, hook_command: &str, config_file: &Path, args: &[String]) -> Result<Launch>;
}

/// A conversation to resume: the agent's args without those that picked it, and its id (`None`: the
/// latest).
pub struct Conversation {
    pub rest: Vec<String>,
    pub id: Option<String>,
}

/// The agent's own OS sandbox, configured through its config.
pub trait Sandbox: Sync {
    fn id(&self) -> &'static str;
    /// Passes each config file the agent would load for `project` that matters to `found`, in the
    /// order the agent reads them; the first error ends the walk.
    fn check_project(&self, project: &Path, found: &mut dyn FnMut(Finding) -> Result<()>) -> Result<()>;
    fn native_credentials(&self) -> Option<NativeCredentials>;
    /// Renders allowed domains, local binding and weaker isolation, so `pazz allow` grants apply
    fn takes_grants(&self) -> bool;
    /// What the person should know before it starts, on this platform
    fn note(&self) -> Option<&'static str>;
    fn launch(&self, plan: &Plan, args: &[String]) -> Result<Launch>;
    /// A command the core runs before each launch, which exits 0 only if the sandbox starts here
    /// and keeps `plan.deny` from what it runs; `None` where the agent itself refuses to run
    /// unsandboxed.
    fn probe(&self, plan: &Plan) -> Result<Option<Command>>;
}

/// Refuses flags that would replace or switch off the sandbox. `--flag=value`, and a short flag with
/// its value attached (`-sdanger-full-access`), count as clap parses them.
pub fn check_args(agent: &dyn Agent, args: &[String]) -> Result<()> {
    let split = |a: &str| -> (String, Option<String>) {
        if a.starts_with("--") {
            match a.split_once('=') {
                Some((f, v)) => (f.into(), Some(v.into())),
                None => (a.into(), None),
            }
        } else if a.starts_with('-') && a.len() > 2 && a.is_char_boundary(2) {
            (a[..2].into(), Some(a[2..].trim_start_matches('=').into()))
        } else {
            (a.into(), None)
        }
    };
    for (i, a) in args.iter().enumerate() {
        let (f, attached) = split(a);
        if agent.refused_flags().contains(&f.as_str()) {
            bail!("`{f}` would replace or switch off the sandbox pazz sets up; start the agent without it");
        }
        let value = attached.or(args.get(i + 1).cloned()).unwrap_or_default();
        if let Some(why) = agent.refused_value(&f, &value) {
            bail!("{why}");
        }
    }
    Ok(())
}
