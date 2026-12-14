//! Who is asking and what they may do: the caller, the command table, protected environments and
//! reach (docs/spec/core-policy.md). Every path asks here which commands a caller may run; the
//! broker applies the rest per request: `approval`, `write`, `session`.
use anyhow::{Result, bail};
use std::io::IsTerminal;

/// Variables that mark an agent whatever it is; each agent adapter adds its own
/// (`Agent::session_markers`).
pub const GENERIC_MARKERS: &[&str] = &["AI_AGENT", "PAZZ_AGENT"];

/// Who a command or a broker request is for (core-policy §2, "Caller class"). Decided once: at
/// the start of a command from its environment, or by the broker from how it was started.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Caller {
    Human,
    /// An agent running pazz itself, known only by the markers it was started with
    PlainAgent,
    /// A sandboxed `pazz claude`/`pazz codex` session, through its own broker
    Session,
    /// Another account or an outside sandbox, through `pazz broker`
    BrokerClient,
    /// A container, through `pazz container`'s relay
    Container,
    /// An app next to a deployment's sidecar
    Deployment,
}

impl Caller {
    /// A direct caller: the person, or an agent its markers give away. Markers are best effort (an
    /// agent can unset them), so they only ever narrow what a direct caller may do.
    pub fn direct(markers: &[&str]) -> Caller {
        let marked = markers
            .iter()
            .any(|k| std::env::var_os(k).is_some_and(|v| !v.is_empty() && v != "0"));
        if marked { Caller::PlainAgent } else { Caller::Human }
    }

    pub fn is_agent(self) -> bool {
        self != Caller::Human
    }

    pub fn brokered(self) -> bool {
        matches!(self, Caller::Session | Caller::BrokerClient | Caller::Container)
    }
}

/// Plaintext may only be shown to a human: never to an agent, and otherwise only on a terminal (or
/// with PAZZ_REVEAL=1 for the user's own scripts).
pub fn can_reveal(caller: Caller) -> bool {
    !caller.is_agent() && (std::io::stdin().is_terminal() || std::env::var("PAZZ_REVEAL").is_ok_and(|v| v == "1"))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Gate {
    None,
    /// Changes access rules, or needs the person: refused to agents
    Human,
    /// Prints a value: a person at a terminal only
    Reveal,
}

/// One command (or a flag that changes what it may do) and who may use it.
pub struct Command {
    pub name: &'static str,
    pub gate: Gate,
    /// An agent may run it itself: the hook lets it through and the agent instructions name it
    pub agent: bool,
    /// Offered through a broker (`PAZZ_BROKER`): its request op, or "" where the client does it itself
    pub broker: Option<&'static str>,
    /// Answered by a deployment's sidecar
    pub deployment: bool,
}

const fn cmd(name: &'static str, gate: Gate, agent: bool, broker: Option<&'static str>, deployment: bool) -> Command {
    Command {
        name,
        gate,
        agent,
        broker,
        deployment,
    }
}

const fn human(name: &'static str) -> Command {
    cmd(name, Gate::Human, false, None, false)
}

/// Every command. Not listed: denied to every agent class (core-policy §1, default deny).
pub const COMMANDS: &[Command] = &[
    // through a broker as well
    cmd("run", Gate::None, true, Some("env"), true),
    cmd("ls", Gate::None, true, Some("ls"), true),
    cmd("needs", Gate::None, true, Some("names"), true),
    cmd("env ls", Gate::None, true, Some("envs"), false),
    cmd("find", Gate::None, true, Some("find"), false),
    cmd("info", Gate::None, true, Some("info"), false),
    cmd("generate", Gate::None, true, Some("generate"), false),
    cmd("insert", Gate::None, true, Some("insert"), false),
    cmd("request", Gate::None, true, Some("request"), false),
    cmd("import", Gate::None, true, Some(""), false),
    cmd("tag", Gate::None, true, Some("tag"), false),
    cmd("rm", Gate::None, true, Some("rm"), false),
    // a grant for Claude Code sessions; the broker checks that the session is one
    cmd("request-access", Gate::None, true, Some("access"), false),
    // pazz.toml, in the project: the same with or without a broker
    cmd("set", Gate::None, true, Some(""), false),
    cmd("unset", Gate::None, true, Some(""), false),
    cmd("settings", Gate::None, true, Some(""), false),
    // agents running pazz themselves only (RT17: a broker has no history to undo these with)
    cmd("generate -i", Gate::None, true, None, false),
    cmd("tag --remove", Gate::None, true, None, false),
    cmd("tag --expires", Gate::None, true, None, false),
    cmd("tag --exposed", Gate::None, true, None, false),
    cmd("mv", Gate::None, true, None, false),
    cmd("cp", Gate::None, true, None, false),
    cmd("sync", Gate::None, true, None, false),
    cmd("status", Gate::None, true, None, false),
    cmd("which", Gate::None, true, None, false),
    cmd("lock", Gate::None, true, None, false),
    cmd("vault ls", Gate::None, true, None, false),
    cmd("trust verify", Gate::None, true, None, false),
    cmd("trust fingerprint", Gate::None, true, None, false),
    cmd("agent-docs", Gate::None, true, None, false),
    cmd("completions", Gate::None, true, None, false),
    cmd("help", Gate::None, true, None, false),
    cmd("--help", Gate::None, true, None, false),
    cmd("-h", Gate::None, true, None, false),
    cmd("--version", Gate::None, true, None, false),
    cmd("-V", Gate::None, true, None, false),
    // not refused to an agent that runs pazz itself, nor offered to one (the hook blocks them).
    // `git`, `history` and `log` stay as they were: core-policy.md OQ4
    // agents remove single entries only (`ops::rm`): a directory is a person's decision
    cmd("rm -r", Gate::None, false, None, false),
    cmd("unlock", Gate::None, false, None, false),
    cmd("doctor", Gate::None, false, None, false),
    cmd("git", Gate::None, false, None, false),
    cmd("history", Gate::None, false, None, false),
    cmd("log", Gate::None, false, None, false),
    cmd("scope ls", Gate::None, false, None, false),
    cmd("allow ls", Gate::None, false, None, false),
    cmd("autosync status", Gate::None, false, None, false),
    cmd("deploy ls", Gate::None, false, None, false),
    cmd("deploy serve", Gate::None, false, None, false),
    cmd("deploy run", Gate::None, false, None, false),
    cmd("relay", Gate::None, false, None, false),
    cmd("hook", Gate::None, false, None, false),
    cmd("__agent", Gate::None, false, None, false),
    // values: a person at a terminal
    cmd("show", Gate::Reveal, false, None, false),
    cmd("edit", Gate::Reveal, false, None, false),
    cmd("run --no-mask", Gate::Reveal, false, Some("env"), false),
    // access rules, trust, sessions (core-policy §4.5)
    human("init"),
    human("bind"),
    human("unbind"),
    human("scope set"),
    human("scope unset"),
    human("env set"),
    human("env unset"),
    human("env protect"),
    human("env unprotect"),
    human("vault add"),
    human("vault pin"),
    human("vault rm"),
    human("vault upgrade"),
    human("vault passphrase"),
    human("trust"),
    human("trust resign"),
    human("trust window"),
    human("sync --prefer"),
    human("sync --trust"),
    human("history --restore"),
    human("push github"),
    human("scan"),
    human("autosync on"),
    human("autosync off"),
    human("allow host"),
    human("allow tls-compat"),
    human("allow local-ports"),
    human("allow rm"),
    human("deploy add"),
    human("deploy rm"),
    human("deploy serve --allow-expired"),
    human("broker"),
    human("container"),
    // inside a broker's boundary these start the agent without a sandbox of their own
    cmd("claude", Gate::Human, false, Some(""), false),
    cmd("codex", Gate::Human, false, Some(""), false),
    human("set --force"),
    human("tag --host"),
    human("tag --reach"),
];

pub fn command(name: &str) -> Option<&'static Command> {
    COMMANDS.iter().find(|c| c.name == name)
}

/// The command a broker request op stands for.
pub fn by_op(op: &str) -> Option<&'static Command> {
    COMMANDS
        .iter()
        .find(|c| !c.name.contains(" -") && c.broker.is_some_and(|o| o == op && !o.is_empty()))
}

/// Whether `caller` may use `c` at all; the gate (terminal, person) comes on top for direct callers.
pub fn allows(caller: Caller, c: &Command) -> bool {
    match caller {
        Caller::Human => true,
        Caller::PlainAgent => c.gate == Gate::None,
        Caller::Session | Caller::BrokerClient | Caller::Container => c.broker.is_some() && c.gate == Gate::None,
        Caller::Deployment => c.deployment,
    }
}

/// The one check of human-only and value-printing commands, before any of them runs.
pub fn gate(caller: Caller, c: &Command) -> Result<()> {
    match c.gate {
        Gate::None => Ok(()),
        Gate::Human if caller.is_agent() => bail!(
            "`pazz {}` is only available outside agent sessions: it changes access rules or needs you; ask the user to run it",
            c.name
        ),
        Gate::Human => Ok(()),
        Gate::Reveal if !can_reveal(caller) => bail!(
            "`pazz {}` would print a secret to a non-terminal (or agent session); use `pazz run -- <cmd>` instead",
            c.name
        ),
        Gate::Reveal => Ok(()),
    }
}

/// The hook's verdict on `pazz <sub> <next>`: what an agent is told it may use.
pub fn hook_allows(sub: &str, next: Option<&str>) -> bool {
    let agent = |n: &str| command(n).is_some_and(|c| c.agent);
    agent(sub) || next.is_some_and(|w| agent(&format!("{sub} {w}")))
}

fn listed(f: impl Fn(&Command) -> bool) -> String {
    COMMANDS
        .iter()
        .filter(|c| f(c) && !c.name.starts_with('-') && !c.name.contains(" -") && c.name != "help")
        .map(|c| c.name)
        .collect::<Vec<_>>()
        .join(", ")
}

/// What an agent may run itself, for the hook's message.
pub fn agent_commands() -> String {
    listed(|c| c.agent)
}

/// What an agent may run through a broker, for its instructions and refusals.
pub fn broker_commands() -> String {
    listed(|c| c.agent && c.broker.is_some())
}

/// Whether `caller` may work in environment `env` (core-policy §4.7). `served` is a broker's
/// allowed environments and the protected ones a person opened for it; a direct caller has none.
/// `Ok(true)` is an opened protected environment: every release and new entry is approved, and
/// nothing in it changes.
pub fn check_env(caller: Caller, env: &str, protected: bool, served: Option<(&[String], &[String])>) -> Result<bool> {
    match (caller, served) {
        (Caller::Human, None) => Ok(false),
        (Caller::Deployment, _) => bail!("a deployment serves exactly one folder; --env doesn't apply"),
        (_, Some((allowed, opened))) => {
            if !allowed.iter().any(|e| e == env) {
                bail!("environment {env:?} is not allowed by this broker");
            }
            if protected && !opened.iter().any(|e| e == env) {
                bail!(
                    "environment {env:?} is a protected environment; agents get it only with `--allow {env}` for one session"
                );
            }
            Ok(protected)
        }
        (_, None) if protected => {
            bail!(
                "environment {env:?} is a protected environment, refused to agents; ask the user (or use the broker with --allow-env)"
            )
        }
        (_, None) => Ok(false),
    }
}

/// The broker ops a protected environment opened for a broker (`--allow`) may see:
/// running with it, reading names, and adding new entries the person approves one by one. Nothing
/// in it is replaced or removed, and an op not listed here, a new one included, is refused there.
const OPENED: &[&str] = &[
    "env", "names", "ls", "envs", "find", "info", "access", "insert", "request",
];

/// Whether broker op `op` may run in an opened protected environment; `force` would replace an
/// entry.
pub fn opened_allows(op: &str, force: bool) -> bool {
    OPENED.contains(&op) && !force
}

/// How far up from `scope` a run takes values (core-policy §3, RT4): a direct caller from every
/// level to the vault root, a brokered one from the served scope only unless a person said
/// `--include-parents`.
pub fn floor(caller: Caller, served: &str, include_parents: bool) -> &str {
    if caller.brokered() && !include_parents {
        served
    } else {
        ""
    }
}

/// How near `path` is to `scope`, if it is in the scope, one of its parents or one of its children:
/// a larger depth is closer.
pub fn nearness(scope: &str, path: &str) -> Option<usize> {
    let dir = path.rsplit_once('/').map_or("", |x| x.0);
    if covers(dir, scope) {
        Some(dir.len())
    } else if covers(scope, dir) {
        Some(scope.len())
    } else {
        None
    }
}

/// `a` is `b` or one of its parents.
fn covers(a: &str, b: &str) -> bool {
    a.is_empty() || b == a || b.starts_with(&format!("{a}/"))
}

/// Whether `caller` may touch `path` from `scope` (core-policy §3, RT3): a person everything; an
/// agent running pazz itself its scope, that scope's parents and its children (the whole vault when
/// the scope is the root, OQ3); every other caller its scope and below.
pub fn reach(caller: Caller, scope: &str, path: &str) -> bool {
    match caller {
        Caller::Human => true,
        Caller::PlainAgent => nearness(scope, path).is_some(),
        _ => covers(scope, path.rsplit_once('/').map_or("", |x| x.0)),
    }
}

/// Whether `caller` may list the folder `prefix` from `scope`.
pub fn may_list(caller: Caller, scope: &str, prefix: &str) -> bool {
    !caller.is_agent() || scope.is_empty() || prefix == scope || prefix.starts_with(&format!("{scope}/"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_broker_op_names_one_command() {
        for op in [
            "env", "names", "ls", "envs", "find", "info", "request", "access", "generate", "insert", "tag", "rm",
        ] {
            assert!(by_op(op).is_some(), "{op}");
        }
        assert!(by_op("").is_none() && by_op("show").is_none());
    }

    #[test]
    fn an_opened_protected_environment_allows_only_what_is_listed() {
        for op in [
            "env", "names", "ls", "envs", "find", "info", "access", "insert", "request",
        ] {
            assert!(opened_allows(op, false), "{op}");
        }
        for op in ["generate", "tag", "rm", "anything-new"] {
            assert!(!opened_allows(op, false), "{op}");
        }
        assert!(!opened_allows("insert", true) && !opened_allows("request", true));
        // every op it lets through is one the table offers through a broker
        for op in OPENED {
            assert!(by_op(op).is_some(), "{op}");
        }
    }

    #[test]
    fn the_hook_allows_what_agents_may_run_and_only_that() {
        assert!(hook_allows("run", None) && hook_allows("env", Some("ls")) && hook_allows("trust", Some("verify")));
        assert!(!hook_allows("env", Some("set")) && !hook_allows("trust", None) && !hook_allows("show", None));
        assert!(!hook_allows("vault", Some("add")) && hook_allows("vault", Some("ls")));
    }

    #[test]
    fn agents_reach_parents_and_children_brokered_callers_only_below() {
        assert!(reach(Caller::PlainAgent, "proj/app", "proj/x"));
        assert!(reach(Caller::PlainAgent, "proj/app", "proj/app/sub/x"));
        assert!(!reach(Caller::PlainAgent, "proj/app", "other/x"));
        assert!(!reach(Caller::Session, "proj/app", "proj/x"));
        assert!(reach(Caller::Session, "proj/app", "proj/app/@dev/x"));
    }

    #[test]
    fn a_protected_environment_needs_opening_for_a_broker_and_is_refused_otherwise() {
        let (allowed, opened) = (vec!["dev".to_string(), "prod".to_string()], vec!["prod".to_string()]);
        assert!(!check_env(Caller::Session, "dev", false, Some((&allowed, &opened))).unwrap());
        assert!(check_env(Caller::Session, "prod", true, Some((&allowed, &opened))).unwrap());
        assert!(check_env(Caller::Session, "prod", true, Some((&allowed, &[]))).is_err());
        assert!(check_env(Caller::Session, "test", false, Some((&allowed, &opened))).is_err());
        assert!(check_env(Caller::PlainAgent, "prod", true, None).is_err());
        assert!(check_env(Caller::Human, "prod", true, None).is_ok());
    }
}
