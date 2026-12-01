//! Who is asking and what they may do: the caller, the command table, protected environments and
//! reach (docs/spec/core-policy.md). Every path asks here; none keeps its own list.
use std::io::IsTerminal;

/// Variables coding agents set in the processes they start.
pub const AGENT_ENV: &[&str] = &[
    "CLAUDECODE",
    "CLAUDE_CODE_ENTRYPOINT",
    "AI_AGENT",
    "CODEX_SANDBOX",
    "CODEX_SANDBOX_NETWORK_DISABLED",
    "PAZZ_AGENT",
];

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
    pub fn direct() -> Caller {
        let marked = AGENT_ENV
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
