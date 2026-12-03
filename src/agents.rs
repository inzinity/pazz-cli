//! The coding agents pazz knows. Any other agent works behind `PAZZ_BROKER` without an adapter.
use crate::vault::PlainAgents;
use anyhow::{Result, bail};
use pazz_agents::claude::Claude;
use pazz_agents::codex::Codex;
use pazz_core::agent::Agent;
use pazz_core::policy::GENERIC_MARKERS;

pub const ALL: &[&dyn Agent] = &[&Claude, &Codex];

/// Variables that mark a process as an agent's: any agent's, and each adapter's own.
pub fn markers() -> Vec<&'static str> {
    GENERIC_MARKERS
        .iter()
        .copied()
        .chain(ALL.iter().flat_map(|a| a.session_markers().iter().copied()))
        .collect()
}

/// `plain_agents` in config.toml, for a caller whose markers show an agent pazz didn't start.
pub fn check_plain(mode: PlainAgents) -> Result<()> {
    const START: &str = "start it with `pazz claude` or `pazz codex`";
    match mode {
        PlainAgents::Allow => {}
        PlainAgents::Warn => {
            eprintln!(
                "[pazz] this agent wasn't started by pazz: it runs as you and can read the vault's files; {START}"
            )
        }
        PlainAgents::Refuse => {
            bail!("this agent wasn't started by pazz, and config.toml sets plain_agents = \"refuse\"; {START}")
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_adapters_mark_what_pazz_has_always_recognised() {
        let mut m = markers();
        m.sort();
        assert_eq!(
            m,
            [
                "AI_AGENT",
                "CLAUDECODE",
                "CLAUDE_CODE_ENTRYPOINT",
                "CODEX_SANDBOX",
                "CODEX_SANDBOX_NETWORK_DISABLED",
                "PAZZ_AGENT"
            ]
        );
        let dirs: Vec<&str> = ALL.iter().flat_map(|a| a.transcript_dirs().iter().copied()).collect();
        assert_eq!(dirs, [".claude/projects", ".codex/sessions"]);
    }
}
