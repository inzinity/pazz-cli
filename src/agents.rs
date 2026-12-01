//! The coding agents pazz knows. Any other agent works behind `PAZZ_BROKER` without an adapter.
use pazz_agent_claude::Claude;
use pazz_agent_codex::Codex;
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
