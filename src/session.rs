//! What an agent session or a container may be served, from this machine's vault and config; the
//! rules are `pazz_core::session`.
use crate::ctx::Ctx;
use crate::{envs, store, vault};
use anyhow::Result;
use std::path::Path;

pub(crate) fn home_relative(p: &Path) -> String {
    match dirs::home_dir().and_then(|h| {
        p.strip_prefix(h.canonicalize().unwrap_or(h))
            .ok()
            .map(Path::to_path_buf)
    }) {
        Some(r) => format!("~/{}", r.display()),
        None => p.display().to_string(),
    }
}

/// The scope a session for `project` would serve.
pub(crate) fn project_scope(project: &Path) -> Result<String> {
    let scope = store::scope_prefix_at(&vault::project_of(project));
    pazz_core::session::check_scope(&scope, project)?;
    Ok(scope)
}

pub(crate) fn check_protected(cx: &Ctx, names: &[String]) -> Result<()> {
    pazz_core::session::check_opened(names, |e| envs::is_protected(Some(cx), e))
}

pub(crate) fn allowed_envs(cx: &Ctx, explicit: &[String]) -> Result<Vec<String>> {
    let protected = envs::protected(&vault::load()?, Some(cx))?;
    pazz_core::session::allowed_envs(explicit, &protected, || store::all_secrets(cx, ""))
}

pub(crate) const AUDIT_LOG_MAX: usize = 16 << 20;

/// Keeps a log from growing without end: past `max` bytes, only its last quarter is kept, from a
/// line start.
pub(crate) fn trim_log(p: &Path, max: usize) {
    if let Ok(text) = std::fs::read_to_string(p)
        && text.len() > max
    {
        let mut cut = text.len() - max / 4;
        while !text.is_char_boundary(cut) {
            cut += 1;
        }
        let from = text[cut..].find('\n').map_or(cut, |i| cut + i + 1);
        let _ = std::fs::write(p, &text[from..]);
    }
}

#[cfg(test)]
mod log_tests {
    use super::*;

    #[test]
    fn a_long_log_keeps_its_last_quarter_from_a_line_start() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("broker.log");
        let text: String = (0..100).map(|i| format!("line {i:03}\n")).collect();
        std::fs::write(&p, &text).unwrap();
        trim_log(&p, 400);
        let kept = std::fs::read_to_string(&p).unwrap();
        assert!(kept.len() <= 100 && kept.starts_with("line ") && kept.ends_with("line 099\n"));
        trim_log(&p, 400);
        assert_eq!(std::fs::read_to_string(&p).unwrap(), kept);
    }
}
