//! Where a secret lives: scopes from directories, names, environments, and what an agent may reach.
use super::*;

/// Store-relative prefix for the current directory: a scope alias from the user's config if one
/// covers it, otherwise the path relative to $HOME.
pub fn scope_prefix() -> String {
    crate::vault::cwd()
        .map(|d| scope_prefix_at(&crate::vault::project_of(&d)))
        .unwrap_or_default()
}

/// Scope for a canonical directory, computed lexically from that one path.
pub fn scope_prefix_at(dir: &Path) -> String {
    if let Ok(cfg) = crate::vault::load()
        && let Some((root, name)) = crate::vault::scope_alias(&cfg, dir)
        && let Ok(rel) = dir.strip_prefix(&root)
        && check_name(&name).is_ok()
    {
        return join(&name, &slash(rel));
    }
    // HOME may be a symlink (e.g. /home -> /var/home); compare canonical forms
    dirs::home_dir()
        .map(|h| h.canonicalize().unwrap_or(h))
        .and_then(|h| dir.strip_prefix(h).ok().map(slash))
        .unwrap_or_default()
}

pub(super) fn slash(p: &Path) -> String {
    p.components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/")
}

pub(super) fn join(a: &str, b: &str) -> String {
    match (a.is_empty(), b.is_empty()) {
        (true, _) => b.to_string(),
        (_, true) => a.to_string(),
        _ => format!("{a}/{b}"),
    }
}

/// Write target: `/x` is store-absolute, anything else is relative to the scope (inside the selected
/// environment, unless the name already names one).
pub fn target(cx: &Ctx, name: &str) -> Result<String> {
    target_in_env(name, cx.env.as_deref())
}

fn target_in_env(name: &str, env: Option<&str>) -> Result<String> {
    let n = if let Some(abs) = name.strip_prefix('/') {
        abs.to_string()
    } else if let Some(e) = env
        && crate::envs::of_path(name).is_none()
    {
        join(&join(&scope_prefix(), &format!("@{e}")), name)
    } else {
        join(&scope_prefix(), name)
    };
    let n = n.trim_end_matches('/').to_string();
    // the root is a folder, never an entry: a secret named "" would break the manifest
    if n.is_empty() {
        bail!("give the secret a name");
    }
    check_name(&n)?;
    Ok(n)
}

/// A directory name: with an environment selected, the folder itself unless only its `@env`
/// level exists (`ls sub`, `rm -r sub` mean the folder, not `sub/@dev`).
pub fn target_dir(cx: &Ctx, name: &str) -> Result<String> {
    let t = target(cx, name)?;
    if exists(cx, &t) || is_dir(cx, &t) {
        return Ok(t);
    }
    let plain = target_without_env(name)?;
    Ok(if exists(cx, &plain) || is_dir(cx, &plain) {
        plain
    } else {
        t
    })
}

/// Like `target`, but never puts the entry under the directory's default environment: for folders
/// (`deploy add --path`, `init -p`), where an environment must be explicit.
pub fn target_without_env(name: &str) -> Result<String> {
    target_in_env(name, None)
}

/// Read lookup: nearest scope wins, falling back through parent scopes to the store root.
pub fn resolve(cx: &Ctx, name: &str) -> Result<String> {
    if name.starts_with('/') {
        let t = target(cx, name)?;
        return if exists(cx, &t) {
            Ok(t)
        } else {
            Err(anyhow!("{name} not found"))
        };
    }
    let mut prefix = scope_prefix();
    let env = cx.env.as_deref().filter(|_| crate::envs::of_path(name).is_none());
    loop {
        if let Some(e) = &env {
            let cand = target_in(&join(&prefix, &format!("@{e}")), name)?;
            if exists(cx, &cand) {
                return Ok(cand);
            }
        }
        let cand = target_in(&prefix, name)?;
        if exists(cx, &cand) {
            return Ok(cand);
        }
        if prefix.is_empty() {
            bail!("{name} not found");
        }
        prefix = prefix.rsplit_once('/').map(|x| x.0.to_string()).unwrap_or_default();
    }
}

pub(super) fn target_in(prefix: &str, name: &str) -> Result<String> {
    let name = name.trim_end_matches('/');
    check_name(name)?;
    Ok(join(prefix, name))
}

pub fn check_scope_name(n: &str) -> Result<()> {
    if n.is_empty() {
        bail!("empty scope name");
    }
    check_name(n)
}

/// Dot-components are rejected so a secret can never be named `.identity`, `.git`, or `..`.
pub fn check_name(n: &str) -> Result<()> {
    if n.split('/')
        .filter_map(|c| c.strip_prefix('@'))
        .any(|e| crate::envs::validate(e).is_err())
    {
        bail!("invalid environment in path {n:?}");
    }
    if n.split('/')
        .any(|c| c.is_empty() || c.starts_with('.') || c.contains(['\\', '\0', ':']))
        && !n.is_empty()
    {
        bail!(
            "invalid path {n:?}: no empty or dot-prefixed parts (a hidden directory like ~/.foo needs `pazz scope set <name>`)"
        );
    }
    Ok(())
}

/// `prefix` is the current scope or below it.
pub fn within_scope(prefix: &str) -> bool {
    let scope = scope_prefix();
    scope.is_empty() || prefix == scope || prefix.starts_with(&format!("{scope}/"))
}

pub fn is_visible(path: &str) -> bool {
    visible_depth(path).is_some()
}

pub(super) fn visible_depth(path: &str) -> Option<usize> {
    // Visible = in an ancestor scope (inherited) or below the current scope.
    let scope = scope_prefix();
    let dir = path.rsplit_once('/').map_or("", |x| x.0);
    let under = |a: &str, b: &str| a.is_empty() || b == a || b.starts_with(&format!("{a}/"));
    if under(dir, &scope) {
        Some(dir.len())
    } else if under(&scope, dir) {
        Some(scope.len())
    } else {
        None
    }
}

/// Exact name (walking up scopes) first, then keyword lookup among visible secrets.
pub fn resolve_any(cx: &Ctx, query: &str) -> Result<String> {
    if let Ok(p) = resolve(cx, query) {
        return Ok(p);
    }
    let q = query.to_lowercase();
    let mut hits: Vec<(usize, String)> = all_secrets(cx, "")
        .into_iter()
        .filter(|p| read_meta(cx, p).keywords.contains(&q))
        .filter_map(|p| visible_depth(&p).map(|d| (d, p)))
        .collect();
    hits.sort_by_key(|h| std::cmp::Reverse(h.0));
    match hits.as_slice() {
        [] => bail!("{query} not found (no name or keyword match)"),
        [(_, p)] => Ok(p.clone()),
        [(d0, p), (d1, _), ..] if d0 != d1 => Ok(p.clone()),
        many => bail!(
            "keyword {query:?} is ambiguous: {}",
            many.iter().map(|(_, p)| p.as_str()).collect::<Vec<_>>().join(", ")
        ),
    }
}
