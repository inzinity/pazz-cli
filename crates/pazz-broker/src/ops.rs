//! One function per request op, each called once the request has passed the gate in `answer`.
use crate::{
    Asked, Host, Vault as _, approved, dialog, existing, listed, log_argv, read_meta, release, strip_env, target,
};
use anyhow::Result;
use pazz_core::write::{self, Vault as _};
use pazz_core::{Code, Coded, Resp};

pub(crate) fn env<H: Host>(a: &Asked<H>) -> Result<Resp> {
    let &Asked {
        who,
        req,
        policy,
        cx,
        cwd,
        scope,
        floor,
        protected_env,
        ..
    } = a;
    let all = cx.scope_entries(scope, floor)?;
    cx.guarded()
        .prefetch_meta(&all.iter().map(|(_, p)| p.as_str()).collect::<Vec<_>>())?;
    let entries = pazz_core::select(all, &req.only).map_err(|e| Code::NotFound.on(e))?;
    let names: Vec<&str> = entries.iter().map(|(k, _)| k.as_str()).collect();
    let paths: Vec<&str> = entries.iter().map(|(_, p)| p.as_str()).collect();
    // where tagged keys are placeholders, a setting can't send them elsewhere; untagged ones
    // the command could send anywhere itself
    if policy.placeholders.is_none() {
        policy
            .host
            .settings_reviewed(cwd, cx.env())
            .map_err(|e| Code::Refused.on(e))?;
    }
    // decided before anything is decrypted
    if !approved(
        cx,
        policy,
        who,
        scope,
        &req.argv,
        &names,
        &paths,
        protected_env.is_some(),
    )? {
        refuse!(Declined, "the user declined");
    }
    cx.guarded().prefetch(&paths)?;
    let notes: Vec<String> = entries.iter().flat_map(|(k, p)| read_meta(cx, p).warnings(k)).collect();
    let (secrets, placeholders) = release(cx, &entries, policy, &req.only)?;
    eprintln!(
        "[pazz broker] {who} vault {} scope {scope:?} env {:?} run {:?}: released {}",
        cx.name(),
        cx.env().unwrap_or_default(),
        log_argv(&req.argv),
        names.join(", ")
    );
    Ok(Resp {
        ok: true,
        env: secrets,
        notes,
        placeholders,
        ..Default::default()
    })
}

/// The variables `env` would release, without values: for `pazz needs`
pub(crate) fn names<H: Host>(a: &Asked<H>) -> Result<Resp> {
    let &Asked {
        policy,
        cx,
        scope,
        floor,
        ..
    } = a;
    let all = cx.scope_entries(scope, floor)?;
    Ok(Resp {
        ok: true,
        names: all
            .into_iter()
            // in a Claude session its proxy holds tagged API keys; databases still come from
            // here. Known by path, as `pazz claude` settled it: nothing is decrypted unapproved
            .filter(|(_, p)| !pazz_core::session::is_held(policy.held.as_deref(), p))
            .map(|(k, _)| k)
            .collect(),
        ..Default::default()
    })
}

pub(crate) fn ls<H: Host>(a: &Asked<H>) -> Result<Resp> {
    let &Asked { cx, scope, .. } = a;
    Ok(Resp {
        ok: true,
        names: listed(cx, scope)?,
        ..Default::default()
    })
}

/// What this session may use, and what exists here that it may not
pub(crate) fn envs<H: Host>(a: &Asked<H>) -> Result<Resp> {
    let &Asked {
        policy,
        cx,
        scope,
        protected,
        ..
    } = a;
    let mut names = vec![format!(
        "current  {}",
        cx.env().unwrap_or("shared values only (choose one with --env)")
    )];
    for e in &policy.envs {
        let note = if protected.contains(e) {
            " (run, and add new entries; each approved)"
        } else {
            ""
        };
        names.push(format!("allowed  {e}{note}"));
    }
    let present: std::collections::BTreeSet<String> = listed(cx, scope)?
        .iter()
        .filter_map(|p| pazz_core::env_of(p).map(String::from))
        .collect();
    for e in present.iter().filter(|e| !policy.envs.contains(e)) {
        names.push(format!("refused  {e}"));
    }
    Ok(Resp {
        ok: true,
        names,
        ..Default::default()
    })
}

pub(crate) fn find<H: Host>(a: &Asked<H>) -> Result<Resp> {
    let &Asked { req, cx, scope, .. } = a;
    Ok(Resp {
        ok: true,
        names: listed(cx, scope)?
            .into_iter()
            .filter(|s| read_meta(cx, s).matches(s, &req.name))
            .map(|s| format!("{}{}", pazz_core::clean(&s), read_meta(cx, &s).describe()))
            .collect(),
        ..Default::default()
    })
}

pub(crate) fn info<H: Host>(a: &Asked<H>) -> Result<Resp> {
    let &Asked { req, cx, scope, .. } = a;
    let p = existing(cx, scope, &req.name)?;
    let leaf = p.rsplit('/').next().unwrap_or(&p).to_string();
    let mut names = vec![format!("{}{}", pazz_core::clean(&p), read_meta(cx, &p).describe())];
    for o in listed(cx, scope)? {
        if o != p && o.ends_with(&format!("/{leaf}")) && strip_env(&o) == strip_env(&p) {
            names.push(format!("  also: {}", pazz_core::clean(&o)));
        }
    }
    Ok(Resp {
        ok: true,
        names,
        ..Default::default()
    })
}

pub(crate) fn request<H: Host>(a: &Asked<H>) -> Result<Resp> {
    let &Asked {
        who,
        req,
        policy,
        cx,
        scope,
        via,
        ..
    } = a;
    let t = target(cx.env(), scope, &req.name)?;
    write::request(cx, via, a.put(&t), || {
        eprintln!("[pazz broker] {who} asks the user for {}", pazz_core::clean(&t));
        policy.host.ask_value(&t, req.description.as_deref())
    })?;
    eprintln!("[pazz broker] {who} request {}: stored", pazz_core::clean(&t));
    Ok(Resp {
        ok: true,
        names: vec![format!("stored {}", pazz_core::clean(&t))],
        ..Default::default()
    })
}

pub(crate) fn access<H: Host>(a: &Asked<H>) -> Result<Resp> {
    let &Asked {
        who,
        req,
        policy,
        cx,
        project,
        ..
    } = a;
    // grants widen your own `pazz claude` sessions: a container, another account's agent or a
    // Codex session must not ask for them in that session's name
    #[cfg(unix)]
    let in_session = policy.session.is_some();
    #[cfg(not(unix))]
    let in_session = false;
    if policy.held.is_none() || !in_session || !policy.map.is_empty() {
        refuse!(Unsupported, "`request-access` works only inside `pazz claude`");
    }
    // a malformed ask is the agent's mistake, not the user's "no": it doesn't silence asking
    pazz_core::grants::parse_all(&req.argv).map_err(|e| Code::BadRequest.on(e))?;
    policy.approvals.check_quiet()?;
    eprintln!(
        "[pazz broker] {who} asks for access: {:?}",
        req.argv.iter().map(|a| pazz_core::clean(a)).collect::<Vec<_>>()
    );
    let granted = dialog(cx, || {
        policy
            .host
            .request_grants(project, &req.argv, req.description.as_deref())
    });
    let msg = granted.inspect_err(|e| policy.approvals.quiet_after(e))?;
    Ok(Resp {
        ok: true,
        names: vec![msg],
        ..Default::default()
    })
}

pub(crate) fn generate<H: Host>(a: &Asked<H>) -> Result<Resp> {
    let &Asked {
        who,
        req,
        cx,
        scope,
        via,
        ..
    } = a;
    let t = target(cx.env(), scope, &req.name)?;
    write::generate(cx, via, a.put(&t), req.length.unwrap_or(25), req.no_symbols, false)?;
    eprintln!("[pazz broker] {who} generate {}", pazz_core::clean(&t));
    Ok(Resp {
        ok: true,
        names: vec![format!("stored {}", pazz_core::clean(&t))],
        ..Default::default()
    })
}

pub(crate) fn insert<H: Host>(a: &Asked<H>) -> Result<Resp> {
    let &Asked {
        who,
        req,
        cx,
        scope,
        via,
        ..
    } = a;
    let t = target(cx.env(), scope, &req.name)?;
    write::insert(cx, via, a.put(&t), || {
        req.value
            .clone()
            .ok_or_else(|| Coded(Code::BadRequest, "no value given".into()).into())
    })?;
    eprintln!("[pazz broker] {who} insert {}", pazz_core::clean(&t));
    Ok(Resp {
        ok: true,
        names: vec![format!("stored {}", pazz_core::clean(&t))],
        ..Default::default()
    })
}

pub(crate) fn tag<H: Host>(a: &Asked<H>) -> Result<Resp> {
    let &Asked {
        who, req, cx, scope, ..
    } = a;
    let p = existing(cx, scope, &req.name)?;
    write::tag(cx, &p, &req.keywords, req.description.clone())?;
    eprintln!("[pazz broker] {who} tag {}", pazz_core::clean(&p));
    Ok(Resp {
        ok: true,
        ..Default::default()
    })
}

pub(crate) fn rm<H: Host>(a: &Asked<H>) -> Result<Resp> {
    let &Asked {
        who,
        req,
        policy,
        cx,
        scope,
        via,
        ..
    } = a;
    let p = existing(cx, scope, &req.name)?;
    if !write::rm(policy.caller(), cx, via, &p, false, false)? {
        refuse!(
            NotFound,
            "{} not found in this directory's scope",
            pazz_core::clean(&req.name)
        );
    }
    eprintln!("[pazz broker] {who} rm {}", pazz_core::clean(&p));
    Ok(Resp {
        ok: true,
        ..Default::default()
    })
}
