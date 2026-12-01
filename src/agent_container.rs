//! `pazz claude` and `pazz codex` on Windows. Windows has no sandbox for an agent, so the agent runs in
//! a container that mounts only this project (`pazz_sandbox_container::agent`), served by this host
//! exactly as `pazz container` serves a dev container.
use crate::ctx::Ctx;
use crate::{container, session};
use anyhow::{Result, bail};
use pazz_core::agent::Agent;
use pazz_sandbox_container::agent::{Container, Link, host_form, image, linked, remove_abandoned};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// What the container must never see: your home as a whole, pazz's config and the vaults' stores.
struct Private {
    home: Option<PathBuf>,
    secret: Vec<PathBuf>,
}

fn private() -> Result<Private> {
    let mut secret = vec![crate::vault::config_root()];
    secret.extend(crate::vault::all()?.into_iter().map(|v| v.store));
    Ok(Private {
        home: dirs::home_dir().and_then(|h| h.canonicalize().ok()),
        secret: secret.iter().filter_map(|p| p.canonicalize().ok()).collect(),
    })
}

/// The container sees all of the project, so it must not be a folder that holds your home, pazz's
/// config or a vault's store.
fn check_project(project: &Path, private: &Private) -> Result<()> {
    for p in private.home.iter().chain(&private.secret) {
        if p.starts_with(project) {
            bail!(
                "{} holds {}; start from a project directory",
                host_form(project),
                host_form(p)
            );
        }
    }
    Ok(())
}

/// Nor may a folder a link under `.claude` points to, which the container sees too.
fn check_links(links: &[Link], private: &Private) -> Result<()> {
    for l in links {
        if let Some(p) = private
            .secret
            .iter()
            .find(|p| p.starts_with(&l.target) || l.target.starts_with(p))
        {
            bail!(
                "{} links to {}, near {}; link a folder of its own",
                l.path.display(),
                host_form(&l.target),
                host_form(p)
            );
        }
        if private.home.as_ref().is_some_and(|h| h.starts_with(&l.target)) {
            bail!(
                "{} links to {}, which holds your home",
                l.path.display(),
                host_form(&l.target)
            );
        }
    }
    Ok(())
}

pub fn run(
    cx: &Ctx,
    agent: &dyn Agent,
    allow_env: &[String],
    allow_protected: &[String],
    confirm: bool,
    args: &[String],
) -> Result<()> {
    let project = std::env::current_dir()?.canonicalize()?;
    session::project_scope(&project)?;
    let private = private()?;
    check_project(&project, &private)?;
    let links = linked(&project);
    check_links(&links, &private)?;
    // pazz starts this container itself, so no dev container ties it to one engine: podman first, as
    // it runs rootless and Docker Desktop's engine can answer a version check yet fail every build
    let engine = pazz_sandbox_container::engine_from(&["podman", "docker"])?;
    // serving picks its engine again: it must be this one, and not wait for a stuck one twice
    // SAFETY: no other thread runs yet
    unsafe { std::env::set_var("PAZZ_CONTAINER_ENGINE", &engine) };
    remove_abandoned(&engine);
    // the relay inside must speak the same protocol as this host, so the image holds pazz built
    // from exactly this binary's commit
    let image = image(&engine, env!("PAZZ_COMMIT"), Path::new(env!("CARGO_MANIFEST_DIR")))?;
    let c = Container::start(&engine, &project, &image, &links)?;

    let options = container::Options {
        name: Some(c.id.clone()),
        allow_env: allow_env.to_vec(),
        wait: false,
        background: false,
        confirm,
        allow_protected: allow_protected.to_vec(),
        lock_on_exit: false,
    };
    // serving outlives this call's borrow: it gets its own context on the same vault and environment
    let serving_cx = Ctx::new(cx.vault.clone(), cx.env.clone());
    let serving = std::thread::spawn(move || container::connect(&serving_cx, options));
    // the passphrase may be asked first; the agent starts once the relay listens
    loop {
        if serving.is_finished() {
            return match serving.join() {
                Ok(Err(e)) => Err(e),
                Ok(Ok(())) => bail!("stopped serving before the agent started"),
                Err(_) => bail!("serving the container failed"),
            };
        }
        if c.relay_ready() {
            break;
        }
        std::thread::sleep(Duration::from_millis(300));
    }
    let status = c.exec(agent.name(), args)?;
    // removing the container ends the relay, and so serving
    drop(c);
    let _ = serving.join();
    std::process::exit(status.code().unwrap_or(1))
}

#[cfg(test)]
mod windows_tests {
    use super::*;

    #[test]
    fn a_folder_holding_home_is_refused() {
        let home = dirs::home_dir().unwrap().canonicalize().unwrap();
        assert!(check_project(home.parent().unwrap(), &private().unwrap()).is_err());
    }

    #[test]
    fn a_link_near_a_store_is_refused() {
        let shared = PathBuf::from(r"C:\shared");
        let links = [Link {
            path: PathBuf::from(r"C:\p\.claude\hooks\_shared"),
            target: shared.clone(),
            at: Some("/mnt/c/shared".into()),
        }];
        let none = Private {
            home: None,
            secret: vec![],
        };
        assert!(check_links(&links, &none).is_ok());
        let secret = Private {
            home: None,
            secret: vec![shared.join("store")],
        };
        assert!(check_links(&links, &secret).is_err());
    }
}
