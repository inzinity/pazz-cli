//! `pazz claude` and `pazz codex` on Windows. Windows has no sandbox for an agent, so the agent runs in
//! a container that mounts only this project (`pazz_sandbox_container::agent`), served by this host
//! exactly as `pazz container` serves a dev container.
use crate::ctx::Ctx;
use crate::{container, session};
use anyhow::{Result, bail};
use pazz_core::agent::Agent;
use pazz_sandbox_container::agent::{Container, host_form, image, remove_abandoned};
use std::path::Path;
use std::time::Duration;

/// The container sees all of the project, so it must not be a folder that holds your home, pazz's
/// config or a vault's store.
fn check_project(project: &Path) -> Result<()> {
    let mut private: Vec<std::path::PathBuf> = dirs::home_dir().into_iter().collect();
    private.push(crate::vault::config_root());
    private.extend(crate::vault::all()?.into_iter().map(|v| v.store));
    for p in private.iter().filter_map(|p| p.canonicalize().ok()) {
        if p.starts_with(project) {
            bail!(
                "{} holds {}; start from a project directory",
                host_form(project),
                host_form(&p)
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
    check_project(&project)?;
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
    let c = Container::start(&engine, &project, &image)?;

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
        assert!(check_project(home.parent().unwrap()).is_err());
    }
}
