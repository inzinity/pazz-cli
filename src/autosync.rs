//! `pazz autosync`: keeps every vault in step with its remote in the background, using the system's
//! own scheduler (launchd on macOS, a systemd user timer on Linux) rather than a resident process.
//! Each run is an ordinary `pazz sync --all`, without a terminal: it pulls and pushes what verifies,
//! and stops at anything that needs you (a conflict, a change to who can read or sign, a locked
//! vault when a merge must be signed). Those land in the log and in `pazz doctor`.
use crate::{guard, vault};
use anyhow::{Context, Result, bail};
use std::path::PathBuf;
use std::process::Command;

const LABEL: &str = "dev.pazz.autosync";

pub fn log_path() -> PathBuf {
    vault::config_root().join("autosync.log")
}

/// The pazz to schedule: the one found on PATH (e.g. Homebrew's stable link) rather than a
/// versioned path an upgrade would remove.
fn pazz_path() -> Result<PathBuf> {
    if let Some(p) =
        std::env::var_os("PATH").and_then(|p| std::env::split_paths(&p).map(|d| d.join("pazz")).find(|f| f.is_file()))
    {
        return Ok(p);
    }
    Ok(std::env::current_exe()?)
}

fn plist() -> PathBuf {
    dirs::home_dir()
        .unwrap_or_default()
        .join(format!("Library/LaunchAgents/{LABEL}.plist"))
}

fn units() -> (PathBuf, PathBuf) {
    let d = dirs::config_dir().unwrap_or_default().join("systemd/user");
    (d.join("pazz-autosync.service"), d.join("pazz-autosync.timer"))
}

fn run(cmd: &str, args: &[&str]) -> Result<()> {
    let o = Command::new(cmd)
        .args(args)
        .output()
        .with_context(|| format!("running {cmd}"))?;
    if !o.status.success() {
        bail!(
            "{cmd} {}: {}",
            args.join(" "),
            guard::clean(String::from_utf8_lossy(&o.stderr).trim())
        );
    }
    Ok(())
}

pub fn on(minutes: u64) -> Result<()> {
    guard::require_human("autosync")?;
    if !(5..=1440).contains(&minutes) {
        bail!("--every is in minutes, from 5 to 1440");
    }
    let exe = pazz_path()?;
    let log = log_path();
    std::fs::create_dir_all(vault::config_root())?;
    let path = std::env::var("PATH").unwrap_or_default();
    let xml = |s: &str| s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
    if cfg!(target_os = "macos") {
        let p = plist();
        std::fs::create_dir_all(p.parent().context("bad path")?)?;
        std::fs::write(
            &p,
            format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>{LABEL}</string>
  <key>ProgramArguments</key>
  <array><string>{}</string><string>sync</string><string>--all</string><string>--unattended</string></array>
  <key>StartInterval</key><integer>{}</integer>
  <key>EnvironmentVariables</key>
  <dict><key>PATH</key><string>{}</string><key>GIT_TERMINAL_PROMPT</key><string>0</string></dict>
  <key>StandardOutPath</key><string>{}</string>
  <key>StandardErrorPath</key><string>{}</string>
</dict>
</plist>
"#,
                xml(&exe.display().to_string()),
                minutes * 60,
                xml(&path),
                xml(&log.display().to_string()),
                xml(&log.display().to_string()),
            ),
        )?;
        let domain = format!("gui/{}", unsafe { libc::getuid() });
        let _ = run("launchctl", &["bootout", &format!("{domain}/{LABEL}")]);
        run("launchctl", &["bootstrap", &domain, &p.display().to_string()])?;
    } else {
        let (svc, timer) = units();
        std::fs::create_dir_all(svc.parent().context("bad path")?)?;
        std::fs::write(
            &svc,
            format!(
                "[Unit]\nDescription=pazz: sync vaults with their remotes\n\n[Service]\nType=oneshot\nEnvironment=GIT_TERMINAL_PROMPT=0\nExecStart=\"{}\" sync --all --unattended\nStandardOutput=append:{}\nStandardError=append:{}\n",
                exe.display(),
                log.display(),
                log.display()
            ),
        )?;
        std::fs::write(
            &timer,
            format!(
                "[Unit]\nDescription=pazz: sync vaults every {minutes} minutes\n\n[Timer]\nOnBootSec=2min\nOnUnitActiveSec={minutes}min\n\n[Install]\nWantedBy=timers.target\n"
            ),
        )?;
        run("systemctl", &["--user", "daemon-reload"])?;
        run("systemctl", &["--user", "enable", "--now", "pazz-autosync.timer"])?;
    }
    eprintln!("autosync on: every vault syncs every {minutes} minutes; `pazz autosync status` shows how it's going");
    eprintln!("it never resolves conflicts or accepts trust changes; those wait for you to run `pazz sync`");
    Ok(())
}

pub fn off() -> Result<()> {
    guard::require_human("autosync")?;
    if cfg!(target_os = "macos") {
        let _ = run(
            "launchctl",
            &["bootout", &format!("gui/{}/{LABEL}", unsafe { libc::getuid() })],
        );
        let _ = std::fs::remove_file(plist());
    } else {
        let _ = run("systemctl", &["--user", "disable", "--now", "pazz-autosync.timer"]);
        let (svc, timer) = units();
        let _ = std::fs::remove_file(svc);
        let _ = std::fs::remove_file(timer);
        let _ = run("systemctl", &["--user", "daemon-reload"]);
    }
    eprintln!("autosync off");
    Ok(())
}

pub fn installed() -> bool {
    if cfg!(target_os = "macos") {
        plist().exists()
    } else {
        units().1.exists()
    }
}

pub fn status() -> Result<()> {
    println!("autosync {}", if installed() { "on" } else { "off" });
    if let Ok(text) = std::fs::read_to_string(log_path()) {
        let lines: Vec<&str> = text.lines().collect();
        for l in &lines[lines.len().saturating_sub(15)..] {
            println!("  {}", guard::clean(l));
        }
    }
    Ok(())
}

/// The last run's problem, if it had one: for `pazz doctor`.
pub fn last_problem() -> Option<String> {
    let text = std::fs::read_to_string(log_path()).ok()?;
    let last_run = text.rsplit("[pazz autosync] ").next()?;
    last_run
        .contains("sync failed")
        .then(|| guard::clean(&last_run.lines().skip(1).collect::<Vec<_>>().join("; ")))
}
