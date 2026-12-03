//! `pazz autosync`: keeps every git vault in step with its remote in the background, using the
//! system's own scheduler (launchd on macOS, a systemd user timer on Linux, Task Scheduler on
//! Windows) rather than a resident process.
//! Each run is an ordinary `pazz sync --all`, without a terminal: it pulls and pushes what verifies,
//! and stops at anything that needs you (a conflict, a change to who can read or sign, a locked
//! vault when a merge must be signed). Those land in the log and in `pazz doctor`.
use crate::vault;
use anyhow::{Context, Result, bail};
use std::path::PathBuf;
use std::process::Command;

#[cfg(unix)]
const LABEL: &str = "au.com.inzinity.pazz.autosync";
#[cfg(windows)]
const TASK: &str = "pazz-autosync";

pub fn log_path() -> PathBuf {
    vault::config_root().join("autosync.log")
}

/// The pazz to schedule: this very binary, named by a stable link on PATH where one leads to it
/// (Homebrew's `bin/pazz` survives upgrades; the versioned path behind it doesn't).
#[cfg(unix)]
fn pazz_path() -> Result<PathBuf> {
    let me = std::env::current_exe()?.canonicalize()?;
    let link = std::env::var_os("PATH").and_then(|p| {
        std::env::split_paths(&p)
            .filter(|d| d.is_absolute())
            .map(|d| d.join("pazz"))
            .find(|f| f.canonicalize().is_ok_and(|c| c == me))
    });
    Ok(link.unwrap_or(me))
}

/// Not canonicalized: on Windows that gives a `\\?\` path, not the one you installed.
#[cfg(windows)]
fn pazz_path() -> Result<PathBuf> {
    Ok(std::env::current_exe()?)
}

/// A path for a systemd unit: specifiers (`%`), variables (`$`), quotes and backslashes escaped;
/// a line break, which would start a new directive, refused.
#[cfg(unix)]
fn systemd_path(p: &std::path::Path) -> Result<String> {
    let s = p.display().to_string();
    if s.chars().any(char::is_control) {
        bail!("{} can't be used in a systemd unit", pazz_core::clean(&s));
    }
    Ok(s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('%', "%%")
        .replace('$', "$$"))
}

#[cfg(unix)]
fn plist() -> PathBuf {
    dirs::home_dir()
        .unwrap_or_default()
        .join(format!("Library/LaunchAgents/{LABEL}.plist"))
}

#[cfg(unix)]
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
            pazz_core::clean(String::from_utf8_lossy(&o.stderr).trim())
        );
    }
    Ok(())
}

pub fn on(minutes: u64) -> Result<()> {
    if !(5..=1440).contains(&minutes) {
        bail!("--every is in minutes, from 5 to 1440");
    }
    let exe = pazz_path()?;
    std::fs::create_dir_all(vault::config_root())?;
    schedule(&exe, minutes)?;
    eprintln!(
        "autosync on: every git vault syncs every {minutes} minutes; `pazz autosync status` shows how it's going"
    );
    eprintln!("it never resolves conflicts or accepts trust changes; those wait for you to run `pazz sync`");
    Ok(())
}

#[cfg(unix)]
fn schedule(exe: &std::path::Path, minutes: u64) -> Result<()> {
    let log = log_path();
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
  <dict><key>PATH</key><string>{}</string></dict>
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
                "[Unit]\nDescription=pazz: sync vaults with their remotes\n\n[Service]\nType=oneshot\nExecStart=\"{}\" sync --all --unattended\nStandardOutput=append:{}\nStandardError=append:{}\n",
                systemd_path(exe)?,
                systemd_path(&log)?,
                systemd_path(&log)?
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
    Ok(())
}

/// Runs while you're signed in, on battery too. pazz is a console program, so `conhost --headless`
/// starts it: started directly it would flash a window on every run. Task Scheduler can't redirect
/// output, so the run writes its own log (`redirect_output`).
#[cfg(windows)]
fn schedule(exe: &std::path::Path, minutes: u64) -> Result<()> {
    let task = format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>pazz: sync git vaults with their remotes</Description></RegistrationInfo>
  <Triggers>
    <TimeTrigger>
      <StartBoundary>2026-01-01T00:00:00</StartBoundary>
      <Repetition><Interval>PT{minutes}M</Interval></Repetition>
    </TimeTrigger>
  </Triggers>
  <Principals><Principal id="Author"><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>true</StartWhenAvailable>
    <ExecutionTimeLimit>PT30M</ExecutionTimeLimit>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>%SystemRoot%\System32\conhost.exe</Command>
      <Arguments>--headless "{}" sync --all --unattended</Arguments>
    </Exec>
  </Actions>
</Task>
"#,
        exe.display()
            .to_string()
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
    );
    // closed before schtasks runs: it can't read a file another process holds open
    let file = tempfile::Builder::new().suffix(".xml").tempfile()?.into_temp_path();
    // schtasks reads task XML as UTF-16
    let bytes: Vec<u8> = [0xFF, 0xFE]
        .into_iter()
        .chain(task.encode_utf16().flat_map(u16::to_le_bytes))
        .collect();
    std::fs::write(&file, bytes)?;
    run(
        "schtasks",
        &["/Create", "/F", "/TN", TASK, "/XML", &file.display().to_string()],
    )
}

/// Points stdout and stderr, this process's and the git it runs, at the log.
#[cfg(windows)]
pub fn redirect_output() -> Result<()> {
    use std::os::windows::io::IntoRawHandle;
    unsafe extern "system" {
        fn SetStdHandle(id: u32, handle: *mut std::ffi::c_void) -> i32;
    }
    const STD_OUTPUT_HANDLE: u32 = -11i32 as u32;
    const STD_ERROR_HANDLE: u32 = -12i32 as u32;
    std::fs::create_dir_all(vault::config_root())?;
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path())?
        .into_raw_handle();
    if unsafe { SetStdHandle(STD_OUTPUT_HANDLE, log) == 0 || SetStdHandle(STD_ERROR_HANDLE, log) == 0 } {
        bail!("can't write the autosync log: {}", std::io::Error::last_os_error());
    }
    Ok(())
}

pub fn off() -> Result<()> {
    #[cfg(windows)]
    let _ = run("schtasks", &["/Delete", "/F", "/TN", TASK]);
    #[cfg(unix)]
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

#[cfg(windows)]
pub fn installed() -> bool {
    Command::new("schtasks")
        .args(["/Query", "/TN", TASK])
        .output()
        .is_ok_and(|o| o.status.success())
}

#[cfg(unix)]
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
            println!("  {}", pazz_core::clean(l));
        }
    }
    Ok(())
}

/// What `pazz doctor` should say about autosync: the last run's failure, or that no run has
/// happened for over a day (the job can't start, or the binary moved).
pub fn last_problem() -> Option<String> {
    let Ok(text) = std::fs::read_to_string(log_path()) else {
        return Some("it hasn't run yet".into());
    };
    let last_run = text.rsplit("[pazz autosync] ").next()?;
    let ran = last_run.get(..10).and_then(pazz_core::parse_date);
    if ran.is_none_or(|d| pazz_core::today() - d > 1) {
        return Some(format!(
            "no run since {}",
            pazz_core::clean(last_run.get(..16).unwrap_or("?"))
        ));
    }
    // pazz's own error line, not a secret whose name happens to contain the words
    last_run
        .lines()
        .any(|l| l.starts_with("pazz: sync failed"))
        .then(|| pazz_core::clean(&last_run.lines().skip(1).collect::<Vec<_>>().join("; ")))
}

/// Keeps the log from growing without end: past 1 MiB, only its last quarter is kept.
pub fn trim_log() {
    let p = log_path();
    if let Ok(text) = std::fs::read_to_string(&p)
        && text.len() > 1 << 20
    {
        let mut cut = text.len() - (1 << 18);
        while !text.is_char_boundary(cut) {
            cut += 1;
        }
        let from = text[cut..].find('\n').map_or(cut, |i| cut + i + 1);
        let _ = std::fs::write(&p, &text[from..]);
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn unit_paths_escape_what_systemd_would_interpret() {
        let p = std::path::Path::new("/home/a b/100%/$HOME/\"q\"");
        assert_eq!(systemd_path(p).unwrap(), "/home/a b/100%%/$$HOME/\\\"q\\\"");
        assert!(systemd_path(std::path::Path::new("/tmp/x\nExecStart=/bin/evil")).is_err());
    }
}
