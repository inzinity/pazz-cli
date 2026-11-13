//! The vault is plain age: the reference `age` tool reads it without pazz. Skipped when `age` (or
//! `expect`, for the passphrase prompt) is not installed.
mod common;
use common::*;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn tool(name: &str) -> Option<PathBuf> {
    std::env::split_paths(&std::env::var_os("PATH")?)
        .map(|d| d.join(name))
        .find(|p| p.is_file())
}

fn age_decrypt(identity: &std::path::Path, file: &std::path::Path) -> String {
    let o = Command::new(tool("age").unwrap())
        .arg("-d")
        .arg("-i")
        .arg(identity)
        .arg(file)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    String::from_utf8(o.stdout).unwrap()
}

#[test]
fn entries_are_standard_age_files() {
    let (Some(_), Some(keygen)) = (tool("age"), tool("age-keygen")) else {
        eprintln!("age not installed; skipped");
        return;
    };
    let e = Env::ready();
    let key = e.dir("key.txt");
    assert!(Command::new(keygen).arg("-o").arg(&key).status().unwrap().success());
    let public = fs::read_to_string(&key)
        .unwrap()
        .lines()
        .find_map(|l| l.strip_prefix("# public key: ").map(String::from))
        .unwrap();
    e.ok(&["init", "-p", "shared", "-r", &public], None);
    e.ok(&["insert", "shared/token"], Some("interop-value"));
    let file = e.store().join("proj/app/shared/token.age");
    assert_eq!(age_decrypt(&key, &file), "interop-value");
}

#[test]
fn the_vault_can_be_recovered_without_pazz() {
    let (Some(age), Some(expect)) = (tool("age"), tool("expect")) else {
        eprintln!("age or expect not installed; skipped");
        return;
    };
    let e = Env::ready();
    e.ok(&["insert", "db-url"], Some("recover-me"));
    let key = e.dir("recovered.txt");
    // age only reads a passphrase from a terminal; expect provides one
    let script = format!(
        "spawn {} -d -o {} {}\nexpect -re {{(?i)passphrase}}\nsend \"{PASS}\\r\"\nexpect eof\nlassign [wait] pid spawnid os_error status\nexit $status\n",
        age.display(),
        key.display(),
        e.store().join(".identity.age").display()
    );
    let o = Command::new(expect).arg("-c").arg(&script).output().unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stdout));
    assert_eq!(age_decrypt(&key, &e.store().join("proj/app/db-url.age")), "recover-me");
}
