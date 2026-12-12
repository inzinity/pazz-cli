#![expect(deprecated, reason = "classic X25519 keys until vault format 3 (#103)")]
//! Environments: `@env` levels inside scopes, defaults per directory, protection from agents.
mod common;
use common::*;
use std::fs;

const AGENT: &[(&str, &str)] = &[("CLAUDECODE", "1")];

fn pz(e: &Env, args: &[&str], envs: &[(&str, &str)]) -> Out {
    common::pz(e, args, None, envs)
}

fn seeded() -> Env {
    let e = Env::ready();
    e.ok(&["insert", "db-url"], Some("shared-db"));
    e.ok(&["insert", "api-key"], Some("shared-key"));
    e.ok(&["--env", "dev", "insert", "db-url"], Some("dev-db"));
    e.ok(&["--env", "prod", "insert", "db-url"], Some("prod-db"));
    e
}

/// Agents can't use --no-mask; compare inside the command instead.
fn agent_sees(e: &Env, args: &[&str], db: &str) -> bool {
    let mut a = args.to_vec();
    let check = format!("[ \"$DB_URL\" = '{db}' ] && echo match");
    a.extend(["run", "--", "sh", "-c", &check]);
    let r = pz(e, &a, AGENT);
    r.ok && r.out.contains("match")
}

fn env_of(e: &Env, args: &[&str], envs: &[(&str, &str)]) -> Out {
    let mut a = args.to_vec();
    a.extend(["run", "--no-mask", "--", "sh", "-c", "echo [$DB_URL][$API_KEY]"]);
    pz(e, &a, envs)
}

#[test]
fn environment_values_are_stored_under_an_at_level() {
    let e = seeded();
    assert!(e.store().join("proj/app/@dev/db-url.age").is_file());
    assert!(e.store().join("proj/app/@prod/db-url.age").is_file());
    assert!(e.store().join("proj/app/db-url.age").is_file());
}

#[test]
fn run_overlays_the_selected_environment_on_shared_values() {
    let e = seeded();
    assert_eq!(env_of(&e, &[], &[]).out.trim(), "[shared-db][shared-key]");
    assert_eq!(env_of(&e, &["--env", "dev"], &[]).out.trim(), "[dev-db][shared-key]");
    assert_eq!(env_of(&e, &["--env", "prod"], &[]).out.trim(), "[prod-db][shared-key]");
    assert_eq!(
        env_of(&e, &[], &[("PAZZ_ENV", "dev")]).out.trim(),
        "[dev-db][shared-key]"
    );
    assert_eq!(
        env_of(&e, &["--env", "test"], &[]).out.trim(),
        "[shared-db][shared-key]"
    );
}

#[test]
fn deeper_scope_beats_environment_of_a_parent() {
    let e = seeded();
    e.run(
        &e.dir("proj/app/api"),
        &["--env", "none", "insert", "db-url"],
        Some("api-db"),
    );
    let r = e.run(
        &e.dir("proj/app/api"),
        &["--env", "dev", "run", "--no-mask", "--", "sh", "-c", "echo $DB_URL"],
        None,
    );
    assert_eq!(r.out.trim(), "api-db");
}

#[test]
fn show_and_info_follow_the_environment() {
    let e = seeded();
    assert_eq!(e.ok(&["--env", "dev", "show", "db-url"], None), "dev-db");
    assert_eq!(e.ok(&["show", "db-url"], None), "shared-db");
    assert_eq!(e.ok(&["show", "@prod/db-url"], None), "prod-db");
    let info = e.ok(&["info", "db-url"], None);
    assert!(
        info.contains("also: proj/app/@dev/db-url") && info.contains("also: proj/app/@prod/db-url"),
        "{info}"
    );
}

#[test]
fn directory_default_environment_applies_and_none_overrides_it() {
    let e = seeded();
    e.ok(&["env", "set", "dev"], None);
    assert_eq!(env_of(&e, &[], &[]).out.trim(), "[dev-db][shared-key]");
    assert_eq!(
        env_of(&e, &["--env", "none"], &[]).out.trim(),
        "[shared-db][shared-key]"
    );
    assert!(e.ok(&["env", "ls"], None).contains("-> dev"));
    e.ok(&["env", "unset"], None);
    assert_eq!(env_of(&e, &[], &[]).out.trim(), "[shared-db][shared-key]");
}

#[test]
fn agents_cannot_use_protected_environments_by_any_route() {
    let e = seeded();
    assert!(agent_sees(&e, &[], "shared-db"));
    assert!(agent_sees(&e, &["--env", "dev"], "dev-db"));
    for args in [
        &["--env", "prod", "run", "--", "true"][..],
        &["--env", "production", "run", "--", "true"],
        &["info", "@prod/db-url"],
        &["--env", "prod", "insert", "x"],
        &["rm", "-f", "@prod/db-url"],
        &["tag", "@prod/db-url", "k"],
        &["generate", "-q", "@prod/new"],
    ] {
        let r = pz(&e, args, AGENT);
        assert!(!r.ok && r.err.contains("protected"), "{args:?}: {}", r.err);
    }
    let r = pz(&e, &["run", "--", "true"], &[("CLAUDECODE", "1"), ("PAZZ_ENV", "prod")]);
    assert!(!r.ok);
    // a protected directory default stops agents rather than silently falling back
    e.ok(&["env", "set", "prod"], None);
    assert!(pz(&e, &["run", "--", "true"], AGENT).err.contains("protected"));
    assert!(e.store().join("proj/app/@prod/db-url.age").is_file());
}

#[test]
fn protection_is_configurable_but_only_by_humans() {
    let e = seeded();
    assert!(!pz(&e, &["env", "protect", "staging"], AGENT).ok);
    assert!(!pz(&e, &["env", "unprotect", "prod"], AGENT).ok);
    assert!(!pz(&e, &["env", "set", "prod"], AGENT).ok);
    e.ok(&["env", "protect", "staging"], None);
    e.ok(&["--env", "staging", "insert", "db-url"], Some("stg"));
    assert!(!agent_sees(&e, &["--env", "staging"], "stg"));
    // a new vault keeps production from agents for everyone who uses it: no one opens it on
    // their own machine alone
    let r = pz(&e, &["env", "unprotect", "prod"], &[]);
    assert!(!r.ok && r.err.contains("--team"), "{}", r.err);
    assert!(!agent_sees(&e, &["--env", "prod"], "prod-db"));
    assert!(!pz(&e, &["env", "unprotect", "prod", "--team"], AGENT).ok);
    e.ok(&["env", "unprotect", "prod", "--team"], None);
    e.ok(&["env", "unprotect", "prod"], None);
    assert!(agent_sees(&e, &["--env", "prod"], "prod-db"));
}

#[test]
fn environment_names_are_validated() {
    let e = seeded();
    for bad in ["PROD", "a b", "../x", "none-but-too-long-for-an-environment-name"] {
        assert!(!pz(&e, &["--env", bad, "run", "--", "true"], &[]).ok, "{bad}");
    }
    assert!(!pz(&e, &["insert", "@BAD/x"], &[]).ok);
}

#[test]
fn each_environment_can_have_its_own_recipients() {
    let e = seeded();
    let ops = age::x25519::Identity::generate();
    e.ok(&["init", "-p", "@prod", "-r", &ops.to_public().to_string()], None);
    let ct = fs::read(e.store().join("proj/app/@prod/db-url.age")).unwrap();
    assert_eq!(age::decrypt(&ops, &ct).unwrap(), b"prod-db");
    let dev = fs::read(e.store().join("proj/app/@dev/db-url.age")).unwrap();
    assert!(age::decrypt(&ops, &dev).is_err(), "other environments stay private");
}

#[test]
fn find_shows_environment_entries() {
    let e = seeded();
    let out = e.ok(&["find", "db-url"], None);
    assert!(out.contains("proj/app/@prod/db-url") && out.contains("proj/app/db-url"));
}

#[test]
fn a_directory_named_like_an_environment_does_not_select_it() {
    let e = seeded();
    let d = e.dir("proj/app/@prod");
    fs::create_dir_all(&d).unwrap();
    let r = e.raw_env(&d, &["run", "--", "sh", "-c", "echo [$DB_URL]"], None, AGENT);
    assert!(!r.status.success(), "{}", String::from_utf8_lossy(&r.stdout));
    assert!(!String::from_utf8_lossy(&r.stdout).contains("prod-db"));
}

#[test]
fn agents_cannot_move_protected_entries_with_their_directory() {
    let e = seeded();
    let r = pz(&e, &["mv", "/proj/app", "/proj/app/moved"], AGENT);
    assert!(!r.ok && r.err.contains("protected"), "{}", r.err);
    assert!(e.store().join("proj/app/@prod/db-url.age").is_file());
}

#[test]
fn folder_commands_mean_the_folder_whatever_the_default_environment() {
    let e = seeded();
    e.ok(&["--env", "none", "insert", "sub/a"], Some("1"));
    let app = e.dir("proj/app");
    e.ok(&["env", "set", "dev", app.to_str().unwrap()], None);
    assert!(e.ok(&["ls", "sub"], None).contains('a'));
    e.ok(&["rm", "-r", "-f", "sub"], None);
    assert!(!e.store().join("proj/app/sub/a.age").exists());
}

#[test]
fn a_shared_value_beside_a_protected_environment_is_stored_only_on_purpose() {
    let e = seeded();
    // seeded has @prod values: a new shared one would reach agents and prod alike
    let r = e.raw(&e.dir("proj/app"), &["insert", "azure-sp"], Some("sp-secret"));
    let err = String::from_utf8_lossy(&r.stderr);
    assert!(!r.status.success() && err.contains("--env none"), "{err}");
    assert!(!e.store().join("proj/app/azure-sp.age").exists());
    e.ok(&["--env", "prod", "insert", "azure-sp"], Some("sp-secret"));
    e.ok(&["--env", "none", "insert", "shared-flag"], Some("x"));
    assert!(e.store().join("proj/app/shared-flag.age").is_file());
}
