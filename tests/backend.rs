//! Vaults kept in another store, through the reference helper (contrib/backends/pazz-backend-dir).
#![cfg(unix)]
mod common;
use common::*;
use std::fs;
use std::path::PathBuf;

const AGENT: &[(&str, &str)] = &[("CLAUDECODE", "1")];

fn helper() -> String {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("contrib/backends/pazz-backend-dir")
        .display()
        .to_string()
}

/// A backend vault named `team`, stored by the helper in `<home>/remote`, bound to proj.
fn team() -> Env {
    let e = Env::new();
    let dir = e.home.join("remote");
    fs::create_dir_all(&dir).unwrap();
    let r = e.run(
        &e.home,
        &[
            "vault",
            "add",
            "team",
            "--backend",
            &helper(),
            "--backend-arg",
            dir.to_str().unwrap(),
        ],
        None,
    );
    assert!(r.ok && r.err.contains("sees every value"), "{}", r.err);
    let proj = e.dir("proj");
    e.ok(&["bind", "team", proj.to_str().unwrap()], None);
    e
}

#[test]
fn a_backend_vault_stores_lists_and_runs_with_values_from_its_store() {
    let e = team();
    e.ok(&["insert", "db-url"], Some("postgres://from-the-store"));
    e.ok(&["--env", "prod", "insert", "db-url"], Some("prod-db"));
    // the values are where the store keeps them, not in a pazz repo
    assert_eq!(
        fs::read_to_string(e.home.join("remote/proj/app/db-url.value")).unwrap(),
        "postgres://from-the-store"
    );
    assert!(!e.store().exists());
    assert!(e.ok(&["ls"], None).contains("db-url"));
    let out = e.ok(
        &[
            "run",
            "--",
            "sh",
            "-c",
            "[ \"$DB_URL\" = postgres://from-the-store ] && echo $DB_URL",
        ],
        None,
    );
    assert_eq!(out.trim(), "***");
    let out = e.ok(
        &[
            "--env",
            "prod",
            "run",
            "--",
            "sh",
            "-c",
            "[ \"$DB_URL\" = prod-db ] && echo ok",
        ],
        None,
    );
    assert_eq!(out.trim(), "ok");
    // metadata lives in the store too
    e.ok(&["tag", "db-url", "postgres", "-d", "main database"], None);
    assert!(e.ok(&["find", "postgres"], None).contains("main database"));
    e.ok(&["rm", "-f", "db-url"], None);
    assert!(!e.home.join("remote/proj/app/db-url.value").exists());
}

#[test]
fn values_put_in_the_store_by_others_are_used_and_protections_still_apply() {
    let e = team();
    // another tool (or person) writes straight into the store
    let d = e.home.join("remote/proj/app/@prod");
    fs::create_dir_all(&d).unwrap();
    fs::write(d.join("api-key.value"), "prod-key").unwrap();
    let r = pz(&e, &["--env", "prod", "run", "--", "true"], None, AGENT);
    assert!(!r.ok && r.err.contains("protected"), "{}", r.err);
    let r = pz(&e, &["show", "--env", "prod", "api-key"], None, AGENT);
    assert!(!r.ok && !r.out.contains("prod-key"));
}

#[test]
fn git_vault_commands_explain_they_dont_apply() {
    let e = team();
    for args in [
        &["history", "x"][..],
        &["sync"],
        &["trust", "verify"],
        &["trust", "--yes"],
        &["trust", "fingerprint"],
        &["git", "log"],
        &["init"],
    ] {
        let err = e.fail(args, None);
        assert!(err.contains("another store"), "{args:?}: {err}");
    }
    // nothing to unlock: the store handles sign-in
    let r = e.run(&e.dir("proj/app"), &["unlock"], None);
    assert!(r.ok && r.err.contains("nothing to unlock"), "{}", r.err);
}

#[test]
fn a_store_cannot_hand_pazz_a_path_outside_its_names() {
    let e = team();
    fs::write(e.home.join("remote/.hidden.value"), "x").unwrap();
    fs::create_dir_all(e.home.join("remote/proj/app")).unwrap();
    fs::write(e.home.join("remote/proj/app/ok.value"), "v").unwrap();
    let ls = e.ok(&["ls", "/"], None);
    assert!(ls.contains("ok") && !ls.contains("hidden"), "{ls}");
}

#[test]
fn a_failing_helper_is_an_error_not_an_empty_vault() {
    let e = Env::new();
    // answers while it is being set up, then the store goes away
    let h = e.home.join("flaky");
    fs::write(
        &h,
        format!(
            "#!/bin/sh\n[ -e {0}/down ] && {{ echo 'store unreachable' >&2; exit 1; }}\ncat >/dev/null; echo '{{\"version\":1,\"paths\":[]}}'\n",
            e.home.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&h, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    e.ok(&["vault", "add", "team", "--backend", h.to_str().unwrap()], None);
    e.ok(&["bind", "team", e.dir("proj").to_str().unwrap()], None);
    fs::write(e.home.join("down"), "").unwrap();
    let r = e.run(&e.dir("proj/app"), &["run", "--", "echo", "ran"], None);
    assert!(
        !r.ok && !r.out.contains("ran") && r.err.contains("store unreachable"),
        "{} {}",
        r.out,
        r.err
    );
}

#[test]
fn agents_cannot_remove_from_a_store() {
    let e = team();
    e.ok(&["insert", "k"], Some("v"));
    let r = pz(&e, &["rm", "-f", "k"], None, AGENT);
    assert!(!r.ok && r.err.contains("not an agent"), "{}", r.err);
    assert!(e.home.join("remote/proj/app/k.value").exists());
}

#[test]
fn the_helper_is_kept_by_absolute_path() {
    let e = Env::new();
    let dir = e.home.join("remote");
    fs::create_dir_all(&dir).unwrap();
    let bin = e.home.join("bin");
    fs::create_dir_all(&bin).unwrap();
    std::os::unix::fs::symlink(helper(), bin.join("pazz-backend-dir")).unwrap();
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    let o = e.raw_env(
        &e.home,
        &[
            "vault",
            "add",
            "team",
            "--backend",
            "pazz-backend-dir",
            "--backend-arg",
            dir.to_str().unwrap(),
        ],
        None,
        &[("PATH", &path)],
    );
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let ls = e.ok(&["vault", "ls"], None);
    // the real file, so a later PATH (an agent's ./bin) can't swap in another program
    assert!(ls.contains("contrib/backends/pazz-backend-dir"), "{ls}");
}

#[test]
fn an_agent_session_cannot_reach_the_store_s_data_or_credentials() {
    let e = team();
    e.ok(&["insert", "k"], Some("v"));
    let bin = e.dir("fakebin");
    fs::create_dir_all(&bin).unwrap();
    let out = e.dir("out");
    fs::create_dir_all(&out).unwrap();
    std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_pazz"), bin.join("pazz")).unwrap();
    let claude = bin.join("claude");
    fs::write(
        &claude,
        format!("#!/bin/sh\n[ \"$1\" = --version ] && {{ echo '2.1.322 (Claude Code)'; exit 0; }}\ncp \"$2\" {0}/settings.json\nenv > {0}/env\n", out.display()),
    )
    .unwrap();
    fs::set_permissions(&claude, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    let o = e.raw_env(
        &e.dir("proj/app"),
        &["claude"],
        None,
        &[("PATH", &path), ("VAULT_TOKEN", "hvs.store-token")],
    );
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let settings = fs::read_to_string(out.join("settings.json")).unwrap();
    let remote = e.home.join("remote").canonicalize().unwrap();
    assert!(
        settings.contains(remote.to_str().unwrap()),
        "the store's data is denied: {settings}"
    );
    assert!(!fs::read_to_string(out.join("env")).unwrap().contains("hvs.store-token"));
}

#[test]
fn agents_cannot_move_or_overwrite_in_a_store() {
    let e = team();
    e.ok(&["insert", "k"], Some("v"));
    let r = pz(&e, &["mv", "k", "k2"], None, AGENT);
    assert!(!r.ok && r.err.contains("not an agent"), "{}", r.err);
    let r = pz(&e, &["insert", "-f", "k"], Some("new"), AGENT);
    assert!(!r.ok && r.err.contains("not an agent"), "{}", r.err);
    assert_eq!(fs::read_to_string(e.home.join("remote/proj/app/k.value")).unwrap(), "v");
    assert!(!e.home.join("remote/proj/app/k2.value").exists());
}

#[test]
fn agents_cannot_overwrite_a_store_value_through_another_case() {
    let e = team();
    e.ok(&["insert", "db-url"], Some("v"));
    let r = pz(&e, &["insert", "DB-URL"], Some("new"), AGENT);
    assert!(!r.ok && r.err.contains("not an agent"), "{}", r.err);
    assert_eq!(
        fs::read_to_string(e.home.join("remote/proj/app/db-url.value")).unwrap(),
        "v"
    );
}

/// Like `team`, but the store fails meta-get while `<home>/meta-down` exists.
fn flaky_meta() -> Env {
    let e = Env::new();
    let dir = e.home.join("remote");
    fs::create_dir_all(&dir).unwrap();
    let h = e.home.join("flaky");
    fs::write(
        &h,
        format!(
            "#!/bin/sh\nreq=$(cat)\ncase \"$req\" in *meta-get*) [ -e {0}/meta-down ] && {{ echo 'store unreachable' >&2; exit 1; }};; esac\nprintf '%s' \"$req\" | {1} \"$1\"\n",
            e.home.display(),
            helper()
        ),
    )
    .unwrap();
    fs::set_permissions(&h, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let r = e.run(
        &e.home,
        &[
            "vault",
            "add",
            "team",
            "--backend",
            h.to_str().unwrap(),
            "--backend-arg",
            dir.to_str().unwrap(),
        ],
        None,
    );
    assert!(r.ok, "{}", r.err);
    e.ok(&["bind", "team", e.dir("proj").to_str().unwrap()], None);
    e
}

#[test]
fn metadata_the_store_fails_to_give_is_never_written_back_empty() {
    let e = flaky_meta();
    e.ok(&["insert", "api-key"], Some("sk-live"));
    e.ok(&["tag", "api-key", "--host", "api.example.com"], None);
    let meta = e.home.join("remote/proj/app/api-key.meta");
    let before = fs::read_to_string(&meta).unwrap();
    fs::write(e.home.join("meta-down"), "").unwrap();
    let r = pz(&e, &["tag", "api-key", "stripe"], None, AGENT);
    assert!(!r.ok && r.err.contains("store unreachable"), "{}", r.err);
    fs::remove_file(e.home.join("meta-down")).unwrap();
    assert_eq!(fs::read_to_string(&meta).unwrap(), before);
    // malformed metadata stops writes too, rather than reading as untagged
    let bad = r#"{"hosts":"api.example.com"}"#;
    fs::write(&meta, bad).unwrap();
    let r = pz(&e, &["tag", "api-key", "stripe"], None, AGENT);
    assert!(!r.ok && r.err.contains("malformed"), "{}", r.err);
    assert_eq!(fs::read_to_string(&meta).unwrap(), bad);
}

#[test]
fn a_store_cannot_send_a_tagged_secret_to_any_host() {
    let e = team();
    e.ok(&["insert", "api-key"], Some("sk-live"));
    e.ok(&["tag", "api-key", "--host", "api.example.com"], None);
    // whoever can write the store's metadata gets no more than `pazz tag --host` allows
    for bad in [
        r#"{"hosts":["*"]}"#,
        r#"{"hosts":["api.example.com"],"reach":["*.com"]}"#,
    ] {
        fs::write(e.home.join("remote/proj/app/api-key.meta"), bad).unwrap();
        let r = pz(&e, &["tag", "api-key", "kw"], None, &[]);
        assert!(!r.ok && r.err.contains("not a hostname"), "{bad}: {}", r.err);
    }
}

#[test]
fn the_built_in_vault_client_keeps_every_metadata_field() {
    let e = Env::new();
    let (_stub, port) = kv_stub(&e);
    fs::write(e.home.join(".vault-token"), "t").unwrap();
    let addr = format!("addr=http://127.0.0.1:{port}");
    e.ok(
        &["vault", "add", "team", "--backend", "vault", "--backend-arg", &addr],
        None,
    );
    e.ok(&["bind", "team", e.dir("proj").to_str().unwrap()], None);
    e.ok(&["insert", "api-key"], Some("sk-live"));
    e.ok(&["tag", "api-key", "--host", "api.example.com"], None);
    // reach that another pazz, or a copy from a git vault, stored
    let state = e.home.join("kv.json");
    let mut s: serde_json::Value = serde_json::from_str(&fs::read_to_string(&state).unwrap()).unwrap();
    s["proj/app/api-key"]["cm"]["pazz_reach"] = "cdn.example.net".into();
    fs::write(&state, s.to_string()).unwrap();
    let before = e.ok(&["info", "api-key"], None);
    e.ok(&["tag", "api-key", "kw"], None);
    let s: serde_json::Value = serde_json::from_str(&fs::read_to_string(&state).unwrap()).unwrap();
    assert!(before.contains("(reaches cdn.example.net)"), "{before}");
    assert_eq!(s["proj/app/api-key"]["cm"]["pazz_reach"], "cdn.example.net", "{s}");
}

#[test]
fn a_helper_gets_the_base_environment_what_it_declares_and_what_you_add() {
    let e = Env::new();
    let seen = e.home.join("seen");
    let h = e.home.join("pazz-backend-envtest");
    fs::write(
        &h,
        format!(
            "#!/bin/sh\nenv > {}\ncat >/dev/null\necho '{{\"version\":1,\"paths\":[],\"env\":[\"TEST_DECL_*\"]}}'\n",
            seen.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&h, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let vars = [
        ("TEST_DECL_ONE", "1"),
        ("TEST_ADDED", "1"),
        ("TEST_LATER", "1"),
        ("TEST_OTHER", "1"),
    ];
    let o = e.raw_env(
        &e.home,
        &[
            "vault",
            "add",
            "team",
            "--backend",
            h.to_str().unwrap(),
            "--pass-env",
            "TEST_ADDED",
        ],
        None,
        &vars,
    );
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(o.status.success(), "{err}");
    assert!(err.contains("base environment and TEST_ADDED, TEST_DECL_*"), "{err}");
    let env = fs::read_to_string(&seen).unwrap();
    for (v, passed) in [
        ("TEST_DECL_ONE", true),
        ("TEST_ADDED", true),
        ("TEST_LATER", false),
        ("TEST_OTHER", false),
    ] {
        assert_eq!(env.contains(&format!("{v}=1")), passed, "{v}: {env}");
    }
    assert!(env.contains("HOME="), "{env}");

    let o = e.raw_env(
        &e.home,
        &["vault", "pin", "team", "--pass-env", "TEST_LATER"],
        None,
        &vars,
    );
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        o.status.success() && err.contains("TEST_ADDED, TEST_DECL_*, TEST_LATER"),
        "{err}"
    );
    fs::remove_file(&seen).unwrap();
    let proj = e.dir("proj");
    e.ok(&["bind", "team", proj.to_str().unwrap()], None);
    let o = e.raw_env(&proj, &["ls"], None, &vars);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let env = fs::read_to_string(&seen).unwrap();
    assert!(env.contains("TEST_LATER=1") && !env.contains("TEST_OTHER"), "{env}");

    let r = e.run(&e.home, &["vault", "pin", "team", "--pass-env", "PAZZ_VAULT"], None);
    assert!(!r.ok && r.err.contains("never reach a helper"), "{}", r.err);
}
