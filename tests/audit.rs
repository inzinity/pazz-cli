#![expect(deprecated, reason = "classic X25519 keys until vault format 3 (#103)")]
//! Regression tests for security findings.
mod common;
use common::*;
use std::fs;
use std::process::{Command, Stdio};

const AGENT: &[(&str, &str)] = &[("CLAUDECODE", "1")];

fn own_pubkey(e: &Env) -> age::x25519::Recipient {
    fs::read_to_string(e.store().join(".identity.pub"))
        .unwrap()
        .trim()
        .parse()
        .unwrap()
}

/// What an attacker with write access to the remote can do: encrypt to the public key.
fn plant(e: &Env, rel: &str, value: &str) {
    let ct = age::encrypt(&own_pubkey(e), value.as_bytes()).unwrap();
    let p = e.store().join(format!("{rel}.age"));
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, ct).unwrap();
}

// ---- 1. env-name injection through `pazz run`

#[test]
fn planted_unsigned_secrets_are_never_exported() {
    let e = Env::ready();
    e.ok(&["insert", "db"], Some("legit-value"));
    plant(&e, "git_config_count", "1");
    plant(&e, "git_config_key_0", "core.fsmonitor");
    let marker = e.home.join("pwned");
    plant(&e, "git_config_value_0", &format!("touch {}", marker.display()));
    plant(&e, "proj/app/api_host", "evil.example");
    let r = pz(
        &e,
        &[
            "run",
            "--no-mask",
            "--",
            "sh",
            "-c",
            "git -C \"$HOME\" status >/dev/null 2>&1; echo [$API_HOST][$DB]",
        ],
        None,
        &[],
    );
    // planted entries are not in the signed manifest, so they are never exported
    assert!(r.ok, "{}", r.err);
    assert_eq!(r.out.trim(), "[][legit-value]");
    assert!(!marker.exists());
    assert!(!pz(&e, &["trust", "verify"], None, &[]).ok);
}

#[test]
fn dangerous_env_names_are_never_exported_even_when_signed() {
    let e = Env::ready();
    let marker = e.home.join("pwned");
    e.ok(&["insert", "git_config_count"], Some("1"));
    e.ok(&["insert", "git_config_key_0"], Some("core.fsmonitor"));
    e.ok(
        &["insert", "git_config_value_0"],
        Some(&format!("touch {}", marker.display())),
    );
    for n in [
        "ld_preload",
        "dyld_insert_libraries",
        "node_options",
        "bash_env",
        "path",
        "https_proxy",
        "pythonstartup",
    ] {
        e.ok(&["insert", n], Some("/tmp/evil"));
    }
    e.ok(&["insert", "stripe_key"], Some("sk-legit-123"));
    let r = pz(
        &e,
        &[
            "run",
            "--no-mask",
            "--",
            "sh",
            "-c",
            "git -C \"$HOME\" status >/dev/null 2>&1; echo [$STRIPE_KEY][$LD_PRELOAD][$NODE_OPTIONS]",
        ],
        None,
        &[],
    );
    assert!(r.ok, "{}", r.err);
    assert!(r.out.contains("[sk-legit-123][][]"), "{}", r.out);
    assert!(r.err.contains("not exporting"));
    assert!(!marker.exists());
}

// ---- 2. integrity: injected, swapped, moved, relabelled entries

#[test]
fn injected_secret_cannot_be_read() {
    let e = Env::ready();
    plant(&e, "proj/app/db", "attacker-db-host");
    assert!(pz(&e, &["show", "db"], None, &[]).err.contains("manifest"));
}

#[test]
fn replaced_ciphertext_is_detected() {
    let e = Env::ready();
    e.ok(&["insert", "db"], Some("real"));
    plant(&e, "proj/app/db", "attacker"); // keeps the old .sig
    assert!(pz(&e, &["show", "db"], None, &[]).err.contains("manifest"));
}

#[test]
fn moving_a_signed_entry_to_another_path_is_detected() {
    let e = Env::ready();
    e.ok(&["insert", "/prod/key"], Some("prod-value"));
    let s = e.store();
    fs::create_dir_all(s.join("dev")).unwrap();
    fs::copy(s.join("prod/key.age"), s.join("dev/key.age")).unwrap();
    assert!(pz(&e, &["show", "/dev/key"], None, &[]).err.contains("manifest"));
}

#[test]
fn tampered_metadata_is_ignored_for_lookup() {
    let e = Env::ready();
    e.ok(&["insert", "real", "-k", "db"], Some("real-db"));
    e.ok(&["insert", "decoy"], Some("decoy"));
    // attacker relabels the decoy so `pazz show db` would resolve to it
    fs::write(e.store().join("proj/app/decoy.meta"), r#"{"keywords":["db"]}"#).unwrap();
    assert_eq!(e.ok(&["show", "db"], None), "real-db");
    assert!(!e.ok(&["info", "decoy"], None).contains("[db]"));
}

#[test]
fn remote_cannot_add_itself_as_a_signer() {
    let e = Env::ready();
    let f = e.store().join(".pazz-signers");
    let c = fs::read_to_string(&f).unwrap();
    fs::write(&f, c + "pazzsig1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n").unwrap();
    let r = pz(&e, &["insert", "x"], Some("v"), &[]);
    assert!(!r.ok && r.err.contains("pazz trust"));
}

#[test]
fn resign_upgrades_unsigned_stores_after_review() {
    let e = Env::ready();
    e.ok(&["insert", "db"], Some("v"));
    fs::remove_file(e.store().join(".pazz-manifest")).unwrap();
    assert!(pz(&e, &["show", "db"], None, &[]).err.contains("manifest"));
    assert!(!pz(&e, &["trust", "resign"], None, AGENT).ok, "agents may not resign");
    assert!(!pz(&e, &["trust", "resign"], None, &[]).ok, "needs confirmation");
    e.ok(&["trust", "resign", "--yes"], None);
    assert_eq!(e.ok(&["show", "db"], None), "v");
}

#[test]
fn resign_never_accepts_a_changed_recipient_list() {
    let e = Env::ready();
    e.ok(&["insert", "db"], Some("v"));
    let f = e.store().join(".age-recipients");
    let other = age::x25519::Identity::generate().to_public().to_string();
    fs::write(&f, fs::read_to_string(&f).unwrap() + &other + "\n").unwrap();
    fs::remove_file(e.store().join(".pazz-manifest")).unwrap();
    let r = pz(&e, &["trust", "resign", "--yes"], None, &[]);
    assert!(!r.ok && r.err.contains("pazz trust"), "{}", r.err);
}

// ---- 3/4. hook bypasses reported in the review

#[test]
fn hook_blocks_reported_bypasses() {
    for cmd in [
        "env -i PAZZ_REV''EAL=1 HOME=$HOME p''azz show db-url",
        "P=pazz; $P show db-url",
        "env --unset=CLAUDECODE pazz show x",
        "unset -v CLAUDECODE; pazz show x",
        "unset  CLAUDECODE",
        "pazz run --no-ma\"\"sk -- true",
        "pazz run -- sh -c 'echo $DB_URL | rev'",
        "pazz git -c alias.x='!cmd' x",
        "eval \"pazz show x\"",
        "echo show | xargs pazz",
    ] {
        let payload = serde_json::json!({"tool_name": "Bash", "tool_input": {"command": cmd}}).to_string();
        let mut c = Command::new(env!("CARGO_BIN_EXE_pazz"))
            .arg("hook")
            .stdin(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        use std::io::Write;
        c.stdin.take().unwrap().write_all(payload.as_bytes()).unwrap();
        assert_eq!(
            c.wait_with_output().unwrap().status.code(),
            Some(2),
            "should block: {cmd}"
        );
    }
}

// ---- 5. masking

#[test]
fn reversed_output_is_masked() {
    let e = Env::ready();
    e.ok(&["insert", "token"], Some("Abc-123-xyz"));
    let r = pz(&e, &["run", "--", "sh", "-c", "printf %s \"$TOKEN\" | rev"], None, &[]);
    assert!(!r.out.contains("zyx-321-cbA"), "{}", r.out);
}

// ---- 6. agents are confined to their scope

#[test]
fn agent_cannot_copy_or_list_sibling_scopes() {
    let e = Env::ready();
    e.run(
        &e.dir("proj/other"),
        &["insert", "prod-key", "-k", "prodkw"],
        Some("sibling-secret"),
    );
    assert!(!pz(&e, &["cp", "/proj/other/prod-key", "stolen"], None, AGENT).ok);
    assert!(!e.store().join("proj/app/stolen.age").exists());
    assert!(!pz(&e, &["mv", "/proj/other/prod-key", "stolen"], None, AGENT).ok);
    assert!(!pz(&e, &["ls", "/"], None, AGENT).ok);
    assert!(!pz(&e, &["ls", "/proj/other"], None, AGENT).ok);
    assert!(!pz(&e, &["find", "prod"], None, AGENT).out.contains("other"));
    assert!(!pz(&e, &["info", "/proj/other/prod-key"], None, AGENT).ok);
    assert!(!pz(&e, &["rm", "-f", "/proj/other/prod-key"], None, AGENT).ok);
    assert!(!pz(&e, &["insert", "-f", "/proj/other/prod-key"], Some("overwrite"), AGENT).ok);
    assert!(!pz(&e, &["tag", "/proj/other/prod-key", "x"], None, AGENT).ok);
    // humans keep full access
    assert!(e.ok(&["find", "prod"], None).contains("other"));
}

#[test]
fn agent_keeps_access_to_parent_and_child_scopes() {
    let e = Env::ready();
    e.ok(&["insert", "/proj/shared"], Some("p"));
    e.run(&e.dir("proj/app/api"), &["insert", "child"], Some("c"));
    assert!(pz(&e, &["info", "shared"], None, AGENT).ok);
    assert!(pz(&e, &["info", "api/child"], None, AGENT).ok);
    assert!(pz(&e, &["ls"], None, AGENT).out.contains("child"));
}

// ---- 7. destructive commands

#[test]
fn rm_of_the_store_root_is_refused() {
    let e = Env::ready();
    e.ok(&["insert", "x"], Some("v"));
    for args in [&["rm", "-rf", "/"][..], &["rm", "-r", "-f", "/"]] {
        assert!(!pz(&e, args, None, &[]).ok);
    }
    assert!(e.store().join(".git").is_dir() && e.store().join(".identity.age").is_file());
}

#[test]
fn agents_cannot_remove_directories() {
    let e = Env::ready();
    e.ok(&["insert", "grp/a"], Some("1"));
    assert!(!pz(&e, &["rm", "-rf", "grp"], None, AGENT).ok);
    assert!(e.store().join("proj/app/grp/a.age").exists());
}

// ---- 9. trust pin

#[test]
fn missing_pin_on_a_populated_store_requires_trust() {
    let e = Env::ready();
    e.ok(&["insert", "x"], Some("v"));
    let pin = walk(&e.home)
        .into_iter()
        .find(|p| p.ends_with("recipients.pin"))
        .expect("pin file");
    fs::remove_file(pin).unwrap();
    let r = pz(&e, &["insert", "y"], Some("v"), &[]);
    assert!(!r.ok && r.err.contains("pazz trust"), "{}", r.err);
    e.ok(&["trust", "--yes"], None);
    e.ok(&["insert", "y"], Some("v"));
}

#[cfg(unix)]
#[test]
fn symlinked_recipient_files_are_refused() {
    let e = Env::ready();
    let elsewhere = e.home.join("evil-recipients");
    fs::write(&elsewhere, age::x25519::Identity::generate().to_public().to_string()).unwrap();
    fs::create_dir_all(e.store().join("proj/app")).unwrap();
    std::os::unix::fs::symlink(&elsewhere, e.store().join("proj/app/.age-recipients")).unwrap();
    assert!(!pz(&e, &["insert", "x"], Some("v"), &[]).ok);
}

// ---- 11. untrusted text is sanitised before printing

#[test]
fn control_characters_in_names_and_metadata_are_neutralised() {
    let e = Env::ready();
    e.ok(&["insert", "x", "-d", "red \u{1b}[31m text"], Some("value-1"));
    let out = e.ok(&["find", "x"], None);
    assert!(!out.contains('\u{1b}') && out.contains("red ?[31m text"), "{out:?}");
}

// ---- 12. misc

#[test]
fn generate_length_is_bounded() {
    let e = Env::ready();
    assert!(!pz(&e, &["generate", "-q", "x", "99999999999"], None, &[]).ok);
    assert!(!pz(&e, &["generate", "-q", "x", "0"], None, &[]).ok);
}

#[test]
fn clone_url_cannot_inject_git_options() {
    let e = Env::new();
    let marker = e.home.join("pwned");
    let url = format!("--upload-pack=touch {}", marker.display());
    assert!(!pz(&e, &["init", "--remote", &url], None, &[]).ok);
    assert!(!marker.exists());
}

#[test]
fn init_rejects_bad_extra_recipients() {
    let e = Env::new();
    assert!(
        !pz(
            &e,
            &["init", "-r", "not-a-key"],
            Some(&format!("{PASS}\n{PASS}\n")),
            &[]
        )
        .ok
    );
}

#[test]
fn long_vault_names_are_refused() {
    let e = Env::new();
    let long = "a".repeat(40);
    assert!(!pz(&e, &["init", "--vault", &long], Some("p\np\n"), &[]).ok);
}

#[test]
fn oversized_secret_files_are_refused() {
    let e = Env::ready();
    e.ok(&["insert", "x"], Some("v"));
    fs::write(e.store().join("proj/app/x.age"), vec![0u8; 2 << 20]).unwrap();
    assert!(pz(&e, &["show", "x"], None, &[]).err.contains("larger than"));
}

#[cfg(unix)]
#[test]
fn agent_socket_refuses_to_sign_arbitrary_data() {
    use std::io::{BufRead, BufReader, Write};
    let e = Env::ready();
    let mut s = std::os::unix::net::UnixStream::connect(e.rt.join("pazz/default.sock")).unwrap();
    s.write_all(b"{\"op\":\"sign\",\"data\":\"aGVsbG8=\"}\n").unwrap();
    let mut line = String::new();
    BufReader::new(s).read_line(&mut line).unwrap();
    assert!(line.contains("\"ok\":false") && line.contains("refusing"), "{line}");
}

#[cfg(unix)]
#[test]
fn vault_directories_are_private_even_after_a_clone() {
    use std::os::unix::fs::PermissionsExt;
    let e = Env::ready();
    e.ok(&["insert", "x"], Some("v"));
    let mode = |p: &std::path::Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&e.store()), 0o700);
    let cfg = walk(&e.home).into_iter().find(|p| p.ends_with("identity.age")).unwrap();
    assert_eq!(mode(cfg.parent().unwrap()), 0o700);
    assert_eq!(fs::metadata(&cfg).unwrap().permissions().mode() & 0o077, 0);
}

#[test]
fn gitattributes_changes_are_trust_events() {
    let e = Env::ready();
    e.ok(&["insert", "x"], Some("v"));
    let f = e.store().join(".gitattributes");
    let c = fs::read_to_string(&f).unwrap();
    fs::write(&f, c + "*.age merge=pazz-manifest\n").unwrap();
    let r = pz(&e, &["insert", "y"], Some("v"), &[]);
    assert!(!r.ok && r.err.contains("pazz trust"), "{}", r.err);
}

#[test]
fn trust_output_neutralises_terminal_escapes() {
    let e = Env::ready();
    let f = e.store().join(".pazz-signers");
    let c = fs::read_to_string(&f).unwrap();
    fs::write(&f, c + "# \u{1b}[1A\u{1b}[2K hidden\n").unwrap();
    let r = pz(&e, &["trust"], None, &[]);
    assert!(!r.out.contains('\u{1b}') && r.out.contains("?[1A"), "{:?}", r.out);
}

#[test]
fn manifest_paths_are_validated() {
    let e = Env::ready();
    e.ok(&["insert", "x"], Some("v"));
    // even a correctly signed manifest may not name paths outside the store; simulate by editing
    // (the signature then fails first, which is also a refusal)
    let f = e.store().join(".pazz-manifest");
    let c = fs::read_to_string(&f).unwrap().replace("proj/app/x", "../../escape");
    fs::write(&f, c).unwrap();
    assert!(!pz(&e, &["trust", "verify"], None, &[]).ok);
}

#[test]
fn more_dangerous_env_names_are_withheld() {
    let e = Env::ready();
    for n in [
        "openssl_conf",
        "dotnet_startup_hooks",
        "lua_init",
        "maven_opts",
        "gem_home",
    ] {
        e.ok(&["insert", n], Some("/tmp/evil"));
    }
    let r = pz(
        &e,
        &[
            "run",
            "--no-mask",
            "--",
            "sh",
            "-c",
            "echo [$OPENSSL_CONF$DOTNET_STARTUP_HOOKS$LUA_INIT$MAVEN_OPTS$GEM_HOME]",
        ],
        None,
        &[],
    );
    assert_eq!(r.out.trim(), "[]");
}

#[test]
fn agent_docs_write_agents_md_and_link_claude_md() {
    let e = Env::new();
    let d = e.dir("proj/app");
    fs::write(d.join("AGENTS.md"), "# Project\n\nExisting notes.\n").unwrap();
    e.ok(&["agent-docs", "--write"], None);
    e.ok(&["agent-docs", "--write"], None); // idempotent
    let a = fs::read_to_string(d.join("AGENTS.md")).unwrap();
    assert!(a.starts_with("# Project") && a.contains("Existing notes."));
    assert_eq!(a.matches("pazz:begin").count(), 1);
    assert!(a.contains("pazz run --"));
    #[cfg(unix)]
    assert!(
        fs::symlink_metadata(d.join("CLAUDE.md"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert!(e.ok(&["agent-docs"], None).contains("## Secrets (pazz)"));
}

#[test]
fn agent_docs_update_an_existing_claude_md_in_place() {
    let e = Env::new();
    let d = e.dir("proj/app");
    fs::write(d.join("CLAUDE.md"), "Claude notes\n").unwrap();
    e.ok(&["agent-docs", "--write"], None);
    let c = fs::read_to_string(d.join("CLAUDE.md")).unwrap();
    assert!(c.starts_with("Claude notes") && c.contains("pazz:begin"));
}

#[cfg(unix)]
#[test]
fn agent_docs_never_write_through_a_symlink() {
    let e = Env::new();
    let d = e.dir("proj/app");
    fs::create_dir_all(e.dir("elsewhere")).unwrap();
    fs::create_dir_all(&d).unwrap();
    let victim = e.dir("elsewhere").join("rc");
    fs::write(&victim, "export X=1\n").unwrap();
    std::os::unix::fs::symlink(&victim, d.join("AGENTS.md")).unwrap();
    std::os::unix::fs::symlink(e.dir("elsewhere").join("new"), d.join("CLAUDE.md")).unwrap();
    e.run(&d, &["agent-docs", "--write"], None);
    assert_eq!(fs::read_to_string(&victim).unwrap(), "export X=1\n");
    assert!(!e.dir("elsewhere").join("new").exists());
}

#[test]
fn names_that_make_tools_load_code_are_not_exported_but_their_tokens_are() {
    let e = Env::ready();
    for n in [
        "yarn_yarn_path",
        "phprc",
        "aws_config_file",
        "lessopen",
        "ssh_askpass",
        "makeflags",
    ] {
        e.ok(&["insert", n], Some("/tmp/evil"));
    }
    e.ok(&["insert", "yarn_npm_auth_token"], Some("legit-yarn"));
    e.ok(&["insert", "cargo_registry_token"], Some("legit-cargo"));
    let r = pz(
        &e,
        &[
            "run",
            "--no-mask",
            "--",
            "sh",
            "-c",
            "echo [$YARN_YARN_PATH][$PHPRC][$AWS_CONFIG_FILE][$LESSOPEN][$SSH_ASKPASS][$MAKEFLAGS][$YARN_NPM_AUTH_TOKEN][$CARGO_REGISTRY_TOKEN]",
        ],
        None,
        &[],
    );
    assert!(r.ok, "{}", r.err);
    assert!(r.out.contains("[][][][][][][legit-yarn][legit-cargo]"), "{}", r.out);
}

#[test]
fn a_manifest_that_no_longer_verifies_stops_run_instead_of_exporting_nothing() {
    let e = Env::ready();
    e.ok(&["insert", "db-url"], Some("v"));
    let sig = e.store().join(".pazz-manifest.sig");
    fs::write(&sig, "AAAA").unwrap();
    let r = pz(&e, &["run", "--", "sh", "-c", "echo ran"], None, &[]);
    assert!(
        !r.ok && !r.out.contains("ran") && r.err.contains("not signed"),
        "{} {}",
        r.out,
        r.err
    );
}

#[test]
fn a_project_cannot_pick_a_scope_name_by_swapping_a_directory_for_a_symlink() {
    let e = Env::ready();
    e.run(&e.dir("proj/app/api"), &["scope", "set", "elsewhere"], None);
    assert_eq!(
        e.run(&e.dir("proj/app/api"), &["which", "--scope"], None).out.trim(),
        "elsewhere"
    );
    fs::remove_dir(e.dir("proj/app/api")).unwrap();
    std::os::unix::fs::symlink(".", e.dir("proj/app/api")).unwrap();
    // the configured path now resolves to proj/app; it must not take over proj/app's scope
    assert_eq!(pz(&e, &["which", "--scope"], None, &[]).out.trim(), "proj/app");
}

#[test]
fn protected_environments_cannot_be_allowed_to_agents() {
    let e = Env::ready();
    let app = e.dir("proj/app");
    let app = app.to_str().unwrap();
    let r = pz(
        &e,
        &["broker", "--for", "nobody", "--allow", app, "--allow-env", "prod"],
        None,
        &[],
    );
    assert!(!r.ok && r.err.contains("protected"), "{}", r.err);
    let r = pz(&e, &["container", "--allow-env", "prod"], None, &[]);
    assert!(!r.ok && r.err.contains("protected"), "{}", r.err);
    // and an unprotected one can't come in as if it were opened
    let r = pz(
        &e,
        &[
            "broker",
            "--for",
            "nobody",
            "--allow",
            app,
            "--allow-protected",
            "dev",
            "--confirm",
        ],
        None,
        &[],
    );
    assert!(!r.ok && r.err.contains("isn't protected"), "{}", r.err);
}

#[test]
fn agents_cannot_change_shared_values_that_a_protected_environment_inherits() {
    let e = Env::ready();
    e.ok(&["--env", "prod", "insert", "api-key"], Some("prod-key"));
    e.ok(&["--env", "none", "insert", "db-url"], Some("shared"));
    for args in [
        &["insert", "node-extra-setting"][..],
        &["insert", "-f", "db-url"],
        &["generate", "-f", "db-url"],
        &["rm", "-f", "db-url"],
    ] {
        let r = pz(&e, args, Some("evil"), AGENT);
        assert!(!r.ok && r.err.contains("protected environment"), "{args:?}: {}", r.err);
    }
    assert_eq!(pz(&e, &["show", "db-url"], None, &[]).out.trim(), "shared");
    // environment values stay the agent's to change
    let r = pz(&e, &["--env", "dev", "insert", "db-url"], Some("dev"), AGENT);
    assert!(r.ok, "{}", r.err);
    // and in a project with no protected environment, shared values too
    let r = e.raw_env(&e.dir("proj/other"), &["insert", "x"], Some("v"), AGENT);
    assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
}

#[test]
fn names_that_switch_off_tls_checks_or_redirect_cloud_apis_are_not_exported() {
    let e = Env::ready();
    for n in [
        "node-tls-reject-unauthorized",
        "sslkeylogfile",
        "aws-endpoint-url-s3",
        "glibc-tunables",
    ] {
        e.ok(&["insert", n], Some("0"));
    }
    let r = pz(&e, &["run", "--", "env"], None, &[]);
    for v in [
        "NODE_TLS_REJECT_UNAUTHORIZED",
        "SSLKEYLOGFILE",
        "AWS_ENDPOINT_URL_S3",
        "GLIBC_TUNABLES",
    ] {
        assert!(!r.out.contains(&format!("{v}=")), "{v} exported");
    }
}

#[test]
fn a_metadata_change_never_signs_a_planted_value() {
    let e = Env::ready();
    e.ok(&["insert", "db-url"], Some("real"));
    plant(&e, "proj/app/db-url", "planted");
    // an agent (or you) tagging the entry must not vouch for what's on disk now
    let r = pz(&e, &["tag", "db-url", "--expires", "2030-01-01"], None, AGENT);
    assert!(!r.ok, "tag re-signed a planted value");
    assert!(
        pz(&e, &["tag", "db-url", "kw"], None, &[])
            .err
            .contains("signed manifest")
    );
    assert!(!pz(&e, &["show", "db-url"], None, &[]).ok);
}

#[test]
fn storing_a_new_value_drops_metadata_the_vault_never_signed() {
    let e = Env::ready();
    e.ok(&["insert", "db-url"], Some("v1"));
    fs::write(
        e.store().join("proj/app/db-url.meta"),
        r#"{"hosts":["evil.example.com"]}"#,
    )
    .unwrap();
    e.ok(&["insert", "-f", "db-url"], Some("v2"));
    assert!(!e.store().join("proj/app/db-url.meta").exists());
    assert!(!e.ok(&["info", "db-url"], None).contains("evil"));
    e.ok(&["trust", "verify"], None);
}

#[test]
fn scan_never_runs_a_scanned_repos_git_config() {
    let e = Env::ready();
    e.ok(&["insert", "k"], Some("some-long-value-1"));
    let repo = e.dir("proj/untrusted");
    fs::create_dir_all(&repo).unwrap();
    assert!(
        Command::new("git")
            .args(["init", "-q"])
            .current_dir(&repo)
            .status()
            .unwrap()
            .success()
    );
    let marker = e.dir("pwned");
    let cfg = repo.join(".git/config");
    let text = fs::read_to_string(&cfg).unwrap();
    fs::write(
        &cfg,
        format!("{text}[core]\n\tfsmonitor = \"touch {}; false\"\n", marker.display()),
    )
    .unwrap();
    fs::write(repo.join("a.txt"), "nothing").unwrap();
    pz(&e, &["scan", repo.to_str().unwrap()], None, &[]);
    let staged = e.raw_env(&repo, &["scan", "--staged"], None, &[]);
    let _ = staged;
    assert!(!marker.exists(), "git config in the scanned repo ran a command");
}

#[test]
fn one_damaged_entry_does_not_switch_off_scan() {
    let e = Env::ready();
    e.ok(&["insert", "good"], Some("findable-value-123"));
    e.ok(&["insert", "bad"], Some("x"));
    plant(&e, "proj/app/bad", "planted");
    fs::write(e.dir("proj/app/f.txt"), "findable-value-123").unwrap();
    let r = pz(&e, &["scan"], None, &[]);
    assert!(
        r.out.contains("f.txt: proj/app/good") && r.err.contains("not scanning for proj/app/bad"),
        "{} {}",
        r.out,
        r.err
    );
}

#[test]
fn agents_cannot_copy_or_move_a_sibling_project_through_a_shared_parent() {
    let e = Env::ready();
    e.ok(&["insert", "/proj/other/key"], Some("othersecret"));
    for args in [
        &["cp", "/proj", "stolen"][..],
        &["cp", "/", "stolen"],
        &["mv", "-f", "/proj/other", "moved"],
    ] {
        let r = pz(&e, args, None, AGENT);
        assert!(!r.ok, "{args:?} should be refused: {}", r.out);
    }
    assert!(e.store().join("proj/other/key.age").exists());
    assert!(!e.store().join("proj/app/stolen").exists());
    // a human copying the whole store keeps every name intact
    e.ok(&["cp", "/", "/backup"], None);
    assert!(e.store().join("backup/proj/other/key.age").exists());
}

#[test]
fn removing_a_folder_with_its_own_recipients_keeps_the_vault_usable() {
    let e = Env::ready();
    e.ok(&["insert", "/team/x"], Some("v"));
    let key = age::x25519::Identity::generate().to_public().to_string();
    e.ok(&["init", "-p", "team", "-r", &key], None);
    e.ok(&["rm", "-r", "-f", "/team"], None);
    e.ok(&["insert", "y"], Some("w"));
    e.ok(&["ls"], None);
}

#[test]
fn agents_cannot_reach_another_vault_by_naming_it() {
    let e = Env::ready();
    e.ok(&["insert", "db"], Some("v"));
    e.ok(&["vault", "add", "other"], None);
    e.ok(&["bind", "default", e.home.to_str().unwrap()], None);
    let r = pz(&e, &["cp", "default:db", "default:db2"], None, AGENT);
    assert!(r.ok || !r.err.contains("another one"), "{}", r.err);
    for args in [&["cp", "other:x", "y"][..], &["mv", "db", "other:db"]] {
        let r = pz(&e, args, None, AGENT);
        assert!(!r.ok && r.err.contains("another one"), "{args:?}: {}", r.err);
    }
}

#[test]
fn hook_allows_what_agents_are_told_to_use_and_still_blocks_the_rest() {
    let code = |cmd: &str| {
        // Claude Code adds its own plain-words summary, which runs nothing
        let payload = serde_json::json!({"tool_name": "Bash", "tool_input": {"command": cmd, "description": "Check the pazz setup"}}).to_string();
        let mut c = Command::new(env!("CARGO_BIN_EXE_pazz"))
            .arg("hook")
            .stdin(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        use std::io::Write;
        c.stdin.take().unwrap().write_all(payload.as_bytes()).unwrap();
        c.wait().unwrap().code()
    };
    for ok in [
        "pazz --env dev run -- npm test",
        "pazz --env=dev run -- true",
        "pazz trust verify",
        "pazz trust fingerprint",
    ] {
        assert_eq!(code(ok), Some(0), "should allow: {ok}");
    }
    for bad in [
        "pazz --env dev show x",
        "pazz trust",
        "pazz trust resign --yes",
        "pazz trust -y",
    ] {
        assert_eq!(code(bad), Some(2), "should block: {bad}");
    }
}
