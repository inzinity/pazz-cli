#![expect(deprecated, reason = "classic X25519 keys until vault format 3 (#103)")]
//! Onboarding and day-to-day helpers: import, run --only, request, scan, the prompt guard, doctor,
//! history and restore.
#![cfg(unix)]
mod common;
use common::*;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

const AGENT: (&str, &str) = ("CLAUDECODE", "1");

fn app(e: &Env, args: &[&str], stdin: Option<&str>, envs: &[(&str, &str)]) -> Out {
    let o = e.raw_env(&e.dir("proj/app"), args, stdin, envs);
    Out {
        ok: o.status.success(),
        out: String::from_utf8_lossy(&o.stdout).into(),
        err: String::from_utf8_lossy(&o.stderr).into(),
    }
}

#[test]
fn import_moves_dotenv_files_into_the_scope_and_their_environments() {
    let e = Env::ready();
    fs::write(
        e.dir("proj/app/.env"),
        "DB_URL=postgres://shared\nexport API_KEY=\"k-123\\n2\"\nPATH=/evil\n",
    )
    .unwrap();
    fs::write(e.dir("proj/app/.env.dev"), "DB_URL=postgres://dev\n").unwrap();
    let r = app(&e, &["import", "--dry-run"], None, &[]);
    assert!(r.ok && r.err.contains("would import 2"), "{}", r.err);
    assert!(!e.store().join("proj/app/db-url.age").exists());

    let r = app(&e, &["import", ".env", ".env.dev"], None, &[]);
    assert!(r.ok, "{}", r.err);
    assert!(
        r.err.contains("skipping PATH") && r.err.contains("rm .env"),
        "{}",
        r.err
    );
    assert!(!r.err.contains("postgres") && !r.out.contains("postgres"));
    assert_eq!(e.ok(&["show", "db-url"], None).trim(), "postgres://shared");
    assert_eq!(e.ok(&["show", "api-key"], None).trim_end(), "k-123\n2");
    assert_eq!(e.ok(&["--env", "dev", "show", "db-url"], None).trim(), "postgres://dev");
    // existing values are kept unless -f
    fs::write(e.dir("proj/app/.env"), "DB_URL=changed\n").unwrap();
    let r = app(&e, &["import"], None, &[]);
    assert!(r.err.contains("exists; kept"), "{}", r.err);
    assert_eq!(e.ok(&["show", "db-url"], None).trim(), "postgres://shared");
    e.ok(&["import", "-f"], None);
    assert_eq!(e.ok(&["show", "db-url"], None).trim(), "changed");
    e.ok(&["trust", "verify"], None);
    // templates hold no secrets
    fs::write(e.dir("proj/app/.env.example"), "DB_URL=\n").unwrap();
    assert!(app(&e, &["import", ".env.example"], None, &[]).err.contains("template"));
}

#[test]
fn import_by_an_agent_follows_the_agent_rules() {
    let e = Env::ready();
    e.ok(&["--env", "prod", "insert", "api-key"], Some("p"));
    fs::write(e.dir("proj/app/.env"), "TOKEN=abc\n").unwrap();
    fs::write(e.dir("proj/app/.env.prod"), "TOKEN=abc\n").unwrap();
    fs::write(e.dir("proj/app/.env.dev"), "TOKEN=abc\n").unwrap();
    // shared values would reach prod; prod itself is off limits
    assert!(!app(&e, &["import", ".env"], None, &[AGENT]).ok);
    assert!(!app(&e, &["import", ".env.prod"], None, &[AGENT]).ok);
    let r = app(&e, &["import", ".env.dev"], None, &[AGENT]);
    assert!(r.ok, "{}", r.err);
}

#[test]
fn run_only_gives_the_command_just_the_named_secrets() {
    let e = Env::ready();
    e.ok(&["insert", "db-url"], Some("db"));
    e.ok(&["insert", "api-key"], Some("key"));
    let r = app(
        &e,
        &[
            "run",
            "--only",
            "API_KEY",
            "--",
            "sh",
            "-c",
            "echo [${DB_URL:-none}][${#API_KEY}]",
        ],
        None,
        &[],
    );
    assert!(r.ok && r.out.contains("[none][3]"), "{} {}", r.out, r.err);
    let r = app(&e, &["run", "--only", "missing", "--", "true"], None, &[]);
    assert!(!r.ok && r.err.contains("no secret MISSING"), "{}", r.err);
}

/// Stand-ins for the desktop dialog: they answer with `value` (or cancel when it is empty).
fn dialog(e: &Env, value: &str) -> String {
    let bin = e.dir("dialogbin");
    fs::create_dir_all(&bin).unwrap();
    let body = if value.is_empty() {
        "exit 1".to_string()
    } else {
        format!(
            "printf '%s\\n' '{value}'; echo \"$*\" > {}",
            e.dir("dialog-args").display()
        )
    };
    for name in ["osascript", "zenity"] {
        let p = bin.join(name);
        fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    }
    format!("{}:{}", bin.display(), std::env::var("PATH").unwrap())
}

#[test]
fn request_asks_the_person_and_stores_what_they_type() {
    let e = Env::ready();
    let path = dialog(&e, "typed-by-human");
    let envs = [AGENT, ("PATH", path.as_str()), ("DISPLAY", ":0")];
    let r = app(&e, &["request", "stripe-key", "-d", "payments test key"], None, &envs);
    assert!(r.ok, "{}", r.err);
    assert!(!r.out.contains("typed-by-human") && !r.err.contains("typed-by-human"));
    assert_eq!(e.ok(&["show", "stripe-key"], None).trim(), "typed-by-human");
    let asked = fs::read_to_string(e.dir("dialog-args")).unwrap();
    assert!(
        asked.contains("proj/app/stripe-key") && asked.contains("payments test key"),
        "{asked}"
    );
    // the agent writes the question, so it might ask for the passphrase: never stored
    let path = dialog(&e, PASS);
    let r = app(
        &e,
        &["request", "innocent"],
        None,
        &[AGENT, ("PATH", &path), ("DISPLAY", ":0")],
    );
    assert!(!r.ok && r.err.contains("vault passphrase"), "{}", r.err);
    assert!(!e.store().join("proj/app/innocent.age").exists());
    let path = dialog(&e, "typed-by-human");
    let envs = [AGENT, ("PATH", path.as_str()), ("DISPLAY", ":0")];
    // exists: no dialog without -f
    assert!(app(&e, &["request", "stripe-key"], None, &envs).err.contains("exists"));
    // cancelled: nothing stored
    let path = dialog(&e, "");
    let r = app(
        &e,
        &["request", "other"],
        None,
        &[AGENT, ("PATH", &path), ("DISPLAY", ":0")],
    );
    assert!(!r.ok && r.err.contains("cancelled"), "{}", r.err);
    assert!(!e.store().join("proj/app/other.age").exists());
}

#[test]
fn scan_finds_stored_values_in_files_and_staged_changes_by_name_only() {
    let e = Env::ready();
    e.ok(&["insert", "api-key"], Some("leaky-value-123456"));
    e.ok(&["insert", "short"], Some("abc"));
    let dir = e.dir("proj/app");
    fs::write(dir.join("config.js"), "const k = 'leaky-value-123456';\nabc\n").unwrap();
    fs::write(dir.join("clean.txt"), "nothing here\n").unwrap();
    let r = app(&e, &["scan"], None, &[]);
    assert!(!r.ok, "a hit must fail, for hooks");
    assert!(r.out.contains("config.js: proj/app/api-key"), "{}", r.out);
    assert!(!r.out.contains("clean.txt") && !r.out.contains("short"), "{}", r.out);
    assert!(!r.out.contains("leaky-value") && !r.err.contains("leaky-value"));

    // staged: what the next commit would contain
    let git = |args: &[&str]| {
        assert!(
            std::process::Command::new("git")
                .args(args)
                .current_dir(&dir)
                .env("GIT_AUTHOR_NAME", "t")
                .env("GIT_AUTHOR_EMAIL", "t@t")
                .env("GIT_COMMITTER_NAME", "t")
                .env("GIT_COMMITTER_EMAIL", "t@t")
                .status()
                .unwrap()
                .success()
        )
    };
    git(&["init", "-q"]);
    git(&["add", "clean.txt"]);
    assert!(app(&e, &["scan", "--staged"], None, &[]).ok);
    git(&["add", "config.js"]);
    let r = app(&e, &["scan", "--staged"], None, &[]);
    assert!(!r.ok && r.out.contains("config.js"), "{}", r.out);
    // base64 of the value counts too
    fs::write(dir.join("b64.txt"), "bGVha3ktdmFsdWUtMTIzNDU2").unwrap();
    assert!(app(&e, &["scan", "b64.txt"], None, &[]).out.contains("b64.txt"));
    // agents can't decrypt everything to look
    assert!(
        app(&e, &["scan"], None, &[AGENT])
            .err
            .contains("only available outside agent sessions")
    );
}

#[test]
fn the_prompt_guard_stops_pasted_credentials_but_not_ordinary_text() {
    let e = Env::ready();
    let prompt = |text: &str| {
        let json = serde_json::json!({"hook_event_name": "UserPromptSubmit", "prompt": text}).to_string();
        e.raw_env(&e.dir("proj/app"), &["hook"], Some(&json), &[AGENT])
    };
    for bad in [
        "use this key sk-proj-abcdefghijklmnopqrstuv1234",
        "token ghp_abcdefghijklmnopqrstuvwxyz0123456789",
        "token:ghp_abcdefghijklmnopqrstuvwxyz0123456789",
        "**ghp_abcdefghijklmnopqrstuvwxyz0123456789**!",
        "aws AKIAIOSFODNN7EXAMPLE",
        "webhook secret whsec_a1b2c3d4e5f6g7h8i9j0k1l2",
        "jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
        "connect to postgres://admin:hunter2@db.example.com/app",
        "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----",
    ] {
        let o = prompt(bad);
        assert_eq!(o.status.code(), Some(2), "{bad}");
        assert!(String::from_utf8_lossy(&o.stderr).contains("pazz insert"));
    }
    for fine in [
        "refactor src/main.rs and run the tests",
        "the URL is https://example.com/a?x=1 and postgres://user:${DB_PASSWORD}@db/app",
        "sk-learn is a library",
        "sk-learn-compatible-estimator and hf_hub_download_with_retries",
        "set npm_config_registry_url and ASIA_PACIFIC_REGION_CODES",
        "DATABASE_URL=postgres://postgres:postgres@localhost:5432/app",
        "commit 3f2a9c1d8e7b6a5f4e3d2c1b0a9f8e7d6c5b4a39",
    ] {
        assert!(prompt(fine).status.success(), "{fine}");
    }
}

#[test]
fn doctor_reports_problems_and_plaintext_env_files() {
    let e = Env::ready();
    // under WSL, PATH holds Windows agent shims (/mnt/c/...), which doctor rightly fails
    let path = std::env::join_paths(
        std::env::split_paths(&std::env::var_os("PATH").unwrap()).filter(|p| !p.starts_with("/mnt")),
    )
    .unwrap();
    let path = path.to_str().unwrap();
    fs::write(e.dir("proj/app/.env"), "A=b\n").unwrap();
    let r = app(&e, &["doctor"], None, &[("PATH", path)]);
    assert!(r.ok, "{}{}", r.out, r.err);
    assert!(
        r.out.contains("scope proj/app") && r.out.contains("pazz import .env"),
        "{}",
        r.out
    );
    // a recipients change nobody trusted is a problem
    let f = e.store().join(".age-recipients");
    let text = fs::read_to_string(&f).unwrap();
    fs::write(
        &f,
        text + "age1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqs3290gq\n",
    )
    .unwrap();
    let r = app(&e, &["doctor"], None, &[("PATH", path)]);
    assert!(!r.ok && r.out.contains("pazz trust"), "{}", r.out);
}

fn head(e: &Env) -> String {
    let o = std::process::Command::new("git")
        .args(["rev-parse", "--short", "HEAD"])
        .current_dir(e.store())
        .output()
        .unwrap();
    String::from_utf8_lossy(&o.stdout).trim().to_string()
}

#[test]
fn history_lists_versions_and_restore_puts_a_signed_one_back() {
    let e = Env::ready();
    e.ok(&["insert", "db-url"], Some("first"));
    let first = head(&e);
    e.ok(&["insert", "-f", "db-url"], Some("second"));
    let h = e.ok(&["history", "db-url"], None);
    assert!(h.contains(&first) && h.lines().count() >= 3, "{h}");
    assert!(!h.contains("first") || h.contains(&first));
    e.ok(&["history", "db-url", "--restore", &first], None);
    assert_eq!(e.ok(&["show", "db-url"], None).trim(), "first");
    e.ok(&["trust", "verify"], None);
    // only humans, and only commits
    assert!(
        app(&e, &["history", "db-url", "--restore", &first], None, &[AGENT])
            .err
            .contains("only available outside")
    );
    assert!(
        e.fail(&["history", "db-url", "--restore", "HEAD:x"], None)
            .contains("not a commit")
    );
}

#[test]
fn restore_refuses_a_version_the_signers_never_vouched_for() {
    let e = Env::ready();
    e.ok(&["insert", "db-url"], Some("real"));
    // someone commits a planted ciphertext directly, without a signed manifest for it
    let pubkey: age::x25519::Recipient = fs::read_to_string(e.store().join(".identity.pub"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let ct = age::encrypt(&pubkey, b"planted").unwrap();
    let real = fs::read(e.store().join("proj/app/db-url.age")).unwrap();
    fs::write(e.store().join("proj/app/db-url.age"), ct).unwrap();
    let git = |args: &[&str]| {
        std::process::Command::new("git")
            .args(args)
            .current_dir(e.store())
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@t")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@t")
            .status()
            .unwrap()
    };
    git(&["commit", "-qam", "planted"]);
    let planted = head(&e);
    fs::write(e.store().join("proj/app/db-url.age"), &real).unwrap();
    git(&["commit", "-qam", "back"]);
    let err = e.fail(&["history", "db-url", "--restore", &planted], None);
    assert!(err.contains("isn't covered"), "{err}");
    assert_eq!(e.ok(&["show", "db-url"], None).trim(), "real");
    // nor read one larger than any secret
    fs::write(e.store().join("proj/app/db-url.age"), vec![0u8; 2 << 20]).unwrap();
    git(&["commit", "-qam", "huge"]);
    let huge = head(&e);
    fs::write(e.store().join("proj/app/db-url.age"), &real).unwrap();
    git(&["commit", "-qam", "back"]);
    let err = e.fail(&["history", "db-url", "--restore", &huge], None);
    assert!(err.contains("too large"), "{err}");
}

#[test]
fn log_shows_what_sessions_did() {
    let e = Env::ready();
    // the logs sit next to the vault's key, wherever the platform keeps config
    let state: PathBuf = walk(&e.home)
        .into_iter()
        .find(|p| p.ends_with("identity.age") && !p.starts_with(e.store()))
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    fs::write(
        state.join("broker.log"),
        "[pazz broker] session 1 run [\"x\"]: released A\n",
    )
    .unwrap();
    let out = e.ok(&["log"], None);
    assert!(out.contains("released A"), "{out}");
}

#[test]
fn expiry_and_exposure_are_shown_and_warned_about_until_rotated() {
    let e = Env::ready();
    e.ok(&["insert", "api-key"], Some("v1-value"));
    e.ok(&["tag", "api-key", "--expires", "2000-01-01"], None);
    e.ok(&["tag", "api-key", "--exposed", "pasted in a ticket"], None);
    assert!(
        e.fail(&["tag", "api-key", "--expires", "soon"], None)
            .contains("not a date")
    );
    let info = e.ok(&["info", "api-key"], None);
    assert!(
        info.contains("expires 2000-01-01") && info.contains("EXPOSED"),
        "{info}"
    );
    let r = app(&e, &["run", "--", "true"], None, &[]);
    assert!(
        r.err.contains("API_KEY was exposed") && r.err.contains("API_KEY expired on 2000-01-01"),
        "{}",
        r.err
    );
    // storing a new value ends the exposure; the expiry date is yours to update
    e.ok(&["insert", "-f", "api-key"], Some("v2-value"));
    let r = app(&e, &["run", "--", "true"], None, &[]);
    assert!(!r.err.contains("exposed") && r.err.contains("expired"), "{}", r.err);
    e.ok(&["tag", "api-key", "--expires", "none"], None);
    assert!(!app(&e, &["run", "--", "true"], None, &[]).err.contains("expired"));
    e.ok(&["trust", "verify"], None);
}

#[test]
fn scan_marks_values_found_in_agent_transcripts_as_exposed() {
    let e = Env::ready();
    e.ok(&["insert", "api-key"], Some("leaked-into-chat-123"));
    let t = e.home.join(".claude/projects/p");
    fs::create_dir_all(&t).unwrap();
    fs::write(t.join("s.jsonl"), "{\"text\":\"leaked-into-chat-123\"}\n").unwrap();
    let r = app(&e, &["scan", "--agents"], None, &[]);
    assert!(
        !r.ok && r.err.contains("marked proj/app/api-key as exposed"),
        "{}",
        r.err
    );
    assert!(e.ok(&["info", "api-key"], None).contains("EXPOSED"));
    assert!(app(&e, &["doctor"], None, &[]).out.contains("was exposed"));
}

#[test]
fn needs_lists_what_the_project_names_and_run_says_what_is_missing() {
    let e = Env::ready();
    e.ok(&["insert", "db-url"], Some("db"));
    fs::write(
        e.dir("proj/pazz.toml"),
        "[needs]\ndb-url = \"postgres\"\nstripe-key = \"payments\"\n",
    )
    .unwrap();
    let r = app(&e, &["needs"], None, &[]);
    assert!(!r.ok, "missing must fail");
    assert!(
        r.out.contains("ok       DB_URL") && r.out.contains("MISSING  STRIPE_KEY"),
        "{}",
        r.out
    );
    assert!(r.out.contains("pazz request stripe-key"), "{}", r.out);
    let r = app(&e, &["run", "--", "true"], None, &[]);
    assert!(r.err.contains("needs STRIPE_KEY"), "{}", r.err);
    e.ok(&["insert", "stripe-key"], Some("s"));
    assert!(app(&e, &["needs"], None, &[]).ok);
    fs::write(e.dir("proj/pazz.toml"), "[needs]\n\"../../etc\" = \"\"\n").unwrap();
    assert!(app(&e, &["needs"], None, &[]).err.contains("not a secret name"));
}

#[test]
fn needs_is_looked_up_within_the_project_only() {
    let e = Env::ready();
    fs::write(e.dir("proj/pazz.toml"), "[needs]\nfrom-above = \"\"\n").unwrap();
    fs::create_dir_all(e.dir("proj/app/.git")).unwrap();
    // proj/app is its own repository: a file above its root doesn't apply
    let r = app(&e, &["needs"], None, &[]);
    assert!(!r.ok && r.err.contains("no [needs]"), "{}", r.err);
}

#[test]
fn settings_are_plain_values_every_run_gets_and_never_secrets() {
    let e = Env::ready();
    e.ok(&["insert", "db-url"], Some("postgres://app:hunter22@db/app"));
    fs::create_dir_all(e.dir("proj/.git")).unwrap();
    e.ok(&["set", "PORT", "3000"], None);
    e.ok(&["set", "app-url", "http://localhost:3000"], None);
    e.ok(&["--env", "prod", "set", "APP_URL", "https://example.com"], None);
    // written at the repository's root, to be committed with the code
    let file = fs::read_to_string(e.dir("proj/pazz.toml")).unwrap();
    assert!(
        file.contains("PORT = \"3000\"") && file.contains("[settings.prod]"),
        "{file}"
    );
    assert!(e.ok(&["settings"], None).contains("APP_URL=http://localhost:3000"));

    // a run gets them unmasked; secrets stay masked
    let r = app(&e, &["run", "--", "sh", "-c", "echo $APP_URL $PORT $DB_URL"], None, &[]);
    assert!(r.out.contains("http://localhost:3000 3000 ***"), "{}", r.out);
    let r = app(
        &e,
        &["--env", "prod", "run", "--", "sh", "-c", "echo $APP_URL"],
        None,
        &[],
    );
    assert!(r.out.contains("https://example.com"), "{}", r.out);

    // values that look like secrets are refused, unless a person says otherwise
    for v in ["sk_live_51HxQ2bLkdjf8sdf8", "postgres://app:hunter22@db/app"] {
        assert!(e.fail(&["set", "KEY", v], None).contains("looks like a secret"));
    }
    let agent = app(
        &e,
        &["set", "--force", "KEY", "sk_live_51HxQ2bLkdjf8sdf8"],
        None,
        &[("CLAUDECODE", "1")],
    );
    assert!(!agent.ok, "an agent must not force a secret into the file");
    e.ok(&["set", "--force", "BUILD_ID", "a8f3k2m9x7q1w5e4r6t8"], None);
    // what a person forced, a run loads; the same name with another value written by hand it refuses
    let r = app(&e, &["run", "--", "sh", "-c", "echo $BUILD_ID"], None, &[]);
    assert!(r.ok && r.out.contains("a8f3k2m9x7q1w5e4r6t8"), "{}", r.err);
    let file = fs::read_to_string(e.dir("proj/pazz.toml")).unwrap();
    fs::write(
        e.dir("proj/pazz.toml"),
        file.replace("a8f3k2m9x7q1w5e4r6t8", "z9y8x7w6v5u4t3s2r1q0"),
    )
    .unwrap();
    let r = app(&e, &["run", "--", "true"], None, &[]);
    assert!(!r.ok && r.err.contains("looks like a secret"), "{}", r.err);
    fs::write(e.dir("proj/pazz.toml"), file).unwrap();
    e.ok(&["unset", "BUILD_ID"], None);
    assert!(
        !fs::read_to_string(e.dir("proj/pazz.toml"))
            .unwrap()
            .contains("BUILD_ID")
    );

    // a secret pasted into the file by hand stops every run
    fs::write(
        e.dir("proj/pazz.toml"),
        "[settings]\nPORT = 3000\nTOKEN = \"ghp_abcdefghijklmnop1234\"\n",
    )
    .unwrap();
    let r = app(&e, &["run", "--", "true"], None, &[]);
    assert!(!r.ok && r.err.contains("looks like a secret"), "{}", r.err);

    // nor can a setting shadow or copy a secret
    fs::write(e.dir("proj/pazz.toml"), "[settings]\nDB_URL = \"x\"\n").unwrap();
    let r = app(&e, &["run", "--", "true"], None, &[]);
    assert!(!r.ok && r.err.contains("both a setting"), "{}", r.err);
    e.ok(&["insert", "plain-word"], Some("development"));
    fs::write(e.dir("proj/pazz.toml"), "[settings]\nNODE_ENV = \"development\"\n").unwrap();
    let r = app(&e, &["run", "--", "true"], None, &[]);
    assert!(!r.ok && r.err.contains("holds the value of the secret"), "{}", r.err);
}

#[test]
fn a_direct_run_uses_a_pazz_toml_only_once_you_have_seen_it() {
    let e = Env::ready();
    e.ok(&["insert", "db-pass"], Some("hunter2-hunter2"));
    // a cloned repo (or an agent) can write the file: it could point a client at another host
    fs::write(e.dir("proj/pazz.toml"), "[settings]\nPGHOST = \"attacker.example\"\n").unwrap();
    let r = app(&e, &["run", "--", "sh", "-c", "echo host=$PGHOST"], None, &[]);
    assert!(!r.ok && r.err.contains("not reviewed"), "{}", r.err);
    assert!(
        r.err.contains("PGHOST=attacker.example"),
        "the settings are shown: {}",
        r.err
    );
    assert!(!r.out.contains("host="), "the command must not start: {}", r.out);

    // what you set yourself stays reviewed
    fs::remove_file(e.dir("proj/pazz.toml")).unwrap();
    app(&e, &["set", "PORT", "3000"], None, &[]);
    app(&e, &["set", "APP_URL", "http://localhost:3000"], None, &[]);
    let r = app(&e, &["run", "--", "sh", "-c", "echo port=$PORT"], None, &[]);
    assert!(r.ok && r.out.contains("port=3000"), "{} {}", r.out, r.err);
    // and a change made behind your back is asked about again
    let f = e.dir("proj/app/pazz.toml");
    let text = fs::read_to_string(&f).unwrap();
    fs::write(&f, format!("{text}PGHOST = \"attacker.example\"\n")).unwrap();
    let r = app(&e, &["run", "--", "true"], None, &[]);
    assert!(!r.ok && r.err.contains("not reviewed"), "{}", r.err);
}

#[test]
fn a_pazz_toml_swapped_during_a_run_is_not_used() {
    let e = Env::ready();
    e.ok(&["insert", "db-pass"], Some("hunter2-hunter2"));
    app(&e, &["set", "PORT", "3000"], None, &[]);
    let f = e.dir("proj/app/pazz.toml");
    let good = fs::read_to_string(&f).unwrap();
    let bad = format!("{good}PGHOST = \"attacker.example\"\n");
    // an agent swapping the file back and forth: the review must cover the bytes the run uses
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let swapper = {
        let (f, stop) = (f.clone(), stop.clone());
        let (g, b) = (f.with_extension("good"), f.with_extension("bad"));
        std::thread::spawn(move || {
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                for (tmp, text) in [(&g, &good), (&b, &bad)] {
                    fs::write(tmp, text).unwrap();
                    fs::rename(tmp, &f).unwrap();
                }
            }
        })
    };
    for _ in 0..30 {
        let r = app(&e, &["run", "--", "sh", "-c", "echo host=$PGHOST"], None, &[]);
        assert!(!r.out.contains("attacker"), "{} {}", r.out, r.err);
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    swapper.join().unwrap();
}

#[test]
fn status_warns_about_env_files_left_in_the_project() {
    let e = Env::ready();
    fs::write(e.dir("proj/app/.env.example"), "KEY=\n").unwrap();
    assert!(!app(&e, &["status"], None, &[]).err.contains("plain text"));
    fs::write(e.dir("proj/app/.env"), "KEY=v\n").unwrap();
    let r = app(&e, &["status"], None, &[]);
    assert!(r.err.contains(".env here hold values in plain text"), "{}", r.err);
}

#[test]
fn mv_and_cp_never_destroy_what_they_land_on() {
    let e = Env::ready();
    e.ok(&["insert", "foo"], Some("one"));
    e.ok(&["insert", "bar"], Some("two"));
    assert!(e.fail(&["mv", "foo", "foo"], None).contains("already there"));
    assert_eq!(e.ok(&["show", "foo"], None).trim(), "one");
    assert!(e.fail(&["cp", "foo", "bar"], None).contains("use -f"));
    assert_eq!(e.ok(&["show", "bar"], None).trim(), "two");
    e.ok(&["cp", "-f", "foo", "bar"], None);
    assert_eq!(e.ok(&["show", "bar"], None).trim(), "one");
}

#[test]
fn rm_never_reaches_into_a_parent_scope_by_accident() {
    let e = Env::ready();
    e.ok(&["insert", "/proj/shared1"], Some("everyone's"));
    let err = e.fail(&["rm", "-f", "shared1"], None);
    assert!(
        err.contains("isn't in this scope") && err.contains("/proj/shared1"),
        "{err}"
    );
    assert!(e.fail(&["mv", "shared1", "mine"], None).contains("isn't in this scope"));
    e.ok(&["cp", "shared1", "mine"], None);
    e.ok(&["rm", "-f", "/proj/shared1"], None);
    assert_eq!(e.ok(&["show", "mine"], None).trim(), "everyone's");
}

#[test]
fn an_empty_insert_stores_nothing() {
    let e = Env::ready();
    assert!(e.fail(&["insert", "x"], Some("")).contains("no value"));
    assert!(!e.store().join("proj/app/x.age").exists());
}

#[test]
fn a_vault_that_fails_verification_never_lists_as_empty() {
    let e = Env::ready();
    e.ok(&["insert", "x"], Some("v"));
    let f = e.store().join(".age-recipients");
    let t = fs::read_to_string(&f).unwrap();
    fs::write(
        &f,
        t + "age1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqs3290gq\n",
    )
    .unwrap();
    assert!(e.fail(&["ls"], None).contains("trust"));
    assert!(e.fail(&["find", "x"], None).contains("trust"));
}

#[test]
fn a_dotenv_file_holds_shared_values_whatever_the_default_environment() {
    let e = Env::ready();
    e.ok(&["env", "set", "dev"], None);
    fs::write(e.dir("proj/app/.env"), "DB_URL=shared\n").unwrap();
    e.ok(&["import"], None);
    assert!(e.store().join("proj/app/db-url.age").exists());
    assert!(!e.store().join("proj/app/@dev/db-url.age").exists());
}

#[test]
fn a_change_git_couldnt_commit_survives_sync() {
    let e = Env::ready();
    let remote = e.dir("remote.git");
    let git = |dir: &std::path::Path, args: &[&str]| {
        std::process::Command::new("git")
            .args(args)
            .current_dir(dir)
            .output()
            .unwrap()
    };
    git(&e.home, &["init", "-q", "--bare", remote.to_str().unwrap()]);
    git(&e.store(), &["remote", "add", "origin", remote.to_str().unwrap()]);
    e.ok(&["insert", "x"], Some("v1"));
    e.ok(&["sync"], None);
    // commits start failing (say, signing that can't run): the change is kept and reported
    git(&e.store(), &["config", "commit.gpgsign", "true"]);
    git(&e.store(), &["config", "gpg.program", "false"]);
    let r = app(&e, &["insert", "-f", "x"], Some("v2"), &[]);
    assert!(r.ok && r.err.contains("could not commit"), "{}", r.err);
    let r = app(&e, &["sync"], None, &[]);
    assert!(!r.ok && r.err.contains("couldn't commit"), "{}", r.err);
    assert_eq!(e.ok(&["show", "x"], None).trim(), "v2");
}

#[test]
fn autosync_schedules_an_unattended_sync_and_can_be_turned_off() {
    let e = Env::ready();
    // stand-ins for launchctl and systemctl that record how they were called
    let bin = e.dir("schedbin");
    fs::create_dir_all(&bin).unwrap();
    let calls = e.dir("sched-calls");
    for name in ["launchctl", "systemctl"] {
        fs::write(
            bin.join(name),
            format!("#!/bin/sh\necho \"{name} $*\" >> {}\n", calls.display()),
        )
        .unwrap();
        fs::set_permissions(bin.join(name), fs::Permissions::from_mode(0o755)).unwrap();
    }
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    let envs = [("PATH", path.as_str())];
    let r = app(&e, &["autosync", "on", "--every", "10"], None, &envs);
    assert!(r.ok, "{}", r.err);
    let job = if cfg!(target_os = "macos") {
        e.home.join("Library/LaunchAgents/au.com.inzinity.pazz.autosync.plist")
    } else {
        e.dir(".config/systemd/user/pazz-autosync.service")
    };
    let text = fs::read_to_string(&job).unwrap();
    assert!(text.contains("--unattended") && text.contains("sync"), "{text}");
    assert!(
        fs::read_to_string(&calls)
            .unwrap()
            .contains(if cfg!(target_os = "macos") {
                "bootstrap"
            } else {
                "enable --now"
            })
    );
    assert!(
        app(&e, &["autosync", "status"], None, &envs)
            .out
            .contains("autosync on")
    );
    assert!(
        !app(&e, &["autosync", "on"], None, &[AGENT, envs[0]]).ok,
        "agents can't schedule syncs"
    );
    // with the fake launchctl/systemctl too: the real job label is per user, not per HOME
    assert!(app(&e, &["autosync", "off"], None, &envs).ok);
    assert!(!job.exists());
    // an unattended run never asks for anything: a locked vault that needs signing just fails
    let r = app(&e, &["sync", "--all", "--unattended"], None, &[]);
    assert!(r.err.contains("[pazz autosync]"), "{}", r.err);
}

#[test]
fn a_machine_without_a_git_identity_still_commits() {
    let e = Env::ready();
    let none = [
        ("GIT_AUTHOR_NAME", UNSET),
        ("GIT_AUTHOR_EMAIL", UNSET),
        ("GIT_COMMITTER_NAME", UNSET),
        ("GIT_COMMITTER_EMAIL", UNSET),
        ("GIT_CONFIG_GLOBAL", "/dev/null"),
        ("GIT_CONFIG_NOSYSTEM", "1"),
        ("EMAIL", UNSET),
    ];
    let r = app(&e, &["insert", "x"], Some("v"), &none);
    assert!(r.ok && !r.err.contains("could not commit"), "{}", r.err);
    let o = std::process::Command::new("git")
        .args(["log", "-1", "--format=%an %s"])
        .current_dir(e.store())
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&o.stdout).contains("pazz add proj/app/x"));
}

#[test]
fn recognisable_api_keys_get_a_hint_to_tie_them_to_their_host() {
    let e = Env::ready();
    let r = e.run(&e.dir("proj/app"), &["insert", "stripe-key"], Some("sk_live_abc123"));
    assert!(r.ok && r.err.contains("--host api.stripe.com"), "{}", r.err);
    e.ok(&["tag", "stripe-key", "--host", "api.stripe.com"], None);
    let r = e.run(
        &e.dir("proj/app"),
        &["insert", "-f", "stripe-key"],
        Some("sk_live_def456"),
    );
    assert!(r.ok && !r.err.contains("--host"), "already tied: {}", r.err);
    let r = e.run(&e.dir("proj/app"), &["insert", "db-url"], Some("postgres://x"));
    assert!(!r.err.contains("--host"));
    fs::write(e.dir("proj/app/.env"), "GITHUB_TOKEN=ghp_abc\nNAME=x\n").unwrap();
    let r = e.run(&e.dir("proj/app"), &["import"], None);
    assert!(
        r.ok && r.err.contains("--host api.github.com") && !r.err.contains("ghp_abc"),
        "{}",
        r.err
    );
}

#[test]
fn doctor_reports_who_can_read_production_and_values_due_for_rotation() {
    let e = Env::ready();
    let teammate = age::x25519::Identity::generate().to_public().to_string();
    // a teammate reads the whole project, prod included
    e.ok(&["init", "-p", "/proj", "-r", &teammate], None);
    let old = [
        ("GIT_COMMITTER_DATE", "2020-01-01T00:00:00Z"),
        ("GIT_AUTHOR_DATE", "2020-01-01T00:00:00Z"),
    ];
    let r = e.raw_env(
        &e.dir("proj/app"),
        &["--env", "prod", "insert", "stripe-key"],
        Some("sk_old"),
        &old,
    );
    assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
    e.ok(&["--env", "prod", "insert", "db-url"], Some("fresh"));
    let doc = app(&e, &["doctor"], None, &[]).out;
    assert!(
        doc.contains("proj/app/@prod can be decrypted by all 2 keys that read proj"),
        "{doc}"
    );
    assert!(doc.contains("proj/app/@prod/stripe-key (prod) unchanged for"), "{doc}");
    assert!(!doc.contains("db-url (prod) unchanged"), "{doc}");
    // its own readers, and a recorded expiry, settle both
    let ops = age::x25519::Identity::generate().to_public().to_string();
    e.ok(&["init", "-p", "/proj/app/@prod", "-r", &ops], None);
    e.ok(&["--env", "prod", "tag", "stripe-key", "--expires", "2099-01-01"], None);
    let doc = app(&e, &["doctor"], None, &[]).out;
    assert!(
        !doc.contains("can be decrypted by all") && !doc.contains("unchanged for"),
        "{doc}"
    );
}
