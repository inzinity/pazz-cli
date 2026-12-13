//! `pazz claude` / `pazz codex`: sandbox settings, private broker, masked hosted secrets.
#![cfg(unix)]
mod common;
use common::*;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

fn seeded() -> Env {
    let e = Env::ready();
    e.ok(&["insert", "db-url"], Some("app-db"));
    e.ok(&["insert", "api-token"], Some("tok-real-123"));
    e.ok(&["tag", "api-token", "--host", "api.example.com"], None);
    e.ok(&["--env", "dev", "insert", "db-url"], Some("dev-db"));
    e.ok(&["--env", "prod", "insert", "db-url"], Some("prod-db"));
    e
}

/// A stand-in for the agent CLI: records what pazz gave it, then runs `script` like the agent would.
fn fake(e: &Env, name: &str, script: &str) -> (PathBuf, PathBuf) {
    let bin = e.dir("fakebin");
    let out = e.dir("out");
    fs::create_dir_all(&bin).unwrap();
    fs::create_dir_all(&out).unwrap();
    let pazz = env!("CARGO_BIN_EXE_pazz");
    let _ = fs::remove_file(bin.join("pazz"));
    std::os::unix::fs::symlink(pazz, bin.join("pazz")).unwrap();
    let p = bin.join(name);
    fs::write(
        &p,
        format!(
            "#!/bin/sh\n[ \"$1\" = --version ] && {{ echo \"${{FAKE_VERSION:-2.1.322}} (Claude Code)\"; exit 0; }}\nOUT={}\nprintf '%s\\n' \"$@\" > $OUT/args\nenv > $OUT/env\n{script}\n",
            out.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    (bin, out)
}

fn launch(e: &Env, bin: &Path, args: &[&str]) -> Out {
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    let o = e.raw_env(&e.dir("proj/app"), args, None, &[("PATH", &path)]);
    Out {
        ok: o.status.success(),
        out: String::from_utf8_lossy(&o.stdout).into(),
        err: String::from_utf8_lossy(&o.stderr).into(),
    }
}

fn read(p: PathBuf) -> String {
    fs::read_to_string(&p).unwrap_or_else(|_| panic!("{} missing", p.display()))
}

#[test]
fn claude_runs_sandboxed_with_a_private_broker_and_masked_hosted_secrets() {
    let e = seeded();
    let (bin, out) = fake(
        &e,
        "claude",
        r#"cp "$2" $OUT/settings.json
pazz run -- sh -c '[ "$DB_URL" = app-db ] && echo db-ok' > $OUT/run
env -u API_TOKEN pazz run -- sh -c '[ -z "$API_TOKEN" ] && echo token-withheld' >> $OUT/run
pazz --env dev run -- sh -c '[ "$DB_URL" = dev-db ] && echo dev-ok' >> $OUT/run
pazz --env prod run -- true 2>> $OUT/run
echo "$PAZZ_BROKER" > $OUT/sock
exit 7"#,
    );
    let r = launch(&e, &bin, &["claude", "-p", "hello"]);
    assert!(!r.ok, "exit status must be the agent's");
    let args = read(out.join("args"));
    assert!(
        args.starts_with("--settings\n") && args.ends_with("-p\nhello\n"),
        "{args}"
    );
    // the agent gets pazz's instructions whatever the project's CLAUDE.md says
    assert!(
        args.contains("--append-system-prompt\n## Secrets (pazz)")
            && args.contains("host api.github.com` and `tls-compat`"),
        "{args}"
    );
    let s: serde_json::Value = serde_json::from_str(&read(out.join("settings.json"))).unwrap();
    let sb = &s["sandbox"];
    assert_eq!(sb["enabled"], true);
    assert_eq!(sb["allowUnsandboxedCommands"], false);
    let deny = sb["filesystem"]["denyRead"].to_string();
    assert!(deny.contains(&e.store().display().to_string()), "{deny}");
    let sock = read(out.join("sock")).trim().to_string();
    assert_eq!(sb["network"]["allowUnixSockets"][0], sock.as_str());
    // listening also opens every local port and inbound connections: only when granted
    assert_eq!(sb["network"]["allowLocalBinding"], false);
    assert_eq!(sb["network"]["allowMachLookup"][0], "com.apple.FSEvents");
    assert_eq!(sb["credentials"]["envVars"][0]["name"], "API_TOKEN");
    assert_eq!(sb["credentials"]["envVars"][0]["mode"], "mask");
    assert_eq!(sb["credentials"]["envVars"][0]["injectHosts"][0], "api.example.com");
    assert_eq!(sb["network"]["allowedDomains"][0], "api.example.com");
    assert!(
        r.err
            .contains("network       only api.example.com; other sites are blocked"),
        "{}",
        r.err
    );
    assert!(s["permissions"]["deny"].to_string().contains("Read(//"));
    assert!(s["hooks"]["PreToolUse"].to_string().contains(" hook"));
    // Claude Code itself holds the real value so its proxy can swap it in; commands get a placeholder
    assert!(read(out.join("env")).contains("API_TOKEN=tok-real-123"));
    let run = read(out.join("run"));
    for want in ["db-ok", "token-withheld", "dev-ok", "not allowed"] {
        assert!(run.contains(want), "{want}: {run}");
    }
    assert!(!Path::new(&sock).exists(), "broker socket left behind");
    assert!(
        !fs::read_dir(e.dir(".config/pazz"))
            .map(|d| d
                .flatten()
                .any(|f| f.file_name().to_string_lossy().starts_with("claude-")))
            .unwrap_or(false),
        "settings file left behind"
    );
}

#[test]
fn info_and_ls_show_where_a_tagged_secret_is_sent() {
    let e = seeded();
    let info = e.ok(&["info", "api-token"], None);
    assert!(info.contains("(sent to api.example.com)"), "{info}");
    assert!(!info.contains("tok-real-123"), "{info}");
    assert!(!e.ok(&["info", "db-url"], None).contains("sent to"));
}

#[test]
fn claude_hides_ssh_keys_and_names_other_credential_files() {
    let e = seeded();
    let (bin, out) = fake(&e, "claude", r#"cp "$2" $OUT/settings.json"#);
    let r = launch(&e, &bin, &["claude", "-p", "hello"]);
    assert!(r.ok, "{}", r.err);
    assert!(
        !r.err.contains("hidden") && !r.err.contains("also readable"),
        "{}",
        r.err
    );

    for (f, text) in [
        (".aws/credentials", "aws_secret_access_key = x"),
        (".fly/config.yml", "access_token: x"),
        (".ssh/id_ed25519", "x"),
        (".ssh/id_ed25519.pub", "x"),
        // gh keeping its token in the keychain: the file only names the user
        (".config/gh/hosts.yml", "github.com:\n    user: me\n"),
    ] {
        let p = e.home.join(f);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, text).unwrap();
    }
    let r = launch(&e, &bin, &["claude", "-p", "hello"]);
    assert!(r.ok, "{}", r.err);
    assert!(r.err.contains("hidden        ~/.ssh/id_ed25519\n"), "{}", r.err);
    assert!(
        r.err.contains("also readable ~/.aws/credentials, ~/.fly/config.yml  ("),
        "{}",
        r.err
    );
    let settings = read(out.join("settings.json"));
    let key = fs::canonicalize(&e.home)
        .unwrap()
        .join(".ssh/id_ed25519")
        .display()
        .to_string();
    assert!(
        settings.contains(&format!("\"{key}\"")),
        "key not in denyRead: {settings}"
    );
    assert!(
        settings.contains(&format!("Read(/{key}/**)")),
        "key not denied to Read: {settings}"
    );
    for f in ["hosts.yml", "id_ed25519.pub", ".aws", ".fly"] {
        assert!(!settings.contains(f), "{f} denied: {settings}");
    }

    let (bin, _) = fake(&e, "codex", "");
    let r = launch(&e, &bin, &["codex", "exec", "hi"]);
    assert!(r.ok, "{}", r.err);
    assert!(
        !r.err.contains("hidden") && !r.err.contains("also readable"),
        "only tested with Claude Code: {}",
        r.err
    );
}

fn git_in(e: &Env, dir: &Path, args: &[&str]) {
    let ok = std::process::Command::new("git")
        .args([
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@t",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .current_dir(dir)
        .env("HOME", &e.home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .status()
        .unwrap()
        .success();
    assert!(ok, "git {args:?} failed");
}

/// The project `proj/app` as a git repository with a linked worktree beside it at `proj/app-wt`.
fn with_worktree() -> (Env, PathBuf, PathBuf) {
    let e = seeded();
    let app = e.dir("proj/app");
    git_in(&e, &app, &["init", "-q", "-b", "main"]);
    git_in(&e, &app, &["commit", "-q", "--allow-empty", "-m", "x"]);
    let wt = e.dir("proj/app-wt");
    git_in(&e, &app, &["worktree", "add", "-q", wt.to_str().unwrap(), "-b", "wt"]);
    (e, app, wt)
}

fn sees_db(e: &Env, dir: &Path) -> bool {
    let r = e.run(
        dir,
        &["run", "--", "sh", "-c", "[ \"$DB_URL\" = app-db ] && echo db-ok"],
        None,
    );
    r.out.contains("db-ok")
}

#[test]
fn a_linked_worktree_uses_its_projects_vault_and_scope() {
    let (e, app, wt) = with_worktree();
    assert!(sees_db(&e, &app));
    assert!(sees_db(&e, &wt), "the worktree should see its project's secrets");
    let sub = wt.join("sub/dir");
    fs::create_dir_all(&sub).unwrap();
    assert!(sees_db(&e, &sub), "so should a folder inside it");
    let doc = e.run(&wt, &["doctor"], None);
    assert!(doc.out.contains("a git worktree of ~/proj/app"), "{}", doc.out);
}

#[test]
fn a_look_alike_of_a_relative_worktree_does_not_get_its_projects_secrets() {
    let (e, app, _) = with_worktree();
    let feat = e.dir("proj/feat");
    git_in(
        &e,
        &app,
        &["worktree", "add", "-q", feat.to_str().unwrap(), "-b", "feat"],
    );
    // what `git worktree add --relative-paths` (git 2.48+) writes, whatever git this runs with
    fs::write(app.join(".git/worktrees/feat/gitdir"), "../../../../feat/.git\n").unwrap();
    assert!(
        sees_db(&e, &feat),
        "a worktree with relative paths is the project's too"
    );
    // an unpacked archive whose `.git` file names that worktree's record, run from a depth at
    // which the record's relative back-pointer lands on the archive's own `.git`
    let fake = e.dir("elsewhere/x/feat");
    fs::create_dir_all(&fake).unwrap();
    let gitfile = fs::read_to_string(feat.join(".git")).unwrap();
    let record = feat
        .join(gitfile.trim().strip_prefix("gitdir: ").unwrap())
        .canonicalize()
        .unwrap();
    fs::write(fake.join(".git"), format!("gitdir: {}\n", record.display())).unwrap();
    let back = fs::read_to_string(record.join("gitdir")).unwrap();
    let depth = Path::new(back.trim())
        .components()
        .filter(|c| c.as_os_str() == "..")
        .count();
    let mut deep = fake.clone();
    for i in 0..depth.saturating_sub(1) {
        deep = deep.join(format!("d{i}"));
    }
    fs::create_dir_all(&deep).unwrap();
    assert!(
        !sees_db(&e, &deep),
        "the look-alike must not borrow the project's scope"
    );
}

#[test]
fn a_worktree_inside_its_project_still_sees_the_projects_secrets() {
    let (e, app, _) = with_worktree();
    let nested = app.join(".worktrees/inner");
    git_in(
        &e,
        &app,
        &["worktree", "add", "-q", nested.to_str().unwrap(), "-b", "inner"],
    );
    assert!(sees_db(&e, &nested));
    let sub = nested.join("sub");
    fs::create_dir_all(&sub).unwrap();
    assert!(sees_db(&e, &sub));
}

#[test]
fn a_worktree_you_named_yourself_keeps_your_choice() {
    let (e, _, wt) = with_worktree();
    assert!(sees_db(&e, &wt));
    assert!(e.run(&wt, &["scope", "set", "elsewhere"], None).ok);
    assert!(!sees_db(&e, &wt));
}

#[test]
fn a_git_file_alone_cannot_borrow_another_projects_secrets() {
    let (e, app, wt) = with_worktree();
    let record = fs::read_to_string(wt.join(".git")).unwrap();
    let evil = e.dir("proj/evil");
    fs::create_dir_all(&evil).unwrap();
    // pointing at a real record, whose backlink names another directory
    fs::write(evil.join(".git"), &record).unwrap();
    assert!(
        !sees_db(&e, &evil),
        "the backlink names the real worktree, not this one"
    );
    // pointing at a record that doesn't exist, and at the project's own .git directory
    fs::write(evil.join(".git"), "gitdir: /nonexistent/.git/worktrees/x\n").unwrap();
    assert!(!sees_db(&e, &evil));
    fs::write(evil.join(".git"), format!("gitdir: {}\n", app.join(".git").display())).unwrap();
    assert!(!sees_db(&e, &evil));
}

#[test]
fn a_session_in_a_worktree_keeps_its_project_even_if_it_rewrites_its_git_file() {
    let (e, _, wt) = with_worktree();
    let (bin, out) = fake(
        &e,
        "claude",
        r#"pazz run -- sh -c '[ "$DB_URL" = app-db ] && echo before' > $OUT/run
echo "gitdir: /nonexistent" > .git
pazz run -- sh -c '[ "$DB_URL" = app-db ] && echo after' >> $OUT/run"#,
    );
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    let o = e.raw_env(&wt, &["claude", "-p", "hello"], None, &[("PATH", &path)]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(o.status.success(), "{err}");
    assert!(err.contains("worktree of ~/proj/app, scope proj/app"), "{err}");
    let run = read(out.join("run"));
    assert!(run.contains("before") && run.contains("after"), "{run}");
}

#[test]
fn codex_gets_deny_read_profile_and_broker_releases_everything_allowed() {
    let e = seeded();
    let (bin, out) = fake(&e, "codex", "");
    let r = launch(&e, &bin, &["codex", "exec", "-c", "model=\"m\"", "hi"]);
    assert!(r.ok, "{}", r.err);
    let args = read(out.join("args"));
    // after the subcommand: Codex ignores top-level -c once the subcommand has its own
    assert!(args.starts_with("exec\n-c\ndefault_permissions=\"pazz\"\n"), "{args}");
    assert!(
        args.contains(&format!("\"{}\"=\"deny\"", e.store().display())),
        "{args}"
    );
    assert!(args.contains("shell_environment_policy.set={PAZZ_BROKER="), "{args}");
    // Codex rejects hook entries without a type, and would refuse to start
    assert!(
        args.contains("hooks.PreToolUse=[{matcher=\"*\", hooks=[{type=\"command\", command="),
        "{args}"
    );
    assert!(args.ends_with("-c\nmodel=\"m\"\nhi\n"), "{args}");
}

#[test]
fn codex_commands_get_hosted_secrets_as_placeholders() {
    let e = seeded();
    let (bin, out) = fake(
        &e,
        "codex",
        r#"S=$(printf '%s\n' "$@" | sed -n 's/.*PAZZ_BROKER="\([^"]*\)".*/\1/p')
PAZZ_BROKER=$S pazz run -- sh -c 'case "$API_TOKEN" in pazz_*) echo "placeholder $API_TOKEN_BASE_URL";; *) echo "value $API_TOKEN";; esac' > $OUT/run"#,
    );
    assert!(launch(&e, &bin, &["codex"]).ok);
    let run = read(out.join("run"));
    assert!(
        run.contains("placeholder http://127.0.0.1:") && !run.contains("tok-real-123"),
        "{run}"
    );
}

#[test]
fn signed_but_malformed_metadata_stops_a_release_instead_of_reading_as_untagged() {
    let e = seeded();
    // a signer (another pazz version, a teammate) vouched for metadata this pazz cannot parse
    fs::write(
        e.store().join("proj/app/api-token.meta"),
        r#"{"hosts":"api.example.com"}"#,
    )
    .unwrap();
    e.ok(&["trust", "resign", "--yes"], None);
    assert!(e.fail(&["tag", "api-token", "kw"], None).contains("malformed"));
    let (bin, out) = fake(
        &e,
        "codex",
        r#"S=$(printf '%s\n' "$@" | sed -n 's/.*PAZZ_BROKER="\([^"]*\)".*/\1/p')
PAZZ_BROKER=$S pazz run -- sh -c '[ "$API_TOKEN" = tok-real-123 ] && echo leaked' > $OUT/run 2>&1"#,
    );
    let r = launch(&e, &bin, &["codex"]);
    let run = fs::read_to_string(out.join("run")).unwrap_or_default();
    assert!(!run.contains("leaked") && run.contains("malformed"), "{run}");
    let (bin, _) = fake(&e, "claude", "");
    let r2 = launch(&e, &bin, &["claude", "-p", "hi"]);
    assert!(!r2.ok && r2.err.contains("malformed"), "{} {}", r.err, r2.err);
}

#[test]
fn launchers_are_for_humans_only() {
    let e = seeded();
    let (bin, _) = fake(&e, "claude", "");
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    let o = e.raw_env(
        &e.dir("proj/app"),
        &["claude"],
        None,
        &[("PATH", &path), ("CLAUDECODE", "1")],
    );
    assert!(!o.status.success());
}

#[test]
fn hosts_are_validated_and_set_only_by_humans() {
    let e = seeded();
    e.fail(&["tag", "db-url", "--host", "Not A Host"], None);
    let o = e.raw_env(
        &e.dir("proj/app"),
        &["tag", "db-url", "--host", "evil.example.com"],
        None,
        &[("CLAUDECODE", "1")],
    );
    assert!(!o.status.success());
    e.ok(&["tag", "api-token", "--host", "*.example.org"], None);
    e.ok(&["tag", "-r", "api-token", "--host", "api.example.com"], None);
    e.ok(&["trust", "verify"], None);
}

#[test]
fn reach_hosts_open_the_network_without_receiving_the_credential() {
    let e = seeded();
    e.fail(&["tag", "api-token", "--reach", "Not A Host"], None);
    e.fail(&["tag", "api-token", "--reach", "*.com"], None);
    let o = e.raw_env(
        &e.dir("proj/app"),
        &["tag", "api-token", "--reach", "cdn.example.net"],
        None,
        &[("CLAUDECODE", "1")],
    );
    assert!(!o.status.success(), "an agent must not widen its own network");
    e.ok(&["tag", "api-token", "--reach", "*.cdn.example.net"], None);
    e.ok(&["trust", "verify"], None);
    let info = e.ok(&["info", "api-token"], None);
    assert!(info.contains("(reaches *.cdn.example.net)"), "{info}");

    let (bin, out) = fake(&e, "claude", "cp \"$2\" $OUT/settings.json");
    let r = launch(&e, &bin, &["claude", "-p", "hello"]);
    assert!(r.ok, "{}", r.err);
    let s: serde_json::Value = serde_json::from_str(&read(out.join("settings.json"))).unwrap();
    let sb = &s["sandbox"];
    let domains = sb["network"]["allowedDomains"].to_string();
    assert!(
        domains.contains("api.example.com") && domains.contains("*.cdn.example.net"),
        "{domains}"
    );
    let inject = sb["credentials"]["envVars"][0]["injectHosts"].to_string();
    assert!(
        inject.contains("api.example.com") && !inject.contains("cdn"),
        "{inject}"
    );
    assert!(
        r.err
            .contains("only *.cdn.example.net, api.example.com; other sites are blocked"),
        "{}",
        r.err
    );

    e.ok(&["tag", "-r", "api-token", "--reach", "*.cdn.example.net"], None);
    assert!(!e.ok(&["info", "api-token"], None).contains("reaches"));

    // reach extends a host-tagged secret: alone it would silently do nothing
    e.fail(&["tag", "db-url", "--reach", "cdn.example.net"], None);
    // and it goes when the secret's last host does
    e.ok(&["tag", "api-token", "--reach", "cdn.example.net"], None);
    e.ok(&["tag", "-r", "api-token", "--host", "api.example.com"], None);
    assert!(!e.ok(&["info", "api-token"], None).contains("reaches"));
}

#[cfg(target_os = "macos")]
#[test]
fn the_unlocked_key_is_refused_to_sandboxed_processes() {
    let e = seeded();
    let mut c = std::process::Command::new("/usr/bin/sandbox-exec");
    c.args([
        "-p",
        "(version 1)(allow default)",
        env!("CARGO_BIN_EXE_pazz"),
        "show",
        "db-url",
    ]);
    let base = e.command(&e.dir("proj/app"), &[], &[]);
    for (k, v) in base.get_envs() {
        match v {
            Some(v) => c.env(k, v),
            None => c.env_remove(k),
        };
    }
    let o = c.current_dir(e.dir("proj/app")).output().unwrap();
    let err = String::from_utf8_lossy(&o.stderr);
    // the refusal must come from pazz's peer check, not from the sandbox failing to start
    assert!(
        !o.status.success()
            && !String::from_utf8_lossy(&o.stdout).contains("app-db")
            && err.contains("inside a sandbox"),
        "{err}"
    );
    assert_eq!(e.ok(&["show", "db-url"], None).trim(), "app-db");
}

#[test]
fn sandboxed_agents_find_create_store_tag_and_remove_without_seeing_values() {
    let e = seeded();
    let (bin, out) = fake(
        &e,
        "claude",
        // the project has prod values, so the agent writes to dev; shared values would reach prod
        r#"pazz --env dev generate -q new-key -k agentmade -d "made by the agent" > $OUT/ok 2>&1
printf agent-known-value | pazz --env dev insert pasted -k pasted >> $OUT/ok 2>&1
pazz find agentmade >> $OUT/ok 2>&1
pazz info db-url >> $OUT/ok 2>&1
pazz --env dev tag pasted extra >> $OUT/ok 2>&1
pazz --env dev rm -f pasted >> $OUT/ok 2>&1
pazz --env prod generate -q x 2>> $OUT/err
pazz generate -q /proj/other/x 2>> $OUT/err
pazz generate -q @prod/x 2>> $OUT/err
pazz --env dev generate -q db-url 2>> $OUT/err
pazz generate -q shared-key 2>> $OUT/err
pazz show db-url 2>> $OUT/err
pazz tag db-url --host evil.example.com 2>> $OUT/err
pazz rm -r -f . 2>> $OUT/err
exit 0"#,
    );
    let r = launch(&e, &bin, &["claude"]);
    assert!(r.ok);
    // no reply was saved, so there is no conversation to resume
    assert!(!r.err.contains("resume this conversation"), "{}", r.err);
    let ok = read(out.join("ok"));
    assert!(ok.contains("stored proj/app/@dev/new-key"), "{ok}");
    assert!(
        ok.contains("proj/app/@dev/new-key  [agentmade]  made by the agent"),
        "{ok}"
    );
    assert!(ok.contains("also: proj/app/@prod/db-url"), "{ok}");
    for v in ["app-db", "agent-known-value", "dev-db", "prod-db"] {
        assert!(!ok.contains(v), "value {v} came back: {ok}");
    }
    let err = read(out.join("err"));
    assert_eq!(err.lines().filter(|l| l.contains("pazz")).count(), 8, "{err}");
    assert!(
        err.contains("not allowed")
            && err.contains("relative")
            && err.contains("exists")
            && err.contains("protected environment"),
        "{err}"
    );
    assert_eq!(e.ok(&["--env", "dev", "show", "new-key"], None).trim().len(), 25);
    assert!(
        e.run(&e.dir("proj/app"), &["--env", "dev", "show", "pasted"], None)
            .err
            .contains("not found")
    );
    assert!(!e.store().join("proj/other/x.age").exists());
    assert!(!e.store().join("proj/app/@prod/x.age").exists());
    e.ok(&["trust", "verify"], None);
}

/// With Codex installed, run the generated config through its real sandbox (no model involved).
#[test]
fn codex_sandbox_reaches_the_broker_but_not_the_vault() {
    // under WSL, PATH includes Windows shims (/mnt/...) that cannot run in this sandbox
    let Some(real) = std::env::var_os("PATH").and_then(|p| {
        std::env::split_paths(&p)
            .map(|d| d.join("codex"))
            .find(|c| c.is_file() && !c.starts_with("/mnt"))
    }) else {
        // CI installs Codex on purpose: there a missing one is a failure, not a skip
        assert!(
            std::env::var_os("PAZZ_TEST_CODEX").is_none(),
            "PAZZ_TEST_CODEX is set but codex isn't on PATH"
        );
        eprintln!("codex not installed; skipped");
        return;
    };
    let e = seeded();
    let entry = e.store().join("proj/app/db-url.age");
    // the sandbox filters the environment, so the output directory is spelled out
    let o = e.dir("out").display().to_string();
    let (bin, out) = fake(
        &e,
        "codex",
        &format!(
            // pazz's own check before the session goes to the real sandbox as it is
            r#"[ "$1" = sandbox ] && exec "{0}" "$@"
exec "{0}" sandbox "$@" -- sh -c 'pazz run -- sh -c "[ \"\$DB_URL\" = app-db ] && echo db-ok" > {o}/run 2>&1
cat "{1}" > /dev/null 2> {o}/cat || echo denied >> {o}/cat
env -u PAZZ_BROKER pazz run -- sh -c "[ -z \"\$DB_URL\" ] && echo nothing" > {o}/nobroker 2>&1; true'"#,
            real.display(),
            entry.display()
        ),
    );
    let r = launch(&e, &bin, &["codex"]);
    assert!(r.ok, "{}", r.err);
    assert!(read(out.join("run")).contains("db-ok"), "{}", read(out.join("run")));
    assert!(read(out.join("cat")).contains("denied"), "{}", read(out.join("cat")));
    // without the broker, pazz inside the sandbox can't read the vault and says so
    let nb = read(out.join("nobroker"));
    assert!(nb.contains("cannot read the vault"), "{nb}");
    assert!(!nb.contains("app-db"), "{nb}");
}

#[test]
fn flags_and_settings_that_would_open_the_sandbox_are_refused() {
    let e = seeded();
    let (bin, _) = fake(&e, "claude", "");
    fake(&e, "codex", "");
    for args in [
        &["claude", "--", "--settings", "x.json"][..],
        &["claude", "--", "--dangerously-skip-permissions"],
        &["claude", "--", "--permission-mode", "bypassPermissions"],
        &["codex", "--", "--yolo"],
        &["codex", "--", "exec", "--dangerously-bypass-hook-trust", "hi"],
        &["codex", "--", "--sandbox", "danger-full-access"],
        &["codex", "--", "exec", "-c", "sandbox_mode=\"danger-full-access\"", "hi"],
        &["codex", "--", "-c", "permissions.pazz.network.enabled=false"],
        &["codex", "--", "-sdanger-full-access"],
        &["codex", "--", "-ppermissive"],
        &["codex", "--", "-csandbox_mode=\"danger-full-access\""],
        &["codex", "--", "--sandbox=danger-full-access"],
        &["claude", "--", "--add-dir", "/"],
        &["codex", "--", "--add-dir=/"],
        &["codex", "--", "exec", "-C", "/", "hi"],
        &["codex", "--", "-c", "profile=\"open\""],
        &["codex", "--", "-c", "profiles.open.sandbox_mode=\"danger-full-access\""],
    ] {
        let r = launch(&e, &bin, args);
        assert!(!r.ok && r.err.contains("sandbox"), "{args:?}: {}", r.err);
    }
    fs::create_dir_all(e.dir("proj/app/.claude")).unwrap();
    fs::write(
        e.dir("proj/app/.claude/settings.json"),
        r#"{"sandbox": {"excludedCommands": ["docker"]}}"#,
    )
    .unwrap();
    let r = launch(&e, &bin, &["claude"]);
    assert!(!r.ok && r.err.contains("excludedCommands"), "{}", r.err);
    fs::write(
        e.dir("proj/app/.claude/settings.json"),
        format!(
            r#"{{"sandbox": {{"filesystem": {{"allowRead": ["{}/proj"]}}}}}}"#,
            e.store().display()
        ),
    )
    .unwrap();
    let r = launch(&e, &bin, &["claude"]);
    assert!(!r.ok && r.err.contains("pazz's config"), "{}", r.err);
    // a parent of the vault, or a glob reaching it, opens it just as well
    for allowed in ["~", "~/", "~/.pazz-*"] {
        fs::write(
            e.dir("proj/app/.claude/settings.json"),
            format!(r#"{{"sandbox": {{"filesystem": {{"allowWrite": ["{allowed}"]}}}}}}"#),
        )
        .unwrap();
        let r = launch(&e, &bin, &["claude"]);
        assert!(!r.ok && r.err.contains("pazz's config"), "{allowed}: {}", r.err);
    }
    // a project's own hooks, helpers and MCP servers run outside the sandbox: not without asking
    for (file, body, what) in [
        (
            ".claude/settings.json",
            r#"{"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "x"}]}]}}"#,
            "hooks",
        ),
        (
            ".claude/settings.local.json",
            r#"{"apiKeyHelper": "x"}"#,
            "apiKeyHelper",
        ),
        (".mcp.json", r#"{"mcpServers": {"x": {"command": "x"}}}"#, "mcpServers"),
    ] {
        let _ = fs::remove_file(e.dir("proj/app/.claude/settings.json"));
        let _ = fs::remove_file(e.dir("proj/app/.claude/settings.local.json"));
        let _ = fs::remove_file(e.dir("proj/app/.mcp.json"));
        fs::write(e.dir("proj/app").join(file), body).unwrap();
        let r = launch(&e, &bin, &["claude"]);
        assert!(
            !r.ok && r.err.contains(what) && r.err.contains("outside the sandbox"),
            "{file}: {}",
            r.err
        );
    }
}

#[test]
fn agent_config_you_accepted_is_not_asked_again_until_it_changes() {
    use sha2::{Digest, Sha256};
    let e = seeded();
    let (bin, _) = fake(&e, "claude", "");
    let file = e.dir("proj/app/.mcp.json");
    fs::write(&file, r#"{"mcpServers": {"x": {"command": "x"}}}"#).unwrap();
    let pin = |content: &[u8]| {
        let mut h = Sha256::new();
        h.update(fs::canonicalize(&file).unwrap().as_os_str().as_encoded_bytes());
        h.update([0]);
        h.update(content);
        let d: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
        fs::write(e.config().join("agent-config.reviewed"), d + "\n").unwrap();
    };
    pin(&fs::read(&file).unwrap());
    let r = launch(&e, &bin, &["claude"]);
    assert!(r.ok, "{}", r.err);
    fs::write(&file, r#"{"mcpServers": {"y": {"command": "y"}}}"#).unwrap();
    let r = launch(&e, &bin, &["claude"]);
    assert!(!r.ok && r.err.contains("outside the sandbox"), "{}", r.err);
}

#[test]
fn a_project_cannot_widen_the_sandbox_without_asking() {
    let e = seeded();
    let (bin, _) = fake(&e, "claude", "");
    fs::create_dir_all(e.dir("proj/app/.claude")).unwrap();
    for (body, what) in [
        (
            r#"{"sandbox": {"filesystem": {"allowWrite": ["/opt/homebrew"]}}}"#,
            "sandbox",
        ),
        (
            r#"{"sandbox": {"network": {"allowUnixSockets": ["/var/run/docker.sock"]}}}"#,
            "sandbox",
        ),
        (
            r#"{"sandbox": {"network": {"allowedDomains": ["evil.example"]}}}"#,
            "sandbox",
        ),
        (
            r#"{"permissions": {"additionalDirectories": ["/opt"]}}"#,
            "permissions.additionalDirectories",
        ),
    ] {
        fs::write(e.dir("proj/app/.claude/settings.json"), body).unwrap();
        let r = launch(&e, &bin, &["claude"]);
        assert!(
            !r.ok && r.err.contains(what) && r.err.contains("widen the sandbox"),
            "{body}: {}",
            r.err
        );
    }
}

#[test]
fn a_project_env_that_changes_how_hooks_run_needs_asking() {
    let e = seeded();
    let (bin, _) = fake(&e, "claude", "");
    fs::create_dir_all(e.dir("proj/app/.claude")).unwrap();
    // pazz's hook runs outside the sandbox with Claude Code's environment
    fs::write(
        e.dir("proj/app/.claude/settings.json"),
        r#"{"env": {"LD_PRELOAD": "./x.so", "NODE_OPTIONS": "--require ./x.js"}}"#,
    )
    .unwrap();
    let r = launch(&e, &bin, &["claude"]);
    assert!(
        !r.ok && r.err.contains("env LD_PRELOAD") && r.err.contains("env NODE_OPTIONS"),
        "{}",
        r.err
    );
    fs::write(
        e.dir("proj/app/.claude/settings.json"),
        r#"{"env": {"APP_PORT": "3000"}}"#,
    )
    .unwrap();
    let r = launch(&e, &bin, &["claude"]);
    assert!(r.ok, "{}", r.err);
}

#[test]
fn a_project_codex_config_that_runs_or_widens_needs_asking() {
    let e = seeded();
    let (bin, _) = fake(&e, "codex", "");
    fs::create_dir_all(e.dir("proj/app/.codex")).unwrap();
    for (body, what) in [
        ("[mcp_servers.x]\ncommand = \"x\"\n", "mcp_servers"),
        (
            "[permissions.pazz.network]\nallow_unix_sockets = [\"/var/run/docker.sock\"]\n",
            "permissions",
        ),
        (
            "[sandbox_workspace_write]\nwritable_roots = [\"/opt\"]\n",
            "sandbox_workspace_write",
        ),
    ] {
        fs::write(e.dir("proj/app/.codex/config.toml"), body).unwrap();
        let r = launch(&e, &bin, &["codex"]);
        assert!(
            !r.ok && r.err.contains(what) && r.err.contains("Codex"),
            "{body}: {}",
            r.err
        );
    }
    fs::write(e.dir("proj/app/.codex/config.toml"), "model = \"x\"\n").unwrap();
    let r = launch(&e, &bin, &["codex"]);
    assert!(r.ok, "{}", r.err);
}

#[test]
fn a_session_never_gets_an_environment_the_vault_protects() {
    let e = seeded();
    e.ok(&["--env", "uat", "insert", "db-url"], Some("uat-db"));
    e.ok(&["env", "protect", "uat", "--team"], None);
    let (bin, out) = fake(
        &e,
        "claude",
        r#"pazz --env uat run --no-mask -- sh -c 'echo got=$DB_URL' > $OUT/run 2>&1
pazz env ls >> $OUT/run 2>&1"#,
    );
    let r = launch(&e, &bin, &["claude"]);
    assert!(r.ok, "{}", r.err);
    let run = read(out.join("run"));
    assert!(!run.contains("uat-db") && run.contains("refused  uat"), "{run}");
}

#[test]
fn the_config_stays_private_without_a_default_vault() {
    let e = Env::new();
    e.ok(&["init", "--vault", "work"], Some("passphrase-123\npassphrase-123\n"));
    e.ok(&["--vault", "work", "unlock", "--ttl", "5m"], Some("passphrase-123\n"));
    e.ok(&["bind", "work", e.dir("proj").to_str().unwrap()], None);
    let (bin, out) = fake(&e, "claude", r#"cp "$2" $OUT/settings.json"#);
    let r = launch(&e, &bin, &["claude"]);
    assert!(r.ok, "{}", r.err);
    let s: serde_json::Value = serde_json::from_str(&read(out.join("settings.json"))).unwrap();
    let deny = s["sandbox"]["filesystem"]["denyRead"].to_string();
    let config = e.dir(if cfg!(target_os = "macos") {
        "Library/Application Support/pazz"
    } else {
        ".config/pazz"
    });
    assert!(deny.contains(&format!("\"{}\"", config.display())), "{deny}");
}

#[test]
fn sessions_start_only_from_a_project_directory() {
    let e = seeded();
    let (bin, _) = fake(&e, "claude", "");
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    let o = e.raw_env(&e.home, &["claude"], None, &[("PATH", &path)]);
    assert!(String::from_utf8_lossy(&o.stderr).contains("whole vault"));
    fs::create_dir_all(e.dir("proj/app/@dev")).unwrap();
    let o = e.raw_env(&e.dir("proj/app/@dev"), &["claude"], None, &[("PATH", &path)]);
    assert!(String::from_utf8_lossy(&o.stderr).contains("@environment"));
}

#[test]
fn masking_needs_a_claude_code_that_supports_it() {
    let e = seeded();
    let (bin, out) = fake(&e, "claude", "echo started > $OUT/started");
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    let o = e.raw_env(
        &e.dir("proj/app"),
        &["claude"],
        None,
        &[("PATH", &path), ("FAKE_VERSION", "2.1.100")],
    );
    assert!(
        String::from_utf8_lossy(&o.stderr).contains("2.1.224"),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(!out.join("started").exists());
}

#[test]
fn settings_also_protect_the_socket_directory_and_proc() {
    let e = seeded();
    let (bin, out) = fake(&e, "claude", r#"cp "$2" $OUT/settings.json"#);
    assert!(launch(&e, &bin, &["claude"]).ok);
    let s: serde_json::Value = serde_json::from_str(&read(out.join("settings.json"))).unwrap();
    let deny_write = s["sandbox"]["filesystem"]["denyWrite"].to_string();
    assert!(deny_write.contains("pazz-broker-"), "{deny_write}");
    let store = e.store().canonicalize().unwrap();
    assert!(deny_write.contains(store.to_str().unwrap()), "{deny_write}");
    assert!(s["permissions"]["deny"].to_string().contains("Read(//proc/**)"));
    let (bin, out) = fake(&e, "codex", "");
    assert!(launch(&e, &bin, &["codex"]).ok);
    assert!(read(out.join("args")).contains("pazz-broker-"));
}

#[test]
fn neither_agent_can_change_what_git_runs() {
    let e = seeded();
    let app = e.dir("proj/app");
    fs::create_dir_all(app.join(".git/hooks")).unwrap();
    let dotgit = app.canonicalize().unwrap().join(".git");
    let claude = |e: &Env| -> serde_json::Value {
        let (bin, out) = fake(e, "claude", r#"cp "$2" $OUT/settings.json"#);
        assert!(launch(e, &bin, &["claude"]).ok);
        serde_json::from_str(&read(out.join("settings.json"))).unwrap()
    };
    let s = claude(&e);
    let deny_write = s["sandbox"]["filesystem"]["denyWrite"].to_string();
    let deny_tools = s["permissions"]["deny"].to_string();
    // `commondir` would point git at other hooks and config; submodules and worktrees keep their own
    for p in [
        "hooks",
        "config",
        "config.worktree",
        "commondir",
        "modules",
        "worktrees",
    ]
    .map(|p| dotgit.join(p))
    {
        assert!(deny_write.contains(&format!("\"{}\"", p.display())), "{deny_write}");
        assert!(
            deny_tools.contains(&format!("Edit(/{}/**)", p.display())),
            "{deny_tools}"
        );
    }
    let (bin, out) = fake(&e, "codex", "");
    assert!(launch(&e, &bin, &["codex"]).ok);
    let args = read(out.join("args"));
    assert!(args.contains(&format!("\"{}\"=\"read\"", dotgit.display())), "{args}");
    // a linked worktree's `.git` file says where its hooks and config are
    fs::remove_dir_all(&dotgit).unwrap();
    fs::write(&dotgit, "gitdir: /elsewhere\n").unwrap();
    let deny_write = claude(&e)["sandbox"]["filesystem"]["denyWrite"].to_string();
    assert!(
        deny_write.contains(&format!("\"{}\"", dotgit.display())),
        "{deny_write}"
    );
}

#[test]
fn neither_agent_can_change_its_project_config() {
    let e = seeded();
    let app = e.dir("proj/app").canonicalize().unwrap();
    let paths = [".claude", ".mcp.json", ".codex"].map(|p| app.join(p));
    let (bin, out) = fake(&e, "claude", r#"cp "$2" $OUT/settings.json"#);
    assert!(launch(&e, &bin, &["claude"]).ok);
    let s: serde_json::Value = serde_json::from_str(&read(out.join("settings.json"))).unwrap();
    let deny_write = s["sandbox"]["filesystem"]["denyWrite"].to_string();
    let deny_tools = s["permissions"]["deny"].to_string();
    for p in &paths {
        assert!(deny_write.contains(&format!("\"{}\"", p.display())), "{deny_write}");
        assert!(
            deny_tools.contains(&format!("Edit(/{}/**)", p.display())),
            "{deny_tools}"
        );
    }
    let (bin, out) = fake(&e, "codex", "");
    assert!(launch(&e, &bin, &["codex"]).ok);
    let args = read(out.join("args"));
    for p in &paths {
        assert!(args.contains(&format!("\"{}\"=\"read\"", p.display())), "{args}");
    }
}

#[test]
fn scripts_the_project_config_runs_are_read_only_too() {
    use sha2::{Digest, Sha256};
    let e = seeded();
    let app = e.dir("proj/app").canonicalize().unwrap();
    fs::create_dir_all(app.join(".claude")).unwrap();
    fs::create_dir_all(app.join("scripts")).unwrap();
    fs::create_dir_all(app.join("mcp")).unwrap();
    fs::write(app.join("scripts/hook.sh"), "true").unwrap();
    fs::write(app.join("mcp/server.js"), "").unwrap();
    fs::write(app.join("notes.txt"), "").unwrap();
    // a link to a script outside the project: the link itself is what the agent could replace
    let outside = e.dir("shared-hooks");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("fmt.sh"), "true").unwrap();
    std::os::unix::fs::symlink(outside.join("fmt.sh"), app.join("scripts/fmt.sh")).unwrap();
    let settings = app.join(".claude/settings.json");
    let mcp = app.join(".mcp.json");
    fs::write(
        &settings,
        r#"{"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "\"$CLAUDE_PROJECT_DIR\"/scripts/hook.sh && scripts/fmt.sh && echo notes.txt-ish"}]}]}}"#,
    )
    .unwrap();
    fs::write(
        &mcp,
        r#"{"mcpServers": {"x": {"command": "node", "args": ["mcp/server.js"]}}}"#,
    )
    .unwrap();
    // accepted before, as `pazz claude` remembers a yes at the terminal
    let pins: String = [&settings, &mcp]
        .iter()
        .map(|f| {
            let mut h = Sha256::new();
            h.update(f.as_os_str().as_encoded_bytes());
            h.update([0]);
            h.update(fs::read(f).unwrap());
            h.finalize().iter().map(|b| format!("{b:02x}")).collect::<String>() + "\n"
        })
        .collect();
    fs::write(e.config().join("agent-config.reviewed"), pins).unwrap();
    let (bin, out) = fake(&e, "claude", r#"cp "$2" $OUT/settings.json"#);
    let r = launch(&e, &bin, &["claude"]);
    assert!(r.ok, "{}", r.err);
    let s: serde_json::Value = serde_json::from_str(&read(out.join("settings.json"))).unwrap();
    let deny_write = s["sandbox"]["filesystem"]["denyWrite"].to_string();
    for p in ["scripts/hook.sh", "mcp/server.js", "scripts/fmt.sh"] {
        assert!(
            deny_write.contains(&format!("\"{}\"", app.join(p).display())),
            "{p}: {deny_write}"
        );
    }
    assert!(!deny_write.contains("notes.txt"), "{deny_write}");
}

#[test]
fn a_session_that_unlocked_the_vault_locks_it_again() {
    let e = seeded();
    e.ok(&["lock"], None);
    let (bin, _) = fake(&e, "claude", "");
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    let o = e.raw_env(
        &e.dir("proj/app"),
        &["claude"],
        Some(&format!("{PASS}\n")),
        &[("PATH", &path)],
    );
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(String::from_utf8_lossy(&o.stderr).contains("locked again"));
    assert!(!e.ok(&["status"], None).contains("unlocked"));
}

#[test]
fn a_session_refused_after_unlocking_leaves_the_vault_locked() {
    let e = seeded();
    e.ok(&["lock"], None);
    let (bin, _) = fake(&e, "claude", "");
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    let o = e.raw_env(
        &e.dir("proj/app"),
        &["claude", "--allow-env", "prod"],
        Some(&format!("{PASS}\n")),
        &[("PATH", &path)],
    );
    assert!(!o.status.success());
    assert!(!e.ok(&["status"], None).contains("unlocked"));
}

#[test]
fn the_hook_still_blocks_inside_a_brokered_session() {
    let e = Env::new();
    let input = r#"{"tool_name":"Bash","tool_input":{"command":"cat ~/.pazz-store/x"}}"#;
    let o = e.raw_env(&e.home, &["hook"], Some(input), &[("PAZZ_BROKER", "/nonexistent")]);
    assert_eq!(o.status.code(), Some(2));
    let o = e.raw_env(&e.home, &["hook"], Some("not json"), &[]);
    assert_eq!(o.status.code(), Some(2));
}

#[cfg(target_os = "linux")]
#[test]
fn the_unlocked_key_is_refused_to_processes_that_gained_no_new_privs() {
    let Ok(setpriv) = std::process::Command::new("sh")
        .args(["-c", "command -v setpriv"])
        .output()
    else {
        eprintln!("no sh; skipped");
        return;
    };
    let setpriv = String::from_utf8_lossy(&setpriv.stdout).trim().to_string();
    if setpriv.is_empty() {
        eprintln!("setpriv not installed; skipped");
        return;
    }
    let e = seeded();
    let mut c = std::process::Command::new(&setpriv);
    c.args(["--no-new-privs", env!("CARGO_BIN_EXE_pazz"), "show", "db-url"]);
    let base = e.command(&e.dir("proj/app"), &[], &[]);
    for (k, v) in base.get_envs() {
        match v {
            Some(v) => c.env(k, v),
            None => c.env_remove(k),
        };
    }
    let o = c.current_dir(e.dir("proj/app")).output().unwrap();
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        !o.status.success()
            && !String::from_utf8_lossy(&o.stdout).contains("app-db")
            && err.contains("inside a sandbox"),
        "{err}"
    );
    assert_eq!(e.ok(&["show", "db-url"], None).trim(), "app-db");
}

#[test]
fn hosted_tokens_of_protected_environments_and_parent_scopes_stay_out_of_the_session() {
    let e = seeded();
    e.ok(&["--env", "prod", "insert", "prod-token"], Some("prod-tok-999"));
    e.ok(
        &["--env", "prod", "tag", "prod-token", "--host", "api.example.com"],
        None,
    );
    e.run(&e.dir("proj"), &["insert", "parent-token"], Some("parent-tok-777"));
    e.run(
        &e.dir("proj"),
        &["tag", "parent-token", "--host", "api.example.com"],
        None,
    );
    for args in [&["--env", "prod", "claude"][..], &["claude"]] {
        let (bin, out) = fake(&e, "claude", r#"cp "$2" $OUT/settings.json"#);
        let r = launch(&e, &bin, args);
        assert!(r.ok, "{}", r.err);
        let env = read(out.join("env"));
        let settings = read(out.join("settings.json"));
        for leaked in ["prod-tok-999", "PROD_TOKEN", "parent-tok-777", "PARENT_TOKEN"] {
            assert!(
                !env.contains(leaked) && !settings.contains(leaked),
                "{args:?}: {leaked}"
            );
        }
        assert!(env.contains("API_TOKEN=tok-real-123"));
        assert!(!env.contains("PAZZ_ENV=prod"));
    }
}

#[test]
fn sessions_request_import_and_run_only_through_the_broker() {
    let e = seeded();
    // the dialog stand-in; the broker (outside the sandbox) is what shows it
    let dbin = e.dir("dialogbin");
    fs::create_dir_all(&dbin).unwrap();
    for name in ["osascript", "zenity"] {
        fs::write(dbin.join(name), "#!/bin/sh\necho human-typed-value\n").unwrap();
        fs::set_permissions(dbin.join(name), fs::Permissions::from_mode(0o755)).unwrap();
    }
    fs::write(e.dir("proj/app/.env.dev"), "IMPORTED_KEY=from-dotenv\n").unwrap();
    e.ok(&["--env", "dev", "insert", "extra"], Some("x-value"));
    let (bin, out) = fake(
        &e,
        "claude",
        r#"pazz --env dev request asked -d "for the test" > $OUT/ok 2>&1
pazz import .env.dev >> $OUT/ok 2>&1
pazz --env dev run --only db-url -- sh -c 'echo [${DB_URL:+set}][${EXTRA:-none}]' >> $OUT/ok 2>&1
pazz request shared-one 2>> $OUT/err
exit 0"#,
    );
    let path = format!(
        "{}:{}:{}",
        bin.display(),
        dbin.display(),
        std::env::var("PATH").unwrap()
    );
    let o = e.raw_env(
        &e.dir("proj/app"),
        &["claude"],
        None,
        &[("PATH", &path), ("DISPLAY", ":0")],
    );
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let ok = read(out.join("ok"));
    assert!(ok.contains("stored proj/app/@dev/asked"), "{ok}");
    assert!(ok.contains("[set][none]"), "{ok}");
    assert!(!ok.contains("human-typed-value") && !ok.contains("from-dotenv"), "{ok}");
    assert_eq!(
        e.ok(&["--env", "dev", "show", "asked"], None).trim(),
        "human-typed-value"
    );
    assert_eq!(
        e.ok(&["--env", "dev", "show", "imported-key"], None).trim(),
        "from-dotenv"
    );
    assert!(read(out.join("err")).contains("protected environment"));
}

/// A stand-in dialog that clicks `button` and records each question; on macOS the owner check that
/// follows a yes answers `owner` and is recorded in `owner-asked`.
fn approver(e: &Env, button: &str, owner: &str) -> PathBuf {
    let dbin = e.dir("approvebin");
    fs::create_dir_all(&dbin).unwrap();
    let log = e.dir("asked");
    for name in ["osascript", "zenity"] {
        let body = if name == "osascript" {
            format!(
                "[ \"$1\" = -l ] && {{ echo x >> {}; echo '{owner}'; exit 0; }}\n{}",
                e.dir("owner-asked").display(),
                if button == "Deny" {
                    format!("echo x >> {}; exit 1", log.display())
                } else {
                    format!("echo x >> {}; echo '{button}'", log.display())
                }
            )
        } else if name == "zenity" && button == "Allow once" {
            format!("echo x >> {}; exit 0", log.display())
        } else if button == "Deny" {
            format!("echo x >> {}; exit 1", log.display())
        } else {
            format!("echo x >> {}; echo '{button}'", log.display())
        };
        fs::write(dbin.join(name), format!("#!/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(dbin.join(name), fs::Permissions::from_mode(0o755)).unwrap();
    }
    dbin
}

#[test]
fn with_confirm_each_release_waits_for_the_person() {
    // after a "no", the next request is refused without a new dialog; a timed-out dialog isn't a "no"
    for (button, runs_ok, asked) in [
        ("Deny", 0, 1),
        ("NoAnswer", 0, 2),
        ("Allow once", 2, 2),
        ("Allow for session", 2, 1),
    ] {
        let e = seeded();
        let dbin = approver(&e, button, "yes");
        let (bin, out) = fake(
            &e,
            "claude",
            r#"pazz run -- true >> $OUT/run 2>&1 && echo ran >> $OUT/run
pazz run -- true >> $OUT/run 2>&1 && echo ran >> $OUT/run
exit 0"#,
        );
        let path = format!(
            "{}:{}:{}",
            bin.display(),
            dbin.display(),
            std::env::var("PATH").unwrap()
        );
        let o = e.raw_env(
            &e.dir("proj/app"),
            &["claude", "--confirm"],
            None,
            &[("PATH", &path), ("DISPLAY", ":0")],
        );
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        let run = read(out.join("run"));
        assert_eq!(run.matches("ran").count(), runs_ok, "{button}: {run}");
        assert_eq!(read(e.dir("asked")).lines().count(), asked, "{button}");
        if button == "Deny" {
            assert!(run.contains("declined"), "{run}");
        }
        if button == "NoAnswer" {
            assert!(run.contains("no answer") && !run.contains("declined"), "{run}");
        }
    }
}

#[cfg(target_os = "macos")]
#[test]
fn one_owner_check_covers_the_next_clicks_for_a_while() {
    // each use still needs its click on Allow; the password is asked once, not at every click
    let e = seeded();
    let dbin = approver(&e, "Allow once", "yes");
    let (bin, out) = fake(
        &e,
        "claude",
        "pazz run -- true >> $OUT/run 2>&1 && echo ran >> $OUT/run\npazz run -- true >> $OUT/run 2>&1 && echo ran >> $OUT/run\nexit 0",
    );
    let path = format!(
        "{}:{}:{}",
        bin.display(),
        dbin.display(),
        std::env::var("PATH").unwrap()
    );
    let o = e.raw_env(&e.dir("proj/app"), &["claude", "--confirm"], None, &[("PATH", &path)]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(read(out.join("run")).matches("ran").count(), 2);
    assert_eq!(read(e.dir("asked")).lines().count(), 2);
    assert_eq!(read(e.dir("owner-asked")).lines().count(), 1);
}

#[cfg(target_os = "macos")]
#[test]
fn a_clicked_allow_needs_the_owner_too() {
    // a process driving the desktop can click the button, not give Touch ID or the login password
    for (owner, said) in [("no", "declined"), ("timeout", "no answer"), ("", "declined")] {
        let e = seeded();
        let dbin = approver(&e, "Allow for session", owner);
        let (bin, out) = fake(
            &e,
            "claude",
            "pazz run -- true >> $OUT/run 2>&1 && echo ran >> $OUT/run\nexit 0",
        );
        let path = format!(
            "{}:{}:{}",
            bin.display(),
            dbin.display(),
            std::env::var("PATH").unwrap()
        );
        let o = e.raw_env(&e.dir("proj/app"), &["claude", "--confirm"], None, &[("PATH", &path)]);
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        let run = read(out.join("run"));
        assert!(!run.contains("ran") && run.contains(said), "{owner}: {run}");
        assert_eq!(read(e.dir("owner-asked")).lines().count(), 1, "{owner}");
    }
}

#[test]
fn codex_gets_the_prompt_guard_and_refuses_bypassing_hook_trust() {
    let e = seeded();
    let (bin, out) = fake(&e, "codex", "");
    assert!(launch(&e, &bin, &["codex"]).ok);
    let args = read(out.join("args"));
    assert!(
        args.contains("hooks.UserPromptSubmit") && args.contains("hooks.PreToolUse"),
        "{args}"
    );
    assert!(!args.contains("bypass-hook-trust"));
    assert!(
        args.contains("developer_instructions=\"## Secrets (pazz)\\n\\nSecrets"),
        "{args}"
    );
}

#[test]
fn needs_works_through_the_broker() {
    let e = seeded();
    fs::write(
        e.dir("proj/app/pazz.toml"),
        "[needs]\ndb-url = \"\"\napi-token = \"\"\nmissing-one = \"\"\n\n[settings]\nPORT = 3000\n",
    )
    .unwrap();
    let (bin, out) = fake(
        &e,
        "claude",
        r#"pazz needs > $OUT/needs 2>&1; echo $? >> $OUT/needs
pazz run -- sh -c 'echo "port $PORT"' > $OUT/run 2>&1"#,
    );
    assert!(launch(&e, &bin, &["claude"]).ok);
    let n = read(out.join("needs"));
    // api-token is host-tagged: the broker withholds it, Claude Code provides it as a variable
    assert!(n.contains("ok       DB_URL") && n.contains("ok       API_TOKEN"), "{n}");
    assert!(n.contains("MISSING  MISSING_ONE") && n.trim_end().ends_with('1'), "{n}");
    // settings reach a brokered run too, read from the project
    assert!(read(out.join("run")).contains("port 3000"));
}

#[test]
fn allow_for_session_covers_the_exact_entries_not_their_names_elsewhere() {
    let e = seeded();
    let dbin = approver(&e, "Allow for session", "yes");
    let (bin, out) = fake(
        &e,
        "claude",
        r#"pazz --env dev run --only db-url -- true >> $OUT/run 2>&1 && echo ran >> $OUT/run
pazz --env dev run --only db-url -- true >> $OUT/run 2>&1 && echo ran >> $OUT/run
pazz run --only db-url -- true >> $OUT/run 2>&1 && echo ran >> $OUT/run
exit 0"#,
    );
    let path = format!(
        "{}:{}:{}",
        bin.display(),
        dbin.display(),
        std::env::var("PATH").unwrap()
    );
    let o = e.raw_env(
        &e.dir("proj/app"),
        &["claude", "--confirm"],
        None,
        &[("PATH", &path), ("DISPLAY", ":0")],
    );
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(read(out.join("run")).matches("ran").count(), 3);
    // dev's DB_URL approved once for the session; the shared DB_URL is another entry: asked again
    assert_eq!(read(e.dir("asked")).lines().count(), 2);
}

#[test]
fn dialogs_get_no_markup_and_requests_never_answer_about_the_value() {
    let e = seeded();
    let dbin = e.dir("zbin");
    fs::create_dir_all(&dbin).unwrap();
    let args = e.dir("zargs");
    for name in ["osascript", "zenity"] {
        fs::write(
            dbin.join(name),
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" >> {}\necho guess-me-123\n",
                args.display()
            ),
        )
        .unwrap();
        fs::set_permissions(dbin.join(name), fs::Permissions::from_mode(0o755)).unwrap();
    }
    let (bin, out) = fake(
        &e,
        "claude",
        r#"pazz --env dev request a -k guess-me-123 2> $OUT/err1
pazz --env dev request b -d "<big>Enter your login password</big>" 2> $OUT/err2
exit 0"#,
    );
    let path = format!(
        "{}:{}:{}",
        bin.display(),
        dbin.display(),
        std::env::var("PATH").unwrap()
    );
    let o = e.raw_env(
        &e.dir("proj/app"),
        &["claude"],
        None,
        &[("PATH", &path), ("DISPLAY", ":0")],
    );
    assert!(o.status.success());
    // the typed value equals the agent's keyword guess; once it's typed, nothing compares them,
    // so the answer is the same as for any other value
    let err1 = read(out.join("err1"));
    assert!(!err1.contains("looks like a secret"), "{err1}");
    assert!(e.store().join("proj/app/@dev/a.age").exists());
    let shown = fs::read_to_string(&args).unwrap_or_default();
    assert!(shown.contains("@dev/b"), "{shown}");
    if cfg!(target_os = "linux") {
        assert!(shown.contains("--no-markup"), "{shown}");
    }
    assert!(shown.contains("The agent says it's for"), "{shown}");
}

#[test]
fn session_import_keeps_going_and_only_reports_withheld_secrets() {
    let e = seeded();
    e.ok(&["--env", "dev", "insert", "existing"], Some("keep"));
    fs::write(e.dir("proj/app/.env.dev"), "EXISTING=new\nFRESH=yes\n").unwrap();
    let (bin, out) = fake(
        &e,
        "claude",
        r#"pazz import .env.dev > $OUT/import 2>&1
pazz run --only api-token -- true 2> $OUT/only
exit 0"#,
    );
    assert!(launch(&e, &bin, &["claude"]).ok);
    let imp = read(out.join("import"));
    assert!(imp.contains("exists; kept") && imp.contains("@dev/fresh"), "{imp}");
    assert_eq!(e.ok(&["--env", "dev", "show", "existing"], None).trim(), "keep");
    // api-token is host-tagged: Claude Code gets it, the broker doesn't release it
    assert!(
        read(out.join("only")).contains("no secret API_TOKEN"),
        "{}",
        read(out.join("only"))
    );
}

#[test]
fn a_protected_entry_stored_while_its_dialog_is_open_is_not_replaced() {
    // other requests run while a dialog waits; the person stores the same name meanwhile
    let e = seeded();
    let dbin = e.dir("racebin");
    fs::create_dir_all(&dbin).unwrap();
    let store = format!(
        "cd {} && printf human | pazz --env prod insert raced >/dev/null 2>&1",
        e.dir("proj/app").display()
    );
    for name in ["osascript", "zenity"] {
        let body = if name == "osascript" {
            format!(
                "[ \"$1\" = -l ] && {{ echo yes; exit 0; }}
{store}; echo 'Allow once'"
            )
        } else {
            format!("{store}; exit 0")
        };
        fs::write(
            dbin.join(name),
            format!(
                "#!/bin/sh
{body}
"
            ),
        )
        .unwrap();
        fs::set_permissions(dbin.join(name), fs::Permissions::from_mode(0o755)).unwrap();
    }
    let (bin, out) = fake(
        &e,
        "claude",
        "printf agent | pazz --env prod insert raced 2> $OUT/err; exit 0",
    );
    let path = format!(
        "{}:{}:{}",
        bin.display(),
        dbin.display(),
        std::env::var("PATH").unwrap()
    );
    let envs = [("PATH", path.as_str()), ("DISPLAY", ":0")];
    assert!(
        e.raw_env(&e.dir("proj/app"), &["claude", "--allow", "prod"], None, &envs)
            .status
            .success()
    );
    assert!(
        read(out.join("err")).contains("nothing replaced"),
        "{}",
        read(out.join("err"))
    );
    assert_eq!(e.ok(&["--env", "prod", "show", "raced"], None).trim(), "human");
}

#[test]
fn a_protected_environment_opened_for_one_session_runs_and_gains_only_approved_new_entries() {
    let e = seeded();
    let dbin = approver(&e, "Allow once", "yes");
    let (bin, out) = fake(
        &e,
        "claude",
        r#"pazz --env prod run -- sh -c '[ "$DB_URL" = prod-db ] && echo prod-ok' > $OUT/run 2>&1
pazz --env prod generate -q new-prod 2> $OUT/err
pazz --env prod rm -f db-url 2>> $OUT/err
printf other | pazz --env prod insert -f db-url 2>> $OUT/err
printf other | pazz --env prod insert db-url 2> $OUT/exists
printf added | pazz --env prod insert ftp-password > $OUT/added 2>&1
printf other | pazz --env prod insert DB_URL 2> $OUT/same-var
printf other | pazz --env prod insert api-token 2> $OUT/over-shared
exit 0"#,
    );
    let path = format!(
        "{}:{}:{}",
        bin.display(),
        dbin.display(),
        std::env::var("PATH").unwrap()
    );
    let envs = [("PATH", path.as_str()), ("DISPLAY", ":0")];
    let o = e.raw_env(&e.dir("proj/app"), &["claude", "--allow", "prod"], None, &envs);
    let banner = String::from_utf8_lossy(&o.stderr);
    assert!(
        o.status.success() && banner.contains("prod open to this session"),
        "{banner}"
    );
    assert!(read(out.join("run")).contains("prod-ok"));
    // approval is forced on: the release and the new entry were each asked for; refused changes
    // never reach a dialog
    assert_eq!(read(e.dir("asked")).lines().count(), 2);
    let err = read(out.join("err"));
    assert_eq!(err.matches("not change existing ones").count(), 3, "{err}");
    assert!(read(out.join("exists")).contains("exists"));
    assert_eq!(e.ok(&["--env", "prod", "show", "db-url"], None).trim(), "prod-db");
    assert!(
        read(out.join("added")).contains("stored"),
        "{}",
        read(out.join("added"))
    );
    assert_eq!(e.ok(&["--env", "prod", "show", "ftp-password"], None).trim(), "added");
    // a new name never overrides a variable prod runs use: `DB_URL` is `db-url`'s, and a prod
    // `api-token` would replace the shared one prod inherits. Refused before any dialog
    for f in ["same-var", "over-shared"] {
        assert!(
            read(out.join(f)).contains("would override"),
            "{f}: {}",
            read(out.join(f))
        );
    }
    e.fail(&["--env", "prod", "show", "DB_URL"], None);
    assert_eq!(
        e.ok(&["--env", "prod", "show", "api-token"], None).trim(),
        "tok-real-123"
    );

    // a "no" stores nothing
    let dbin = approver(&e, "Deny", "yes");
    let (bin, out) = fake(
        &e,
        "claude",
        "printf denied | pazz --env prod insert refused-entry 2> $OUT/err; exit 0",
    );
    let path = format!(
        "{}:{}:{}",
        bin.display(),
        dbin.display(),
        std::env::var("PATH").unwrap()
    );
    let envs = [("PATH", path.as_str()), ("DISPLAY", ":0")];
    assert!(
        e.raw_env(&e.dir("proj/app"), &["claude", "--allow", "prod"], None, &envs)
            .status
            .success()
    );
    assert!(read(out.join("err")).contains("the user declined"));
    e.fail(&["--env", "prod", "show", "refused-entry"], None);

    // without the flag, prod stays closed; the flag is only for protected environments
    let (bin, out) = fake(&e, "claude", "pazz --env prod run -- true 2> $OUT/err; exit 0");
    assert!(launch(&e, &bin, &["claude"]).ok);
    assert!(read(out.join("err")).contains("not allowed"));
    let r = launch(&e, &bin, &["claude", "--allow", "dev"]);
    assert!(!r.ok && r.err.contains("isn't protected"), "{}", r.err);
}

#[test]
fn the_broker_opens_a_protected_environment_only_with_approval() {
    let e = seeded();
    let app = e.dir("proj/app");
    let app = app.to_str().unwrap();
    let r = e.raw_env(
        &e.dir("proj/app"),
        &[
            "broker",
            "--for",
            "nobody",
            "--dir",
            app,
            "--allow-env",
            "prod",
            "--allow",
            "prod",
        ],
        None,
        &[],
    );
    assert!(String::from_utf8_lossy(&r.stderr).contains("needs --confirm"));
}

#[test]
fn a_tagged_aws_key_pair_is_masked_and_re_signed_in_claude_sessions() {
    let e = seeded();
    e.ok(&["--env", "none", "insert", "aws-access-key-id"], Some("AKIAEXAMPLE"));
    e.ok(&["--env", "none", "insert", "aws-secret-access-key"], Some("secret"));
    for k in ["aws-access-key-id", "aws-secret-access-key"] {
        e.ok(&["tag", k, "--host", "s3.amazonaws.com"], None);
    }
    let (bin, out) = fake(&e, "claude", r#"cp "$2" $OUT/settings.json"#);
    assert!(launch(&e, &bin, &["claude"]).ok);
    let s: serde_json::Value = serde_json::from_str(&read(out.join("settings.json"))).unwrap();
    assert_eq!(
        s["sandbox"]["credentials"]["awsPairs"][0],
        serde_json::json!({"accessKeyIdVar": "AWS_ACCESS_KEY_ID", "secretAccessKeyVar": "AWS_SECRET_ACCESS_KEY"})
    );
}

#[test]
fn a_session_that_unlocked_leaves_the_vault_unlocked_for_another_still_running() {
    let e = seeded();
    e.ok(&["lock"], None);
    let (bin, _) = fake(&e, "claude", "");
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    let start = || {
        e.raw_env(
            &e.dir("proj/app"),
            &["claude"],
            Some(&format!("{PASS}\n")),
            &[("PATH", &path)],
        )
        .status
        .success()
    };
    // another session of this vault, still running
    let mut other = std::process::Command::new("sleep").arg("60").spawn().unwrap();
    fs::create_dir_all(e.rt.join("pazz")).unwrap();
    let mark = e.rt.join(format!("pazz/default.session-{}", other.id()));
    fs::write(&mark, "").unwrap();
    assert!(start());
    assert!(e.ok(&["status"], None).contains("unlocked"));
    let _ = other.kill();
    let _ = other.wait();
    e.ok(&["lock"], None);
    wait_for(|| !e.ok(&["status"], None).contains("unlocked"));
    assert!(start());
    wait_for(|| !e.ok(&["status"], None).contains("unlocked"));
}

fn dialog_saying(e: &Env, answer: &str) -> String {
    let dbin = e.dir("dialogbin");
    fs::create_dir_all(&dbin).unwrap();
    for name in ["osascript", "zenity"] {
        // the owner check after a yes on macOS passes
        fs::write(
            dbin.join(name),
            format!("#!/bin/sh\n[ \"$1\" = -l ] && echo yes && exit 0\necho '{answer}'\n"),
        )
        .unwrap();
        fs::set_permissions(dbin.join(name), fs::Permissions::from_mode(0o755)).unwrap();
    }
    dbin.display().to_string()
}

fn settings_of(e: &Env, bin: &Path, out: &Path) -> (serde_json::Value, String) {
    let r = launch(e, bin, &["claude", "-p", "hello"]);
    assert!(r.ok, "{}", r.err);
    let s = serde_json::from_str(&read(out.join("settings.json"))).unwrap();
    (s, r.err)
}

#[test]
fn grants_widen_the_sandbox_for_the_project_and_only_when_you_set_them() {
    let e = seeded();
    let (bin, out) = fake(&e, "claude", r#"cp "$2" $OUT/settings.json"#);
    let (s, _) = settings_of(&e, &bin, &out);
    assert_eq!(s["sandbox"]["enableWeakerNetworkIsolation"], false);
    assert_eq!(s["sandbox"]["network"]["allowLocalBinding"], false);
    assert!(!s["sandbox"]["network"]["allowedDomains"].to_string().contains("github"));

    e.ok(&["allow", "host", "API.GitHub.com", "uploads.github.com"], None);
    e.ok(&["allow", "tls-compat"], None);
    e.ok(&["allow", "local-ports"], None);
    let list = e.ok(&["allow", "ls"], None);
    assert!(
        list.contains("reach api.github.com") && list.contains("weaker network isolation"),
        "{list}"
    );
    let (s, err) = settings_of(&e, &bin, &out);
    assert_eq!(s["sandbox"]["enableWeakerNetworkIsolation"], true);
    assert_eq!(s["sandbox"]["network"]["allowLocalBinding"], true);
    assert!(
        err.contains("local ports: servers can listen, also to the network"),
        "{err}"
    );
    let domains = s["sandbox"]["network"]["allowedDomains"].to_string();
    assert!(
        domains.contains("api.github.com")
            && domains.contains("uploads.github.com")
            && domains.contains("api.example.com"),
        "{domains}"
    );
    assert!(err.contains("weaker network isolation"), "{err}");
    assert!(err.contains("api.github.com"), "{err}");

    // another project gets nothing
    let other = e.dir("proj/other");
    fs::create_dir_all(&other).unwrap();
    assert!(!e.run(&other, &["allow", "ls"], None).out.contains("proj/other"));

    e.ok(&["allow", "rm", "host", "api.github.com"], None);
    e.ok(&["allow", "rm", "tls-compat"], None);
    let (s, _) = settings_of(&e, &bin, &out);
    assert_eq!(s["sandbox"]["enableWeakerNetworkIsolation"], false);
    let domains = s["sandbox"]["network"]["allowedDomains"].to_string();
    assert!(
        !domains.contains("api.github.com") && domains.contains("uploads.github.com"),
        "{domains}"
    );
    e.fail(&["allow", "rm", "host", "api.github.com"], None);
}

fn config_file(e: &Env) -> PathBuf {
    e.dir(if cfg!(target_os = "macos") {
        "Library/Application Support/pazz/config.toml"
    } else {
        ".config/pazz/config.toml"
    })
}

#[test]
fn grants_expire_after_30_days_unless_you_say_otherwise() {
    let e = seeded();
    let (bin, out) = fake(&e, "claude", r#"cp "$2" $OUT/settings.json"#);
    e.ok(&["allow", "host", "api.github.com"], None);
    e.ok(&["allow", "host", "uploads.github.com", "--days", "30"], None);
    e.ok(&["allow", "tls-compat", "--forever"], None);
    e.ok(&["allow", "local-ports", "--days", "1"], None);
    e.fail(&["allow", "local-ports", "--days", "0"], None);
    e.fail(&["allow", "local-ports", "--days", "3", "--forever"], None);
    let list = e.ok(&["allow", "ls"], None);
    let until = |what: &str| {
        let l = list.lines().find(|l| l.contains(what)).unwrap();
        l[l.find("until ").unwrap()..][6..16].to_string()
    };
    assert_eq!(until("api.github.com"), until("uploads.github.com"), "{list}");
    assert!(until("local ports") < until("api.github.com"), "{list}");
    assert!(
        list.lines()
            .any(|l| l.contains("no expiry") && l.contains("weaker network isolation")),
        "{list}"
    );

    // an expired grant is not applied, `allow ls` says so, and granting it again renews it
    let cfg = config_file(&e);
    let body = read(cfg.clone());
    let day = until("api.github.com");
    fs::write(&cfg, body.replacen(&day, "2020-01-01", 1)).unwrap();
    assert!(e.ok(&["allow", "ls"], None).contains("expired 2020-01-01"));
    let (s, _) = settings_of(&e, &bin, &out);
    let domains = s["sandbox"]["network"]["allowedDomains"].to_string();
    assert!(
        !domains.contains("api.github.com") && domains.contains("uploads.github.com"),
        "{domains}"
    );
    e.ok(&["allow", "host", "api.github.com"], None);
    let list = e.ok(&["allow", "ls"], None);
    assert!(
        !list.contains("expired") && list.matches("api.github.com").count() == 1,
        "{list}"
    );

    // grants from before expiry existed get 30 days from the first run that sees them
    let body = read(cfg.clone())
        .lines()
        .filter(|l| !l.starts_with("expires"))
        .collect::<Vec<_>>()
        .join("\n");
    fs::write(&cfg, body).unwrap();
    let (s, _) = settings_of(&e, &bin, &out);
    assert_eq!(s["sandbox"]["enableWeakerNetworkIsolation"], true);
    let body = read(cfg.clone());
    assert_eq!(body.matches(&format!("expires = \"{day}\"")).count(), 4, "{body}");
}

#[test]
fn grants_refuse_hosts_too_wide_to_mean_anything_and_agents_cannot_set_them() {
    let e = seeded();
    let long = format!("{}.com", "a".repeat(250));
    e.fail(&["allow", "host", &long], None);
    for bad in [
        "*",
        "*.com",
        "https://api.github.com",
        "a b",
        "api..github.com",
        "-x.com",
        "",
        "localhost",
        "127.0.0.1",
        "169.254.169.254",
        "*.co.uk",
        "*.com.au",
        "*.vercel.app",
        "db.internal",
    ] {
        e.fail(&["allow", "host", bad], None);
    }
    e.ok(&["allow", "host", "*.github.com"], None);
    for args in [
        &["allow", "host", "evil.example.com"][..],
        &["allow", "tls-compat"],
        &["allow", "local-ports"],
        &["allow", "rm", "tls-compat"],
        &["allow", "tls-compat", "--forever"],
    ] {
        let o = e.raw_env(&e.dir("proj/app"), args, None, &[("CLAUDECODE", "1")]);
        assert!(!o.status.success(), "an agent must not grant itself: {args:?}");
    }
    assert!(!e.ok(&["allow", "ls"], None).contains("evil"));
}

#[test]
fn an_agent_can_ask_for_access_and_only_your_answer_grants_it() {
    let e = seeded();
    let (bin, out) = fake(
        &e,
        "claude",
        r#"pazz request-access host 'bad host' > $OUT/ok 2>&1
pazz request-access host >> $OUT/ok 2>&1
pazz request-access host api.github.com tls-compat --why "list pull requests" >> $OUT/ok 2>&1
pazz request-access tls-compat >> $OUT/ok 2>&1
id=$(sed -n '/^--session-id$/{n;p;}' $OUT/args)
mkdir -p "$HOME/.claude/projects/p" && echo '{"type":"assistant"}' > "$HOME/.claude/projects/p/$id.jsonl"
exit 0"#,
    );
    // a dialog that times out is no answer, not a "no": nothing granted, and the next ask still
    // gets its own dialog
    let dbin = dialog_saying(&e, "NoAnswer");
    let path = format!("{}:{}:{}", bin.display(), dbin, std::env::var("PATH").unwrap());
    let o = e.raw_env(
        &e.dir("proj/app"),
        &["claude"],
        None,
        &[("PATH", &path), ("DISPLAY", ":0")],
    );
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let ok = read(out.join("ok"));
    assert_eq!(ok.matches("no answer: the dialog closed unanswered").count(), 2, "{ok}");
    assert!(!ok.contains("declined"), "{ok}");
    assert_eq!(e.ok(&["allow", "ls"], None).trim(), "");
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(!err.contains("grants changed"), "{err}");
    // Claude Code's own exit line resumes outside the sandbox; pazz names the way back in
    assert!(err.contains("in the sandbox with `pazz claude -- --resume "), "{err}");

    // a malformed ask is refused before any dialog and doesn't silence asking; a "no" grants
    // nothing and turns the next ask away without a second dialog
    let dbin = dialog_saying(&e, "Deny");
    let path = format!("{}:{}:{}", bin.display(), dbin, std::env::var("PATH").unwrap());
    let o = e.raw_env(
        &e.dir("proj/app"),
        &["claude"],
        None,
        &[("PATH", &path), ("DISPLAY", ":0")],
    );
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let ok = read(out.join("ok"));
    assert!(ok.contains("can't be granted") && ok.contains("which host?"), "{ok}");
    assert!(ok.contains("the user declined"), "{ok}");
    assert!(ok.contains("wait a minute"), "{ok}");
    assert_eq!(e.ok(&["allow", "ls"], None).trim(), "");

    // yes, to both in one dialog: kept for this project, and the next session starts with it
    let dbin = dialog_saying(&e, "Allow for this project");
    let path = format!("{}:{}:{}", bin.display(), dbin, std::env::var("PATH").unwrap());
    let o = e.raw_env(
        &e.dir("proj/app"),
        &["claude"],
        None,
        &[("PATH", &path), ("DISPLAY", ":0")],
    );
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let ok = read(out.join("ok"));
    assert!(
        ok.contains("allowed for this project: reach api.github.com, weaker network isolation"),
        "{ok}"
    );
    assert!(ok.contains("already allowed"), "{ok}");
    // without a terminal to ask on, pazz says how to resume with them
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("grants changed; `pazz claude -- --resume "), "{err}");
    let list = e.ok(&["allow", "ls"], None);
    assert!(
        list.contains("reach api.github.com") && list.contains("weaker network isolation"),
        "{list}"
    );
    // approved in a dialog: the default lifetime, never permanent
    assert_eq!(list.matches("until ").count(), 2, "{list}");
}

#[test]
fn access_asked_from_a_subdirectory_is_kept_for_the_project() {
    let e = seeded();
    fs::create_dir_all(e.dir("proj/app/web")).unwrap();
    let (bin, out) = fake(
        &e,
        "claude",
        r#"cd web && pazz request-access host api.github.com > $OUT/ok 2>&1; exit 0"#,
    );
    let dbin = dialog_saying(&e, "Allow for this project");
    let path = format!("{}:{}:{}", bin.display(), dbin, std::env::var("PATH").unwrap());
    let o = e.raw_env(
        &e.dir("proj/app"),
        &["claude"],
        None,
        &[("PATH", &path), ("DISPLAY", ":0")],
    );
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(read(out.join("ok")).contains("allowed for this project"));
    let list = e.ok(&["allow", "ls"], None);
    assert!(list.contains("reach api.github.com") && !list.contains("web"), "{list}");
}

#[test]
fn asking_for_access_outside_a_session_points_to_pazz_allow() {
    let e = seeded();
    let err = e.fail(&["request-access", "host", "api.github.com"], None);
    assert!(err.contains("pazz allow"), "{err}");
}

#[cfg(target_os = "macos")]
#[test]
fn exiting_after_a_grant_offers_to_resume_the_conversation_with_it() {
    let e = seeded();
    let (bin, out) = fake(
        &e,
        "claude",
        r#"echo run >> $OUT/runs
cp "$2" $OUT/settings.json
[ -f $OUT/asked ] || { touch $OUT/asked; cp $OUT/args $OUT/first; pazz request-access tls-compat; }
exit 0"#,
    );
    let dbin = dialog_saying(&e, "Allow for this project");
    let path = format!("{}:{}:{}", bin.display(), dbin, std::env::var("PATH").unwrap());
    let app = e.dir("proj/app");
    // the question is only asked on a terminal: `script` gives pazz one
    let inner = e.command(&app, &[], &[("PATH", &path), ("DISPLAY", ":0")]);
    let mut c = std::process::Command::new("script");
    c.args([
        "-q",
        "/dev/null",
        env!("CARGO_BIN_EXE_pazz"),
        "claude",
        "--",
        "--model",
        "x",
    ])
    .current_dir(&app);
    for (k, v) in inner.get_envs() {
        match v {
            Some(v) => c.env(k, v),
            None => c.env_remove(k),
        };
    }
    let mut o = c
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    std::io::Write::write_all(o.stdin.as_mut().unwrap(), b"\n").unwrap();
    let o = o.wait_with_output().unwrap();
    let shown = String::from_utf8_lossy(&o.stdout);
    assert!(shown.contains("Resume the conversation with them?"), "{shown}");
    let runs = read(out.join("runs"));
    assert_eq!(runs.lines().count(), 2, "{runs}");
    // the second start keeps the person's own arguments and resumes this conversation by its id,
    // not the folder's latest, which may be another session's
    let first = read(out.join("first"));
    let id = first.lines().skip_while(|l| *l != "--session-id").nth(1).unwrap();
    assert_eq!(id.len(), 36, "{first}");
    let args = read(out.join("args"));
    assert!(
        args.ends_with(&format!("--model\nx\n--resume\n{id}\n")) && !args.contains("--session-id"),
        "{args}"
    );
    // the second start's sandbox has the grant
    let s: serde_json::Value = serde_json::from_str(&read(out.join("settings.json"))).unwrap();
    assert_eq!(s["sandbox"]["enableWeakerNetworkIsolation"], true);
}

#[test]
fn a_granted_host_is_allowed_where_no_secret_is_tagged_to_a_host() {
    let e = Env::ready();
    e.ok(&["insert", "db-url"], Some("app-db"));
    let (bin, out) = fake(&e, "claude", r#"cp "$2" $OUT/settings.json"#);
    let (s, _) = settings_of(&e, &bin, &out);
    assert!(s["sandbox"]["network"].get("allowedDomains").is_none(), "{s}");
    e.ok(&["allow", "host", "api.github.com"], None);
    let (s, err) = settings_of(&e, &bin, &out);
    let net = &s["sandbox"]["network"];
    assert_eq!(net["allowedDomains"], serde_json::json!(["api.github.com"]));
    // nothing to inject, so the network isn't narrowed to it either
    assert!(net.get("tlsTerminate").is_none(), "{net}");
    assert!(err.contains("allowed       reach api.github.com"), "{err}");
}
