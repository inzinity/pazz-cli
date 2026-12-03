//! `answer` against a fake host and vault: the decisions and the codes they answer with.
use super::*;
use pazz_core::{Cache, Caps, Guarded, Name, Store};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

type Entries = Arc<Mutex<BTreeMap<String, String>>>;

struct Mem(Entries);

impl Store for Mem {
    fn caps(&self) -> Result<Caps> {
        Ok(Caps {
            write: true,
            meta: true,
            history: true,
            uncached: true,
            ..Default::default()
        })
    }
    fn list(&self) -> Result<Vec<String>> {
        Ok(self.0.lock().unwrap().keys().cloned().collect())
    }
    fn get(&self, names: &[Name]) -> Result<BTreeMap<Name, Zeroizing<Vec<u8>>>> {
        let m = self.0.lock().unwrap();
        Ok(names
            .iter()
            .filter_map(|n| {
                m.get(n.as_str())
                    .map(|v| (n.clone(), Zeroizing::new(v.as_bytes().to_vec())))
            })
            .collect())
    }
    fn put(&self, name: &Name, value: &[u8]) -> Result<()> {
        self.0
            .lock()
            .unwrap()
            .insert(name.to_string(), String::from_utf8(value.to_vec())?);
        Ok(())
    }
    fn delete(&self, name: &Name) -> Result<()> {
        self.0.lock().unwrap().remove(name.as_str());
        Ok(())
    }
    fn meta_get(&self, _: &[Name]) -> Result<BTreeMap<Name, Meta>> {
        Ok(BTreeMap::new())
    }
    fn meta_put(&self, _: &Name, _: &Meta) -> Result<()> {
        Ok(())
    }
}

/// The person's answers to approval dialogs, in order; a dialog nobody expected fails the test.
struct Fake {
    root: PathBuf,
    entries: Entries,
    answers: Mutex<Vec<Approval>>,
    /// How the next value dialogs fail, in order; then the person types `typed`.
    value_fails: Mutex<Vec<Code>>,
}

struct FakeVault {
    entries: Entries,
    env: Option<String>,
    caller: Caller,
    cache: Mutex<Cache>,
}

impl Host for Fake {
    type Vault = FakeVault;
    fn open(&self, caller: Caller, _: Option<&str>, _: &Path, env: Option<String>) -> Result<FakeVault> {
        Ok(FakeVault {
            entries: self.entries.clone(),
            env,
            caller,
            cache: Mutex::default(),
        })
    }
    fn scope_of(&self, dir: &Path) -> String {
        match dir.strip_prefix(&self.root) {
            Ok(rel) => std::iter::once("proj".to_string())
                .chain(rel.iter().map(|c| c.to_string_lossy().into_owned()))
                .collect::<Vec<_>>()
                .join("/"),
            Err(_) => String::new(),
        }
    }
    fn still_serving(&self, _: &FakeVault) -> Result<()> {
        Ok(())
    }
    fn settings_reviewed(&self, _: &Path, _: Option<&str>) -> Result<()> {
        Ok(())
    }
    fn ask_value(&self, _: &str, _: Option<&str>) -> Result<Zeroizing<String>> {
        let mut f = self.value_fails.lock().unwrap();
        if !f.is_empty() {
            return Err(Coded(f.remove(0), "dialog failed".into()).into());
        }
        Ok(Zeroizing::new("typed".into()))
    }
    fn ask_approval(&self, _: &str, _: bool) -> Approval {
        let mut a = self.answers.lock().unwrap();
        assert!(!a.is_empty(), "asked the person unexpectedly");
        a.remove(0)
    }
    fn request_grants(&self, _: &Path, _: &[String], _: Option<&str>) -> Result<String> {
        Ok("granted".into())
    }
}

impl Vault for FakeVault {
    fn name(&self) -> &str {
        "test"
    }
    fn env(&self) -> Option<&str> {
        self.env.as_deref()
    }
    fn folder_entries(&self, folder: &str) -> Result<Vec<(String, String)>> {
        Ok(self
            .entries
            .lock()
            .unwrap()
            .keys()
            .filter_map(|p| {
                let leaf = p.strip_prefix(&format!("{folder}/"))?;
                (!leaf.contains('/')).then(|| (pazz_core::env_name(leaf), p.clone()))
            })
            .collect())
    }
}

impl pazz_core::write::Vault for FakeVault {
    fn forget(&self) {}
    fn guarded(&self) -> Guarded<'_, Box<dyn Store + '_>> {
        Guarded::new(Box::new(Mem(self.entries.clone())), self.caller, &self.cache)
    }
    fn protected(&self) -> Result<Vec<String>> {
        Ok(vec!["prod".into()])
    }
    fn scope_entries(&self, scope: &str, _: &str) -> Result<Vec<(String, String)>> {
        self.folder_entries(scope)
    }
    fn exists(&self, path: &str) -> Result<bool> {
        Ok(self.entries.lock().unwrap().contains_key(path))
    }
    fn is_dir(&self, path: &str) -> Result<bool> {
        Ok(self
            .entries
            .lock()
            .unwrap()
            .keys()
            .any(|k| k.starts_with(&format!("{path}/"))))
    }
    fn write(&self, path: &str, value: &str, _: &[String], _: Option<String>, _: &str) -> Result<()> {
        self.entries.lock().unwrap().insert(path.into(), value.into());
        Ok(())
    }
    fn tag(&self, _: &str, _: &[String], _: Option<String>) -> Result<()> {
        Ok(())
    }
    fn remove(&self, path: &str) -> Result<()> {
        self.entries.lock().unwrap().remove(path);
        Ok(())
    }
    fn remove_dir(&self, path: &str) -> Result<()> {
        self.entries
            .lock()
            .unwrap()
            .retain(|k, _| !k.starts_with(&format!("{path}/")));
        Ok(())
    }
}

/// An account broker serving a temporary project (scope `proj`) holding `proj/api-key`.
fn broker(confirm: Confirm, opened: &[&str]) -> (tempfile::TempDir, Policy<Fake>) {
    let t = tempfile::tempdir().unwrap();
    let root = t.path().canonicalize().unwrap();
    let entries: Entries = Arc::new(Mutex::new(BTreeMap::from([("proj/api-key".into(), "s3cret".into())])));
    let policy = Policy {
        uids: Vec::new(),
        allow: vec![root.clone()],
        confirm,
        approvals: Default::default(),
        include_parents: false,
        envs: vec!["dev".into(), "prod".into()],
        opened: opened.iter().map(|e| e.to_string()).collect(),
        no_hosted: false,
        held: None,
        session: None,
        map: Vec::new(),
        fixed: None,
        homes: Vec::new(),
        vault: None,
        placeholders: None,
        host: Fake {
            root,
            entries,
            answers: Mutex::default(),
            value_fails: Mutex::default(),
        },
    };
    (t, policy)
}

fn req(p: &Policy<Fake>, op: &str) -> Req {
    Req {
        op: op.into(),
        version: Some(pazz_core::VERSION),
        cwd: p.allow[0].clone(),
        ..Default::default()
    }
}

fn code(p: &Policy<Fake>, r: Req) -> Code {
    match answer("test", r, p) {
        Ok(_) => panic!("answered"),
        Err(e) => Code::of(&e),
    }
}

#[test]
fn another_major_version_is_refused_before_anything_is_decided() {
    let (_t, p) = broker(Confirm::Dialog, &[]);
    for op in ["env", "hello", "nope"] {
        let r = Req {
            version: Some(2),
            ..req(&p, op)
        };
        assert_eq!(code(&p, r), Code::UnsupportedVersion, "{op}");
    }
    let Err(e) = answer(
        "test",
        Req {
            version: Some(0),
            ..req(&p, "ls")
        },
        &p,
    ) else {
        panic!("answered")
    };
    assert!(format!("{e:#}").contains("broker protocol 1"), "{e:#}");
}

#[test]
fn hello_answers_the_version_to_every_caller_and_clients_before_v1_are_answered() {
    let (_t, mut p) = broker(Confirm::Off, &[]);
    for fixed in [None, Some("proj".to_string())] {
        p.fixed = fixed;
        for version in [None, Some(1)] {
            let r = answer(
                "test",
                Req {
                    version,
                    ..req(&p, "hello")
                },
                &p,
            )
            .unwrap();
            assert!(r.ok && r.version == Some(1));
        }
    }
    p.fixed = None;
    let r = answer(
        "test",
        Req {
            version: None,
            ..req(&p, "ls")
        },
        &p,
    )
    .unwrap();
    assert_eq!(r.names, ["proj/api-key"]);
    assert_eq!(r.version, None);
}

#[test]
fn refusals_carry_their_codes() {
    let (_t, p) = broker(Confirm::Off, &[]);
    let elsewhere = tempfile::tempdir().unwrap();
    let insert = |name: &str| Req {
        name: name.into(),
        value: Some(Zeroizing::new("v".into())),
        ..req(&p, "insert")
    };
    let cases = [
        (req(&p, "nope"), Code::Unsupported),
        (req(&p, "proxy"), Code::Unsupported),
        // not inside `pazz claude`
        (req(&p, "access"), Code::Unsupported),
        (
            Req {
                cwd: elsewhere.path().to_path_buf(),
                ..req(&p, "ls")
            },
            Code::Refused,
        ),
        (
            Req {
                env: Some("staging".into()),
                ..req(&p, "ls")
            },
            Code::Refused,
        ),
        // protected, and not opened to this broker
        (
            Req {
                env: Some("prod".into()),
                ..req(&p, "env")
            },
            Code::Refused,
        ),
        (
            Req {
                name: "missing".into(),
                ..req(&p, "info")
            },
            Code::NotFound,
        ),
        (
            Req {
                only: vec!["MISSING".into()],
                ..req(&p, "env")
            },
            Code::NotFound,
        ),
        (insert("api-key"), Code::Exists),
        (insert("/abs"), Code::BadRequest),
        (insert("@dev/x"), Code::BadRequest),
        (
            Req {
                name: "new".into(),
                ..req(&p, "insert")
            },
            Code::BadRequest,
        ),
        (
            Req {
                name: "new".into(),
                length: Some(0),
                ..req(&p, "generate")
            },
            Code::BadRequest,
        ),
    ];
    for (r, want) in cases {
        let what = format!("{} {:?} {:?}", r.op, r.name, r.env);
        assert_eq!(code(&p, r), want, "{what}");
    }
    let r = answer("test", insert("new"), &p).unwrap();
    assert_eq!(r.names, ["stored proj/new"]);
}

#[test]
fn approvals_answer_declined_or_no_answer_and_decide_before_any_value_is_read() {
    let (_t, p) = broker(Confirm::Dialog, &[]);
    *p.host.answers.lock().unwrap() = vec![Approval::Deny];
    assert_eq!(code(&p, req(&p, "env")), Code::Declined);
    // within the quiet period nobody is asked: the fake would fail the test
    assert_eq!(code(&p, req(&p, "env")), Code::Declined);

    // a timed-out dialog is not a "no": no quiet period follows
    let (_t, p) = broker(Confirm::Dialog, &[]);
    let answers = |a: Vec<Approval>| *p.host.answers.lock().unwrap() = a;
    answers(vec![Approval::NoAnswer, Approval::Once]);
    assert_eq!(code(&p, req(&p, "env")), Code::NoAnswer);
    let r = answer("test", req(&p, "env"), &p).unwrap();
    assert_eq!(r.env[0].0, "API_KEY");
    assert_eq!(*r.env[0].1, "s3cret");

    // once allowed for the session, the same release asks no more
    answers(vec![Approval::Session]);
    answer("test", req(&p, "env"), &p).unwrap();
    answer("test", req(&p, "env"), &p).unwrap();
}

#[test]
fn a_protected_environment_gains_only_approved_new_entries() {
    let (_t, p) = broker(Confirm::Dialog, &["prod"]);
    let prod = |op: &str, name: &str| Req {
        env: Some("prod".into()),
        name: name.into(),
        value: Some(Zeroizing::new("v".into())),
        ..req(&p, op)
    };
    for op in ["generate", "tag", "rm"] {
        assert_eq!(code(&p, prod(op, "api-key")), Code::Refused, "{op}");
    }
    assert_eq!(
        code(
            &p,
            Req {
                force: true,
                ..prod("insert", "new")
            }
        ),
        Code::Refused
    );
    // would override API_KEY, which prod runs take from the shared entry
    assert_eq!(code(&p, prod("insert", "api-key")), Code::Refused);
    *p.host.answers.lock().unwrap() = vec![Approval::Deny];
    assert_eq!(code(&p, prod("insert", "new")), Code::Declined);
    assert!(!p.host.entries.lock().unwrap().contains_key("proj/@prod/new"));
    // past the quiet period
    let (_t, p) = broker(Confirm::Dialog, &["prod"]);
    let prod = |op: &str, name: &str| Req {
        env: Some("prod".into()),
        name: name.into(),
        value: Some(Zeroizing::new("v".into())),
        ..req(&p, op)
    };
    *p.host.answers.lock().unwrap() = vec![Approval::Session];
    answer("test", prod("insert", "new"), &p).unwrap();
    // never remembered for the session
    *p.host.answers.lock().unwrap() = vec![Approval::Once];
    answer("test", prod("insert", "other"), &p).unwrap();
    assert!(p.host.answers.lock().unwrap().is_empty());
}

#[test]
fn a_deployment_is_read_only() {
    let (_t, mut p) = broker(Confirm::Off, &[]);
    p.fixed = Some("proj".into());
    assert_eq!(code(&p, req(&p, "insert")), Code::Unsupported);
    assert_eq!(code(&p, req(&p, "find")), Code::Unsupported);
    assert_eq!(
        code(
            &p,
            Req {
                env: Some("dev".into()),
                ..req(&p, "env")
            }
        ),
        Code::Refused
    );
    let r = answer("test", req(&p, "env"), &p).unwrap();
    assert_eq!(r.env[0].0, "API_KEY");
}

#[test]
fn every_release_from_a_protected_environment_is_asked_even_of_entries_allowed_for_the_session() {
    let (_t, p) = broker(Confirm::Dialog, &["prod"]);
    *p.host.answers.lock().unwrap() = vec![Approval::Session];
    answer("test", req(&p, "env"), &p).unwrap();
    // prod runs inherit the shared `api-key` allowed above, and are asked all the same
    *p.host.answers.lock().unwrap() = vec![Approval::Once];
    let prod = Req {
        env: Some("prod".into()),
        ..req(&p, "env")
    };
    answer("test", prod, &p).unwrap();
    assert!(p.host.answers.lock().unwrap().is_empty(), "not asked");
}

#[test]
fn only_a_no_to_a_value_dialog_starts_the_quiet_period() {
    let (_t, p) = broker(Confirm::Dialog, &[]);
    let ask = || Req {
        name: "new".into(),
        ..req(&p, "request")
    };
    // unanswered, then no desktop to ask on: neither is a "no"
    *p.host.value_fails.lock().unwrap() = vec![Code::NoAnswer, Code::Internal, Code::Declined];
    assert_eq!(code(&p, ask()), Code::NoAnswer);
    assert_eq!(code(&p, ask()), Code::Internal);
    assert_eq!(code(&p, ask()), Code::Declined);
    assert!(p.host.value_fails.lock().unwrap().is_empty());
    // within the quiet period the dialog isn't shown: it would store `typed`
    assert_eq!(code(&p, ask()), Code::Declined);
    assert!(!p.host.entries.lock().unwrap().contains_key("proj/new"));
}

#[test]
fn metadata_that_looks_like_a_secret_is_a_bad_request_checked_before_any_dialog() {
    // no answers queued: a dialog would fail the test
    let (_t, p) = broker(Confirm::Dialog, &["prod"]);
    let bad = |op: &str, name: &str, env: Option<&str>| Req {
        name: name.into(),
        env: env.map(String::from),
        value: Some(Zeroizing::new("v".into())),
        keywords: vec!["ghp_abcdefghijklmnop".into()],
        ..req(&p, op)
    };
    assert_eq!(code(&p, bad("insert", "new", Some("prod"))), Code::BadRequest);
    for (op, name) in [("insert", "new"), ("generate", "new"), ("tag", "api-key")] {
        assert_eq!(code(&p, bad(op, name, None)), Code::BadRequest, "{op}");
    }
}

#[test]
fn a_broker_with_no_uids_answers_nobody() {
    let (_t, mut p) = broker(Confirm::Off, &[]);
    let me = unsafe { libc::getuid() };
    for (uids, want) in [(vec![], Some(Code::Refused)), (vec![me], None)] {
        p.uids = uids;
        let (a, mut b) = UnixStream::pair().unwrap();
        b.write_all(b"{\"op\":\"hello\",\"version\":1}\n").unwrap();
        handle(a, &p).unwrap();
        let mut line = String::new();
        BufReader::new(b).read_line(&mut line).unwrap();
        let r: Resp = serde_json::from_str(&line).unwrap();
        assert_eq!(r.code, want, "{line}");
    }
}
