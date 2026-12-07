//! Real process and disk contracts; no test substitutes for cosveil and no display server.
use cosveil_gui::{
    models::{Plan, Reply},
    runner::{AuditOptions, Credentials, Request, Runner, WriteMode},
};
use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
    sync::mpsc,
    time::Duration,
};

fn binary() -> PathBuf {
    let p = env::var_os("COSVEIL_TEST_CLI")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .unwrap()
                .join("target/debug")
                .join(format!("cosveil{}", env::consts::EXE_SUFFIX))
        });
    p.canonicalize().expect(
        "Build the root CLI first: cargo build --locked --bin cosveil (or set COSVEIL_TEST_CLI).",
    )
}
fn call(r: &Runner, repo: &Path, req: Request, c: &Credentials) -> Result<Reply, String> {
    let (wake, woken) = mpsc::channel();
    let out = r
        .start(repo.to_owned(), req, c.clone(), move || {
            let _ = wake.send(());
        })
        .recv_timeout(Duration::from_secs(90))
        .expect("CLI worker timed out");
    woken
        .recv_timeout(Duration::from_secs(2))
        .expect("worker did not wake the UI");
    out
}
fn plan(reply: Reply) -> Plan {
    let Reply::Changes(p)=reply else {panic!("expected plan")};
    p
}

#[test]
fn private_repository_to_clean_handoff_and_reviewed_return() {
    let cli = binary();
    let version = Command::new(&cli).arg("--version").output().unwrap();
    assert_eq!(
        String::from_utf8(version.stdout).unwrap().trim(),
        "cosveil 2.1.0"
    );
    let runner = Runner::locate(Some(&cli)).unwrap();
    let credentials = Credentials::default();
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("original project");
    let shadow = temp.path().join("shadow work");
    fs::create_dir(&repo).unwrap();
    assert!(Command::new("git")
        .arg("init")
        .arg("--quiet")
        .arg(&repo)
        .status()
        .unwrap()
        .success());
    fs::write(repo.join("note.txt"), "one\n").unwrap();
    let run = |q| call(&runner, &repo, q, &credentials).unwrap_or_else(|e| panic!("{e}"));
    assert!(matches!(run(Request::Init),Reply::Init(i) if i.files_scanned>=1));
    assert!(matches!(run(Request::Vault),Reply::Vault(v) if v.label()=="Plaintext"));
    let export = |out: &Path, only: Vec<String>| Request::Export {
        out: out.into(),
        level: "l1".into(),
        only,
        deps: "none".into(),
        force: false,
    };
    assert!(
        matches!(run(export(&shadow, vec!["note.txt".into()])),Reply::Export(r) if r.files_exported>=1 && !r.baseline_commit.is_empty())
    );
    assert!(matches!(run(Request::Status),Reply::Status(s) if s.shadows.len()==1));
    let audit = |snippets| Request::Audit {
        shadow: shadow.clone(),
        options: AuditOptions {
            opaque: String::new(),
            snippets,
        },
        html: None,
    };
    assert!(matches!(run(audit(false)),Reply::Audit(r) if r.passed));
    let clean = temp.path().join("clean");
    let handoff = || Request::Handoff {
        shadow: shadow.clone(),
        out: clean.clone(),
        options: Default::default(),
        force: false,
    };
    assert!(matches!(run(handoff()),Reply::Handoff(r) if r.published));
    assert!(!clean.join(".git").exists());
    assert_eq!(fs::read_to_string(clean.join("note.txt")).unwrap(), "one\n");
    fs::write(shadow.join("unapproved.png"), [0, 255, 4]).unwrap();
    assert!(matches!(run(audit(false)),Reply::Audit(r) if !r.passed&&!r.findings.is_empty()));
    let rejected = temp.path().join("blocked");
    let blocked = Request::Handoff {
        shadow: shadow.clone(),
        out: rejected.clone(),
        options: Default::default(),
        force: false,
    };
    assert!(matches!(run(blocked),Reply::Handoff(r) if !r.published));
    assert!(!rejected.exists());
    fs::remove_file(shadow.join("unapproved.png")).unwrap();
    let prompt = "請核對 dev@relay.corp 以及 10.23.45.67。";
    let translate = |mask, text: String| Request::Prompt {
        mask,
        text,
        level: Some("l1".into()),
        update_vault: mask,
    };
    let Reply::Text(masked)=run(translate(true,prompt.into()))else{panic!("mask")};
    assert!(!masked.contains("dev@relay.corp"));
    assert!(matches!(run(translate(false,masked)),Reply::Text(s) if s==prompt));
    let patch = "--- a/note.txt\n+++ b/note.txt\n@@ -1 +1 @@\n-one\n+two\n";
    let ingest = |mode| Request::Changes {
        shadow: shadow.clone(),
        patch: Some(patch.into()),
        mode,
        force: false,
    };
    let p = plan(run(ingest(WriteMode::Preview)));
    assert!(!p.applied);
    assert!(p.operations[0].unified_diff.contains("+two"));
    assert_eq!(fs::read_to_string(repo.join("note.txt")).unwrap(), "one\n");
    let mut different = ingest(WriteMode::Reviewed(Box::new(p.clone())));
    if let Request::Changes { patch: body, .. } = &mut different {
        *body = Some(patch.replace("+two", "+different"));
    }
    assert!(
        matches!(call(&runner, &repo, different, &credentials), Err(e) if e.contains("plan changed"))
    );
    assert_eq!(fs::read_to_string(repo.join("note.txt")).unwrap(), "one\n");
    assert_eq!(
        fs::read_to_string(shadow.join("note.txt")).unwrap(),
        "one\n"
    );
    assert!(plan(run(ingest(WriteMode::Reviewed(Box::new(p))))).applied);
    assert_eq!(fs::read_to_string(repo.join("note.txt")).unwrap(), "two\n");
    let next = temp.path().join("second shadow");
    run(export(&next, vec![]));
    let restore = |mode| Request::Changes {
        shadow: next.clone(),
        patch: None,
        mode,
        force: false,
    };
    fs::write(next.join("note.txt"), "three\n").unwrap();
    let p = plan(run(restore(WriteMode::Preview)));
    assert_eq!(p.operations.len(), 1);
    fs::write(next.join("note.txt"), "four\n").unwrap();
    assert!(
        matches!(call(&runner,&repo,restore(WriteMode::Reviewed(Box::new(p))),&credentials),Err(e) if e.contains("plan changed"))
    );
    assert_eq!(fs::read_to_string(repo.join("note.txt")).unwrap(), "two\n");
    let image = next.join("new.png");
    fs::write(&image, [0, 255, 1]).unwrap();
    let reviewed = plan(run(restore(WriteMode::Preview)));
    fs::write(&image, [0, 255, 2]).unwrap();
    let p = plan(run(restore(WriteMode::Preview)));
    assert_eq!(p.operations, reviewed.operations); // same human display; different binary
    assert_ne!(p.plan_digest, reviewed.plan_digest);
    assert!(
        matches!(call(&runner, &repo, restore(WriteMode::Reviewed(Box::new(reviewed))), &credentials), Err(e) if e.contains("plan changed"))
    );
    assert!(!repo.join("new.png").exists());
    assert_eq!(fs::read_to_string(repo.join("note.txt")).unwrap(), "two\n");
    assert_eq!(fs::read(&image).unwrap(), [0, 255, 2]);
    assert!(plan(run(restore(WriteMode::Reviewed(Box::new(p))))).applied);
    assert_eq!(fs::read(repo.join("new.png")).unwrap(), [0, 255, 2]);
    assert_eq!(fs::read_to_string(repo.join("note.txt")).unwrap(), "four\n");

    let secret = "synthetic session fixture; not a log value";
    let lock = Command::new(&cli)
        .args(["vault", "lock", "--repo"])
        .arg(&repo)
        .env("COSVEIL_PASSPHRASE", secret)
        .output()
        .unwrap();
    assert!(lock.status.success());
    let disk = repo.join(".cosveil/vault.json");
    let before = fs::read(&disk).unwrap();
    assert!(matches!(run(Request::Vault),Reply::Vault(v) if v.label()=="Locked (RustCrypto v1)"));
    let mut session = Credentials::default();
    session.bind(&repo).unwrap();
    session.pass.push_str("wrong-value-to-redact");
    let req = Request::Status;
    assert!(!req.summary().contains(session.pass.as_str()));
    let Err(e)=call(&runner,&repo,req,&session)else{panic!("wrong key accepted")};
    assert!(!e.contains(session.pass.as_str()) && !e.contains(secret));
    session.clear();
    session.bind(&repo).unwrap();
    session.pass.push_str(secret);
    assert!(matches!(
        call(&runner, &repo, Request::Status, &session),
        Ok(Reply::Status(_))
    ));
    session.clear();
    assert!(call(&runner, &repo, Request::Status, &session).is_err());
    assert_eq!(fs::read(disk).unwrap(), before);
}
