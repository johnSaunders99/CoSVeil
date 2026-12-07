mod common;
use common::*;
use serde_json::Value;
use tempfile::TempDir;

#[test]
fn preview_and_apply_have_the_same_public_diff_contract() {
    let temp = TempDir::new().unwrap();
    let repo = temp.path().join("original");
    let shadow = temp.path().join("shadow");
    write_text(&repo, "note.txt", "one\n");
    let r = repo.to_str().unwrap();
    let s = shadow.to_str().unwrap();
    run_cosveil(&["init", r], None).assert_success("init");
    run_cosveil(&["export", r, "--out", s, "--level", "l1"], None).assert_success("export");
    write_text(&shadow, "note.txt", "two\n");
    let plan = |mode| {
        let o = run_cosveil(&["restore", "--repo", r, "--from", s, mode, "--json"], None);
        o.assert_success("restore");
        serde_json::from_str::<Value>(&o.stdout).unwrap()
    };
    let preview = plan("--dry-run");
    assert_eq!(preview["applied"], false);
    assert_eq!(read_text(&repo, "note.txt"), "one\n");
    assert!(!preview["baseline_commit"].as_str().unwrap().is_empty());
    let op = &preview["operations"][0];
    assert_eq!(op["kind"], "modified");
    assert_eq!(op["original_rel_path"], "note.txt");
    assert_eq!(op["shadow_rel_path"], "note.txt");
    assert!(op["unified_diff"].as_str().unwrap().contains("+two"));
    assert_eq!(op.as_object().unwrap().len(), 4);
    assert_eq!(preview["conflicts"], serde_json::json!([]));
    write_text(&repo, "note.txt", "local\n");
    let conflict = plan("--dry-run");
    let c = &conflict["conflicts"][0];
    assert_eq!(c["original_rel_path"], "note.txt");
    assert_eq!(c["shadow_rel_path"], "note.txt");
    assert!(c["reason"].is_string());
    write_text(&repo, "note.txt", "one\n");
    let applied = plan("--apply");
    assert_eq!(applied["applied"], true);
    assert_eq!(applied["plan_digest"], preview["plan_digest"]);
    assert_eq!(applied["operations"], preview["operations"]);
    assert_eq!(read_text(&repo, "note.txt"), "two\n");
}

#[test]
fn guarded_apply_binds_binary_bytes_original_overwrites_and_force_before_any_write() {
    let temp = TempDir::new().unwrap();
    let repo = temp.path().join("original");
    let shadow = temp.path().join("shadow");
    write_text(&repo, "a.txt", "baseline\n");
    let r = repo.to_str().unwrap();
    let s = shadow.to_str().unwrap();
    run_cosveil(&["init", r], None).assert_success("init");
    run_cosveil(&["export", r, "--out", s, "--level", "l1"], None).assert_success("export");
    let run = |extra: &[&str]| {
        let mut args = vec!["restore", r, "--from", s, "--json"];
        args.extend_from_slice(extra);
        run_cosveil(&args, None)
    };
    let preview = |extra: &[&str]| {
        let o = run(extra);
        o.assert_success("preview");
        serde_json::from_str::<Value>(&o.stdout).unwrap()
    };
    write_text(&shadow, "a.txt", "updated\n");
    write_text(&shadow, "local.txt", "replacement\n");
    write_text(&repo, "local.txt", "private first draft\n");
    write_bytes(&shadow, "z.png", &[0, 255, 1]);
    let a = preview(&["--dry-run", "--force"]);
    let token = a["plan_digest"].as_str().unwrap();
    assert!(token.len() == 64 && token.bytes().all(|c| c.is_ascii_hexdigit()));
    let overwrite = a["operations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["original_rel_path"] == "local.txt")
        .unwrap();
    let diff = overwrite["unified_diff"].as_str().unwrap();
    assert!(
        diff.contains("-private first draft")
            && diff.contains("+replacement")
            && !diff.contains("/dev/null")
    );
    assert_ne!(
        preview(&[])["plan_digest"],
        token,
        "force policy is reviewed"
    );
    assert_eq!(run(&["--dry-run", "--expect-plan", token]).code, 2);
    assert_ne!(run(&["--apply", "--expect-plan", "invalid"]).code, 0);
    let apply = || run(&["--apply", "--force", "--expect-plan", token]);
    write_bytes(&shadow, "z.png", &[0, 255, 2]);
    let b = preview(&["--dry-run", "--force"]);
    assert_eq!(
        a["operations"], b["operations"],
        "binary summaries look identical"
    );
    assert_ne!(b["plan_digest"], token);
    let snapshot = || {
        (
            snapshot_tree(&repo, false, false),
            snapshot_tree(&shadow, false, false),
        )
    };
    let unchanged = snapshot();
    let failure = apply();
    assert_ne!(failure.code, 0);
    assert!(failure.stderr.contains("plan changed"));
    assert_eq!(
        snapshot(),
        unchanged,
        "including vault and shadow Git metadata"
    );
    assert_eq!(read_text(&repo, "a.txt"), "baseline\n");
    assert!(!repo.join("z.png").exists());
    assert_eq!(read_text(&repo, "local.txt"), "private first draft\n");
    write_bytes(&shadow, "z.png", &[0, 255, 1]);
    write_text(&repo, "local.txt", "second draft\n");
    assert!(
        apply().stderr.contains("plan changed"),
        "occupied destination bytes matter"
    );
    assert_eq!(read_text(&repo, "local.txt"), "second draft\n");
    write_text(&repo, "local.txt", "private first draft\n");
    apply().assert_success("matching token");
    assert_eq!(read_text(&repo, "a.txt"), "updated\n");
    assert_eq!(std::fs::read(repo.join("z.png")).unwrap(), [0, 255, 1]);
}

#[test]
fn expect_plan_with_explicit_dry_run_rejects_ingest_without_reading_stdin() {
    use std::{
        process::{Command, Stdio},
        thread,
        time::{Duration, Instant},
    };
    let token = "aa".repeat(32);
    let mut child = Command::new(env!("CARGO_BIN_EXE_cosveil"))
        .args([
            "ingest",
            "--from",
            ".",
            "--patch",
            "-",
            "--dry-run",
            "--expect-plan",
            &token,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let _open_stdin = child.stdin.take().unwrap();
    let start = Instant::now();
    let code = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status.code();
        }
        if start.elapsed() > Duration::from_secs(5) {
            let _ = child.kill();
            let _ = child.wait();
            panic!("ingest waited for stdin instead of rejecting the conflicting flags");
        }
        thread::sleep(Duration::from_millis(10));
    };
    assert_eq!(code, Some(2));
}

#[test]
fn occupied_directory_is_a_fatal_reviewable_add_or_rename_conflict() {
    for rename in [false, true] {
        let temp = TempDir::new().unwrap();
        let repo = temp.path().join("original");
        let shadow = temp.path().join("shadow");
        write_text(&repo, "control.txt", "untouched\n");
        write_text(&repo, "source.txt", "moved content\n");
        let (r, s) = (repo.to_str().unwrap(), shadow.to_str().unwrap());
        run_cosveil(&["init", r], None).assert_success("init");
        run_cosveil(&["export", r, "--out", s, "--level", "l1"], None).assert_success("export");
        if rename {
            run_git(&shadow, &["mv", "source.txt", "occupied.txt"]);
        } else {
            write_text(&shadow, "occupied.txt", "new content\n");
        }
        write_text(&shadow, "control.txt", "also planned\n");
        write_text(&repo, "occupied.txt/keep", "private directory entry\n");
        let run = |extra: &[&str]| {
            let mut args = vec!["restore", r, "--from", s, "--json"];
            args.extend_from_slice(extra);
            run_cosveil(&args, None)
        };
        let snapshot = || {
            (
                snapshot_tree(&repo, false, false),
                snapshot_tree(&shadow, false, false),
            )
        };
        let before = snapshot();
        for flags in [&["--dry-run"][..], &["--dry-run", "--force"]] {
            let out = run(flags);
            out.assert_success("structured preview");
            assert!(!out.stdout.contains("private directory entry"));
            let plan: Value = serde_json::from_str(&out.stdout).unwrap();
            assert_eq!(plan["applied"], false);
            let conflict = &plan["conflicts"][0];
            assert_eq!(conflict["original_rel_path"], "occupied.txt");
            assert_eq!(conflict["shadow_rel_path"], "occupied.txt");
            let reason = conflict["reason"].as_str().unwrap();
            assert!(reason.contains("--force cannot replace"));
            assert_eq!(reason.contains("rename 'source.txt'"), rename);
            assert!(plan["operations"]
                .as_array()
                .unwrap()
                .iter()
                .any(|op| op["original_rel_path"] == "control.txt"));
            let token = plan["plan_digest"].as_str().unwrap();
            assert_eq!(token.len(), 64);
            if flags.contains(&"--force") {
                let refused = run(&["--apply", "--force", "--expect-plan", token]);
                assert_eq!(refused.code, 1);
                assert!(refused.stderr.contains("--force cannot replace"));
            }
        }
        assert_eq!(run(&["--apply", "--force"]).code, 1);
        assert_eq!(before, snapshot());
        if rename {
            // Force may skip a missing source, but it cannot skip a blocked destination
            // and go on to publish the unrelated edit.
            std::fs::remove_file(repo.join("source.txt")).unwrap();
            let before = snapshot();
            assert!(run(&["--apply", "--force"])
                .stderr
                .contains("--force cannot replace"));
            assert_eq!(before, snapshot());
        }
    }
}

#[test]
fn linked_add_destination_is_reported_without_reading_or_replacing_it() {
    use std::fs;
    let temp = TempDir::new().unwrap();
    let repo = temp.path().join("original");
    let shadow = temp.path().join("shadow");
    write_text(&repo, "control.txt", "unchanged\n");
    let (r, s) = (repo.to_str().unwrap(), shadow.to_str().unwrap());
    run_cosveil(&["init", r], None).assert_success("init");
    run_cosveil(&["export", r, "--out", s, "--level", "l1"], None).assert_success("export");
    write_text(&shadow, "alias.txt", "added\n");
    write_text(&shadow, "control.txt", "also planned\n");
    let alias = repo.join("alias.txt");
    let outside = temp.path().join("private.txt");
    fs::write(&outside, b"private link target").unwrap();
    let check = || {
        let run = |mode| {
            run_cosveil(
                &["restore", r, "--from", s, mode, "--force", "--json"],
                None,
            )
        };
        let out = run("--dry-run");
        out.assert_success("linked entry is a structured conflict");
        assert!(!out.stdout.contains("private link target"));
        let plan: Value = serde_json::from_str(&out.stdout).unwrap();
        assert_eq!(plan["conflicts"][0]["original_rel_path"], "alias.txt");
        assert!(plan["conflicts"][0]["reason"]
            .as_str()
            .unwrap()
            .contains("--force cannot replace"));
        assert_eq!(run("--apply").code, 1);
        assert_eq!(fs::read(&outside).unwrap(), b"private link target");
        assert_eq!(read_text(&repo, "control.txt"), "unchanged\n");
    };
    fs::hard_link(&outside, &alias).unwrap();
    check();
    assert_eq!(fs::read(&alias).unwrap(), b"private link target");
    fs::remove_file(&alias).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside, &alias).unwrap();
    #[cfg(windows)]
    match std::os::windows::fs::symlink_file(&outside, &alias) {
        Ok(()) => (),
        Err(e) if e.raw_os_error() == Some(1314) => return, // no symlink privilege
        Err(e) => panic!("could not create fixture symlink: {}", e),
    }
    check();
    assert_eq!(fs::read_link(&alias).unwrap(), outside);
}

#[test]
fn slice_previews_occupied_leaves_but_never_reviews_their_bytes_or_applies_other_edits() {
    use std::fs;
    const PRIVATE: &str = "PRIVATE_POST_EXPORT_FILE_CONTENT\n";
    let temp = TempDir::new().unwrap();
    let repo = temp.path().join("original");
    let shadow = temp.path().join("shadow");
    let external = temp.path().join("external");
    let (r, s) = (repo.to_str().unwrap(), shadow.to_str().unwrap());
    write_text(&repo, "payroll/control.txt", "baseline\n");
    write_text(&repo, "payroll/source.txt", "rename this file\n");
    write_text(&repo, "payroll/reference.txt", "unchanged in the shadow\n");
    write_text(&repo, "omitted.txt", "not selected\n");
    run_cosveil(&["init", r], None).assert_success("init");
    let mut config = cosveil::Config::load(&repo).unwrap();
    config
        .stem_glossary
        .insert("payroll".into(), "velrik".into());
    config.save(&repo).unwrap();
    run_cosveil(
        &[
            "export", r, "--out", s, "--only", "payroll", "--deps", "none", "--level", "l2",
        ],
        None,
    )
    .assert_success("slice");
    let control = shadow_path_for(&repo, &shadow, "payroll/control.txt");
    let dir = control.rsplit_once('/').unwrap().0;
    assert_ne!(dir, "payroll", "exercise distinct shadow and private names");
    let masked = |leaf: &str| format!("{dir}/{leaf}");
    let source = shadow_path_for(&repo, &shadow, "payroll/source.txt");
    run_git(&shadow, &["mv", &source, &masked("local.txt")]);
    write_text(&shadow, &control, "eligible edit\n");
    for leaf in ["directory.txt", "hard.txt", "link.txt"] {
        write_text(&shadow, &masked(leaf), "new shadow file\n");
    }
    write_text(&repo, "payroll/local.txt", PRIVATE);
    write_text(&repo, "payroll/directory.txt/keep", PRIVATE);
    write_text(&external, "keep", PRIVATE);
    // Its other name is inventoried. The Unix mount guard must not treat the
    // colliding leaf as a write, or it would suppress this entire preview.
    fs::hard_link(
        repo.join("payroll/reference.txt"),
        repo.join("payroll/hard.txt"),
    )
    .unwrap();
    let link = repo.join("payroll/link.txt");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&external, &link).unwrap();
    #[cfg(windows)]
    {
        // A junction exercises a reparse leaf even without symlink privilege.
        // All shell arguments are constants; the test's temporary parent is cwd.
        let out = std::process::Command::new("cmd.exe")
            .current_dir(temp.path())
            .args([
                "/d",
                "/c",
                "mklink",
                "/J",
                r"original\payroll\link.txt",
                "external",
            ])
            .output()
            .unwrap();
        assert!(out.status.success(), "could not create test junction");
    }
    let run = |flags: &[&str]| {
        let mut args = vec!["restore", r, "--from", s, "--json"];
        args.extend_from_slice(flags);
        run_cosveil(&args, None)
    };
    let preview = |flags: &[&str]| {
        let out = run(flags);
        out.assert_success("slice preview must return a JSON plan");
        assert!(!out.combined().contains(PRIVATE.trim()));
        serde_json::from_str::<Value>(&out.stdout).unwrap()
    };
    let snapshot = || {
        (
            snapshot_tree(&repo, false, false),
            snapshot_tree(&shadow, false, false),
        )
    };
    let before = snapshot();
    for force in [false, true] {
        let mut flags = vec!["--dry-run"];
        if force {
            flags.push("--force");
        }
        let plan = preview(&flags);
        assert_eq!(plan["applied"], false);
        let ops = plan["operations"].as_array().unwrap();
        assert_eq!(ops.len(), 1);
        assert_eq!(ops[0]["original_rel_path"], "payroll/control.txt");
        assert_eq!(ops[0]["shadow_rel_path"], control);
        let conflicts = plan["conflicts"].as_array().unwrap();
        assert_eq!(conflicts.len(), 4);
        for leaf in ["directory.txt", "local.txt", "hard.txt", "link.txt"] {
            let orig = format!("payroll/{leaf}");
            let c = conflicts
                .iter()
                .find(|c| c["original_rel_path"] == orig)
                .unwrap();
            assert_eq!(c["shadow_rel_path"], masked(leaf));
            assert!(c["reason"]
                .as_str()
                .unwrap()
                .contains("existing original entry; --force cannot overwrite"));
        }
        let token = plan["plan_digest"].as_str().unwrap();
        assert_eq!(token.len(), 64);
        flags[0] = "--apply";
        for guarded in [false, true] {
            if guarded {
                flags.extend(["--expect-plan", token]);
            }
            let out = run(&flags);
            assert_eq!(out.code, 1);
            assert!(out.stderr.contains("--force cannot overwrite"));
            assert!(!out.combined().contains(PRIVATE.trim()));
            assert_eq!(
                snapshot(),
                before,
                "no writes to either tree, including their metadata"
            );
        }
    }
    let baseline = preview(&["--dry-run"]);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        let private = repo.join("payroll/local.txt");
        let _deny_content_reads = fs::File::options()
            .read(true)
            .share_mode(0)
            .open(&private)
            .unwrap();
        assert!(fs::read(&private).is_err());
        assert_eq!(
            preview(&["--dry-run"]),
            baseline,
            "the collision needs metadata only"
        );
    }
    write_text(
        &repo,
        "payroll/local.txt",
        "completely different private bytes\n",
    );
    assert_eq!(
        preview(&["--dry-run"]),
        baseline,
        "no private preimage or hash is reviewed"
    );
    // A dangling link is still an occupied leaf. Its target is not consulted.
    fs::rename(&external, temp.path().join("moved")).unwrap();
    assert!(!link.exists() && fs::symlink_metadata(&link).is_ok());
    assert_eq!(preview(&["--dry-run"]), baseline);
    fs::remove_file(shadow.join(masked("directory.txt"))).unwrap();
    let fewer = preview(&["--dry-run"]);
    assert_eq!(fewer["operations"], baseline["operations"]);
    assert_ne!(
        fewer["plan_digest"], baseline["plan_digest"],
        "fatal conflicts are bound too"
    );

    // The same link as an ancestor remains an unconditional preflight refusal.
    fs::remove_file(shadow.join(masked("link.txt"))).unwrap();
    write_text(&shadow, &masked("link.txt/child.txt"), "cannot traverse\n");
    let before_ancestor = snapshot();
    for mode in ["--dry-run", "--apply"] {
        let refused = run(&[mode, "--force"]);
        assert_eq!(refused.code, 1);
        assert!(refused.stdout.is_empty() && refused.stderr.contains("linked restore path"));
    }
    assert_eq!(snapshot(), before_ancestor);
    assert_eq!(read_text(&temp.path().join("moved"), "keep"), PRIVATE);
}
