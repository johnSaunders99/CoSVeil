mod common;
use common::*;
use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Stdio},
};
use tempfile::TempDir;

struct Test {
    _temp: TempDir,
    repo: std::path::PathBuf,
    shadow: std::path::PathBuf,
    patch: std::path::PathBuf,
    name: String,
}
const SRC: &str = "syntax = \"proto3\";\r\nimport \"common.proto\";\r\nmessage PayrollEntry { string payroll_code = 1; }\r\n// 不可遺失\r\n";
impl Test {
    fn new() -> Self {
        Self::with_notes(b"unrelated original\n")
    }
    fn with_notes(notes: &[u8]) -> Self {
        let temp = TempDir::new().unwrap();
        let repo = temp.path().join("repo");
        let shadow = temp.path().join("shadow");
        let patch = temp.path().join("reply.diff");
        write_text(&repo, "payroll.proto", SRC);
        write_text(
            &repo,
            "common.proto",
            "syntax = \"proto3\";\nmessage Stamp { int32 number = 1; }\n",
        );
        write_bytes(&repo, "notes.txt", notes);
        let (r, s) = (repo.to_str().unwrap(), shadow.to_str().unwrap());
        run_cosveil(&["init", r], None).assert_success("init");
        let mut cfg = cosveil::Config::load(&repo).unwrap();
        cfg.stem_glossary.insert("payroll".into(), "velrik".into());
        cfg.save(&repo).unwrap();
        run_cosveil(
            &[
                "export",
                r,
                "--out",
                s,
                "--only",
                "payroll.proto",
                "--only",
                "notes.txt",
                "--deps",
                "skeleton",
            ],
            None,
        )
        .assert_success("export");
        let name = shadow_path_for(&repo, &shadow, "payroll.proto");
        Self {
            _temp: temp,
            repo,
            shadow,
            patch,
            name,
        }
    }
    fn diff(&self) -> String {
        format!("diff --git a/{0} b/{0}\n--- a/{0}\n+++ b/{0}\n@@ -3 +3 @@\n-message VelrikEntry {{ string velrik_code = 1; }}\n+message VelrikEntry {{ string velrik_code = 4; }}\n",self.name)
    }
    fn args<'a>(&'a self, file: &'a Path) -> Vec<&'a str> {
        vec![
            "ingest",
            "--from",
            self.shadow.to_str().unwrap(),
            "--repo",
            self.repo.to_str().unwrap(),
            "--patch",
            file.to_str().unwrap(),
        ]
    }
    fn run(&self, body: &str, flags: &[&str]) -> CliOutput {
        fs::write(&self.patch, body).unwrap();
        let mut cmd = self.args(&self.patch);
        cmd.extend(flags);
        run_cosveil(&cmd, None)
    }
    fn snapshot(
        &self,
    ) -> (
        std::collections::BTreeMap<String, Vec<u8>>,
        std::collections::BTreeMap<String, Vec<u8>>,
    ) {
        (
            snapshot_tree(&self.repo, false, false),
            snapshot_tree(&self.shadow, false, false),
        )
    }
}

#[test]
fn guarded_ingest_binds_shadow_only_reversions_with_identical_original_reports() {
    let t = Test::with_notes(b"base\n");
    let name = shadow_path_for(&t.repo, &t.shadow, "notes.txt");
    let revert = |from| {
        format!(
            "--- a/{0}\n+++ b/{0}\n@@ -1 +1 @@\n-{1}\n+base\n",
            name, from
        )
    };
    let preview = |patch: &str| {
        let out = t.run(patch, &["--dry-run", "--json"]);
        out.assert_success("preview");
        serde_json::from_str::<serde_json::Value>(&out.stdout).unwrap()
    };
    write_text(&t.shadow, &name, "first\n");
    let a = preview(&revert("first"));
    write_text(&t.shadow, &name, "second\n");
    let b = preview(&revert("second"));
    assert_eq!(a["operations"], serde_json::json!([]));
    assert_eq!(b["operations"], a["operations"]);
    assert_ne!(a["plan_digest"], b["plan_digest"]);
    let before = t.snapshot();
    let refuse = t.run(
        &revert("second"),
        &[
            "--apply",
            "--expect-plan",
            a["plan_digest"].as_str().unwrap(),
        ],
    );
    assert_ne!(refuse.code, 0);
    assert!(refuse.stderr.contains("plan changed"));
    assert_eq!(t.snapshot(), before);
    t.run(
        &revert("second"),
        &[
            "--apply",
            "--expect-plan",
            b["plan_digest"].as_str().unwrap(),
        ],
    )
    .assert_success("unchanged shadow-only plan");
    assert_eq!(read_text(&t.shadow, &name), "base\n");
}

#[test]
fn baseline_noop_never_conflicts_with_or_overwrites_local_additions() {
    let t = Test::with_notes(b"one\n");
    let name = shadow_path_for(&t.repo, &t.shadow, "notes.txt");
    write_text(&t.repo, "notes.txt", "one\nlocal note\n");
    let before = t.snapshot();
    let patch = format!("--- a/{0}\n+++ b/{0}\n@@ -1 +1 @@\n-one\n+one\n", name);
    for flags in [
        &["--dry-run", "--json"][..],
        &["--apply", "--force", "--json"],
    ] {
        let out = t.run(&patch, flags);
        out.assert_success("baseline no-op");
        let plan: serde_json::Value = serde_json::from_str(&out.stdout).unwrap();
        assert_eq!(plan["operations"], serde_json::json!([]));
        assert_eq!(plan["conflicts"], serde_json::json!([]));
        assert_eq!(t.snapshot(), before);
    }
    // The patch can also undo an unsubmitted shadow edit without touching the original.
    write_text(&t.shadow, &name, "two\n");
    t.run(&patch.replace("-one\n", "-two\n"), &["--apply"])
        .assert_success("return to baseline");
    assert_eq!(t.snapshot(), before);
}

#[test]
fn recorded_opaque_text_extension_rejects_ingest_and_restore_even_if_shadow_is_utf8() {
    let t = Test::with_notes(b"\xff\x81\x9c\x98\0");
    let state = load_shadow_state(&t.repo);
    let rec = &state.find_for_shadow(&t.shadow).unwrap().files_by_original["notes.txt"];
    assert!(rec.is_binary);
    write_text(&t.shadow, &rec.shadow_path, "one\n");
    let before = t.snapshot();
    let patch = format!(
        "--- a/{0}\n+++ b/{0}\n@@ -1 +1 @@\n-one\n+two\n",
        rec.shadow_path
    );
    for flags in [&["--dry-run"][..], &["--apply"], &["--apply", "--force"]] {
        let mut cmd = vec![
            "restore",
            t.repo.to_str().unwrap(),
            "--from",
            t.shadow.to_str().unwrap(),
        ];
        cmd.extend(flags);
        for result in [t.run(&patch, flags), run_cosveil(&cmd, None)] {
            assert_ne!(result.code, 0);
            assert!(result.stderr.contains("opaque binary"), "{}", result.stderr);
            assert_eq!(t.snapshot(), before);
        }
    }
}

#[cfg(windows)]
fn short_name(path: &Path) -> Option<String> {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    #[link(name = "kernel32")]
    extern "system" {
        fn GetShortPathNameW(long: *const u16, short: *mut u16, len: u32) -> u32;
    }
    let long: Vec<_> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut short = vec![0u16; 32768];
    // SAFETY: input is terminated and the size is the output capacity in WCHARs.
    let n = unsafe { GetShortPathNameW(long.as_ptr(), short.as_mut_ptr(), short.len() as u32) }
        as usize;
    if n == 0 || n >= short.len() {
        return None;
    }
    let path = std::ffi::OsString::from_wide(&short[..n]);
    Path::new(&path).file_name()?.to_str().map(str::to_owned)
}

#[test]
fn full_restore_force_rejects_filesystem_aliases_of_recorded_opaque_files() {
    let t = TempDir::new().unwrap();
    let repo = t.path().join("repo");
    let shadow = t.path().join("shadow");
    let original = "payroll_ledger_archive.txt";
    let bytes = b"\xff\x81\x9c\x98\0";
    write_bytes(&repo, original, bytes);
    write_text(&repo, "readme.txt", "untouched\n");
    let r = repo.to_str().unwrap();
    run_cosveil(&["init", r], None).assert_success("init alias fixture");
    let mut cfg = cosveil::Config::load(&repo).unwrap();
    cfg.stem_glossary.insert("payroll".into(), "velrik".into());
    cfg.save(&repo).unwrap();
    run_cosveil(
        &[
            "export",
            r,
            "--out",
            shadow.to_str().unwrap(),
            "--level",
            "l2",
        ],
        None,
    )
    .assert_success("full export with opaque file");
    let state = load_shadow_state(&repo);
    let state = state.find_for_shadow(&shadow).unwrap();
    assert!(!state.sliced && state.files_by_original[original].is_binary);
    let original_file = repo.join(original);
    fs::hard_link(&original_file, repo.join("alternate.txt")).unwrap();
    let mut aliases = vec!["alternate.txt".to_owned()]; // same file ID, not a case-fold match
    if repo.join(original.to_uppercase()).is_file() {
        aliases.push(original.to_uppercase());
    }
    #[cfg(windows)]
    if let Some(short) = short_name(&original_file) {
        if !short.eq_ignore_ascii_case(original) {
            aliases.push(short);
        }
    }
    let unrelated = shadow_path_for(&repo, &shadow, "readme.txt");
    write_text(&shadow, &unrelated, "must not be published\n");
    for name in aliases {
        assert_eq!(fs::read(repo.join(&name)).unwrap(), bytes);
        assert!(
            !shadow.join(&name).exists(),
            "shadow alias already exists: {}",
            name
        );
        write_text(&shadow, &name, "new text\n");
        for mode in ["--dry-run", "--apply"] {
            let out = run_cosveil(
                &[
                    "restore",
                    r,
                    "--from",
                    shadow.to_str().unwrap(),
                    mode,
                    "--force",
                ],
                None,
            );
            assert_ne!(out.code, 0, "restore accepted {}", name);
            assert!(
                out.stderr.contains("opaque binary"),
                "{}: {}",
                name,
                out.stderr
            );
            assert_eq!(fs::read(&original_file).unwrap(), bytes);
            assert_eq!(fs::read(repo.join(&name)).unwrap(), bytes);
            assert_eq!(read_text(&repo, "readme.txt"), "untouched\n");
        }
        fs::remove_file(shadow.join(&name)).unwrap();
    }
    // A recorded text filename is not sufficient authority either: someone
    // could have replaced its original with a hard link since the export.
    let text_file = repo.join("readme.txt");
    fs::remove_file(&text_file).unwrap();
    fs::hard_link(&original_file, &text_file).unwrap();
    let out = run_cosveil(
        &[
            "restore",
            r,
            "--from",
            shadow.to_str().unwrap(),
            "--apply",
            "--force",
        ],
        None,
    );
    assert_ne!(out.code, 0);
    assert!(out.stderr.contains("opaque binary"), "{}", out.stderr);
    assert_eq!(fs::read(&text_file).unwrap(), bytes);
    assert_eq!(fs::read(&original_file).unwrap(), bytes);
}

#[test]
fn eof_only_changes_round_trip_through_ingest_and_direct_restore() {
    for (before, after, old_marker, new_marker) in [
        ("one", "one\n", "\\ No newline at end of file\n", ""),
        (
            "first\r\none\r\n",
            "first\r\none",
            "",
            "\\ No newline at end of file\n",
        ),
    ] {
        let line = before.lines().count();
        let t = Test::with_notes(before.as_bytes());
        let name = shadow_path_for(&t.repo, &t.shadow, "notes.txt");
        let patch = format!(
            "--- a/{0}\n+++ b/{0}\n@@ -{1} +{1} @@\n-one\n{2}+one\n{3}",
            name, line, old_marker, new_marker
        );
        let start = t.snapshot();
        let out = t.run(&patch, &["--dry-run", "--json"]);
        out.assert_success("preview terminator-only edit");
        let plan: serde_json::Value = serde_json::from_str(&out.stdout).unwrap();
        assert_eq!(plan["operations"].as_array().unwrap().len(), 1);
        assert_eq!(t.snapshot(), start);
        t.run(&patch, &["--apply"])
            .assert_success("apply terminator-only edit");
        assert_eq!(fs::read(t.shadow.join(&name)).unwrap(), after.as_bytes());
        assert_eq!(
            fs::read(t.repo.join("notes.txt")).unwrap(),
            after.as_bytes()
        );
        write_text(&t.repo, "notes.txt", before);
        run_cosveil(
            &[
                "restore",
                t.repo.to_str().unwrap(),
                "--from",
                t.shadow.to_str().unwrap(),
                "--apply",
            ],
            None,
        )
        .assert_success("direct restore of the same edit");
        assert_eq!(
            fs::read(t.repo.join("notes.txt")).unwrap(),
            after.as_bytes()
        );
    }
}
#[test]
fn dry_run_stdin_and_apply_share_surgical_restore_without_adopting_other_edits() {
    let t = Test::new();
    let notes = shadow_path_for(&t.repo, &t.shadow, "notes.txt");
    write_text(&t.shadow, &notes, "separate unsubmitted edit\n");
    let before = t.snapshot();
    let mut child = Command::new(env!("CARGO_BIN_EXE_cosveil"))
        .args(t.args(Path::new("-")))
        .args(["--dry-run", "--json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(t.diff().as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let plan: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(plan["applied"], false);
    assert_eq!(plan["operations"].as_array().unwrap().len(), 1);
    assert!(plan["operations"][0]["unified_diff"]
        .as_str()
        .unwrap()
        .contains("+message PayrollEntry"));
    assert_eq!(t.snapshot(), before);
    let result = t.run(&t.diff(), &[]);
    result.assert_success("default is preview");
    assert_eq!(t.snapshot(), before);
    t.run(&t.diff(), &["--apply", "--json"])
        .assert_success("ingest");
    assert_eq!(
        read_text(&t.repo, "payroll.proto"),
        SRC.replace("= 1;", "= 4;")
    );
    assert!(read_text(&t.shadow, &t.name).contains("velrik_code = 4; }\r\n"));
    assert_eq!(read_text(&t.repo, "notes.txt"), "unrelated original\n");
    assert_eq!(read_text(&t.shadow, &notes), "separate unsubmitted edit\n");
    assert_eq!(run_git(&t.shadow, &["rev-list", "--count", "HEAD"]), "1");
}

#[test]
fn rejects_unsafe_headers_skeleton_intent_and_failed_late_hunks_without_mutation() {
    let t = Test::new();
    let before = t.snapshot();
    let skeleton = shadow_path_for(&t.repo, &t.shadow, "common.proto");
    let noop = format!(
        "--- a/{0}\n+++ b/{0}\n@@ -1 +1 @@\n syntax = \"proto3\";\n",
        skeleton
    );
    for bad in [
        ".git/config",
        "sub/.CosVeil/state",
        "../outside.txt",
        "/outside",
        "C:/outside",
        "sub\\outside",
        "foo/.git./config",
        ".git~1/config",
        "x.txt:stream",
        "aux.txt",
    ] {
        let bad = format!("--- /dev/null\n+++ b/{}\n@@ -0,0 +1 @@\n+sentinel\n", bad);
        let r = t.run(&(t.diff() + &bad), &["--force", "--apply"]);
        assert_ne!(r.code, 0, "unexpected acceptance: {}", bad);
    }
    for patch in [
        noop.clone(),
        noop.replace(&skeleton, &skeleton.to_uppercase()),
        t.diff().replace(
            &format!("diff --git a/{}", t.name),
            "diff --git a/../outside",
        ),
        t.diff().replace("@@ -3 +3 @@", "@@ -4 +4 @@"),
        t.diff()
            .replace("--- a/", "old mode 100644\nnew mode 120000\n--- a/"),
        t.diff() + &noop,
    ] {
        for flag in ["--apply", "--dry-run"] {
            let run = t.run(&patch, &[flag, "--force"]);
            assert_ne!(run.code, 0, "accepted patch: {}", patch);
        }
    }
    assert_eq!(t.snapshot(), before);
    let private = t.repo.join(".cosveil/reply.diff");
    fs::write(&private, t.diff()).unwrap();
    let mut args = t.args(&private);
    args.push("--apply");
    assert_ne!(run_cosveil(&args, None).code, 0);
}

#[test]
fn force_is_only_for_existing_original_drift_and_add_delete_are_scoped() {
    let t = Test::new();
    let drift = SRC.replace("不可遺失", "本機原註");
    write_text(&t.repo, "payroll.proto", &drift);
    let before = t.snapshot();
    assert_ne!(t.run(&t.diff(), &["--apply"]).code, 0);
    assert_eq!(t.snapshot(), before);
    t.run(&t.diff(), &["--apply", "--force"])
        .assert_success("force original drift");
    assert_eq!(
        read_text(&t.repo, "payroll.proto"),
        drift.replace("= 1;", "= 4;")
    );
    let add="--- /dev/null\n+++ b/extra/velrik.txt\n@@ -0,0 +1 @@\n+VelrikEntry\n\\ No newline at end of file\n";
    t.run(add, &["--apply"]).assert_success("add new original");
    assert_eq!(read_text(&t.repo, "extra/payroll.txt"), "PayrollEntry");
    let notes = shadow_path_for(&t.repo, &t.shadow, "notes.txt");
    let orig = read_text(&t.shadow, &notes);
    let del = format!(
        "--- a/{}\n+++ /dev/null\n@@ -1 +0,0 @@\n-{}\n",
        notes,
        orig.trim_end()
    );
    t.run(&del, &["--apply"])
        .assert_success("delete exported file");
    assert!(!t.repo.join("notes.txt").exists() && !t.shadow.join(notes).exists());
    let collides = "--- /dev/null\n+++ b/hidden.txt\n@@ -0,0 +1 @@\n+text\n";
    write_text(&t.repo, "hidden.txt", "local\n");
    let before = t.snapshot();
    assert_ne!(t.run(collides, &["--force", "--apply"]).code, 0);
    assert_eq!(t.snapshot(), before);
}

#[test]
fn rejects_linked_patch_files_and_ancestors() {
    let t = Test::new();
    fs::write(&t.patch, t.diff()).unwrap();
    let linked = t.patch.with_extension("linked");
    fs::hard_link(&t.patch, &linked).unwrap();
    assert_ne!(run_cosveil(&t.args(&linked), None).code, 0);
    fs::remove_file(linked).unwrap();
    #[cfg(windows)]
    {
        let dir = t._temp.path().join("outside");
        fs::create_dir(&dir).unwrap();
        let link = t.shadow.join("newdir");
        assert!(Command::new("cmd")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&link)
            .arg(&dir)
            .output()
            .unwrap()
            .status
            .success());
        let add = "--- /dev/null\n+++ b/newdir/test.txt\n@@ -0,0 +1 @@\n+text\n";
        for flag in ["--dry-run", "--apply"] {
            let run = t.run(add, &[flag, "--force"]);
            assert_ne!(run.code, 0);
            assert!(run.stderr.contains("linked"), "{}", run.stderr);
        }
        fs::write(dir.join("reply.diff"), t.diff()).unwrap();
        assert_ne!(run_cosveil(&t.args(&link.join("reply.diff")), None).code, 0);
        assert!(!dir.join("test.txt").exists());
        fs::remove_dir(&link).unwrap();
    }
    #[cfg(unix)]
    {
        let dir = t._temp.path().join("outside");
        fs::create_dir(&dir).unwrap();
        std::os::unix::fs::symlink(&dir, t.shadow.join("newdir")).unwrap();
        let add = "--- /dev/null\n+++ b/newdir/test.txt\n@@ -0,0 +1 @@\n+text\n";
        assert_ne!(t.run(add, &["--force", "--apply"]).code, 0);
        assert!(!dir.join("test.txt").exists());
        let link = t._temp.path().join("reply-link");
        std::os::unix::fs::symlink(&t.patch, &link).unwrap();
        assert_ne!(run_cosveil(&t.args(&link), None).code, 0);
    }
}
