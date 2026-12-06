mod common;

use common::{read_text, run_cosveil, run_git, snapshot_tree, write_text, CliOutput};
use cosveil::restore::{run_restore_with_force, RestoreOptions};
use cosveil::{CosveilError, ShadowExportState, ShadowStateStore};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::TempDir;

struct Project {
    _base: TempDir,
    repo: PathBuf,
    shadow: PathBuf,
}
impl Project {
    fn new(files: &[(&str, &str)]) -> Self {
        let base = TempDir::new().unwrap();
        let repo = base.path().join("original");
        let shadow = base.path().join("shadow");
        for &(p, text) in files {
            write_text(&repo, p, text);
        }
        run_cosveil(&["init", repo.to_str().unwrap()], None).assert_success("init");
        Self {
            _base: base,
            repo,
            shadow,
        }
    }
    fn export(&self, flags: &[&str]) -> CliOutput {
        let mut args = vec![
            "export",
            self.repo.to_str().unwrap(),
            "--out",
            self.shadow.to_str().unwrap(),
        ];
        args.extend_from_slice(flags);
        run_cosveil(&args, None)
    }
    fn state(&self) -> ShadowExportState {
        ShadowStateStore::load(&self.repo)
            .unwrap()
            .find_for_shadow(&self.shadow)
            .unwrap()
            .clone()
    }
    fn assert_scope(&self, files: &[&str], skeletons: &[&str]) -> ShadowExportState {
        let s = self.state();
        assert!(s.sliced);
        let expect = |list: &[&str]| list.iter().map(|p| p.to_string()).collect::<BTreeSet<_>>();
        assert_eq!(
            s.files_by_original.keys().cloned().collect::<BTreeSet<_>>(),
            expect(files)
        );
        let actual: BTreeSet<_> = s
            .files_by_original
            .values()
            .filter(|r| r.is_skeleton)
            .map(|r| r.original_path.clone())
            .collect();
        assert_eq!(actual, expect(skeletons));
        assert_eq!(
            snapshot_tree(&self.shadow, true, false)
                .keys()
                .cloned()
                .collect::<BTreeSet<_>>(),
            s.shadow_to_original.keys().cloned().collect()
        );
        s
    }
    fn path(&self, orig: &str) -> PathBuf {
        self.shadow
            .join(&self.state().files_by_original[orig].shadow_path)
    }
    fn guard(&self, apply: bool, force: bool) {
        let before = snapshot_tree(&self.repo, false, false);
        let err = run_restore_with_force(
            &RestoreOptions {
                repo_root: self.repo.clone(),
                shadow_dir: self.shadow.clone(),
                apply,
            },
            force,
        )
        .unwrap_err();
        assert!(matches!(err, CosveilError::Conflict(_)), "{:?}", err);
        assert_eq!(snapshot_tree(&self.repo, false, false), before);
    }
}

const JAVA: &[(&str, &str)] = &[
    ("pom.xml", "<project><modelVersion>4.0.0</modelVersion></project>\n"),
    ("app/Main.java", "package app;\nimport model.Price;\nimport values.*;\nimport static util.Rules.limit;\npublic class Main {\n    public int total() { return new Price().amount() + new Unit().count() + limit(); }\n}\n"),
    ("app/Local.java", "package app; class Local { void run() {} }\n"),
    ("model/Price.java", "package model;\npublic class Price {\n    public Price() { /* HIDDEN_FACTORY */ }\n    public int amount() { /* HIDDEN_PRICE */ return 731; }\n}\n"),
    ("values/Unit.java", "package values; public class Unit { public int count() { return 1; } }\n"),
    ("values/Size.java", "package values; public enum Size { SMALL, LARGE }\n"),
    ("util/Rules.java", "package util; public class Rules { public static int limit() { return 2; } }\n"),
    ("rows/Row.java", "package rows; public class Row { private int value; }\n"),
    ("resources/orders.xml", "<mapper namespace=\"model.Price\"><select id=\"amount\" resultType=\"rows.Row\">SELECT 1</select></mapper>\n"),
    ("other/No.java", "package other; public class No {}\n"),
    ("other/pom.xml", "<project/>\n"),
    ("other/ignore.xml", "<settings type=\"model.Price\"/>\n"),
    ("other/notes.txt", "not part of the slice\n"),
];
const JAVA_SCOPE: &[&str] = &[
    "pom.xml",
    "app/Main.java",
    "app/Local.java",
    "model/Price.java",
    "values/Unit.java",
    "values/Size.java",
    "util/Rules.java",
    "rows/Row.java",
    "resources/orders.xml",
];
const JAVA_DEPS: &[&str] = &[
    "app/Local.java",
    "model/Price.java",
    "values/Unit.java",
    "values/Size.java",
    "util/Rules.java",
    "rows/Row.java",
];

#[test]
fn java_modes_follow_imports_siblings_and_typed_mapper_edges_only() {
    let p = Project::new(JAVA);
    p.export(&["--level", "l1", "--only", "app/Main.java", "--deps", "none"])
        .assert_success("none");
    p.assert_scope(&["app/Main.java"], &[]);
    p.export(&["--level", "l1", "--only", "app/Main.java"])
        .assert_success("default full");
    p.assert_scope(JAVA_SCOPE, &[]);
    assert!(fs::read_to_string(p.path("model/Price.java"))
        .unwrap()
        .contains("HIDDEN_PRICE"));
    p.export(&[
        "--level",
        "l1",
        "--only",
        "app/Main.java",
        "--deps",
        "skeleton",
    ])
    .assert_success("skeleton");
    p.assert_scope(JAVA_SCOPE, JAVA_DEPS);
    run_cosveil(&["audit", p.shadow.to_str().unwrap()], None)
        .assert_success("L1 Java skeleton audit");
    let dep = fs::read_to_string(p.path("model/Price.java")).unwrap();
    assert!(!dep.contains("HIDDEN_") && !dep.contains("731"));
    assert_eq!(
        dep.matches("throw new UnsupportedOperationException(\"cosveil:skeleton\");")
            .count(),
        2
    );
    for orig in ["app/Main.java", "pom.xml", "resources/orders.xml"] {
        assert_eq!(
            fs::read(p.path(orig)).unwrap(),
            fs::read(p.repo.join(orig)).unwrap()
        );
    }
}

const GO: &[(&str, &str)] = &[
    ("go.mod","module example.com/store\n\ngo 1.17\n"),
    ("cmd/main.go","package main\nimport api \"example.com/store/model\"\nfunc main() { _ = api.Quote(3) }\n"),
    ("cmd/local.go","package main\nfunc local() int { return 1 }\n"),
    ("model/quote.go","package model\nimport \"example.com/store/values\"\nfunc Quote(n values.Count) int {\n    // HIDDEN_QUOTE\n    return int(n) + 713\n}\n"),
    ("model/other.go","package model\nfunc Lower() { /* HIDDEN_OTHER */ }\n"),
    ("model/blackbox_test.go","package model_test\n"),
    ("values/count.go","package values\ntype Count int\n"),
    ("other/quote.go","package model\nfunc Other() {}\n"),
    ("nested/go.mod","module example.com/independent\n\ngo 1.17\n"),
    ("nested/value.go","package values\n"),
    ("other/notes.txt","untouched\n"),
];
const GO_SCOPE: &[&str] = &[
    "go.mod",
    "cmd/main.go",
    "cmd/local.go",
    "model/quote.go",
    "model/other.go",
    "values/count.go",
];
const GO_DEPS: &[&str] = &[
    "cmd/local.go",
    "model/quote.go",
    "model/other.go",
    "values/count.go",
];

#[test]
fn go_modes_use_actual_module_directory_and_transitive_package_imports() {
    let p = Project::new(GO);
    p.export(&["--level", "l1", "--only", "cmd/main.go", "--deps", "none"])
        .assert_success("none");
    p.assert_scope(&["cmd/main.go"], &[]);
    p.export(&["--level", "l1", "--only", "cmd/main.go", "--deps", "full"])
        .assert_success("full");
    p.assert_scope(GO_SCOPE, &[]);
    assert!(fs::read_to_string(p.path("model/quote.go"))
        .unwrap()
        .contains("HIDDEN_QUOTE"));
    p.export(&[
        "--level",
        "l1",
        "--only",
        "cmd/main.go",
        "--deps",
        "skeleton",
    ])
    .assert_success("skeleton");
    p.assert_scope(GO_SCOPE, GO_DEPS);
    run_cosveil(&["audit", p.shadow.to_str().unwrap()], None)
        .assert_success("L1 Go skeleton audit");
    let dep = fs::read_to_string(p.path("model/quote.go")).unwrap();
    assert!(
        dep.contains("import \"example.com/store/values\"")
            && dep.contains("func Quote(n values.Count) int { panic(\"cosveil:skeleton\") }")
    );
    assert!(!dep.contains("HIDDEN_") && !dep.contains("713"));
    assert_eq!(
        fs::read(p.path("go.mod")).unwrap(),
        fs::read(p.repo.join("go.mod")).unwrap()
    );
    // A directory and a transitive dependency explicitly named again are always full.
    p.export(&[
        "--only",
        "./cmd,values",
        "--only",
        "model/quote.go",
        "--deps",
        "skeleton",
        "--level",
        "l2",
    ])
    .assert_success("mixed selection");
    p.assert_scope(GO_SCOPE, &["model/other.go"]);
}

fn compile(root: &Path, java: bool) {
    let out = TempDir::new().unwrap();
    let mut cmd = if java {
        let mut c = Command::new("javac");
        c.args(["-proc:none", "-encoding", "UTF-8", "-classpath"])
            .arg(out.path())
            .arg("-d")
            .arg(out.path());
        for e in walkdir::WalkDir::new(root).into_iter().map(Result::unwrap) {
            if e.path().extension().and_then(|s| s.to_str()) == Some("java") {
                c.arg(e.path());
            }
        }
        c
    } else {
        let mut c = Command::new("go");
        c.args(["build", "./..."])
            .env("GOPROXY", "off")
            .env("GOSUMDB", "off")
            .env("GOWORK", "off")
            .env("GOTOOLCHAIN", "local")
            .env("GOFLAGS", "");
        c
    };
    let run = cmd.current_dir(root).output().unwrap();
    assert!(
        run.status.success(),
        "{:?}: {}",
        cmd,
        String::from_utf8_lossy(&run.stderr)
    );
}

#[test]
fn l3_java_and_go_slices_build_audit_handoff_and_report_scope() {
    for &(files, target, count, skeletons, java) in &[
        (
            JAVA,
            "app/Main.java",
            JAVA_SCOPE.len(),
            JAVA_DEPS.len(),
            true,
        ),
        (GO, "cmd/main.go", GO_SCOPE.len(), GO_DEPS.len(), false),
    ] {
        let p = Project::new(files);
        p.export(&["--only", target, "--deps", "skeleton", "--level", "l3"])
            .assert_success("L3 slice");
        compile(&p.shadow, java);
        run_cosveil(&["audit", p.shadow.to_str().unwrap(), "--json"], None)
            .assert_success("standalone slice audit");
        let status = run_cosveil(&["status", p.repo.to_str().unwrap(), "--json"], None);
        status.assert_success("slice status");
        let dash: serde_json::Value = serde_json::from_str(&status.stdout).unwrap();
        let row = &dash["shadows"][0];
        assert_eq!(
            (
                row["sliced"].as_bool(),
                row["exported_files"].as_u64(),
                row["skeleton_files"].as_u64()
            ),
            (Some(true), Some(count as u64), Some(skeletons as u64))
        );
        let plain = run_cosveil(&["status", p.repo.to_str().unwrap()], None);
        assert!(plain
            .stdout
            .contains(&format!("{} read-only skeletons", skeletons)));
        let clean = p._base.path().join("handoff");
        run_cosveil(
            &[
                "handoff",
                "--repo",
                p.repo.to_str().unwrap(),
                "--from",
                p.shadow.to_str().unwrap(),
                "--out",
                clean.to_str().unwrap(),
            ],
            None,
        )
        .assert_success("handoff");
        assert!(!clean.join(".git").exists() && !clean.join(".cosveil").exists());
        assert_eq!(
            snapshot_tree(&clean, false, false),
            snapshot_tree(&p.shadow, true, false)
        );
    }
}

#[test]
fn l3_target_edits_and_new_files_reverse_while_skeletons_and_omissions_stay_original() {
    let p = Project::new(GO);
    p.export(&[
        "--only",
        "cmd/main.go",
        "--deps",
        "skeleton",
        "--level",
        "l3",
    ])
    .assert_success("L3");
    let before = snapshot_tree(&p.repo, true, true);
    let target = p.path("cmd/main.go");
    let text = fs::read_to_string(&target).unwrap();
    assert!(
        !text.contains("api.Quote(") && text.contains("(3)"),
        "{}",
        text
    );
    let edited = text.replace("(3)", "(5)");
    fs::write(&target, edited).unwrap();
    fs::write(
        target.with_file_name("added.go"),
        text.replace("func main()", "func Review()"),
    )
    .unwrap();
    run_cosveil(
        &[
            "restore",
            "--repo",
            p.repo.to_str().unwrap(),
            "--from",
            p.shadow.to_str().unwrap(),
            "--apply",
        ],
        None,
    )
    .assert_success("restore");
    let mut expected = before;
    let original = std::str::from_utf8(&expected["cmd/main.go"])
        .unwrap()
        .to_owned();
    expected.insert(
        "cmd/main.go".into(),
        original.replace("(3)", "(5)").into_bytes(),
    );
    expected.insert(
        "cmd/added.go".into(),
        original
            .replace("func main()", "func Review()")
            .into_bytes(),
    );
    assert_eq!(snapshot_tree(&p.repo, true, true), expected);
}

#[test]
fn skeleton_conflict_is_unconditional_and_precedes_every_write() {
    let p = Project::new(GO);
    p.export(&[
        "--only", "cmd/main.go", "--deps", "skeleton", "--level", "l1",
    ])
    .assert_success("export skeleton baseline");
    // These are independent edits to the same exported contract. Give each one
    // its own working files, index and refs at the *recorded* shadow path.
    let pristine = p._base.path().join("pristine");
    fs::rename(&p.shadow, &pristine).unwrap();
    for action in [
        "modify",
        "delete",
        "rename",
        "case-only rename",
        "committed rename",
        "hidden edit",
        "staged only",
    ] {
        for entry in walkdir::WalkDir::new(&pristine) {
            let entry = entry.unwrap();
            let to = p.shadow.join(entry.path().strip_prefix(&pristine).unwrap());
            if entry.file_type().is_dir() {
                fs::create_dir(to).unwrap();
            } else {
                assert!(entry.file_type().is_file());
                fs::copy(entry.path(), to).unwrap();
            }
        }
        if action == "modify" {
            let clean = run_restore_with_force(
                &RestoreOptions {
                    repo_root: p.repo.clone(),
                    shadow_dir: p.shadow.clone(),
                    apply: false,
                },
                false,
            )
            .expect("the copied baseline must be a valid, unmodified shadow");
            assert!(clean.operations.is_empty() && clean.conflicts.is_empty());
        }
        let dep = p.path("model/quote.go");
        let bytes = fs::read(&dep).unwrap();
        write_text(&p.shadow, "cmd/main.go", "package main\nfunc main() {}\n");
        write_text(&p.shadow, "cmd/new.go", "package main\n");
        match action {
            "modify" => fs::write(dep, "package model\n").unwrap(),
            "delete" => fs::remove_file(dep).unwrap(),
            "rename" => fs::rename(dep, p.shadow.join("model/moved.go")).unwrap(),
            "case-only rename" => {
                let temp = p.shadow.join("model/tmp.go");
                fs::rename(dep, &temp).unwrap();
                fs::rename(temp, p.shadow.join("model/QUOTE.go")).unwrap();
            }
            "committed rename" => {
                run_git(&p.shadow, &["mv", "model/quote.go", "model/moved.go"]);
                run_git(
                    &p.shadow,
                    &[
                        "-c",
                        "user.name=Test",
                        "-c",
                        "user.email=test@example.invalid",
                        "commit",
                        "-m",
                        "rename",
                    ],
                );
            }
            "hidden edit" => {
                run_git(
                    &p.shadow,
                    &["update-index", "--assume-unchanged", "model/quote.go"],
                );
                fs::write(dep, "package model\n").unwrap();
            }
            "staged only" => {
                fs::write(&dep, "package model\n").unwrap();
                run_git(&p.shadow, &["add", "model/quote.go"]);
                fs::write(&dep, bytes).unwrap();
            }
            _ => unreachable!(),
        }
        p.guard(false, false);
        p.guard(true, true);
        fs::rename(&p.shadow, p._base.path().join(action)).unwrap();
    }
}

#[test]
fn force_cannot_replace_an_omitted_original_with_a_new_or_renamed_file() {
    for rename in [false, true] {
        let p = Project::new(&[
            ("a.txt", "one\n"),
            ("b.txt", "two\n"),
            ("other.txt", "omitted\n"),
        ]);
        p.export(&["--only", "a.txt,b.txt", "--deps", "none", "--level", "l1"])
            .assert_success("no deps");
        write_text(&p.shadow, "a.txt", "eligible edit\n");
        if rename {
            fs::rename(p.path("b.txt"), p.shadow.join("other.txt")).unwrap();
        } else {
            write_text(&p.shadow, "other.txt", "must not replace\n");
        }
        p.guard(true, true);
        assert_eq!(read_text(&p.repo, "other.txt"), "omitted\n");
    }
}

#[test]
fn invalid_selection_neither_replaces_shadow_nor_updates_private_state() {
    let p = Project::new(&[
        ("src/work.txt", "source\n"),
        ("ignored/private.txt", "do not share\n"),
        (".gitignore", "ignored/\n"),
    ]);
    p.export(&["--level", "l1"])
        .assert_success("full repository");
    let old = p.state();
    assert!(!old.sliced && old.files_by_original.values().all(|r| !r.is_skeleton));
    let before = snapshot_tree(&p.repo, true, false);
    for target in [
        "../src",
        "src/../src",
        "..\\src",
        "/abs",
        "C:\\dir",
        "C:src",
        "\\\\server\\share",
        ".git",
        ".git/config",
        ".cosveil/vault.json",
        "src/.CoSvEiL/data",
        ".git.",
        "missing",
        "src,missing",
        "ignored",
        "ignored/private.txt",
        "src/work.txt:stream",
    ] {
        let result = p.export(&["--force", "--only", target]);
        assert_ne!(result.code, 0, "accepted {}", target);
        assert_eq!(p.state(), old);
    }
    assert_ne!(p.export(&["--deps", "full"]).code, 0);
    assert_ne!(p.export(&["--only", "src", "--deps", "other"]).code, 0);
    assert_eq!(snapshot_tree(&p.repo, true, false), before);
    assert_eq!(
        run_git(&p.shadow, &["rev-parse", "HEAD"]),
        old.baseline_commit
    );
    assert!(p.path("src/work.txt").exists());
}

#[test]
fn linked_target_and_linked_ancestor_are_rejected() {
    let p = Project::new(&[("src/work.txt", "source\n")]);
    let outside = p._base.path().join("outside");
    write_text(&outside, "private.txt", "never export\n");
    let link = p.repo.join("linked");
    #[cfg(windows)]
    assert!(Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .arg(&link)
        .arg(&outside)
        .output()
        .unwrap()
        .status
        .success());
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside, &link).unwrap();
    for path in ["linked", "linked/private.txt"] {
        assert_ne!(p.export(&["--only", path]).code, 0);
        assert!(!p.shadow.exists());
    }
}

#[test]
fn malformed_skeleton_fails_closed_without_publishing_or_saving_state() {
    for (target, dep, good, bad) in [
        (
            "app/Work.java",
            "app/Other.java",
            "package app; class Work {}\n",
            "package app; class Other { int value() { /* PRIVATE */ return 944; \n",
        ),
        (
            "pkg/work.go",
            "pkg/other.go",
            "package tasks\nfunc Work() {}\n",
            "package tasks\nfunc Other() int { /* PRIVATE */ return 944\n",
        ),
    ] {
        let p = Project::new(&[(target, good), (dep, bad)]);
        p.export(&["--only", target, "--deps", "none", "--level", "l1"])
            .assert_success("target alone");
        let original = snapshot_tree(&p.repo, false, false);
        let shadow = snapshot_tree(&p.shadow, true, false);
        let head = run_git(&p.shadow, &["rev-parse", "HEAD"]);
        let rejected = p.export(&[
            "--only", target, "--deps", "skeleton", "--level", "l1", "--force",
        ]);
        assert_eq!(rejected.code, 1, "{}", rejected.combined());
        assert!(
            rejected.stderr.contains("syntax-valid API skeleton"),
            "{}",
            rejected.stderr
        );
        assert_eq!(snapshot_tree(&p.repo, false, false), original);
        assert_eq!(snapshot_tree(&p.shadow, true, false), shadow);
        assert_eq!(run_git(&p.shadow, &["rev-parse", "HEAD"]), head);
    }
}

#[test]
fn skeleton_bytes_use_original_encoding_and_full_target_can_be_promoted() {
    use cosveil::types::{decode_text_with_encoding, encode_text_with_encoding, TextEncoding};
    let p = Project::new(&[
        ("app/Work.java", "package app; class Work {}\n"),
        ("app/Task.java", "package app; class Task {}\n"),
    ]);
    let src = "package app;\r\nclass Task { String run() { /* 内部注释 */ return \"CANARY_PRIVATE_BODY\"; } }\r\n";
    let bytes = encode_text_with_encoding(src, TextEncoding::Utf16LeBom);
    fs::write(p.repo.join("app/Task.java"), &bytes).unwrap();
    p.export(&[
        "--only",
        "app/Work.java",
        "--deps",
        "skeleton",
        "--level",
        "l1",
    ])
    .assert_success("encoded");
    let emitted = fs::read(p.path("app/Task.java")).unwrap();
    let (s, encoding) = decode_text_with_encoding(&emitted).unwrap();
    assert_eq!(encoding, TextEncoding::Utf16LeBom);
    assert_eq!(
        s,
        src.replace(
            "{ /* 内部注释 */ return \"CANARY_PRIVATE_BODY\"; }",
            "{ throw new UnsupportedOperationException(\"cosveil:skeleton\"); }"
        )
    );
    p.export(&[
        "--only",
        "app/Work.java,app/Task.java",
        "--deps",
        "skeleton",
        "--level",
        "l1",
    ])
    .assert_success("promote");
    p.assert_scope(&["app/Work.java", "app/Task.java"], &[]);
    assert_eq!(fs::read(p.path("app/Task.java")).unwrap(), bytes);
}

#[test]
fn modifying_a_hard_link_cannot_write_through_to_an_omitted_file() {
    let p = Project::new(&[("selected.txt", "original bytes\n")]);
    fs::hard_link(p.repo.join("selected.txt"), p.repo.join("omitted.txt")).unwrap();
    p.export(&["--only", "selected.txt", "--level", "l1"])
        .assert_success("single file");
    fs::write(p.path("selected.txt"), "new bytes\n").unwrap();
    p.guard(true, true);
    assert_eq!(read_text(&p.repo, "omitted.txt"), "original bytes\n");
}

#[test]
fn nested_go_modules_and_default_java_packages_do_not_expand_by_name_alone() {
    let p = Project::new(&[
        ("go.mod", "module example.com/outer\n"),
        ("pkg/count.go", "package count\n"),
        ("inner/go.mod", "module example.com/inner\n"),
        (
            "inner/tool/main.go",
            "package main\nimport _ \"example.com/inner/pkg\"\nfunc main() {}\n",
        ),
        ("inner/pkg/count.go", "package count\n"),
        (
            "one/Mapper.java",
            "class Mapper { int run() { return 1; } }\n",
        ),
        ("one/Sibling.java", "class Sibling {}\n"),
        ("two/Other.java", "class Other {}\n"),
        ("db/map.xml", "<mapper namespace=\"Mapper\"/>\n"),
    ]);
    p.export(&["--only", "inner/tool/main.go", "--level", "l1"])
        .assert_success("inner go.mod");
    p.assert_scope(
        &["inner/go.mod", "inner/tool/main.go", "inner/pkg/count.go"],
        &[],
    );
    p.export(&[
        "--only",
        "db/map.xml",
        "--deps",
        "skeleton",
        "--level",
        "l1",
    ])
    .assert_success("unnamed mapper");
    p.assert_scope(
        &["db/map.xml", "one/Mapper.java", "one/Sibling.java"],
        &["one/Mapper.java", "one/Sibling.java"],
    );
}

#[test]
fn qualified_mybatis_includes_close_transitively_without_exporting_generic_xml() {
    let p = Project::new(&[
        ("api/Query.java", "package api; public interface Query { int count(); }\n"),
        ("sql/main.xml", "<mapper namespace=\"api.Query\"><select id=\"count\"><include refid=\"shared.parts.columns\"/></select></mapper>\n"),
        ("sql/parts.xml", "<mapper namespace=\"shared.parts\"><sql id=\"columns\"><include refid=\"util.fields.key\"/></sql></mapper>\n"),
        ("sql/fields.xml", "<mapper namespace=\"util.fields\"><sql id=\"key\"><include refid=\"shared.parts.columns\"/></sql></mapper>\n"),
        ("sql/unused.xml", "<settings><mapper namespace=\"api.Query\"/></settings>\n"),
    ]);
    p.export(&[
        "--only",
        "api/Query.java",
        "--deps",
        "skeleton",
        "--level",
        "l1",
    ])
    .assert_success("mapper includes");
    p.assert_scope(
        &[
            "api/Query.java",
            "sql/main.xml",
            "sql/parts.xml",
            "sql/fields.xml",
        ],
        &[],
    );
}

#[test]
fn opaque_manifest_is_included_but_never_resolved_as_an_enclosing_module() {
    let p = Project::new(&[
        ("go.mod", "module example.com/root\n"),
        (
            "cmd/a.go",
            "package main\nimport _ \"example.com/root/inner\"\nfunc main() {}\n",
        ),
        ("inner/inner.go", "package model\n"),
        ("inner/go.mod", "module example.com/other\n"),
    ]);
    let bytes = [0xff, 0x00, 0x00];
    fs::write(p.repo.join("inner/go.mod"), bytes).unwrap();
    p.export(&["--only", "cmd/a.go", "--level", "l1"])
        .assert_success("root boundary");
    p.assert_scope(&["cmd/a.go", "go.mod"], &[]);
    p.export(&["--only", "inner/inner.go", "--level", "l1"])
        .assert_success("opaque owning manifest");
    let s = p.assert_scope(&["inner/inner.go", "inner/go.mod"], &[]);
    assert!(s.files_by_original["inner/go.mod"].is_binary);
    assert_eq!(fs::read(p.path("inner/go.mod")).unwrap(), bytes);
}

#[test]
fn full_files_have_identical_bytes_and_aliases_in_whole_and_selective_exports() {
    let p = Project::new(GO);
    for level in ["l1", "l2", "l3"] {
        p.export(&["--level", level]).assert_success("whole");
        let full = p.state();
        assert!(!full.sliced);
        let encoded = serde_json::to_value(&full).unwrap();
        assert!(encoded.get("sliced").is_none());
        assert!(encoded["files_by_original"]["cmd/main.go"]
            .get("is_skeleton")
            .is_none());
        let tree = snapshot_tree(&p.shadow, true, false);
        p.export(&["--level", level, "--only", ".", "--deps", "skeleton"])
            .assert_success("explicit whole tree");
        assert_eq!(snapshot_tree(&p.shadow, true, false), tree);
        let selected = p.state();
        assert!(selected.sliced);
        assert_eq!(selected.files_by_original, full.files_by_original);
    }
}

#[test]
fn new_l3_filename_cannot_reverse_map_over_a_read_only_dependency() {
    let p = Project::new(&[
        (
            "app/Main.java",
            "package app; import model.SpreadQuote; class Main { SpreadQuote quote; }\n",
        ),
        (
            "model/SpreadQuote.java",
            "package model; public class SpreadQuote { int value() { return 9345; } }\n",
        ),
    ]);
    let name = "model/SpreadQuote.java";
    p.export(&[
        "--level",
        "l3",
        "--only",
        "app/Main.java",
        "--deps",
        "skeleton",
    ])
    .assert_success("L3 aliases");
    assert_ne!(p.state().files_by_original[name].shadow_path, name);
    // The genuine skeleton is pristine. The other spelling is a new shadow file,
    // but does not authorize filling even a currently missing original dependency.
    fs::remove_file(p.repo.join(name)).unwrap();
    write_text(
        &p.shadow,
        name,
        "package model; public class SpreadQuote {}\n",
    );
    p.guard(true, true);
}

#[test]
fn review_dto_has_no_reverse_edges_to_sql_consumers_but_owner_keeps_its_mapper() {
    let p=Project::new(&[
        ("model/Row.java","package model; public class Row {}\n"),
        ("orders/Orders.java","package orders; public interface Orders {}\n"),
        ("private/Payroll.java","package accounting; public interface Payroll {}\n"),
        ("db/orders.xml","<mapper namespace=\"orders.Orders\"><select id=\"find\" resultType=\"model.Row\">SELECT 1</select></mapper>\n"),
        ("db/payroll.xml","<mapper namespace=\"accounting.Payroll\"><select id=\"find\" parameterType=\"model.Row\">SELECT 2</select></mapper>\n"),
    ]);
    p.export(&["--only", "model/Row.java", "--deps", "skeleton"])
        .assert_success("DTO");
    p.assert_scope(&["model/Row.java"], &[]);
    p.export(&["--only", "orders/Orders.java", "--deps", "skeleton"])
        .assert_success("mapper owner");
    p.assert_scope(
        &["model/Row.java", "orders/Orders.java", "db/orders.xml"],
        &["model/Row.java"],
    );
}

#[test]
fn review_java_fully_qualified_types_without_imports_close_but_prose_does_not() {
    let p=Project::new(&[
        ("app/Main.java","package app; class Main { java.util.List<model.Price> prices; tag.Flag flag; @tag.Note int run() { return rates.Calculator.current(); } static class Holder { Holder Secret; int count; } int alternate(Holder rates, Holder other) { return rates.count + other.Secret.count; } /* other.Secret */ String name = \"other.Secret\"; }\n"),
        ("model/Price.java","package model; public class Price { units.Count count; }\n"),
        ("tag/Flag.java","package tag; public enum Flag { ON }\n"),
        ("tag/Note.java","package tag; public @interface Note {}\n"),
        ("units/Count.java","package units; public class Count {}\n"),
        ("rates/Calculator.java","package rates; public class Calculator { public static int current() { return 3; } }\n"),
        ("other/Secret.java","package other; public class Secret {}\n"),
    ]);
    p.export(&["--only", "app/Main.java", "--deps", "full", "--level", "l3"])
        .assert_success("FQCN");
    p.assert_scope(
        &[
            "app/Main.java",
            "model/Price.java",
            "tag/Flag.java",
            "tag/Note.java",
            "units/Count.java",
            "rates/Calculator.java",
        ],
        &[],
    );
    compile(&p.shadow, true);
}

#[test]
fn signoff_inherited_java_field_cannot_export_a_namesake_mapper_or_its_sql() {
    let p = Project::new(&[
        ("app/Base.java", "package app; class Data { int ID; } public class Base { protected Data model; }\n"),
        ("app/Main.java", "package app; public class Main extends Base { int read() { return model.ID; } }\n"),
        ("model/ID.java", "package model; public interface ID {}\n"),
        ("db/id.xml", "<mapper namespace=\"model.ID\"><select id=\"sample\">SELECT PRIVATE_SQL</select></mapper>\n"),
        ("other/Real.java", "package other; public class Real { model.ID endpoint; }\n"),
    ]);
    compile(&p.repo, true);
    for level in ["l1", "l3"] {
        p.export(&[
            "--only",
            "app/Main.java",
            "--deps",
            "skeleton",
            "--level",
            level,
        ])
        .assert_success("inherited expression field");
        p.assert_scope(&["app/Base.java", "app/Main.java"], &["app/Base.java"]);
        compile(&p.shadow, true);
    }
    // An unrelated lexical owner must still get a real type and its mapper.
    p.export(&[
        "--only",
        "other/Real.java",
        "--deps",
        "skeleton",
        "--level",
        "l1",
    ])
    .assert_success("qualified type");
    p.assert_scope(
        &["other/Real.java", "model/ID.java", "db/id.xml"],
        &["model/ID.java"],
    );
}

#[test]
fn signoff_java_transitive_fields_shadow_receivers_but_not_type_positions() {
    let p = Project::new(&[
        ("base/Parent.java", "package base; public class Parent<T> { protected Row model; public static class Row { public Value ID; } public static class Value { public int count() { return 3; } } }\n"),
        ("mid/Bridge.java", "package mid; import base.*; public class Bridge extends /* internal */ Parent<String> {}\n"),
        ("app/Main.java", "package app; import mid.Bridge; public class Main extends Bridge { class Inner { int read() { return model.ID.count(); } } java.util.function.IntSupplier ref() { return model.ID::count; } }\n"),
        ("model/ID.java", "package model; public interface ID { static int count() { return 5; } }\n"),
        ("sql/id.xml", "<mapper namespace=\"model.ID\"><select id=\"count\">SELECT PRIVATE_SQL</select></mapper>\n"),
        ("client/Typed.java", "package client; public class Typed extends mid.Bridge { model.ID endpoint; }\n"),
        ("names/Private.java", "package names; public class Private { private Object model; }\n"),
        ("reader/Real.java", "package reader; public class Real extends names.Private { public int read() { return model.ID.count(); } }\n"),
    ]);
    compile(&p.repo, true);
    p.export(&[
        "--only",
        "app/Main.java",
        "--deps",
        "skeleton",
        "--level",
        "l1",
    ])
    .assert_success("inherited receiver");
    p.assert_scope(
        &["app/Main.java", "base/Parent.java", "mid/Bridge.java"],
        &["base/Parent.java", "mid/Bridge.java"],
    );
    compile(&p.shadow, true);
    for target in ["client/Typed.java", "reader/Real.java"] {
        p.export(&["--only", target, "--deps", "full", "--level", "l1"])
            .assert_success("genuine type dependency");
        let s = p.state();
        assert!(
            s.files_by_original.contains_key("model/ID.java")
                && s.files_by_original.contains_key("sql/id.xml")
        );
        compile(&p.shadow, true);
    }
}

#[test]
fn review_nested_go_function_bodies_in_parameter_and_result_types_do_not_escape() {
    let p=Project::new(&[
        ("go.mod","module example.com/store\n\ngo 1.17\n"),
        ("app/use.go","package app\nfunc Use() {}\n"),
        ("app/dep.go","package app\nimport \"unsafe\"\ntype Box struct{}\nfunc (Box) Run(x [unsafe.Sizeof(func() int { /* PRIVATE_PARAM */ return 29 })]byte) [unsafe.Sizeof(func() int { /* PRIVATE_RESULT */ return 37 })]byte { panic(\"PRIVATE_BODY\") }\n"),
    ]);
    p.export(&[
        "--only",
        "app/use.go",
        "--deps",
        "skeleton",
        "--level",
        "l1",
    ])
    .assert_success("nested functions");
    let s = fs::read_to_string(p.path("app/dep.go")).unwrap();
    assert!(
        !s.contains("PRIVATE") && !s.contains("return 29") && !s.contains("return 37"),
        "{}",
        s
    );
    assert_eq!(s.matches("panic(\"cosveil:skeleton\")").count(), 3);
    compile(&p.shadow, false);
}

#[test]
fn review_deleted_omissions_cannot_be_resurrected_by_add_or_rename() {
    for rename in [false, true] {
        let p = Project::new(&[
            ("a.txt", "one\n"),
            ("selected.txt", "two\n"),
            ("b.txt", "never recreate\n"),
        ]);
        p.export(&[
            "--only",
            "a.txt,selected.txt",
            "--deps",
            "none",
            "--level",
            "l1",
        ])
        .assert_success("slice");
        fs::remove_file(p.repo.join("b.txt")).unwrap();
        write_text(&p.shadow, "selected.txt", "eligible edit\n");
        if rename {
            fs::rename(p.path("a.txt"), p.shadow.join("b.txt")).unwrap();
        } else {
            write_text(&p.shadow, "b.txt", "AI replacement\n");
        }
        p.guard(false, false);
        p.guard(true, true);
        assert!(!p.repo.join("b.txt").exists());
    }
}

#[test]
fn review_metadata_only_skeleton_change_blocks_preview_and_apply_even_with_force() {
    let p = Project::new(GO);
    p.export(&[
        "--only",
        "cmd/main.go",
        "--deps",
        "skeleton",
        "--level",
        "l1",
    ])
    .assert_success("skeleton");
    write_text(&p.shadow, "cmd/main.go", "package main\nfunc main() {}\n");
    let dep = p.path("model/quote.go");
    let original = fs::metadata(&dep).unwrap().permissions();
    let mut changed = original.clone();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        changed.set_mode(changed.mode() ^ 0o040); // Git does not track group read
    }
    #[cfg(windows)]
    changed.set_readonly(!original.readonly());
    fs::set_permissions(&dep, changed).unwrap();
    for apply in [false, true] {
        for force in [false, true] {
            p.guard(apply, force);
        }
    }
    fs::set_permissions(&dep, original).unwrap();
}

#[test]
fn restore_replaces_the_entry_not_the_inode_and_keeps_native_file_permissions() {
    let p = Project::new(&[("work.txt", "old bytes\n")]);
    let original = p.repo.join("work.txt");
    let alias = p._base.path().join("external-hard-link.txt");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&original, fs::Permissions::from_mode(0o750)).unwrap();
    }
    fs::hard_link(&original, &alias).unwrap();
    #[cfg(windows)]
    let stream = format!("{}:restore-annotation", original.display());
    #[cfg(windows)]
    fs::write(&stream, "local NTFS metadata").unwrap();
    // The stricter existing hard-link refusal still applies to slices. Whole
    // exports are allowed to edit this file, but not its other directory entry.
    p.export(&["--level", "l1"]).assert_success("baseline");
    fs::write(p.path("work.txt"), "new bytes\n").unwrap();
    run_cosveil(
        &[
            "restore",
            p.repo.to_str().unwrap(),
            "--from",
            p.shadow.to_str().unwrap(),
            "--apply",
        ],
        None,
    )
    .assert_success("replace one directory entry");
    assert_eq!(fs::read_to_string(&original).unwrap(), "new bytes\n");
    assert_eq!(fs::read_to_string(&alias).unwrap(), "old bytes\n");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(original).unwrap().permissions().mode() & 0o7777,
            0o750
        );
    }
    #[cfg(windows)]
    assert_eq!(fs::read_to_string(stream).unwrap(), "local NTFS metadata");
}

#[test]
fn restore_cli_distinguishes_planned_conflicts_from_skeleton_preflight_refusals() {
    let p = Project::new(GO);
    p.export(&[
        "--only",
        "cmd/main.go",
        "--deps",
        "skeleton",
        "--level",
        "l1",
    ])
    .assert_success("baseline");
    fs::write(p.path("cmd/main.go"), "package main\nfunc main() {}\n").unwrap();
    write_text(&p.repo, "cmd/main.go", "package main\n// local drift\n");
    let run = |flags: &[&str]| {
        let mut args = vec![
            "restore",
            p.repo.to_str().unwrap(),
            "--from",
            p.shadow.to_str().unwrap(),
        ];
        args.extend_from_slice(flags);
        run_cosveil(&args, None)
    };
    let baseline = snapshot_tree(&p.repo, false, false);
    let preview = run(&["--dry-run"]);
    assert_eq!(preview.code, 0, "{}", preview.combined());
    assert!(
        preview.stdout.contains("1 conflict(s)"),
        "{}",
        preview.combined()
    );
    assert_eq!(run(&["--apply"]).code, 1);
    fs::remove_file(p.path("model/quote.go")).unwrap();
    for mode in ["--dry-run", "--apply"] {
        for force in [false, true] {
            let mut flags = vec![mode];
            if force {
                flags.push("--force");
            }
            let refused = run(&flags);
            assert_eq!(refused.code, 1, "{}", refused.combined());
            assert!(
                refused.stderr.contains("skeleton"),
                "{}",
                refused.combined()
            );
        }
    }
    assert_eq!(snapshot_tree(&p.repo, false, false), baseline);
}

#[test]
fn removed_ignored_subtree_is_reserved_without_shipping_its_contents_or_names() {
    let p = Project::new(&[
        ("a.txt", "one\n"),
        ("target/private.txt", "not for export\n"),
    ]);
    p.export(&["--only", "a.txt", "--deps", "none", "--level", "l1"])
        .assert_success("slice");
    let state = p.assert_scope(&["a.txt"], &[]);
    let excluded = state.omitted_paths.as_ref().unwrap();
    assert!(excluded.contains("target") && !excluded.contains("target/private.txt"));
    fs::remove_file(p.repo.join("target/private.txt")).unwrap();
    fs::remove_dir(p.repo.join("target")).unwrap();
    write_text(&p.shadow, "target/new.txt", "new leaf in omitted tree\n");
    p.guard(true, true);
    assert!(!p.repo.join("target").exists());
}

#[test]
fn legacy_slice_state_cannot_invent_a_skeleton_or_omission_baseline() {
    for skeleton in [true, false] {
        let p = Project::new(GO);
        p.export(&[
            "--only",
            "cmd/main.go",
            "--deps",
            if skeleton { "skeleton" } else { "none" },
        ])
        .assert_success("baseline");
        let mut store = ShadowStateStore::load(&p.repo).unwrap();
        let mut old = p.state();
        old.omitted_paths = None;
        for r in old.files_by_original.values_mut() {
            r.shadow_readonly = None;
            r.shadow_unix_mode = None;
        }
        // Missing fields serialize as absent (the previous release's format).
        store.upsert_export(old);
        store.save(&p.repo).unwrap();
        fs::write(p.path("cmd/main.go"), "package main\nfunc main() {}\n").unwrap();
        if !skeleton {
            write_text(&p.shadow, "new.txt", "an unverified new path\n");
        }
        p.guard(false, false);
        p.guard(true, true);
    }
}
