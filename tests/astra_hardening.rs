mod common;

use common::{
    git_commit_all, git_log_hashes, init_git_repo, join_rel, load_vault, read_text, require_stem,
    run_cosveil, run_cosveil_with_env, run_git, shadow_path_for, snapshot_hashes, write_bytes,
    write_text,
};
use cosveil::config::Config;
use cosveil::types::{AuditReport, FindingCategory};
use std::fs;
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;

fn parse_audit_report(out: &common::CliOutput) -> AuditReport {
    serde_json::from_str(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "failed to parse audit JSON output: {}\n{}",
            e,
            out.combined()
        )
    })
}

fn create_dir_link(link_path: &Path, target_dir: &Path) {
    if let Some(parent) = link_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    #[cfg(windows)]
    {
        // NTFS directory junction works for standard non-admin Windows users and sets
        // FILE_ATTRIBUTE_REPARSE_POINT.
        let status = Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                link_path.to_str().unwrap(),
                target_dir.to_str().unwrap(),
            ])
            .output()
            .expect("failed to execute cmd mklink /J");
        assert!(
            status.status.success(),
            "junction setup failed: {}",
            String::from_utf8_lossy(&status.stderr)
        );
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target_dir, link_path).expect("symlink setup failed");
    }
}

fn remove_dir_link_safely(link_path: &Path) {
    #[cfg(windows)]
    {
        let _ = fs::remove_dir(link_path);
    }
    #[cfg(unix)]
    {
        let _ = fs::remove_file(link_path);
    }
}

// ============================================================================
// Engine Hardening Regressions (E1 - E10)
// ============================================================================

#[test]
fn astra_e1_s8_json_and_xml_short_weak_passwords_masked_and_audited() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();

    let json_orig = "{\"password\":\"orchid71\",\"pinPassword\":\"1234\"}\n";
    let xml_orig = "<config>\n  <password>admin</password>\n  <token>abc</token>\n</config>\n";
    write_text(root, "config/creds.json", json_orig);
    write_text(root, "config/creds.xml", xml_orig);
    init_git_repo(root, "JSON and XML short weak passwords");

    // 1. Raw repo audited directly MUST catch weak JSON/XML credentials as credential findings (not only vocab).
    let raw_audit = run_cosveil(&["audit", root.to_str().unwrap(), "--json"], None);
    assert_eq!(
        raw_audit.code,
        2,
        "raw JSON/XML creds must fail audit:\n{}",
        raw_audit.combined()
    );
    let raw_report = parse_audit_report(&raw_audit);
    assert!(
        raw_report.findings.iter().any(|f| {
            f.file == "config/creds.json"
                && matches!(
                    f.category,
                    FindingCategory::ConnectionSecret | FindingCategory::HighEntropySecret
                )
        }),
        "expected credential finding on creds.json, got: {:?}",
        raw_report.findings
    );
    assert!(
        raw_report.findings.iter().any(|f| {
            f.file == "config/creds.xml"
                && matches!(
                    f.category,
                    FindingCategory::ConnectionSecret | FindingCategory::HighEntropySecret
                )
        }),
        "expected credential finding on creds.xml, got: {:?}",
        raw_report.findings
    );

    // 2. L1 export MUST mask all 4 weak passwords cleanly while preserving valid JSON/XML syntax.
    let shadow = TempDir::new().unwrap();
    run_cosveil(&["init", root.to_str().unwrap()], None).assert_success("init");
    run_cosveil(
        &[
            "export",
            root.to_str().unwrap(),
            "--out",
            shadow.path().to_str().unwrap(),
            "--level",
            "l1",
        ],
        None,
    )
    .assert_success("export l1");

    let sh_json = read_text(shadow.path(), "config/creds.json");
    let sh_xml = read_text(shadow.path(), "config/creds.xml");
    assert!(
        !sh_json.contains("orchid71")
            && !sh_json.contains("\"1234\"")
            && sh_json.contains("COSVEIL_PASS_"),
        "JSON passwords leaked in L1 shadow:\n{}",
        sh_json
    );
    assert!(
        serde_json::from_str::<serde_json::Value>(&sh_json).is_ok(),
        "masked JSON is no longer valid JSON:\n{}",
        sh_json
    );
    assert!(
        !sh_xml.contains(">admin<")
            && !sh_xml.contains(">abc<")
            && sh_xml.contains("<password>COSVEIL_PASS_")
            && sh_xml.contains("<token>COSVEIL_"),
        "XML credentials leaked in L1 shadow:\n{}",
        sh_xml
    );

    // 3. Clean shadow passes `cosveil audit` with exit 0!
    let clean_audit = run_cosveil(&["audit", shadow.path().to_str().unwrap()], None);
    assert_eq!(
        clean_audit.code,
        0,
        "masked JSON/XML shadow failed audit:\n{}",
        clean_audit.combined()
    );

    // 4. Edit shadow JSON and restore: original passwords round-trip verbatim.
    let edited_json = sh_json.replacen("}", ",\"retries\":3}", 1);
    write_text(shadow.path(), "config/creds.json", &edited_json);
    run_cosveil(
        &[
            "restore",
            root.to_str().unwrap(),
            "--from",
            shadow.path().to_str().unwrap(),
            "--apply",
        ],
        None,
    )
    .assert_success("restore json");
    let restored_json = read_text(root, "config/creds.json");
    assert!(
        restored_json.contains("\"password\":\"orchid71\"")
            && restored_json.contains("\"pinPassword\":\"1234\"")
            && restored_json.contains("\"retries\":3"),
        "restored JSON lost original passwords or edit:\n{}",
        restored_json
    );
}

#[test]
fn astra_e2_overlap_resolution_masks_full_enclosing_password_with_aws_prefix() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();

    write_text(
        root,
        "config/app.env",
        "password=\"AKIA1234567890ABCDEF-orchid71\"\nmode=active\n",
    );
    init_git_repo(root, "Enclosing AWS-prefixed password");

    let shadow = TempDir::new().unwrap();
    run_cosveil(&["init", root.to_str().unwrap()], None).assert_success("init");
    run_cosveil(
        &[
            "export",
            root.to_str().unwrap(),
            "--out",
            shadow.path().to_str().unwrap(),
            "--level",
            "l1",
        ],
        None,
    )
    .assert_success("export l1");

    let sh_env = read_text(shadow.path(), "config/app.env");
    assert!(
        !sh_env.contains("AKIA1234567890ABCDEF") && !sh_env.contains("orchid71"),
        "enclosing password leaked suffix or prefix in shadow:\n{}",
        sh_env
    );
    assert!(
        sh_env.contains("password=\"COSVEIL_"),
        "expected full password placeholder:\n{}",
        sh_env
    );

    let audit_out = run_cosveil(&["audit", shadow.path().to_str().unwrap()], None);
    assert_eq!(
        audit_out.code,
        0,
        "clean masked enclosing password shadow failed audit:\n{}",
        audit_out.combined()
    );

    // Edit second line and restore -> verify exact full password restored verbatim.
    let edited =
        sh_env
            .replacen("password=", "db.password=", 1)
            .replacen("mode=active", "mode=strict", 1);
    write_text(shadow.path(), "config/app.env", &edited);
    run_cosveil(
        &[
            "restore",
            root.to_str().unwrap(),
            "--from",
            shadow.path().to_str().unwrap(),
            "--apply",
        ],
        None,
    )
    .assert_success("restore e2");

    let restored = read_text(root, "config/app.env");
    assert_eq!(
        restored,
        "db.password=\"AKIA1234567890ABCDEF-orchid71\"\nmode=strict\n"
    );
}

#[test]
fn astra_e3_duplicate_restore_destinations_abort_atomically_even_with_force() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();

    write_text(
        root,
        "src/Main.java",
        "public class Main { int payrollCount = 1; }\n",
    );
    init_git_repo(root, "Duplicate restore destination fixture");

    let mut cfg = Config::default();
    cfg.stem_glossary
        .insert("payroll".to_string(), "velrik".to_string());
    cfg.save(root).unwrap();

    let shadow = TempDir::new().unwrap();
    run_cosveil(&["init", root.to_str().unwrap()], None).assert_success("init");
    run_cosveil(
        &[
            "export",
            root.to_str().unwrap(),
            "--out",
            shadow.path().to_str().unwrap(),
        ],
        None,
    )
    .assert_success("export");

    // Add TWO shadow files that reverse-map to the SAME original destination `PayrollNote.txt`.
    write_text(shadow.path(), "PayrollNote.txt", "A\n");
    write_text(shadow.path(), "VelrikNote.txt", "B\n");

    let before = snapshot_hashes(root);

    // Both normal `--apply` and `--apply --force` MUST reject with conflict naming BOTH shadow files and ZERO writes!
    for extra in [vec!["--apply"], vec!["--apply", "--force"]] {
        let mut args = vec![
            "restore",
            root.to_str().unwrap(),
            "--from",
            shadow.path().to_str().unwrap(),
        ];
        args.extend(extra.iter().copied());
        let out = run_cosveil(&args, None);
        assert_ne!(
            out.code,
            0,
            "duplicate destination restore {:?} must fail:\n{}",
            extra,
            out.combined()
        );
        let combined = out.combined();
        assert!(
            combined.contains("PayrollNote.txt") && combined.contains("VelrikNote.txt"),
            "conflict error must name BOTH colliding shadow files:\n{}",
            combined
        );
        assert_eq!(
            before,
            snapshot_hashes(root),
            "duplicate destination conflict wrote files to original repo!"
        );
        assert!(!join_rel(root, "PayrollNote.txt").exists());
    }
}

#[test]
fn astra_e4_multiline_adjacent_edit_preserves_original_chinese_comments() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();

    let rel = "src/main/java/com/acme/payroll/PairEdit.java";
    write_text(
        root,
        rel,
        "package com.acme.payroll;\n\npublic class PairEdit {\n    public int sum() {\n        int a = 1; // 甲\n        int b = 2; // 乙\n        return a + b;\n    }\n}\n",
    );
    init_git_repo(root, "Adjacent lines with Chinese inline comments");

    let shadow = TempDir::new().unwrap();
    run_cosveil(&["init", root.to_str().unwrap()], None).assert_success("init");
    run_cosveil(
        &[
            "export",
            root.to_str().unwrap(),
            "--out",
            shadow.path().to_str().unwrap(),
        ],
        None,
    )
    .assert_success("export");

    let sh_rel = shadow_path_for(root, shadow.path(), rel);
    let sh_src = read_text(shadow.path(), &sh_rel);
    assert!(
        sh_src.contains("int a = 1; // [comment]") && sh_src.contains("int b = 2; // [comment]"),
        "expected redacted inline comments in shadow:\n{}",
        sh_src
    );
    let edited =
        sh_src
            .replacen("int a = 1;", "int a = 3;", 1)
            .replacen("int b = 2;", "int b = 4;", 1);
    write_text(shadow.path(), &sh_rel, &edited);

    run_cosveil(
        &[
            "restore",
            root.to_str().unwrap(),
            "--from",
            shadow.path().to_str().unwrap(),
            "--apply",
        ],
        None,
    )
    .assert_success("restore e4");

    let restored = read_text(root, rel);
    assert!(
        restored.contains("int a = 3; // 甲") && restored.contains("int b = 4; // 乙"),
        "two-line adjacent edit lost original Chinese comments:\n{}",
        restored
    );
    assert!(
        !restored.contains("// [comment]"),
        "literal redaction placeholder leaked into original repo:\n{}",
        restored
    );
}

#[test]
fn astra_e5_incremental_export_fails_closed_on_literal_active_l1_placeholder() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();

    write_text(root, "config/net.properties", "primary=10.0.0.1\n");
    init_git_repo(root, "Initial IP export");

    let shadow1 = TempDir::new().unwrap();
    run_cosveil(&["init", root.to_str().unwrap()], None).assert_success("init");
    run_cosveil(
        &[
            "export",
            root.to_str().unwrap(),
            "--out",
            shadow1.path().to_str().unwrap(),
            "--level",
            "l1",
        ],
        None,
    )
    .assert_success("first export");

    let vault = load_vault(root);
    let assigned_fake_ip = vault
        .l1_tokens
        .get_forward("10.0.0.1")
        .expect("10.0.0.1 must be mapped in vault")
        .to_string();

    // Introduce the active placeholder literally into the original repository!
    write_text(
        root,
        "config/net.properties",
        &format!("primary=10.0.0.1\nexample={}\n", assigned_fake_ip),
    );
    git_commit_all(root, "Add literal active documentation IP");

    let shadow2 = TempDir::new().unwrap();
    let out = run_cosveil(
        &[
            "export",
            root.to_str().unwrap(),
            "--out",
            shadow2.path().to_str().unwrap(),
            "--level",
            "l1",
        ],
        None,
    );
    assert_ne!(
        out.code,
        0,
        "incremental export MUST fail closed when active L1 placeholder '{}' appears literally in source:\n{}",
        assigned_fake_ip,
        out.combined()
    );
    assert!(
        out.combined().contains(&assigned_fake_ip)
            || out.combined().to_ascii_lowercase().contains("collision"),
        "expected collision error naming '{}':\n{}",
        assigned_fake_ip,
        out.combined()
    );
}

#[test]
fn astra_e6_distinct_mixed_case_vs_lowercase_java_fields_roundtrip() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();

    let rel = "src/main/java/com/acme/T.java";
    write_text(
        root,
        rel,
        "package com.acme;\n\npublic class T {\n    int payrollTax = 1;\n    int payrolltax = 2;\n    int total() { return payrollTax + payrolltax; }\n}\n",
    );
    init_git_repo(root, "Mixed-case vs lowercase Java fields");

    let mut cfg = Config::default();
    cfg.stem_glossary
        .insert("payrolltax".to_string(), "velrik".to_string());
    cfg.save(root).unwrap();

    let shadow = TempDir::new().unwrap();
    run_cosveil(&["init", root.to_str().unwrap()], None).assert_success("init");
    run_cosveil(
        &[
            "export",
            root.to_str().unwrap(),
            "--out",
            shadow.path().to_str().unwrap(),
        ],
        None,
    )
    .assert_success("export");

    let sh_rel = shadow_path_for(root, shadow.path(), rel);
    let sh_src = read_text(shadow.path(), &sh_rel);

    // Extract both field declarations and verify they are DISTINCT!
    let decl_lines: Vec<&str> = sh_src
        .lines()
        .map(|l| l.trim())
        .filter(|l| l.starts_with("int ") && l.contains(" = "))
        .collect();
    assert_eq!(
        decl_lines.len(),
        2,
        "expected 2 field declarations:\n{}",
        sh_src
    );
    let name1 = decl_lines[0]
        .strip_prefix("int ")
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap();
    let name2 = decl_lines[1]
        .strip_prefix("int ")
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap();
    assert_ne!(
        name1, name2,
        "distinct Java fields payrollTax vs payrolltax collapsed to duplicate '{}':\n{}",
        name1, sh_src
    );

    // Edit return expression in shadow and restore -> verify BOTH exact original spellings round-trip!
    let edited = sh_src.replacen(
        &format!("return {} + {};", name1, name2),
        &format!("return ({} + {}) * 2;", name1, name2),
        1,
    );
    write_text(shadow.path(), &sh_rel, &edited);

    run_cosveil(
        &[
            "restore",
            root.to_str().unwrap(),
            "--from",
            shadow.path().to_str().unwrap(),
            "--apply",
        ],
        None,
    )
    .assert_success("restore e6");

    let restored = read_text(root, rel);
    assert!(
        restored.contains("int payrollTax = 1;")
            && restored.contains("int payrolltax = 2;")
            && restored.contains("return (payrollTax + payrolltax) * 2;"),
        "exact original spellings did not round-trip:\n{}",
        restored
    );
}

#[test]
fn astra_e7_java_l3_does_not_rename_member_access_after_local_param() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();

    let rel_a = "src/main/java/com/acme/demo/A.java";
    let rel_b = "src/main/java/com/acme/demo/B.java";
    write_text(
        root,
        rel_a,
        "package com.acme.demo;\n\npublic class A {\n    public int zorbix;\n}\n",
    );
    write_text(
        root,
        rel_b,
        "package com.acme.demo;\n\npublic class B extends A {\n    int other() { return zorbix; }\n    public int f(A a, int zorbix) {\n        return a.zorbix + zorbix;\n    }\n}\n",
    );
    init_git_repo(root, "Separate-file Java member access vs local param");

    let shadow = TempDir::new().unwrap();
    run_cosveil(&["init", root.to_str().unwrap()], None).assert_success("init");
    run_cosveil(
        &[
            "export",
            root.to_str().unwrap(),
            "--out",
            shadow.path().to_str().unwrap(),
            "--level",
            "l3",
        ],
        None,
    )
    .assert_success("export l3");

    let vault = load_vault(root);
    let zorbix_fake = require_stem(&vault, "zorbix");

    let sh_a = read_text(shadow.path(), &shadow_path_for(root, shadow.path(), rel_a));
    let sh_b = read_text(shadow.path(), &shadow_path_for(root, shadow.path(), rel_b));

    assert!(
        sh_a.contains(&format!("public int {};", zorbix_fake)),
        "expected A's field to be L2 stem-mapped to '{}':\n{}",
        zorbix_fake,
        sh_a
    );
    assert!(
        sh_b.contains(&format!("a.{}", zorbix_fake)),
        "B's member access `a.zorbix` was erroneously renamed away from A's field '{}':\n{}",
        zorbix_fake,
        sh_b
    );
    assert!(
        sh_b.contains(&format!("return {};", zorbix_fake)),
        "an inherited field outside the parameter's method was renamed: {}",
        sh_b
    );
    let rhs = sh_b
        .split("return a.")
        .nth(1)
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    let local = rhs.split(" + ").nth(1).unwrap();
    assert!(
        local.starts_with("cvSym") && sh_b.contains(&format!("int {})", local)),
        "parameter and unqualified reference must agree: {}",
        sh_b
    );
    assert!(
        !sh_b.contains("a.cvSym") && !sh_b.contains("a.CvSym"),
        "B's member access `a.zorbix` must NEVER become `a.cvSym*`:\n{}",
        sh_b
    );
}

#[test]
fn astra_e8_go_l3_preserves_build_directives_and_compiles_with_go_build() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();

    write_text(
        root,
        "go.mod",
        "module git.acme-corp.internal/finops/zorbixpkg\n\ngo 1.17\n",
    );
    // Deliberately non-OS filenames (`a.go`, `b.go`) so ONLY `//go:build` selects one file!
    write_text(
        root,
        "a.go",
        "//go:build linux\n\npackage zorbixpkg\n\n// 中文注释\nfunc F() int { return 1 }\n",
    );
    write_text(
        root,
        "b.go",
        "//go:build !linux\n\npackage zorbixpkg\n\n// 另一条中文注释\nfunc F() int { return 2 }\n",
    );
    init_git_repo(root, "Go build directives under L3 strip");

    let shadow = TempDir::new().unwrap();
    run_cosveil(&["init", root.to_str().unwrap()], None).assert_success("init");
    run_cosveil(
        &[
            "export",
            root.to_str().unwrap(),
            "--out",
            shadow.path().to_str().unwrap(),
            "--level",
            "l3",
        ],
        None,
    )
    .assert_success("export l3");

    let sh_a = read_text(shadow.path(), "a.go");
    let sh_b = read_text(shadow.path(), "b.go");
    assert!(
        sh_a.starts_with("//go:build linux\n"),
        "L3 stripped //go:build linux directive:\n{}",
        sh_a
    );
    assert!(
        sh_b.starts_with("//go:build !linux\n"),
        "L3 stripped //go:build !linux directive:\n{}",
        sh_b
    );
    assert!(!sh_a.contains("中文") && !sh_b.contains("中文"));

    // Required compiler gate; no skipped validation if Go is missing.
    let go_out = Command::new("go")
        .args(["build", "./..."])
        .current_dir(shadow.path())
        .env("GOPROXY", "off")
        .env("GOWORK", "off")
        .env("GOTOOLCHAIN", "local")
        .env("GOFLAGS", "")
        .output()
        .expect("the Go regression requires go >= 1.17 on PATH");
    {
        assert!(
            go_out.status.success(),
            "shadow L3 Go package with //go:build directives failed `go build ./...`!\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&go_out.stdout),
            String::from_utf8_lossy(&go_out.stderr)
        );
    }
}

#[test]
fn astra_e9_unfinished_json_multibyte_eof_no_panic() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();

    // Exact bytes for `{"x":"猫` with NO closing quote and NO trailing newline.
    write_bytes(root, "broken.json", "{\"x\":\"猫".as_bytes());
    init_git_repo(root, "Unfinished JSON multibyte EOF");

    let shadow = TempDir::new().unwrap();
    run_cosveil(&["init", root.to_str().unwrap()], None).assert_success("init e9");
    run_cosveil(
        &[
            "export",
            root.to_str().unwrap(),
            "--out",
            shadow.path().to_str().unwrap(),
        ],
        None,
    )
    .assert_success("export e9");

    // Audit must not panic (exit code 2 for CJK text is expected, never panic code 101).
    let audit_out = run_cosveil(&["audit", shadow.path().to_str().unwrap()], None);
    assert_ne!(
        audit_out.code,
        101,
        "audit panicked on unfinished multibyte JSON:\n{}",
        audit_out.combined()
    );
    assert_eq!(audit_out.code, 2);
}

#[test]
fn astra_e10_l1_restore_does_not_apply_prior_l2_filename_stems() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();

    write_text(root, "src/PayrollApp.java", "public class PayrollApp {}\n");
    init_git_repo(root, "L2 then L1 isolation fixture");

    let mut cfg = Config::default();
    cfg.stem_glossary
        .insert("payroll".to_string(), "velrik".to_string());
    cfg.save(root).unwrap();

    run_cosveil(&["init", root.to_str().unwrap()], None).assert_success("init");

    // 1. First export at L2 (populates `vault.stems` and `vault.paths`).
    let shadow_l2 = TempDir::new().unwrap();
    run_cosveil(
        &[
            "export",
            root.to_str().unwrap(),
            "--out",
            shadow_l2.path().to_str().unwrap(),
            "--level",
            "l2",
        ],
        None,
    )
    .assert_success("export l2");

    // 2. Then export at L1 using the SAME initialized repository.
    let shadow_l1 = TempDir::new().unwrap();
    run_cosveil(
        &[
            "export",
            root.to_str().unwrap(),
            "--out",
            shadow_l1.path().to_str().unwrap(),
            "--level",
            "l1",
        ],
        None,
    )
    .assert_success("export l1");

    // 3. Add brand-new `VelrikNote.txt` to the L1 shadow and restore.
    write_text(shadow_l1.path(), "VelrikNote.txt", "hello velrik\n");
    run_cosveil(
        &[
            "restore",
            root.to_str().unwrap(),
            "--from",
            shadow_l1.path().to_str().unwrap(),
            "--apply",
        ],
        None,
    )
    .assert_success("restore l1");

    assert!(
        join_rel(root, "VelrikNote.txt").is_file(),
        "L1 restore must keep newly added filename 'VelrikNote.txt' unchanged!"
    );
    assert!(
        !join_rel(root, "PayrollNote.txt").exists(),
        "L1 restore erroneously reverse-mapped filename using prior L2 stem 'velrik -> payroll'!"
    );
    assert_eq!(read_text(root, "VelrikNote.txt"), "hello velrik\n");
}

// ============================================================================
// Security & CLI Hardening Regressions (S1 - S9)
// ============================================================================

#[test]
fn astra_s1_reexport_refuses_dirty_or_committed_shadow_and_force_succeeds() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    write_text(root, "src/App.java", "public class App { int x = 1; }\n");
    init_git_repo(root, "S1 safe re-export fixture");

    let shadow = TempDir::new().unwrap();
    run_cosveil(&["init", root.to_str().unwrap()], None).assert_success("init");
    run_cosveil(
        &[
            "export",
            root.to_str().unwrap(),
            "--out",
            shadow.path().to_str().unwrap(),
        ],
        None,
    )
    .assert_success("initial export");

    let ignored_dir = shadow.path().join(".cosveil");
    write_text(shadow.path(), ".cosveil/pending.txt", "ignored user work");
    let retry = [
        "export",
        root.to_str().unwrap(),
        "--out",
        shadow.path().to_str().unwrap(),
    ];
    assert_ne!(run_cosveil(&retry, None).code, 0);
    assert_eq!(
        read_text(shadow.path(), ".cosveil/pending.txt"),
        "ignored user work"
    );
    fs::remove_file(ignored_dir.join("pending.txt")).unwrap();
    fs::remove_dir(ignored_dir).unwrap();
    write_text(shadow.path(), "new-note.txt", "untracked user work");
    assert_ne!(run_cosveil(&retry, None).code, 0);
    assert_eq!(
        read_text(shadow.path(), "new-note.txt"),
        "untracked user work"
    );
    fs::remove_file(shadow.path().join("new-note.txt")).unwrap();
    // Case A: Uncommitted AI edit in shadow MUST block default re-export & survive untouched.
    write_text(
        shadow.path(),
        "src/App.java",
        "public class App { int x = 42; }\n",
    );
    let out_dirty = run_cosveil(
        &[
            "export",
            root.to_str().unwrap(),
            "--out",
            shadow.path().to_str().unwrap(),
        ],
        None,
    );
    assert_ne!(
        out_dirty.code,
        0,
        "re-export MUST refuse shadow with uncommitted edits:\n{}",
        out_dirty.combined()
    );
    assert_eq!(
        read_text(shadow.path(), "src/App.java"),
        "public class App { int x = 42; }\n",
        "uncommitted AI edit was lost on refused re-export!"
    );

    // Case B: Committed AI edit in shadow MUST ALSO block default re-export & keep git history!
    git_commit_all(shadow.path(), "AI committed work");
    let commits_before = git_log_hashes(shadow.path());
    assert_eq!(commits_before.len(), 2);

    let out_committed = run_cosveil(
        &[
            "export",
            root.to_str().unwrap(),
            "--out",
            shadow.path().to_str().unwrap(),
        ],
        None,
    );
    assert_ne!(
        out_committed.code,
        0,
        "re-export MUST refuse shadow with new commits:\n{}",
        out_committed.combined()
    );
    assert_eq!(
        git_log_hashes(shadow.path()),
        commits_before,
        "committed AI history was wiped on refused re-export!"
    );

    // A staging failure must preserve both generations of metadata and all dirty work.
    let state_before = fs::read(root.join(".cosveil/shadow-state.json")).unwrap();
    let vault_before = fs::read(root.join(".cosveil/vault.json")).unwrap();
    write_text(root, "zz-new.json", r#"{"password":1234}"#);
    let failed = run_cosveil(
        &[
            "export",
            root.to_str().unwrap(),
            "--out",
            shadow.path().to_str().unwrap(),
            "--force",
        ],
        None,
    );
    assert_ne!(failed.code, 0);
    assert!(failed.combined().contains("numeric JSON credential"));
    assert_eq!(
        state_before,
        fs::read(root.join(".cosveil/shadow-state.json")).unwrap()
    );
    assert_eq!(
        vault_before,
        fs::read(root.join(".cosveil/vault.json")).unwrap()
    );
    assert_eq!(git_log_hashes(shadow.path()), commits_before);
    assert!(read_text(shadow.path(), "src/App.java").contains("42"));
    fs::remove_file(root.join("zz-new.json")).unwrap();
    // Case C: Explicit `--force` overwrites cleanly via sibling staging with fresh 1-commit baseline.
    run_cosveil(
        &[
            "export",
            root.to_str().unwrap(),
            "--out",
            shadow.path().to_str().unwrap(),
            "--force",
        ],
        None,
    )
    .assert_success("forced re-export");
    assert_eq!(git_log_hashes(shadow.path()).len(), 1);
    assert_eq!(
        read_text(shadow.path(), "src/App.java"),
        "public class App { int x = 1; }\n"
    );
}

#[test]
fn astra_s2_audit_catches_gitignored_vault_and_symlinks_without_following() {
    // Part 1: Gitignored subdirectory inside shadow containing `vault.json` MUST be caught!
    {
        let shadow = TempDir::new().unwrap();
        write_text(shadow.path(), ".gitignore", "backup/\n");
        write_text(shadow.path(), "src/App.java", "public class App {}\n");
        write_text(
            shadow.path(),
            "backup/vault.json",
            "{\"schema_version\": 1}\n",
        );

        let out = run_cosveil(&["audit", shadow.path().to_str().unwrap(), "--json"], None);
        assert_eq!(
            out.code,
            2,
            "audit MUST inspect gitignored backup/ and catch vault.json:\n{}",
            out.combined()
        );
        let report = parse_audit_report(&out);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.category == FindingCategory::VaultLeak),
            "expected VaultLeak inside gitignored backup/, got: {:?}",
            report.findings
        );
    }

    // Part 2: Symlink / Windows NTFS junction inside shadow MUST be flagged as `Symlink` without following,
    // AND export MUST NOT follow a symlink out of the repository!
    {
        let external_secret_dir = TempDir::new().unwrap();
        write_text(
            external_secret_dir.path(),
            "outside.txt",
            "AKIAIOSFODNN7EXAMPLE\n",
        );

        let shadow = TempDir::new().unwrap();
        write_text(shadow.path(), "src/App.java", "public class App {}\n");
        let link_in_shadow = shadow.path().join("linked_ext");
        {
            create_dir_link(&link_in_shadow, external_secret_dir.path());
            let out = run_cosveil(&["audit", shadow.path().to_str().unwrap(), "--json"], None);
            remove_dir_link_safely(&link_in_shadow);

            assert_eq!(
                out.code,
                2,
                "audit MUST block symlink/reparse point inside shadow:\n{}",
                out.combined()
            );
            let report = parse_audit_report(&out);
            assert!(
                report
                    .findings
                    .iter()
                    .any(|f| f.category == FindingCategory::Symlink),
                "expected Symlink finding, got: {:?}",
                report.findings
            );
            assert!(
                !report
                    .findings
                    .iter()
                    .any(|f| f.category == FindingCategory::AwsKey),
                "audit must NOT follow symlink into external target directory: {:?}",
                report.findings
            );
        }

        // Export must NOT copy external target contents through a repo symlink/junction.
        let repo = TempDir::new().unwrap();
        write_text(repo.path(), "src/App.java", "public class App {}\n");
        init_git_repo(repo.path(), "Export symlink test");
        let link_in_repo = repo.path().join("linked_ext");
        {
            create_dir_link(&link_in_repo, external_secret_dir.path());
            let out_shadow = TempDir::new().unwrap();
            let init_res = run_cosveil(&["init", repo.path().to_str().unwrap()], None);
            let exp_res = if init_res.code == 0 {
                Some(run_cosveil(
                    &[
                        "export",
                        repo.path().to_str().unwrap(),
                        "--out",
                        out_shadow.path().to_str().unwrap(),
                    ],
                    None,
                ))
            } else {
                None
            };
            remove_dir_link_safely(&link_in_repo);
            init_res.assert_success("init with external link");
            exp_res.unwrap().assert_success("export with external link");
            assert!(
                !out_shadow
                    .path()
                    .join("linked_ext")
                    .join("outside.txt")
                    .exists(),
                "export followed symlink/junction and leaked external file into shadow!"
            );
        }
    }
}

#[test]
fn astra_s3_utf16_le_config_anonymized_on_export_and_audited_not_opaque() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();

    // Encode `db.password=Utf16Secret#9988!\r\n` as UTF-16 LE with BOM (`FF FE`).
    let text = "db.password=Utf16Secret#9988!\r\n";
    let mut utf16_bytes: Vec<u8> = vec![0xFF, 0xFE];
    for u in text.encode_utf16() {
        utf16_bytes.extend_from_slice(&u.to_le_bytes());
    }
    write_bytes(root, "config/db.properties", &utf16_bytes);
    init_git_repo(root, "UTF-16 LE config fixture");

    // 1. Raw UTF-16 config audited directly MUST catch the password (NOT opaque binary, NOT clean!).
    let raw_audit = run_cosveil(&["audit", root.to_str().unwrap(), "--json"], None);
    assert_eq!(
        raw_audit.code,
        2,
        "audit MUST catch secret inside UTF-16 LE config:\n{}",
        raw_audit.combined()
    );
    let raw_report = parse_audit_report(&raw_audit);
    assert!(
        raw_report.findings.iter().any(|f| {
            matches!(
                f.category,
                FindingCategory::ConnectionSecret | FindingCategory::HighEntropySecret
            )
        }),
        "expected credential finding for UTF-16 password, got: {:?}",
        raw_report.findings
    );
    assert!(
        !raw_report
            .findings
            .iter()
            .any(|f| f.category == FindingCategory::OpaqueBinary),
        "UTF-16 config must be decoded as text, not misclassified as OpaqueBinary: {:?}",
        raw_report.findings
    );

    // 2. Export MUST decode & mask the UTF-16 password, and clean shadow MUST pass audit exit 0!
    let shadow = TempDir::new().unwrap();
    run_cosveil(&["init", root.to_str().unwrap()], None).assert_success("init utf16");
    run_cosveil(
        &[
            "export",
            root.to_str().unwrap(),
            "--out",
            shadow.path().to_str().unwrap(),
        ],
        None,
    )
    .assert_success("export utf16");

    let sh_bytes = fs::read(join_rel(shadow.path(), "config/db.properties")).unwrap();
    let decoded = cosveil::types::decode_text_utf8_or_utf16(&sh_bytes)
        .expect("exported UTF-16 config should remain valid UTF-16/UTF-8 text");
    assert!(
        !decoded.contains("Utf16Secret#9988!") && decoded.contains("COSVEIL_PASS_"),
        "UTF-16 password was not anonymized during export:\n{}",
        decoded
    );

    let clean_audit = run_cosveil(&["audit", shadow.path().to_str().unwrap()], None);
    assert_eq!(
        clean_audit.code,
        0,
        "anonymized UTF-16 config shadow failed audit:\n{}",
        clean_audit.combined()
    );
}

#[test]
fn astra_s4_audit_nondisclosure_by_default_and_opt_in_show_snippets() {
    let dir = TempDir::new().unwrap();
    let canary = "sk_live_canary_7Q9zX2mV4pL8nR1kW5cF";
    write_text(
        dir.path(),
        "config/secret.env",
        &format!("API_KEY={}\n", canary),
    );

    // Default text and JSON audit outputs MUST NEVER disclose the secret canary!
    for args in [
        vec!["audit", dir.path().to_str().unwrap()],
        vec!["audit", dir.path().to_str().unwrap(), "--json"],
    ] {
        let out = run_cosveil(&args, None);
        assert_eq!(
            out.code,
            2,
            "canary secret must fail audit:\n{}",
            out.combined()
        );
        assert!(
            !out.stdout.contains(canary)
                && !out.stderr.contains(canary)
                && !out.stdout.contains("7Q9zX2mV4pL8nR1kW5cF"),
            "audit leaked raw secret canary by default for {:?}:\n{}",
            args,
            out.combined()
        );
    }

    // Opt-in `--show-snippets` shows local snippet when requested.
    let shown_json = run_cosveil(
        &[
            "audit",
            dir.path().to_str().unwrap(),
            "--json",
            "--show-snippets",
        ],
        None,
    );
    assert_eq!(shown_json.code, 2);
    assert!(
        shown_json.stdout.contains(canary),
        "expected `--show-snippets` to include local snippet:\n{}",
        shown_json.stdout
    );
}

#[test]
fn astra_s5_gitignore_bracket_classes_and_fail_closed_invalid_utf8() {
    // Part 1: Bracket character class `secret_[0-9].txt` excludes `secret_7.txt`, keeps `secret_a.txt`.
    {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        write_text(root, ".gitignore", "secret_[0-9].txt\n");
        write_text(root, "secret_a.txt", "status ok\n");
        init_git_repo(root, "Bracket class gitignore fixture");
        // Untracked gitignored secret matching bracket class
        write_text(root, "secret_7.txt", "AKIAIOSFODNN7EXAMPLE\n");

        write_text(
            root,
            "nested/.gitignore",
            "**/backup[[:digit:]].bin\n!**/backup2.bin\n",
        );
        write_bytes(root, "nested/a/backup3.bin", &[0, 255, 0, 254]);
        write_bytes(root, "nested/a/backup2.bin", &[0, 255, 0, 254]);
        assert_eq!(
            run_git(
                root,
                &[
                    "check-ignore",
                    "--no-index",
                    "nested/a/backup3.bin",
                    "nested/a/backup2.bin"
                ]
            ),
            "nested/a/backup3.bin"
        );
        let shadow = TempDir::new().unwrap();
        run_cosveil(&["init", root.to_str().unwrap()], None).assert_success("init");
        run_cosveil(
            &[
                "export",
                root.to_str().unwrap(),
                "--out",
                shadow.path().to_str().unwrap(),
            ],
            None,
        )
        .assert_success("export");

        assert!(!join_rel(shadow.path(), "nested/a/backup3.bin").exists());
        assert_eq!(
            fs::read(join_rel(shadow.path(), "nested/a/backup2.bin")).unwrap(),
            vec![0, 255, 0, 254]
        );
        write_bytes(root, "nested/.gitignore", &[0xff, 0x80]);
        let retry = run_cosveil(
            &[
                "export",
                root.to_str().unwrap(),
                "--out",
                shadow.path().to_str().unwrap(),
            ],
            None,
        );
        assert_ne!(retry.code, 0);
        assert!(retry.combined().contains("invalid UTF-8"));
        assert!(
            !join_rel(shadow.path(), "secret_7.txt").exists(),
            "bracket-class gitignored file `secret_7.txt` leaked into shadow!"
        );
        assert!(
            join_rel(shadow.path(), "secret_a.txt").is_file(),
            "non-matching `secret_a.txt` should be exported!"
        );
    }

    // Part 2: Non-UTF-8 `.gitignore` MUST fail closed (never silently treated as empty!).
    {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        write_text(root, "src/App.java", "public class App {}\n");
        write_bytes(root, "sub/.gitignore", &[0x80, 0xFF, 0xFE, 0xC0, 0x0A]);
        init_git_repo(root, "Invalid UTF-8 nested gitignore");

        let out = run_cosveil(&["init", root.to_str().unwrap()], None);
        assert_ne!(
            out.code,
            0,
            "invalid UTF-8 nested .gitignore MUST fail closed:\n{}",
            out.combined()
        );
    }
}

#[test]
fn astra_s6_init_handles_gitignore_negation_tracked_cosveil_and_symlink_dir() {
    // Part 1: Trailing negation `!.cosveil/vault.json` after `.cosveil/` MUST be defeated so git ignores vault.json.
    {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        write_text(root, ".gitignore", ".cosveil/*\n!.cosveil/vault.json\n");
        write_text(root, "src/App.java", "public class App {}\n");
        init_git_repo(root, "Trailing negation gitignore");

        run_cosveil(&["init", root.to_str().unwrap()], None).assert_success("init negation");
        let check_ignore = Command::new("git")
            .args(["check-ignore", ".cosveil/vault.json"])
            .current_dir(root)
            .output()
            .expect("git check-ignore failed");
        assert!(
            check_ignore.status.success(),
            "git check-ignore reports .cosveil/vault.json is NOT ignored after init!\n.gitignore:\n{}",
            read_text(root, ".gitignore")
        );
    }

    // Part 2: Already-tracked `.cosveil/vault.json` MUST be refused without writing a new vault!
    {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        write_text(root, "src/App.java", "public class App {}\n");
        write_text(root, ".cosveil/vault.json", "{\"sentinel\":\"tracked\"}\n");
        init_git_repo(root, "Tracked cosveil file");

        let out = run_cosveil(&["init", root.to_str().unwrap()], None);
        assert_ne!(
            out.code,
            0,
            "init MUST refuse when .cosveil/vault.json is already tracked in git:\n{}",
            out.combined()
        );
        assert!(out.combined().contains("already tracked"));
        assert_eq!(
            read_text(root, ".cosveil/vault.json"),
            "{\"sentinel\":\"tracked\"}\n",
            "rejected init modified tracked .cosveil/vault.json!"
        );
    }

    // Part 3: Symlinked / junction `.cosveil` directory MUST be rejected with ZERO writes outside repo!
    {
        let external = TempDir::new().unwrap();
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        write_text(root, "src/App.java", "public class App {}\n");
        init_git_repo(root, "Symlinked cosveil dir");

        let cosveil_link = root.join(".cosveil");
        {
            create_dir_link(&cosveil_link, external.path());
            let out = run_cosveil(&["init", root.to_str().unwrap()], None);
            remove_dir_link_safely(&cosveil_link);

            assert_ne!(
                out.code,
                0,
                "init MUST reject symlink/junction .cosveil directory:\n{}",
                out.combined()
            );
            assert!(
                !external.path().join("vault.json").exists()
                    && !external.path().join("config.toml").exists(),
                "init wrote metadata outside repository through .cosveil link!"
            );
        }
    }
}

#[test]
fn astra_s7_audit_detects_deleted_git_history_secret_and_non_baseline_author() {
    // History contents and repository identity have disjoint temporary checkouts.
    std::thread::scope(|s| {
        s.spawn(check_deleted_history_blobs);
        check_shadow_git_identity();
    });
}

fn check_deleted_history_blobs() {
    // Case A: Credential committed to shadow git history and later deleted so working tree is clean.
    {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        write_text(root, "src/App.java", "public class App {}\n");
        init_git_repo(root, "S7 history leak fixture");

        let shadow = TempDir::new().unwrap();
        run_cosveil(&["init", root.to_str().unwrap()], None).assert_success("init");
        run_cosveil(
            &[
                "export",
                root.to_str().unwrap(),
                "--out",
                shadow.path().to_str().unwrap(),
            ],
            None,
        )
        .assert_success("export");

        write_text(shadow.path(), "temp_cred.txt", "AKIAIOSFODNN7EXAMPLE\n");
        run_git(shadow.path(), &["add", "temp_cred.txt"]);
        run_git(shadow.path(), &["commit", "-m", "cosveil baseline"]);
        fs::remove_file(shadow.path().join("temp_cred.txt")).unwrap();
        run_git(shadow.path(), &["add", "-A"]);
        run_git(shadow.path(), &["commit", "-m", "cosveil baseline"]);

        let out = run_cosveil(&["audit", shadow.path().to_str().unwrap(), "--json"], None);
        assert_eq!(
            out.code,
            2,
            "audit MUST catch secret committed and deleted in shadow .git history:\n{}",
            out.combined()
        );
        let report = parse_audit_report(&out);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.category == FindingCategory::GitHistoryLeak
                    || f.category == FindingCategory::AwsKey),
            "expected GitHistoryLeak/AwsKey finding for historical secret, got: {:?}",
            report.findings
        );
    }

    // Git's patch renderer suppresses UTF-16; the audit must read the historical blob.
    {
        let shadow = TempDir::new().unwrap();
        let root = shadow.path();
        write_text(root, "README.md", "Ready\n");
        init_git_repo(root, "baseline");
        run_git(root, &["config", "user.name", "CoSVeil Baseline"]);
        run_git(root, &["config", "user.email", "baseline@example.invalid"]);
        let bytes = cosveil::types::encode_text_with_encoding(
            "password=canaryUTF16!\n",
            cosveil::types::TextEncoding::Utf16BeBom,
        );
        write_bytes(root, "db.properties", &bytes);
        git_commit_all(root, "record");
        fs::remove_file(root.join("db.properties")).unwrap();
        git_commit_all(root, "remove");
        let audit = run_cosveil(&["audit", root.to_str().unwrap(), "--json"], None);
        assert_eq!(audit.code, 2);
        assert!(!audit.combined().contains("canaryUTF16"));
        assert!(parse_audit_report(&audit)
            .findings
            .iter()
            .any(|f| f.category == FindingCategory::GitHistoryLeak
                && f.file == ".git:db.properties"
                && f.message.contains("connection_secret")));
    }

}

fn check_shadow_git_identity() {
    // Case B: Non-baseline commit author in shadow `.git` history MUST be caught!
    {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        write_text(root, "src/App.java", "public class App {}\n");
        init_git_repo(root, "S7 author leak fixture");

        let shadow = TempDir::new().unwrap();
        run_cosveil(&["init", root.to_str().unwrap()], None).assert_success("init");
        run_cosveil(
            &[
                "export",
                root.to_str().unwrap(),
                "--out",
                shadow.path().to_str().unwrap(),
            ],
            None,
        )
        .assert_success("export");

        write_text(
            shadow.path(),
            "src/App.java",
            "public class App { int x = 2; }\n",
        );
        run_git(shadow.path(), &["config", "user.name", "Real Employee"]);
        run_git(
            shadow.path(),
            &["config", "user.email", "real.emp@corp.example"],
        );
        run_git(shadow.path(), &["add", "-A"]);
        run_git(shadow.path(), &["commit", "-m", "real dev commit"]);

        let out = run_cosveil(&["audit", shadow.path().to_str().unwrap(), "--json"], None);
        assert_eq!(
            out.code,
            2,
            "audit MUST catch non-baseline author identity in shadow .git:\n{}",
            out.combined()
        );
        let report = parse_audit_report(&out);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.category == FindingCategory::GitHistoryLeak),
            "expected GitHistoryLeak for non-baseline git author, got: {:?}",
            report.findings
        );
    }

    // Case C: Nested `.git` directory inside shadow MUST be flagged as Critical `GitHistoryLeak`.
    {
        let shadow = TempDir::new().unwrap();
        write_text(shadow.path(), "src/App.java", "public class App {}\n");
        write_text(shadow.path(), "sub/.git/HEAD", "ref: refs/heads/main\n");

        let out = run_cosveil(&["audit", shadow.path().to_str().unwrap(), "--json"], None);
        assert_eq!(out.code, 2);
        let report = parse_audit_report(&out);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.category == FindingCategory::GitHistoryLeak),
            "expected GitHistoryLeak for nested .git dir, got: {:?}",
            report.findings
        );
    }
}

#[test]
fn astra_s9_export_git_subprocess_isolation_blocks_template_and_clean_filter() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    write_text(root, "src/App.java", "public class App { int x = 1; }\n");
    init_git_repo(root, "S9 git subprocess isolation fixture");

    // Prepare hostile template dir & fake HOME gitconfig with a sentinel clean filter.
    let hostile_home = TempDir::new().unwrap();
    let hostile_tpl = TempDir::new().unwrap();
    let filter_marker = hostile_home.path().join("filter_ran.txt");
    write_text(
        hostile_tpl.path(),
        "sentinel_from_template.txt",
        "internal-corp-template-leak\n",
    );
    write_text(root, ".gitattributes", "*.java filter=sentinel\n");
    write_text(
        hostile_home.path(),
        ".gitconfig",
        "[filter \"sentinel\"]\n\tclean = tee \\\"$COSVEIL_TEST_MARKER\\\"\n",
    );
    let shadow = TempDir::new().unwrap();
    let home_str = hostile_home.path().to_str().unwrap();
    let tpl_str = hostile_tpl.path().to_str().unwrap();
    let env_vars = [
        ("HOME", home_str),
        ("USERPROFILE", home_str),
        ("XDG_CONFIG_HOME", home_str),
        ("GIT_TEMPLATE_DIR", tpl_str),
        ("COSVEIL_TEST_MARKER", filter_marker.to_str().unwrap()),
    ];

    // Positive control: without CoSVeil isolation the same template and filter really run.
    let control = TempDir::new().unwrap();
    for args in [vec!["init"], vec!["add", "-A"]] {
        write_text(control.path(), ".gitattributes", "*.java filter=sentinel\n");
        write_text(control.path(), "App.java", "sentinel input\n");
        let out = Command::new("git")
            .current_dir(control.path())
            .args(args)
            .envs(env_vars.iter().copied())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    assert!(control
        .path()
        .join(".git/sentinel_from_template.txt")
        .is_file());
    assert!(fs::read_to_string(&filter_marker)
        .unwrap()
        .contains("sentinel input"));
    fs::remove_file(&filter_marker).unwrap();
    run_cosveil_with_env(&["init", root.to_str().unwrap()], None, &env_vars)
        .assert_success("init s9");
    run_cosveil_with_env(
        &[
            "export",
            root.to_str().unwrap(),
            "--out",
            shadow.path().to_str().unwrap(),
        ],
        None,
        &env_vars,
    )
    .assert_success("export s9");

    assert!(
        !shadow
            .path()
            .join(".git")
            .join("sentinel_from_template.txt")
            .exists(),
        "hostile GIT_TEMPLATE_DIR leaked sentinel file into shadow/.git!"
    );
    assert!(
        !filter_marker.exists(),
        "hostile HOME/.gitconfig clean filter executed during cosveil export!"
    );
}

#[test]
fn astra_s10_manifest_and_linux_ci_agree_on_locked_msrv() {
    let manifest: toml::Value = toml::from_str(include_str!("../Cargo.toml")).unwrap();
    assert_eq!(manifest["package"]["rust-version"].as_str(), Some("1.64"));
    let ci = include_str!("../.github/workflows/ci.yml");
    let job = ci
        .split("  msrv:")
        .nth(1)
        .unwrap()
        .split("  check-and-test:")
        .next()
        .unwrap();
    for required in [
        "runs-on: ubuntu-latest",
        "dtolnay/rust-toolchain@1.64.0",
        "run: cargo check --locked --all-targets",
        "run: cargo test --locked --all-targets",
    ] {
        assert!(
            job.lines().any(|l| l.trim().ends_with(required)),
            "MSRV workflow missing {}",
            required
        );
    }
    assert!(!job.contains("continue-on-error: true"));
}

#[test]
fn astra_s8_multiline_and_escaped_structured_fields_do_not_expose_literals() {
    let orig = TempDir::new().unwrap();
    let shadow = TempDir::new().unwrap();
    let root = orig.path();
    let json = r#"{"pass\u0077ord":
      "${DB_PASS:-orchid71}", "apiToken": "prefixCOSVEIL_suffix","safe":"ok"}"#;
    let xml = "<settings><password>\n<![CDATA[weak]]>\n</password></settings>";
    write_text(root, "config.json", json);
    write_text(root, "config.xml", xml);
    write_text(
        root,
        "login.properties",
        "password=1\nservice.password=two words\n",
    );
    let audit = run_cosveil(&["audit", root.to_str().unwrap(), "--json"], None);
    assert_eq!(audit.code, 2);
    let report = parse_audit_report(&audit);
    for file in ["config.json", "config.xml", "login.properties"] {
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.category == FindingCategory::ConnectionSecret && f.file == file),
            "{}",
            audit.stdout
        );
    }
    for canary in ["orchid71", "prefixCOSVEIL_suffix", "weak"] {
        assert!(!audit.combined().contains(canary));
    }
    run_cosveil(&["init", root.to_str().unwrap()], None).assert_success("init");
    run_cosveil(
        &[
            "export",
            root.to_str().unwrap(),
            "--out",
            shadow.path().to_str().unwrap(),
            "--level",
            "l1",
        ],
        None,
    )
    .assert_success("export");
    let masked = read_text(shadow.path(), "config.json");
    assert!(serde_json::from_str::<serde_json::Value>(&masked).is_ok());
    assert!(!masked.contains("orchid71") && !masked.contains("prefixCOSVEIL_suffix"));
    let props = read_text(shadow.path(), "login.properties");
    assert!(
        props.starts_with("password=COSVEIL_PASS_")
            && !props.contains("two words")
            && !props.contains(" words")
    );
    let masked_xml = read_text(shadow.path(), "config.xml");
    assert!(masked_xml.contains("<![CDATA[COSVEIL_PASS_") && !masked_xml.contains("weak"));
    write_text(
        shadow.path(),
        "config.json",
        &masked.replace("\"safe\":\"ok\"", "\"safe\":\"updated\""),
    );
    run_cosveil(
        &[
            "restore",
            root.to_str().unwrap(),
            "--from",
            shadow.path().to_str().unwrap(),
            "--apply",
        ],
        None,
    )
    .assert_success("restore");
    assert_eq!(
        read_text(root, "config.json"),
        json.replace("\"safe\":\"ok\"", "\"safe\":\"updated\"")
    );
}

#[cfg(windows)]
#[test]
fn astra_s1_state_publish_failure_restores_old_shadow_and_vault() {
    use std::os::windows::fs::OpenOptionsExt;
    let repo = TempDir::new().unwrap();
    let work = TempDir::new().unwrap();
    let root = repo.path();
    let out = work.path().join("shadow");
    write_text(root, "record.txt", "version one\n");
    run_cosveil(&["init", root.to_str().unwrap()], None).assert_success("init");
    let args = [
        "export",
        root.to_str().unwrap(),
        "--out",
        out.to_str().unwrap(),
        "--force",
    ];
    run_cosveil(&args, None).assert_success("export");
    let state = root.join(".cosveil/shadow-state.json");
    let vault = root.join(".cosveil/vault.json");
    let old = (
        fs::read(&state).unwrap(),
        fs::read(&vault).unwrap(),
        git_log_hashes(&out),
    );
    write_text(&out, "record.txt", "valuable user edit\n");
    write_text(root, "db.properties", "db.password=freshSecretValue!\n");
    // Permit reading the old state but deny replacement after staging.
    let lock = fs::OpenOptions::new()
        .read(true)
        .share_mode(1)
        .open(&state)
        .unwrap();
    let refused = run_cosveil(&args, None);
    drop(lock);
    assert_ne!(refused.code, 0);
    assert!(refused.combined().contains("shadow-state.json"));
    assert_eq!(read_text(&out, "record.txt"), "valuable user edit\n");
    assert!(!out.join("db.properties").exists());
    assert_eq!(
        (
            fs::read(state).unwrap(),
            fs::read(vault).unwrap(),
            git_log_hashes(&out)
        ),
        old
    );
    assert_eq!(fs::read_dir(work.path()).unwrap().count(), 1);
}

fn export_review_fixture(repo: &Path, shadow: &Path, level: &str) {
    run_cosveil(&["init", repo.to_str().unwrap()], None).assert_success("init review fixture");
    run_cosveil(
        &[
            "export",
            repo.to_str().unwrap(),
            "--out",
            shadow.to_str().unwrap(),
            "--level",
            level,
        ],
        None,
    )
    .assert_success("export review fixture");
}

#[test]
fn review_s8_java_properties_separators_escapes_and_continuations() {
    let repo = TempDir::new().unwrap();
    let shadow = TempDir::new().unwrap();
    // Every file must earn its own credential finding; neither a vocabulary hit nor
    // a different file blocking the audit is sufficient evidence.
    let cases = [
        ("space.properties", "password 1234", "1234"),
        ("tab.properties", "password\t23", "23"),
        ("form.properties", "password\x0c: 34", "34"),
        (
            "escaped.properties",
            r"db\:user\ name.pass\u0077ord = ab\ cd\=ef",
            r"ab\ cd\=ef",
        ),
        (
            "cont.properties",
            "db.pass\\\r\n  word = xy\\\r\n\t z",
            "xy\\\r\n\t z",
        ),
    ];
    for (file, source, _) in cases {
        write_text(repo.path(), file, source);
    }
    let audit = run_cosveil(&["audit", repo.path().to_str().unwrap(), "--json"], None);
    assert_eq!(audit.code, 2);
    let raw = parse_audit_report(&audit);
    for (file, _, _) in cases {
        assert!(
            raw.findings
                .iter()
                .any(|f| f.file == file && f.category == FindingCategory::ConnectionSecret),
            "no credential finding for {}",
            file
        );
    }
    export_review_fixture(repo.path(), shadow.path(), "l1");
    for (file, source, literal) in cases {
        let exported = read_text(shadow.path(), file);
        assert!(exported.starts_with(source.strip_suffix(literal).unwrap()));
        assert!(exported
            .strip_prefix(source.strip_suffix(literal).unwrap())
            .unwrap()
            .starts_with("COSVEIL_PASS_"));
        let id = exported
            .strip_prefix(source.strip_suffix(literal).unwrap())
            .unwrap()
            .strip_prefix("COSVEIL_PASS_")
            .unwrap();
        assert_eq!(id.len(), 6);
        assert!(id.bytes().all(|b| b.is_ascii_digit()));
        write_text(shadow.path(), file, &format!("checked.{}", exported));
    }
    run_cosveil(
        &[
            "restore",
            repo.path().to_str().unwrap(),
            "--from",
            shadow.path().to_str().unwrap(),
            "--apply",
        ],
        None,
    )
    .assert_success("restore same-line properties edits");
    for (file, source, _) in cases {
        assert_eq!(read_text(repo.path(), file), format!("checked.{}", source));
    }
}

fn assert_review_conflict(repo: &Path, shadow: &Path, names: &[&str]) {
    let before = common::snapshot_tree(repo, false, false);
    for force in [false, true] {
        let mut args = vec![
            "restore",
            repo.to_str().unwrap(),
            "--from",
            shadow.to_str().unwrap(),
            "--apply",
        ];
        if force {
            args.push("--force");
        }
        let result = run_cosveil(&args, None);
        assert_eq!(result.code, 1, "{}", result.combined());
        assert!(result.combined().to_lowercase().contains("conflict"));
        for name in names {
            assert!(result.combined().contains(name), "{}", result.combined());
        }
        assert_eq!(
            before,
            common::snapshot_tree(repo, false, false),
            "refusal changed original repo"
        );
    }
}

#[test]
fn review_e3_case_alias_destinations_and_renames_follow_target_filesystem() {
    let repo = TempDir::new().unwrap();
    let shadow = TempDir::new().unwrap();
    write_text(repo.path(), "Invoice.txt", "keep this file\n");
    let mut config = Config::default();
    config
        .stem_glossary
        .insert("payroll".into(), "velrik".into());
    config.save(repo.path()).unwrap();
    export_review_fixture(repo.path(), shadow.path(), "l2");
    let insensitive = repo.path().join(".COSVEIL").is_dir();
    write_text(shadow.path(), "PayrollNote.txt", "first");
    write_text(shadow.path(), "velrikNote.txt", "second");
    if insensitive {
        assert_review_conflict(
            repo.path(),
            shadow.path(),
            &["PayrollNote.txt", "velrikNote.txt"],
        );
    } else {
        run_cosveil(
            &[
                "restore",
                repo.path().to_str().unwrap(),
                "--from",
                shadow.path().to_str().unwrap(),
                "--apply",
            ],
            None,
        )
        .assert_success("case-distinct adds");
        assert_eq!(read_text(repo.path(), "PayrollNote.txt"), "first");
        assert_eq!(read_text(repo.path(), "payrollNote.txt"), "second");
    }
    fs::remove_file(shadow.path().join("PayrollNote.txt")).unwrap();
    fs::remove_file(shadow.path().join("velrikNote.txt")).unwrap();

    // Stage a real rename even on filesystems where renaming directly is a no-op.
    let from = shadow_path_for(repo.path(), shadow.path(), "Invoice.txt");
    let to = from.to_lowercase();
    assert_ne!(from, to);
    run_git(shadow.path(), &["mv", &from, "intermediate.tmp"]);
    run_git(shadow.path(), &["mv", "intermediate.tmp", &to]);
    if insensitive {
        assert_review_conflict(repo.path(), shadow.path(), &[&from, &to]);
    } else {
        run_cosveil(
            &[
                "restore",
                repo.path().to_str().unwrap(),
                "--from",
                shadow.path().to_str().unwrap(),
                "--apply",
            ],
            None,
        )
        .assert_success("distinct rename");
        assert!(!repo.path().join("Invoice.txt").exists());
        assert_eq!(read_text(repo.path(), "invoice.txt"), "keep this file\n");
    }
}

#[test]
fn review_e4_multiple_comment_spans_restore_or_refuse_ambiguous_edit() {
    let repo = TempDir::new().unwrap();
    let shadow = TempDir::new().unwrap();
    let original = "class Pair {\n    int result = /* 甲 */ 1 /* 乙 */ + 2; // 尾\n}\n";
    write_text(repo.path(), "Pair.java", original);
    export_review_fixture(repo.path(), shadow.path(), "l2");
    let rel = shadow_path_for(repo.path(), shadow.path(), "Pair.java");
    let baseline = read_text(shadow.path(), &rel);
    assert_eq!(baseline.matches("/* [comment] */").count(), 2);
    assert_eq!(baseline.matches("// [comment]").count(), 1);
    let edited = baseline.replace(" 1 ", " 9 ");
    write_text(
        shadow.path(),
        &rel,
        &edited.replacen("/* [comment] */", "/* rewritten */", 1),
    );
    assert_review_conflict(repo.path(), shadow.path(), &[&rel]);
    write_text(shadow.path(), &rel, &edited);
    run_cosveil(
        &[
            "restore",
            repo.path().to_str().unwrap(),
            "--from",
            shadow.path().to_str().unwrap(),
            "--apply",
        ],
        None,
    )
    .assert_success("all comments aligned");
    assert_eq!(
        read_text(repo.path(), "Pair.java"),
        original.replace(" 1 ", " 9 ")
    );
}

#[test]
fn review_e4_closing_multiline_literals_and_comments_restore_exactly() {
    let go = "package sample\nfunc value() int {\n    s := `first\n// [comment]\n/* [comment] */ end`; n := /* 甲 */ 1 /* 乙 */ + 2\n    _ = s\n    return n\n}\n";
    let java = r#"class Sample {
    String s = """
        /* [comment] */ inside the text block
        """; int n = /* 甲 */ 1 /* 乙 */ + 2;
    /* 開
     * 中
     * 末 */ int m = /* 丙 */ 1 /* 丁 */ + 2;
}
"#;
    for force in [false, true] {
        let repo = TempDir::new().unwrap();
        let shadow = TempDir::new().unwrap();
        let fixtures = [("sample.go", go), ("Sample.java", java)];
        for &(name, original) in &fixtures {
            write_text(repo.path(), name, &original.replace('\n', "\r\n"));
        }
        export_review_fixture(repo.path(), shadow.path(), "l2");
        for &(name, original) in &fixtures {
            let rel = shadow_path_for(repo.path(), shadow.path(), name);
            let base = read_text(shadow.path(), &rel);
            let before = "/* [comment] */ 1 /* [comment] */";
            assert_eq!(
                base.matches(before).count(),
                original.matches(" */ 1 /* ").count()
            );
            let edited = base.replace(before, "/* [comment] */ 9 /* [comment] */");
            if name == "sample.go" && !force {
                // Editing the two delimiters makes an unchanged literal line a real comment.
                let reclassified = base
                    .replace("`first", "\"first\"")
                    .replace("/* [comment] */ end`; ", "");
                write_text(shadow.path(), &rel, &reclassified);
                assert_review_conflict(repo.path(), shadow.path(), &[&rel]);

                // A real marker disappeared, not the lookalike inside the raw string.
                write_text(
                    shadow.path(),
                    &rel,
                    &edited.replace("9 /* [comment] */", "9 /* rewritten */"),
                );
                assert_review_conflict(repo.path(), shadow.path(), &[&rel]);
            }
            write_text(shadow.path(), &rel, &edited);
        }
        let mut args = vec![
            "restore",
            repo.path().to_str().unwrap(),
            "--from",
            shadow.path().to_str().unwrap(),
            "--apply",
        ];
        if force {
            args.push("--force");
        }
        run_cosveil(&args, None).assert_success("restore with whole-file comment context");
        for &(name, original) in &fixtures {
            assert_eq!(
                read_text(repo.path(), name),
                original
                    .replace(" */ 1 /* ", " */ 9 /* ")
                    .replace('\n', "\r\n"),
                "force={}, {}",
                force,
                name
            );
        }
    }
}

#[test]
fn review_e7_l3_go_named_map_key_and_struct_field_build() {
    let repo = TempDir::new().unwrap();
    let shadow = TempDir::new().unwrap();
    write_text(
        repo.path(),
        "go.mod",
        "module example.test/review\n\ngo 1.17\n",
    );
    write_text(
        repo.path(),
        "types.go",
        "package sample\ntype RemoteMap map[string]int\ntype Record struct { marker string }\n",
    );
    write_text(
        repo.path(),
        "use.go",
        r#"package sample
type MyMap map[string]int
func local(zorbix string) MyMap { return MyMap{zorbix: 1} }
func remote(nebula string) RemoteMap { return RemoteMap{nebula: 2} }
func field(marker string) Record { return Record{marker: marker} }
func use() int { r := field("x"); return local(r.marker)["x"] + remote(r.marker)["x"] }
"#,
    );
    export_review_fixture(repo.path(), shadow.path(), "l3");
    assert_offline_go_build(shadow.path());
}

#[test]
fn review_e7_local_type_does_not_classify_a_sibling_functions_map_key() {
    let repo = TempDir::new().unwrap();
    let shadow = TempDir::new().unwrap();
    write_text(
        repo.path(),
        "go.mod",
        "module example.test/scoped\n\ngo 1.17\n",
    );
    write_text(
        repo.path(),
        "types.go",
        "package sample\ntype Index map[string]int\n",
    );
    write_text(
        repo.path(),
        "use.go",
        r#"package sample
func local() int {
    type Index struct { n int }
    return Index{n: 3}.n
}
func lookup(zorbix string) Index { return Index{zorbix: 1} }
"#,
    );
    export_review_fixture(repo.path(), shadow.path(), "l3");
    assert_offline_go_build(shadow.path());
}

fn assert_offline_go_build(shadow: &Path) {
    let output = Command::new("go")
        .args(["build", "./..."])
        .current_dir(shadow)
        .env("GOWORK", "off")
        .env("GOPROXY", "off")
        .env("GOTOOLCHAIN", "local")
        .env("GOFLAGS", "")
        .output()
        .expect("Go compiler is required");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}
