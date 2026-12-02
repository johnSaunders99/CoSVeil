mod common;

use common::fixtures::{build_go_enterprise_repo, build_java_enterprise_repo};
use common::{
    git_commit_all, join_rel, load_vault, pascal, read_text, require_stem, run_cosveil,
    shadow_path_for, snapshot_hashes, write_text,
};
use std::fs;
use tempfile::TempDir;

#[test]
fn t3_5_restore_file_rename_and_deletion() {
    let repo = build_java_enterprise_repo();
    // Add two helper files so we can rename one and delete the other in shadow.
    write_text(
        repo.path(),
        "src/main/java/com/acme/payroll/util/PayrollLegacyHelper.java",
        "package com.acme.payroll.util;\n\npublic class PayrollLegacyHelper {}\n",
    );
    write_text(
        repo.path(),
        "src/main/java/com/acme/payroll/util/PayrollFormatUtil.java",
        "package com.acme.payroll.util;\n\npublic class PayrollFormatUtil {\n    public static String fmt(String s) { return s; }\n}\n",
    );
    git_commit_all(repo.path(), "Add helper files for delete/rename test");

    let shadow = TempDir::new().unwrap();
    run_cosveil(&["init", repo.path().to_str().unwrap()], None).assert_success("init");
    run_cosveil(
        &[
            "export",
            repo.path().to_str().unwrap(),
            "--out",
            shadow.path().to_str().unwrap(),
        ],
        None,
    )
    .assert_success("export");

    let vault = load_vault(repo.path());
    let acme_fake = require_stem(&vault, "acme");
    let payroll_fake = require_stem(&vault, "payroll");
    let payroll_pascal = pascal(&payroll_fake);

    // Delete PayrollLegacyHelper in shadow.
    let legacy_shadow = shadow_path_for(
        repo.path(),
        shadow.path(),
        "src/main/java/com/acme/payroll/util/PayrollLegacyHelper.java",
    );
    fs::remove_file(join_rel(shadow.path(), &legacy_shadow)).unwrap();

    // Rename PayrollFormatUtil -> PayrollTextFormatter in shadow.
    let fmt_shadow = shadow_path_for(
        repo.path(),
        shadow.path(),
        "src/main/java/com/acme/payroll/util/PayrollFormatUtil.java",
    );
    let renamed_shadow = format!(
        "src/main/java/com/{}/{}/util/{}TextFormatter.java",
        acme_fake, payroll_fake, payroll_pascal
    );
    let renamed_body = format!(
        "package com.{}.{}.util;\n\npublic class {}TextFormatter {{\n    public static String fmt(String s) {{ return s.trim(); }}\n}}\n",
        acme_fake, payroll_fake, payroll_pascal
    );
    fs::remove_file(join_rel(shadow.path(), &fmt_shadow)).unwrap();
    write_text(shadow.path(), &renamed_shadow, &renamed_body);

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
    .assert_success("restore rename+delete");

    assert!(
        !join_rel(
            repo.path(),
            "src/main/java/com/acme/payroll/util/PayrollLegacyHelper.java"
        )
        .exists(),
        "deleted shadow file should be removed from original repo"
    );
    assert!(
        !join_rel(
            repo.path(),
            "src/main/java/com/acme/payroll/util/PayrollFormatUtil.java"
        )
        .exists(),
        "old path of renamed file should be removed from original repo"
    );
    let new_orig = "src/main/java/com/acme/payroll/util/PayrollTextFormatter.java";
    assert!(
        join_rel(repo.path(), new_orig).is_file(),
        "renamed file should exist at '{}'",
        new_orig
    );
    let restored_body = read_text(repo.path(), new_orig);
    assert!(
        restored_body.contains("public class PayrollTextFormatter")
            && restored_body.contains("return s.trim();"),
        "renamed file content did not reverse-map cleanly:\n{}",
        restored_body
    );
}

#[test]
fn t3_6_restore_committed_vs_uncommitted_shadow_edits() {
    for commit_in_shadow in [false, true] {
        let repo = build_go_enterprise_repo();
        let shadow = TempDir::new().unwrap();

        run_cosveil(&["init", repo.path().to_str().unwrap()], None).assert_success("init");
        run_cosveil(
            &[
                "export",
                repo.path().to_str().unwrap(),
                "--out",
                shadow.path().to_str().unwrap(),
            ],
            None,
        )
        .assert_success("export");

        let vault = load_vault(repo.path());
        let payroll_fake = require_stem(&vault, "payroll");
        let ledger_shadow =
            shadow_path_for(repo.path(), shadow.path(), "internal/payroll/ledger.go");
        let updated = read_text(shadow.path(), &ledger_shadow).replacen(
            "return errors.New(\"missing context\")",
            "return errors.New(\"context must not be nil\")",
            1,
        );
        write_text(shadow.path(), &ledger_shadow, &updated);
        write_text(
            shadow.path(),
            &format!("internal/{}/{}_extra.go", payroll_fake, payroll_fake),
            &format!(
                "package {}\n\nfunc {}ExtraFlag() bool {{ return true }}\n",
                payroll_fake,
                pascal(&payroll_fake)
            ),
        );

        if commit_in_shadow {
            git_commit_all(shadow.path(), "AI agent commit in shadow repo");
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
        .assert_success(&format!("restore (committed={})", commit_in_shadow));

        let restored = read_text(repo.path(), "internal/payroll/ledger.go");
        assert!(
            restored.contains("context must not be nil"),
            "restore missed edit when commit_in_shadow={}",
            commit_in_shadow
        );
        let extra = read_text(repo.path(), "internal/payroll/payroll_extra.go");
        assert!(
            extra.contains("func PayrollExtraFlag() bool"),
            "restore missed added file when commit_in_shadow={}",
            commit_in_shadow
        );
    }
}

#[test]
fn t3_8_dry_run_default_and_explicit_zero_mutation() {
    let repo = build_java_enterprise_repo();
    let shadow = TempDir::new().unwrap();

    run_cosveil(&["init", repo.path().to_str().unwrap()], None).assert_success("init");
    run_cosveil(
        &[
            "export",
            repo.path().to_str().unwrap(),
            "--out",
            shadow.path().to_str().unwrap(),
        ],
        None,
    )
    .assert_success("export");

    let svc_shadow = shadow_path_for(
        repo.path(),
        shadow.path(),
        "src/main/java/com/acme/payroll/service/PayrollService.java",
    );
    let edited = read_text(shadow.path(), &svc_shadow).replacen(
        "\"salary inputs must not be null\"",
        "\"salary arguments must not be null\"",
        1,
    );
    write_text(shadow.path(), &svc_shadow, &edited);

    let snapshot_before = snapshot_hashes(repo.path());

    // Default (no --apply)
    run_cosveil(
        &[
            "restore",
            repo.path().to_str().unwrap(),
            "--from",
            shadow.path().to_str().unwrap(),
        ],
        None,
    )
    .assert_success("default dry-run");
    assert_eq!(snapshot_before, snapshot_hashes(repo.path()));

    // Explicit --dry-run
    run_cosveil(
        &[
            "restore",
            repo.path().to_str().unwrap(),
            "--from",
            shadow.path().to_str().unwrap(),
            "--dry-run",
        ],
        None,
    )
    .assert_success("explicit dry-run");
    assert_eq!(snapshot_before, snapshot_hashes(repo.path()));
}

#[test]
fn t3_9_conflict_detection_when_original_modified_since_export() {
    let repo = build_java_enterprise_repo();
    let shadow = TempDir::new().unwrap();

    run_cosveil(&["init", repo.path().to_str().unwrap()], None).assert_success("init");
    run_cosveil(
        &[
            "export",
            repo.path().to_str().unwrap(),
            "--out",
            shadow.path().to_str().unwrap(),
        ],
        None,
    )
    .assert_success("export");

    // 1. User modifies PayrollService.java locally in original repo AFTER export.
    let orig_svc_path = "src/main/java/com/acme/payroll/service/PayrollService.java";
    let local_marker = "// LOCAL USER EDIT AFTER EXPORT — MUST NOT BE OVERWRITTEN";
    let local_edited = format!("{}\n{}", local_marker, read_text(repo.path(), orig_svc_path));
    write_text(repo.path(), orig_svc_path, &local_edited);

    // 2. AI modifies BOTH PayrollService.java (conflicting) AND application.yml (non-conflicting) in shadow.
    let vault = load_vault(repo.path());
    let salary_fake = vault
        .stems
        .get_forward("salary")
        .unwrap_or("salary")
        .to_string();
    let withholding_fake = vault
        .stems
        .get_forward("withholding")
        .unwrap_or("withholding")
        .to_string();
    let old_expr = format!(
        "return gross{}.subtract(tax{});",
        pascal(&salary_fake),
        pascal(&withholding_fake)
    );
    let new_expr = format!(
        "return gross{}.subtract(tax{}).max(BigDecimal.ZERO);",
        pascal(&salary_fake),
        pascal(&withholding_fake)
    );
    let svc_shadow = shadow_path_for(repo.path(), shadow.path(), orig_svc_path);
    let svc_shadow_text = read_text(shadow.path(), &svc_shadow);
    assert!(
        svc_shadow_text.contains(&old_expr),
        "expected '{}' in shadow service:\n{}",
        old_expr,
        svc_shadow_text
    );
    let ai_svc = svc_shadow_text.replacen(&old_expr, &new_expr, 1);
    write_text(shadow.path(), &svc_shadow, &ai_svc);

    let yml_shadow = shadow_path_for(repo.path(), shadow.path(), "src/main/resources/application.yml");
    let mut ai_yml = read_text(shadow.path(), &yml_shadow);
    ai_yml.push_str("    conflict-atomicity-marker: true\n");
    write_text(shadow.path(), &yml_shadow, &ai_yml);

    let hashes_before_conflict = snapshot_hashes(repo.path());

    // 3. Running restore --apply MUST fail with non-zero exit code and touch ZERO files.
    let out = run_cosveil(
        &[
            "restore",
            repo.path().to_str().unwrap(),
            "--from",
            shadow.path().to_str().unwrap(),
            "--apply",
        ],
        None,
    );
    assert_ne!(
        out.code,
        0,
        "expected restore --apply to reject conflict with non-zero exit:\n{}",
        out.combined()
    );
    let combined_lower = out.combined().to_ascii_lowercase();
    assert!(
        combined_lower.contains("conflict") || combined_lower.contains("payrollservice"),
        "conflict error message should mention conflict or conflicting file:\n{}",
        out.combined()
    );

    // 4. Local user changes preserved AND non-conflicting file not half-applied!
    assert_eq!(
        hashes_before_conflict,
        snapshot_hashes(repo.path()),
        "conflicting restore must abort atomically without modifying any file!"
    );
    assert!(
        read_text(repo.path(), orig_svc_path).contains(local_marker),
        "user's local edit was lost!"
    );
}

#[test]
fn t3_10_export_levels_l1_l2_l3_semantics_and_restore() {
    // L1: secrets/infra masked, business stems untouched, comments kept.
    {
        let repo = build_java_enterprise_repo();
        let shadow_l1 = TempDir::new().unwrap();
        run_cosveil(&["init", repo.path().to_str().unwrap()], None).assert_success("init L1");
        run_cosveil(
            &[
                "export",
                repo.path().to_str().unwrap(),
                "--out",
                shadow_l1.path().to_str().unwrap(),
                "--level",
                "l1",
            ],
            None,
        )
        .assert_success("export L1");

        let yml = read_text(shadow_l1.path(), "src/main/resources/application.yml");
        assert!(
            !yml.contains("Pr0d#AcMe!P@y9941")
                && !yml.contains("10.24.8.15")
                && !yml.contains("finops-oncall@acme-corp.com")
                && !yml.contains("whsec_7xK9mP2qR5vW8yZ1aB4cD6eF0gH3jL5n"),
            "L1 export leaked sensitive values in application.yml:\n{}",
            yml
        );
        let svc = read_text(
            shadow_l1.path(),
            "src/main/java/com/acme/payroll/service/PayrollService.java",
        );
        assert!(
            svc.contains("public class PayrollService"),
            "L1 export should leave business class names unmapped:\n{}",
            svc
        );
        assert!(
            !svc.contains("sk_live_acme_9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c"),
            "L1 export leaked ERP_SYNC_API_KEY:\n{}",
            svc
        );
    }

    // L3: comments stripped + L3 symbol obfuscation + clean surgical restore preserving untouched original Chinese comments!
    {
        let repo = build_go_enterprise_repo();
        let shadow_l3 = TempDir::new().unwrap();
        run_cosveil(&["init", repo.path().to_str().unwrap()], None).assert_success("init L3");
        run_cosveil(
            &[
                "export",
                repo.path().to_str().unwrap(),
                "--out",
                shadow_l3.path().to_str().unwrap(),
                "--level",
                "l3",
            ],
            None,
        )
        .assert_success("export L3");

        let ledger_shadow =
            shadow_path_for(repo.path(), shadow_l3.path(), "internal/payroll/ledger.go");
        let ledger_l3 = read_text(shadow_l3.path(), &ledger_shadow);
        assert!(
            !ledger_l3.contains("薪酬") && !ledger_l3.contains("校验发薪"),
            "L3 export must strip/redact Chinese comments:\n{}",
            ledger_l3
        );

        // Clean L3 export must also pass `cosveil audit` with exit code 0!
        let audit_l3 = run_cosveil(&["audit", shadow_l3.path().to_str().unwrap()], None);
        assert_eq!(
            audit_l3.code,
            0,
            "clean Go L3 shadow export failed audit:\n{}",
            audit_l3.combined()
        );

        // Make a targeted edit in L3 shadow and verify untouched Chinese comment survives restore!
        let edited_l3 = ledger_l3.replacen(
            "return errors.New(\"missing context\")",
            "return errors.New(\"context required in l3\")",
            1,
        );
        write_text(shadow_l3.path(), &ledger_shadow, &edited_l3);

        run_cosveil(
            &[
                "restore",
                repo.path().to_str().unwrap(),
                "--from",
                shadow_l3.path().to_str().unwrap(),
                "--apply",
            ],
            None,
        )
        .assert_success("restore L3");

        let restored = read_text(repo.path(), "internal/payroll/ledger.go");
        assert!(
            restored.contains("context required in l3"),
            "L3 edit missing after restore:\n{}",
            restored
        );
        assert!(
            restored.contains("// 校验发薪金额并写入子公司台账缓存"),
            "L3 surgical restore damaged untouched Chinese comment in original repo:\n{}",
            restored
        );
    }
}
