mod common;

use common::fixtures::build_java_enterprise_repo;
use common::{
    git_head, git_log_hashes, git_status_porcelain, join_rel, load_vault, pascal, read_text,
    require_stem, run_cosveil, shadow_path_for, snapshot_hashes, write_text,
};
use cosveil::types::sha256_hex;
use tempfile::TempDir;

#[test]
fn e2e_java_full_ai_workflow_and_restore() {
    let repo = build_java_enterprise_repo();
    let shadow = TempDir::new().unwrap();

    // Snapshot original baseline git history and untouched file digest before any CoSVeil ops.
    let orig_head = git_head(repo.path());
    let orig_log = git_log_hashes(repo.path());
    let untouched_path = "src/main/java/com/acme/payroll/util/UntouchedAuditNotes.java";
    let untouched_before = read_text(repo.path(), untouched_path);
    let untouched_sha_before = sha256_hex(untouched_before.as_bytes());

    // 1. Initialize & export shadow workspace (L2 default).
    run_cosveil(&["init", repo.path().to_str().unwrap()], None).assert_success("java init");
    run_cosveil(
        &[
            "export",
            repo.path().to_str().unwrap(),
            "--out",
            shadow.path().to_str().unwrap(),
        ],
        None,
    )
    .assert_success("java export");

    // 2. Clean shadow workspace MUST pass offline privacy audit with exit code 0.
    let audit_out = run_cosveil(&["audit", shadow.path().to_str().unwrap()], None);
    assert_eq!(
        audit_out.code,
        0,
        "clean Java L2 shadow export failed cosveil audit:\n{}",
        audit_out.combined()
    );

    let vault = load_vault(repo.path());
    let acme_fake = require_stem(&vault, "acme");
    let payroll_fake = require_stem(&vault, "payroll");
    let payroll_pascal = pascal(&payroll_fake);
    let payroll_upper = payroll_fake.to_ascii_uppercase();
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
    let gross_var = format!("gross{}", pascal(&salary_fake));
    let tax_var = format!("tax{}", pascal(&withholding_fake));

    // 3. Simulate realistic AI coding edits inside the shadow workspace:
    //    (T3.1) Bug fix in existing service method
    //    (T3.2) Brand-new AI-invented method, constant, and local variable using anonymized stems
    let svc_shadow_rel = shadow_path_for(
        repo.path(),
        shadow.path(),
        "src/main/java/com/acme/payroll/service/PayrollService.java",
    );
    let svc_shadow_src = read_text(shadow.path(), &svc_shadow_rel);
    let old_return = format!("return {}.subtract({});", gross_var, tax_var);
    assert!(
        svc_shadow_src.contains(&old_return),
        "expected compute method line '{}' in shadow service:\n{}",
        old_return,
        svc_shadow_src
    );
    let patched_block = format!(
        "if ({tax}.signum() < 0) {{\n            throw new IllegalArgumentException(\"tax {wh} cannot be negative\");\n        }}\n        return {gross}.subtract({tax});\n    }}\n\n    public static final int MAX_{upper}_RETRY_COUNT = 3;\n\n    public boolean validate{pascal}Batch(List<{pascal}Record> {lower}s) {{\n        Map<String, Integer> {lower}SummaryMap = new HashMap<>();\n        return {lower}s != null && {lower}SummaryMap.isEmpty() && MAX_{upper}_RETRY_COUNT > 0;",
        tax = tax_var,
        wh = withholding_fake,
        gross = gross_var,
        upper = payroll_upper,
        pascal = payroll_pascal,
        lower = payroll_fake,
    );
    let updated_svc = svc_shadow_src.replacen(&old_return, &patched_block, 1);
    write_text(shadow.path(), &svc_shadow_rel, &updated_svc);

    //    (T3.3) Brand-new AI-created Java class & file using anonymized package & stem
    let new_helper_shadow_rel = format!(
        "src/main/java/com/{}/{}/util/{}AuditHelper.java",
        acme_fake, payroll_fake, payroll_pascal
    );
    let new_helper_src = format!(
        "package com.{org}.{dom}.util;\n\npublic final class {dom_p}AuditHelper {{\n    public static boolean isValid{dom_p}Batch(int size) {{\n        return size > 0;\n    }}\n}}\n",
        org = acme_fake,
        dom = payroll_fake,
        dom_p = payroll_pascal
    );
    write_text(shadow.path(), &new_helper_shadow_rel, &new_helper_src);

    //    (T3.4) Synchronized SQL + MyBatis XML + YAML edits using anonymized stems
    let sql_shadow_rel = shadow_path_for(
        repo.path(),
        shadow.path(),
        "src/main/resources/db/migration/V1__init_payroll.sql",
    );
    let mut sql_shadow = read_text(shadow.path(), &sql_shadow_rel);
    sql_shadow.push_str(&format!(
        "\nALTER TABLE t_{dom}_record ADD COLUMN {dom}_checksum VARCHAR(64);\n",
        dom = payroll_fake
    ));
    write_text(shadow.path(), &sql_shadow_rel, &sql_shadow);

    let xml_shadow_rel = shadow_path_for(
        repo.path(),
        shadow.path(),
        "src/main/resources/mapper/PayrollRecordMapper.xml",
    );
    let xml_shadow = read_text(shadow.path(), &xml_shadow_rel).replacen(
        "</resultMap>",
        &format!(
            "        <result column=\"{dom}_checksum\" property=\"{dom}Checksum\"/>\n    </resultMap>",
            dom = payroll_fake
        ),
        1,
    );
    write_text(shadow.path(), &xml_shadow_rel, &xml_shadow);

    let yml_shadow_rel = shadow_path_for(
        repo.path(),
        shadow.path(),
        "src/main/resources/application.yml",
    );
    let mut yml_shadow = read_text(shadow.path(), &yml_shadow_rel);
    yml_shadow.push_str("    enable-checksum: true\n");
    write_text(shadow.path(), &yml_shadow_rel, &yml_shadow);

    // 4. Dry-run restore MUST preview reverse-mapped changes and mutate ZERO files in original repo.
    let hashes_before_dry_run = snapshot_hashes(repo.path());
    let dry_out = run_cosveil(
        &[
            "restore",
            repo.path().to_str().unwrap(),
            "--from",
            shadow.path().to_str().unwrap(),
            "--dry-run",
        ],
        None,
    );
    dry_out.assert_success("java restore --dry-run");
    assert!(
        dry_out.stdout.contains("PayrollService.java")
            && dry_out.stdout.contains("PayrollAuditHelper.java"),
        "dry-run output should preview reverse-mapped original paths:\n{}",
        dry_out.stdout
    );
    assert_eq!(
        hashes_before_dry_run,
        snapshot_hashes(repo.path()),
        "restore --dry-run mutated original repository!"
    );

    // 5. Apply restore cleanly to original repository.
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
    .assert_success("java restore --apply");

    // 6. Verify restored Java service (bug fix + brand-new identifiers + untouched Chinese comment + real API key).
    let restored_svc = read_text(
        repo.path(),
        "src/main/java/com/acme/payroll/service/PayrollService.java",
    );
    assert!(
        restored_svc.contains("tax withholding cannot be negative"),
        "AI bug fix missing in restored PayrollService.java:\n{}",
        restored_svc
    );
    assert!(
        restored_svc.contains("public static final int MAX_PAYROLL_RETRY_COUNT = 3;"),
        "AI-invented SCREAMING_SNAKE constant did not reverse-map:\n{}",
        restored_svc
    );
    assert!(
        restored_svc.contains("public boolean validatePayrollBatch(List<PayrollRecord> payrolls)"),
        "AI-invented method & plural param did not reverse-map cleanly:\n{}",
        restored_svc
    );
    assert!(
        restored_svc.contains("Map<String, Integer> payrollSummaryMap = new HashMap<>();"),
        "AI-invented camelCase local var did not reverse-map:\n{}",
        restored_svc
    );
    assert!(
        restored_svc.contains("sk_live_acme_9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c"),
        "original L1 ERP_SYNC_API_KEY was lost or corrupted during restore:\n{}",
        restored_svc
    );
    assert!(
        restored_svc.contains("// 未修改方法中文注释：严禁跳过财务总账复核直接同步发薪数据"),
        "untouched Chinese comment inside edited file was damaged during restore:\n{}",
        restored_svc
    );

    // 7. Verify brand-new AI-created file landed at exact original package path & NO shadow path exists.
    let restored_helper_path = "src/main/java/com/acme/payroll/util/PayrollAuditHelper.java";
    assert!(
        join_rel(repo.path(), restored_helper_path).is_file(),
        "brand-new AI file was not restored to '{}'",
        restored_helper_path
    );
    assert!(
        !join_rel(repo.path(), &new_helper_shadow_rel).exists(),
        "shadow filename '{}' leaked into original repository!",
        new_helper_shadow_rel
    );
    let restored_helper = read_text(repo.path(), restored_helper_path);
    assert!(
        restored_helper.contains("package com.acme.payroll.util;")
            && restored_helper.contains("public final class PayrollAuditHelper")
            && restored_helper.contains("public static boolean isValidPayrollBatch(int size)"),
        "brand-new PayrollAuditHelper.java did not reverse-map cleanly:\n{}",
        restored_helper
    );

    // 8. Verify synchronized SQL + MyBatis XML + YAML + real L1 credentials intact.
    let restored_sql = read_text(
        repo.path(),
        "src/main/resources/db/migration/V1__init_payroll.sql",
    );
    assert!(
        restored_sql.contains("ALTER TABLE t_payroll_record ADD COLUMN payroll_checksum VARCHAR(64);"),
        "SQL edit did not reverse-map cleanly:\n{}",
        restored_sql
    );

    let restored_xml = read_text(
        repo.path(),
        "src/main/resources/mapper/PayrollRecordMapper.xml",
    );
    assert!(
        restored_xml.contains("<result column=\"payroll_checksum\" property=\"payrollChecksum\"/>"),
        "MyBatis XML edit did not reverse-map cleanly:\n{}",
        restored_xml
    );

    let restored_yml = read_text(repo.path(), "src/main/resources/application.yml");
    assert!(
        restored_yml.contains("enable-checksum: true")
            && restored_yml.contains("jdbc:postgresql://10.24.8.15:5432/acme_payroll_prod?sslmode=require")
            && restored_yml.contains("Pr0d#AcMe!P@y9941")
            && restored_yml.contains("https://erp-api.acme-corp.internal/v2/payroll")
            && restored_yml.contains("finops-oncall@acme-corp.com")
            && restored_yml.contains("whsec_7xK9mP2qR5vW8yZ1aB4cD6eF0gH3jL5n"),
        "application.yml edit or original L1 credentials corrupted during restore:\n{}",
        restored_yml
    );

    // 9. Verify untouched file, untouched Chinese comments, and original git history remain 100% intact.
    let untouched_after = read_text(repo.path(), untouched_path);
    assert_eq!(
        sha256_hex(untouched_after.as_bytes()),
        untouched_sha_before,
        "UntouchedAuditNotes.java was modified unexpectedly!"
    );
    assert_eq!(
        git_head(repo.path()),
        orig_head,
        "original repository git HEAD changed after restore!"
    );
    assert_eq!(
        git_log_hashes(repo.path()),
        orig_log,
        "original repository git commit history changed after restore!"
    );
    let status = git_status_porcelain(repo.path());
    assert!(
        !status.contains("UntouchedAuditNotes.java"),
        "untouched file showed up in git status:\n{}",
        status
    );
    assert!(
        !status.contains(".cosveil"),
        ".cosveil/ must be gitignored and absent from git status:\n{}",
        status
    );
}
