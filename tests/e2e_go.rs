mod common;

use common::fixtures::build_go_enterprise_repo;
use common::{
    git_head, git_log_hashes, git_status_porcelain, join_rel, load_vault, pascal, read_text,
    require_stem, run_cosveil, shadow_path_for, snapshot_hashes, write_text,
};
use cosveil::types::sha256_hex;
use tempfile::TempDir;

#[test]
fn e2e_go_full_ai_workflow_and_restore() {
    let repo = build_go_enterprise_repo();
    let shadow = TempDir::new().unwrap();

    let orig_head = git_head(repo.path());
    let orig_log = git_log_hashes(repo.path());
    let untouched_path = "internal/payroll/untouched_policy.go";
    let untouched_sha_before = sha256_hex(read_text(repo.path(), untouched_path).as_bytes());

    // 1. Initialize & export Go shadow workspace (L2 default).
    run_cosveil(&["init", repo.path().to_str().unwrap()], None).assert_success("go init");
    run_cosveil(
        &[
            "export",
            repo.path().to_str().unwrap(),
            "--out",
            shadow.path().to_str().unwrap(),
        ],
        None,
    )
    .assert_success("go export");

    // 2. Clean shadow workspace MUST pass offline privacy audit with exit code 0.
    let audit_out = run_cosveil(&["audit", shadow.path().to_str().unwrap()], None);
    assert_eq!(
        audit_out.code,
        0,
        "clean Go L2 shadow export failed cosveil audit:\n{}",
        audit_out.combined()
    );

    let vault = load_vault(repo.path());
    let payroll_fake = require_stem(&vault, "payroll");
    let sub_fake = require_stem(&vault, "subsidiary");
    let payroll_pascal = pascal(&payroll_fake);

    // 3. Simulate realistic AI edits in Go shadow repo:
    //    (T3.1) Bug fix in Calculate<Fake> + new struct field with json/db struct tags
    //    (T3.2) Brand-new exported function Validate<Fake>Batch + unexported helper format<Fake>AuditKey
    let ledger_shadow_rel =
        shadow_path_for(repo.path(), shadow.path(), "internal/payroll/ledger.go");
    let ledger_shadow_src = read_text(shadow.path(), &ledger_shadow_rel);

    let updated_ledger = ledger_shadow_src
        .replacen(
            "TotalAmount    float64 `json:\"total_amount\" db:\"total_amount\"`",
            &format!(
                "TotalAmount    float64 `json:\"total_amount\" db:\"total_amount\"`\n\t{p}BatchID string  `json:\"{l}_batch_id\" db:\"{l}_batch_id\"`",
                p = payroll_pascal,
                l = payroll_fake
            ),
            1,
        )
        .replacen(
            "if ctx == nil {\n\t\treturn errors.New(\"missing context\")\n\t}",
            "if ctx == nil {\n\t\treturn errors.New(\"missing context\")\n\t}\n\tif l.TotalAmount < 0 {\n\t\treturn errors.New(\"negative amount\")\n\t}",
            1,
        );
    let mut final_ledger = updated_ledger;
    final_ledger.push_str(&format!(
        "\nfunc Validate{p}Batch(entries []{p}Ledger) error {{\n\tfor _, item := range entries {{\n\t\tif format{p}AuditKey(item.{sub_p}Code) == \"\" {{\n\t\t\treturn errors.New(\"empty key\")\n\t\t}}\n\t}}\n\treturn nil\n}}\n\nfunc format{p}AuditKey({sub_l}Code string) string {{\n\treturn strings.ToUpper(strings.TrimSpace({sub_l}Code))\n}}\n",
        p = payroll_pascal,
        sub_p = pascal(&sub_fake),
        sub_l = sub_fake
    ));
    write_text(shadow.path(), &ledger_shadow_rel, &final_ledger);

    //    (T3.3) Brand-new Go file using anonymized package & stem
    let new_go_shadow_rel = format!("internal/{l}/{l}_validator.go", l = payroll_fake);
    let new_go_src = format!(
        "package {l}\n\nimport \"errors\"\n\nfunc Check{p}Integrity(l *{p}Ledger) error {{\n\tif l == nil {{\n\t\treturn errors.New(\"nil ledger\")\n\t}}\n\treturn nil\n}}\n",
        l = payroll_fake,
        p = payroll_pascal
    );
    write_text(shadow.path(), &new_go_shadow_rel, &new_go_src);

    //    (T3.4) Synchronized YAML config edit
    let cfg_shadow_rel = shadow_path_for(repo.path(), shadow.path(), "config/config.yaml");
    let mut cfg_shadow = read_text(shadow.path(), &cfg_shadow_rel);
    cfg_shadow.push_str("  enable_checksum: true\n");
    write_text(shadow.path(), &cfg_shadow_rel, &cfg_shadow);

    // 4. Default restore (no --apply => dry-run) MUST preview and touch ZERO files.
    let hashes_before_dry_run = snapshot_hashes(repo.path());
    let dry_out = run_cosveil(
        &[
            "restore",
            repo.path().to_str().unwrap(),
            "--from",
            shadow.path().to_str().unwrap(),
        ],
        None,
    );
    dry_out.assert_success("go restore default dry-run");
    assert_eq!(
        hashes_before_dry_run,
        snapshot_hashes(repo.path()),
        "default restore (dry-run) mutated original Go repository!"
    );

    // 5. Apply restore cleanly to original Go repository.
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
    .assert_success("go restore --apply");

    // 6. Verify restored ledger.go: bug fix, Go visibility, struct tags, stdlib, L1 secrets & untouched Chinese comment.
    let restored_ledger = read_text(repo.path(), "internal/payroll/ledger.go");
    assert!(
        restored_ledger.contains("return errors.New(\"negative amount\")"),
        "AI bug fix missing in restored ledger.go:\n{}",
        restored_ledger
    );
    assert!(
        restored_ledger
            .contains("PayrollBatchID string  `json:\"payroll_batch_id\" db:\"payroll_batch_id\"`"),
        "AI-invented exported struct field + tags did not restore cleanly:\n{}",
        restored_ledger
    );
    assert!(
        restored_ledger.contains("func ValidatePayrollBatch(entries []PayrollLedger) error"),
        "AI-invented exported Go func did not preserve uppercase visibility / stem:\n{}",
        restored_ledger
    );
    assert!(
        restored_ledger.contains("func formatPayrollAuditKey(subsidiaryCode string) string"),
        "AI-invented unexported Go func did not preserve lowercase visibility / stem:\n{}",
        restored_ledger
    );
    assert!(
        restored_ledger.contains("defaultGatewayHost = \"10.24.8.15:8443\"")
            && restored_ledger.contains("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJwYXlyb2xsLXN2YyIsImlzcyI6ImFjbWUtY29ycCJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c")
            && restored_ledger.contains("sre-payroll@acme-corp.com"),
        "original L1 secrets/IP/email in ledger.go corrupted during restore:\n{}",
        restored_ledger
    );
    assert!(
        restored_ledger.contains("// 校验发薪金额并写入子公司台账缓存"),
        "untouched Chinese comment in ledger.go damaged during restore:\n{}",
        restored_ledger
    );

    // 7. Verify brand-new Go file restored to original path with `package payroll`.
    let restored_new_go = "internal/payroll/payroll_validator.go";
    assert!(
        join_rel(repo.path(), restored_new_go).is_file(),
        "brand-new AI Go file not restored to '{}'",
        restored_new_go
    );
    assert!(
        !join_rel(repo.path(), &new_go_shadow_rel).exists(),
        "shadow Go filename '{}' leaked into original repo!",
        new_go_shadow_rel
    );
    let validator_src = read_text(repo.path(), restored_new_go);
    assert!(
        validator_src.contains("package payroll")
            && validator_src.contains("func CheckPayrollIntegrity(l *PayrollLedger) error"),
        "brand-new Go validator file did not restore cleanly:\n{}",
        validator_src
    );

    // 8. Verify config.yaml update + real L1 DSN/IP/domain/email preserved.
    let restored_cfg = read_text(repo.path(), "config/config.yaml");
    assert!(
        restored_cfg.contains("enable_checksum: true")
            && restored_cfg.contains("listen_addr: \"10.24.8.15:8443\"")
            && restored_cfg.contains("https://treasury.acme-corp.internal/api/payroll")
            && restored_cfg.contains("postgres://payroll_ro:S3cr3tP@ss2026@10.24.8.20:5432/payroll_db?sslmode=disable")
            && restored_cfg.contains("payroll-alerts@acme-corp.com"),
        "config/config.yaml edit or L1 values corrupted during restore:\n{}",
        restored_cfg
    );

    // 9. Verify untouched file, original git HEAD, and git history remain 100% intact.
    assert_eq!(
        sha256_hex(read_text(repo.path(), untouched_path).as_bytes()),
        untouched_sha_before,
        "untouched_policy.go was modified unexpectedly!"
    );
    assert_eq!(git_head(repo.path()), orig_head);
    assert_eq!(git_log_hashes(repo.path()), orig_log);
    let status = git_status_porcelain(repo.path());
    assert!(
        !status.contains("untouched_policy.go"),
        "untouched Go file appeared in git status:\n{}",
        status
    );
    assert!(
        !status.contains(".cosveil"),
        ".cosveil/ must be gitignored:\n{}",
        status
    );
}
